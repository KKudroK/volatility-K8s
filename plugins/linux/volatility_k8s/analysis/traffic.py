"""Render Service declarations and verified traffic from one kernel inventory."""

import json
import re
from collections import defaultdict
from base64 import b32encode
from hashlib import sha256

from volatility3.plugins.linux.volatility_k8s import kernel, output
from volatility3.plugins.linux.volatility_k8s.analysis import (
    communication,
    dns_report,
    network,
    services,
    topology,
    volumes,
    workloads,
)
from volatility3.plugins.linux.volatility_k8s.kernel import conntrack, dataplane, tasks
from volatility3.plugins.linux.volatility_k8s.records import kubernetes

MISSING = "NOT RECOVERED"
MODES = {"iptables", "nftables", "ipvs"}
NODEPORT_TYPES = {"NodePort", "LoadBalancer"}


def valid_ip(value):
    try:
        ip = network.canonical_address(value)
    except ValueError:
        return None
    if not (ip.is_unspecified or ip.is_multicast or ip.is_link_local):
        return ip


def frontends(metadata, net, assigned):
    """Index declared frontend addresses with independently observed node IPs."""
    index = services.port_index(metadata)
    sources = {
        (*key, service["uid"]): "ClusterIP"
        for key, values in index.items()
        for service in values
    }
    host_ips = {
        ip
        for ip, namespaces in assigned.items()
        if net.host_netns is not None
        and namespaces == {net.host_netns}
        and not (
            ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast
        )
    }
    for resource in metadata.services:
        value = services.identity(resource)
        spec = resource.get("spec", {})
        declared_ips = {
            v: "ExternalIP"
            for raw in spec.get("externalIPs", ())
            if (v := valid_ip(raw)) is not None
        }
        for ingress in (
            resource.get("status", {}).get("loadBalancer", {}).get("ingress", ())
        ):
            # Proxy-mode load balancers may deliver traffic to another frontend.
            if ingress.get("ipMode") in (None, "", "VIP") and (
                vip := valid_ip(ingress.get("ip"))
            ):
                declared_ips.setdefault(vip, "LoadBalancer IP")
        for port in spec.get("ports", ()):
            proto, number = port.get("protocol") or "TCP", port.get("port")
            if not services.valid_port(number):
                continue
            addresses = [
                (ip, number, exposure) for ip, exposure in declared_ips.items()
            ]
            if spec.get("type") in NODEPORT_TYPES and services.valid_port(
                port.get("nodePort")
            ):
                addresses.extend((ip, port["nodePort"], "NodePort") for ip in host_ips)
            for ip, candidate_port, exposure in addresses:
                key = ip, candidate_port, proto
                if value not in index[key]:
                    index[key].append(value)
                sources.setdefault((*key, value["uid"]), exposure)
    return index, sources


def proxy_config(raw):
    """Read the mode field of a complete kube-proxy config document.

    Kubernetes can write JSON or block YAML. Only unambiguous top-level
    YAML scalar fields are read here.
    """
    text = raw.decode()
    if text.lstrip().startswith("{"):
        data = json.loads(text, object_pairs_hook=kubernetes.unique_members)
        if not isinstance(data, dict):
            return None
    else:
        data = {}
        read_document = False
        for line in text.splitlines():
            if not line or line.startswith(("#", " ", "\t")):
                continue
            if line == "---" and not read_document:
                read_document = True
                continue
            if line in ("---", "..."):
                return None
            read_document = True
            name, sep, value = line.partition(":")
            name = name.strip().strip("\"'")
            if not sep or name not in ("apiVersion", "kind", "mode"):
                continue
            if name in data:
                return None
            # A kube-proxy mode is a single word; YAML anchors and tags cannot attest it.
            value = value.partition("#")[0].strip()
            data[name] = value.strip("\"'")
    if (
        data.get("kind") == "KubeProxyConfiguration"
        and isinstance(data.get("apiVersion"), str)
        and re.fullmatch(
            r"kubeproxy\.config\.k8s\.io/v\d+(?:(?:alpha|beta)\d+)?", data["apiVersion"]
        )
        and isinstance(data.get("mode"), str)
        and data["mode"] in MODES
    ):
        return data["mode"]


def proxy_arguments(args):
    config = mode = None
    # A known value-taking flag can consume a string starting with '--'.
    strings = {
        "--config",
        "--proxy-mode",
        "--kubeconfig",
        "--master",
        "--v",
        "--hostname-override",
    }
    args = iter(args)
    for arg in args:
        if arg == "--":
            break
        key, equals, value = arg.partition("=")
        if key not in strings:
            continue
        if not equals:
            value = next(args, None)
            if value is None:
                break
        if key == "--config":
            config = value
        elif key == "--proxy-mode":
            mode = value if value in MODES else None
    return config, mode


def proxy_modes(context, index, catalog, net):
    """Recover configured modes from kube-proxy tasks in the observed host netns."""
    for address, record in index.items():
        if net.host_netns is None or net.task_netns.get(address) != net.host_netns:
            continue
        if workloads.comm_row(record).text_value != "kube-proxy":
            continue
        try:
            task = record.task
            mm = task.mm
            layer = task.add_process_layer()
            if not layer:
                continue
            start = int(mm.arg_start)
            raw, error = tasks.read_argv(context.layers[layer], start, int(mm.arg_end))
            if error or not raw.endswith(b"\0"):
                continue
            config, mode = proxy_arguments(raw[:-1].decode().split("\0")[1:])
            location = f"kube-proxy PID {output.cell(record.pid)}, argv VA {start:#x}"
            if config:
                mode = None
                # --config takes precedence over --proxy-mode.
                if config.startswith("/"):
                    contents, source = dns_report.config_file(catalog, address, config)
                    if contents:
                        mode = proxy_config(contents)
                        if mode:
                            location = f"{location}, {source}"
            if mode:
                yield mode, location
        except (KeyError, TypeError, *kernel.READ_ERRORS):
            continue


def display(value):
    return output.printable(value) if value is not None else MISSING


def field(label, value):
    return f"{label:<23}: {display(value)}"


def pod_label(pods, uid):
    return communication.pod_label(pods, uid) if uid else None


def endpoint(side, prefix):
    if side:
        return dns_report.format_endpoint(
            side[f"{prefix}_address"], side[f"{prefix}_port"]
        )


def nat_changes(value):
    bits = value.get("conntrack_status")
    if not isinstance(bits, int) or not (value.get("original") and value.get("reply")):
        return {}
    original, reply = value["original"], value["reply"]
    changes = {}
    for name, bit, left, right in (
        ("DNAT", conntrack.IPS_DST_NAT, "dst", "src"),
        ("SNAT", conntrack.IPS_SRC_NAT, "src", "dst"),
    ):
        before, after = endpoint(original, left), endpoint(reply, right)
        if bits & bit and before != after:
            changes[name] = before, after
    return changes


def verified_ref(candidate):
    ref = candidate.get("target_ref") or {}
    return ref if ref.get("kind") == "Pod" and ref.get("uid") else {}


def candidate_target(candidate, pods):
    ref = verified_ref(candidate)
    if ref:
        uid = ref["uid"]
        if uid in pods:
            return pod_label(pods, uid)
        name, ns = ref.get("name"), ref.get("namespace")
        return f"{name} ({ns})" if name and ns else name or uid
    return None


def pod_names(metadata, index, candidates):
    pods = {
        item.pod_uid: tuple(output.cell(f.text_value) for f in fields)
        for _, item, fields in metadata.pod_identities(index)
    }
    references = defaultdict(set)
    for candidate in candidates:
        ref = verified_ref(candidate)
        if ref and ref["uid"] not in pods:
            references[ref["uid"]].add(
                (ref.get("name") or "-", ref.get("namespace") or "-")
            )
    for uid, names in references.items():
        pods[uid] = next(iter(names)) if len(names) == 1 else ("-", "-")
    return pods


def flow_values(
    metadata, inventory, net, records, limitation, assigned, ports, exposure, candidates
):
    rows = services.traffic_rows(
        metadata,
        inventory,
        net,
        records,
        limitation,
        assigned=assigned,
        exposure_index=ports,
    )
    specs = {r["metadata"]["uid"]: r.get("spec", {}) for r in metadata.services}
    for row in rows:
        if row.field not in ("backend", "conntrack_translation") or not isinstance(
            row.text_value, str
        ):
            continue
        value = json.loads(row.text_value)
        if row.field == "backend" and "fd" not in value:
            continue
        socket = inventory.sockets_by_address.get(value.get("socket_address"), {})
        uid = row.pod_uid if isinstance(row.pod_uid, str) else None
        protocol = value.get("protocol") or socket.get("protocol")
        sid = value["service"]["uid"] if value.get("service") else None
        target = network.remote_endpoint(socket)
        frontend = (
            exposure.get((target[1], target[2], protocol, sid)) if target else None
        )
        changes = nat_changes(value)
        corroborated = None
        if "DNAT" in changes and sid:
            original_port = target[2] if target else None
            service_ports = {
                p["port"]
                for p in specs[sid].get("ports", ())
                if services.valid_port(p.get("port"))
                and (p.get("protocol") or "TCP") == protocol
                and p.get("nodePort" if frontend == "NodePort" else "port")
                == original_port
            }
            corroborated = len(service_ports) == 1 and any(
                item["backend_address"] == value.get("backend_address")
                and item["backend_port"] == value.get("backend_port")
                and item["protocol"] == protocol
                and item["service_port"] in service_ports
                for item in candidates.get(sid, ())
            )
        if value.get("conntrack_only") and sid:
            frontend = "ClusterIP"
            corroborated = None
            kind = "DNAT (CLUSTERIP MATCH, NO SOCKET OWNER)"
        elif "DNAT" in changes and sid and (frontend == "ClusterIP" or corroborated):
            kind = "SERVICE DNAT"
        elif "DNAT" in changes:
            kind = "DNAT (SERVICE UNCONFIRMED)"
        elif "SNAT" in changes:
            kind = "SNAT"
        elif sid:
            kind = "SERVICE FRONTEND"
        else:
            kind = "UNRESOLVED SOCKET"
        yield value | {
            "kind": kind,
            "source_uid": uid,
            "source_pid": row.host_pid if isinstance(row.host_pid, int) else None,
            "source_cid": row.container_id
            if isinstance(row.container_id, str)
            else None,
            "protocol": protocol,
            "local": endpoint(value.get("original"), "src")
            or socket_endpoint(socket, "local"),
            "remote": endpoint(value.get("original"), "dst")
            or socket_endpoint(socket, "remote"),
            "state": socket.get("state"),
            "frontend": frontend,
            "nat": changes,
            "candidate_match": corroborated,
            "source": row.location,
            "reason": row.reason if isinstance(row.reason, str) else None,
        }


def socket_endpoint(sock, side):
    if sock.get(side + "_address") is not None:
        return communication.endpoint(sock, side)


def direct_pairs(inventory, ports, observed, pod):
    """Show reciprocal Pod socket endpoints without asserting packet direction."""
    seen = set()
    for _, (kind, address), _, sock in inventory.observations:
        peer = (sock.get("peer") or {}).get("sock_address")
        if kind != "sock" or peer is None or address in observed or peer in observed:
            continue
        pair = frozenset((address, peer))
        if pair in seen or len(pair) != 2:
            continue
        other = inventory.sockets_by_address.get(peer, {})
        if (other.get("peer") or {}).get("sock_address") != address:
            continue
        if any(
            ns is None and candidate not in pair
            for end in (sock, other)
            for candidate, ns, _ in inventory.tuples.get(
                network.endpoint_tuple(end), ()
            )
        ):
            continue
        targets = [network.remote_endpoint(s) for s in (sock, other)]
        if not all(targets) or any(
            dest.is_loopback
            or dest.is_link_local
            or (dest, port, "TCP" if proto == "MPTCP" else proto) in ports
            for proto, dest, port in targets
        ):
            continue
        owners = [
            {holder["pod_uid"] for holder in inventory.holders.get(("sock", item), ())}
            for item in (address, peer)
        ]
        if any(len(uids) != 1 or None in uids for uids in owners):
            continue
        first, second = (next(iter(uids)) for uids in owners)
        if first == second or (pod is not None and pod not in (first, second)):
            continue
        if pod == second:
            first, second, sock, other, address, peer = (
                second,
                first,
                other,
                sock,
                peer,
                address,
            )
        seen.add(pair)
        yield {
            "kind": "DIRECT POD SOCKET PEERS",
            "source_uid": first,
            "backend_pod_uid": second,
            "local": socket_endpoint(sock, "local"),
            "remote": socket_endpoint(sock, "remote"),
            "protocol": sock.get("protocol"),
            "state": sock.get("state"),
            "source": f"reciprocal socket tuples, sock VA {address:#x} and {peer:#x}",
            "source_holders": inventory.holders["sock", address],
            "backend_holders": inventory.holders["sock", peer],
            "nat": {},
        }


def table(header, rows):
    return list(output.text_table(header, rows)) if rows else []


def chain_keys(resource):
    # Kubernetes v1.35 pkg/proxy/{iptables,nftables}/proxier.go and
    # pkg/proxy/types.go. Only recovered chain names are used as evidence.
    meta = resource["metadata"]
    service_name = f"{meta['namespace']}/{meta['name']}"
    for port in resource.get("spec", {}).get("ports", ()):
        if not services.valid_port(port.get("port")):
            continue
        protocol = (port.get("protocol") or "TCP").lower()
        name = port.get("name", "")
        ipt = service_name + (f":{name}" if name else "") + protocol
        digest = b32encode(sha256(ipt.encode()).digest()).decode()[:16]
        for prefix in ("KUBE-SVC-", "KUBE-SVL-", "KUBE-EXT-", "KUBE-FW-"):
            yield "iptables", prefix + digest
        nft = f"{service_name}/{protocol}/{name}"
        digest = b32encode(sha256(nft.encode()).digest()).decode()[:8]
        for prefix in ("service-", "local-", "external-", "firewall-"):
            yield "nftables", f"{prefix}{digest}-{nft}"


def service_rules(resources, ports, rules):
    chains = defaultdict(set)
    for resource in resources:
        for chain in chain_keys(resource):
            chains[chain].add(resource["metadata"]["uid"])
    matched = defaultdict(list)
    for rule in rules:
        if rule.mode and rule.chain:
            uids = chains[rule.mode, rule.chain]
        elif rule.mode and rule.frontend:
            uids = {item["uid"] for item in ports.get(rule.frontend, ())}
        else:
            continue
        if len(uids) == 1:
            matched[next(iter(uids))].append(rule)
    return matched


def service_details(resources, proxy, rules):
    lines = []
    modes = {mode for mode, _ in proxy}
    configured = f"{next(iter(modes))} (configured)" if len(modes) == 1 else None
    for resource in resources:
        meta, spec = resource["metadata"], resource.get("spec", {})
        addresses = list(map(str, services.addresses(resource)))
        lines.extend(
            (
                field("Service Name", meta["name"]),
                field("Namespace", meta["namespace"]),
                field("Service UID", meta["uid"]),
                field("Service Type", spec.get("type") or None),
                field(
                    "ClusterIP", ", ".join(addresses) or spec.get("clusterIP") or None
                ),
            )
        )
        for port in spec.get("ports", ()):
            if not services.valid_port(port.get("port")):
                continue
            proto = port.get("protocol") or "TCP"
            lines.append(
                field(
                    "Service Port",
                    f"{port['port']}/{proto}"
                    + (f" ({port['name']})" if port.get("name") else ""),
                )
            )
            if port.get("targetPort"):
                lines.append(field("Target Port", port["targetPort"]))
            if services.valid_port(port.get("nodePort")):
                lines.append(field("NodePort", f"{port['nodePort']}/{proto}"))
        for key, label in (
            ("externalName", "ExternalName"),
            ("externalIPs", "External IPs"),
            ("loadBalancerIP", "Requested LB IP"),
            ("externalTrafficPolicy", "External Traffic Policy"),
        ):
            if spec.get(key):
                lines.append(field(label, spec[key]))
        for ingress in (
            resource.get("status", {}).get("loadBalancer", {}).get("ingress", ())
        ):
            if ingress.get("ip") or ingress.get("hostname"):
                lines.append(
                    field(
                        "LoadBalancer Ingress",
                        ", ".join(
                            ingress[k]
                            for k in ("ip", "hostname", "ipMode")
                            if ingress.get(k)
                        ),
                    )
                )
        matches = [
            rule
            for rule in rules.get(meta["uid"], ())
            if rule.label in ("Kernel Service Chain", "IPVS Virtual Service")
        ]
        observed = sorted({rule.mode for rule in matches})
        mode = configured or (
            f"{observed[0]} (kernel artifact observed)" if len(observed) == 1 else None
        )
        lines.append(field("Proxy Mode", mode))
        for rule in matches:
            lines.append(field("Service Rules", rule.detail))
        lines.append("")
    return lines


def candidate_section(candidates, pods):
    rows = set()
    for item in candidates:
        svc = item["service"] or item["service_reference"]
        name = f"{svc['name']} ({svc['namespace']})" if svc.get("name") else MISSING
        ready = item.get("ready")
        rows.add(
            (
                name,
                item["backend_address"],
                display(item["backend_port"]),
                display(candidate_target(item, pods)),
                display(verified_ref(item).get("uid")),
                display(item["protocol"]),
                str(ready).lower() if isinstance(ready, bool) else MISSING,
            )
        )
    return table(
        ("SERVICE", "BACKEND IP", "BACKEND PORT", "POD", "POD UID", "PROTO", "READY"),
        sorted(rows),
    )


def named_service(flow):
    svc = flow.get("service")
    if svc:
        return f"{svc['name']} ({svc['namespace']})"


def backend_endpoint(flow):
    if "DNAT" in flow["nat"]:
        return flow["nat"]["DNAT"][1]
    if flow["kind"] == "DIRECT POD SOCKET PEERS":
        return flow["remote"]


def flow_details(flows, pods):
    path, tree, tuples, relation, evidence = [], [], [], set(), set()
    for flow in flows:
        kind = flow["kind"]
        source = pod_label(pods, flow["source_uid"])
        backend = pod_label(pods, flow.get("backend_pod_uid"))
        service = named_service(flow)
        local, remote = flow["local"], flow["remote"]
        chosen = backend_endpoint(flow)
        direct = kind == "DIRECT POD SOCKET PEERS"
        selected = kind == "SERVICE DNAT"
        path.extend(
            (
                field("Path", kind),
                field("Source Pod" if not direct else "Socket Pod", source),
                field(
                    "Source Pod UID" if not direct else "Socket Pod UID",
                    flow["source_uid"],
                ),
                field("Source IP" if not direct else "Local Endpoint", local),
            )
        )
        if flow.get("fd") is not None:
            path.append(
                field(
                    "Source Process",
                    f"PID {display(flow['source_pid'])}, FD {flow['fd']}, sock VA {flow['socket_address']:#x}",
                )
            )
            path.append(field("Source Container ID", flow["source_cid"]))
        if service:
            path.extend(
                (
                    field("Service" if selected else "Declared Service", service),
                    field("Service UID", flow["service"]["uid"]),
                    field("Frontend", flow.get("frontend")),
                    field("Service IP", remote),
                )
            )
        elif remote:
            path.append(field("Remote Endpoint", remote))
        if direct:
            path.append(field("Peer Pod", backend))
            path.append(field("Peer Endpoint", chosen))
        elif selected:
            path.extend(
                (
                    field("Selected Backend Pod", backend),
                    field("Selected Backend IP", chosen),
                )
            )
        elif chosen:
            path.append(field("Translated Destination", chosen))
            path.append(field("Destination Pod", backend))
        else:
            path.append(field("Selected Backend IP", None))
        if backend:
            path.append(field("Destination Pod UID", flow.get("backend_pod_uid")))
        for key, name in (
            ("source_holders", "Socket Holder"),
            ("backend_holders", "Destination Socket Holder"),
        ):
            for holder in flow.get(key, ()):
                path.append(
                    field(
                        name,
                        f"PID {display(holder['pid'])}, FD {holder['fd']}, container ID {display(holder.get('container_id'))}",
                    )
                )
        if flow.get("candidate_match") is not None:
            path.append(
                field(
                    "EndpointSlice Match",
                    "yes" if flow["candidate_match"] else "not observed",
                )
            )
        if flow.get("reason"):
            path.append(field("Evidence", flow["reason"]))
        if flow.get("tcp_state"):
            path.append(field("Conntrack TCP state", flow["tcp_state"]))
        path.append("")

        target = {f"{display(backend)} ({display(chosen)})": {}} if chosen else {}
        if direct:
            branches = {"Reciprocal Pod Socket": target}
        else:
            for change in reversed(tuple(flow["nat"])):
                target = {change: target}
            addr = f"{flow.get('frontend') or 'Destination'}: {display(remote)}"
            branches = (
                {f"Service: {service}": {addr: target}}
                if service and selected
                else {addr: target}
            )
        tree.extend(
            (
                f"{display(source)} ({display(local)})",
                *volumes.mapping_lines(branches),
                "",
            )
        )

        if flow.get("original") and flow.get("reply"):
            tuples.extend(
                (
                    field("Protocol", flow["protocol"]),
                    field("nf_conn VA", f"{flow['conntrack_address']:#x}"),
                    field("Network NS", flow.get("conntrack_netns_inum")),
                    field("Zone", flow.get("zone")),
                    "Original:",
                    "  " + field("SRC", endpoint(flow["original"], "src")),
                    "  " + field("DST", endpoint(flow["original"], "dst")),
                    "Reply:",
                    "  " + field("SRC", endpoint(flow["reply"], "src")),
                    "  " + field("DST", endpoint(flow["reply"], "dst")),
                    "NAT Translation:",
                )
            )
            for change, (before, after) in flow["nat"].items():
                side = "DST" if change == "DNAT" else "SRC"
                tuples.append("  " + field(f"Original {side}", before))
                tuples.append("  " + field(f"Translated {side}", after))
            tuples.append("")
        relation.add(
            (
                display(source),
                display(service),
                display(backend),
                display(flow["protocol"]),
                display(flow["state"]),
                kind,
            )
        )
        if flow.get("source"):
            evidence.add(
                field(
                    "NAT Mapping" if flow["nat"] else "Socket Evidence", flow["source"]
                )
            )
    return (
        path,
        tree,
        tuples,
        table(
            ("SOURCE POD", "SERVICE", "BACKEND POD", "PROTOCOL", "STATE", "PATH"),
            sorted(relation),
        ),
        sorted(evidence),
    )


def reports(context, module, index, files, catalog, metadata, pod):
    all_candidates = list(services.candidate_values(metadata))
    pods = pod_names(metadata, index, all_candidates)
    if pod is not None and pod not in pods:
        return
    net = network.collect_topology(context, module, index)
    assigned = network.namespace_addresses(net)
    inventory = network.collect_sockets(context, module, index, files)
    ports, exposure = frontends(metadata, net, assigned)
    network.enrich_sockets(index, net, metadata, inventory, assigned, ports)
    try:
        tracked, limitation = conntrack.collect(context, module)
    except kernel.READ_ERRORS as exc:
        tracked, limitation = [], kernel.failure_reason(exc)
    by_service = defaultdict(list)
    for candidate in all_candidates:
        if (service := candidate["service"]) is not None:
            by_service[service["uid"]].append(candidate)
    flows = list(
        flow_values(
            metadata,
            inventory,
            net,
            tracked,
            limitation,
            assigned,
            ports,
            exposure,
            by_service,
        )
    )
    translated_sockets = {v.get("socket_address") for v in flows if v["nat"]}
    translated_sockets.update(
        inventory.sockets_by_address.get(v.get("socket_address"), {})
        .get("peer", {})
        .get("sock_address")
        for v in flows
        if v["nat"]
    )
    flows = [
        v
        for v in flows
        if pod is None or pod in (v["source_uid"], v.get("backend_pod_uid"))
    ]
    flows.extend(direct_pairs(inventory, ports, translated_sockets, pod))
    selected_services = {v["service"]["uid"] for v in flows if v.get("service")}
    scoped_candidates = [
        c
        for c in all_candidates
        if pod is not None and verified_ref(c).get("uid") == pod
    ]
    by_uid = {obj["metadata"]["uid"]: obj for obj in metadata.services}
    slice_owners = {
        obj["metadata"]["uid"]: owner["metadata"]["uid"]
        for obj in metadata.endpoint_slices
        if (owner := services.service_owner(obj, by_uid)[0]) is not None
    }
    selected_services.update(
        uid
        for c in scoped_candidates
        if (uid := slice_owners.get(c["endpoint_slice"]["uid"]))
    )
    resources = [
        r
        for r in metadata.services
        if pod is None or r["metadata"]["uid"] in selected_services
    ]
    candidates = [
        c
        for c in all_candidates
        if pod is None
        or slice_owners.get(c["endpoint_slice"]["uid"]) in selected_services
        or c in scoped_candidates
    ]
    proxy = list(proxy_modes(context, index, catalog, net))
    rules, issues = dataplane.collect(context, module, net.host_netns, ports)
    matched_rules = service_rules(metadata.services, ports, rules)
    paths, graph, details, relation, evidence = flow_details(flows, pods)
    evidence.extend(
        field(
            "Service Metadata",
            f"{r['metadata']['namespace']}/{r['metadata']['name']}, {r['_source']} at {r['_location']}",
        )
        for r in resources
    )
    evidence.extend(
        sorted(
            {
                field(
                    "EndpointSlice",
                    f"{c['endpoint_slice']['name']}, {c['endpoint_slice']['source']} at {c['endpoint_slice']['location']}",
                )
                for c in candidates
            }
        )
    )
    evidence.extend(
        field("Proxy Configuration", f"{mode}, {source}") for mode, source in proxy
    )
    visible_rules = rules
    if pod is not None:
        visible_rules = list(
            dict.fromkeys(
                rule
                for uid in sorted(selected_services)
                for rule in matched_rules.get(uid, ())
            )
        )
        if rules:
            evidence.append(
                field(
                    "Host Data Plane",
                    f"{len(rules)} resident objects in host-wide inventories",
                )
            )
    evidence.extend(field(rule.label, rule.detail) for rule in visible_rules)
    evidence.extend(field("Data Plane Collection", issue) for issue in issues)
    if limitation:
        evidence.append(field("Conntrack Collection", limitation))
    if any(flow["source_uid"] or flow.get("backend_pod_uid") for flow in flows):
        evidence.append(
            field(
                "Pod Attribution",
                "Kernel cgroup, process FD and socket or conntrack tuple",
            )
        )
    relevant = set(pods) if pod is None else {pod}
    for (uid, sandbox), facts in metadata.sandboxes.items():
        for fact in facts:
            if uid in relevant and fact.get("cni"):
                evidence.append(
                    field(
                        "CNI Attachment",
                        f"{pod_label(pods, uid)}, sandbox {sandbox}, {', '.join(fact['cni'])}, interface {fact.get('cni_interface')}",
                    )
                )
    lines = []
    if pod is not None:
        ns = {
            namespace for uid, namespace in network.pod_netns(index, net) if uid == pod
        }
        ips, _ = topology.pod_addresses(pod, metadata, (), ns, net)
        lines.extend(
            (
                f"POD: {pod_label(pods, pod)}",
                f"Pod UID: {pod}",
                f"Pod IP: {', '.join(ips) or MISSING}",
                "",
            )
        )
    for title, block in (
        ("SERVICE INFORMATION", service_details(resources, proxy, matched_rules)),
        ("SERVICE BACKENDS", candidate_section(candidates, pods)),
        ("TRAFFIC PATH", paths),
        ("NETWORK PATH", graph),
        ("CONNTRACK DETAILS", details),
        ("TRAFFIC RELATION", relation),
        ("MEMORY EVIDENCE", evidence),
    ):
        lines.extend((f"[{title}]", *(block or [MISSING]), ""))
    yield "\n".join(map(output.printable, lines)).rstrip()
