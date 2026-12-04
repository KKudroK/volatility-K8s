"""Join Kubernetes Service declarations and observed conntrack translations."""

import ipaddress
import json
from base64 import b32encode
from hashlib import sha256
from collections import defaultdict

from volatility3.framework import renderers
from volatility3.plugins.linux.volatility_k8s.analysis import workloads
from volatility3.plugins.linux.volatility_k8s.kernel import conntrack


ITEM = "service_traffic_path"
PROTOCOLS = {6: "TCP", 17: "UDP"}
CONNTRACK_SOURCE = "struct nf_conn.tuplehash and status"
SOCKET_NAMESPACE_UNAVAILABLE = "Socket network namespace unavailable"


def identity(obj):
    meta = obj["metadata"]
    return {
        "uid": meta["uid"],
        "name": meta["name"],
        "namespace": meta["namespace"],
        "source": obj["_source"],
        "location": obj["_location"],
    }


def addresses(obj):
    spec = obj.get("spec", {})
    primary = spec.get("clusterIP")
    ips = spec.get("clusterIPs", ())
    # ServiceSpec requires clusterIPs[0] to agree with clusterIP.
    raw = ips if ips and (not primary or ips[0] == primary) else (primary,)
    for value in dict.fromkeys(raw):
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        if not address.is_unspecified:
            yield address


def port_index(metadata):
    index = defaultdict(list)
    for obj in metadata.services:
        service = identity(obj)
        for address in addresses(obj):
            address = getattr(address, "ipv4_mapped", None) or address
            for port in obj.get("spec", {}).get("ports", ()):
                number = port.get("port")
                if not valid_port(number):
                    continue
                key = address, number, port.get("protocol") or "TCP"
                if service not in index[key]:
                    index[key].append(service)
    return index


def valid_port(number):
    return type(number) is int and 0 < number <= 65535


def service_owner(endpoint_slice, by_uid):
    meta = endpoint_slice["metadata"]
    namespace = meta["namespace"]
    label = meta.get("labels", {}).get("kubernetes.io/service-name")
    owners = {
        (ref.get("uid"), ref.get("name"))
        for ref in meta.get("ownerReferences", ())
        if ref.get("kind") == "Service"
    }
    reference = {"namespace": namespace, "name": label, "uid": None}
    if len(owners) != 1:
        return None, reference
    uid, name = next(iter(owners))
    if not uid or not name or (label and label != name):
        return None, reference
    reference.update(uid=uid, name=name)
    service = by_uid.get(uid)
    if (
        service
        and service["metadata"]["namespace"] == namespace
        and service["metadata"]["name"] == name
    ):
        return service, reference
    return None, reference


def matched_port(service, endpoint_port):
    if service is None:
        return None
    name = endpoint_port.get("name") or ""
    protocol = endpoint_port.get("protocol") or "TCP"
    port = endpoint_port.get("port")
    matches = []
    for declared in service.get("spec", {}).get("ports", ()):
        if (declared.get("protocol") or "TCP") != protocol or (
            declared.get("name") or ""
        ) != name:
            continue
        target = declared.get("targetPort") or declared.get("port")
        # A named targetPort can resolve to different ports on different Pods.
        if valid_port(declared.get("port")) and (
            target == port or isinstance(target, str)
        ):
            matches.append(declared["port"])
    if len(matches) == 1:
        return matches[0]


def candidate_values(metadata):
    by_uid = {obj["metadata"]["uid"]: obj for obj in metadata.services}
    for obj in metadata.endpoint_slices:
        endpoint_slice = identity(obj)
        service, reference = service_owner(obj, by_uid)
        address_type = obj.get("addressType")
        for port in obj.get("ports") or ({},):
            address_port = port.get("port")
            if not valid_port(address_port):
                address_port = None
            service_port = (
                matched_port(service, port) if address_port is not None else None
            )
            for endpoint in obj.get("endpoints") or ():
                for value in endpoint.get("addresses", ()):
                    try:
                        address = ipaddress.ip_address(value)
                    except ValueError:
                        continue
                    if address.is_unspecified or (
                        address_type and address_type != f"IPv{address.version}"
                    ):
                        continue
                    ready = endpoint.get("conditions", {}).get("ready")
                    yield {
                        "service": identity(service)
                        if service_port is not None
                        else None,
                        "service_reference": reference,
                        "service_port": service_port,
                        "endpoint_slice": endpoint_slice,
                        "backend_address": str(address),
                        "backend_port": address_port,
                        "protocol": (port.get("protocol") or "TCP") if port else None,
                        "ready": ready if type(ready) is bool else None,
                        "target_ref": endpoint.get("targetRef") or None,
                    }


def chain_keys(resource):
    # Kubernetes v1.35 pkg/proxy/{iptables,nftables}/proxier.go and
    # pkg/proxy/types.go. Only recovered chain names are used as evidence.
    meta = resource["metadata"]
    service_name = f"{meta['namespace']}/{meta['name']}"
    for port in resource.get("spec", {}).get("ports", ()):
        if not valid_port(port.get("port")):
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
    names = defaultdict(set)
    for resource in resources:
        meta = resource["metadata"]
        for port in resource.get("spec", {}).get("ports", ()):
            suffix = ":" + port["name"] if port.get("name") else ""
            names[f"{meta['namespace']}/{meta['name']}{suffix}"].add(meta["uid"])
        for chain in chain_keys(resource):
            chains[chain].add(resource["metadata"]["uid"])
    matched = defaultdict(list)
    for rule in rules:
        if rule.service_port_name:
            uids = names[rule.service_port_name]
        elif rule.frontend:
            uids = {item["uid"] for item in ports.get(rule.frontend, ())}
        elif rule.mode and rule.chain:
            uids = chains[rule.mode, rule.chain]
        else:
            continue
        if len(uids) == 1:
            matched[next(iter(uids))].append(rule)
    return matched


def rule_rows(resources, ports, rules):
    owners = {
        r: uid
        for uid, matched in service_rules(resources, ports, rules).items()
        for r in matched
    }
    fields = {
        "IPVS Virtual Service": "ipvs_virtual_service",
        "IPVS Destination": "ipvs_destination",
        "Kernel Service Rule": "service_rule",
    }
    na = renderers.NotApplicableValue()
    for rule in dict.fromkeys(rules):
        if rule.label not in fields:
            continue
        value = {"mode": rule.mode, "detail": rule.detail}
        if rule.label == "Kernel Service Rule":
            value["chain"] = rule.chain
        if rule.frontend:
            ip, port, proto = rule.frontend
            value.update(frontend_ip=str(ip), frontend_port=port, protocol=proto)
        if rule.destination:
            ip, port = rule.destination
            value.update(destination_ip=str(ip), destination_port=port)
        if rule in owners:
            value["service_uid"] = owners[rule]
        yield workloads.evidence(
            na,
            fields[rule.label],
            json.dumps(value, sort_keys=True),
            rule.label,
            na,
            item=ITEM,
        )


def verified_ref(candidate):
    ref = candidate.get("target_ref") or {}
    return ref if ref.get("kind") == "Pod" and ref.get("uid") else {}


def candidate_row(value, field="backend_candidate", pod_uid=None, **kwargs):
    endpoint_slice = value["endpoint_slice"]
    return workloads.evidence(
        pod_uid or renderers.NotApplicableValue(),
        field,
        json.dumps(value, sort_keys=True),
        endpoint_slice["source"],
        endpoint_slice["location"],
        item=ITEM,
        **kwargs,
    )


def host_links(topology, assignments):
    links = defaultdict(set)
    host = topology.host_netns
    if host is None:
        return {}
    for ns, info in topology.namespaces.items():
        for device in info.get("interfaces", ()):
            if (
                ns == host
                or device.get("peer_status") != "observed"
                or device.get("peer_netns_address") != host
            ):
                continue
            for value in device.get("addresses", ()):
                try:
                    address = ipaddress.ip_address(value)
                except ValueError:
                    continue
                address = getattr(address, "ipv4_mapped", None) or address
                if assignments.get(address) == {ns} and not address.is_link_local:
                    links[ns, address].add(device["device_address"])
    return {
        (ns, address): next(iter(devices))
        for (ns, address), devices in links.items()
        if len(devices) == 1
    }


def tuple_key(record, side):
    value = record.get(side)
    protocol = PROTOCOLS.get(record.get("protocol"))
    if value is not None and protocol is not None:
        source, sport, destination, dport = value
        source, destination = (
            ipaddress.ip_address(source),
            ipaddress.ip_address(destination),
        )
        family = record["family"]
        if (
            valid_port(sport)
            and valid_port(dport)
            and all(
                address.version == family
                and not (address.is_unspecified or address.is_link_local)
                for address in (source, destination)
            )
        ):
            return family, protocol, source, sport, destination, dport


def has_destination_translation(entry):
    reply = entry.get("reply")
    status = entry.get("status")
    # Linux nf_nat_setup_info sets IPS_DST_NAT when the destination in the
    # original direction is rewritten, and stores the inverse in REPLY.
    return (
        tuple_key(entry, "reply") is not None
        and isinstance(status, int)
        and (
            bool(status & conntrack.IPS_DST_NAT) or entry.get("ipvs_destination", False)
        )
        and reply[:2] != entry["original"][2:]
    )


def has_source_translation(entry):
    return (
        tuple_key(entry, "reply") is not None
        and isinstance(entry.get("status"), int)
        and bool(entry["status"] & conntrack.IPS_SRC_NAT)
        and entry["reply"][2:] != entry["original"][:2]
    )


def unexplained_reply_destination(entry):
    return (
        not entry["status"] & conntrack.IPS_SRC_NAT
        and entry["reply"][2:] != entry["original"][:2]
    )


def scoped_conntrack(entries, socket_ns, local, host, links, *, allow_snat=False):
    if socket_ns is None:
        return None, SOCKET_NAMESPACE_UNAVAILABLE
    device = links.get((socket_ns, local))
    scope = {socket_ns}
    if device is not None:
        scope.add(host)
    matches = [
        entry
        for entry in entries
        if entry.get("netns_address") in scope or entry.get("netns_address") is None
    ]
    if len(matches) != 1:
        return None, "No unique conntrack match in the observed network scope"
    entry = matches[0]
    ns = entry.get("netns_address")
    if ns is None or entry.get("zone") != 0:
        return None, "Conntrack namespace or default zone not confirmed"
    if not (
        has_destination_translation(entry)
        or (
            allow_snat
            and has_source_translation(entry)
            and entry["reply"][:2] == entry["original"][2:]
        )
    ):
        return None, "No observed conntrack destination translation"
    scope_evidence = {"socket_netns_address": socket_ns}
    if ns != socket_ns:
        scope_evidence["source_veth_address"] = device
    return entry, scope_evidence


def scoped_sockets(key, inventory, ns, host, links):
    matching, unresolved = set(), set()
    for sock, peer_ns, _ in inventory.tuples.get(key, ()):
        if peer_ns is None:
            unresolved.add(sock)
        elif peer_ns == ns or (ns == host and (peer_ns, key[2]) in links):
            matching.add(sock)
    return matching, unresolved - matching


def translated_holders(entry, inventory, host, links):
    matching, unresolved = scoped_sockets(
        tuple_key(entry, "reply"), inventory, entry["netns_address"], host, links
    )
    if len(matching) == 1 and not unresolved:
        return inventory.holders["sock", next(iter(matching))]
    return []


def translation_value(entry, protocol):
    backend, port = entry["reply"][:2]
    value = {
        "backend_address": backend,
        "backend_port": port,
        "conntrack_address": entry["address"],
        "conntrack_netns_address": entry["netns_address"],
        "conntrack_netns_inum": entry.get("netns_inum"),
        "zone": entry["zone"],
        "conntrack_status": entry["status"],
        "conntrack_state": entry.get("tcp_state"),
        "protocol": protocol,
    }
    if entry.get("ipvs_destination"):
        value["ipvs_destination"] = True
    for side in ("original", "reply"):
        src, sport, dst, dport = entry[side]
        value[side] = {
            "src_address": src,
            "src_port": sport,
            "dst_address": dst,
            "dst_port": dport,
        }
    return value


def translation_row(entry, protocol, reason, limitation, pod_uid=None, **facts):
    return workloads.evidence(
        pod_uid or renderers.NotApplicableValue(),
        "conntrack_translation",
        json.dumps(translation_value(entry, protocol) | facts, sort_keys=True),
        CONNTRACK_SOURCE,
        f"nf_conn VA {entry['address']:#x}",
        status="partial" if limitation else "observed",
        reason=reason,
        item=ITEM,
    )


def traffic_rows(
    metadata,
    inventory,
    topology,
    records,
    limitation=None,
    *,
    assigned,
    exposure_index=None,
    exposure=None,
    local_pods=(),
    rules=(),
    candidates=None,
):
    if candidates is None:
        candidates = list(candidate_values(metadata))
    ports = port_index(metadata) if exposure_index is None else exposure_index
    if rules:
        yield from rule_rows(metadata.services, ports, rules)
    endpoint_uids = defaultdict(set)
    for candidate in candidates:
        uid = verified_ref(candidate).get("uid")
        service = candidate["service"]
        if service:
            endpoint_uids[
                service["uid"],
                candidate["service_port"],
                candidate["protocol"],
                candidate["backend_address"],
                candidate["backend_port"],
            ].add(uid)
        yield candidate_row(
            {**candidate, "target_pod_uid": uid},
            pod_uid=uid if uid in local_pods else None,
        )

    node_ports = defaultdict(set)
    for resource in metadata.services:
        for declared in resource.get("spec", {}).get("ports", ()):
            if valid_port(declared.get("nodePort")) and valid_port(
                declared.get("port")
            ):
                node_ports[
                    resource["metadata"]["uid"],
                    declared.get("protocol") or "TCP",
                    declared["nodePort"],
                ].add(declared["port"])

    def service_port_for(uid, ip, port, proto):
        if (exposure or {}).get((ip, port, proto, uid)) == "NodePort":
            numbers = node_ports[uid, proto, port]
            return next(iter(numbers)) if len(numbers) == 1 else None
        return port

    host = topology.host_netns
    links = host_links(topology, assigned)

    def add_endpoint_evidence(value, entry, service_port, protocol):
        holders = translated_holders(entry, inventory, host, links)
        holder_uids = {h.get("pod_uid") for h in holders}
        value["backend_holders"] = holders
        value["backend_pod_uid"] = (
            next(iter(holder_uids)) if len(holder_uids) == 1 else None
        )
        if value.get("service") and has_destination_translation(entry):
            uids = endpoint_uids.get(
                (value["service"]["uid"], service_port, protocol, *entry["reply"][:2]),
                set(),
            )
            value["candidate_match"] = bool(uids)
            if not value.get("backend_pod_uid") and len(uids) == 1 and None not in uids:
                value["backend_pod_uid"] = next(iter(uids))
                value["destination_pod_evidence"] = (
                    "translated endpoint matches EndpointSlice Pod targetRef"
                )
        uid = value.get("backend_pod_uid")
        if uid:
            value["backend_pod_local"] = uid in local_pods
        return uid if uid in local_pods else None

    if limitation:
        absent = renderers.NotApplicableValue()
        yield workloads.evidence(
            absent,
            "conntrack_collection",
            limitation,
            "Kernel conntrack and dataplane collection",
            absent,
            item=ITEM,
            status="partial" if records else "unreadable",
            reason=limitation,
        )

    by_original = defaultdict(list)
    for entry in records:
        if key := tuple_key(entry, "original"):
            by_original[key].append(entry)
    socket_keys = {
        sock: key
        for key, refs in inventory.tuples.items()
        if key[1] in PROTOCOLS.values()
        for sock, _, _ in refs
    }
    assessed_services = set()
    ambiguous_translations = {}
    unresolved_sources = {}
    for record, (kind, address), holder, socket in inventory.observations:
        key = socket_keys.get(address) if kind == "sock" else None
        if key is None:
            continue
        _, protocol, local, _, remote, remote_port = key
        matching = ports.get((remote, remote_port, protocol), ())
        service = matching[0] if len(matching) == 1 else None
        entries = by_original.get(key, ())
        socket_ns = socket.get("netns_address")
        if socket_ns is None and entries:
            unresolved_sources[key] = entries
        entry, evidence = scoped_conntrack(
            entries,
            socket_ns,
            local,
            host,
            links,
            allow_snat=exposure_index is not None,
        )
        if entry is None and not matching:
            if socket_ns is not None or not any(
                (candidate.get("status") or 0) & conntrack.IPS_DST_NAT
                for candidate in entries
            ):
                continue
        value = {
            "service": service,
            "backend_address": None,
            "backend_port": None,
            "fd": holder["fd"],
            "socket_address": address,
        }
        location = f"{record.location}, FD {holder['fd']}, sock VA {address:#x}"
        service_port = None
        if service:
            service_port = service_port_for(
                service["uid"], remote, remote_port, protocol
            )
            assessed_services.add((service["uid"], service_port, protocol))
        reason = None
        if entry is None:
            reason = limitation or evidence
        elif unexplained_reply_destination(entry):
            reason = "Conntrack reply destination differs from original source with IPS_SRC_NAT unset"
            location += f", nf_conn VA {entry['address']:#x}"
        elif len(inventory.tuples[key]) > 1:
            conntrack_address = entry["address"]
            reason = ambiguous_translations.get(conntrack_address)
            if reason is None:
                scoped, unresolved = scoped_sockets(
                    key, inventory, entry["netns_address"], host, links
                )
                if len(scoped) + len(unresolved) > 1:
                    reason = (
                        "Multiple distinct sockets share the original conntrack tuple and a candidate's network namespace is unavailable"
                        if unresolved
                        else "Multiple distinct sockets match the original conntrack tuple in the observed network scope"
                    )
                    ambiguous_translations[conntrack_address] = reason
                    yield translation_row(entry, protocol, reason, limitation)
            if reason:
                location += f", nf_conn VA {conntrack_address:#x}"
        if reason:
            yield record.row(
                ITEM,
                "backend",
                json.dumps(value, sort_keys=True),
                CONNTRACK_SOURCE,
                location,
                "unknown",
                reason,
            )
            continue
        conntrack_address = entry["address"]
        value.update(translation_value(entry, protocol), scope_evidence=evidence)
        source_uid = holder.get("pod_uid")
        value.update(
            source_pod_uid=source_uid,
            source_pid=holder.get("pid"),
            source_container_id=holder.get("container_id"),
        )
        local_backend = add_endpoint_evidence(value, entry, service_port, protocol)
        row = record.row(
            ITEM,
            "backend",
            json.dumps(value, sort_keys=True),
            CONNTRACK_SOURCE,
            f"{location}, nf_conn VA {conntrack_address:#x}",
            "partial" if limitation else "observed",
            f"Conntrack match among readable records: {limitation}"
            if limitation
            else None,
        )

        yield (
            row
            if source_uid or not local_backend
            else row._replace(
                pod_uid=local_backend,
                container_id=renderers.NotApplicableValue(),
                host_pid=renderers.NotApplicableValue(),
            )
        )

    # A socket with an unreadable namespace can identify an original tuple
    # of interest. The translation itself comes from the complete nf_conn.
    for key, entries in unresolved_sources.items():
        for entry in entries:
            address = entry["address"]
            if (
                address in ambiguous_translations
                or entry.get("netns_address") is None
                or entry.get("zone") is None
                or not has_destination_translation(entry)
                or unexplained_reply_destination(entry)
            ):
                continue
            ambiguous_translations[address] = SOCKET_NAMESPACE_UNAVAILABLE
            yield translation_row(
                entry, key[1], SOCKET_NAMESPACE_UNAVAILABLE, limitation
            )

    for key, entries in by_original.items():
        _, protocol, _, _, remote, port = key
        matches = ports.get((remote, port, protocol), ())
        if (
            len(matches) != 1
            or host is None
            or any(scoped_sockets(key, inventory, host, host, links))
        ):
            continue
        for entry in entries:
            if (
                entry.get("netns_address") == host
                and entry.get("zone") == 0
                and has_destination_translation(entry)
                and not unexplained_reply_destination(entry)
            ):
                service = matches[0]
                service_port = service_port_for(service["uid"], remote, port, protocol)
                assessed_services.add((service["uid"], service_port, protocol))
                facts = {
                    "service": service,
                    "conntrack_only": True,
                    "source_pod_uid": None,
                }
                local_backend = add_endpoint_evidence(
                    facts, entry, service_port, protocol
                )
                yield translation_row(
                    entry,
                    protocol,
                    "No matching socket owner",
                    limitation,
                    pod_uid=local_backend,
                    **facts,
                )

    unassessed = set()
    for candidate in candidates:
        service = candidate["service"]
        group = (
            service["uid"] if service else candidate["endpoint_slice"]["uid"],
            candidate["service_port"] if service else candidate["backend_port"],
            candidate["protocol"],
        )
        if group in assessed_services or group in unassessed:
            continue
        unassessed.add(group)
        yield candidate_row(
            {
                key: candidate[key]
                for key in (
                    "service",
                    "service_reference",
                    "service_port",
                    "endpoint_slice",
                    "protocol",
                )
            }
            | {"backend_address": None, "backend_port": None},
            "backend",
            status="unknown",
            reason="EndpointSlice candidates without a matching socket and conntrack translation",
        )
