"""Attach namespace and socket evidence to cgroup-confirmed workloads."""

import ipaddress
import json
import stat
from collections import defaultdict
from typing import NamedTuple

from volatility3.framework import renderers
from volatility3.plugins.linux.volatility_k8s import kernel
from volatility3.plugins.linux.volatility_k8s.analysis import dns, services, workloads
from volatility3.plugins.linux.volatility_k8s.kernel import (
    conntrack,
    dataplane,
    networking,
    sockets,
)

TOPOLOGY = "pod_network_topology"
SOCKETS = "socket_connections"
ITEMS = frozenset({TOPOLOGY, SOCKETS, dns.ITEM, services.ITEM})
TASK_NETNS = "task.nsproxy.net_ns"
DEVICE_LIST = "net.dev_base_head"
SOCKET_CHAIN = "file.private_data -> socket.sk"


def sandbox_tasks(metadata, uid, tasks):
    """Bind runtime sandbox IDs to current task holders, including a missing pause."""
    sources, holders = {}, defaultdict(list)
    for cid, addresses in sorted(tasks.items()):
        entry = metadata.attempts.get((uid, cid))
        if not entry or entry[0][:2] != (uid, cid):
            continue
        sid = entry[0][2]
        if not sid:
            continue
        holders[sid].extend(addresses)
        if sid not in sources or cid == sid:
            sources[sid] = entry[1:]
    anchors = dict(tasks)
    anchors.update(
        {
            sid: sorted(set(tasks.get(sid, addresses)))
            for sid, addresses in holders.items()
        }
    )
    return sources, anchors


def topology_evidence(uid, field, value, source, location, **kwargs):
    return workloads.evidence(
        uid if uid is not None else renderers.NotApplicableValue(),
        field,
        json.dumps(value, sort_keys=True) if isinstance(value, dict) else value,
        source,
        location,
        item=TOPOLOGY,
        **kwargs,
    )


def pod_netns(index, topology):
    for address, record in index.items():
        ns = topology.task_netns.get(address)
        if record.owner.status == "workload" and ns is not None:
            yield record.owner.uid, ns


def declared_host_network(uid, metadata):
    values = []
    for obj in metadata.observations.get(uid, ()):
        if obj.get("_historical"):
            continue
        flag = obj.get("spec", {}).get("hostNetwork", obj.get("_host_network"))
        if type(flag) is bool:
            values.append((obj, flag))
    latest = workloads.latest_matches(values)
    if len({flag for _, flag in latest}) == 1:
        return latest[0]


def readable_netns(topology, address):
    ns = topology.task_netns.get(address)
    return ns if topology.namespaces.get(ns, {}).get("netns_inum") else None


def task_netns_location(record, topology, address):
    location = record.location
    ns = topology.task_netns.get(address)
    if ns is not None:
        location += f", struct net VA {ns:#x}"
    if topology.host_netns is not None:
        location += f", host VA {topology.host_netns:#x}"
    return location


def pod_host_sharing(uid, sandboxes, containers, index, topology):
    runtime_source = "runtime identity + cgroup"
    location = renderers.NotApplicableValue()
    ns = None
    if not sandboxes:
        reason = "No confirmed sandbox ID linked to a current task"
    elif len(sandboxes) > 1:
        reason = "Conflicting sandbox IDs linked to current tasks"
        location = "; ".join(loc for _, loc in sandboxes.values())
    else:
        sid, (runtime_source, runtime_location) = next(iter(sandboxes.items()))
        addresses = containers[sid]
        namespaces = {readable_netns(topology, address) for address in addresses}
        location = f"{runtime_location}; " + "; ".join(
            task_netns_location(index[address], topology, address)
            for address in addresses
        )
        if len(namespaces - {None}) > 1:
            reason = "Conflicting sandbox task network namespaces"
        elif None in namespaces:
            reason = "Sandbox task network namespace unavailable"
        elif topology.host_netns is None:
            reason = "Host network namespace unavailable"
        else:
            ns = next(iter(namespaces))
            reason = None
    host_source = topology.host_netns_source or "host network namespace"
    return topology_evidence(
        uid,
        "shares_host_netns",
        int(ns == topology.host_netns) if reason is None else None,
        f"{TASK_NETNS} + {runtime_source} + {host_source}",
        location,
        status="observed" if reason is None else "unknown",
        reason=reason,
    )


def topology_rows(index, topology, metadata):
    tasks_by_pod = defaultdict(lambda: defaultdict(list))
    witnesses = defaultdict(dict)
    devices = {
        device["device_address"]: device
        for namespace in topology.namespaces.values()
        for device in namespace["interfaces"]
        if device.get("device_address") is not None
    }
    for address, record in index.items():
        if record.owner.status == "workload":
            uid, cid = record.owner.uid, record.owner.cid
            tasks_by_pod[uid][cid].append(address)
            ns = topology.task_netns.get(address)
            if ns is not None:
                witnesses[ns].setdefault(uid, record)
    na = renderers.NotApplicableValue()
    for field, message in sorted(topology.issues.items()):
        yield topology_evidence(
            None,
            "namespace_collection",
            None,
            field,
            na,
            status="partial",
            reason=message,
        )

    for uid, containers in sorted(tasks_by_pod.items()):
        declaration = declared_host_network(uid, metadata)
        if declaration:
            pod, flag = declaration
            yield topology_evidence(
                uid,
                "host_network_declared",
                int(flag),
                pod["_source"],
                pod["_location"] + ", PodSpec.hostNetwork",
            )
        else:
            yield topology_evidence(
                uid,
                "host_network_declared",
                None,
                "PodSpec.hostNetwork",
                na,
                status="unknown",
                reason="No unambiguous Pod spec declaration",
            )

        # Stage 5 already corroborates these runtime IDs with current cgroups.
        # Use the sandbox task when resident, otherwise its current workload holders.
        sandboxes, anchors = sandbox_tasks(metadata, uid, containers)
        for sid, (source, location) in sorted(sandboxes.items()):
            for address in anchors[sid]:
                ns = topology.task_netns.get(address)
                record = index[address]
                observation = topology.namespaces.get(ns, {})
                yield topology_evidence(
                    uid,
                    "sandbox",
                    {
                        "sandbox_id": sid,
                        "task_address": address,
                        "netns_address": ns,
                        "netns_inum": observation.get("netns_inum"),
                    },
                    f"{source} + {TASK_NETNS}",
                    f"{location}; {record.location}",
                    cid=record.owner.cid,
                    pid=record.pid,
                    status="observed" if ns is not None else "partial",
                    reason=None
                    if ns is not None
                    else "Sandbox task network namespace unavailable",
                )
        if not sandboxes:
            yield topology_evidence(
                uid,
                "sandbox",
                None,
                "runtime identity + cgroup",
                na,
                status="unknown",
                reason="No confirmed sandbox ID linked to a current task",
            )

        yield pod_host_sharing(uid, sandboxes, anchors, index, topology)
        host_source = topology.host_netns_source or "host network namespace"
        for addresses in containers.values():
            for address in addresses:
                record = index[address]
                ns = readable_netns(topology, address)
                reason = None
                if ns is None:
                    reason = "Task network namespace unavailable"
                elif topology.host_netns is None:
                    reason = "Host network namespace unavailable"
                yield record.row(
                    TOPOLOGY,
                    "task_shares_host_netns",
                    int(ns == topology.host_netns) if reason is None else None,
                    f"{TASK_NETNS} + {host_source}",
                    task_netns_location(record, topology, address),
                    "observed" if reason is None else "unknown",
                    reason,
                )

        if not any(
            address in topology.task_netns
            for values in containers.values()
            for address in values
        ):
            yield topology_evidence(
                uid,
                "namespace",
                None,
                TASK_NETNS,
                na,
                status="unreadable",
                reason="No network namespace read from this Pod's tasks",
            )

    for ns, details in sorted(topology.namespaces.items()):
        uids = sorted(witnesses[ns])
        if not uids or ns == topology.host_netns:
            uids.insert(0, None)
        location = f"struct net VA {ns:#x}"
        for uid in uids:
            inum = details.get("netns_inum")
            witness = witnesses[ns].get(uid)
            yield topology_evidence(
                uid,
                "namespace",
                {"netns_address": ns, "netns_inum": inum},
                TASK_NETNS if uid else "kernel network namespaces",
                f"{location}; {witness.location}" if witness else location,
                cid=witness.owner.cid if witness else None,
                pid=witness.pid if witness else None,
                status="observed" if inum is not None else "partial",
            )
            for device in details["interfaces"]:
                value = {**device, "netns_address": ns, "netns_inum": inum}
                peer = devices.get(device.get("peer_device_address"))
                if peer is not None:
                    peer_ns = topology.namespaces.get(
                        device.get("peer_netns_address"), {}
                    )
                    value.update(
                        peer_name=peer.get("name"),
                        peer_ifindex=peer.get("ifindex"),
                        peer_netns_inum=peer_ns.get("netns_inum"),
                    )
                if device.get("upper_devices"):
                    value["upper_devices"] = [
                        edge
                        | {
                            "netns_inum": topology.namespaces.get(
                                edge.get("netns_address"), {}
                            ).get("netns_inum")
                        }
                        for edge in device["upper_devices"]
                    ]
                address = device.get("device_address")
                device_location = (
                    f"{location}, net_device VA {address:#x}" if address else location
                )
                yield topology_evidence(
                    uid,
                    "interface",
                    value,
                    DEVICE_LIST,
                    device_location,
                    status="partial"
                    if device.get("issues")
                    or device.get("peer_status") in ("unknown", "unreadable")
                    else "observed",
                )
            if details.get("issues"):
                yield topology_evidence(
                    uid,
                    "interface_list",
                    None,
                    DEVICE_LIST,
                    location,
                    status="partial",
                    reason="; ".join(
                        f"{field}: {message}"
                        for field, message in sorted(details["issues"].items())
                    ),
                )


def canonical_address(value):
    address = ipaddress.ip_address(value)
    return getattr(address, "ipv4_mapped", None) or address


def remote_endpoint(socket):
    if socket.get("family") not in ("AF_INET", "AF_INET6"):
        return None
    if socket.get("state") in ("LISTEN", "UNCONNECTED"):
        return None
    protocol = socket.get("protocol")
    port = socket.get("remote_port")
    if protocol not in ("TCP", "UDP", "MPTCP") or not port:
        return None
    try:
        address = canonical_address(socket.get("remote_address"))
    except ValueError:
        return None
    if not address.is_unspecified:
        return protocol, address, port


def endpoint_tuple(socket):
    target = remote_endpoint(socket)
    port = socket.get("local_port")
    if not target or not port:
        return None
    protocol, remote, remote_port = target
    try:
        local = canonical_address(socket.get("local_address"))
    except ValueError:
        return None
    if not local.is_unspecified and local.version == remote.version:
        return local.version, protocol, local, port, remote, remote_port


def namespace_addresses(topology):
    assigned = defaultdict(set)
    if {"net_namespace_list", "kernel topology"} & topology.issues.keys():
        return assigned
    uncertain = set()
    for ns, info in topology.namespaces.items():
        devices = info["interfaces"]
        errors = {field for dev in devices for field in dev.get("issues", {})}
        uncertain_ns = bool(info.get("issues")) or "nd_net" in errors
        for device in devices:
            for raw in device.get("addresses", ()):
                try:
                    ip = canonical_address(raw)
                except ValueError:
                    continue
                if (
                    uncertain_ns
                    or ("ip_ptr" if ip.version == 4 else "ip6_ptr") in errors
                ):
                    uncertain.add(ip)
                else:
                    assigned[ip].add(ns)
    # A second, partially read copy cannot establish unique ownership in the
    # healthy namespace. Suppress that address only.
    for ip in uncertain:
        assigned.pop(ip, None)
    return assigned


def reverse_peer(socket, endpoint, tuples, assigned):
    family, protocol, local, sport, remote, dport = endpoint
    local_ns = socket.get("netns_address")
    if local_ns is None:
        return None
    requires_link = local.is_link_local or remote.is_link_local
    local_ifindex = socket.get("bound_ifindex") or 0
    if requires_link and local_ifindex <= 0:
        return None
    candidates = set()
    for peer, remote_ns, remote_ifindex in tuples.get(
        (family, protocol, remote, dport, local, sport), ()
    ):
        if peer == socket.get("sock_address") or remote_ns is None:
            continue
        # A link-local zone is identified by its interface context (RFC 4007).
        # Equal namespace IDs alone cannot prove a shared link.
        if requires_link and (remote_ns != local_ns or remote_ifindex != local_ifindex):
            continue
        # Across namespaces the observed interface addresses must support both
        # sides of the tuple. Scoped addresses cannot prove a cross-netns match.
        if remote_ns == local_ns or (
            not (local.is_loopback or remote.is_loopback)
            and assigned[local] == {local_ns}
            and assigned[remote] == {remote_ns}
        ):
            candidates.add(peer)
    if len(candidates) == 1:
        return next(iter(candidates))


class SocketInventory(NamedTuple):
    decoded: dict
    observations: list
    holders: dict
    tuples: dict
    sockets_by_address: dict


def collect_sockets(context, module, index, files):
    mask = context.layers[module.layer_name].address_mask
    decoded, observations, holders = {}, [], defaultdict(list)
    tuples, sockets_by_address = defaultdict(set), {}
    # rrudrok's scan_network groups on struct sock. Preserve the actual task
    # and FD pairs too, so dup() and shared file tables keep every holder.
    for address, record in index.items():
        for descriptor in files[address].entries:
            if not stat.S_ISSOCK(descriptor.mode):
                continue
            file_address = int(descriptor.file) & mask
            if file_address not in decoded:
                try:
                    decoded[file_address] = sockets.read_socket(
                        context, module, descriptor
                    )
                except kernel.READ_ERRORS as exc:
                    decoded[file_address] = {
                        "issues": {"socket": kernel.failure_reason(exc)}
                    }
            socket = decoded[file_address]
            sock_address = socket.get("sock_address")
            if sock_address and "sock_backlink" not in socket.get("issues", {}):
                identity = "sock", sock_address
                sockets_by_address[sock_address] = socket
                endpoint = endpoint_tuple(socket)
                if endpoint:
                    tuples[endpoint].add(
                        (
                            sock_address,
                            socket.get("netns_address"),
                            socket.get("bound_ifindex"),
                        )
                    )
            elif socket.get("socket_address"):
                identity = "socket", socket["socket_address"]
            else:
                identity = "file", file_address
            owner = record.owner
            try:
                inode = int(descriptor.inode.i_ino)
            except kernel.READ_ERRORS:
                inode = None
            holder = {
                "task_address": address & mask,
                "pid": record.pid if isinstance(record.pid, int) else None,
                "fd": descriptor.number,
                "file_address": file_address,
                "inode": inode,
                "pod_uid": owner.uid if owner.status == "workload" else None,
                "container_id": owner.cid if owner.status == "workload" else None,
            }
            holders[identity].append(holder)
            observations.append((record, identity, holder, socket))
    return SocketInventory(decoded, observations, holders, tuples, sockets_by_address)


def enrich_sockets(index, topology, metadata, inventory, assigned, service_ports=None):
    decoded, _, holders, tuples, sockets_by_address = inventory
    owners = defaultdict(set)
    for uid, ns in pod_netns(index, topology):
        owners[ns].add(uid)
    if service_ports is None:
        service_ports, _ = frontends(metadata, topology, assigned)
    # Resolve each decoded socket once. FD rows reuse these facts while
    # carrying the specific owning task and descriptor.
    for socket in decoded.values():
        if "sock_backlink" in socket.get("issues", {}):
            continue
        endpoint = endpoint_tuple(socket)
        peer = None
        basis = None
        if endpoint:
            peer = reverse_peer(socket, endpoint, tuples, assigned)
            basis = (
                "reverse socket tuple and identical bound interface"
                if endpoint[2].is_link_local or endpoint[4].is_link_local
                else "reverse socket tuple"
            )
            if peer:
                opposite = sockets_by_address[peer]
                reverse = endpoint_tuple(opposite)
                if not reverse or reverse_peer(
                    opposite, reverse, tuples, assigned
                ) != socket.get("sock_address"):
                    peer = None
        elif socket.get("peer_sock_address") in sockets_by_address:
            candidate = socket["peer_sock_address"]
            opposite = sockets_by_address[candidate]
            if opposite.get("family") == "AF_UNIX" and opposite.get(
                "peer_sock_address"
            ) == socket.get("sock_address"):
                peer = candidate
                basis = "reciprocal UNIX socket peer pointer"
        if peer:
            socket["peer"] = {
                "sock_address": peer,
                "basis": basis,
                "pod_uids": sorted(
                    {p["pod_uid"] for p in holders["sock", peer] if p["pod_uid"]}
                ),
            }

        target = remote_endpoint(socket)
        if target:
            protocol, remote, dport = target
            candidates = assigned[remote]
            if len(candidates) == 1 and not remote.is_link_local:
                ns = next(iter(candidates))
                if (
                    topology.host_netns is not None
                    and ns != topology.host_netns
                    and len(owners[ns]) == 1
                    and (ns == socket.get("netns_address") or not remote.is_loopback)
                ):
                    socket["remote_pod"] = {
                        "uid": next(iter(owners[ns])),
                        "netns_address": ns,
                        "basis": "unique observed interface address in a Pod network namespace",
                    }
            # MPTCP uses TCP on the wire. Keep its kernel protocol in the row.
            service_proto = "TCP" if protocol == "MPTCP" else protocol
            matching = service_ports.get((remote, dport, service_proto), ())
            if len(matching) == 1:
                socket["remote_service"] = {
                    **matching[0],
                    "basis": "unique Service frontend address, protocol and port",
                }


def socket_rows(
    context, module, index, files, topology, metadata, inventory=None, assigned=None
):
    if inventory is None:
        inventory = collect_sockets(context, module, index, files)
    if assigned is None:
        assigned = namespace_addresses(topology)
    enrich_sockets(index, topology, metadata, inventory, assigned)

    _, observations, holders, _, _ = inventory
    for record, identity, holder, socket in observations:
        value = {**socket, **holder, "holders": holders[identity]}
        if peer := socket.get("peer"):
            value["peer"] = {**peer, "holders": holders["sock", peer["sock_address"]]}
        issues = socket.get("issues") or {}
        status = "observed"
        if issues:
            status = (
                "partial"
                if socket.get("socket_address") or socket.get("sock_address")
                else "unreadable"
            )
        yield record.row(
            SOCKETS,
            "socket",
            json.dumps(value, sort_keys=True),
            SOCKET_CHAIN,
            f"{record.location}, FD {holder['fd']}, file VA {holder['file_address']:#x}",
            status=status,
            reason="; ".join(
                f"{field}: {why}" for field, why in sorted(issues.items())
            ),
        )


def collect_topology(context, module, index):
    try:
        return networking.collect(context, module, index)
    except kernel.READ_ERRORS as exc:
        return networking.Topology(
            issues={"kernel topology": kernel.failure_reason(exc)}
        )


NODEPORT_TYPES = {"NodePort", "LoadBalancer"}


def valid_ip(value):
    try:
        ip = canonical_address(value)
    except ValueError:
        return None
    if not (ip.is_unspecified or ip.is_multicast or ip.is_link_local):
        return ip


def host_interface(device):
    name = device.get("name")
    return (
        bool(name)
        and name != "lo"
        and not name.startswith(
            (
                "cni",
                "flannel",
                "cali",
                "cilium",
                "docker",
                "veth",
                "kube-ipvs",
                "virbr",
                "br-",
                "dummy",
                "tunl",
                "vxlan",
            )
        )
        and device.get("kind")
        not in {"veth", "bridge", "dummy", "vxlan", "ipip", "geneve", "tun"}
    )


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
        for dev in net.namespaces.get(net.host_netns, {}).get("interfaces", ())
        if host_interface(dev)
        for raw in dev.get("addresses", ())
        if (ip := valid_ip(raw))
        and not ip.is_loopback
        and assigned.get(ip) == {net.host_netns}
    }
    for resource in metadata.services:
        value = services.identity(resource)
        spec = resource.get("spec", {})
        families = set(spec.get("ipFamilies", ())) or {
            f"IPv{ip.version}" for ip in services.addresses(resource)
        }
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
                addresses.extend(
                    (ip, port["nodePort"], "NodePort")
                    for ip in host_ips
                    if f"IPv{ip.version}" in families
                )
            for ip, candidate_port, exposure in addresses:
                key = ip, candidate_port, proto
                if value not in index[key]:
                    index[key].append(value)
                sources.setdefault((*key, value["uid"]), exposure)
    return index, sources


def collect_service_connections(context, module, topology, ports):
    rules, issues = dataplane.collect(context, module, topology.host_netns, ports)
    try:
        entries, limitation = conntrack.collect(context, module)
    except kernel.READ_ERRORS as exc:
        entries, limitation = [], kernel.failure_reason(exc)
    limitation = "; ".join(dict.fromkeys(s for s in (limitation, *issues) if s)) or None
    destinations = {(r.frontend, r.destination) for r in rules if r.destination}
    for entry in entries:
        original = services.tuple_key(entry, "original")
        reply = services.tuple_key(entry, "reply")
        if (
            original
            and reply
            and entry.get("netns_address") == topology.host_netns
            and entry.get("zone") == 0
            and topology.host_netns is not None
        ):
            frontend = original[4], original[5], original[1]
            destination = str(reply[2]), reply[3]
            if (frontend, destination) in destinations:
                entry["ipvs_destination"] = True
    return entries, limitation, rules


def rows(
    context,
    module,
    index,
    files,
    metadata,
    items=None,
    *,
    dns_components=None,
    dns_reporter=None,
    catalog=None,
):
    items = ITEMS if items is None else ITEMS.intersection(items)
    needs_addresses = SOCKETS in items or services.ITEM in items
    if TOPOLOGY in items or needs_addresses:
        topology = collect_topology(context, module, index)
        if TOPOLOGY in items:
            yield from topology_rows(index, topology, metadata)

    if not (needs_addresses or dns.ITEM in items):
        return
    inventory = collect_sockets(context, module, index, files)
    if needs_addresses:
        assigned = namespace_addresses(topology)
    if SOCKETS in items:
        yield from socket_rows(
            context, module, index, files, topology, metadata, inventory, assigned
        )
    if dns.ITEM in items and dns_reporter is not None:
        yield from dns_reporter(context, index, metadata, inventory, catalog)
    elif dns.ITEM in items:
        if dns_components:
            yield from dns_components(context, index, metadata, inventory)
        yield from dns.rows(context, index, metadata, dns.listener_tasks(inventory))
    if services.ITEM in items:
        ports, exposure = frontends(metadata, topology, assigned)
        tracked, limitation, rules = collect_service_connections(
            context, module, topology, ports
        )
        yield from services.traffic_rows(
            metadata,
            inventory,
            topology,
            tracked,
            limitation,
            assigned=assigned,
            exposure_index=ports,
            exposure=exposure,
            local_pods={
                r.owner.uid for r in index.values() if r.owner.status == "workload"
            },
            rules=rules,
        )
