"""Render Pod socket ownership and communication from shared network evidence."""

from collections import defaultdict
from typing import NamedTuple, Optional

from volatility3.plugins.linux.volatility_k8s import output
from volatility3.plugins.linux.volatility_k8s.analysis import (
    network,
    services,
    topology,
    workloads,
)

MISSING = "NOT RECOVERED"


class Destination(NamedTuple):
    kind: str
    name: str
    uid: Optional[str]
    basis: str


def endpoint(sock, side):
    address, port = sock.get(side + "_address"), sock.get(side + "_port")
    if address is None and port is None:
        return MISSING
    if address is None:
        address = "?"
    elif ":" in address:
        address = f"[{address}]"
    return f"{output.printable(address)}:{port if port is not None else '?'}"


def table(header, rows):
    return output.text_table(header, rows) if rows else [MISSING]


def field(name, value):
    return f"{name:<21}: {value}"


def pod_label(pods, uid):
    name, namespace = pods.get(uid, ("-", "-"))
    return f"{name} ({namespace})" if name != "-" else uid


def socket_status(sock):
    if sock.get("issues"):
        return "PARTIAL" if sock.get("socket_address") else "UNREADABLE"
    return "OBSERVED"


def addresses_by_pod(pods, metadata, net, namespaces):
    by_ip, display = defaultdict(set), {}
    for uid in pods:
        known = namespaces.get(uid, set())
        ips, basis = topology.pod_addresses(
            uid, metadata, (), known, net, active_only=True
        )
        display[uid] = ips, basis
        if basis != "Pod status":
            continue
        declaration = network.declared_host_network(uid, metadata)
        # Only use PodStatus to identify a remote Pod when it is not known
        # to share a host address and its dedicated namespace is corroborated
        # by metadata or by the in-dump kernel topology.
        dedicated = (
            net.host_netns is not None
            and len(known) == 1
            and net.host_netns not in known
        )
        if (
            net.host_netns in known
            or (declaration and declaration[1])
            or not (dedicated or declaration)
        ):
            continue
        for address in ips:
            by_ip[network.canonical_address(address)].add(uid)
    return by_ip, display


def peer_holders(sock, inventory):
    peer = sock.get("peer")
    if peer:
        return inventory.holders.get(("sock", peer["sock_address"]), ())
    return ()


def destination(
    uid,
    sock,
    peers,
    net,
    assigned,
    pod_ips,
    services_by_port,
    service_ips,
    pods,
    namespaces,
):
    target = network.remote_endpoint(sock)
    if (
        not target
        or not sock.get("sock_address")
        or not sock.get("state")
        or sock.get("state") == "CLOSE"
        or "sock_backlink" in sock.get("issues", {})
    ):
        return None
    protocol, ip, port = target
    ns = sock.get("netns_address")
    if protocol == "MPTCP":
        protocol = "TCP"
    matches = {
        (s["uid"], s["namespace"], s["name"])
        for s in services_by_port.get((ip, port, protocol), ())
    }

    peer_uids = {p["pod_uid"] for p in peers}
    peer_uid = next(iter(peer_uids)) if len(peer_uids) == 1 else None
    direct = (sock.get("remote_pod") or {}).get("uid")
    recorded = pod_ips.get(ip, ())
    if ip.is_loopback or ip.is_link_local:
        recorded = ()
    observed_namespaces = assigned.get(ip, set())
    if (
        recorded
        and observed_namespaces
        and (
            net.host_netns in observed_namespaces
            or len(observed_namespaces) != 1
            or any(
                not (namespaces.get(candidate, set()) & observed_namespaces)
                for candidate in recorded
            )
        )
    ):
        return Destination(
            "AMBIGUOUS",
            str(ip),
            None,
            "PodStatus IP conflicts with observed interface ownership",
        )
    candidates = {p for p in (peer_uid, direct, *recorded) if p}
    if len(candidates) > 1 or len(matches) > 1 or (matches and candidates):
        return Destination(
            "AMBIGUOUS", str(ip), None, "Conflicting workload or Service evidence"
        )
    if len(peer_uids) > 1:
        return Destination(
            "AMBIGUOUS", str(ip), None, "Peer socket has multiple owners"
        )
    if matches:
        sid, namespace, name = next(iter(matches))
        return Destination(
            "SERVICE",
            f"{topology.value(name)} ({topology.value(namespace)})",
            sid,
            "Service ClusterIP, port and protocol",
        )
    if candidates:
        did = next(iter(candidates))
        basis = (
            "Reciprocal socket tuple"
            if peer_uid
            else (
                "Unique Pod namespace interface address"
                if direct
                else "Observed PodStatus IP"
            )
        )
        kind = "SAME POD" if did == uid else "POD"
        if not (peer_uid or direct):
            kind = "POD CANDIDATE"
        return Destination(kind, pod_label(pods, did), did, basis)
    if ip.is_loopback and ns is not None:
        return Destination(
            "LOCAL NETNS", str(ip), None, "Loopback in the socket network namespace"
        )
    if net.host_netns is not None and assigned.get(ip) == {net.host_netns}:
        return Destination("HOST", str(ip), None, "Unique host interface address")

    try:
        local = network.canonical_address(sock.get("local_address"))
    except ValueError:
        local = None
    if (
        ip.is_global
        and not (ip.is_multicast or ip.is_reserved or ip.is_link_local)
        and ip not in service_ips
        and not assigned.get(ip)
        and local
        and ns is not None
        and ns in assigned.get(local, ())
    ):
        return Destination(
            "EXTERNAL CANDIDATE",
            str(ip),
            None,
            "Public unicast address without a workload or Service match in the dump",
        )
    return Destination(
        "UNRESOLVED", str(ip), None, "No unique destination in the available evidence"
    )


def unix_address(sock, side):
    address = sock.get(side + "_address")
    if address is not None:
        kind = sock.get(side + "_address_kind")
        return output.printable(address) + (" (abstract)" if kind == "abstract" else "")
    issues = sock.get("issues", {})
    if side + "_address" in issues:
        return MISSING
    if side == "remote" and not sock.get("peer_sock_address"):
        return MISSING if "peer_sock_address" in issues else "-"
    return "(unnamed)"


def owner_details(holder, pods, labels):
    uid, cid = holder["pod_uid"], holder["container_id"]
    owner = pod_label(pods, uid) if uid else "Unattributed"
    container = labels.get(uid, {}).get(cid, cid)
    return (
        f"{owner} / {container or '-'}, PID {output.cell(holder['pid'])} FD {holder['fd']}"
        + (f" (Pod UID {uid})" if uid else "")
    )


def details(
    record, holder, sock, target, peers, shared, name, uid, label, pods, labels
):
    unix = sock.get("family") == "AF_UNIX"
    result = [
        field("Source Pod", name),
        field("Source Pod UID", uid),
        field("Source Container", label),
        field("Container ID", holder["container_id"]),
        field("Source PID", output.cell(holder["pid"])),
        field("Source FD", str(holder["fd"])),
        field("Source COMM", output.cell(workloads.comm_row(record).text_value)),
        field("Protocol", "UNIX" if unix else topology.value(sock.get("protocol"))),
        field("Family", topology.value(sock.get("family"))),
        field(
            "Socket Path" if unix else "Local Address",
            unix_address(sock, "local") if unix else endpoint(sock, "local"),
        ),
        field(
            "Peer Path" if unix else "Remote Address",
            unix_address(sock, "remote") if unix else endpoint(sock, "remote"),
        ),
        field("Connection State", topology.value(sock.get("state"))),
        field("Socket NetNS", topology.value(sock.get("netns_inum"))),
        field("Socket Inode", topology.value(holder.get("inode"))),
    ]
    if sock.get("bound_ifindex"):
        result.append(field("Bound Interface Index", str(sock["bound_ifindex"])))
    if target:
        result.extend(
            (
                field(
                    {
                        "POD": "Destination Pod",
                        "POD CANDIDATE": "Candidate Pod",
                        "SAME POD": "Destination Pod",
                        "SERVICE": "Destination Service",
                    }.get(target.kind, "Destination"),
                    target.name,
                ),
                field("Destination Type", target.kind),
                field("Destination IP", topology.value(sock.get("remote_address"))),
                field("Destination Port", topology.value(sock.get("remote_port"))),
                field("Destination Basis", target.basis),
            )
        )
        if target.uid:
            result.append(
                field(
                    "Service UID"
                    if target.kind == "SERVICE"
                    else "Destination Pod UID",
                    target.uid,
                )
            )
    for peer in peers:
        result.append(field("Peer Process", owner_details(peer, pods, labels)))
    for same in shared:
        if same != holder:
            result.append(
                field("Shared Socket Holder", owner_details(same, pods, labels))
            )
    if sock.get("issues"):
        result.append(
            field(
                "Socket Evidence",
                socket_status(sock) + " (" + ", ".join(sorted(sock["issues"])) + ")",
            )
        )
    return result


def render(uid, name, ns, ips, observations, inventory, diagnostics, pods, labels):
    connections, listeners, relations, detail, unix = [], [], set(), [], []
    for record, identity, holder, sock, target, peers in sorted(
        observations,
        key=lambda r: (
            r[2]["container_id"],
            r[2]["pid"] if r[2]["pid"] is not None else -1,
            r[2]["fd"],
            r[2]["task_address"],
        ),
    ):
        label = labels[uid].get(holder["container_id"], holder["container_id"])
        pid, fd = output.cell(holder["pid"]), str(holder["fd"])
        prefix = label, pid, fd
        state = topology.value(sock.get("state"))
        shared = inventory.holders[identity]
        detail.extend(
            (
                *details(
                    record,
                    holder,
                    sock,
                    target,
                    peers,
                    shared,
                    name,
                    uid,
                    label,
                    pods,
                    labels,
                ),
                "",
            )
        )
        if sock.get("family") == "AF_UNIX":
            unix.append(
                (
                    *prefix,
                    unix_address(sock, "local"),
                    unix_address(sock, "remote"),
                    state,
                    ", ".join(owner_details(p, pods, labels) for p in peers) or "-",
                )
            )
            continue
        protocol = topology.value(sock.get("protocol"))
        local = endpoint(sock, "local")
        if sock.get("state") == "LISTEN" and protocol in ("TCP", "MPTCP"):
            listeners.append(
                (
                    *prefix,
                    output.cell(workloads.comm_row(record).text_value),
                    protocol,
                    local,
                )
            )
        else:
            connections.append(
                (
                    *prefix,
                    protocol,
                    local,
                    endpoint(sock, "remote"),
                    state,
                    socket_status(sock),
                )
            )
        if target:
            relations.add(
                (name, target.name, target.kind, str(sock["remote_port"]), protocol)
            )

    lines = [
        f"POD: {name} ({ns})",
        f"Pod UID: {uid}",
        f"Pod IP: {topology.joined(ips)}",
    ]
    sections = (
        (
            "NETWORK CONNECTIONS",
            (
                "CONTAINER",
                "PID",
                "FD",
                "PROTO",
                "LOCAL ADDRESS",
                "REMOTE ADDRESS",
                "STATE",
                "EVIDENCE",
            ),
            connections,
        ),
        (
            "LISTENING SOCKETS",
            ("CONTAINER", "PID", "FD", "COMM", "PROTO", "LOCAL ADDRESS"),
            listeners,
        ),
        (
            "COMMUNICATION RELATION",
            ("SOURCE POD", "DESTINATION", "DESTINATION TYPE", "PORT", "PROTO"),
            sorted(relations),
        ),
    )
    for title, header, rows in sections:
        lines.extend(("", f"[{title}]", *table(header, rows)))
    lines.extend(("", "[CONNECTION DETAILS]", *(detail or [MISSING])))
    lines.extend(sorted(diagnostics))
    lines.extend(
        (
            "",
            "[UNIX DOMAIN SOCKETS]",
            *table(
                (
                    "CONTAINER",
                    "PID",
                    "FD",
                    "SOCKET PATH",
                    "PEER PATH",
                    "STATE",
                    "PEER PROCESS",
                ),
                unix,
            ),
        )
    )
    return "\n".join(lines).rstrip()


def reports(context, module, index, files, metadata, pod):
    pods = {
        item.pod_uid: (output.cell(name.text_value), output.cell(ns.text_value))
        for _, item, (name, ns) in metadata.pod_identities(index)
    }
    if pod is not None and pod not in pods:
        return
    net = network.collect_topology(context, module, index)
    assigned = network.namespace_addresses(net)
    inventory = network.collect_sockets(context, module, index, files)
    ports = services.port_index(metadata)
    network.enrich_sockets(index, net, metadata, inventory, assigned, ports)
    service_ips = {
        network.canonical_address(str(address))
        for svc in metadata.services
        for address in services.addresses(svc)
    }
    namespaces, containers, diagnostics = (
        defaultdict(set),
        defaultdict(set),
        defaultdict(set),
    )
    for uid, ns in network.pod_netns(index, net):
        namespaces[uid].add(ns)
    for address, record in index.items():
        owner = record.owner
        if owner.status == "workload":
            containers[owner.uid].add(owner.cid)
            pid = output.cell(record.pid)
            if files[address].error:
                diagnostics[owner.uid].add(f"Incomplete FD table for PID {pid}")
            for descriptor in files[address].entries:
                if getattr(descriptor, "error", None):
                    diagnostics[owner.uid].add(
                        f"FD type not recovered for PID {pid} FD {descriptor.number}"
                    )
    labels = {
        uid: workloads.container_labels(metadata, uid, containers[uid]) for uid in pods
    }
    pod_ips, display = addresses_by_pod(pods, metadata, net, namespaces)

    grouped = defaultdict(list)
    for record, identity, holder, sock in inventory.observations:
        uid = holder["pod_uid"]
        if uid is None or (pod is not None and uid != pod):
            continue
        peers = peer_holders(sock, inventory)
        target = destination(
            uid,
            sock,
            peers,
            net,
            assigned,
            pod_ips,
            ports,
            service_ips,
            pods,
            namespaces,
        )
        grouped[uid].append((record, identity, holder, sock, target, peers))
    for uid, (name, ns) in pods.items():
        if pod is None or uid == pod:
            yield render(
                uid,
                name,
                ns,
                display[uid][0],
                grouped[uid],
                inventory,
                diagnostics[uid],
                pods,
                labels,
            )
