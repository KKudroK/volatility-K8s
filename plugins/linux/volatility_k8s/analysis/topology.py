"""Render the kernel network graph and corroborated runtime sandbox metadata."""

import ipaddress
from collections import defaultdict

from volatility3.plugins.linux.volatility_k8s import kernel, output
from volatility3.plugins.linux.volatility_k8s.analysis import (
    network,
    volumes,
    workloads,
)
from volatility3.plugins.linux.volatility_k8s.kernel import networking, routes
from volatility3.plugins.linux.volatility_k8s.records import sandbox

MISSING = "NOT RECOVERED"
OPERSTATE = (
    "UNKNOWN",
    "NOTPRESENT",
    "DOWN",
    "LOWERLAYERDOWN",
    "TESTING",
    "DORMANT",
    "UP",
)
ROUTE_TYPES = {
    1: "unicast",
    2: "local",
    3: "broadcast",
    4: "anycast",
    5: "multicast",
    6: "blackhole",
    7: "unreachable",
    8: "prohibit",
    9: "throw",
}


def value(item):
    return output.printable(item) if isinstance(item, (str, int)) else MISSING


def boolean(flag):
    return ("true" if flag else "false") if flag is not None else MISSING


def joined(items):
    return ", ".join(output.printable(v) for v in items) if items else MISSING


def unanimous(items):
    items = sorted({item for item in items if isinstance(item, str) and item})
    return joined(items) + (" (conflicting values)" if len(items) > 1 else "")


def field(label, data):
    return f"{label:<20}: {data}"


def ns_label(topology, address):
    return value(topology.namespaces.get(address, {}).get("netns_inum"))


def device_name(device):
    return value(
        device.get("name")
        or (f"ifindex {device['ifindex']}" if device.get("ifindex") else None)
    )


def host_links(topology, devices, ns, device):
    """Accept only reciprocal veth pointers and the peer's host bridge master."""
    host = topology.host_netns
    if (
        host is None
        or ns == host
        or device.get("kind") != "veth"
        or device.get("peer_status") != "observed"
        or device.get("peer_netns_address") != host
    ):
        return None, []
    peer_address = device.get("peer_device_address")
    peer_ns, peer = devices.get(peer_address, (None, {}))
    if (
        peer_ns != host
        or peer.get("kind") != "veth"
        or peer.get("peer_status") != "observed"
        or peer.get("peer_device_address") != device.get("device_address")
        or peer.get("peer_netns_address") != ns
    ):
        return None, []
    bridges = {}
    for edge in peer.get("upper_devices", ()):
        address = edge.get("device_address")
        net, bridge = devices.get(address, (None, {}))
        if (
            net == host
            and edge.get("netns_address", net) == host
            and edge.get("master") is True
            and bridge.get("kind") == "bridge"
        ):
            bridges[address] = bridge
    return peer, list(bridges.values())


def pod_addresses(
    uid,
    metadata,
    runtime_ips,
    namespaces,
    topology,
    *,
    active_only=False,
    route_data=None,
):
    observed = [
        obj
        for obj in metadata.observations.get(uid, ())
        if not obj.get("_historical") and obj.get("status")
    ]
    latest = workloads.latest_matches([(o, None) for o in observed])
    if active_only and any(
        obj["status"].get("phase") in ("Succeeded", "Failed") for obj, _ in latest
    ):
        latest = ()
    pod_ips = []
    for obj, _ in latest:
        status = obj["status"]
        pod_ips.extend(
            sandbox.addresses(
                (
                    status.get("podIP"),
                    *(
                        entry.get("ip")
                        for entry in (status.get("podIPs") or ())
                        if isinstance(entry, dict)
                    ),
                )
            )
        )
    primary = tuple(dict.fromkeys(pod_ips)) or tuple(runtime_ips)
    source = "Pod status" if pod_ips else "Runtime" if runtime_ips else None
    if len(namespaces) != 1 or topology.host_netns is None:
        return primary, source
    ns = next(iter(namespaces))
    host = ns == topology.host_netns
    info = topology.namespaces.get(ns, {})
    if info.get("issues"):
        return primary, source
    defaults = defaultdict(set)
    for route in (route_data or {}).get(ns, ((), ()))[0]:
        if (
            route.kind == 1
            and not route.source
            and route.table == 254
            and route.destination in ("0.0.0.0/0", "::/0")
        ):
            defaults[4 if route.destination == "0.0.0.0/0" else 6].add(
                (route.device, route.ifindex)
            )
    candidates = defaultdict(set)
    errors = set()
    for dev in info.get("interfaces", ()):
        if host and not network.host_interface(dev):
            continue
        errors.update(dev.get("issues", {}))
        for raw in dev.get("addresses", ()):
            ip = network.valid_ip(raw)
            if not ip or ip.is_loopback:
                continue
            # QEMU also assigns a deprecated site-local IPv6 address on the
            # M0002 host NIC. It does not establish a primary node address.
            if host and ip.version == 6 and ip.is_site_local:
                continue
            if (
                host
                and defaults[ip.version]
                and not any(
                    (addr is None or addr == dev.get("device_address"))
                    and (idx is None or idx == dev.get("ifindex"))
                    and (addr is not None or idx is not None)
                    for addr, idx in defaults[ip.version]
                )
            ):
                continue
            candidates[ip.version].add(str(ip))
    present = {ipaddress.ip_address(ip).version for ip in primary}
    extra = tuple(
        next(iter(ips))
        for family, ips in sorted(candidates.items())
        if family not in present
        and len(ips) == 1
        and "nd_net" not in errors
        and ("ip_ptr" if family == 4 else "ip6_ptr") not in errors
    )
    if not extra:
        return primary, source
    basis = "Host network namespace primary interface" if host else "Kernel interface"
    return primary + extra, f"{source} + {basis}" if source else basis


def route_device(devices, ns, entry):
    device_ns, device = devices.get(entry.device, (None, {}))
    if device_ns == ns and (
        entry.ifindex is None or device.get("ifindex") == entry.ifindex
    ):
        return device
    return None


def sandbox_lines(
    metadata, uid, sandboxes, tasks, topology, route_data, devices, task_namespaces
):
    declaration = network.declared_host_network(uid, metadata)
    if not sandboxes:
        ips, basis = pod_addresses(
            uid, metadata, (), task_namespaces, topology, route_data=route_data
        )
        yield field("Runtime", MISSING)
        yield field("Sandbox ID", MISSING)
        yield field("Sandbox State", MISSING)
        yield field("Pod IP", joined(ips))
        if basis:
            yield field("Pod IP Source", basis)
        yield field(
            "Network NS (tasks)",
            joined([ns_label(topology, ns) for ns in sorted(task_namespaces)]),
        )
        yield field("Host Network", boolean(declaration[1] if declaration else None))
        yield field("Shares Host NetNS", MISSING)
        yield field("CNI", MISSING)
        return
    for sid, entry in sorted(sandboxes.items()):
        namespaces = {topology.task_netns.get(addr) for addr in tasks[sid]}
        known = namespaces - {None}
        facts = metadata.sandboxes.get((uid, sid), ())
        runtime = [f.get("runtime") for f in facts]
        if "containerd" in entry[0] or "/containerd/" in entry[1]:
            runtime.append("containerd")
        if "CRI-O" in entry[0]:
            runtime.append("CRI-O")
        runtime_ips = tuple(sorted({ip for f in facts for ip in f.get("ips", ())}))
        ips, basis = pod_addresses(
            uid, metadata, runtime_ips, namespaces, topology, route_data=route_data
        )
        assigned = {
            ip
            for ns in known
            for device in topology.namespaces.get(ns, {}).get("interfaces", ())
            for ip in device.get("addresses", ())
        }
        readable = {network.readable_netns(topology, addr) for addr in tasks[sid]}
        shares_host = (
            next(iter(readable)) == topology.host_netns
            if len(readable) == 1
            and None not in readable
            and topology.host_netns is not None
            else None
        )
        gateway = sorted(
            {
                f"{route.gateway} via {device_name(dev)} (table {route.table})"
                for ns in known
                for route in route_data.get(ns, ((), ()))[0]
                if route.kind == 1
                and route.gateway
                and not route.source
                and route.destination in ("0.0.0.0/0", "::/0")
                and (dev := route_device(devices, ns, route))
            }
        )
        yield field("Runtime", unanimous(runtime))
        yield field("Sandbox ID", sid)
        yield field("Sandbox State", unanimous([f.get("state") for f in facts]))
        yield field("Pod IP", joined(ips))
        if basis:
            yield field("Pod IP Source", basis)
        yield field("Runtime IPs", joined(runtime_ips))
        if runtime_ips:
            yield field(
                "Runtime IPs in NetNS", joined(sorted(set(runtime_ips) & assigned))
            )
        yield field(
            "Network NS", joined([ns_label(topology, addr) for addr in sorted(known)])
        )
        yield field("Host Network", boolean(declaration[1] if declaration else None))
        yield field("Shares Host NetNS", boolean(shares_host))
        attachments = {
            (f["cni_network"], f["cni_interface"], tuple(f.get("cni", ())))
            for f in facts
            if f.get("cni_network") and f.get("cni_interface")
        }
        for cni_name, iface, plugins in sorted(attachments):
            yield field(
                "CNI",
                f"{output.printable(cni_name)} ({output.printable(iface)}): "
                + joined(plugins),
            )
        if not attachments:
            yield field("CNI", MISSING)
        cni_ips = sorted({ip for f in facts for ip in f.get("cni_result_ips", ())})
        if cni_ips:
            yield field("CNI Result IPs", joined(cni_ips))
        yield field(
            "Runtime NetNS Path", unanimous([f.get("netns_path") for f in facts])
        )
        yield field("Runtime Handler", unanimous([f.get("handler") for f in facts]))
        yield field("Default Gateway", joined(gateway))
        yield ""


def interfaces(topology, namespaces, devices):
    selected, links = {}, []
    for ns in sorted(namespaces):
        for device in topology.namespaces.get(ns, {}).get("interfaces", ()):
            selected[ns, device.get("device_address")] = device
            peer, bridges = host_links(topology, devices, ns, device)
            if peer:
                host = topology.host_netns
                for connected in [peer, *bridges]:
                    selected[host, connected.get("device_address")] = connected
                links.append((ns, device, peer, bridges))
    return selected, links


def interface_rows(topology, selected, namespaces):
    for (ns, _), device in sorted(
        selected.items(),
        key=lambda item: (
            item[0][0] == topology.host_netns,
            item[0][0],
            item[1].get("ifindex") or 0,
            device_name(item[1]),
        ),
    ):
        location = "Host" if ns == topology.host_netns else "Pod"
        if ns == topology.host_netns and ns in namespaces:
            location = "Host (shared)"
        oper = device.get("operstate")
        state = (
            OPERSTATE[oper]
            if oper is not None and 0 <= oper < len(OPERSTATE)
            else value(oper)
        )
        admin = device.get("admin_up")
        ips = device.get("addresses", ())
        yield (
            location,
            ns_label(topology, ns),
            device_name(device),
            joined(ips) if ips else "-",
            value(device.get("mac")),
            state,
            ("UP" if admin else "DOWN") if admin is not None else MISSING,
            value(device.get("mtu")),
        )


def scoped_routes(route_data, selected, namespaces, host):
    if host is None or host in namespaces or host not in route_data:
        return route_data
    entries, errors = route_data[host]
    return {
        **route_data,
        host: (
            [entry for entry in entries if (host, entry.device) in selected],
            errors,
        ),
    }


def route_lines(topology, route_data, devices):
    for ns, (entries, errors) in sorted(route_data.items()):
        yield (
            ("Host" if ns == topology.host_netns else "Pod")
            + " NetNS "
            + ns_label(topology, ns)
        )
        rows = []
        for entry in entries:
            device = route_device(devices, ns, entry)
            if device:
                iface = device_name(device)
                gateway = value(entry.gateway) if entry.gateway else "-"
            else:
                iface = MISSING if entry.device or entry.ifindex else "-"
                gateway = MISSING if entry.gateway or not entry.nexthop_known else "-"
            rows.append(
                (
                    entry.destination,
                    entry.source or "-",
                    gateway,
                    iface,
                    str(entry.table),
                    ROUTE_TYPES.get(entry.kind, str(entry.kind)),
                    str(entry.metric),
                )
            )
        if rows:
            yield from output.text_table(
                (
                    "DESTINATION",
                    "SOURCE PREFIX",
                    "GATEWAY",
                    "INTERFACE",
                    "TABLE",
                    "TYPE",
                    "METRIC",
                ),
                sorted(set(rows)),
            )
        else:
            yield "No routes recovered" if errors else "No routes observed"
        if errors:
            yield field("Routing Status", "PARTIAL" if rows else "UNAVAILABLE")
        yield ""


def graph(topology, name, ips, sandboxes, tasks, namespaces, links):
    root = {}
    unknown_namespaces = {
        ns: f"{MISSING} #{number}"
        for number, ns in enumerate(sorted(namespaces), 1)
        if ns_label(topology, ns) == MISSING
    }
    peers = {
        (ns, dev["device_address"]): (peer, bridges) for ns, dev, peer, bridges in links
    }

    def branch(parent, ns):
        label = unknown_namespaces.get(ns) or ns_label(topology, ns)
        parent = parent.setdefault("Network Namespace: " + label, {})
        if topology.host_netns is not None and ns == topology.host_netns:
            parent["Host Network (shared)"] = {}
        for dev in topology.namespaces.get(ns, {}).get("interfaces", ()):
            child = parent.setdefault(device_name(dev), {})
            pair = peers.get((ns, dev.get("device_address")))
            if pair:
                peer, bridges = pair
                host = child.setdefault("veth Pair", {}).setdefault(
                    device_name(peer) + " (Host)", {}
                )
                if bridges:
                    for bridge in bridges:
                        host[device_name(bridge) + " (Bridge)"] = {"Host Network": {}}
                else:
                    host["Host Network"] = {}

    linked = set()
    for sid in sorted(sandboxes):
        observed = {topology.task_netns.get(address) for address in tasks[sid]}
        tree = root.setdefault("Sandbox: " + sid, {})
        for ns in sorted(observed - {None}):
            branch(tree, ns)
        if None in observed:
            branch(tree, None)
        linked.update(observed)
    for ns in sorted(namespaces - linked):
        branch(root, ns)
    yield f"Pod: {name}" + (f" ({joined(ips)})" if ips else "")
    yield from volumes.mapping_lines(root)


def reports(context, module, index, metadata, pod):
    pods = {
        item.pod_uid: (value(name.text_value), value(ns.text_value))
        for _, item, (name, ns) in metadata.pod_identities(index)
        if pod is None or item.pod_uid == pod
    }
    if not pods:
        return
    try:
        topology = networking.collect(context, module, index, details=True)
    except kernel.READ_ERRORS as exc:
        topology = networking.Topology(
            issues={"kernel topology": kernel.failure_reason(exc)}
        )
    devices = {
        dev["device_address"]: (ns, dev)
        for ns, detail in topology.namespaces.items()
        for dev in detail["interfaces"]
        if dev.get("device_address") is not None
    }
    route_cache = {}
    by_pod = defaultdict(lambda: defaultdict(list))
    for address, record in index.items():
        if record.owner.status == "workload" and record.owner.uid in pods:
            by_pod[record.owner.uid][record.owner.cid].append(address)
    for uid, (name, namespace) in pods.items():
        tasks = by_pod[uid]
        sandboxes, anchors = network.sandbox_tasks(metadata, uid, tasks)
        namespaces = {
            ns
            for addrs in tasks.values()
            for address in addrs
            if (ns := topology.task_netns.get(address)) is not None
        }
        selected, links = interfaces(topology, namespaces, devices)
        relevant = namespaces | {ns for ns, _ in selected}
        for ns in sorted(relevant):
            if ns not in route_cache:
                route_cache[ns] = routes.collect(module, ns)
        route_data = scoped_routes(
            {ns: route_cache[ns] for ns in relevant},
            selected,
            namespaces,
            topology.host_netns,
        )
        lines = [
            f"POD: {name} ({namespace})",
            f"Pod UID: {uid}",
            "",
            "[POD NETWORK SANDBOX]",
        ]
        lines.extend(
            sandbox_lines(
                metadata,
                uid,
                sandboxes,
                anchors,
                topology,
                route_data,
                devices,
                namespaces,
            )
        )
        lines.extend(("", "[NETWORK INTERFACES]"))
        lines.extend(
            output.text_table(
                (
                    "LOCATION",
                    "NETNS",
                    "INTERFACE",
                    "IP ADDRESS",
                    "MAC ADDRESS",
                    "STATE",
                    "ADMIN",
                    "MTU",
                ),
                interface_rows(topology, selected, namespaces),
            )
            if selected
            else [MISSING]
        )
        lines.extend(("", "[VETH PAIR MAPPING]"))
        for ns, dev, peer, bridges in links:
            lines.extend(
                (
                    field("Pod Interface", device_name(dev)),
                    field("Host Interface", device_name(peer)),
                    field("Pod NetNS", ns_label(topology, ns)),
                    field("Host NetNS", ns_label(topology, topology.host_netns)),
                    field(
                        "Bridge",
                        joined([b.get("name") for b in bridges if b.get("name")])
                        if bridges
                        else "No bridge observed",
                    ),
                    "",
                )
            )
        if not links:
            lines.append("No Pod–Host veth pair observed")
        lines.extend(
            (
                "",
                "[ROUTING]",
                *(
                    route_lines(topology, route_data, devices)
                    if route_data
                    else [MISSING]
                ),
            )
        )
        lines.extend(("", "[NETWORK TOPOLOGY]"))
        runtime_ips = tuple(
            sorted(
                {
                    ip
                    for sid in sandboxes
                    for f in metadata.sandboxes.get((uid, sid), ())
                    for ip in f.get("ips", ())
                }
            )
        )
        ips, _ = pod_addresses(
            uid, metadata, runtime_ips, namespaces, topology, route_data=route_data
        )
        lines.extend(graph(topology, name, ips, sandboxes, anchors, namespaces, links))
        if topology.issues:
            lines.extend(
                (
                    "",
                    field(
                        "Topology Status", "PARTIAL" if namespaces else "UNAVAILABLE"
                    ),
                )
            )
        yield "\n".join(lines).rstrip()
