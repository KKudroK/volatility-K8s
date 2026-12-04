"""Recover network namespace membership and device relationships from Linux memory."""

from dataclasses import dataclass, field
from typing import Optional

from volatility3.framework.objects import utility
from volatility3.framework.renderers import conversion
from volatility3.framework.symbols.linux.extensions import network
from volatility3.plugins.linux.volatility_k8s import kernel
from volatility3.plugins.linux.volatility_k8s.kernel import overlay


@dataclass
class Topology:
    task_netns: dict = field(default_factory=dict)
    namespaces: dict = field(default_factory=dict)
    host_netns: Optional[int] = None
    host_netns_source: Optional[str] = None
    issues: dict = field(default_factory=dict)


def _read(issues, source, read):
    try:
        return read()
    except kernel.READ_ERRORS as exc:
        issues[source] = kernel.failure_reason(exc)
        return None


def _namespace_address(device, mask):
    nd_net = device.nd_net
    if nd_net.has_member("net"):
        return int(nd_net.net) & mask
    if isinstance(nd_net, int):
        return int(nd_net) & mask
    raise ValueError("nd_net has no network namespace pointer")


def _kind(device):
    ops = device.rtnl_link_ops
    kind = ops.kind if ops else None
    return utility.pointer_to_string(kind, 32) if kind else None


def _checked_list(head, subtype, member, mask):
    # Volatility's list_head.to_list can stop at an unreadable or cyclic link.
    anchor = previous = head.vol.offset & mask
    expected = int(head.next) & mask
    consistent = True
    for obj in head.to_list(subtype, member):
        link = getattr(obj, member)
        address = link.vol.offset & mask
        following = int(link.next) & mask
        try:
            valid = address == expected and int(link.prev) & mask == previous
            if following == anchor:
                valid &= int(head.prev) & mask == address
        except kernel.READ_ERRORS:
            valid = False
        if valid:
            yield obj
        else:
            consistent = False
        expected, previous = following, address
    if not consistent or expected != anchor or int(head.prev) & mask != previous:
        raise ValueError(f"List links do not close consistently at {anchor:#x}")


def _ipv4_list(ip_device, mask):
    pointer = ip_device.ifa_list
    seen = set()
    while pointer:
        address = int(pointer) & mask
        if address in seen or len(seen) >= 128:
            raise ValueError("IPv4 address list has a cycle or exceeds 128 entries")
        seen.add(address)
        entry = pointer.dereference()
        yield entry
        pointer = entry.ifa_next


def _addresses(device, table, mask, issues):
    addresses = {}
    for field_name, owner in (("ip_ptr", "ifa_dev"), ("ip6_ptr", "idev")):
        try:
            pointer = getattr(device, field_name)
            if not pointer:
                continue
            ip_device = pointer.dereference()
            if int(ip_device.dev) & mask != device.vol.offset & mask:
                raise ValueError("IP device points to a different net_device")
            entries = (
                _ipv4_list(ip_device, mask)
                if field_name == "ip_ptr"
                else _checked_list(
                    ip_device.addr_list, table + "!inet6_ifaddr", "if_list", mask
                )
            )
            for address in entries:
                owner_address = _read(
                    issues, field_name, lambda: int(getattr(address, owner)) & mask
                )
                if owner_address is None:
                    continue
                if owner_address != int(pointer) & mask:
                    issues[field_name] = "IP address points to a different IP device"
                    continue
                value = _read(
                    issues,
                    field_name,
                    lambda: (
                        conversion.convert_ipv4(address.ifa_local)
                        if field_name == "ip_ptr"
                        # Invoke the original Volatility 2.28.2 accessor on
                        # already resolved types without altering their cache.
                        else network.inet6_ifaddr.get_address(address)
                    ),
                )
                if value is not None:
                    addresses[value] = None
        except kernel.READ_ERRORS as exc:
            issues[field_name] = kernel.failure_reason(exc)
    return list(addresses)


def _device_details(layer, device, issues):
    def mac():
        # dev_addr is a byte pointer and addr_len describes the link address.
        length = int(device.addr_len)
        if not 0 <= length <= 32:
            raise ValueError("invalid link-layer address length")
        if length:
            address = int(device.dev_addr) & layer.address_mask
            if not address:
                raise ValueError("link-layer address pointer is null")
            return layer.read(address, length).hex(":")

    return {
        "mac": _read(issues, "dev_addr", mac),
        "mtu": _read(issues, "mtu", lambda: int(device.mtu)),
        "admin_up": _read(issues, "flags", lambda: bool(int(device.flags) & 1)),
        "operstate": _read(issues, "operstate", lambda: int(device.operstate)),
    }


def _peer_pointers(vmlinux, devices, mask):
    veths = {
        address: item
        for address, (_, _, item) in devices.items()
        if item.get("kind") == "veth"
    }
    if not veths:
        return {}
    fields = overlay.layout(vmlinux, "veth", {"veth_priv": ("peer",)})
    pointers = {}
    for address, item in veths.items():

        def read_peer():
            if not fields:
                raise ValueError("veth_priv.peer missing from ISF and veth module BTF")
            dev_type = vmlinux.get_type("net_device")
            if dev_type.has_member("priv"):
                # Linux v6.18 include/linux/netdevice.h netdev_priv: flexible member.
                private = dev_type.relative_child_offset("priv")
            else:
                # Linux v6.8 include/linux/netdevice.h netdev_priv: align the
                # ISF's own sizeof(net_device) to NETDEV_ALIGN (32 bytes).
                private = (dev_type.size + 31) & ~31
            offset = address + private + fields["veth_priv"]["peer"]
            return int(vmlinux.object("pointer", offset=offset, absolute=True)) & mask

        pointers[address] = _read(item["issues"], "veth_priv.peer", read_peer)
    return pointers


def _links(vmlinux, devices, mask):
    peers = _peer_pointers(vmlinux, devices, mask)
    for address, (_, device, item) in devices.items():
        if address in peers:
            peer = peers[address]
            if peer and peer != address and peers.get(peer) == address:
                item.update(
                    peer_status="observed",
                    peer_device_address=peer,
                    peer_netns_address=devices[peer][0],
                )
            else:
                item["peer_status"] = "unreadable" if peer is None else "unknown"
        try:
            adj_type = vmlinux.symbol_table_name + "!netdev_adjacent"
            for adj in _checked_list(device.adj_list.upper, adj_type, "list", mask):
                upper = int(adj.dev) & mask
                if not upper or upper == address:
                    continue
                edge = {"device_address": upper}
                master = _read(
                    item["issues"], "adj_list.upper.master", lambda: bool(adj.master)
                )
                if master is not None:
                    edge["master"] = master
                if upper in devices:
                    netns, _, observed = devices[upper]
                    edge.update(
                        netns_address=netns,
                        name=observed["name"],
                        ifindex=observed["ifindex"],
                    )
                item.setdefault("upper_devices", []).append(edge)
        except kernel.READ_ERRORS as exc:
            item["issues"]["adj_list.upper"] = kernel.failure_reason(exc)


def collect(context, vmlinux, index, *, details=False):
    result = Topology()
    layer = context.layers[vmlinux.layer_name]
    mask = layer.address_mask
    table = vmlinux.symbol_table_name
    networks = {}
    init = _read(
        result.issues,
        "init_net",
        lambda: vmlinux.object_from_symbol("init_net", object_type=table + "!net"),
    )
    init_address = init.vol.offset & mask if init is not None else None
    if init_address:
        networks[init_address] = init
    try:
        head = vmlinux.object_from_symbol(
            "net_namespace_list", object_type=table + "!list_head"
        )
        for net in _checked_list(head, table + "!net", "list", mask):
            networks[net.vol.offset & mask] = net
    except kernel.READ_ERRORS as exc:
        result.issues["net_namespace_list"] = kernel.failure_reason(exc)
    pid_one = set()
    for address, record in index.items():
        try:
            netns = int(record.task.nsproxy.net_ns) & mask
            if not netns:
                continue
            result.task_netns[address] = netns
            if record.pid == 1:
                pid_one.add(netns)
            if netns not in networks:
                networks[netns] = vmlinux.object("net", offset=netns, absolute=True)
        except kernel.READ_ERRORS:
            continue

    devices = {}
    for address, net in networks.items():
        issues = {}
        inum = _read(
            issues, "net.ns.inum", lambda: int(network.net.get_inode(net)) or None
        )
        interfaces = []
        result.namespaces[address] = {
            "netns_inum": inum,
            "interfaces": interfaces,
            "issues": issues,
        }
        try:
            dev_type = table + "!net_device"
            for device in _checked_list(net.dev_base_head, dev_type, "dev_list", mask):
                dev_addr = device.vol.offset & mask
                dev_issues = {}
                owner = _read(
                    dev_issues, "nd_net", lambda: _namespace_address(device, mask)
                )
                if owner is None:
                    issues[f"net_device {dev_addr:#x}"] = dev_issues["nd_net"]
                    continue
                if owner != address:
                    issues[f"net_device {dev_addr:#x}"] = (
                        "dev_base_head conflicts with nd_net"
                    )
                    continue
                if dev_addr in devices:
                    issues[f"net_device {dev_addr:#x}"] = (
                        "device already listed under another namespace"
                    )
                    continue
                item = {
                    "device_address": dev_addr,
                    "name": _read(
                        dev_issues,
                        "name",
                        lambda: network.net_device.get_device_name(device),
                    ),
                    "ifindex": _read(
                        dev_issues, "ifindex", lambda: int(device.ifindex)
                    ),
                    "kind": _read(
                        dev_issues, "rtnl_link_ops.kind", lambda: _kind(device)
                    ),
                    "addresses": _addresses(device, table, mask, dev_issues),
                    "issues": dev_issues,
                }
                if details:
                    item.update(_device_details(layer, device, dev_issues))
                interfaces.append(item)
                devices[dev_addr] = (address, device, item)
        except kernel.READ_ERRORS as exc:
            issues["net.dev_base_head"] = kernel.failure_reason(exc)
    if result.namespaces.get(init_address, {}).get("netns_inum"):
        result.host_netns = init_address
        result.host_netns_source = "init_net"
    elif len(pid_one) == 1:
        address = next(iter(pid_one))
        if result.namespaces.get(address, {}).get("netns_inum"):
            result.host_netns = address
            result.host_netns_source = "PID 1 task.nsproxy.net_ns"
    _links(vmlinux, devices, mask)
    return result
