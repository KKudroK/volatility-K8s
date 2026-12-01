"""Recover resident Service forwarding objects rooted in kernel inventories."""

from ipaddress import ip_address
from itertools import islice
import re
from typing import NamedTuple, Optional

from volatility3.framework.objects import utility
from volatility3.plugins.linux.volatility_k8s import kernel
from volatility3.plugins.linux.volatility_k8s.kernel import conntrack, overlay


NFT_MEMBERS = {
    "nftables_pernet": ("tables",),
    "nft_table": ("list", "name", "chains", "sets"),
    "nft_chain": ("list", "name", "rules", "table"),
    "nft_rule": ("list",),
    "nft_set": ("list", "name", "table"),
}
XT_MEMBERS = {
    "xt_pernet": ("tables",),
    "xt_table": ("list", "name", "af", "private"),
    "xt_table_info": ("size", "number", "entries"),
}
IPVS_MEMBERS = {
    "ip_vs_service": (
        "s_list",
        "af",
        "protocol",
        "addr",
        "port",
        "ipvs",
        "destinations",
    ),
    "ip_vs_dest": ("n_list", "af", "addr", "port", "svc"),
}
SERVICE_CHAINS = {
    "KUBE-SERVICES",
    "KUBE-NODEPORTS",
    "KUBE-EXTERNAL-SERVICES",
    "KUBE-POSTROUTING",
    "KUBE-SVC",
    "KUBE-SEP",
}
BPF_MAPS = re.compile(r"cilium_lb[46]_(?:serv|back|reve)[a-z0-9_]*")


class Evidence(NamedTuple):
    label: str
    detail: str
    mode: Optional[str] = None
    chain: Optional[str] = None
    frontend: Optional[tuple] = None
    service_port_name: Optional[str] = None
    destination: Optional[tuple] = None


def iptables_chain(name):
    return (
        name in SERVICE_CHAINS
        or re.fullmatch(r"KUBE-(?:SVC|SEP|EXT|SVL|FW)-[A-Z0-9]{16}", name) is not None
    )


class Reader:
    def __init__(self, context, module):
        self.context = context
        self.module = module
        self.layer = context.layers[module.layer_name]
        self.mask = self.layer.address_mask
        self.pointer_size = module.get_type("pointer").size

    def symbol(self, owner, name):
        return conntrack.symbol_addresses(
            self.context, self.module, self.layer, owner, (name,)
        )[name]

    def pointer(self, address):
        return (
            int(self.module.object("pointer", offset=address, absolute=True))
            & self.mask
        )

    def number(self, address, typename):
        if typename == "unsigned short" and not self.module.has_type(typename):
            typename = "short unsigned int"
        return int(self.module.object(typename, offset=address, absolute=True))

    def text(self, address, limit=256):
        if not address:
            return ""
        raw = utility.gather_contiguous_bytes_from_address(
            self.context, self.layer, address, limit
        )
        label, end, _ = raw.partition(b"\x00")
        if end and label.isascii():
            result = label.decode("ascii")
            if result.isprintable():
                return result
        return ""

    def linked(self, head, offset, limit=16384):
        prev, current = head, self.pointer(head)
        head_prev = self.pointer(head + self.pointer_size)
        seen = {head}
        for _ in range(limit):
            if current == head:
                if head_prev != prev:
                    raise ValueError("kernel list tail backlink mismatch")
                return
            if (
                not current
                or current in seen
                or current <= offset
                or current % self.pointer_size
            ):
                raise ValueError("invalid kernel list node")
            if self.pointer(current + self.pointer_size) != prev:
                raise ValueError("kernel list backlink mismatch")
            seen.add(current)
            yield current - offset
            prev, current = current, self.pointer(current)
        raise ValueError("kernel list exceeds inspection limit")

    def generic(self, net, owner, symbol):
        # Linux v6.8/v6.18 include/net/netns/generic.h net_generic(): the
        # allocation's length and pointer array share the start of the union.
        index = self.number(self.symbol(owner, symbol), "unsigned int")
        base = int(net.gen) & self.mask
        if not base:
            raise ValueError("network namespace generic storage missing")
        count = self.number(base, "unsigned int")
        min_index = self.module.get_type("net_generic").size // self.pointer_size
        if not min_index <= index < count <= 16384:
            raise ValueError("invalid network namespace generic index")
        pointer = self.pointer(base + index * self.pointer_size)
        if not pointer:
            raise ValueError("network namespace generic pointer missing")
        return pointer

    def endpoint(self, obj, fields):
        af = self.number(obj + fields["af"], "unsigned short")
        if af not in (2, 10):
            return None
        address = ip_address(
            self.layer.read(obj + fields["addr"], 4 if af == 2 else 16)
        )
        port = int.from_bytes(self.layer.read(obj + fields["port"], 2), "big")
        if port:
            return str(address), port


def filter_rule(reader, rp, fields, xt):
    # Linux nft_expr_first/next/last and nft_compat.c's nft_match_large_eval.
    # iptables-nft stores the kube-proxy ServicePortName in xt_comment_info.
    rule, ops = fields["nft_rule"], fields["nft_expr_ops"]
    offset, width = rule["dlen"]
    if not 0 < width <= 16:
        return
    span = (offset % 8 + width + 7) // 8
    dlen = int.from_bytes(reader.layer.read(rp + offset // 8, span), "little")
    data = rp + rule["data"]
    end = data + ((dlen >> (offset % 8)) & ((1 << width) - 1))
    comments = set()
    reject = False
    while data < end:
        operation = reader.pointer(data + fields["nft_expr"]["ops"])
        size = reader.number(operation + ops["size"], "unsigned int")
        private = data + fields["nft_expr"]["data"]
        if not operation or size < reader.pointer_size or data + size > end:
            return
        typ = reader.pointer(operation + ops["type"])
        name = reader.text(reader.pointer(typ + fields["nft_expr_type"]["name"]), 32)
        if name in ("match", "target"):
            owner = reader.pointer(operation + ops["data"])
            xtname = reader.text(owner + xt["xt_" + name]["name"], 29)
            if name == "target" and xtname == "REJECT":
                reject = True
            if name == "match" and xtname == "comment":
                if size == private - data + reader.pointer_size:
                    comment = reader.text(reader.pointer(private), 256)
                elif size >= private - data + 256:
                    comment = reader.text(private, 256)
                else:
                    return
                if comment.endswith(" has no endpoints"):
                    comments.add(comment.removesuffix(" has no endpoints"))
        elif name == "reject":
            reject = True
        data += size
    if reject and len(comments) == 1:
        return comments.pop()


def nftables(reader, net):
    fields = overlay.layout(reader.module, "nf_tables", NFT_MEMBERS)
    if not fields:
        raise ValueError("nftables layouts unavailable in ISF/BTF")
    expr = overlay.layout(
        reader.module,
        "nf_tables",
        {
            "nft_rule": ("data", "dlen"),
            "nft_expr": ("ops", "data"),
            "nft_expr_ops": ("size", "type", "data"),
            "nft_expr_type": ("name",),
        },
        bitfields=True,
    )
    xt = overlay.layout(
        reader.module, "x_tables", {"xt_match": ("name",), "xt_target": ("name",)}
    )
    root = reader.generic(net, "nf_tables", "nf_tables_net_id")
    table, chain, rule, nft_set = (
        fields[t] for t in ("nft_table", "nft_chain", "nft_rule", "nft_set")
    )
    for ptr in reader.linked(root + fields["nftables_pernet"]["tables"], table["list"]):
        name = reader.text(reader.pointer(ptr + table["name"]))
        native = name == "kube-proxy"
        for cp in reader.linked(ptr + table["chains"], chain["list"]):
            label = reader.text(reader.pointer(cp + chain["name"]))
            if not native and not iptables_chain(label):
                continue
            if reader.pointer(cp + chain["table"]) != ptr:
                continue
            mode = "nftables" if native else ("iptables" if name == "nat" else None)
            yield Evidence(
                "Kernel Service Chain",
                f"nftables table {name}, chain {label}",
                mode,
                label,
            )
            for rp in reader.linked(cp + chain["rules"], rule["list"]):
                if (
                    name == "filter"
                    and label in ("KUBE-SERVICES", "KUBE-EXTERNAL-SERVICES")
                    and expr
                    and xt
                    and isinstance(expr["nft_rule"]["dlen"], tuple)
                ):
                    try:
                        svc_port = filter_rule(reader, rp, expr, xt)
                    except kernel.READ_ERRORS:
                        svc_port = None
                    if svc_port:
                        yield Evidence(
                            "Kernel Service Rule",
                            f"iptables {name}/{label}, REJECT, {svc_port} has no endpoints, nft_rule VA {rp:#x}",
                            "iptables",
                            service_port_name=svc_port,
                        )
                yield Evidence(
                    "Kernel Netfilter Rule",
                    f"{name}/{label}, nft_rule VA {rp:#x}",
                    mode,
                    chain=label,
                )
        if native:
            for sp in reader.linked(ptr + table["sets"], nft_set["list"]):
                if reader.pointer(sp + nft_set["table"]) == ptr:
                    label = reader.text(reader.pointer(sp + nft_set["name"]))
                    if label:
                        yield Evidence(
                            "Kernel Service Map",
                            f"nftables table {name}, set/map {label}, nft_set VA {sp:#x}",
                            "nftables",
                        )


def legacy_rules(reader, base, limit, count, fields, target):
    """Read chain markers in the kernel's installed xtables entry stream."""
    table_end = base + limit
    position, chain = base, None
    for _ in range(count):
        offset = reader.number(position + fields["target_offset"], "unsigned short")
        size = reader.number(position + fields["next_offset"], "unsigned short")
        if (
            offset < max(fields.values()) + 2
            or size <= offset
            or position + size > table_end
            or offset + target["data"] > size
        ):
            raise ValueError("invalid xtables rule extent")
        at = position + offset
        op = reader.pointer(at + target["pointer"])
        name = reader.text(op + target["name"], 29) if op else ""
        if name == "ERROR" and offset + target["data"] + 30 <= size:
            chain = reader.text(at + target["data"], 30)
            if iptables_chain(chain):
                yield chain, "chain marker", position
        elif chain and iptables_chain(chain):
            yield chain, name or "target unavailable", position
        position += size


def xtables(reader, net):
    fields = overlay.layout(reader.module, "x_tables", XT_MEMBERS)
    if not fields:
        raise ValueError("legacy xtables layouts unavailable in ISF/BTF")
    root = reader.generic(net, "x_tables", "xt_pernet_id")
    table, info = fields["xt_table"], fields["xt_table_info"]
    stride = reader.module.get_type("list_head").size
    for family, key in ((2, "ipt_entry"), (10, "ip6t_entry")):
        field_table = overlay.layout(
            reader.module,
            "ip_tables" if family == 2 else "ip6_tables",
            {key: ("target_offset", "next_offset")},
        )
        target = overlay.layout(
            reader.module,
            "x_tables",
            {"xt_entry_target": ("u", "data"), "xt_target": ("name",)},
        )
        if not field_table or not target:
            continue
        xt_target = {
            "pointer": target["xt_entry_target"]["u"] + reader.pointer_size,
            "data": target["xt_entry_target"]["data"],
            "name": target["xt_target"]["name"],
        }
        head = root + fields["xt_pernet"]["tables"] + family * stride
        for ptr in reader.linked(head, table["list"], 128):
            name = reader.text(ptr + table["name"], 32)
            if (
                name not in ("nat", "filter")
                or reader.number(ptr + table["af"], "unsigned char") != family
            ):
                continue
            private = reader.pointer(ptr + table["private"])
            if not private:
                continue
            size = reader.number(private + info["size"], "unsigned int")
            count = reader.number(private + info["number"], "unsigned int")
            if 0 < size <= 64 << 20 and 0 < count <= 262144:
                for chain, action, _ in legacy_rules(
                    reader,
                    private + info["entries"],
                    size,
                    count,
                    field_table[key],
                    xt_target,
                ):
                    yield Evidence(
                        "Kernel Service Chain"
                        if action == "chain marker"
                        else "Kernel Service Rule",
                        f"iptables {'IPv4' if family == 2 else 'IPv6'} {name}/{chain}, {action}",
                        "iptables" if name == "nat" else None,
                        chain,
                    )


def virtual_servers(reader, net, frontends):
    # Linux v6.8/v6.18 ip_vs_ctl.c, IP_VS_SVC_TAB_BITS=8. This is the
    # address-based service table. Firewall-mark services need other evidence.
    if not (ipvs := int(net.ipvs) & reader.mask):
        return
    fields = overlay.layout(reader.module, "ip_vs", IPVS_MEMBERS)
    if not fields:
        raise ValueError("IPVS layouts unavailable in ISF/BTF")
    base = reader.symbol("ip_vs", "ip_vs_svc_table")
    service, dest = fields["ip_vs_service"], fields["ip_vs_dest"]
    size = reader.module.get_type("hlist_head").size
    for bucket in range(256):
        head = base + bucket * size
        prev, node, visited = head, reader.pointer(head), set()
        while (
            node
            and node > service["s_list"]
            and node not in visited
            and len(visited) < 4096
        ):
            if reader.pointer(node + reader.pointer_size) != prev:
                break
            visited.add(node)
            ptr = node - service["s_list"]
            prev, node = node, reader.pointer(node)
            if reader.pointer(ptr + service["ipvs"]) != ipvs:
                continue
            endpoint = reader.endpoint(ptr, service)
            protocol = {6: "TCP", 17: "UDP", 132: "SCTP"}.get(
                reader.number(ptr + service["protocol"], "unsigned short")
            )
            if (
                endpoint
                and (frontend := (ip_address(endpoint[0]), endpoint[1], protocol))
                in frontends
            ):
                yield Evidence(
                    "IPVS Virtual Service",
                    f"{endpoint[0]} port {endpoint[1]}/{protocol}",
                    "ipvs",
                    frontend=frontend,
                )
                for dp in reader.linked(ptr + service["destinations"], dest["n_list"]):
                    if reader.pointer(dp + dest["svc"]) != ptr:
                        continue
                    target = reader.endpoint(dp, dest)
                    if target:
                        yield Evidence(
                            "IPVS Destination",
                            f"{target[0]} port {target[1]}, ip_vs_dest VA {dp:#x}, virtual service VA {ptr:#x}",
                            "ipvs",
                            frontend=frontend,
                            destination=target,
                        )


def bpf_maps(module):
    if not module.has_symbol("map_idr") or not module.has_type("bpf_map"):
        return
    for ptr in islice(module.object_from_symbol("map_idr").get_entries(), 32768):
        try:
            obj = module.object("bpf_map", offset=ptr, absolute=True)
            name = utility.array_to_string(obj.name)
            if BPF_MAPS.fullmatch(name) and int(obj.id) > 0:
                yield Evidence(
                    "CNI BPF Map",
                    f"{name}, ID {int(obj.id)}, type {int(obj.map_type)}, bpf_map VA {int(ptr):#x}",
                )
        except kernel.READ_ERRORS:
            continue


def collect(context, module, host_netns, frontends):
    evidence, issues = [], []
    if host_netns is not None:
        try:
            reader = Reader(context, module)
            net = module.object("net", offset=host_netns, absolute=True)
            scans = (
                ("nftables", nftables(reader, net)),
                ("iptables", xtables(reader, net)),
                ("IPVS", virtual_servers(reader, net, frontends)),
            )
        except (KeyError, *kernel.READ_ERRORS) as exc:
            scans = ()
            issues.append(f"host network namespace: {kernel.failure_reason(exc)}")
        for label, scan in scans:
            try:
                evidence.extend(scan)
            except (KeyError, *kernel.READ_ERRORS) as exc:
                issues.append(f"{label}: {kernel.failure_reason(exc)}")
    try:
        evidence.extend(bpf_maps(module))
    except (KeyError, *kernel.READ_ERRORS) as exc:
        issues.append(f"BPF maps: {kernel.failure_reason(exc)}")
    return evidence, issues
