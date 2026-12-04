"""Recover resident Service forwarding objects rooted in kernel inventories."""

from ipaddress import ip_address
from functools import lru_cache
from itertools import islice
import re
from typing import NamedTuple, Optional

from volatility3.framework.objects import utility
from volatility3.plugins.linux.volatility_k8s import kernel
from volatility3.plugins.linux.volatility_k8s.kernel import (
    conntrack,
    networking,
    overlay,
)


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
    "KUBE-FIREWALL",
    "KUBE-PROXY-FIREWALL",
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
        self.issues = set()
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
        if current == head:
            if head_prev != prev:
                raise ValueError("kernel list tail backlink mismatch")
            return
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


def nft_field(reader, address, offset):
    if isinstance(offset, tuple):
        bit, width = offset
        if not 0 < width <= 32:
            raise ValueError("invalid nftables bitfield")
        data = reader.layer.read(address + bit // 8, (bit % 8 + width + 7) // 8)
        return (int.from_bytes(data, "little") >> (bit % 8)) & ((1 << width) - 1)
    return reader.number(address + offset, "unsigned char")


NFT_MAP_FIELDS = {
    "nft_table": ("family",),
    "nft_set": ("ops", "data", "flags", "dead", "genmask", "dtype", "klen", "dlen"),
    "nft_set_type": ("ops",),
    "nft_set_ext": ("genmask", "offset", "data"),
    "nft_verdict": ("code", "chain"),
}
NFT_BACKENDS = {
    "rhash": {
        "nft_rhash": ("ht",),
        "nft_rhash_elem": ("node", "ext"),
        "rhashtable": ("tbl",),
        "bucket_table": ("size", "nest", "buckets", "future_tbl"),
        "rhash_head": ("next",),
    },
    "hash": {
        "nft_hash": ("buckets", "table"),
        "nft_hash_elem": ("node", "ext"),
        "hlist_node": ("next", "pprev"),
    },
}


def nft_extensions(reader, sp, fields):
    """Follow the backend selected by set->ops, never infer it from key bytes."""
    obj = fields["nft_set"]
    ops = reader.pointer(sp + obj["ops"])
    for backend, members in NFT_BACKENDS.items():
        try:
            expected = reader.symbol("nf_tables", f"nft_set_{backend}_type")
        except (*kernel.READ_ERRORS, KeyError):
            continue
        if ops == expected + fields["nft_set_type"]["ops"]:
            break
    else:
        raise ValueError("unsupported or unavailable nft_set operations")
    layout = overlay.layout(reader.module, "nf_tables", members)
    if not layout:
        raise ValueError(f"unavailable nft_{backend} layout")
    private = sp + obj["data"]
    rhash = backend == "rhash"
    elem = layout[f"nft_{backend}_elem"]
    if rhash:
        tbl = reader.pointer(
            private + layout["nft_rhash"]["ht"] + layout["rhashtable"]["tbl"]
        )
        bucket = layout["bucket_table"]
        if (
            not tbl
            or reader.number(tbl + bucket["nest"], "unsigned int")
            or reader.pointer(tbl + bucket["future_tbl"])
        ):
            raise ValueError("missing, nested or resizing nft rhashtable")
        count = reader.number(tbl + bucket["size"], "unsigned int")
        start = tbl + bucket["buckets"]
        node = layout["rhash_head"]
    else:
        count = reader.number(private + layout["nft_hash"]["buckets"], "unsigned int")
        start = private + layout["nft_hash"]["table"]
        node = layout["hlist_node"]
    if not 0 < count <= 65536 or count & (count - 1):
        raise ValueError("invalid nft hash bucket count")

    seen = set()
    for i in range(count):
        head = previous = start + i * reader.pointer_size
        try:
            current = reader.pointer(head)
            if rhash and current & 1:
                raise ValueError("locked nft rhashtable bucket")
            pending = []
            while current and not (rhash and current & 1):
                if (
                    current <= elem["node"]
                    or current % reader.pointer_size
                    or current in seen
                ):
                    raise ValueError("invalid nft hash chain")
                if len(seen) >= 65536:
                    raise ValueError("nft hash element limit")
                if not rhash and reader.pointer(current + node["pprev"]) != previous:
                    raise ValueError("nft hash backlink mismatch")
                seen.add(current)
                pending.append(current - elem["node"] + elem["ext"])
                previous = current + node["next"]
                current = reader.pointer(previous)
            if rhash and pending and current != (head | 1):
                raise ValueError("nft hash terminator mismatch")
            yield from pending
        except kernel.READ_ERRORS as exc:
            reader.issues.add(f"nft {backend}: {kernel.failure_reason(exc)}")


def node_frontends(reader, net, frontends):
    """The caller's index also contains ClusterIPs with possibly identical ports."""
    local = set()
    table = reader.module.symbol_table_name
    for dev in networking._checked_list(
        net.dev_base_head, table + "!net_device", "dev_list", reader.mask
    ):
        if (
            networking._namespace_address(dev, reader.mask)
            == net.vol.offset & reader.mask
        ):
            local.update(
                ip_address(a)
                for a in networking._addresses(dev, table, reader.mask, {})
            )
    return [f for f in frontends if f[0] in local]


def nft_map_rules(reader, table, sp, label, chains, frontends, generation=3):
    fields = overlay.layout(reader.module, "nf_tables", NFT_MAP_FIELDS, bitfields=True)
    if not fields:
        raise ValueError("nft verdict map layouts unavailable")
    family = nft_field(reader, table, fields["nft_table"]["family"])
    obj = fields["nft_set"]
    flags = nft_field(reader, sp, obj["flags"])
    if family not in (2, 10) or not flags & 8 or flags & (4 | 16 | 64):
        return
    if nft_field(reader, sp, obj["dead"]) or (
        nft_field(reader, sp, obj["genmask"]) & generation
    ):
        return
    size = 4 if family == 2 else 16
    nodeport = label == "no-endpoint-nodeports"
    klen = reader.number(sp + obj["klen"], "unsigned char")
    dlen = reader.number(sp + obj["dlen"], "unsigned char")
    verdict = fields["nft_verdict"]
    if (
        reader.number(sp + obj["dtype"], "unsigned int") != 0xFFFFFF00
        or klen != (0 if nodeport else size) + 8
        or dlen != verdict["chain"] + reader.pointer_size
    ):
        return
    layout = fields["nft_set_ext"]
    for ext in nft_extensions(reader, sp, fields):
        try:
            # Bits 0/1 exclude generations; higher bits include the dead flag.
            if reader.number(ext + layout["genmask"], "unsigned char") & (
                0xFC | generation
            ):
                continue
            offsets = reader.layer.read(ext + layout["offset"], 3)
            key, data = offsets[0], offsets[2]  # NFT_SET_EXT_KEY and NFT_SET_EXT_DATA
            if not (layout["data"] <= key and key + klen <= data):
                continue
            raw = reader.layer.read(ext + key, klen)
            if len(raw) != klen or any(raw[-7:-4]) or any(raw[-2:]):
                continue
            proto = {6: "TCP", 17: "UDP", 132: "SCTP"}.get(raw[-8])
            port = int.from_bytes(raw[-4:-2], "big")
            if not proto or not port:
                continue
            code = reader.number(ext + data + verdict["code"], "int")
            if code == 0:
                action = "drop"
            elif code in (-3, -4):
                chain = chains.get(reader.pointer(ext + data + verdict["chain"]))
                if not chain:
                    continue
                action = ("jump " if code == -3 else "goto ") + chain
            else:
                continue
            if nodeport:
                matches = [
                    f
                    for f in frontends()
                    if f[1:] == (port, proto)
                    and f[0].version == (4 if family == 2 else 6)
                ]
            else:
                matches = [(ip_address(raw[:-8]), port, proto)]
            for frontend in matches:
                yield Evidence(
                    "Kernel Service Rule",
                    f"nftables {'ip' if family == 2 else 'ip6'} kube-proxy/{label}, "
                    f"{frontend[0]}:{port}/{proto} -> {action}",
                    "nftables",
                    chain=label,
                    frontend=frontend,
                )
        except kernel.READ_ERRORS as exc:
            reader.issues.add(f"nft {label}: {kernel.failure_reason(exc)}")


def nftables(reader, net, frontends=None):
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

    try:
        cursor = int(net.nft.gencursor)
        generation = 1 << cursor if cursor in (0, 1) else 3
    except kernel.READ_ERRORS:
        generation = 3

    @lru_cache(maxsize=1)
    def nodeports():
        return node_frontends(reader, net, frontends) if frontends else ()

    for ptr in reader.linked(root + fields["nftables_pernet"]["tables"], table["list"]):
        name = reader.text(reader.pointer(ptr + table["name"]))
        native = name == "kube-proxy"
        chains = {}
        for cp in reader.linked(ptr + table["chains"], chain["list"]):
            label = reader.text(reader.pointer(cp + chain["name"]))
            if not native and not iptables_chain(label):
                continue
            if reader.pointer(cp + chain["table"]) != ptr:
                continue
            if label:
                chains[cp] = label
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

                        if label in ("no-endpoint-services", "no-endpoint-nodeports"):
                            try:
                                yield from nft_map_rules(
                                    reader,
                                    ptr,
                                    sp,
                                    label,
                                    chains,
                                    nodeports,
                                    generation,
                                )
                            except (*kernel.READ_ERRORS, KeyError) as exc:
                                reader.issues.add(
                                    f"nft {label}: {kernel.failure_reason(exc)}"
                                )


def legacy_comment(reader, position, end, layout):
    """Walk installed xt_entry_match records up to this entry's target."""
    comments = []
    while position < end:
        size = reader.number(position + layout["u"], "unsigned short")
        if size < layout["data"] or position + size > end or size % reader.pointer_size:
            raise ValueError("invalid xtables match extent")
        op = reader.pointer(position + layout["u"] + reader.pointer_size)
        if (
            op
            and reader.text(op + layout["name"], 29) == "comment"
            and size >= layout["data"] + 256
        ):
            comment = reader.text(position + layout["data"], 256)
            if comment:
                comments.append(comment)
        position += size
    return ", ".join(comments)


def legacy_rules(reader, base, limit, count, fields, target, match=None):
    """Read chain markers in the kernel's installed xtables entry stream."""
    table_end = base + limit
    position, chain = base, None
    for _ in range(count):
        offset = reader.number(position + fields["target_offset"], "unsigned short")
        size = reader.number(position + fields["next_offset"], "unsigned short")
        if (
            offset < max(fields["target_offset"], fields["next_offset"]) + 2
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
                yield chain, "chain marker", position, None
        elif chain and iptables_chain(chain):
            action = name or "target unavailable"
            if op and not name and offset + target["data"] + 4 <= size:
                # The xt_standard_target has an empty name and a signed verdict.
                if reader.layer.read(op + target["name"], 1) == b"\0":
                    code = reader.number(at + target["data"], "int")
                    action = {-1: "DROP", -2: "ACCEPT", -5: "RETURN"}.get(code, action)
                    if 0 < code < limit:
                        action = f"jump to entry offset {code}"
            comment = None
            if match and fields["elems"] <= offset:
                try:
                    comment = legacy_comment(
                        reader, position + fields["elems"], at, match
                    )
                except kernel.READ_ERRORS as exc:
                    reader.issues.add(f"xtables comment: {kernel.failure_reason(exc)}")
            yield chain, action, position, comment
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
        matches = overlay.layout(
            reader.module,
            "x_tables",
            {"xt_entry_match": ("u", "data"), "xt_match": ("name",)},
        )
        match = None
        if matches and field_table:
            start = overlay.layout(
                reader.module,
                "ip_tables" if family == 2 else "ip6_tables",
                {key: ("elems",)},
            )
            if start:
                field_table[key].update(start[key])
                match = dict(
                    matches["xt_entry_match"], name=matches["xt_match"]["name"]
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
                for chain, action, _, comment in legacy_rules(
                    reader,
                    private + info["entries"],
                    size,
                    count,
                    field_table[key],
                    xt_target,
                    match if name == "filter" else None,
                ):
                    yield Evidence(
                        "Kernel Service Chain"
                        if action == "chain marker"
                        else "Kernel Service Rule",
                        f"iptables {'IPv4' if family == 2 else 'IPv6'} {name}/{chain}, {action}"
                        + (f", {comment}" if comment else ""),
                        "iptables"
                        if name == "nat" or (comment and action in ("REJECT", "DROP"))
                        else None,
                        chain,
                        service_port_name=(
                            comment[: -len(" has no endpoints")]
                            if comment
                            and comment.endswith(" has no endpoints")
                            and action in ("REJECT", "DROP")
                            else None
                        ),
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
        try:
            for ptr in ipvs_bucket(reader, head, service["s_list"]):
                try:
                    if reader.pointer(ptr + service["ipvs"]) == ipvs:
                        yield from ipvs_service(reader, ptr, service, dest)
                except kernel.READ_ERRORS as exc:
                    reader.issues.add(
                        f"IPVS service {ptr:#x}: {kernel.failure_reason(exc)}"
                    )
        except kernel.READ_ERRORS as exc:
            reader.issues.add(f"IPVS bucket {bucket}: {kernel.failure_reason(exc)}")


def ipvs_bucket(reader, head, offset):
    prev, node = head, reader.pointer(head)
    seen = set()
    while node:
        if (
            node <= offset
            or node in seen
            or len(seen) >= 4096
            or node % reader.pointer_size
        ):
            raise ValueError("invalid IPVS bucket link")
        if reader.pointer(node + reader.pointer_size) != prev:
            raise ValueError("IPVS bucket backlink mismatch")
        seen.add(node)
        yield node - offset
        prev, node = node, reader.pointer(node)


def ipvs_service(reader, ptr, service, dest):
    endpoint = reader.endpoint(ptr, service)
    protocol = {6: "TCP", 17: "UDP", 132: "SCTP"}.get(
        reader.number(ptr + service["protocol"], "unsigned short")
    )
    if not endpoint or not protocol or ip_address(endpoint[0]).is_unspecified:
        return
    frontend = ip_address(endpoint[0]), endpoint[1], protocol
    yield Evidence(
        "IPVS Virtual Service",
        f"{endpoint[0]} port {endpoint[1]}/{protocol}, virtual service VA {ptr:#x}",
        "ipvs",
        frontend=frontend,
    )
    for dp in reader.linked(ptr + service["destinations"], dest["n_list"]):
        try:
            if reader.pointer(dp + dest["svc"]) != ptr:
                continue
            target = reader.endpoint(dp, dest)
            if target and not ip_address(target[0]).is_unspecified:
                yield Evidence(
                    "IPVS Destination",
                    f"{target[0]} port {target[1]} (for {endpoint[0]}:{endpoint[1]}/{protocol}), "
                    f"ip_vs_dest VA {dp:#x}, virtual service VA {ptr:#x}",
                    "ipvs",
                    frontend=frontend,
                    destination=target,
                )
        except kernel.READ_ERRORS as exc:
            reader.issues.add(f"IPVS destination {dp:#x}: {kernel.failure_reason(exc)}")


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
                ("nftables", nftables(reader, net, frontends)),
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
        if scans:
            issues.extend(sorted(reader.issues))
    try:
        evidence.extend(bpf_maps(module))
    except (KeyError, *kernel.READ_ERRORS) as exc:
        issues.append(f"BPF maps: {kernel.failure_reason(exc)}")
    return evidence, issues
