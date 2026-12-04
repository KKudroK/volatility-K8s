"""Read IPv4 and IPv6 forwarding tables in an observed network namespace."""

import ipaddress
from typing import NamedTuple, Optional

from volatility3.framework.renderers import conversion
from volatility3.plugins.linux.volatility_k8s import kernel


class Route(NamedTuple):
    table: int
    destination: str
    source: Optional[str]
    gateway: Optional[str]
    device: Optional[int]
    ifindex: Optional[int]
    kind: int
    metric: int
    nexthop_known: bool


def embedded(obj, field):
    """Find a member that ISF may represent in a generated anonymous union."""
    if obj.has_member(field):
        return getattr(obj, field)
    for name in obj.vol.members:
        if name.startswith("unnamed"):
            union = getattr(obj, name)
            if union.has_member(field):
                return getattr(union, field)
    raise ValueError(f"{field} missing from routing symbols")


class Reader:
    def __init__(self, module):
        self.module = module
        self.layer = module.context.layers[module.layer_name]
        self.mask = self.layer.address_mask
        self.errors = set()
        self.pointer_size = module.get_type("pointer").size

    def obj(self, typename, address):
        return self.module.object(
            typename, offset=int(address) & self.mask, absolute=True
        )

    def address(self, obj):
        return obj.vol.offset & self.mask

    def pointer(self, address):
        return int(self.obj("pointer", address)) & self.mask

    def hlist(self, head, typename, member):
        link = int(head.first) & self.mask
        previous = self.address(head)
        offset = self.module.get_type(typename).relative_child_offset(member)
        next_offset = self.module.get_type("hlist_node").relative_child_offset("next")
        seen = set()
        while link:
            if link in seen or len(seen) >= 16384:
                raise ValueError("route list exceeded bounds")
            node = self.obj("hlist_node", link)
            if int(node.pprev) & self.mask != previous:
                raise ValueError("route list has a mismatched backlink")
            seen.add(link)
            yield self.obj(typename, link - offset)
            previous, link = link + next_offset, int(node.next) & self.mask

    def tables(self, netns, ipv6):
        try:
            ipv = netns.ipv6 if ipv6 else netns.ipv4
            address = int(ipv.fib_table_hash)
            if not address:
                return
            rules = "fib6_rules_ops" if ipv6 else "rules_ops"
            count = 256 if ipv.has_member(rules) else 1 if ipv6 else 2
            step = self.module.get_type("hlist_head").size
            typename, member, id_field = (
                ("fib6_table", "tb6_hlist", "tb6_id")
                if ipv6
                else ("fib_table", "tb_hlist", "tb_id")
            )
        except kernel.READ_ERRORS as exc:
            family = "IPv6" if ipv6 else "IPv4"
            self.errors.add(f"{family} table header: {kernel.failure_reason(exc)}")
            return
        for i in range(count):
            try:
                head = self.obj("hlist_head", address + i * step)
                for table in self.hlist(head, typename, member):
                    tid = int(getattr(table, id_field))
                    if tid & (count - 1) != i:
                        raise ValueError("route table is in the wrong hash bucket")
                    if table.has_member("tb_net") and int(
                        table.tb_net
                    ) & self.mask != self.address(netns):
                        raise ValueError("route table points to a different namespace")
                    yield table, tid
            except kernel.READ_ERRORS:
                self.errors.add("IPv6 table" if ipv6 else "IPv4 table")

    def v4_aliases(self, table):
        # Linux 6.8 fib_trie.c: trie.kv[0] is the sentinel, tnode[] and
        # hlist_head leaf occupy the same key_vector union.
        trie = self.obj("trie", table.tb_data)
        root = trie.kv[0]
        children = self.address(embedded(root, "leaf"))
        if int(root.pos) != 32 or int(root.bits):
            raise ValueError("invalid IPv4 trie root")
        stack = [(self.pointer(children), None, 0)]
        seen = set()
        slots = 0
        while stack:
            address, parent, index = stack.pop()
            if not address:
                continue
            if address in seen or len(seen) >= 65536:
                self.errors.add("IPv4 trie bounds")
                continue
            try:
                node = self.obj("key_vector", address)
                key, pos, bits = int(node.key), int(node.pos), int(node.bits)
                if not (0 <= pos <= 32 and 0 <= bits <= 16 and pos + bits <= 32):
                    raise ValueError("invalid IPv4 trie node")
                if parent is not None:
                    parent_key, parent_pos = parent
                    if (
                        key ^ parent_key
                    ) >> parent_pos != index or bits + pos > parent_pos:
                        raise ValueError("IPv4 trie child does not match slot")
                seen.add(address)
                leaf = embedded(node, "leaf")
                if pos == bits == 0:
                    for alias in self.hlist(leaf, "fib_alias", "fa_list"):
                        yield key, alias
                elif bits and slots + (1 << bits) <= 262144:
                    slots += 1 << bits
                    start = self.address(leaf)
                    for n in range(1 << bits):
                        try:
                            pointer = self.pointer(start + n * self.pointer_size)
                            if pointer:
                                stack.append((pointer, (key, pos), n))
                        except kernel.READ_ERRORS:
                            self.errors.add("IPv4 trie slot")
                else:
                    self.errors.add("IPv4 trie bounds")
            except (*kernel.READ_ERRORS, StopIteration):
                self.errors.add("IPv4 trie node")

    def v6_entries(self, table, null_entry):
        # RTN_RTINFO distinguishes a real route from an internal node's hint.
        stack = [(self.address(table.tb6_root), None)]
        seen = set()
        while stack:
            address, parent = stack.pop()
            if not address:
                continue
            if address in seen or len(seen) >= 65536:
                self.errors.add("IPv6 tree bounds")
                continue
            try:
                node = self.obj("fib6_node", address)
                if parent is not None and int(node.parent) & self.mask != parent:
                    raise ValueError("IPv6 tree child has an inconsistent parent")
                seen.add(address)
                for field in ("left", "right", "subtree"):
                    if node.has_member(field):
                        stack.append((int(getattr(node, field)) & self.mask, address))
                if not int(node.fn_flags) & 4:
                    continue
                pointer = node.leaf
                # ip6_fib.c initializes the table's root with a shared null
                # route sentinel even when RTN_RTINFO is already set.
                if parent is None and int(pointer) & self.mask == null_entry:
                    continue
                chain = set()
                while pointer:
                    pos = int(pointer) & self.mask
                    if pos in chain or len(chain) >= 4096:
                        raise ValueError("IPv6 route chain exceeds bounds")
                    chain.add(pos)
                    entry = pointer.dereference()
                    if (
                        int(entry.fib6_table) & self.mask != self.address(table)
                        or int(entry.fib6_node) & self.mask != address
                    ):
                        raise ValueError("IPv6 route does not belong to this node")
                    yield entry
                    pointer = entry.fib6_next
            except kernel.READ_ERRORS:
                self.errors.add("IPv6 tree node")

    def ipv6(self, address):
        return ipaddress.IPv6Address(self.layer.read(self.address(address), 16))

    def nexthops(self, entry, net, ipv6):
        obj = entry.nh if entry.has_member("nh") else None
        if obj:

            def resolve(pointer, allow_group=True):
                nh = pointer.dereference()
                if int(nh.net) & self.mask != self.address(net):
                    raise ValueError("nexthop belongs to a different namespace")
                if not nh.is_group:
                    info = embedded(nh, "nh_info").dereference()
                    if int(info.nh_parent) & self.mask != int(pointer) & self.mask:
                        raise ValueError("nexthop info backlink does not match")
                    yield embedded(info, "fib_nhc")
                    return
                group = embedded(nh, "nh_grp").dereference()
                count = int(group.num_nh)
                if not allow_group or not 0 < count <= 256:
                    raise ValueError("invalid nexthop group")
                step = self.module.get_type("nh_grp_entry").size
                for n in range(count):
                    item = self.obj(
                        "nh_grp_entry", self.address(group.nh_entries) + n * step
                    )
                    yield from resolve(item.nh, False)

            yield from resolve(obj)
            return

        count = 1 if ipv6 else int(entry.fib_nhs)
        if not 0 <= count <= 256:
            raise ValueError("invalid route nexthop count")
        typename = "fib6_nh" if ipv6 else "fib_nh"
        array = entry.fib6_nh if ipv6 else entry.fib_nh
        step = self.module.get_type(typename).size
        for n in range(count):
            nh = self.obj(typename, self.address(array) + n * step)
            yield nh.nh_common

    def emit(self, entry, net, table, dst, src, kind, metric, ipv6):
        emitted = False
        try:
            for nh in self.nexthops(entry, net, ipv6):
                family = int(nh.nhc_gw_family)
                gateway = None
                if family == 2:
                    gateway = conversion.convert_ipv4(int(nh.nhc_gw.ipv4))
                elif family == 10:
                    gateway = str(self.ipv6(nh.nhc_gw.ipv6))
                elif family:
                    raise ValueError("unknown gateway address family")
                dev = int(nh.nhc_dev) & self.mask or None
                yield Route(
                    table,
                    dst,
                    src,
                    gateway,
                    dev,
                    int(nh.nhc_oif) or None,
                    kind,
                    metric,
                    True,
                )
                emitted = True
        except (*kernel.READ_ERRORS, StopIteration):
            self.errors.add("route nexthop")
        if not emitted:
            yield Route(table, dst, src, None, None, None, kind, metric, False)

    def entries(self, net):
        for ipv6 in (False, True):
            for table, tid in self.tables(net, ipv6):
                if ipv6:
                    for entry in self.v6_entries(
                        table, int(net.ipv6.fib6_null_entry) & self.mask
                    ):
                        try:
                            dst = str(
                                ipaddress.IPv6Network(
                                    (
                                        self.ipv6(entry.fib6_dst.addr),
                                        int(entry.fib6_dst.plen),
                                    )
                                )
                            )
                            src = (
                                str(
                                    ipaddress.IPv6Network(
                                        (
                                            self.ipv6(entry.fib6_src.addr),
                                            int(entry.fib6_src.plen),
                                        )
                                    )
                                )
                                if entry.has_member("fib6_src") and entry.fib6_src.plen
                                else None
                            )
                            yield from self.emit(
                                entry,
                                net,
                                tid,
                                dst,
                                src,
                                int(entry.fib6_type),
                                int(entry.fib6_metric),
                                True,
                            )
                        except kernel.READ_ERRORS:
                            self.errors.add("IPv6 route")
                else:
                    try:
                        for key, alias in self.v4_aliases(table):
                            if int(alias.tb_id) != tid:
                                continue
                            try:
                                entry = alias.fa_info.dereference()
                                if int(entry.fib_net) & self.mask != self.address(net):
                                    raise ValueError(
                                        "route points to a different namespace"
                                    )
                                dst = str(
                                    ipaddress.IPv4Network(
                                        (key, 32 - int(alias.fa_slen))
                                    )
                                )
                                yield from self.emit(
                                    entry,
                                    net,
                                    tid,
                                    dst,
                                    None,
                                    int(alias.fa_type),
                                    int(entry.fib_priority),
                                    False,
                                )
                            except kernel.READ_ERRORS:
                                self.errors.add("IPv4 route")
                    except (*kernel.READ_ERRORS, StopIteration):
                        self.errors.add("IPv4 trie")


def collect(module, address):
    reader = Reader(module)
    routes = {}
    try:
        for entry in reader.entries(reader.obj("net", address)):
            routes.setdefault(entry, None)
    except kernel.READ_ERRORS:
        reader.errors.add("route table")
    return list(routes), sorted(reader.errors)
