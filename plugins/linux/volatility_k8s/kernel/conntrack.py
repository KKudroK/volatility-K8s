"""Read the Linux netfilter connection table from a memory image."""

from ipaddress import ip_address
from itertools import islice

from volatility3.framework.objects import utility
from volatility3.framework.symbols.linux.utilities import modules
from volatility3.plugins.linux.volatility_k8s import kernel

_SYMBOLS = {"nf_conntrack_hash": "pointer", "nf_conntrack_htable_size": "unsigned int"}
_MAX_BUCKETS = 1 << 20
_MAX_WALKED_NODES = 1 << 19
_MAX_CHAIN = 128

# Linux include/uapi/linux/netfilter/nf_conntrack_common.h.
IPS_SRC_NAT = 1 << 4
IPS_DST_NAT = 1 << 5


def _symbol_addresses(context, module, layer):
    return symbol_addresses(context, module, layer, "nf_conntrack", _SYMBOLS)


def symbol_addresses(context, module, layer, owner, symbols):
    # As in rrudrok network.rs find_module_symbols, use vmlinux first and
    # resolve missing names from the live module's kallsyms.
    mask = layer.address_mask
    addresses = {
        name: module.get_absolute_symbol_address(name) & mask
        for name in symbols
        if module.has_symbol(name)
    }
    requested = set(symbols)
    if addresses.keys() == requested:
        return addresses

    loaded = next(
        (
            entry
            for entry in islice(
                modules.Modules.list_modules(context, module.name), 2048
            )
            if utility.array_to_string(entry.name) == owner
        ),
        None,
    )
    if loaded is None:
        raise ValueError(f"missing {owner} globals in vmlinux and loaded modules")

    symtab, strtab, count = (
        loaded.section_symtab,
        loaded.section_strtab,
        loaded.num_symtab,
    )
    if not symtab or not strtab or count is None or not 0 < count <= 200_000:
        raise ValueError(f"invalid {owner} module kallsyms")
    # The pointer's ISF subtype supplies native ELF layout and byte order.
    sym_type = module.get_type(symtab.vol.subtype.vol.type_name)
    if not _in_range(int(symtab), count * sym_type.size, mask):
        raise ValueError(f"{owner} module symbol table exceeds the address space")
    table = module.object(
        "array", offset=int(symtab), absolute=True, subtype=sym_type, count=count
    )
    names = {name.encode(): name for name in requested - addresses.keys()}
    name_bytes = max(map(len, names)) + 1
    for entry in table:
        try:
            name_offset = int(entry.st_name)
            addr = int(entry.st_value) & mask
            if not addr or not 0 <= name_offset < (16 << 20):
                continue
            name_address = int(strtab) + name_offset
            if not _in_range(name_address, name_bytes, mask):
                continue
            data = utility.gather_contiguous_bytes_from_address(
                context, layer, name_address, name_bytes
            )
        except kernel.READ_ERRORS:
            continue
        raw, terminator, _ = data.partition(b"\0")
        if terminator and (name := names.get(raw)):
            if name in addresses and addresses[name] != addr:
                raise ValueError(f"conflicting addresses for {name}")
            addresses[name] = addr

    if missing := requested - addresses.keys():
        raise ValueError(
            f"missing {owner} module symbols: {', '.join(sorted(missing))}"
        )
    return addresses


def _in_range(address, size, mask):
    return 0 < address <= address + size - 1 <= mask


def _bucket_heads(layer, base, count, head, pointer):
    stride = head.size
    width = pointer.length
    first_offset = head.relative_child_offset("first")
    bucket = 0
    while bucket < count:
        address = base + bucket * stride + first_offset
        # Read only the observed page's bucket heads. A missing page should
        # leave tables from neighboring pages available.
        room = layer.page_size - address % layer.page_size
        take = min(count - bucket, max(1, (room - width) // stride + 1))
        length = (take - 1) * stride + width
        try:
            data = layer.read(address, length)
        except kernel.READ_ERRORS:
            data = b""
        for pos in range(take):
            offset = pos * stride
            entry = data[offset : offset + width]
            value = (
                int.from_bytes(entry, pointer.byteorder)
                if len(entry) == width
                else None
            )
            yield bucket + pos, address + offset, value
        bucket += take


def _nodes(module, layer, bucket, link, pointer, node_type, pointer_size):
    # Linux include/linux/list_nulls.h encodes the bucket in the low-bit
    # nulls marker. The backlink identifies the preceding pointer field.
    if pointer is None:
        raise ValueError("unreadable bucket head")
    next_offset = node_type.relative_child_offset("next")
    seen = set()
    while not pointer & 1:
        address = pointer & layer.address_mask
        if (
            not _in_range(address, node_type.size, layer.address_mask)
            or address % pointer_size
            or address in seen
            or len(seen) >= _MAX_CHAIN
        ):
            raise ValueError(
                f"invalid, repeated, or excessive bucket link at {address:#x}"
            )
        seen.add(address)
        node = module.object("hlist_nulls_node", offset=address, absolute=True)
        if int(node.pprev) & layer.address_mask != link:
            raise ValueError(f"inconsistent bucket backlink at {address:#x}")
        yield address
        link, pointer = address + next_offset, int(node.next)
    if pointer >> 1 != bucket:
        raise ValueError("bucket terminator identifies a different bucket")


def _optional(read):
    try:
        return read()
    except kernel.READ_ERRORS:
        return None


def _endpoint(layer, side, address_size):
    address = str(ip_address(layer.read(side.u3.vol.offset, address_size)))
    port = int.from_bytes(layer.read(side.u.all.vol.offset, 2), "big")
    return address, port


def _tuple(layer, value, direction):
    if int(value.dst.dir) != direction:
        raise ValueError("conntrack tuple direction disagrees with tuplehash slot")
    family = {2: 4, 10: 6}.get(int(value.src.l3num))
    protocol = int(value.dst.protonum)
    if family is None or protocol not in (6, 17, 132):
        return None
    size = 4 if family == 4 else 16
    return (
        family,
        protocol,
        (*_endpoint(layer, value.src, size), *_endpoint(layer, value.dst, size)),
    )


def _zone(conn):
    # Linux nf_ct_zone_id uses zone.dir as a bitmask. A directional
    # nonzero zone cannot be represented as one common scope.
    zone = conn.zone
    zone_id, direction, flags = int(zone.id), int(zone.dir), int(zone.flags)
    if not flags and direction in (1, 2, 3) and (zone_id == 0 or direction == 3):
        return zone_id
    return None


def _zones_disabled(module, conn_type):
    if conn_type.has_member("zone"):
        return False
    # New kernels store zone inline. Older ones may keep it in an extension.
    # A complete extension enum with no zone, along with the inline layout,
    # corroborates the default zone in either build (nf_ct_zone_id).
    choices = module.get_enumeration("nf_ct_ext_id").vol.choices
    return "NF_CT_EXT_NUM" in choices and "NF_CT_EXT_ZONE" not in choices


def _record(module, layer, address, zones_disabled):
    conn = module.object("nf_conn", offset=address, absolute=True)
    original = _tuple(layer, conn.tuplehash[0].tuple, 0)
    if original is None:
        return None
    family, protocol, endpoints = original
    reply = _optional(lambda: _tuple(layer, conn.tuplehash[1].tuple, 1))
    netns_address = _optional(lambda: int(conn.ct_net.net) & layer.address_mask) or None
    netns_inum = None
    if netns_address:
        netns_inum = _optional(
            lambda: (
                int(module.object("net", offset=netns_address, absolute=True).ns.inum)
                or None
            )
        )
    record = {
        "address": address,
        "family": family,
        "protocol": protocol,
        "original": endpoints,
        "reply": reply[2]
        if reply is not None and reply[:2] == (family, protocol)
        else None,
        "netns_address": netns_address,
        "netns_inum": netns_inum,
        "zone": 0 if zones_disabled else _optional(lambda: _zone(conn)),
        "status": _optional(lambda: int(conn.status)),
    }
    if protocol == 6:
        state = _optional(
            lambda: module.get_enumeration("tcp_conntrack").lookup(
                int(conn.proto.tcp.state)
            )
        )
        if state:
            record["tcp_state"] = state.removeprefix("TCP_CONNTRACK_")
    return record


def collect(context, module):
    """Return TCP/UDP/SCTP observations and any limit on table enumeration."""
    layer = context.layers[module.layer_name]
    mask = layer.address_mask
    records = []
    try:
        symbols = _symbol_addresses(context, module, layer)
        base, count = (
            int(module.object(typ, offset=symbols[name], absolute=True))
            for name, typ in _SYMBOLS.items()
        )
        head = module.get_type("hlist_nulls_head")
        node_type = module.get_type("hlist_nulls_node")
        pointer = head.child_template("first").vol.data_format
        first = head.relative_child_offset("first")
        if (
            not 0 < count <= _MAX_BUCKETS
            or pointer.length not in (4, 8)
            or not 0 <= first <= head.size - pointer.length
            or not _in_range(base, count * head.size, mask)
            or (base + first) % pointer.length
        ):
            raise ValueError("invalid or excessive nf_conntrack hash table")

        hash_type = module.get_type("nf_conntrack_tuple_hash")
        hash_node = hash_type.relative_child_offset("hnnode")
        conn_type = module.get_type("nf_conn")
        hash_array = conn_type.relative_child_offset("tuplehash")
    except kernel.READ_ERRORS as exc:
        return records, kernel.failure_reason(exc)

    # As in rrudrok network.rs scan_conntrack, undo the tuplehash offset
    # and direction stride to get one nf_conn address for both list links.
    zones_disabled = _optional(lambda: _zones_disabled(module, conn_type)) is True
    seen = set()
    limitation = None
    incomplete_buckets = 0
    walked = 0
    for bucket, link, head_value in _bucket_heads(layer, base, count, head, pointer):
        bucket_error = None
        try:
            for address in _nodes(
                module, layer, bucket, link, head_value, node_type, pointer.length
            ):
                walked += 1
                if walked > _MAX_WALKED_NODES:
                    break
                try:
                    hash_address = address - hash_node
                    if not _in_range(hash_address, hash_type.size, mask):
                        raise ValueError(
                            f"invalid tuplehash address at {hash_address:#x}"
                        )
                    entry = module.object(
                        "nf_conntrack_tuple_hash", offset=hash_address, absolute=True
                    )
                    direction = int(entry.tuple.dst.dir)
                    if direction not in (0, 1):
                        raise ValueError(
                            f"unexpected tuplehash direction at {hash_address:#x}"
                        )
                    conn_address = (
                        hash_address - hash_array - direction * hash_type.size
                    )
                    if not _in_range(conn_address, conn_type.size, mask):
                        raise ValueError(
                            f"invalid nf_conn address at {conn_address:#x}"
                        )
                    if conn_address not in seen:
                        seen.add(conn_address)
                        if record := _record(
                            module, layer, conn_address, zones_disabled
                        ):
                            records.append(record)
                except kernel.READ_ERRORS as exc:
                    bucket_error = bucket_error or kernel.failure_reason(exc)
        except kernel.READ_ERRORS as exc:
            bucket_error = bucket_error or kernel.failure_reason(exc)
        if bucket_error:
            incomplete_buckets += 1
            limitation = limitation or f"bucket {bucket}: {bucket_error}"
        if walked > _MAX_WALKED_NODES:
            break
    if limitation:
        limitation = (
            f"{incomplete_buckets} incomplete nf_conntrack buckets. First {limitation}"
        )
    if walked > _MAX_WALKED_NODES:
        limitation = "; ".join(
            filter(None, (limitation, "nf_conntrack hash node limit reached"))
        )
    return records, limitation
