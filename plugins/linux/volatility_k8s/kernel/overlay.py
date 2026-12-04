"""Identify an OverlayFS upper layer from its in-memory type information."""

from functools import lru_cache

from volatility3.framework.objects import utility
from volatility3.plugins.linux.volatility_k8s import kernel

MEMBERS = {
    "ovl_fs": ("layers",),
    "ovl_layer": ("mnt",),
    "ovl_inode": ("vfs_inode", "__upperdentry"),
}


OPTION_FIELDS = {
    "ovl_fs": ("config", "numlayer", "numdatalayer"),
    "ovl_config": ("upperdir", "workdir", "lowerdir", "lowerdirs"),
}


@lru_cache(maxsize=16)
def _btf_structs(module, address):
    # Key by the analysis module as well as VA: different dumps can reuse VAs.
    table = module.object("btf", offset=address, absolute=True)
    # Linux kernel/bpf/btf.c btf_type_by_id and btf_str_by_offset. Read the
    # kernel's decoded type index and its base/module string tables via the ISF.
    layer = module.context.layers[module.layer_name]
    strings = bytearray()
    for source in (table.base_btf, table):
        if not source or int(source.start_str_off) != len(strings):
            return {}
        size = int(source.hdr.str_len)
        if not 0 < size <= 32 << 20:
            return {}
        strings.extend(layer.read(int(source.strings), size))

    def name(off):
        end = strings.find(b"\0", off, off + 128)
        return strings[off:end].decode("ascii") if 0 <= off < end else ""

    count = int(table.nr_types)
    if not 0 < count <= int(table.data_size) // 12 + 1:
        return {}
    types = utility.array_of_pointers(
        table.types.dereference(), count, module.get_type("btf_type"), module.context
    )
    fields = {}
    for typ in types:
        if not typ or (int(typ.info) >> 24) & 31 != 4:
            continue
        struct = name(int(typ.name_off))
        if not struct:
            continue
        if struct in fields:
            fields[struct] = None
            continue
        fields[struct] = (int(typ), int(typ.info))
    return strings, fields


@lru_cache(maxsize=512)
def _btf_members(module, address, struct):
    decoded = _btf_structs(module, address)
    if not decoded:
        return {}
    strings, types = decoded
    if not types.get(struct):
        return {}
    pointer, info = types[struct]
    entries = module.object(
        "array",
        offset=pointer + module.get_type("btf_type").size,
        absolute=True,
        count=info & 0xFFFF,
        subtype=module.get_type("btf_member"),
    )
    offsets = {}
    for member in entries:
        off = int(member.name_off)
        end = strings.find(b"\0", off, off + 128)
        if not 0 <= off < end:
            continue
        name = strings[off:end].decode("ascii")
        bits = int(member.offset)
        width = bits >> 24 if info >> 31 else 0
        if width:
            offsets[name] = (bits & 0xFFFFFF, width)
        elif bits % 8 == 0:
            offsets[name] = bits // 8
    return offsets


def split_btf_fields(module, table, members=MEMBERS, *, partial=False, bitfields=False):
    fields = {}
    for struct, requested in members.items():
        offsets = _btf_members(module, int(table), struct)
        fields[struct] = {
            k: offsets[k]
            for k in requested
            if k in offsets and (bitfields or isinstance(offsets[k], int))
        }
    if partial or all(fields[t].keys() == set(keys) for t, keys in members.items()):
        return fields
    return {}


def layout(
    module, module_name="overlay", members=MEMBERS, *, partial=False, bitfields=False
):
    result = {}
    missing = {}
    for typename, keys in members.items():
        offsets = {}
        if module.has_type(typename):
            typ = module.get_type(typename)
            for key in keys:
                try:
                    offset = typ.relative_child_offset(key)
                    if bitfields:
                        field = typ.child_template(key).vol
                        if "start_bit" in field:
                            offset = (
                                offset * 8 + field.start_bit,
                                field.end_bit - field.start_bit,
                            )
                    offsets[key] = offset
                except (*kernel.READ_ERRORS, KeyError):
                    continue
        result[typename] = offsets
        if absent := set(keys) - offsets.keys():
            missing[typename] = absent
    if missing:
        try:
            if module.has_symbol("btf_modules"):
                head = module.object_from_symbol("btf_modules").cast("list_head")
                for entry in head.to_list(
                    module.symbol_table_name + "!btf_module", "list"
                ):
                    if utility.array_to_string(entry.module.name) == module_name:
                        extra = split_btf_fields(
                            module,
                            entry.btf,
                            missing,
                            partial=True,
                            bitfields=bitfields,
                        )
                        for typename, offsets in extra.items():
                            result[typename].update(offsets)
                        break
        except (*kernel.READ_ERRORS, KeyError, RecursionError):
            pass
    if all(set(keys) == result[t].keys() for t, keys in members.items()):
        return result
    return {t: offsets for t, offsets in result.items() if offsets} if partial else {}


def upper_root(module, root, fields):
    if not fields or root != root.d_sb.s_root:
        return None

    def pointer(addr):
        return int(module.object("pointer", offset=addr, absolute=True))

    # Both the overlay superblock's first layer and its root inode must lead to
    # the same writable mount root. An alias or a lower layer cannot supply it.
    try:
        layers = pointer(int(root.d_sb.s_fs_info) + fields["ovl_fs"]["layers"])
        if layers:
            addr = pointer(layers + fields["ovl_layer"]["mnt"])
            if addr:
                real = module.object("vfsmount", offset=addr, absolute=True)
                ovl = fields["ovl_inode"]
                upper = pointer(
                    int(root.d_inode) - ovl["vfs_inode"] + ovl["__upperdentry"]
                )
                if (
                    upper
                    and upper == int(real.mnt_root)
                    and real.mnt_sb == real.mnt_root.d_sb
                    and not int(real.mnt_flags) & 64
                ):
                    return real
    except kernel.READ_ERRORS:
        pass
    return None


def mount_options(module, root, fields):
    """Read the same in-memory paths that the kernel exposes via show_options."""
    config = fields.get("ovl_config", {})
    fs = fields.get("ovl_fs", {})
    if not config or "config" not in fs:
        return {}

    layer = module.context.layers[module.layer_name]

    def value(typename, address):
        return int(module.object(typename, offset=address, absolute=True))

    def text(address):
        try:
            address = value("pointer", address)
            if address:
                data = bytearray()
                # Keep the legacy colon-separated lowerdir option intact.
                while len(data) < 1 << 20:
                    size = min(256, layer.page_size - address % layer.page_size)
                    raw = layer.read(address, size)
                    head, end, _ = raw.partition(b"\x00")
                    data.extend(head)
                    if end:
                        return data.decode("utf-8", "surrogateescape") or None
                    if len(raw) != size:
                        break
                    address += size
        except kernel.READ_ERRORS:
            pass
        return None

    try:
        private = int(root.d_sb.s_fs_info)
        if not private:
            return {}
        options = private + fs["config"]
    except kernel.READ_ERRORS:
        return {}

    result = {}
    for name, field in (
        ("UpperDir", "upperdir"),
        ("WorkDir", "workdir"),
        ("LowerDir", "lowerdir"),
    ):
        if field in config:
            path = text(options + config[field])
            if path:
                result[name] = (path,)

    if "lowerdirs" in config:
        # Linux 6.18 fs/overlayfs/params.c: lowerdirs[0] holds legacy
        # lowerdir=. With lowerdir+/datadir+ the remaining slots start at 1.
        try:
            array = value("pointer", options + config["lowerdirs"])
            if not array:
                return result
            if legacy := text(array):
                result["LowerDir"] = (legacy,)
            elif (
                not value("pointer", array)
                and {"numlayer", "numdatalayer"} <= fs.keys()
            ):
                count = value("unsigned int", private + fs["numlayer"])
                ndata = value("unsigned int", private + fs["numdatalayer"])
                if 0 <= ndata < count <= 501:
                    size = module.get_type("pointer").size
                    lower = tuple(text(array + i * size) for i in range(1, count))
                    result["LowerDir"] = lower[: count - ndata - 1]
                    if ndata:
                        result["DataDir"] = lower[-ndata:]
        except kernel.READ_ERRORS:
            pass
    return result
