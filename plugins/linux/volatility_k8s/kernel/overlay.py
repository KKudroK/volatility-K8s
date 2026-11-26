"""Identify an OverlayFS upper layer from its in-memory type information."""

from volatility3.framework.objects import utility
from volatility3.plugins.linux.volatility_k8s import kernel

MEMBERS = {
    "ovl_fs": ("layers",),
    "ovl_layer": ("mnt",),
    "ovl_inode": ("vfs_inode", "__upperdentry"),
}


def split_btf_fields(module, table, members=MEMBERS):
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
        if struct not in members:
            continue
        if struct in fields:
            return {}
        n = int(typ.info) & 0xFFFF
        entries = module.object(
            "array",
            offset=int(typ) + module.get_type("btf_type").size,
            absolute=True,
            count=n,
            subtype=module.get_type("btf_member"),
        )
        offsets = {}
        for m in entries:
            key = name(int(m.name_off))
            bits = int(m.offset)
            if key in members[struct] and bits % 8 == 0 and bits < 1 << 24:
                offsets[key] = bits // 8
        if set(offsets) == set(members[struct]):
            fields[struct] = offsets
    return fields if fields.keys() == members.keys() else {}


def layout(module, module_name="overlay", members=MEMBERS):
    try:
        if all(module.has_type(t) for t in members):
            return {
                t: {k: module.get_type(t).relative_child_offset(k) for k in fields}
                for t, fields in members.items()
            }
        if module.has_symbol("btf_modules"):
            head = module.object_from_symbol("btf_modules").cast("list_head")
            for entry in head.to_list(module.symbol_table_name + "!btf_module", "list"):
                if utility.array_to_string(entry.module.name) == module_name:
                    return split_btf_fields(module, entry.btf, members)
    except (*kernel.READ_ERRORS, UnicodeError, KeyError):
        pass
    return {}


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
