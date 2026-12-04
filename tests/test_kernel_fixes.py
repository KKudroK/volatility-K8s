"""Offline regression checks for kernel readers on partial memory images."""

from ipaddress import ip_address
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import Mock

import pytest
from volatility3.plugins import linux as linux_plugins

# Register the worktree before loading the Volatility plugin namespace.
linux_plugins.__path__ = [
    str(Path(__file__).resolve().parents[1] / "plugins" / "linux"),
    *linux_plugins.__path__,
]
from volatility3.plugins.linux.volatility_k8s import kernel, workload_index  # noqa: E402
from volatility3.plugins.linux.volatility_k8s.kernel import (  # noqa: E402
    cgroups,
    conntrack,
    credentials,
    dataplane,
    kubelet,
    lsm,
    mounts,
    namespaces,
    networking,
    overlay,
    routes,
    tasks,
    vfs,
)


class Obj(NS):
    def has_member(self, key):
        return hasattr(self, key)


class Ptr(int):
    def __new__(cls, address, **attrs):
        value = super().__new__(cls, address)
        value.vol = Obj(offset=address, layer_name="ram")
        value.__dict__.update(attrs)
        return value

    def is_readable(self):
        return True

    def dereference(self):
        return self

    def has_member(self, key):
        return hasattr(self, key)

    def get_symbol_table_name(self):
        return "linux"

    def is_root(self):
        return self == self.d_parent


def dentry(address, name, parent=None, **attrs):
    data = name.encode()
    layer = Obj(read=lambda _, size: data[:size])
    entry = Ptr(
        address,
        d_name=Obj(
            len=len(data),
            name=1,
            vol=Obj(layer_name="ram"),
            _context=Obj(layers={"ram": layer}),
        ),
        d_hash=Obj(pprev=1),
        **attrs,
    )
    entry.d_parent = entry if parent is None else parent
    return entry


MASK = 0xFFFFFFFF


def test_partial_catalog_keeps_files_and_namespace_error(monkeypatch):
    root = dentry(100, "/")
    inode = Ptr(
        20, i_sb=5, is_valid=lambda: True, is_link=False, is_dir=False, is_reg=True
    )
    child = dentry(200, "meta", root, d_inode=inode)
    tree = mounts.Geometry(
        (30, 10, 100),
        {10: Obj(sb=5, root_dentry=100)},
        {},
        lambda address: (100, "meta"),
        "Repeated node in mount namespace tree",
    )
    ns = Ptr(30)
    task = Obj(
        fs=Obj(get_root_mnt=lambda: 10, get_root_dentry=lambda: 100),
        nsproxy=Obj(mnt_ns=ns),
    )
    monkeypatch.setattr(mounts.Catalog, "read_geometry", lambda *a: tree)
    monkeypatch.setattr(mounts, "iter_subdirs", lambda *_: [child])
    module = Obj(layer_name="ram", object=lambda *a, **kw: root)
    catalog = mounts.Catalog(
        Obj(layers={"ram": Obj(address_mask=MASK)}), module, {42: Obj(pid=1, task=task)}
    )
    assert catalog.errors[42] == tree.incomplete
    assert tree.visible(10, 200) == "/meta"
    assert catalog.file_at(42, "/meta") is inode
    tree.children[10, 200] = [15, 16]
    assert tree.visible(10, 200) is None and catalog.file_at(42, "/meta") is None
    tree.children[10, 200] = [17]
    assert catalog.file_at(42, "/meta") is None
    tree.children.clear()
    tree.mounts.clear()
    assert tree.visible(10, 100) is None and catalog.file_at(42, "/meta") is None


def test_visibility_and_walk_failures_are_local(monkeypatch):
    tree = mounts.Geometry(
        (1, 2, 3), {2: Obj(root_dentry=3)}, {}, lambda a: (9 if a == 8 else 8, "loop")
    )
    assert tree.visible(2, 8) is None
    tree.parent_data = Mock(side_effect=RecursionError)
    assert tree.visible(2, 8) is None
    monkeypatch.setattr(mounts, "iter_subdirs", Mock(side_effect=RecursionError))
    root = dentry(3, "/", d_inode=Ptr(6, is_reg=False, is_dir=True, i_sb=4))
    assert list(mounts.walk_dentries(root, 4, "/", MASK)) == []
    assert mounts.file_at(tree, root, "/foo", MASK) is None
    cat = object.__new__(mounts.Catalog)
    cat.by_task, cat.module, cat.mask = (
        {9: tree},
        Obj(object=Mock(side_effect=RecursionError)),
        MASK,
    )
    assert cat.file_at(9, "/foo") is None
    assert (
        mounts.symlink_target(
            Obj(i_size=1, has_member=Mock(side_effect=RecursionError))
        )
        is None
    )


@pytest.mark.parametrize("kind", ["list", "hlist", "union"])
def test_subdirs_layout_bound_and_cycle(kind):
    head = Ptr(80)
    root = dentry(160, "/")
    root._context = Obj(
        symbol_space=Obj(
            get_type=lambda _: Obj(
                relative_child_offset=lambda k: {"d_child": 8, "d_sib": 8, "d_u": 8}[k]
            )
        ),
        object=lambda _, layer_name, offset: offset,
    )
    links = [Ptr(208), Ptr(408)]
    if kind == "hlist":
        root.d_sib, root.d_children = 1, head
        head.first = links[0]
    else:
        setattr(root, "d_child" if kind == "list" else "d_u", 1)
        root.d_subdirs = head
        head.next, head.prev = links
    for i, link in enumerate(links):
        link.pprev = link.prev = head if i == 0 else links[i - 1]
    links[0].next = links[1]
    links[1].next = 0 if kind == "hlist" else head
    assert list(mounts.iter_subdirs(root, MASK, limit=2)) == [200, 400]
    with pytest.raises(ValueError, match="excessive"):
        list(mounts.iter_subdirs(root, MASK, limit=1))
    links[1].next = links[0]
    with pytest.raises(ValueError, match="sibling chain"):
        list(mounts.iter_subdirs(root, MASK))


def test_mountinfo_guard_and_namespace_counts(monkeypatch):
    root = dentry(50, "/")
    m = Ptr(
        100,
        mnt=Ptr(120),
        get_mnt_root=lambda: root,
        mnt_mountpoint=root,
        get_mnt_sb=lambda: 7,
    )
    m.mnt_parent = m
    m.has_parent = lambda: m.mnt_parent != m
    cat = object.__new__(mounts.Catalog)
    cat.mask = MASK
    cat.mount_points = lambda *a: [m]
    info = Mock(return_value=Obj(mnt_type="xfs"))
    monkeypatch.setattr(mounts.mountinfo.MountInfo, "get_mountinfo", info)
    for ns in (Obj(list=1, mounts=3), Obj(nr_mounts=3, mounts=Obj(rb_node=0))):
        tree = cat.read_geometry((1, 120, 50), ns, None, None)
        assert "1 of 3" in tree.incomplete and tree.mounts[120].info
    second = Ptr(
        300, mnt=Ptr(320), mnt_mountpoint=root, get_mnt_root=lambda: root, mnt_parent=m
    )
    m.mnt_parent = second
    tree = cat.read_geometry((1, 120, 50), Obj(), None, None)
    assert "mount parents" in tree.incomplete and tree.mounts[120].info is None
    m.mnt_parent = m
    m.has_parent = lambda: m.mnt_parent != m
    m.mnt_mountpoint = dentry(60, "cycle", root)
    root.d_parent = m.mnt_mountpoint
    tree = cat.read_geometry((1, 120, 50), Obj(), None, None)
    assert "dentry parents" in tree.incomplete and info.call_count == 2


def test_dentry_name_bounds():
    entry = dentry(1, "abc")
    assert kernel.dentry_name(entry) == "abc"
    layer = entry.d_name._context.layers["ram"]
    layer.read = Mock(return_value=b"x" * 255)
    entry.d_name.len = 4000
    assert kernel.dentry_name(entry) == ""
    layer.read.assert_called_once_with(1, 255)
    for bad in (0, -1, 4097):
        entry.d_name.len = bad
        assert not kernel.dentry_name(entry)
    assert layer.read.call_count == 1


def path_fixture(name, fs, *, attached, deleted=False):
    inode = Ptr(
        44, i_ino=401, i_nlink=int(not deleted), is_valid=lambda: True, i_mode=0
    )
    root = dentry(10, "/", d_inode=inode)
    parent = dentry(12, "etc", root, d_inode=inode)
    entry = dentry(
        14,
        name,
        parent if attached else None,
        d_inode=inode,
        d_sb=Obj(s_type=Obj(name=fs)),
    )
    mnt = Ptr(
        101, get_mnt_root=lambda: root if attached else entry, has_parent=lambda: False
    )
    mnt.is_equal = lambda other: mnt == other
    task = Obj(
        fs=Obj(
            get_root_dentry=lambda: root,
            get_root_mnt=lambda: mnt if attached else Ptr(111),
        )
    )
    return task, Obj(
        get_dentry=lambda: entry, get_vfsmnt=lambda: mnt, get_inode=lambda: inode
    )


@pytest.mark.parametrize(
    "name,fs,expected",
    [
        ("memfd:edge-secret", "tmpfs", "memfd:edge-secret"),
        ("", "pipefs", "pipe:[401]"),
        ("socket:", "sockfs", "socket:[401]"),
        ("[eventfd]", "anon_inodefs", "anon_inode:[eventfd]"),
        ("anon_inode:[eventpoll]", "anon_inodefs", "anon_inode:[eventpoll]"),
        ("cache", "tmpfs", "detached:cache"),
        ("", "nsfs", "ns:[401]"),
    ],
)
def test_pseudo_file_paths(monkeypatch, name, fs, expected):
    monkeypatch.setattr(vfs.utility, "pointer_to_string", lambda p, n: p)
    task, file = path_fixture(name, fs, attached=False, deleted=True)
    assert (
        vfs.file_path(task, file) == expected + " " + vfs.linux.LinuxUtilities.deleted
    )


def test_real_file_paths_deleted_and_detached(monkeypatch):
    for deleted in (False, True):
        task, file = path_fixture("hosts", "overlay", attached=True, deleted=deleted)
        expected = (
            " /etc/hosts " + vfs.linux.LinuxUtilities.deleted
            if deleted
            else "/etc/hosts"
        )
        assert vfs.file_path(task, file) == expected
        # Cross a bind mount before reaching /etc.
        original = file.get_vfsmnt()
        bound = Ptr(
            321,
            get_mnt_root=file.get_dentry,
            is_equal=lambda other: False,
            has_parent=lambda: True,
            get_dentry_parent=file.get_dentry,
            get_vfsmnt_parent=lambda: original,
        )
        file.get_vfsmnt = lambda: bound
        assert vfs.file_path(task, file) == expected
    task, file = path_fixture("/", "ext4", attached=False)
    monkeypatch.setattr(vfs.utility, "pointer_to_string", lambda p, n: p)
    monkeypatch.setattr(vfs, "files_for_task", lambda *a: [(3, file)])
    (desc,) = vfs.descriptors(None, None, task, {})
    assert not desc.path and "did not reach task root" in desc.path_error and desc.inode


class Slots:
    def __init__(self):
        self.visits = []

    def __getitem__(self, number):
        self.visits.append(number)
        if number in (8, 9, 33):
            raise ValueError("unreadable slot")
        return number + 1


@pytest.mark.parametrize("bitmap", ["sparse", "short", "missing", "unreadable"])
def test_fd_bitmap_and_exact_errors(bitmap):
    slots = Slots()
    fd = Ptr(100)
    fd.vol.native_layer_name, fd.vol.subtype = "ram", Obj(size=8)
    table = Obj(fd=fd, max_fds=512)
    if bitmap != "missing":
        table.open_fds = 8192
    data = bytearray(64)
    for n in (0, 8, 9, 33, 511):
        data[n // 8] |= 1 << (n % 8)
    read = Mock(return_value=data if bitmap == "sparse" else b"")
    if bitmap == "unreadable":
        read.side_effect = ValueError()
    ctx = Obj(
        object=lambda *a, **kw: slots, layers={"ram": Obj(address_mask=MASK, read=read)}
    )
    found = []
    with pytest.raises(ValueError) as exc:
        found.extend(vfs.files_for_task(ctx, "linux", Obj(files=table), {}))
    assert "[8, 10)" in str(exc.value) and "[33, 34)" in str(exc.value)
    assert slots.visits == (
        [0, 8, 9, 33, 511] if bitmap == "sparse" else list(range(512))
    )
    assert found[-1] == (511, 512)


def test_fd_cap_after_last_entry_with_diagnostics():
    fd = Ptr(100)
    fd.vol.native_layer_name, fd.vol.subtype = "ram", Obj(size=8)
    slots = Slots()
    table = Obj(fd=fd, max_fds=1048576, open_fds=800)
    bits = bytearray(62500)
    bits[0], bits[1], bits[-1] = 1, 1, 128
    ctx = Obj(
        object=lambda *a, **kw: slots,
        layers={"ram": Obj(address_mask=MASK, read=lambda *_: bits)},
    )
    found = []
    with pytest.raises(ValueError, match="500000 of 1048576") as exc:
        found.extend(vfs.files_for_task(ctx, "t", Obj(files=table), {}))
    assert found == [(0, 1), (499999, 500000)] and "[8, 9)" in str(exc.value)
    ctx.layers["ram"].address_mask = 4095
    with pytest.raises(ValueError, match="address space"):
        list(vfs.files_for_task(ctx, "t", Obj(files=table), {}))
    table.max_fds = 0
    with pytest.raises(ValueError, match="maximum FD count"):
        list(vfs.files_for_task(ctx, "t", Obj(files=table), {}))


@pytest.mark.parametrize("missing", [True, False])
def test_read_inode_retains_folio_tail_issue(monkeypatch, missing):
    head = Obj(
        vol=Obj(offset=20, size=8, layer_name="ram", type_name="page"),
        has_member=lambda _: not missing,
        get_content=lambda: b"abcd",
    )
    inode = Obj(
        vol=Obj(layer_name="ram"),
        i_size=8,
        _context=Obj(
            layers={"ram": Obj(page_size=4, address_mask=MASK)},
            object=lambda *a, **kw: Obj(compound_head=99),
        ),
    )

    def pages(obj, count, issues):
        for i, page in vfs.xarray_folio_parts(obj, head, 0, count, issues):
            yield i, page, 0, head

    monkeypatch.setattr(vfs, "cache_pages", pages)
    monkeypatch.setattr(vfs, "page_flag", lambda *a: True)
    cached = vfs.read_inode(inode)
    assert cached.ranges == ((0, b"abcd"),) and cached.missing == ((4, 8),)
    assert len(cached.issues) == 1 and "tail" in cached.issues[0]


@pytest.mark.parametrize(
    "args,root",
    [
        (["--config", "/cfg"], "/custom"),
        (["--config=/cfg"], "/custom"),
        (["--config=/cfg", "--cgroup-root=/flag"], "/flag"),
        (["--cgroups-per-qos=false", "--config=/cfg"], None),
    ],
)
def test_kubelet_config_and_executable_walk(monkeypatch, args, root):
    argv = b"\0".join(x.encode() for x in ["kubelet", *args]) + b"\0"
    task = Obj(
        comm="kubelet",
        thread_pid=Obj(level=0),
        vol=Obj(offset=11),
        mm=Obj(exe_file=object(), arg_start=1, arg_end=1 + len(argv)),
        add_process_layer=lambda: "user",
    )
    record = Obj(
        pid=9,
        location="task",
        task=task,
        owner=Obj(uid=None, cid=None),
        paths=[Obj(path="/system.slice/kubelet.service", error=None, address=7)],
    )
    config = b'kind: KubeletConfiguration\nnested:\n  cgroupRoot: /ignored\ncgroupRoot: "/custom" # OK\n'
    catalog = Obj(file_at=Mock(return_value=Obj(i_size=len(config))))
    monkeypatch.setattr(kubelet.utility, "array_to_string", lambda v: v)
    monkeypatch.setattr(vfs, "file_path", Mock(return_value="/usr/bin/kubelet"))
    monkeypatch.setattr(vfs, "read_inode", lambda _: Obj(complete_bytes=lambda: config))
    ctx = Obj(layers={"user": Obj(page_size=4096, read=lambda a, n: argv)})
    result = kubelet.cgroup_root(ctx, [record], catalog)
    assert (result[0] if result else None) == root
    if root == "/custom":
        assert "/cfg cgroupRoot=/custom" in result[1]
        catalog.file_at.assert_called_once_with(11, "/cfg")
    else:
        catalog.file_at.assert_not_called()
    vfs.file_path.side_effect = ValueError("cycle")
    assert kubelet.cgroup_root(ctx, [record], catalog) is None


@pytest.mark.parametrize(
    "raw",
    [
        b"cgroupRoot: /a\ncgroupRoot: /b",
        b"cgroupRoot: ../bad",
        b"x:\n  cgroupRoot: /nested",
        None,
    ],
)
def test_unusable_kubelet_config(monkeypatch, raw):
    monkeypatch.setattr(vfs, "read_inode", lambda _: Obj(complete_bytes=lambda: raw))
    cat = Obj(file_at=lambda *_: Obj(i_size=len(raw or b"x")))
    assert kubelet._config_root(cat, 10, "/cfg") is None


def test_partial_isf_and_cached_split_btf(monkeypatch):
    module = Mock(layer_name="ram", symbol_table_name="linux")
    strings = b"sample\0second\0flags\0"
    table = Obj(
        base_btf=Obj(start_str_off=0, hdr=Obj(str_len=1), strings=10),
        start_str_off=1,
        hdr=Obj(str_len=len(strings)),
        strings=11,
        nr_types=1,
        data_size=36,
        types=Ptr(300),
    )
    module.context = Obj(layers={"ram": Obj(read=Mock(side_effect=[b"\0", strings]))})
    members = [Obj(name_off=8, offset=32), Obj(name_off=15, offset=3 << 24 | 65)]
    module.object.side_effect = lambda name, **kw: table if name == "btf" else members
    typ = Obj(
        size=12,
        relative_child_offset={"first": 0}.__getitem__,
        child_template=lambda _: Obj(vol={}),
    )
    module.get_type.return_value = typ
    module.has_type.return_value = True
    module.has_symbol.return_value = True
    head = module.object_from_symbol.return_value.cast.return_value
    head.to_list.return_value = [Obj(module=Obj(name="nf_tables"), btf=Ptr(200))]
    monkeypatch.setattr(overlay.utility, "array_to_string", lambda s: s)
    types = Mock(return_value=[Ptr(500, name_off=1, info=(1 << 31) | (4 << 24) | 2)])
    monkeypatch.setattr(overlay.utility, "array_of_pointers", types)
    for _ in range(2):
        assert overlay.layout(module, "nf_tables", {"sample": ("first", "second")}) == {
            "sample": {"first": 0, "second": 4}
        }
    assert overlay.layout(
        module, "nf_tables", {"sample": ("flags",)}, bitfields=True
    ) == {"sample": {"flags": (65, 3)}}
    assert overlay.layout(module, "nf_tables", {"sample": ("absent",)}) == {}
    assert module.context.layers["ram"].read.call_count == 2
    assert module.object.call_count == 2 and types.call_count == 1


class MemoryReader(dataplane.Reader):
    """Typed little-endian scalar reads and real bytes for network-order fields."""

    def __init__(self):
        self.ram = bytearray(16384)
        self.layer = Obj(read=self.read)
        self.pointer_size = 8
        self.issues = set()
        self.mask = MASK
        self.module = Obj(get_type=lambda _: Obj(size=8), symbol_table_name="linux")
        self.symbols = {}

    def read(self, addr, size):
        if not 0 < addr <= addr + size <= len(self.ram):
            raise ValueError("unreadable")
        return bytes(self.ram[addr : addr + size])

    def put(self, addr, value, width=8):
        data = (
            value
            if isinstance(value, bytes)
            else value.to_bytes(width, "little", signed=value < 0)
        )
        self.ram[addr : addr + len(data)] = data

    def pointer(self, addr):
        return int.from_bytes(self.read(addr, 8), "little")

    def number(self, addr, kind):
        width = {"unsigned char": 1, "unsigned short": 2, "unsigned int": 4, "int": 4}[
            kind
        ]
        return int.from_bytes(self.read(addr, width), "little", signed=kind == "int")

    def symbol(self, owner, key):
        return self.symbols[owner, key]

    def text(self, addr, limit=256):
        data = self.read(addr, limit).partition(b"\0")[0]
        return data.decode()


def test_linked_exact_limit_and_backlinks():
    reader = MemoryReader()
    for addr, after, before in [(32, 64, 96), (64, 96, 32), (96, 32, 64)]:
        reader.put(addr, after)
        reader.put(addr + 8, before)
    assert list(reader.linked(32, 0, 2)) == [64, 96]
    with pytest.raises(ValueError, match="limit"):
        list(reader.linked(32, 0, 1))
    reader.put(40, 64)
    with pytest.raises(ValueError, match="tail backlink"):
        list(reader.linked(32, 0, 2))


MAP_FIELDS = {
    "nft_table": {"family": (0, 6)},
    "nft_set": {
        "ops": 0,
        "data": 64,
        "flags": (64, 13),
        "dead": (77, 1),
        "genmask": (78, 2),
        "klen": 10,
        "dlen": 11,
        "dtype": 12,
    },
    "nft_set_type": {"ops": 0},
    "nft_set_ext": {"genmask": 0, "offset": 1, "data": 10},
    "nft_verdict": {"code": 0, "chain": 8},
}
RHASH_FIELDS = {
    "nft_rhash": {"ht": 0},
    "nft_rhash_elem": {"node": 0, "ext": 8},
    "rhashtable": {"tbl": 0},
    "bucket_table": {"size": 0, "nest": 4, "future_tbl": 8, "buckets": 64},
    "rhash_head": {"next": 0},
}
HASH_FIELDS = {
    "nft_hash": {"buckets": 4, "table": 8},
    "nft_hash_elem": {"node": 0, "ext": 16},
    "hlist_node": {"next": 0, "pprev": 8},
}


def nft_fixture(monkeypatch, backend, addr, nodeport=False):
    reader = MemoryReader()
    tables = {
        "nft_table": MAP_FIELDS,
        "nft_rhash": RHASH_FIELDS,
        "nft_hash": HASH_FIELDS,
    }
    monkeypatch.setattr(
        overlay, "layout", lambda m, o, fields, **kw: tables[next(iter(fields))]
    )
    sp, table, node = 256, 128, 1024
    reader.symbols["nf_tables", "nft_set_" + backend + "_type"] = 3000
    reader.put(sp, 3000)
    reader.put(table, 2 if addr.version == 4 else 10, 1)
    reader.put(sp + 8, 8, 2)
    raw = (
        (b"" if nodeport else addr.packed)
        + b"\x06\0\0\0"
        + (8090).to_bytes(2, "big")
        + b"\0\0"
    )
    reader.put(sp + 10, len(raw), 1)
    reader.put(sp + 11, 16, 1)
    reader.put(sp + 12, 0xFFFFFF00, 4)
    if backend == "rhash":
        reader.put(sp + 64, 512)
        reader.put(512, 2, 4)
        head = 512 + 64 + 8
        reader.put(head, node)
        reader.put(node, head | 1)
        ext = node + 8
    else:
        reader.put(sp + 64 + 4, 2, 4)
        head = sp + 64 + 8 + 8
        reader.put(head, node)
        reader.put(node + 8, head)
        ext = node + 16
    reader.put(ext + 1, b"\x10\0\x30")
    reader.put(ext + 16, raw)
    reader.put(ext + 48, -4, 4)
    reader.put(ext + 56, 7000)
    label = "no-endpoint-nodeports" if nodeport else "no-endpoint-services"

    def rules():
        return list(
            dataplane.nft_map_rules(
                reader,
                table,
                sp,
                label,
                {7000: "reject-chain"},
                lambda: [(addr, 8090, "TCP"), (addr, 8090, "UDP"), (addr, 999, "TCP")],
            )
        )

    return reader, ext, rules


@pytest.mark.parametrize("backend", ["rhash", "hash"])
@pytest.mark.parametrize("address", ["10.103.21.8", "fd00::1"])
@pytest.mark.parametrize("nodeport", [False, True])
def test_nft_verdict_key_backend_and_family(monkeypatch, backend, address, nodeport):
    addr = ip_address(address)
    reader, ext, rules = nft_fixture(monkeypatch, backend, addr, nodeport)
    (rule,) = rules()
    assert rule.frontend == (addr, 8090, "TCP") and rule.mode == "nftables"
    assert rule.detail.endswith("-> goto reject-chain")
    assert rule.chain == (
        "no-endpoint-nodeports" if nodeport else "no-endpoint-services"
    )
    reader.put(ext + 48, 0, 4)
    assert rules()[0].detail.endswith("-> drop")


@pytest.mark.parametrize(
    "failure",
    [
        "ops",
        "dtype",
        "dlen",
        "klen",
        "flags",
        "key",
        "chain",
        "code",
        "cycle",
        "genmask",
        "padding",
        "layout",
        "nest",
        "future",
    ],
)
def test_nft_invalid_map_never_claims_service(monkeypatch, failure):
    reader, ext, rules = nft_fixture(monkeypatch, "rhash", ip_address("10.1.2.3"))
    changes = {
        "ops": (256, 0, 8),
        "dtype": (268, 0, 4),
        "flags": (264, 0, 2),
        "dlen": (267, 0, 1),
        "klen": (266, 25, 1),
        "key": (ext + 1, 0, 1),
        "chain": (ext + 56, 9, 8),
        "code": (ext + 48, 18, 4),
        "cycle": (1024, 1024, 8),
        "genmask": (ext, 1, 1),
        "padding": (ext + 16 + 5, 1, 1),
        "nest": (516, 1, 4),
        "future": (520, 2048, 8),
    }
    if failure == "layout":
        monkeypatch.setattr(overlay, "layout", lambda *a, **kw: {})
    else:
        reader.put(*changes[failure])
    if failure in ("ops", "layout", "nest", "future"):
        with pytest.raises(ValueError):
            rules()
    else:
        assert not rules()


def test_nodeport_requires_local_address(monkeypatch):
    ip = ip_address("192.0.2.1")
    keys = [(ip, 32000, "TCP"), (ip_address("10.0.0.1"), 32000, "TCP")]
    monkeypatch.setattr(networking, "_checked_list", lambda *a: [Obj()])
    monkeypatch.setattr(networking, "_namespace_address", lambda *a: 123)
    monkeypatch.setattr(networking, "_addresses", lambda *a: [str(ip)])
    assert (
        dataplane.node_frontends(
            MemoryReader(), Obj(dev_base_head=1, vol=Obj(offset=123)), keys
        )
        == keys[:1]
    )


def test_ipvs_orphan_and_bucket_isolation(monkeypatch):
    reader = MemoryReader()
    reader.symbols["ip_vs", "ip_vs_svc_table"] = 64
    fields = {
        "ip_vs_service": {
            "s_list": 0,
            "ipvs": 16,
            "af": 24,
            "protocol": 26,
            "addr": 32,
            "port": 36,
            "destinations": 48,
        },
        "ip_vs_dest": {"n_list": 0, "svc": 16, "af": 24, "addr": 32, "port": 36},
    }
    monkeypatch.setattr(overlay, "layout", lambda *args: fields)
    reader.put(64, 7)  # damaged first bucket
    for i, ptr, proto in [(1, 4096, 6), (2, 4608, 132), (3, 5120, 1)]:
        head = 64 + i * 8
        reader.put(head, ptr)
        reader.put(ptr + 8, head)
        reader.put(ptr + 16, 555)
        reader.put(ptr + 24, 2, 2)
        reader.put(ptr + 26, proto, 2)
        reader.put(ptr + 32, b"\x0a\0\0\1")
        reader.put(ptr + 36, b"\0\x50")
        reader.put(ptr + 48, 3)  # unreadable destination list
    service, dest = 4608, 6144
    reader.put(service + 48, dest)
    reader.put(service + 56, dest)
    reader.put(dest, service + 48)
    reader.put(dest + 8, service + 48)
    reader.put(dest + 16, service)
    reader.put(dest + 24, 2, 2)
    reader.put(dest + 32, b"\x0a\0\1\2")
    reader.put(dest + 36, b"\x1f\x90")
    rows = list(dataplane.virtual_servers(reader, Obj(ipvs=555), {}))
    assert [r.label for r in rows] == [
        "IPVS Virtual Service",
        "IPVS Virtual Service",
        "IPVS Destination",
    ]
    assert rows[1].frontend == (ip_address("10.0.0.1"), 80, "SCTP")
    assert rows[1].detail == "10.0.0.1 port 80/SCTP, virtual service VA 0x1200"
    assert (
        rows[2].detail
        == "10.0.1.2 port 8080 (for 10.0.0.1:80/SCTP), ip_vs_dest VA 0x1800, virtual service VA 0x1200"
    )
    assert rows[2].destination == ("10.0.1.2", 8080)
    assert len(reader.issues) == 2


def test_legacy_filter_comment_and_target(monkeypatch):
    reader = MemoryReader()
    entry_fields = {"target_offset": 0, "next_offset": 2, "elems": 8}
    target = {"pointer": 8, "data": 32, "name": 16}
    start = 2048
    reader.put(start, 8, 2)
    reader.put(start + 2, 72, 2)
    reader.put(start + 8 + 8, 1024)
    reader.put(1040, b"ERROR\0")
    reader.put(start + 8 + 32, b"KUBE-EXTERNAL-SERVICES\0")
    rule = start + 72
    reader.put(rule, 296, 2)
    reader.put(rule + 2, 336, 2)
    reader.put(rule + 8, 288, 2)
    reader.put(rule + 16, 512)
    reader.put(528, b"comment\0")
    comment = "ns/service:http has no endpoints"
    reader.put(rule + 40, comment.encode() + b"\0")
    reader.put(rule + 296 + 8, 640)
    reader.put(656, b"REJECT\0")
    match = {"u": 0, "data": 32, "name": 16}
    results = list(
        dataplane.legacy_rules(reader, start, 408, 2, entry_fields, target, match)
    )
    assert results[1] == ("KUBE-EXTERNAL-SERVICES", "REJECT", rule, comment)
    reader.put(656, b"\0")
    reader.put(rule + 296 + 32, -1, 4)
    assert (
        list(
            dataplane.legacy_rules(reader, start, 408, 2, entry_fields, target, match)
        )[1][1]
        == "DROP"
    )
    assert not dataplane.iptables_chain("INPUT") and dataplane.iptables_chain(
        "KUBE-FIREWALL"
    )


def test_sctp_conntrack_endpoints_have_network_byte_order():
    reader = MemoryReader()

    def side(ip, port, offset, **extra):
        reader.put(offset, ip_address(ip).packed)
        reader.put(offset + 16, port.to_bytes(2, "big"))
        return Obj(u3=Ptr(offset), u=Obj(all=Ptr(offset + 16)), **extra)

    value = Obj(
        src=side("fd00::1", 1042, 100, l3num=10),
        dst=side("fd00::2", 8080, 200, protonum=132, dir=1),
    )
    assert conntrack._tuple(reader.layer, value, 1) == (
        6,
        132,
        ("fd00::1", 1042, "fd00::2", 8080),
    )


def test_conntrack_cap_keeps_first_bucket_error(monkeypatch):
    layer = Obj(address_mask=MASK)
    typ = Obj(
        size=16,
        relative_child_offset=lambda _: 0,
        child_template=lambda _: Obj(
            vol=Obj(data_format=Obj(length=8, byteorder="little"))
        ),
    )
    module = Obj(
        layer_name="ram",
        get_type=lambda _: typ,
        object=lambda t, **kw: 128 if t == "pointer" else 3,
    )
    monkeypatch.setattr(conntrack, "_MAX_WALKED_NODES", 0)
    monkeypatch.setattr(
        conntrack, "_symbol_addresses", lambda *a: dict.fromkeys(conntrack._SYMBOLS, 1)
    )
    monkeypatch.setattr(conntrack, "_zones_disabled", lambda *a: True)
    monkeypatch.setattr(
        conntrack, "_bucket_heads", lambda *a: [(0, 100, 200), (1, 108, 240)]
    )

    def nodes(module, layer, bucket, *args):
        if not bucket:
            raise ValueError("broken backlink")
        yield 240

    monkeypatch.setattr(conntrack, "_nodes", nodes)
    records, issue = conntrack.collect(Obj(layers={"ram": layer}), module)
    assert (
        not records and "1 incomplete" in issue and "bucket 0: broken backlink" in issue
    )
    assert "node limit reached" in issue


def test_network_backlinks_before_emitting_and_valid_sibling():
    head = Ptr(100, next=200, prev=400)
    entries = [
        Obj(link=Ptr(a, prev=b, next=c))
        for a, b, c in [(200, 100, 300), (300, 8, 400), (400, 300, 100)]
    ]
    head.to_list = lambda *a: entries
    result = []
    with pytest.raises(ValueError, match="links"):
        result.extend(networking._checked_list(head, "device", "link", MASK))
    assert result == [entries[0], entries[2]]
    head.prev = 300
    result = []
    with pytest.raises(ValueError):
        result.extend(networking._checked_list(head, "device", "link", MASK))
    assert result == entries[:1]


def test_network_family_failure_preserves_other_device_and_namespace(monkeypatch):
    net1, net2 = Ptr(80, dev_base_head=1), Ptr(88, dev_base_head=2)
    devices = []
    for dev, net, v4 in [(100, 80, 1), (200, 80, 2), (300, 88, 3)]:
        ip = Ptr(dev + 10, dev=dev)
        ip.ifa_list = Ptr(dev + 11, ifa_dev=ip, ifa_local=v4, ifa_next=0)
        if v4 == 1:
            ip.ifa_list.ifa_next = ip.ifa_list
        ip6 = Ptr(dev + 20, dev=dev, addr_list=6)
        devices.append(
            Ptr(
                dev,
                nd_net=Obj(net=net),
                ip_ptr=ip,
                ip6_ptr=ip6 if v4 == 1 else 0,
                rtnl_link_ops=None,
                ifindex=dev,
            )
        )

    def checked(head, *a):
        return {
            0: [net1, net2],
            1: devices[:2],
            2: devices[2:],
            6: [Obj(idev=120, addr="fd00::1")],
        }[head]

    monkeypatch.setattr(networking, "_checked_list", checked)
    monkeypatch.setattr(networking, "_links", lambda *a: None)
    monkeypatch.setattr(networking.network.net, "get_inode", lambda n: int(n))
    monkeypatch.setattr(
        networking.network.net_device, "get_device_name", lambda _: "eth"
    )
    monkeypatch.setattr(
        networking.network.inet6_ifaddr, "get_address", lambda a: a.addr
    )
    monkeypatch.setattr(
        networking.conversion, "convert_ipv4", lambda v: "10.0.0." + str(v)
    )
    m = Obj(
        layer_name="ram",
        symbol_table_name="linux",
        object_from_symbol=lambda k, **kw: net1 if k == "init_net" else 0,
    )
    topology = networking.collect(Obj(layers={"ram": Obj(address_mask=MASK)}), m, {})
    a, b = topology.namespaces[80]["interfaces"]
    assert a["addresses"] == ["10.0.0.1", "fd00::1"] and set(a["issues"]) == {"ip_ptr"}
    assert b["addresses"] == ["10.0.0.2"] and not b["issues"]
    (c,) = topology.namespaces[88]["interfaces"]
    assert c["addresses"] == ["10.0.0.3"] and not c["issues"]


def test_broken_ipv4_header_preserves_ipv6_routes():
    reader = object.__new__(routes.Reader)
    reader.module = Obj(get_type=lambda _: Obj(size=8))
    reader.errors, reader.mask = set(), MASK
    table = Obj(tb6_id=100)
    reader.obj = lambda t, a: 1
    reader.hlist = lambda *a: [table]
    entry = Obj(fib6_dst=Obj(addr=1, plen=64), fib6_type=1, fib6_metric=0)
    reader.v6_entries = lambda *a: [entry]
    reader.ipv6 = lambda a: ip_address("fd00::")
    reader.emit = lambda e, net, tid, dst, *a: [(tid, dst)]
    net = Obj(ipv4=Obj(), ipv6=Obj(fib_table_hash=8, fib6_null_entry=0))
    assert list(reader.entries(net)) == [(100, "fd00::/64")]
    assert any("IPv4 table header" in reason for reason in reader.errors)


def record(pid, uid="pod", cid="container", **attrs):
    owner = workload_index.Ownership("workload", uid, cid)
    return workload_index.TaskRecord(Obj(vol=Obj(offset=pid), **attrs), pid, owner, [])


def test_namespace_summary_is_linear_with_cross_pod_counts(monkeypatch):
    def obs(module, proc):
        yield proc.row("namespace_isolation", "net", 42, "task.net", proc.location)

    monkeypatch.setattr(namespaces, "observations", obs)
    index = {i: record(i, uid=f"pod{i // 10}", cid=f"c{i}") for i in range(1, 1001)}
    rows = list(namespaces.rows(None, index))
    assert len(rows) == 3000
    assert all(r.integer_value == 1 for r in rows if r.field == "net.host_shared")
    first = next(r for r in rows if r.field == "net.shared_with")
    assert (
        "999 other containers" in first.location
        and "991 in 100 other pods" in first.location
    )
    assert len(
        first.text_value.split(", ")
    ) == 4 and "pod0/c1" not in first.text_value.split(", ")


@pytest.mark.parametrize("mode,count,state", [(0, 0, "NONE"), (2, 3, "ATTACHED")])
def test_namespace_mapping_reason_and_seccomp_count(mode, count, state):
    cred = Obj(
        user_ns=Obj(
            ns=Obj(inum=10), uid_map=Obj(nr_extents=341), gid_map=Obj(nr_extents=0)
        ),
        uid=1000,
        gid=1000,
    )
    sec = Obj(
        mode=mode,
        filter=Obj(prog=Obj(len=8)) if mode == 2 else None,
        filter_count=Obj(counter=count),
    )
    proc = record(1, cred=cred, seccomp=sec)
    rows = {r.field: r for r in credentials.rows(proc)}
    assert (
        rows["namespace_uid"].status == "unreadable"
        and "extent count" in rows["namespace_uid"].reason
    )
    assert rows["namespace_gid"].reason == "value unavailable"
    assert rows["seccomp_filter"].text_value == state
    assert (
        rows["seccomp_filter_count"].integer_value == count
        and rows["seccomp_filter_count"].status == "observed"
    )
    del sec.filter_count
    assert "seccomp_filter_count" not in {r.field for r in credentials.rows(proc)}


@pytest.mark.parametrize(
    "raw,ok",
    [
        (b"u:r:unmapped:s0\0", True),
        (b"bad", False),
        (b"a\0b\0", False),
        (b"a\nb\0", False),
    ],
)
def test_selinux_unmapped_context(raw, ok):
    obj = lsm.SecurityModules(
        Obj(layer_name="ram", context=Obj(layers={"ram": Obj(read=lambda *a: raw)}))
    )
    obj.symbol = lambda *a: Obj(initialized=1, policy=Obj(sidtab=1))
    obj.sid_entry = lambda *a: Obj(context=Obj(len=len(raw), str=80))
    if ok:
        assert obj.selinux(32) == "u:r:unmapped:s0 (unmapped)"
    else:
        with pytest.raises(ValueError):
            obj.selinux(32)


@pytest.mark.parametrize(
    "name,mode,expected",
    [
        ("unconfined", 3, "unconfined"),
        ("svc", 0, "svc"),
        ("svc", 1, "svc (complain)"),
        ("svc", 2, "svc (kill)"),
        ("svc", 3, "svc (unconfined)"),
        ("svc", 4, "svc (user)"),
        ("svc", None, "svc"),
    ],
)
def test_apparmor_profile_modes(name, mode, expected):
    obj = lsm.SecurityModules(None)
    profile = Obj(base=Obj(hname=name), ns=Ptr(80, level=0))
    if mode is not None:
        profile.mode = mode
    obj.at = lambda t, a: (
        profile if t == "aa_profile" else Obj(flags=0, size=1, vec=Ptr(100))
    )
    obj.pointer_at = lambda *a: 1
    obj.string = lambda p: p
    assert obj.apparmor(10) == expected


def test_argv_short_reads_and_empty_chunk():
    layer = Obj(page_size=4096, read=Mock(side_effect=[b"ab", b"cd", b""]))
    data, error = tasks.read_argv(layer, 100, 106)
    assert data == b"abcd" and "0x68" in error
    assert [c.args for c in layer.read.call_args_list] == [(100, 6), (102, 4), (104, 2)]


def test_cgroup_depth_and_cycle_separate(monkeypatch):
    nodes = [Ptr(i, name=1) for i in range(1, 258)]
    for child, parent in zip(nodes, nodes[1:]):
        child.parent = parent
    nodes[-1].name, nodes[-1].parent = 0, 0
    monkeypatch.setattr(cgroups, "node_name", lambda *a: "x")
    group = Ptr(1000, kn=nodes[0])
    assert (
        cgroups.kernfs_path(None, group).error
        == "cgroup parent chain exceeded depth limit"
    )
    nodes[5].parent = nodes[2]
    assert cgroups.kernfs_path(None, group).error == "cycle in cgroup parent chain"
    nodes[4].parent = nodes[-1]
    assert cgroups.kernfs_path(None, group).path == "/" + "x/x/x/x/x"


def test_nftables_collect_emits_native_rule_with_public_contract(monkeypatch):
    addr = ip_address("10.103.21.8")
    reader, ext, _ = nft_fixture(monkeypatch, "rhash", addr)
    lookup = overlay.layout
    nft_fields = {
        "nftables_pernet": {"tables": 0},
        "nft_table": {"list": 16, "name": 40, "chains": 64, "sets": 80},
        "nft_chain": {"list": 0, "name": 32, "rules": 48, "table": 24},
        "nft_rule": {"list": 0},
        "nft_set": {"list": 32, "name": 48, "table": 56},
    }

    def layout(module, owner, members, **kw):
        if members == dataplane.NFT_MEMBERS:
            return nft_fields
        if (
            members == dataplane.NFT_MAP_FIELDS
            or members == dataplane.NFT_BACKENDS["rhash"]
        ):
            return lookup(module, owner, members, **kw)
        return {}

    monkeypatch.setattr(overlay, "layout", layout)
    table, sp, chain = 128, 256, 7000

    def link(head, entry):
        reader.put(head, entry)
        reader.put(head + 8, entry)
        reader.put(entry, head)
        reader.put(entry + 8, head)

    link(5000, table + 16)
    link(table + 64, chain)
    link(table + 80, sp + 32)
    reader.put(chain + 48, chain + 48)
    reader.put(chain + 56, chain + 48)
    reader.put(chain + 24, table)
    reader.put(sp + 56, table)
    for field, position, name in [
        (table + 40, 8000, b"kube-proxy"),
        (chain + 32, 8300, b"reject-chain"),
        (sp + 48, 8600, b"no-endpoint-services"),
    ]:
        reader.put(field, position)
        reader.put(position, name + b"\0")
    reader.generic = lambda *a: 5000
    net = Obj(nft=Obj(gencursor=1), ipvs=0)
    reader.put(ext, 1, 1)  # excluded from old generation, active in current generation
    monkeypatch.setattr(dataplane, "Reader", lambda *_: reader)
    monkeypatch.setattr(dataplane, "xtables", lambda *a: ())
    monkeypatch.setattr(dataplane, "bpf_maps", lambda *a: ())
    evidence, issues = dataplane.collect(None, Obj(object=lambda *a, **kw: net), 12, {})
    assert not issues
    assert [e.label for e in evidence] == [
        "Kernel Service Chain",
        "Kernel Service Map",
        "Kernel Service Rule",
    ]
    assert evidence[-1] == (
        "Kernel Service Rule",
        "nftables ip kube-proxy/no-endpoint-services, 10.103.21.8:8090/TCP -> goto reject-chain",
        "nftables",
        "no-endpoint-services",
        (addr, 8090, "TCP"),
        None,
        None,
    )
    reader.put(ext, 2, 1)
    assert (
        len(dataplane.collect(None, Obj(object=lambda *a, **kw: net), 12, {})[0]) == 2
    )


def test_file_at_stacked_mount_and_symlink(monkeypatch):
    original = dentry(100, "/")
    mntpoint = dentry(110, "mnt", original)
    root = dentry(120, "/")
    inode = Ptr(
        500, i_sb=42, is_valid=lambda: True, is_link=False, is_dir=False, is_reg=True
    )
    file = dentry(140, "real", root, d_inode=inode)
    link_inode = Ptr(
        600,
        i_sb=42,
        is_valid=lambda: True,
        is_link=True,
        i_size=4,
        i_link=1,
        _context=Obj(layers={"ram": Obj(read=lambda *a: b"real\0")}),
    )
    link = dentry(145, "link", root, d_inode=link_inode)
    root.d_inode = Ptr(
        509, i_sb=42, is_valid=lambda: True, is_link=False, is_dir=True, is_reg=False
    )
    tree = mounts.Geometry(
        (1, 10, 100),
        {
            10: Obj(sb=5, root_dentry=100),
            20: Obj(sb=42, parent=10, mountpoint=110, root_dentry=120, root=root),
        },
        {(10, 110): [20]},
        lambda d: {110: (100, "mnt"), 145: (120, "link")}[d],
        "partial",
    )
    monkeypatch.setattr(
        mounts,
        "iter_subdirs",
        lambda entry, _: {100: [mntpoint], 120: [link, file]}[entry],
    )
    assert tree.visible(20, 145) == "/mnt/link"
    assert mounts.file_at(tree, original, "/mnt/link", MASK) is inode
    tree.children[20, 120] = [10]
    assert mounts.file_at(tree, original, "/mnt/real", MASK) is None


def test_relative_kubelet_config_uses_its_task_cwd(monkeypatch):
    data = b"---\nkind: KubeletConfiguration\ncgroupRoot: '/workloads'\n...\n"
    inode = Obj(i_size=len(data))
    visible = Mock(return_value="/var/lib/kubelet")
    catalog = Obj(
        mask=MASK, by_task={10: Obj(visible=visible)}, file_at=Mock(return_value=inode)
    )
    task = Obj(fs=Obj(pwd=Obj(mnt=4, dentry=5)))
    monkeypatch.setattr(vfs, "read_inode", lambda _: Obj(complete_bytes=lambda: data))
    root = kubelet._launch_root(
        ["--config=config.yaml"],
        lambda path: kubelet._config_root(catalog, 10, path, task),
    )
    assert root == "/workloads"
    visible.assert_called_once_with(4, 5)
    catalog.file_at.assert_called_once_with(10, "/var/lib/kubelet/config.yaml")


def test_apparmor_unreadable_mode_preserves_profile():
    obj = lsm.SecurityModules(None)

    class Profile(Obj):
        @property
        def mode(self):
            raise ValueError("unreadable profile mode")

    profile = Profile(base=Obj(hname="workload"), ns=Ptr(80, level=0))
    obj.at = lambda t, a: (
        profile if t == "aa_profile" else Obj(flags=0, size=1, vec=Ptr(100))
    )
    obj.pointer_at = lambda *a: 1
    obj.string = lambda p: p
    assert obj.apparmor(10) == "workload"
