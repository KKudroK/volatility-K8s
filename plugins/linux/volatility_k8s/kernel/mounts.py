"""Mount visibility and cached dentries relative to a task's filesystem root."""

from collections import defaultdict, deque
from dataclasses import dataclass
from functools import lru_cache

from volatility3.framework.symbols import linux
from volatility3.plugins.linux import mountinfo
from volatility3.plugins.linux.volatility_k8s import kernel
from volatility3.plugins.linux.volatility_k8s.kernel import dentry_name
from volatility3.plugins.linux.volatility_k8s.kernel import vfs as cached_vfs


@dataclass
class Mount:
    address: int
    vfs: int
    parent: int
    mountpoint: int
    root_dentry: int
    sb: int
    root: object
    info: object


@dataclass
class Geometry:
    scope: tuple
    mounts: dict
    children: dict
    parent_data: object
    incomplete: str = ""

    def visible(self, vfs, dentry):
        """Resolve only paths reachable through this exact set of stacked mounts."""
        try:
            parts, seen, crossed = [], set(), None
            while (vfs, dentry) not in seen and len(seen) < 4096:
                seen.add((vfs, dentry))
                if self.children.get((vfs, dentry), []) != (
                    [] if crossed is None else [crossed]
                ):
                    return None
                mount = self.mounts.get(vfs)
                if not mount:
                    return None
                if (vfs, dentry) == self.scope[1:]:
                    return "/" + "/".join(reversed(parts))
                if dentry == mount.root_dentry:
                    vfs, dentry, crossed = mount.parent, mount.mountpoint, vfs
                    continue
                parent, name = self.parent_data(dentry)
                if parent == dentry or not component(name):
                    return None
                parts.append(name)
                dentry, crossed = parent, None
            return None
        except (*kernel.READ_ERRORS, KeyError, RecursionError):
            return None


def component(name):
    return bool(
        name and name not in (".", "..") and "/" not in name and "\x00" not in name
    )


class Catalog:
    def __init__(self, context, module, index, *, task_addresses=()):
        self.module = module
        self.mask = context.layers[module.layer_name].address_mask
        self.by_task, self.errors, found = {}, {}, {}
        self.host = None

        @lru_cache(maxsize=65536)
        def parent_data(address):
            dentry = module.object("dentry", offset=address, absolute=True)
            name = dentry_name(dentry) if dentry.d_hash.pprev else None
            return int(dentry.d_parent) & self.mask, name

        for address, record in index.items():
            if (
                record.pid != 1
                and record.owner.status != "workload"
                and address not in task_addresses
            ):
                continue
            try:
                task = record.task
                ns = task.nsproxy.mnt_ns
                scope = tuple(
                    int(ptr) & self.mask
                    for ptr in (ns, task.fs.get_root_mnt(), task.fs.get_root_dentry())
                )
                if scope not in found:
                    found[scope] = self.read_geometry(scope, ns, task, parent_data)
                if found[scope].incomplete:
                    self.errors[address] = found[scope].incomplete
                self.by_task[address] = found[scope]
                if record.pid == 1:
                    self.host = found[scope]
            except (*kernel.READ_ERRORS, RecursionError) as exc:
                self.errors[address] = kernel.failure_reason(exc)
        self._aliases = {}

    def mount_points(self, ns, tree):
        if (
            ns.has_member("list")
            or not ns.has_member("mounts")
            or ns.mounts.vol.type_name != self.module.symbol_table_name + "!rb_root"
        ):
            yield from ns.get_mount_points()
            return

        # Volatility 3 v2.28.2 rb_root.get_nodes() recursively follows both
        # children. Walk in the same order without revisiting a corrupt node.
        pending = [ns.mounts.rb_node]
        seen = set()
        while pending:
            node = pending.pop()
            if not node:
                continue
            try:
                address = int(node) & self.mask
                if address in seen:
                    tree.incomplete = "Repeated node in mount namespace tree"
                    continue
                seen.add(address)
                if not node.is_readable():
                    tree.incomplete = "Unreadable node in mount namespace tree"
                    continue
            except (*kernel.READ_ERRORS, RecursionError) as exc:
                tree.incomplete = kernel.failure_reason(exc)
                continue
            for child in ("rb_right", "rb_left"):
                try:
                    pending.append(getattr(node, child))
                except (*kernel.READ_ERRORS, RecursionError) as exc:
                    tree.incomplete = kernel.failure_reason(exc)
            try:
                yield linux.LinuxUtilities.container_of(
                    node, "mount", "mnt_node", self.module
                )
            except (*kernel.READ_ERRORS, RecursionError) as exc:
                tree.incomplete = kernel.failure_reason(exc)

    def read_geometry(self, scope, ns, task, parent_data):
        tree = Geometry(scope, {}, defaultdict(list), parent_data)
        seen = set()
        try:
            for m in self.mount_points(ns, tree):
                try:
                    vfs = m.mnt.vol.offset & self.mask
                    seen.add(vfs)
                    parent = m.mnt_parent.mnt.vol.offset & self.mask
                    point = int(m.mnt_mountpoint) & self.mask
                    if vfs != parent:
                        tree.children[parent, point].append(vfs)
                    root = m.get_mnt_root()
                    mount = Mount(
                        m.vol.offset,
                        vfs,
                        parent,
                        point,
                        int(root) & self.mask,
                        int(m.get_mnt_sb()) & self.mask,
                        root,
                        None,
                    )
                    tree.mounts[vfs] = mount
                except (*kernel.READ_ERRORS, RecursionError) as exc:
                    tree.incomplete = kernel.failure_reason(exc)
                    continue
                try:
                    check_mount_parents(m, self.mask)
                    mount.info = mountinfo.MountInfo.get_mountinfo(m, task)
                except (*kernel.READ_ERRORS, KeyError, RecursionError) as exc:
                    tree.incomplete = tree.incomplete or kernel.failure_reason(exc)
            count = None
            if ns.has_member("nr_mounts"):
                count = int(ns.nr_mounts)
            elif (
                ns.has_member("list")
                and ns.has_member("mounts")
                and isinstance(ns.mounts, int)
            ):
                count = int(ns.mounts)
            if count is not None and count != len(seen):
                tree.incomplete = tree.incomplete or (
                    f"Read {len(seen)} of {count} namespace mounts"
                )
        except (*kernel.READ_ERRORS, RecursionError) as exc:
            tree.incomplete = kernel.failure_reason(exc)
        return tree

    def aliases(self, sb, dentry):
        key = (sb, dentry)
        if key not in self._aliases:
            paths = set()
            if self.host:
                for m in self.host.mounts.values():
                    if m.sb == sb:
                        path = self.host.visible(m.vfs, dentry)
                        if path:
                            paths.add(path)
            self._aliases[key] = sorted(paths)
        return self._aliases[key]

    def metadata_files(self, match):
        if self.host:
            for m in self.host.mounts.values():
                if not m.info or m.info.mnt_type in VIRTUAL_FS:
                    continue
                path = self.host.visible(m.vfs, m.root_dentry)
                if path:
                    for name, inode in walk(self.host, m, path, self.mask, match):
                        yield inode.i_sb, inode, name

    def file_at(self, task_address, path):
        tree = self.by_task.get(task_address)
        if tree and path.startswith("/"):
            try:
                root = self.module.object("dentry", offset=tree.scope[2], absolute=True)
                return file_at(tree, root, path, self.mask)
            except (*kernel.READ_ERRORS, KeyError, RecursionError):
                return None


def check_mount_parents(mount, mask):
    """Bound the parent walks used by Volatility's mountinfo path helpers."""
    seen = set()
    while True:
        address = mount.mnt.vol.offset & mask
        if address in seen or len(seen) >= 256:
            raise ValueError("cycle or excessive depth in mount parents")
        seen.add(address)
        for entry in (mount.get_mnt_root(), mount.mnt_mountpoint):
            dentries = set()
            while entry:
                pos = int(entry) & mask
                if pos in dentries or len(dentries) >= 256:
                    raise ValueError("cycle or excessive depth in dentry parents")
                dentries.add(pos)
                parent = entry.d_parent
                if int(parent) & mask == pos:
                    if not entry.is_root():
                        raise ValueError("inconsistent terminal dentry")
                    break
                if not 0 < int(entry.d_name.len) <= 255:
                    raise ValueError("invalid mount path component length")
                entry = parent
            else:
                raise ValueError("missing mount dentry parent")
        parent = mount.mnt_parent
        if not parent:
            raise ValueError("missing mount parent")
        if parent.mnt.vol.offset & mask == address:
            if mount.has_parent():
                raise ValueError("inconsistent terminal mount")
            return
        mount = parent


def iter_subdirs(entry, mask, limit=65536):
    """Walk both Linux dentry sibling layouts, validating each incoming link."""
    if entry.has_member("d_children") and entry.has_member("d_sib"):
        head, member = entry.d_children, "d_sib"
        link, end = head.first, 0
        hlist = True
    else:
        head = entry.d_subdirs
        member = "d_child" if entry.has_member("d_child") else "d_u"
        link, end = head.next, head.vol.offset & mask
        hlist = False
    subtype = entry.get_symbol_table_name() + "!dentry"
    offset = entry._context.symbol_space.get_type(subtype).relative_child_offset(member)
    previous = head.vol.offset & mask
    seen = set()
    while (address := int(link) & mask) != end:
        if address <= offset or address in seen or len(seen) >= limit:
            raise ValueError("invalid or excessive dentry sibling chain")
        back = link.pprev if hlist else link.prev
        if int(back) & mask != previous:
            raise ValueError("dentry sibling backlink mismatch")
        seen.add(address)
        yield entry._context.object(
            subtype, layer_name=head.vol.layer_name, offset=address - offset
        )
        previous, link = address, link.next
    if not hlist and int(head.prev) & mask != previous:
        raise ValueError("dentry sibling tail mismatch")


def symlink_target(inode):
    try:
        return _symlink_target(inode)
    except (*kernel.READ_ERRORS, KeyError, RecursionError):
        return None


def _symlink_target(inode):
    size = int(inode.i_size)
    if not 0 < size < 4096:
        return None
    pointer = int(inode.i_link) if inode.has_member("i_link") else 0
    if not pointer and size <= 1024 and int(inode.i_sb.s_magic) == 0x58465342:
        pointer = xfs_inline_link(inode, size)
    if pointer:
        layer = inode._context.layers[inode.vol.layer_name]
        raw = layer.read(pointer, size + 1)
        raw = raw[:-1] if len(raw) == size + 1 and raw.endswith(b"\x00") else None
    else:
        raw = cached_vfs.read_inode(inode).complete_bytes()
    if raw and len(raw) == size and b"\x00" not in raw:
        return raw.decode()


def xfs_inline_link(inode, size):
    # Linux v6.18 fs/xfs/xfs_symlink.c, xfs_readlink(): a local symlink
    # is stored in the XFS data fork, outside the VFS inode's page cache.
    context = inode._context
    name = inode.get_symbol_table_name() + "!xfs_inode"
    try:
        layout = context.symbol_space.get_type(name)
        xfs = context.object(
            name,
            layer_name=inode.vol.layer_name,
            offset=inode.vol.offset - layout.relative_child_offset("i_vnode"),
        )
        fork = xfs.i_df
        if (
            int(xfs.i_ino) == int(inode.i_ino)
            and int(xfs.i_mount.m_super) == int(inode.i_sb)
            and int(xfs.i_disk_size) == int(fork.if_bytes) == size
            and int(fork.if_format) == 1  # XFS_DINODE_FMT_LOCAL
        ):
            return int(fork.if_data)
    except (KeyError, *kernel.READ_ERRORS):
        pass
    return 0


def file_at(tree, root, path, mask):
    """Resolve a resident path through this task's dcache, mount stack and root."""
    try:
        return _resolve_file(tree, root, path, mask)
    except (*kernel.READ_ERRORS, KeyError, RecursionError):
        return None


def _top_mount(tree, vfs, address, entry):
    seen = set()
    while True:
        if vfs in seen or vfs not in tree.mounts:
            raise ValueError("missing or repeated mount in path")
        seen.add(vfs)
        covers = tree.children.get((vfs, address))
        if not covers:
            return vfs, address, entry
        if len(covers) != 1:
            raise ValueError("ambiguous covering mount")
        covered = tree.mounts.get(covers[0])
        if not covered or (covered.parent, covered.mountpoint) != (vfs, address):
            raise ValueError("covering mount backlink mismatch")
        vfs, address, entry = covers[0], covered.root_dentry, covered.root


def _resolve_file(tree, root, path, mask):
    _, vfs, address = tree.scope
    parents = [_top_mount(tree, vfs, address, root)]
    pending = deque(path.split("/"))
    links = 0
    while pending:
        part = pending.popleft()
        if part in ("", "."):
            continue
        if part == "..":
            if len(parents) > 1:
                parents.pop()
            continue
        vfs, parent, entry = parents[-1]
        matches = []
        for child in iter_subdirs(entry, mask):
            try:
                if (
                    int(child.d_parent) & mask == parent
                    and child.d_hash.pprev
                    and dentry_name(child) == part
                ):
                    matches.append(child)
            except (*kernel.READ_ERRORS, KeyError, RecursionError):
                continue
        if len(matches) != 1:
            return None
        entry = matches[0]
        address = entry.vol.offset & mask
        vfs, address, entry = _top_mount(tree, vfs, address, entry)
        pointer = entry.d_inode
        if not pointer or not pointer.is_readable():
            return None
        inode = pointer.dereference()
        mount = tree.mounts.get(vfs)
        if not mount or int(inode.i_sb) & mask != mount.sb or not inode.is_valid():
            return None
        if inode.is_link:
            links += 1
            if links > 40 or not (target := symlink_target(inode)):
                return None
            if target.startswith("/"):
                del parents[1:]
            pending.extendleft(reversed(target.split("/")))
        elif inode.is_dir:
            parents.append((vfs, address, entry))
        elif inode.is_reg and not pending:
            return inode
        else:
            return None


VIRTUAL_FS = frozenset(
    (
        "proc",
        "sysfs",
        "cgroup",
        "cgroup2",
        "bpf",
        "devpts",
        "devtmpfs",
        "securityfs",
        "debugfs",
        "tracefs",
        "pstore",
        "configfs",
        "mqueue",
        "autofs",
        "hugetlbfs",
        "binfmt_misc",
        "fusectl",
        "nsfs",
        "rpc_pipefs",
    )
)


def walk(tree, mount, path, mask, match=None):
    """Walk a task-visible subtree, skipping overmounts and detached names."""
    try:
        yield from walk_dentries(
            mount.root,
            mount.sb,
            path,
            mask,
            lambda addr: (mount.vfs, addr) in tree.children,
            match,
        )
    except (*kernel.READ_ERRORS, KeyError, RecursionError):
        return


def walk_dentries(root, sb, path, mask, hidden=None, match=None):
    # Adapted from Volatility 3 v2.28.2 framework/plugins/linux/pagecache.py,
    # Files._walk_dentry. Use the existing task/mount index and verify each edge.
    stack = [(root, path)]
    seen = set()
    while stack:
        entry, current = stack.pop()
        try:
            addr = (
                entry.dereference().vol.offset
                if hasattr(entry, "dereference")
                else entry.vol.offset
            )
            addr &= mask
            if addr in seen:
                continue
            seen.add(addr)
            ip = entry.d_inode
            if not ip or not ip.is_readable() or int(ip.i_sb) & mask != sb:
                continue
            if ip.is_reg:
                if (match is None or match(current)) and ip.is_valid():
                    yield current, ip.dereference()
            elif ip.is_dir:
                for child in iter_subdirs(entry, mask):
                    try:
                        key = child.vol.offset & mask
                        if (hidden and hidden(key)) or int(
                            child.d_parent
                        ) & mask != addr:
                            continue
                        if not child.d_inode or not child.d_hash.pprev:
                            continue
                        name = dentry_name(child)
                        if component(name):
                            stack.append((child, current.rstrip("/") + "/" + name))
                    except (*kernel.READ_ERRORS, KeyError, RecursionError):
                        continue
        except (*kernel.READ_ERRORS, KeyError, RecursionError):
            continue
