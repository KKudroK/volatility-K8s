"""Mount visibility and cached dentries relative to a task's filesystem root."""

from collections import defaultdict
from dataclasses import dataclass
from functools import lru_cache

from volatility3.plugins.linux import mountinfo
from volatility3.plugins.linux.volatility_k8s import kernel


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
        if self.incomplete:
            return None
        parts, seen, crossed = [], set(), None
        while (vfs, dentry) not in seen:
            seen.add((vfs, dentry))
            if self.children.get((vfs, dentry), []) != (
                [] if crossed is None else [crossed]
            ):
                return None
            if (vfs, dentry) == self.scope[1:]:
                return "/" + "/".join(reversed(parts))
            mount = self.mounts.get(vfs)
            if not mount:
                return None
            if dentry == mount.root_dentry:
                vfs, dentry, crossed = mount.parent, mount.mountpoint, vfs
                continue
            try:
                parent, name = self.parent_data(dentry)
            except kernel.READ_ERRORS:
                return None
            if parent == dentry or not component(name):
                return None
            parts.append(name)
            dentry, crossed = parent, None
        return None


def component(name):
    return bool(
        name and name not in (".", "..") and "/" not in name and "\x00" not in name
    )


class Catalog:
    def __init__(self, context, module, index):
        self.mask = context.layers[module.layer_name].address_mask
        self.by_task, self.errors, found = {}, {}, {}
        self.host = None

        @lru_cache(maxsize=65536)
        def parent_data(address):
            dentry = module.object("dentry", offset=address, absolute=True)
            name = dentry.d_name.name_as_str() if dentry.d_hash.pprev else None
            return int(dentry.d_parent) & self.mask, name

        for address, record in index.items():
            if record.pid != 1 and record.owner.status != "workload":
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
            except kernel.READ_ERRORS as exc:
                self.errors[address] = kernel.failure_reason(exc)
        self._aliases = {}

    def read_geometry(self, scope, ns, task, parent_data):
        tree = Geometry(scope, {}, defaultdict(list), parent_data)
        seen = set()
        try:
            for m in ns.get_mount_points():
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
                except kernel.READ_ERRORS as exc:
                    tree.incomplete = kernel.failure_reason(exc)
                    continue
                try:
                    mount.info = mountinfo.MountInfo.get_mountinfo(m, task)
                except kernel.READ_ERRORS:
                    pass
            if ns.has_member("nr_mounts") and int(ns.nr_mounts) != len(seen):
                tree.incomplete = (
                    f"Read {len(seen)} of {int(ns.nr_mounts)} namespace mounts"
                )
        except kernel.READ_ERRORS as exc:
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
    return walk_dentries(
        mount.root,
        mount.sb,
        path,
        mask,
        lambda addr: (mount.vfs, addr) in tree.children,
        match,
    )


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
                for child in entry.get_subdirs():
                    try:
                        key = child.vol.offset & mask
                        if (hidden and hidden(key)) or int(
                            child.d_parent
                        ) & mask != addr:
                            continue
                        if not child.d_inode or not child.d_hash.pprev:
                            continue
                        name = child.d_name.name_as_str()
                        if component(name):
                            stack.append((child, current.rstrip("/") + "/" + name))
                    except kernel.READ_ERRORS:
                        continue
        except kernel.READ_ERRORS:
            continue
