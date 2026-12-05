"""Read the default and controller cgroups through this dump's kernel symbols."""

from typing import NamedTuple, Optional

from volatility3.plugins.linux.volatility_k8s import kernel
from volatility3.framework.objects import utility


class CgroupPath(NamedTuple):
    address: int
    path: str
    error: Optional[str] = None


def node_name(context, pointer):
    # The display-oriented string helper can return a prefix on a missing page.
    data = utility.gather_contiguous_bytes_from_address(
        context, context.layers[pointer.vol.layer_name], int(pointer), 256
    )
    raw, terminator, _ = data.partition(b"\x00")
    if not terminator:
        raise ValueError(f"unterminated kernfs name at {int(pointer):#x}")
    return raw.decode("utf-8")


def kernfs_path(context, group):
    parts = []
    seen = set()
    address = int(group)
    try:
        node = group.kn
        while node:
            addr = int(node)
            if addr in seen:
                raise ValueError("cycle in cgroup parent chain")
            if len(seen) >= 256:
                raise ValueError("cgroup parent chain exceeded depth limit")
            seen.add(addr)
            name = node_name(context, node.name) if node.name else ""
            if name and name != "/":
                if "/" in name or len(name.encode()) >= 256:
                    raise ValueError(f"invalid kernfs name at {addr:#x}")
                parts.append(name)
            parent = (
                node.parent if node.has_member("parent") else node.member("__parent")
            )
            if not parent:
                if name not in ("", "/"):
                    raise ValueError(f"parent missing on named kernfs node {addr:#x}")
                return CgroupPath(address, "/" + "/".join(reversed(parts)))
            if not name or name == "/":
                raise ValueError(f"missing non-root kernfs name at {addr:#x}")
            node = parent
        raise ValueError("null cgroup.kn")
    except kernel.READ_ERRORS as exc:
        return CgroupPath(
            address, "/".join(reversed(parts)), kernel.failure_reason(exc)
        )


def read_paths(context, task):
    paths = []
    visited = set()

    def add(group):
        if group and int(group) not in visited:
            visited.add(int(group))
            paths.append(kernfs_path(context, group))

    try:
        css = task.cgroups
        if not css:
            raise ValueError("null task.cgroups")
        if css.has_member("dfl_cgrp"):
            add(css.dfl_cgrp)
        if css.has_member("subsys"):
            for controller in css.subsys:
                try:
                    if controller:
                        add(controller.cgroup)
                except kernel.READ_ERRORS as exc:
                    paths.append(CgroupPath(0, "", kernel.failure_reason(exc)))
    except kernel.READ_ERRORS as exc:
        paths.append(CgroupPath(0, "", kernel.failure_reason(exc)))
    return paths
