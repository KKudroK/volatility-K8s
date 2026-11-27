"""Workload ownership is established only by IDs observed together in a cgroup."""

import re
from dataclasses import dataclass
from typing import NamedTuple, Optional

from volatility3.framework import renderers
from volatility3.plugins.linux.volatility_k8s import output
from volatility3.plugins.linux.volatility_k8s import kernel
from volatility3.plugins.linux.volatility_k8s.kernel import cgroups

UID = r"[0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12}"
POD_FS = re.compile(rf"pod({UID})", re.I)
POD_SLICE = re.compile(
    rf"(?P<root>(?:.+-)?kubepods)(?P<qos>-(?:burstable|besteffort))?-pod(?P<uid>{UID})\.slice",
    re.I,
)
CONTAINER = re.compile(
    r"(?:([0-9a-f]{64})|(?:cri-containerd|crio|docker|libpod)-([0-9a-f]{64})\.scope)",
    re.I,
)
HOST_SERVICE = re.compile(r"/(?:init\.scope|system\.slice/[^/]+\.service)")


class Ownership(NamedTuple):
    status: str
    uid: Optional[str]
    cid: Optional[str]
    reason: Optional[str] = None
    pod_path: Optional[cgroups.CgroupPath] = None


def pod_component(parts, pos, *, from_root=False):
    """Return the observed UID and whether its Kubernetes ancestry was recovered."""
    fs = POD_FS.fullmatch(parts[pos])
    if fs:
        parent = parts[pos - 1] if pos else ""
        parents = ["kubepods"]
        if parent in ("besteffort", "burstable"):
            parents.append(parent)
        uid = fs[1]
    else:
        unit = POD_SLICE.fullmatch(parts[pos])
        if not unit:
            return None, False
        root, qos = unit["root"], unit["qos"]
        parents = [root + ".slice"]
        if from_root:
            # A nested systemd slice must have its encoded ancestor slices.
            prefixes = root.split("-")
            parents = [
                "-".join(prefixes[:i]) + ".slice" for i in range(1, len(prefixes) + 1)
            ]
        if qos:
            parents.append(root + qos + ".slice")
        uid = unit["uid"]
    anchored = (
        parts[:pos] == ["", *parents]
        if from_root
        else parts[max(0, pos - len(parents)) : pos] == parents
    )
    return uid.replace("_", "-").lower(), anchored


def attribute(paths):
    uids, cids, pairs = set(), set(), set()
    pod_path = None
    for path in paths:
        parts = path.path.split("/")
        parent_uid = None
        for pos, component in enumerate(parts):
            container = CONTAINER.fullmatch(component)
            if container:
                cid = (container[1] or container[2]).lower()
                cids.add(cid)
                if parent_uid and path.error is None:
                    pairs.add((parent_uid, cid))
            leaf = pos == len(parts) - 1
            uid, anchored = pod_component(parts, pos, from_root=leaf)
            if uid:
                uids.add(uid)
                if leaf and anchored and path.error is None and path.address:
                    pod_path = path
            parent_uid = uid if anchored else None
    uid = next(iter(uids)) if len(uids) == 1 else None
    cid = next(iter(cids)) if len(cids) == 1 else None
    if (uid, cid) in pairs:
        return Ownership("workload", uid, cid)
    if (
        not uids
        and not cids
        and paths
        and all(
            not p.error
            and (p.path in ("/", "/system.slice") or HOST_SERVICE.fullmatch(p.path))
            for p in paths
        )
        and any(HOST_SERVICE.fullmatch(p.path) for p in paths)
    ):
        return Ownership("host", None, None)
    return Ownership(
        "unknown",
        uid,
        cid,
        "No unambiguous Pod UID and full container ID on one complete cgroup path",
        pod_path if uid else None,
    )


@dataclass
class TaskRecord:
    task: object
    pid: object
    owner: Ownership
    paths: list
    pid_error: Optional[str] = None

    def row(self, item, field, value, source, location, status="observed", reason=None):
        na = renderers.NotApplicableValue()
        absent = renderers.UnreadableValue() if status == "unreadable" else na
        owned = self.owner.status == "workload"
        return output.EvidenceRow(
            self.owner.uid if owned else na,
            self.owner.cid if owned else na,
            self.pid,
            item,
            field,
            value if isinstance(value, int) else absent,
            value if isinstance(value, str) else absent,
            source,
            location,
            status,
            reason if reason else na,
        )

    def read(self, item, field, source, location, reader):
        try:
            value = reader()
            if value is None:
                raise ValueError("value unavailable")
        except kernel.READ_ERRORS as exc:
            return self.row(
                item,
                field,
                None,
                source,
                location,
                "unreadable",
                kernel.failure_reason(exc),
            )
        return self.row(item, field, value, source, location)

    @property
    def location(self):
        return f"kernel VA {self.task.vol.offset:#x}"


def build(context, tasks):
    index = {}
    for task in tasks:
        paths = cgroups.read_paths(context, task)
        pid_error = None
        try:
            pid = int(task.tgid)
        except kernel.READ_ERRORS as exc:
            pid = renderers.UnreadableValue()
            pid_error = kernel.failure_reason(exc)
        index[task.vol.offset] = TaskRecord(
            task, pid, attribute(paths), paths, pid_error
        )
    return index
