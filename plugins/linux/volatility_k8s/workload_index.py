"""Workload ownership is established only by IDs observed together in a cgroup."""

import re
from dataclasses import dataclass
from typing import NamedTuple, Optional

from volatility3.framework import renderers
from volatility3.plugins.linux.volatility_k8s import output
from volatility3.plugins.linux.volatility_k8s import kernel
from volatility3.plugins.linux.volatility_k8s.kernel import cgroups, kubelet
from volatility3.plugins.linux.volatility_k8s.records import containerd

UID = containerd.UID.pattern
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
    root_evidence: Optional[str] = None
    conflicting_cids: frozenset = frozenset()


def pod_component(parts, pos, cgroup_root=None):
    """Return the observed UID and whether its Kubernetes ancestry was recovered."""
    fs = POD_FS.fullmatch(parts[pos])
    root_evidence = None
    if fs:
        parent = parts[pos - 1] if pos else ""
        parents = ["kubepods"]
        if parent in ("besteffort", "burstable"):
            parents.append(parent)
        uid = fs[1]
        if cgroup_root and parts[:pos] == [*cgroup_root[0].split("/"), *parents]:
            root_evidence = cgroup_root[1]
    else:
        unit = POD_SLICE.fullmatch(parts[pos])
        if not unit:
            return None, False, None
        root, qos = unit["root"], unit["qos"]
        # A nested systemd slice must have its encoded ancestor slices.
        prefixes = root.split("-")
        parents = [
            "-".join(prefixes[:i]) + ".slice" for i in range(1, len(prefixes) + 1)
        ]
        if qos:
            parents.append(root + qos + ".slice")
        uid = unit["uid"]
    anchored = root_evidence is not None or parts[:pos] == ["", *parents]
    return uid.replace("_", "-").lower(), anchored, root_evidence


def attribute(paths, cgroup_root=None):
    uids, cids = set(), set()
    verified_pods, pairs = {}, {}
    for path in paths:
        parts = path.path.split("/")
        parent_uid = None
        root_evidence = None
        for pos, component in enumerate(parts):
            container = CONTAINER.fullmatch(component)
            if container:
                cid = (container[1] or container[2]).lower()
                cids.add(cid)
                if parent_uid:
                    pairs[parent_uid, cid] = root_evidence
            uid, anchored, root_evidence = pod_component(parts, pos, cgroup_root)
            if uid:
                uids.add(uid)
            # The Pod evidence survives descendants. Only an immediate container
            # child can pair its ID with this UID on the next iteration.
            parent_uid = (
                uid if anchored and path.error is None and path.address else None
            )
            if parent_uid:
                verified_pods[parent_uid] = (path, root_evidence)

    # Only independently anchored Pod paths and their direct container children
    # can conflict with ownership. Other ID-shaped names remain raw observations.
    if len(verified_pods) == len(pairs) == 1:
        (uid, cid), root_evidence = next(iter(pairs.items()))
        return Ownership("workload", uid, cid, root_evidence=root_evidence)
    pod_uids = verified_pods or uids
    uid = next(iter(pod_uids)) if len(pod_uids) == 1 else None
    cid = next(iter(cids)) if len(cids) == 1 else None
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
    pod_path, root_evidence = verified_pods.get(uid, (None, None))
    return Ownership(
        "unknown",
        uid,
        cid,
        "No unambiguous Pod UID and full container ID on one complete cgroup path",
        pod_path,
        root_evidence,
        frozenset(cids) if len(cids) > 1 else frozenset(),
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
        location = f"kernel VA {self.task.vol.offset:#x}"
        if self.owner.root_evidence:
            return f"{location}, {self.owner.root_evidence}"
        return location


def build(context, tasks):
    index = {}
    custom_candidates = []
    for task in tasks:
        paths = cgroups.read_paths(context, task)
        pid_error = None
        try:
            pid = int(task.tgid)
        except kernel.READ_ERRORS as exc:
            pid = renderers.UnreadableValue()
            pid_error = kernel.failure_reason(exc)
        record = TaskRecord(task, pid, attribute(paths), paths, pid_error)
        index[task.vol.offset] = record
        if any(not p.error and p.address and "/kubepods/" in p.path[1:] for p in paths):
            custom_candidates.append(record)
    if custom_candidates:
        root = kubelet.cgroup_root(context, index.values())
        if root:
            for record in custom_candidates:
                record.owner = attribute(record.paths, root)
    return index
