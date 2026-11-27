"""Attach UID- and sandbox-linked runtime evidence without changing kernel ownership."""

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field

from volatility3.framework import renderers
from volatility3.framework.objects import utility
from volatility3.plugins.linux.volatility_k8s import output
from volatility3.plugins.linux.volatility_k8s.kernel import vfs
from volatility3.plugins.linux.volatility_k8s.records import (
    containerd,
    kine_sqlite,
    kubernetes,
)


def rows(record):
    item = "workload_attribution"
    owner = record.owner
    yield record.row(
        item,
        "membership",
        owner.status,
        "task_struct.cgroups",
        record.location,
        "partial" if owner.status == "unknown" else "observed",
        owner.reason,
    )
    if record.pid_error:
        yield record.row(
            item,
            "host_pid",
            None,
            "task_struct.tgid",
            record.location,
            "unreadable",
            record.pid_error,
        )
    yield record.read(
        item,
        "comm",
        "task_struct.comm",
        record.location,
        lambda: utility.array_to_string(record.task.comm),
    )
    for path in record.paths:
        location = (
            f"{record.location}, cgroup VA {path.address:#x}"
            if path.address
            else record.location
        )
        yield record.row(
            item,
            "cgroup_path",
            path.path or None,
            "cgroup.kn",
            location,
            ("partial" if path.path else "unreadable") if path.error else "observed",
            path.error,
        )
    if owner.status == "unknown":
        for field, value in (
            ("observed_pod_uid", owner.uid),
            ("observed_container_id", owner.cid),
        ):
            if value:
                yield record.row(
                    item,
                    field,
                    value,
                    "cgroup.kn",
                    record.location,
                    "partial",
                    owner.reason,
                )


RUNTIME_FILE = re.compile(r"/([0-9a-f]{64})/(status|config\.json)$")
SQLITE_SUFFIXES = (
    ".db",
    ".sqlite",
    ".sqlite3",
    ".db-wal",
    ".sqlite-wal",
    ".sqlite3-wal",
)


def is_metadata_path(path):
    return path.endswith(SQLITE_SUFFIXES) or (
        "containerd" in path and RUNTIME_FILE.search(path) is not None
    )


def is_oci_config_path(path):
    return path.endswith("/config.json") and is_metadata_path(path)


@dataclass(frozen=True)
class MetadataInputs:
    kinds: frozenset = frozenset(kubernetes.KINDS)
    security: bool = True
    statuses: bool = True

    @classmethod
    def for_items(cls, items):
        kinds = set()
        if items & {"volume_mapping", "storage_access", "file_recovery"}:
            kinds.update(("Pod", "PersistentVolume", "PersistentVolumeClaim"))
        if items & {"workload_attribution", "pod_details", "pod_network_topology"}:
            kinds.add("Pod")
        if items & {
            "socket_connections",
            "dns_service_discovery",
            "service_traffic_path",
        }:
            kinds.add("Service")
        if "service_traffic_path" in items:
            kinds.add("EndpointSlice")
        return cls(
            frozenset(kinds),
            "process_security_context" in items,
            "pod_details" in items,
        )

    @property
    def runtime(self):
        return self.security or "Pod" in self.kinds

    def matches_file(self, path):
        if path.endswith(SQLITE_SUFFIXES):
            return bool(self.kinds)
        if not self.runtime:
            return False
        return is_metadata_path(path) if self.statuses else is_oci_config_path(path)


def evidence(
    uid,
    field,
    value,
    source,
    location,
    cid=None,
    pid=None,
    status="observed",
    reason=None,
    item="pod_details",
):
    na = renderers.NotApplicableValue()
    return output.EvidenceRow(
        uid,
        cid or na,
        pid if pid is not None else na,
        item,
        field,
        value if isinstance(value, int) else na,
        value if isinstance(value, str) else na,
        source,
        location,
        status,
        reason or na,
    )


def full_cid(ref):
    if isinstance(ref, str) and "://" in ref:
        value = ref.split("://", 1)[1]
        if containerd.valid(containerd.FULL_ID, value):
            return value


def rank(obj):
    rv = obj["metadata"].get("resourceVersion")
    return (
        int(rv)
        if isinstance(rv, str) and rv.isascii() and rv.isdigit() and len(rv) <= 20
        else -1
    )


def container_statuses(status):
    for key in kubernetes.STATUS_LISTS:
        yield from status.get(key, [])


def matches_active_attempts(status, active):
    if not active or not status.get("containerStatuses"):
        return False
    running = set()
    for attempt in container_statuses(status):
        cid = full_cid(attempt.get("containerID"))
        state = attempt.get("state")
        if not isinstance(state, dict) or len(state) != 1:
            return False
        mode, details = next(iter(state.items()))
        if not isinstance(details, dict):
            return False
        if mode == "running":
            if not cid or cid in running:
                return False
            running.add(cid)
        elif mode not in ("terminated", "waiting") or cid in active:
            return False
    return running == active


def latest_matches(matches):
    high = max((rank(obj) for obj, _ in matches), default=-1)
    return [(obj, ready) for obj, ready in matches if rank(obj) in (-1, high)]


def status_rows(uid, active, observations):
    matches = []
    history = set()
    revisions = set()
    for obj in observations:
        st = obj.get("status", {})
        conditions = {
            c.get("status")
            for c in st.get("conditions", [])
            if c.get("type") == "Ready"
        } & {"True", "False", "Unknown"}
        ready = next(iter(conditions)) if len(conditions) == 1 else None
        src, loc = obj["_source"], obj["_location"]
        version = obj["metadata"].get("resourceVersion")
        if version and (src, version) not in revisions:
            revisions.add((src, version))
            yield evidence(uid, "pod_object_revision", version, src, loc)
        if ready and (src, version, ready) not in history:
            history.add((src, version, ready))
            condition_field = (
                "ready_at_revision"
                if src == "Kine committed Pod"
                else "observed_ready_condition"
            )
            yield evidence(uid, condition_field, ready, src, loc)
        if obj.get("_historical"):
            continue
        if matches_active_attempts(st, active):
            matches.append((obj, ready))
    observed = [obj for obj, _ in matches if obj["metadata"].get("resourceVersion")]
    if observed and (
        all(rank(obj) >= 0 for obj in observed)
        or len({obj["metadata"]["resourceVersion"] for obj in observed}) == 1
    ):
        latest = max(observed, key=rank)
        yield evidence(
            uid,
            "observed_resource_version",
            latest["metadata"]["resourceVersion"],
            latest["_source"],
            latest["_location"],
        )
    yield evidence(
        uid,
        "api_freshness",
        "unknown",
        "capture-time API revision",
        renderers.NotApplicableValue(),
        status="unknown",
        reason="No independent capture-time API revision in this observation",
    )
    # The kubelet also holds API-sourced Pod objects. Only a UID-linked status
    # patch ties the Ready condition to a kubelet-produced update.
    direct = latest_matches(
        [
            (obj, ready)
            for obj, ready in matches
            if obj["_source"] == "kubelet status patch"
        ]
    )
    unversioned = next(
        (obj for obj, _ in direct if not obj["metadata"].get("resourceVersion")), None
    )
    if unversioned:
        yield evidence(
            uid,
            "patch_resource_version",
            None,
            unversioned["_source"],
            unversioned["_location"],
            status="unknown",
            reason="UID-linked status patch has no resourceVersion",
        )
    values = {r for _, r in direct if r}
    if len(values) == 1:
        ready = next(iter(values))
        obj = next(obj for obj, r in direct if r == ready)
        yield evidence(uid, "kubelet_ready", ready, obj["_source"], obj["_location"])
    elif values:
        yield evidence(
            uid,
            "kubelet_ready",
            None,
            "kubelet status patch",
            direct[0][0]["_location"],
            status="ambiguous",
            reason="Conflicting Ready values for the observed attempts",
        )
    else:
        yield evidence(
            uid,
            "kubelet_ready",
            None,
            "Pod status",
            renderers.NotApplicableValue(),
            status="unknown",
            reason="No direct kubelet Ready condition corroborated by the current container attempts",
        )
    emitted = set()
    for obj, _ in latest_matches(matches):
        st = obj["status"]
        for key in ("phase", "podIP"):
            value = st.get(key)
            if value and (key, value) not in emitted:
                emitted.add((key, value))
                yield evidence(uid, key, value, obj["_source"], obj["_location"])
        for c in container_statuses(st):
            cid = full_cid(c.get("containerID"))
            if cid not in active:
                continue
            old = c.get("lastState", {}).get("terminated", {})
            for key, v in [
                ("restart_count", c.get("restartCount")),
                ("previous_container_id", full_cid(old.get("containerID"))),
                ("previous_exit_code", old.get("exitCode")),
            ]:
                if v is not None and (cid, key, v) not in emitted:
                    emitted.add((cid, key, v))
                    yield evidence(uid, key, v, obj["_source"], obj["_location"], cid)


@dataclass
class Metadata:
    pods: dict = field(default_factory=dict)
    pvcs: list = field(default_factory=list)
    pvs: list = field(default_factory=list)
    services: list = field(default_factory=list)
    endpoint_slices: list = field(default_factory=list)
    container_names: dict = field(default_factory=dict)
    names: dict = field(default_factory=dict)
    attempts: dict = field(default_factory=dict)
    statuses: dict = field(default_factory=dict)
    declarations: dict = field(default_factory=dict)
    observations: dict = field(default_factory=lambda: defaultdict(list))

    def _pod_identities(self, index):
        tasks = defaultdict(list)
        for record in index.values():
            if record.owner.status == "workload":
                tasks[record.owner.uid].append(record)
        for uid in sorted(tasks.keys() | self.observations.keys() | self.pods.keys()):
            records = tasks.get(uid, ())
            objects = self.observations.get(uid, ())
            if not objects and uid in self.pods:
                objects = [self.pods[uid]]
            if not records and not objects:
                continue

            names = {}
            evidence_type = "task_cgroup"
            sources = {}
            locations = {}
            if records:
                sources["task cgroup"] = None
                # resolve_identities already requires an active sandbox and one
                # unambiguous namespace/name. Cite the task linked to this record.
                for record in records:
                    attempt = self.attempts.get((uid, record.owner.cid))
                    if attempt:
                        ident, source, location = attempt
                        names[ident[3], ident[4]] = source, location
                        break
                locations[record.location] = None
            else:
                evidence_type = (
                    "historical_metadata_only"
                    if all(obj.get("_historical") for obj in objects)
                    else "metadata_only"
                )
            if not names:
                for obj in objects:
                    meta = obj["metadata"]
                    if meta.get("namespace") and meta.get("name"):
                        names.setdefault(
                            (meta["namespace"], meta["name"]),
                            (obj["_source"], obj["_location"]),
                        )
            for source, location in names.values():
                sources[source] = None
                locations[location] = None
            if not records and not names:
                sources[objects[0]["_source"]] = None
                locations[objects[0]["_location"]] = None
            namespace = name = None
            status, reason = "observed", None
            if len(names) == 1:
                namespace, name = next(iter(names))
            elif names:
                status, reason = (
                    "ambiguous",
                    "Pod objects disagree on namespace/name for this UID",
                )
            else:
                status, reason = "partial", "No namespace/name recovered for this UID"
            if not records and not reason:
                reason = (
                    "Historical Pod object with no attributed task"
                    if evidence_type == "historical_metadata_only"
                    else "Pod object with no attributed task"
                )
            summary = {
                "namespace": namespace,
                "name": name,
                "tasks": len(records),
                "evidence": evidence_type,
            }
            yield (
                uid,
                summary,
                {
                    "source": " and ".join(sources),
                    "location": ", ".join(locations),
                    "status": status,
                    "reason": reason,
                },
            )

    def pod_rows(self, index):
        """Emit one inventory row per UID with its task or Pod object evidence."""
        for uid, summary, provenance in self._pod_identities(index):
            yield evidence(
                uid,
                "pod",
                json.dumps(summary),
                item="workload_attribution",
                **provenance,
            )

    def rows(self, index, items=None):
        details = items is None or "pod_details" in items
        security = items is None or "process_security_context" in items
        if not (details or security):
            return
        if details:
            for uid, summary, provenance in self._pod_identities(index):
                yield evidence(uid, "pod_name", summary["name"], **provenance)
                yield evidence(
                    uid, "kubernetes_namespace", summary["namespace"], **provenance
                )
        sandboxes = defaultdict(set)
        owners = defaultdict(set)
        pids = defaultdict(set)
        for r in index.values():
            uid, cid = r.owner.uid, r.owner.cid
            if r.owner.status != "workload":
                continue
            if details:
                owners[uid].add(cid)
                pids[uid, cid].add(r.pid)
            ident = self.attempts.get((uid, cid))
            if not ident:
                if details:
                    yield evidence(
                        uid,
                        "runtime_state",
                        None,
                        "task cgroup",
                        r.location,
                        cid,
                        r.pid,
                        status="unknown",
                        reason="Runtime metadata did not establish this container and sandbox",
                    )
                continue
            (_, _, sid, ns, name, _, _), src, loc = ident
            if items is None:
                for key, value in [("pod_name", name), ("kubernetes_namespace", ns)]:
                    yield r.row("workload_attribution", key, value, src, loc)
            if details:
                sandboxes[uid].add(sid)
            if cid == sid:
                continue
            if details:
                yield evidence(
                    uid,
                    "running_container_id",
                    cid,
                    src + " and task cgroup",
                    loc + ", " + r.location,
                    cid,
                    r.pid,
                )
            if security:
                declared, config_loc = self.declarations.get(cid, ({}, None))
                for key, value in declared.items():
                    yield evidence(
                        uid,
                        key,
                        value,
                        "OCI config.json",
                        config_loc,
                        cid,
                        r.pid,
                        item="process_security_context",
                    )
        if not details:
            return
        for (uid, cid), (ident, src, loc) in self.attempts.items():
            _, _, sid, _, _, container, attempt = ident
            yield evidence(uid, "sandbox_id", sid, src, loc, cid)
            if container:
                yield evidence(uid, "container_name", container, src, loc, cid)
            if attempt is not None:
                yield evidence(uid, "runtime_attempt", attempt, src, loc, cid)
            if cid in self.statuses:
                (state, pid, exit_code), fileloc = self.statuses[cid]
                if (
                    state == "running"
                    and pid in pids[uid, cid]
                    or state == "terminated"
                    and cid not in owners[uid]
                ):
                    yield evidence(
                        uid,
                        "runtime_state",
                        state,
                        "containerd status",
                        fileloc,
                        cid,
                        pid if pid else None,
                    )
                    if state == "terminated":
                        yield evidence(
                            uid,
                            "runtime_exit_code",
                            exit_code,
                            "containerd status",
                            fileloc,
                            cid,
                        )
        for uid in owners:
            yield from status_rows(
                uid, owners[uid] - sandboxes[uid], self.observations.get(uid, ())
            )


def add_identity(identities, ident, source, location):
    if ident:
        identities[ident[0], ident[1]].setdefault(ident, (source, location))


def resolve_identities(result, candidates, active):
    pod_names = defaultdict(set)
    for (uid, cid), records in candidates.items():
        if cid in active.get(uid, ()):
            pod_names[uid].update((v[3], v[4]) for v in records if v[2] in active[uid])
    for uid, names in pod_names.items():
        if len(names) == 1:
            result.names[uid] = next(iter(names))
    for (uid, cid), records in candidates.items():
        if uid not in result.names:
            continue
        anchored = [v for v in records if v[2] in active.get(uid, ())]
        if not anchored or len({v[2:5] for v in anchored}) != 1:
            continue
        names = {v[5] for v in anchored if v[5]}
        if len(names) > 1:
            continue
        # Prefer evidence containing the attempt number when available.
        ident = max(anchored, key=lambda v: (v[6] is not None, bool(v[5])))
        result.attempts[uid, cid] = (ident, *records[ident])
        if cid != ident[2] and names:
            result.container_names[cid] = next(iter(names))


def accept_resource(obj, source, location, resources, seen):
    key = json.dumps(obj, sort_keys=True, separators=(",", ":")), source
    if key in seen:
        return
    seen.add(key)
    obj.update(_source=source, _location=location)
    resources.append(obj)


def kine_resources(files, resources, seen, kinds=kubernetes.KINDS):
    if "db" not in files:
        return
    db, loc = files["db"]
    wal, wloc = files.get("wal", (None, None))
    if wloc and not wal:
        return
    versions, snapshots = {}, []
    for revision, key, data in kine_sqlite.records(db, wal, kinds):
        # A tombstone or unreadable newer value supersedes older decoded rows.
        versions[key] = revision
        obj = kubernetes.decode_envelope(data) if data else None
        if not obj:
            continue
        meta = obj["metadata"]
        prefix = kine_sqlite.PREFIXES[obj["kind"]]
        path = (meta["namespace"] + "/" if meta.get("namespace") else "") + meta["name"]
        if key != prefix + path:
            continue
        meta["resourceVersion"] = str(revision)
        snapshots.append((key, revision, obj))
    for key, revision, obj in snapshots:
        obj["_historical"] = versions[key] != revision
        location = f"{loc}, {wloc or 'no WAL'}, key {key}, rowid {revision}"
        accept_resource(obj, "Kine committed " + obj["kind"], location, resources, seen)


def collect_metadata(context, kernel, index, cached_files, *, inputs=MetadataInputs()):
    result = Metadata()
    active = defaultdict(set)
    for r in index.values():
        if r.owner.status == "workload":
            active[r.owner.uid].add(r.owner.cid)
    runtime = defaultdict(dict)
    resources, seen = [], set()
    dbs = defaultdict(dict)
    for _, inode, path in cached_files:
        if not inputs.matches_file(path):
            continue
        try:
            kfile = path.endswith(SQLITE_SUFFIXES)
            if (
                not 0
                < int(inode.i_size)
                <= (kine_sqlite.MAX_DB if kfile else kubernetes.LIMIT)
            ):
                continue
            loc = f"{path}, inode VA {inode.vol.offset:#x}"
            file = vfs.read_inode(inode)
            wal = kfile and path.endswith("-wal")
            raw = kine_sqlite.wal_prefix(file) if wal else file.complete_bytes()
            if kfile:
                if wal or (raw and raw.startswith(b"SQLite format 3\0")):
                    base = path[:-4] if wal else path
                    dbs[int(inode.i_sb), base]["wal" if wal else "db"] = raw, loc
                continue
            if raw is None:
                continue
            data = json.loads(raw)
            cid, suffix = RUNTIME_FILE.search(path).groups()
            if suffix == "status":
                state = containerd.status(data)
                if state:
                    result.statuses[cid] = state, loc
            else:
                obj = containerd.oci(data, cid)
                add_identity(runtime, obj, "OCI config.json", loc)
                if obj and inputs.security:
                    declared = containerd.declared_security(data)
                    if declared:
                        result.declarations[cid] = declared, loc
        except kubernetes.ERRORS:
            continue
    need_runtime = "Pod" in inputs.kinds or bool(result.declarations)
    if not inputs.kinds and not need_runtime:
        return result
    for files in dbs.values():
        kine_resources(files, resources, seen, inputs.kinds)
    processes = (
        {"kubelet", "kube-apiserver", "kube-proxy", "coredns"}
        if inputs.kinds
        else set()
    )
    if need_runtime:
        processes.add("containerd")
    kubelets = []
    for r in index.values():
        try:
            comm = utility.array_to_string(r.task.comm)
            if comm not in processes:
                continue
            name = r.task.add_process_layer()
            if not name:
                continue
            layer = context.layers[name]
            heap, exe, mapped = kubernetes.memory_sections(context, r.task, layer)
            if comm == "kubelet" and "Pod" in inputs.kinds:
                kubelets.append((r.pid, layer, exe, heap))
            for kind, obj, pos in kubernetes.memory_records(
                context, layer, heap + mapped, comm, active, inputs.kinds
            ):
                loc = f"{comm} PID {r.pid}, process VA {pos:#x}"
                if kind == "cri":
                    add_identity(runtime, obj, "containerd CRI v1", loc)
                elif kind == "patch":
                    accept_resource(obj, "kubelet status patch", loc, resources, seen)
                else:
                    accept_resource(
                        obj, comm + " runtime.Unknown", loc, resources, seen
                    )
        except kubernetes.ERRORS:
            continue
    resolve_identities(result, runtime, active)
    for pid, layer, exe, heap in kubelets:
        for obj in kubernetes.go_pods(context, layer, exe, heap, result.names):
            location = f"kubelet PID {pid}, " + obj.pop("_location")
            accept_resource(obj, obj.pop("_source"), location, resources, seen)
    latest = {}
    for obj in resources:
        uid = obj["metadata"]["uid"]
        kind = obj["kind"]
        if kind == "Pod":
            result.observations[uid].append(obj)
            if uid not in active or "spec" not in obj:
                continue
        if obj.get("_historical"):
            continue
        if (kind, uid) not in latest or rank(obj) > rank(latest[kind, uid]):
            latest[kind, uid] = obj
    destinations = {
        "PersistentVolumeClaim": result.pvcs,
        "PersistentVolume": result.pvs,
        "Service": result.services,
        "EndpointSlice": result.endpoint_slices,
    }
    for (kind, uid), obj in latest.items():
        if kind == "Pod":
            result.pods[uid] = obj
        else:
            destinations[kind].append(obj)
    return result
