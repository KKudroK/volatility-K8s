"""Attach UID- and sandbox-linked runtime evidence without changing kernel ownership."""

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime

from volatility3.framework import renderers
from volatility3.framework.objects import utility
from volatility3.plugins.linux.volatility_k8s import kernel, output
from volatility3.plugins.linux.volatility_k8s.kernel import vfs
from volatility3.plugins.linux.volatility_k8s.records import (
    containerd,
    kine_sqlite,
    pod_go,
    kubernetes,
    sandbox,
)


def comm_row(record):
    return record.read(
        "workload_attribution",
        "comm",
        "task_struct.comm",
        record.location,
        lambda: utility.array_to_string(record.task.comm),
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
    yield comm_row(record)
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
    pod_list: bool = False
    volume_report: bool = False
    topology_report: bool = False
    dns_report: bool = False

    @classmethod
    def for_items(cls, items):
        kinds = set()
        dns_report = "dns_service_discovery" in items
        volume_report = bool(
            items & {"volume_mapping", "storage_access", "file_recovery"}
        )
        topology_report = bool(items & {"pod_network_topology", "service_traffic_path"})
        security = "process_security_context" in items
        if volume_report:
            kinds.update(("PersistentVolume", "PersistentVolumeClaim"))
        if (
            volume_report
            or topology_report
            or dns_report
            or security
            or items
            & {
                "process_lineage",
                "namespace_isolation",
                "socket_connections",
                "workload_attribution",
                "pod_details",
            }
        ):
            kinds.add("Pod")
        if "pod_details" in items:
            kinds.add("Event")
        if dns_report or "service_traffic_path" in items:
            kinds.update(("Service", "EndpointSlice"))
        if "socket_connections" in items:
            kinds.add("Service")
        return cls(
            frozenset(kinds),
            security,
            "pod_details" in items,
            "workload_attribution" in items,
            volume_report,
            topology_report,
            dns_report,
        )

    @property
    def runtime(self):
        return self.security or "Pod" in self.kinds

    def matches_file(self, path):
        if self.topology_report and sandbox.CACHE_FILE.search(path):
            return True
        if self.runtime and sandbox.CRIO_FILE.search(path):
            return True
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


def image_key(image):
    # A content digest is independent of its repository alias. For named
    # references, keep the repository and tag together (including registry ports).
    name, _, digest = image.partition("@")
    digest = digest or name
    if re.fullmatch(r"sha256:[0-9a-fA-F]{64}", digest):
        return digest.lower()
    first, slash, _ = name.partition("/")
    if not slash or ("." not in first and ":" not in first and first != "localhost"):
        name = "docker.io/" + name
    if name.startswith("docker.io/") and name.count("/") == 1:
        name = name.replace("docker.io/", "docker.io/library/", 1)
    if ":" not in name.rsplit("/", 1)[-1]:
        name += ":latest"
    return name if "@" not in image else image


def container_labels(metadata, uid, containers):
    names = defaultdict(set)
    for obj in metadata.observations.get(uid, ()):
        for status in container_statuses(obj.get("status", {})):
            if isinstance(status, dict):
                cid = full_cid(status.get("containerID"))
                name = status.get("name")
                if cid and isinstance(name, str) and name:
                    names[cid].add(name)
    for cid in containers:
        attempt = metadata.attempts.get((uid, cid))
        if attempt:
            identity = attempt[0]
            if cid == identity[2]:
                names[cid].add("sandbox")
            elif identity[5]:
                names[cid].add(identity[5])
    return {
        cid: output.printable(next(iter(values)))
        for cid, values in names.items()
        if len(values) == 1
    }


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


READY_TIMESTAMP = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})"
    r"(?:\.([0-9]{1,9}))?(Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)


def ready_time(obj):
    conditions = [
        c
        for c in obj.get("status", {}).get("conditions", ())
        if c.get("type") == "Ready"
    ]
    if len(conditions) != 1:
        return
    for key in ("lastTransitionTime", "lastProbeTime"):
        stamp = conditions[0].get(key)
        match = READY_TIMESTAMP.fullmatch(stamp) if isinstance(stamp, str) else None
        if match:
            seconds, fraction, zone = match.groups()
            try:
                instant = datetime.fromisoformat(seconds + zone.replace("Z", "+00:00"))
            except ValueError:
                continue
            return instant, int((fraction or "").ljust(9, "0"))


def latest_matches(matches, *, ready=False):
    high = max((rank(obj) for obj, _ in matches), default=-1)
    latest = (
        [(obj, value) for obj, value in matches if rank(obj) == high]
        if high >= 0
        else matches
    )
    if ready and len(latest) > 1:
        dated = [(ready_time(obj), obj, value) for obj, value in latest]
        newest = max(
            (stamp for stamp, _, _ in dated if stamp is not None), default=None
        )
        if newest is not None:
            return [(obj, value) for stamp, obj, value in dated if stamp == newest]
    return latest


def report_statuses(objects, live_ids):
    candidates = [obj for obj in objects if obj.get("status")]
    matched = [
        (obj, obj["status"])
        for obj in candidates
        if not live_ids or matches_active_attempts(obj["status"], live_ids)
    ]
    statuses = latest_matches(matched)
    containers = list(statuses)
    matched_ids = {
        full_cid(c.get("containerID"))
        for _, st in statuses
        for c in container_statuses(st)
    }
    for cid in sorted(live_ids - matched_ids):
        relevant = []
        for obj in candidates:
            part = {
                key: [
                    c
                    for c in obj["status"].get(key, ())
                    if full_cid(c.get("containerID")) == cid
                ]
                for key in kubernetes.STATUS_LISTS
            }
            if any(part.values()):
                relevant.append((obj, part))
        containers.extend(latest_matches(relevant))
    return statuses, containers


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
            matches.extend((obj, value) for value in sorted(conditions) or [None])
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
    # Rank observations of Ready itself. A partial Pod can contain the same
    # live attempts at a higher revision without recording this condition.
    ready_matches = [(obj, ready) for obj, ready in matches if ready is not None]
    direct = [
        (obj, ready)
        for obj, ready in ready_matches
        if obj["_source"] == "kubelet status patch"
    ]
    unversioned = next(
        (
            obj
            for obj, _ in matches
            if obj["_source"] == "kubelet status patch"
            and not obj["metadata"].get("resourceVersion")
        ),
        None,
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
    direct_latest = latest_matches(direct, ready=True)
    all_latest = latest_matches(ready_matches, ready=True)
    if direct_latest:
        direct_times = [t for obj, _ in direct_latest if (t := ready_time(obj))]
        all_times = [t for obj, _ in all_latest if (t := ready_time(obj))]
        direct_high = max((rank(obj) for obj, _ in direct_latest), default=-1)
        all_high = max((rank(obj) for obj, _ in all_latest), default=-1)
        if (all_times and (not direct_times or max(all_times) > max(direct_times))) or (
            direct_high < 0 and all_high >= 0 and not direct_times
        ):
            selected = all_latest
        else:
            selected = direct_latest
    else:
        selected = all_latest
    values = {r for _, r in selected if r}
    if len(values) == 1:
        ready = next(iter(values))
        obj = next(obj for obj, r in selected if r == ready)
        yield evidence(uid, "kubelet_ready", ready, obj["_source"], obj["_location"])
    elif values:
        yield evidence(
            uid,
            "kubelet_ready",
            None,
            **identity_locations(
                (obj["_source"], obj["_location"]) for obj, _ in selected
            ),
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
            reason="No Ready condition corroborated by the current container attempts",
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


def identity_locations(citations):
    citations = list(citations)
    return {
        "source": " and ".join(dict.fromkeys(source for source, _ in citations)),
        "location": ", ".join(dict.fromkeys(location for _, location in citations)),
    }


def counted_containers(objects):
    specs = []
    for obj in objects:
        names = obj.get("_declared_containers")
        if names is None:
            names = kubernetes.declared_container_names(obj.get("spec", {}))
        if names is not None:
            specs.append((obj, names))
    latest = {names for _, names in latest_matches(specs)}
    return next(iter(latest)) if len(latest) == 1 else None


def task_live(record):
    try:
        return int(record.task.exit_state) == 0
    except kernel.READ_ERRORS:
        return None


def live_container_ids(records, *, require_attribution=False):
    live, uncertain = set(), set()
    for record in records:
        owner = record.owner
        alive = task_live(record)
        if alive is False:
            continue
        ids = live if alive else uncertain
        if owner.cid and (not require_attribution or owner.status == "workload"):
            ids.add(owner.cid)
        else:
            # None means a possibly live task has no identified container.
            uncertain.update(owner.conflicting_cids or (owner.cid,))
    return live, uncertain - live


def partial_container_evidence(unscoped, index, attempts, observations):
    """Corroborate container IDs for inventory counts without changing ownership."""
    linked, possible = defaultdict(set), defaultdict(set)
    live, uncertain = live_container_ids(unscoped)
    unscoped_ids = live | uncertain
    # A verified Pod path and a separate CID still need the same runtime/status join.
    scoped_live, _ = live_container_ids(
        r for r in index.values() if r.owner.pod_path and r.owner.cid
    )
    live.update(scoped_live)
    cids = unscoped_ids | scoped_live
    if not cids:
        return linked, possible

    claims = defaultdict(set)
    for record in index.values():
        owner = record.owner
        if not owner.uid:
            continue
        for cid in owner.conflicting_cids or (owner.cid,):
            if cid in cids:
                claims[cid].add(owner.uid)
    for uid, cid in attempts:
        if cid in cids:
            claims[cid].add(uid)
    states = defaultdict(set)
    for uid, objects in observations.items():
        for obj in objects:
            if obj.get("_historical"):
                continue
            for entry in container_statuses(obj.get("status", {})):
                cid = full_cid(entry.get("containerID"))
                if cid in cids:
                    claims[cid].add(uid)
                    states[uid, cid].update(entry.get("state", {}))
    for cid in cids - {None}:
        owners = claims[cid]
        for uid in owners:
            key = uid, cid
            if (
                len(owners) == 1
                and cid in live
                and key in attempts
                and states[key] == {"running"}
            ):
                linked[uid].add(cid)
            elif cid in unscoped_ids:
                # Pod-scoped uncertainty is already counted with that Pod's tasks.
                possible[uid].add(cid)
    return linked, possible


def running_containers(uid, records, attempts, objects, declared, linked, possible):
    if not records and not linked:
        return None
    live, uncertain = live_container_ids(records, require_attribution=True)
    live.update(linked)
    identities = {cid: attempts[uid, cid][0] for cid in live if (uid, cid) in attempts}
    sandboxes = {ident[2] for ident in identities.values()}

    # Status alone can describe an older attempt. Join by the full ID of a
    # live task before using the name or distinguishing app and debug roles.
    roles = defaultdict(set)
    auxiliary = set()
    for obj in objects:
        spec = obj.get("spec", {})
        for group in ("initContainers", "ephemeralContainers"):
            auxiliary.update(c["name"] for c in spec.get(group, ()) if c.get("name"))
        for group in kubernetes.STATUS_LISTS:
            for c in obj.get("status", {}).get(group, ()):
                cid = full_cid(c.get("containerID"))
                if (
                    cid in live
                    and isinstance(c.get("name"), str)
                    and c["name"]
                    and set(c.get("state", {})) == {"running"}
                ):
                    roles[cid].add((c["name"], group))

    running = set()
    for cid in live - sandboxes:
        names = {name for name, _ in roles[cid]}
        if cid in identities and identities[cid][5]:
            names.add(identities[cid][5])
        if len(names) != 1:
            return None
        name = next(iter(names))
        groups = {group for _, group in roles[cid]}
        if len(groups) > 1:
            return None
        if declared is None:
            if groups == {"ephemeralContainerStatuses"}:
                continue
            if groups != {"containerStatuses"}:
                return None
        elif name not in declared:
            if groups == {"containerStatuses"} or not (groups or name in auxiliary):
                return None
            continue
        elif groups == {"ephemeralContainerStatuses"}:
            return None
        if name in running:  # Two live IDs claim the same logical container.
            return None
        running.add(name)
    if (possible | uncertain) - live - sandboxes and (
        declared is None or len(running) < len(declared)
    ):
        return None
    return len(running)


def pod_identity(uid, records, objects, attempts, counts=None):
    task_evidence = []
    candidates = []
    evidence_type = "task_cgroup"
    no_task_reason = None
    if records:
        # Cite the attributed task linked to the runtime identity, or one
        # representative task when no attempt was resolved.
        witness = None
        for record in records:
            if record.owner.pod_path:
                if not task_evidence:
                    path = record.owner.pod_path
                    location = (
                        f"{record.location}, cgroup VA {path.address:#x}, {path.path}"
                    )
                    task_evidence.append(("task cgroup", location))
            elif not candidates:
                witness = record
                attempt = attempts.get((uid, record.owner.cid))
                if attempt:
                    ident, source, location = attempt
                    candidates.append(
                        ({"namespace": ident[3], "name": ident[4]}, source, location)
                    )
        if witness:
            task_evidence.append(("task cgroup", witness.location))
    else:
        historical = all(obj.get("_historical") for obj in objects)
        evidence_type = "historical_metadata_only" if historical else "metadata_only"
        no_task_reason = (
            "Historical Pod object with no attributed task"
            if historical
            else "Pod object with no attributed task"
        )
    if not candidates:
        candidates = [
            (obj["metadata"], obj["_source"], obj["_location"]) for obj in objects
        ]

    uid_evidence = task_evidence or [(candidates[0][1], candidates[0][2])]
    citations = list(task_evidence)
    summary = {
        "namespace": None,
        "name": None,
        "tasks": len(records),
        "evidence": evidence_type,
    }
    if counts is not None:
        summary.update(counts)
    fields = []
    for key, field_name in (
        ("name", "pod_name"),
        ("namespace", "kubernetes_namespace"),
    ):
        observations = {}
        for metadata, source, location in candidates:
            if metadata.get(key):
                observations.setdefault(metadata[key], (source, location))
        citations.extend(observations.values())
        if len(observations) == 1:
            summary[key] = next(iter(observations))
            status, reason = "observed", no_task_reason
        elif observations:
            status, reason = "ambiguous", f"Pod objects disagree on {key} for this UID"
        else:
            status, reason = "partial", f"No {key} recovered for this UID"
        field_sources = task_evidence + list(observations.values())
        fields.append(
            evidence(
                uid,
                field_name,
                summary[key],
                status=status,
                reason=reason,
                **identity_locations(field_sources or uid_evidence),
            )
        )

    least_certain = max(
        fields, key=lambda r: ("observed", "partial", "ambiguous").index(r.status)
    )
    reason = least_certain.reason
    if all(row.status == "partial" for row in fields):
        reason = "No namespace/name recovered for this UID"
    inventory = evidence(
        uid,
        "pod",
        json.dumps(summary),
        item="workload_attribution",
        status=least_certain.status,
        reason=reason,
        **identity_locations(citations or uid_evidence),
    )
    return inventory, fields


@dataclass
class Metadata:
    pods: dict = field(default_factory=dict)
    pvcs: list = field(default_factory=list)
    pvs: list = field(default_factory=list)
    services: list = field(default_factory=list)
    endpoint_slices: list = field(default_factory=list)
    container_names: dict = field(default_factory=dict)
    runtime_container_names: dict = field(default_factory=dict)
    runtime_sandbox_ids: set = field(default_factory=set)
    names: dict = field(default_factory=dict)
    attempts: dict = field(default_factory=dict)
    sandboxes: dict = field(default_factory=lambda: defaultdict(list))
    statuses: dict = field(default_factory=dict)
    images: dict = field(default_factory=lambda: defaultdict(list))
    declarations: dict = field(default_factory=dict)
    observations: dict = field(default_factory=lambda: defaultdict(list))
    events: list = field(default_factory=list)

    def pod_identities(self, index, listing=False, references=None):
        tasks = defaultdict(list)
        unscoped = []
        for record in index.values():
            if record.owner.status == "workload" or record.owner.pod_path:
                tasks[record.owner.uid].append(record)
            elif listing and (record.owner.cid or record.owner.conflicting_cids):
                unscoped.append(record)
        observations = dict(self.observations)
        for uid, obj in self.pods.items():
            if not observations.get(uid):
                observations[uid] = (obj,)
        for uid, refs in (references or {}).items():
            if not any(o["metadata"].get("name") for o in observations.get(uid, ())):
                observations[uid] = refs
        if listing:
            linked, possible = partial_container_evidence(
                unscoped, index, self.attempts, observations
            )
        for uid in sorted(tasks.keys() | observations.keys()):
            objects = observations.get(uid, ())
            if objects or uid in tasks:
                records = tasks.get(uid, ())
                counts = None
                if listing:
                    current = [obj for obj in objects if not obj.get("_historical")]
                    declared = counted_containers(current)
                    counts = {
                        "declared": len(declared) if declared is not None else None,
                        "running": running_containers(
                            uid,
                            records,
                            self.attempts,
                            current,
                            declared,
                            linked[uid],
                            possible[uid],
                        ),
                    }
                inventory, fields = pod_identity(
                    uid, records, objects, self.attempts, counts
                )
                yield records, inventory, fields

    def event_references(self):
        references = defaultdict(list)
        for obj in self.events:
            target = obj["involvedObject"]
            references[target["uid"]].append(
                {
                    "metadata": target,
                    "_source": obj["_source"] + " Pod reference",
                    "_historical": bool(obj.get("_historical")),
                    "_location": obj["_location"],
                }
            )
        return references

    def pod_rows(self, index, listing=False):
        """Emit one inventory row per UID with its task or Pod object evidence."""
        for _, inventory, _ in self.pod_identities(
            index, listing, self.event_references()
        ):
            yield inventory

    def pod_process_rows(self, index, pod=None):
        """Link each observed process to the identity recovered for its Pod UID."""
        for records, inventory, (name, namespace) in self.pod_identities(index):
            uid = inventory.pod_uid
            if pod is not None and pod != uid:
                continue
            for record in sorted(
                records, key=lambda r: r.pid if isinstance(r.pid, int) else float("inf")
            ):
                comm = comm_row(record)
                yield (
                    uid,
                    namespace.text_value,
                    name.text_value,
                    comm.container_id,
                    record.pid,
                    comm.text_value,
                )

    def pod_objects(self, uid):
        objects = [
            o for o in self.observations.get(uid, ()) if o["metadata"]["uid"] == uid
        ]
        pod = self.pods.get(uid)
        if pod and pod.get("metadata", {}).get("uid") == uid and pod not in objects:
            objects.append(pod)
        return [o for o in objects if not o.get("_historical")] or objects

    def image_observations(self, uid, cid, *, historical=False):
        objects = self.pod_objects(uid)
        if not historical:
            objects = [o for o in objects if not o.get("_historical")]
        configured = defaultdict(list)
        attempts = []
        for obj in objects:
            spec = obj.get("spec") or obj.get("_inspection_spec") or {}
            status = obj.get("status") or {}
            for group, key in (
                ("containers", "containerStatuses"),
                ("initContainers", "initContainerStatuses"),
                ("ephemeralContainers", "ephemeralContainerStatuses"),
            ):
                for container in spec.get(group, ()):
                    name, image = container.get("name"), container.get("image")
                    if name and containerd.valid_image_ref(image):
                        configured[group, name].append((obj, image))
                for entry in status.get(key, ()):
                    if full_cid(entry.get("containerID")) == cid:
                        attempts.append(
                            (obj, (group, entry.get("name"), entry.get("image")))
                        )

        matches = []
        for obj, (group, name, image) in latest_matches(attempts):
            declarations = configured[group, name]
            local = [(source, value) for source, value in declarations if source is obj]
            matches.extend(local or latest_matches(declarations))
            if not local and containerd.valid_image_ref(image):
                matches.append((obj, image))
        if not attempts:
            attempt = self.attempts.get((uid, cid))
            if attempt and attempt[0][2] != cid:
                name = attempt[0][5]
                groups = [
                    entries for (_, n), entries in configured.items() if n == name
                ]
                if len(groups) == 1:
                    matches.extend(latest_matches(groups[0]))

        runtime = [
            (v, loc)
            for v, loc in self.images.get((uid, cid), ())
            if containerd.valid_image_ref(v)
        ]
        if not matches:
            if len({v for v, _ in runtime}) > 1:
                oci = [
                    item
                    for item in runtime
                    if item[1].startswith(("OCI config.json", "CRI-O OCI config.json"))
                ]
                if len({v for v, _ in oci}) == 1:
                    return oci
                named = [item for item in runtime if not item[0].startswith("sha256:")]
                if len({v for v, _ in named}) == 1:
                    return named
                user_spec = [
                    item
                    for item in named
                    if "Config.image.user_specified_image" in item[1]
                ]
                if len({v for v, _ in user_spec}) == 1:
                    return user_spec
            return runtime
        observations = list(
            dict.fromkeys((v, o.get("_location", "Pod record")) for o, v in matches)
        )
        candidates = {v for v, _ in observations}
        if len(candidates) > 1 and runtime:
            corroborated = defaultdict(list)
            for image, location in runtime:
                matching = (
                    {image}
                    if image in candidates
                    else {v for v in candidates if image_key(v) == image_key(image)}
                )
                for value in matching:
                    corroborated[value].append(location)
            if len(corroborated) == 1:
                value, locations = next(iter(corroborated.items()))
                return [
                    (v, ", ".join([loc, *locations]))
                    for v, loc in observations
                    if v == value
                ]
        return observations

    def rows(self, index, items=None, *, include_security=True):
        details = items is None or "pod_details" in items
        security = include_security and (
            items is None or "process_security_context" in items
        )
        if not (details or security):
            return
        if details:
            for _, _, fields in self.pod_identities(
                index, references=self.event_references()
            ):
                yield from fields
        sandboxes = defaultdict(set)
        owners = defaultdict(set)
        pids = defaultdict(set)
        uncertain = set()
        for r in index.values():
            uid, cid = r.owner.uid, r.owner.cid
            if r.owner.status != "workload":
                continue
            alive = task_live(r)
            if alive is None:
                uncertain.add((uid, cid))
            if details and alive:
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
            if details and alive:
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
                declared, config_loc = self.declarations.get((uid, cid), ({}, None))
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
        image_ids = set(pids)
        for uid in self.observations.keys() | self.pods.keys():
            objects = self.pod_objects(uid)
            _, selected = report_statuses(
                objects, owners.get(uid, set()) - sandboxes[uid]
            )
            image_ids.update(
                (uid, cid)
                for _, st in selected
                for c in container_statuses(st)
                if (cid := full_cid(c.get("containerID")))
            )
        for uid, cid in sorted(image_ids):
            observations = self.image_observations(
                uid, cid, historical=(uid, cid) not in pids
            )
            if not observations:
                continue
            values = {value for value, _ in observations}
            yield evidence(
                uid,
                "container_image",
                next(iter(values)) if len(values) == 1 else None,
                "Pod spec/status or container runtime"
                if (uid, cid) in pids
                else "Pod metadata (no confirmed live task)",
                "; ".join(location for _, location in observations),
                cid,
                status="observed" if len(values) == 1 else "unknown",
            )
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
                    and (uid, cid) not in uncertain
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
            if not owners[uid]:
                continue
            yield from status_rows(
                uid, owners[uid] - sandboxes[uid], self.observations.get(uid, ())
            )


def add_identity(identities, ident, source, location):
    if ident:
        identities[ident[0], ident[1]].setdefault(ident, (source, location))


def resolve_identities(result, candidates, active):
    def is_anchored(uid, cid, ident, source):
        return ident[2] in active[uid] or (
            source in {"OCI config.json", "containerd CRI v1", "CRI-O OCI config.json"}
            and cid in active[uid]
        )

    pod_names = defaultdict(set)
    for (uid, cid), records in candidates.items():
        if uid not in active:
            continue
        names = {
            v[5] for v in records if v[2] != cid and isinstance(v[5], str) and v[5]
        }
        if names:
            result.runtime_container_names[uid, cid] = names
        sandbox_ids = {v[2] for v in records}
        if cid in sandbox_ids:
            result.runtime_sandbox_ids.add((uid, cid))
        elif len(sandbox_ids) == 1:
            result.runtime_sandbox_ids.add((uid, next(iter(sandbox_ids))))
        if cid in active[uid]:
            pod_names[uid].update(
                (v[3], v[4])
                for v, (source, _) in records.items()
                if is_anchored(uid, cid, v, source)
            )
    for uid, names in pod_names.items():
        if len(names) == 1:
            result.names[uid] = next(iter(names))
    for (uid, cid), records in candidates.items():
        if uid not in result.names:
            continue
        anchored = [
            v for v, (source, _) in records.items() if is_anchored(uid, cid, v, source)
        ]
        if not anchored or len({v[2:5] for v in anchored}) != 1:
            continue
        names = {v[5] for v in anchored if v[5]}
        if len(names) > 1:
            continue
        # Prefer evidence containing the attempt number when available.
        ident = max(anchored, key=lambda v: (v[6] is not None, bool(v[5])))
        source, location = records[ident]
        if names and not ident[5]:
            named = next(v for v in anchored if v[5])
            sources = identity_locations((records[ident], records[named]))
            ident = (*ident[:5], named[5], ident[6])
            source, location = sources["source"], sources["location"]
        result.attempts[uid, cid] = (ident, source, location)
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
    if wloc and wal is None:
        return
    versions, snapshots = {}, []
    for revision, key, data in kine_sqlite.records(db, wal, kinds):
        # A tombstone or unreadable newer value supersedes older decoded rows.
        versions[key] = revision
        obj = kubernetes.decode_envelope(data) if data else None
        if (
            not obj
            and data
            and len(data) <= kubernetes.LIMIT
            and data.lstrip().startswith(b"{")
        ):
            try:
                obj = kubernetes.json_resource(
                    json.loads(data, object_pairs_hook=kubernetes.unique_members)
                )
            except kubernetes.ERRORS:
                continue
        if not obj or obj["kind"] not in kinds:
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
    pod_uids = set()
    for r in index.values():
        if r.owner.status == "workload":
            if task_live(r):
                active[r.owner.uid].add(r.owner.cid)
        if r.owner.status == "workload" or r.owner.pod_path:
            pod_uids.add(r.owner.uid)
    runtime = defaultdict(dict)
    declarations = defaultdict(list)
    resources, seen = [], set()
    dbs, cni = defaultdict(dict), defaultdict(list)
    for _, inode, path in cached_files:
        if not inputs.matches_file(path):
            continue
        try:
            kfile = path.endswith(SQLITE_SUFFIXES)
            loc = f"{path}, inode VA {inode.vol.offset:#x}"
            wal = kfile and path.endswith("-wal")
            if wal:
                # Record its presence before any read or limit check can fail.
                files = dbs[int(inode.i_sb), path[:-4]]
                files["wal"] = None, loc
            size = int(inode.i_size)
            if wal and size == 0:
                files["wal"] = b"", loc
                continue
            if not 0 < size <= (kine_sqlite.MAX_DB if kfile else kubernetes.LIMIT):
                continue
            file = vfs.read_inode(inode)
            raw = file.complete_bytes()
            if kfile:
                if wal and raw is not None and len(raw) == size:
                    files["wal"] = raw, loc
                elif not wal and raw and raw.startswith(b"SQLite format 3\0"):
                    dbs[int(inode.i_sb), path]["db"] = raw, loc
                continue
            if inputs.topology_report and (match := sandbox.CACHE_FILE.search(path)):
                sid = match[1]
                if raw and (fact := sandbox.cni_cache(raw, sid, path)):
                    cni[sid].append(fact)
                continue
            if raw is None:
                if not inputs.runtime or not path.endswith("/config.json"):
                    continue
                attrs = containerd.cached_annotations(file.ranges)
                if not attrs:
                    continue
                data = {"annotations": attrs}
                loc += ", annotations in resident file prefix"
            else:
                data = json.loads(raw)
            source = "OCI config.json"
            crio = sandbox.CRIO_FILE.search(path)
            if crio:
                cid = crio[1]
                source = "CRI-O OCI config.json"
                ident, fact = sandbox.crio_oci(
                    data, cid, network=inputs.topology_report
                )
                if not ident:
                    ident = sandbox.crio_container_oci(data, cid)
                if ident and cid not in active.get(ident[0], ()):
                    continue
                if ident and fact is not None:
                    result.sandboxes[ident[0], cid].append(fact)
            else:
                cid, suffix = RUNTIME_FILE.search(path).groups()
                if suffix == "status":
                    state = containerd.status(data)
                    if state:
                        result.statuses[cid] = state, loc
                    continue
                ident = containerd.oci(data, cid)
            if (
                inputs.statuses
                and ident
                and ident[1] != ident[2]
                and cid in active.get(ident[0], ())
            ):
                image = containerd.oci_image(data["annotations"], crio)
                if image:
                    value, key = image
                    result.images[ident[0], cid].append(
                        (value, f"{source}, {key}, {loc}")
                    )
            add_identity(runtime, ident, source, loc)
            if raw is None:
                continue
            if (
                ident
                and inputs.security
                and cid != ident[2]
                and cid in active.get(ident[0], ())
            ):
                declared = containerd.declared_security(data)
                if declared:
                    declarations[ident[0], cid].append((declared, loc))
        except kubernetes.ERRORS:
            continue
    need_runtime = "Pod" in inputs.kinds or bool(declarations)
    if not inputs.kinds and not need_runtime:
        return result
    for files in dbs.values():
        kine_resources(files, resources, seen, inputs.kinds)
    processes = (
        {"kubelet", "kube-apiserver", "kube-proxy", "coredns"}
        if inputs.kinds
        else set()
    )
    if "Pod" in inputs.kinds and pod_uids:
        # etcd memory-maps its append-only MVCC bbolt DB; only recover Pods
        # anchored to live kernel cgroup UIDs to avoid resurrecting deleted objects.
        processes.add("etcd")
    if need_runtime:
        processes.add("containerd")
    if inputs.topology_report:
        processes.add("crio")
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
            scan_kinds = frozenset(("Pod",)) if comm == "etcd" else inputs.kinds
            for kind, obj, pos in kubernetes.memory_records(
                context,
                layer,
                heap + mapped,
                comm,
                pod_uids,
                scan_kinds,
                **(
                    {"sandbox_network": True}
                    if inputs.topology_report and comm != "etcd"
                    else {}
                ),
                **({"pod_dns": True} if inputs.dns_report else {}),
                **({"pod_security": True} if inputs.security else {}),
            ):
                loc = f"{comm} PID {r.pid}, process VA {pos:#x}"
                if kind == "cri":
                    add_identity(runtime, obj, "containerd CRI v1", loc)
                elif kind == "cri_image":
                    uid, cid, image, field_name = obj
                    if inputs.statuses and cid in active.get(uid, ()):
                        result.images[uid, cid].append(
                            (image, f"containerd CRI v1, {field_name}, {loc}")
                        )
                elif kind == "sandbox_network":
                    uid, sid, fact = obj
                    if sid in active.get(uid, ()):
                        if fact.get("identity"):
                            add_identity(
                                runtime,
                                fact["identity"],
                                fact["runtime"] + " CRI status",
                                loc,
                            )
                        if fact not in result.sandboxes[uid, sid]:
                            result.sandboxes[uid, sid].append(fact)
                elif kind == "patch":
                    accept_resource(obj, "kubelet status patch", loc, resources, seen)
                elif kind == "json":
                    if (
                        comm == "etcd"
                        and obj.get("metadata", {}).get("uid") not in pod_uids
                    ):
                        continue
                    accept_resource(
                        obj, comm + " serialized " + obj["kind"], loc, resources, seen
                    )
                else:
                    if (
                        comm == "etcd"
                        and obj.get("metadata", {}).get("uid") not in pod_uids
                    ):
                        continue
                    accept_resource(
                        obj, comm + " runtime.Unknown", loc, resources, seen
                    )
        except kubernetes.ERRORS:
            continue
    # A terminated status can also identify an execution whose last task is a zombie.
    anchors = {uid: set(ids) for uid, ids in active.items()}
    for record in index.values():
        owner = record.owner
        state = result.statuses.get(owner.cid)
        if (
            owner.status == "workload"
            and state
            and state[0][0] == "terminated"
            and task_live(record) is False
        ):
            anchors.setdefault(owner.uid, set()).add(owner.cid)
    resolve_identities(result, runtime, anchors)
    for key, candidates in declarations.items():
        identities = runtime[key]
        names = {ident[5] for ident in identities if ident[5]}
        if len({ident[2:5] for ident in identities}) != 1 or len(names) > 1:
            continue
        values = defaultdict(set)
        for fields, _ in candidates:
            for name, value in fields.items():
                values[name].add(value)
        result.declarations[key] = (
            {
                field: next(iter(options))
                for field, options in values.items()
                if len(options) == 1
            },
            candidates[0][1],
        )
    if inputs.topology_report:
        for (uid, cid), entry in result.attempts.items():
            sid = entry[0][2]
            if sid in cni:
                result.sandboxes[uid, sid].extend(cni[sid])
    for pid, layer, exe, heap in kubelets:
        for obj in kubernetes.go_pods(
            context,
            layer,
            exe,
            heap,
            result.names,
            inputs.pod_list,
            inspect_pod=inputs.volume_report
            or inputs.dns_report
            or inputs.security
            or "Event" in inputs.kinds,
        ):
            location = f"kubelet PID {pid}, " + obj.pop("_location")
            accept_resource(obj, obj.pop("_source"), location, resources, seen)
        if inputs.volume_report:
            for obj, address in pod_go.storage_objects(
                context, layer, exe, heap, resources
            ):
                accept_resource(
                    obj,
                    "kubelet Go " + obj["kind"],
                    f"kubelet PID {pid}, process VA {address:#x}",
                    resources,
                    seen,
                )
    latest = {}
    for obj in resources:
        uid = obj["metadata"]["uid"]
        kind = obj["kind"]
        if kind == "Event":
            result.events.append(obj)
            continue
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
