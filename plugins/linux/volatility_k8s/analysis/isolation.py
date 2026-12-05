"""Present the six Linux namespace identities and sharing observed for each Pod."""

from collections import Counter, defaultdict
from itertools import combinations

from volatility3.plugins.linux.volatility_k8s.analysis import workloads
from volatility3.plugins.linux.volatility_k8s.kernel import namespaces
from volatility3.plugins.linux.volatility_k8s.output import cell, text_table

KINDS = ("net", "pid", "mnt", "ipc", "uts", "user")


def relation(left, right):
    """Compare all observed processes on both sides, retaining unreadable IDs."""
    if None in left or None in right:
        return "UNREADABLE"
    common = left & right
    if common and len(left | right) > 1:
        return "MIXED"
    if not left or not right:
        return "UNKNOWN"
    return "SHARED" if common else "ISOLATED"


def host_shared(values, host):
    state = relation(values, {host})
    return {"SHARED": "YES", "ISOLATED": "NO"}.get(state, state)


def relation_lines(groups, pod_ids, names, host):
    containers = [cid for cid in groups if cid]
    counts = Counter(names[cid].upper() for cid in containers if cid in names)
    labels = {
        cid: names[cid].upper()
        if cid in names and counts[names[cid].upper()] == 1
        else cell(cid)
        for cid in groups
    }
    # A separate six-row table per pair keeps the output readable on wide Pods.
    host_states = {k: host_shared(pod_ids[k], host.get(k)) for k in KINDS}
    host_header = "POD HOST SHARED" if len(groups) > 2 else "HOST SHARED"
    if len(containers) < 2:
        yield from text_table(
            ("TYPE", "HOST SHARED"), ((k.upper(), host_states[k]) for k in KINDS)
        )
    for i, (left, right) in enumerate(combinations(containers, 2)):
        if i:
            yield ""
        yield from text_table(
            ("TYPE", f"{labels[left]} ↔ {labels[right]}", host_header),
            (
                (k.upper(), relation(groups[left][k], groups[right][k]), host_states[k])
                for k in KINDS
            ),
        )

    rows = []
    for k in KINDS:
        states = [host_shared(ids[k], host.get(k)) for ids in groups.values()]
        if len(set(states)) > 1 or "MIXED" in states:
            rows.append((k.upper(), cell(host.get(k)), *states))
    if rows:
        yield ""
        yield "[HOST SHARING BY CONTAINER]"
        yield from text_table(("TYPE", "HOST NS", *labels.values()), rows)


def peer_lines(uid, pods, by_pod, holders):
    if len(pods) < 2:
        return
    yield ""
    yield "[CROSS-POD RELATION]"
    yield from text_table(
        ("PEER POD UID", "NAMESPACE", "POD NAME", *(k.upper() for k in KINDS)),
        (
            (
                peer,
                ns,
                name,
                *(relation(by_pod[uid][k], by_pod[peer][k]) for k in KINDS),
            )
            for peer, (_, name, ns) in pods.items()
            if peer != uid
        ),
    )
    peers = []
    for k in KINDS:
        for inum in sorted(by_pod[uid][k] - {None}):
            for peer, cid in sorted(
                holders[k, inum], key=lambda pair: (pair[0], pair[1] or "")
            ):
                if peer != uid:
                    _, peer_name, peer_ns = pods[peer]
                    peers.append(
                        (k.upper(), str(inum), peer, peer_ns, peer_name, cell(cid))
                    )
    if peers:
        yield ""
        yield "[CROSS-POD SHARING]"
        yield from text_table(
            (
                "TYPE",
                "NS ID",
                "PEER POD UID",
                "NAMESPACE",
                "POD NAME",
                "PEER CONTAINER",
            ),
            peers,
        )


def declared_flags(objects):
    for key in ("hostNetwork", "hostPID", "hostIPC", "shareProcessNamespace"):
        observations = []
        for obj in objects:
            if obj.get("_historical"):
                continue
            spec = obj.get("spec") or obj.get("_inspection_spec") or {}
            value = spec.get(
                key, obj.get("_host_network") if key == "hostNetwork" else None
            )
            if type(value) is bool:
                observations.append((obj, value))
        values = {v for _, v in workloads.latest_matches(observations)}
        if len(values) == 1:
            yield f"  {key} : {str(values.pop()).lower()}"


def reports(kernel, index, metadata, pod):
    # Build the host and peer references before applying the display filter.
    pods = {
        inventory.pod_uid: (records, cell(name.text_value), cell(ns.text_value))
        for records, inventory, (name, ns) in metadata.pod_identities(index)
        if records
    }
    if pod is not None and pod not in pods:
        return
    observed = {}
    hosts = []
    holders = defaultdict(set)
    by_pod = {uid: {k: set() for k in KINDS} for uid in pods}
    for address, record in index.items():
        owner = record.owner
        attributed = owner.status == "workload" or bool(owner.pod_path)
        if record.pid != 1 and not attributed:
            continue
        ids = {
            r.field: r.integer_value
            for r in namespaces.observations(kernel, record, KINDS)
            if r.status == "observed"
        }
        observed[address] = ids
        if record.pid == 1:
            hosts.append(ids)
        if attributed:
            cid = owner.cid if owner.status == "workload" else None
            for k in KINDS:
                by_pod[owner.uid][k].add(ids.get(k))
            for kind, inum in ids.items():
                holders[kind, inum].add((owner.uid, cid))
    host = hosts[0] if len(hosts) == 1 else {}

    for uid, (records, name, ns) in pods.items():
        if pod is not None and uid != pod:
            continue
        groups = {}
        process_rows = []
        for r in sorted(
            records,
            key=lambda r: (
                r.pid if isinstance(r.pid, int) else float("inf"),
                r.task.vol.offset,
            ),
        ):
            cid = r.owner.cid if r.owner.status == "workload" else None
            if cid not in groups:
                groups[cid] = {k: set() for k in KINDS}
            ids = observed[r.task.vol.offset]
            for k in KINDS:
                groups[cid][k].add(ids.get(k))
            process_rows.append((cid, r.pid, ids))
        names = workloads.container_labels(metadata, uid, groups)
        lines = [f"POD: {name} ({ns})", f"UID: {uid}", ""]
        lines.extend(
            text_table(
                ("CONTAINER", "PID", *(k.upper() + " NS" for k in KINDS), "NAME"),
                (
                    (
                        cell(cid),
                        cell(pid),
                        *(cell(ids.get(k)) for k in KINDS),
                        names.get(cid, "-"),
                    )
                    for cid, pid, ids in process_rows
                ),
            )
        )
        flags = list(declared_flags(metadata.pod_objects(uid)))
        if flags:
            lines.extend(("", "[DECLARED POD ISOLATION]", *flags))
        lines.extend(("", "[NAMESPACE RELATION]"))
        lines.extend(relation_lines(groups, by_pod[uid], names, host))

        lines.extend(peer_lines(uid, pods, by_pod, holders))
        yield "\n".join(lines)
