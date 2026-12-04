"""Compare observed namespace identities within one dump and namespace kind."""

from collections import Counter, defaultdict

from volatility3.plugins.linux.volatility_k8s import kernel

PROXY_FIELDS = {
    "mnt": "mnt_ns",
    "net": "net_ns",
    "ipc": "ipc_ns",
    "uts": "uts_ns",
    "cgroup": "cgroup_ns",
    "time": "time_ns",
    "pid_for_children": "pid_ns_for_children",
}


def active_pid_namespace(vmlinux, task):
    pid = task.thread_pid
    level = int(pid.level)
    if not 0 <= level <= 32:
        raise ValueError("invalid pid namespace level")
    offset = pid.numbers.vol.offset + level * vmlinux.get_type("upid").size
    return vmlinux.object("upid", offset=offset, absolute=True).ns


def observations(vmlinux, record, kinds=(*PROXY_FIELDS, "pid", "user")):
    task = record.task
    for kind in kinds:
        source = f"task.nsproxy.{PROXY_FIELDS.get(kind)}"
        try:
            if kind == "pid":
                source = "task.thread_pid.numbers[level].ns"
                pointer = active_pid_namespace(vmlinux, task)
            elif kind == "user":
                source = "task.cred.user_ns"
                pointer = task.cred.user_ns
            else:
                pointer = getattr(task.nsproxy, PROXY_FIELDS[kind])
            if not pointer:
                raise ValueError(f"null {source}")
            inum = int(pointer.ns.inum)
            if not inum:
                raise ValueError("zero namespace inode")
            location = f"{record.location}, {kind} namespace VA {int(pointer):#x}"
            yield record.row(
                "namespace_isolation", kind, inum, source + ".ns.inum", location
            )
        except kernel.READ_ERRORS as exc:
            yield record.row(
                "namespace_isolation",
                kind,
                None,
                source,
                record.location,
                "unreadable",
                kernel.failure_reason(exc),
            )


def rows(vmlinux, index):
    observed = {}
    host = {}
    peers = defaultdict(dict)
    for address, record in index.items():
        values = list(observations(vmlinux, record))
        observed[address] = values
        for row in values:
            if row.status != "observed":
                continue
            if record.pid == 1:
                host[row.field] = row
            if record.owner.status == "workload":
                peers[(row.field, row.integer_value)].setdefault(
                    (record.owner.uid, record.owner.cid), row.location
                )
    groups = {}
    for key, holders in peers.items():
        # Sort once per namespace. Keep only enough examples to exclude oneself.
        groups[key] = (Counter(uid for uid, _ in holders), sorted(holders)[:5])
    for address, values in observed.items():
        record = index[address]
        for row in values:
            yield row
            baseline = host.get(row.field)
            if baseline is None or row.status != "observed":
                yield record.row(
                    row.item,
                    f"{row.field}.host_shared",
                    None,
                    row.source,
                    row.location,
                    "unreadable",
                    "namespace or host PID 1 reference unavailable",
                )
            else:
                yield record.row(
                    row.item,
                    f"{row.field}.host_shared",
                    int(row.integer_value == baseline.integer_value),
                    row.source,
                    f"{row.location}, host PID 1: {baseline.location}",
                )
            if row.status == "observed" and record.owner.status == "workload":
                holders = peers[(row.field, row.integer_value)]
                if len(holders) <= 1:
                    continue
                own = record.owner.uid, record.owner.cid
                pods, sample = groups[row.field, row.integer_value]
                examples = [peer for peer in sample if peer != own][:4]
                detail = ", ".join(f"{uid}/{cid}" for uid, cid in examples)
                yield record.row(
                    row.item,
                    f"{row.field}.shared_with",
                    detail,
                    row.source,
                    f"{row.location}, {len(holders) - 1} other containers, "
                    f"{len(holders) - pods[own[0]]} in {len(pods) - 1} other pods; "
                    f"representative peer: {holders[examples[0]]}",
                )
