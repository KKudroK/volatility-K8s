from volatility3.framework.objects import utility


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
