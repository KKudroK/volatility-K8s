"""Security values actually applied to the task in the captured kernel."""


def capability(mask):
    if hasattr(mask, "val"):
        return int(mask.val)
    words = mask.cap
    if isinstance(words, int):
        return int(words)
    if len(words) not in (1, 2):
        raise ValueError("unexpected number of capability words")
    return sum(int(word) << (32 * i) for i, word in enumerate(words))


def seccomp_filter(task):
    seccomp = task.seccomp
    mode = int(seccomp.mode)
    count = getattr(seccomp, "filter_count", None)
    if count is not None:
        attached = int(count.counter)
        if attached < 0 or (attached > 0) != (mode == 2):
            raise ValueError("seccomp filter count contradicts mode")
    if mode in (0, 1) and not seccomp.filter:
        return "NONE"
    if (
        mode == 2
        and seccomp.filter
        and seccomp.filter.prog
        and int(seccomp.filter.prog.len) > 0
    ):
        return "ATTACHED"
    raise ValueError("inconsistent seccomp mode and filter")


def rows(record, modules=None):
    item = "process_security_context"
    task = record.task
    for field in ("uid", "euid", "gid", "egid", "suid", "fsuid", "sgid", "fsgid"):

        def read_id(field=field):
            value = getattr(task.cred, field)
            return int(value.val if hasattr(value, "val") else value)

        yield record.read(item, field, f"task.cred.{field}", record.location, read_id)
    for field in (
        "cap_effective",
        "cap_permitted",
        "cap_inheritable",
        "cap_bset",
        "cap_ambient",
    ):
        yield record.read(
            item,
            field,
            f"task.cred.{field}",
            record.location,
            lambda field=field: capability(getattr(task.cred, field)),
        )
    yield record.read(
        item,
        "seccomp_mode",
        "task.seccomp.mode",
        record.location,
        lambda: int(task.seccomp.mode),
    )
    # PFA_NO_NEW_PRIVS is bit 0 in Linux include/linux/sched.h (v6.8 and v6.18).
    yield record.read(
        item,
        "no_new_privs",
        "task.atomic_flags.PFA_NO_NEW_PRIVS",
        record.location,
        lambda: int(task.member("atomic_flags")) & 1,
    )
    yield record.read(
        item,
        "seccomp_filter",
        "task.seccomp.filter.prog",
        record.location,
        lambda: seccomp_filter(task),
    )
    if modules is not None:
        for name, field in (
            ("apparmor", "apparmor_profile"),
            ("selinux", "selinux_context"),
        ):
            yield record.read(
                item,
                field,
                f"lsm_names, task.cred.security ({name})",
                record.location,
                lambda name=name: modules.label(name, task),
            )
