"""Security values actually applied to the task in the captured kernel."""

from volatility3.plugins.linux.volatility_k8s import kernel

ID_FIELDS = ("uid", "euid", "gid", "egid", "suid", "fsuid", "sgid", "fsgid")
ID_LIMIT = (1 << 32) - 1
MAX_ID_MAP_EXTENTS = 340


def _id_map_extents(mapping, module):
    count = int(mapping.nr_extents)
    if not 0 <= count <= MAX_ID_MAP_EXTENTS:
        raise ValueError("invalid user namespace extent count")
    if not count:
        return ()
    inline = mapping.extent
    if count <= len(inline):
        entries = (inline[i] for i in range(count))
    else:
        start = int(mapping.forward)
        stride = module.get_type("uid_gid_extent").size
        mask = module.context.layers[module.layer_name].address_mask
        if (
            not 12 <= stride <= 128
            or not 0 < start <= start + count * stride - 1 <= mask
        ):
            raise ValueError("invalid user namespace forward extent array")
        entries = (
            module.object("uid_gid_extent", offset=start + i * stride, absolute=True)
            for i in range(count)
        )

    extents = []
    for entry in entries:
        first, lower, size = int(entry.first), int(entry.lower_first), int(entry.count)
        if not (
            size > 0
            and 0 <= first < first + size <= ID_LIMIT
            and 0 <= lower < lower + size <= ID_LIMIT
        ):
            raise ValueError("invalid user namespace extent")
        extents.append((first, lower, size))
    for key in (0, 1):
        end = 0
        for entry in sorted(extents, key=lambda entry: entry[key]):
            if entry[key] < end:
                raise ValueError("overlapping user namespace extents")
            end = entry[key] + entry[2]
    return extents


def _is_initial_namespace(namespace, module):
    if not namespace or module is None:
        return False
    try:
        initial = module.object_from_symbol(
            "init_user_ns", object_type=module.symbol_table_name + "!user_namespace"
        )
        mask = module.context.layers[module.layer_name].address_mask
        return int(namespace) & mask == initial.vol.offset & mask
    except (KeyError, TypeError, *kernel.READ_ERRORS):
        return False


def _namespace_rows(record, ids, module):
    item = "process_security_context"
    try:
        namespace = record.task.cred.user_ns
        if not namespace:
            namespace = None
    except kernel.READ_ERRORS:
        namespace = None
    yield record.read(
        item,
        "user_namespace_inum",
        "task.cred.user_ns.ns.inum",
        record.location,
        lambda: int(namespace.ns.inum) or None,
    )
    initial = _is_initial_namespace(namespace, module)
    for kind in ("uid", "gid"):
        extents = ()
        error = None
        if namespace is not None and not initial:
            try:
                extents = _id_map_extents(getattr(namespace, kind + "_map"), module)
            except (KeyError, TypeError, *kernel.READ_ERRORS) as exc:
                error = kernel.failure_reason(exc)
        for field in ID_FIELDS:
            if not field.endswith(kind):
                continue

            def convert(field=field):
                if error:
                    raise ValueError(error)
                host = ids.get(field)
                if host is None or not 0 <= host < ID_LIMIT:
                    return None
                if initial:
                    return host
                # Linux normalizes lower_first to the global ID space at map install.
                return next(
                    (
                        first + host - lower
                        for first, lower, size in extents
                        if lower <= host < lower + size
                    ),
                    None,
                )

            yield record.read(
                item,
                "namespace_" + field,
                f"task.cred.user_ns.{kind}_map",
                record.location,
                convert,
            )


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
        attached = int(getattr(count, "counter", count))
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
    ids = {}
    for field in ID_FIELDS:

        def read_id(field=field):
            value = getattr(task.cred, field)
            return int(value.val if hasattr(value, "val") else value)

        row = record.read(item, field, f"task.cred.{field}", record.location, read_id)
        if row.status == "observed":
            ids[field] = row.integer_value
        yield row
    yield from _namespace_rows(record, ids, getattr(modules, "module", None))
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
    try:
        count = getattr(task.seccomp, "filter_count", None)
    except kernel.READ_ERRORS as exc:
        yield record.row(
            item,
            "seccomp_filter_count",
            None,
            "task.seccomp.filter_count",
            record.location,
            "unreadable",
            kernel.failure_reason(exc),
        )
    else:
        if count is not None:

            def filter_count():
                value = int(getattr(count, "counter", count))
                if value < 0:
                    raise ValueError("negative seccomp filter count")
                return value

            yield record.read(
                item,
                "seccomp_filter_count",
                "task.seccomp.filter_count",
                record.location,
                filter_count,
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
