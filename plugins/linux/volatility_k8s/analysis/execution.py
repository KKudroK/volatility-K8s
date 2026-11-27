"""Execution evidence and FD ownership for one indexed process."""

from volatility3.framework.symbols import linux
from volatility3.plugins.linux.volatility_k8s.analysis import storage
from volatility3.plugins.linux.volatility_k8s import kernel
from volatility3.plugins.linux.volatility_k8s.kernel import tasks


def lineage(context, record):
    task = record.task
    item = "process_lineage"
    yield record.read(
        item,
        "parent_pid",
        "task.real_parent.group_leader.tgid",
        record.location,
        lambda: tasks.parent_pid(task),
    )
    try:
        mm = task.mm
    except kernel.READ_ERRORS as exc:
        for field in ("exe", "argv"):
            yield record.row(
                item,
                field,
                None,
                "task.mm",
                record.location,
                "unreadable",
                kernel.failure_reason(exc),
            )
        return
    if not mm:
        return
    location = f"{record.location}, mm VA {int(mm):#x}"
    try:
        path = linux.LinuxUtilities.path_for_file(context, task, mm.exe_file)
        yield storage.path_row(record, item, "exe", path, "mm.exe_file", location)
    except kernel.READ_ERRORS as exc:
        yield record.row(
            item,
            "exe",
            None,
            "mm.exe_file",
            location,
            "unreadable",
            kernel.failure_reason(exc),
        )
    try:
        start, end = int(mm.arg_start), int(mm.arg_end)
        location = f"{location}, process VA {start:#x}..{end:#x}"
        layer_name = task.add_process_layer()
        if not layer_name:
            raise ValueError("process address space unavailable")
        raw, reason = tasks.read_argv(context.layers[layer_name], start, end)
        state = ("partial" if raw else "unreadable") if reason else "observed"
        yield record.row(
            item,
            "argv",
            tasks.argv_text(raw) if raw or not reason else None,
            "mm.arg_start..arg_end",
            location,
            state,
            reason,
        )
    except kernel.READ_ERRORS as exc:
        yield record.row(
            item,
            "argv",
            None,
            "mm.arg_start..arg_end",
            location,
            "unreadable",
            kernel.failure_reason(exc),
        )


def fd_rows(record, files, items=None):
    diagnostic_items = (
        ("socket_connections", "storage_access") if items is None else sorted(items)
    )
    for fd in files.entries:
        if items is not None and not fd.error and fd.item not in items:
            continue
        location = f"{record.location}, FD {fd.number}, file VA {int(fd.file):#x}"
        if fd.error:
            # The slot is occupied, but its file type could belong to either view.
            for item in diagnostic_items:
                yield record.row(
                    item,
                    "file_type",
                    None,
                    "inode.i_mode",
                    location,
                    "unreadable",
                    fd.error,
                )
                if fd.path_error:
                    yield storage.path_row(
                        record,
                        item,
                        "path",
                        fd.path,
                        "file.f_path",
                        location,
                        fd.path_error,
                    )
            if items is not None:
                continue
        yield record.row(fd.item, "fd", fd.number, "files_struct.fdt", location)
        yield record.row(
            fd.item, "file_address", int(fd.file), "files_struct.fdt", location
        )
        if fd.error:
            for field, source in (
                ("inode", "file inode"),
                ("file_type", "inode.i_mode"),
            ):
                yield record.row(
                    fd.item, field, None, source, location, "unreadable", fd.error
                )
            yield record.row(
                fd.item,
                "socket_state",
                None,
                "inode.i_mode",
                location,
                "unknown",
                "File type could not be determined",
            )
        else:
            yield record.read(
                fd.item,
                "inode",
                "inode.i_ino",
                location,
                lambda: int(fd.inode.i_ino),
            )
            if fd.item == "storage_access":
                yield from storage.file_rows(record, fd, location)
        if fd.path_error and fd.item != "storage_access":
            yield storage.path_row(
                record, fd.item, "path", fd.path, "file.f_path", location, fd.path_error
            )
    if files.error:
        table_items = (
            ("process_lineage", *diagnostic_items)
            if items is None
            else diagnostic_items
        )
        for item in table_items:
            yield record.row(
                item,
                "fd_table",
                None,
                "files_struct.fdt",
                record.location,
                "partial" if files.entries else "unreadable",
                files.error,
            )
