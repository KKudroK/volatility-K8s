"""Enumerate each process's FD table once, preserving every file holder."""

import stat
from dataclasses import dataclass
from typing import NamedTuple, Optional

from volatility3.framework.objects import utility
from volatility3.framework.symbols import linux
from volatility3.plugins.linux.volatility_k8s import kernel


@dataclass
class Descriptor:
    number: int
    file: object
    path: str
    inode: object
    mode: int
    error: str

    @property
    def item(self):
        if stat.S_ISSOCK(self.mode):
            return "socket_connections"
        if stat.S_ISREG(self.mode):
            return "storage_access"
        return "process_lineage"


def files_for_task(context, table, task):
    files = task.files
    if not files:
        return
    # Volatility 3 v2.28.2 framework/symbols/linux/__init__.py,
    # LinuxUtilities.files_descriptors_for_process: header failures end the iterator.
    first = files.get_fds()
    count = int(files.get_max_fds())
    if not 0 < count <= 500000:
        raise ValueError("invalid files_struct maximum FD count")
    if first:
        yield from linux.LinuxUtilities.files_descriptors_for_process(
            context, table, task, files_only=True
        )
        return
    # get_fds() returns the dereferenced first slot, not the array address.
    # The upstream zero guard skips a valid array if descriptor 0 is closed.
    if not first.vol.offset:
        raise ValueError("null FD array address")
    array = utility.array_of_pointers(
        first, count=count, subtype=table + "!file", context=context
    )
    for number, ptr in enumerate(array):
        if ptr and ptr.is_readable():
            yield (
                number,
                ptr,
                linux.LinuxUtilities.path_for_file(context, task, ptr, files_only=True),
            )


def descriptors(context, table, task):
    for number, file_ptr, path in files_for_task(context, table, task):
        inode = None
        try:
            inode = file_ptr.get_inode()
            if inode is None:
                raise ValueError("file inode is unreadable")
            mode = int(inode.i_mode)
            error = ""
        except kernel.READ_ERRORS as exc:
            mode, error = 0, kernel.failure_reason(exc)
        yield Descriptor(number, file_ptr, path, inode, mode, error)


class TaskFiles(NamedTuple):
    entries: list
    error: Optional[str]


def collect(context, table, task):
    entries = []
    try:
        entries.extend(descriptors(context, table, task))
    except kernel.READ_ERRORS as exc:
        return TaskFiles(entries, kernel.failure_reason(exc))
    return TaskFiles(entries, None)
