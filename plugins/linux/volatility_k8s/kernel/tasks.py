"""Read process relationships and argv in the owning process's address space."""

import json

from volatility3.plugins.linux.volatility_k8s import kernel


def parent_pid(task):
    return int(task.real_parent.group_leader.tgid)


def read_argv(layer, start, end):
    if start <= 0 or end < start:
        raise ValueError("invalid mm.arg_start/arg_end")
    # Bound reads of damaged address ranges. Preserve the collected prefix.
    limit = min(end, start + 2 * 1024 * 1024)
    data = bytearray()
    offset = start
    while offset < limit:
        size = min(limit - offset, layer.page_size - offset % layer.page_size)
        try:
            chunk = layer.read(offset, size)
            if not chunk or len(chunk) > size:
                raise ValueError("invalid argv read length")
            data.extend(chunk)
        except kernel.READ_ERRORS:
            return bytes(data), f"argv page unreadable at process VA {offset:#x}"
        offset += len(chunk)
    return bytes(data), "argv exceeds 2 MiB read limit" if limit < end else None


def argv_text(raw):
    if not raw:
        return "[]"
    args = raw.split(b"\x00")
    if not args[-1]:
        args.pop()
    return json.dumps([arg.decode("utf-8", "surrogateescape") for arg in args])
