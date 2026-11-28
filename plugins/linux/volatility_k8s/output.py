"""Typed evidence rows shared by the workload analyses."""

import json
from typing import NamedTuple, Union

from volatility3.framework import interfaces, renderers

TextValue = Union[str, interfaces.renderers.BaseAbsentValue]
IntegerValue = Union[int, interfaces.renderers.BaseAbsentValue]


def printable(value):
    if isinstance(value, str):
        return "".join(ch if ch.isprintable() else ascii(ch)[1:-1] for ch in value)
    return json.dumps(value, sort_keys=True, ensure_ascii=False)


def cell(value):
    return printable(value) if isinstance(value, (int, str)) else "-"


def text_table(header, data):
    """Align text columns without shortening values or padding the last column."""
    rows = [header, *data]
    widths = [max(map(len, column)) for column in zip(*rows)]
    for pos, row in enumerate(rows):
        line = (
            "  ".join(value.ljust(width) for value, width in zip(row[:-1], widths))
            + "  "
            + row[-1]
        )
        yield line
        if pos == 0:
            yield "-" * len(line)


class EvidenceRow(NamedTuple):
    pod_uid: TextValue
    container_id: TextValue
    host_pid: IntegerValue
    item: str
    field: str
    integer_value: IntegerValue
    text_value: TextValue
    source: str
    location: TextValue
    status: str
    reason: TextValue = renderers.NotApplicableValue()


def pod_grid(rows) -> renderers.TreeGrid:
    return renderers.TreeGrid(
        [
            ("POD UID", str),
            ("NAMESPACE", str),
            ("POD NAME", str),
            ("CONTAINER ID", str),
            ("PID", int),
            ("COMM", str),
        ],
        ((0, row) for row in rows),
    )


def tree_grid(rows, pod=None) -> renderers.TreeGrid:
    """Filter by an attributed Pod UID after collection, preserving absent values."""
    return renderers.TreeGrid(
        [
            ("PodUID", str),
            ("ContainerID", str),
            ("HostPID", int),
            ("Item", str),
            ("Field", str),
            ("IntegerValue", int),
            ("TextValue", str),
            ("Source", str),
            ("Location", str),
            ("Status", str),
            ("Reason", str),
        ],
        ((0, row) for row in rows if pod is None or row.pod_uid == pod),
    )
