"""Typed evidence rows shared by the workload analyses."""

from typing import NamedTuple, Union

from volatility3.framework import interfaces, renderers

TextValue = Union[str, interfaces.renderers.BaseAbsentValue]
IntegerValue = Union[int, interfaces.renderers.BaseAbsentValue]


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
