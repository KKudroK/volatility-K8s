"""Typed evidence rows shared by the workload analyses."""

import json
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


def pod_grid(rows, pod=None) -> renderers.TreeGrid:
    """Present the same Pod summaries as columns when only the list was requested."""

    def values():
        for row in rows:
            if pod is not None and pod != row.pod_uid:
                continue
            summary = json.loads(row.text_value)
            yield (
                0,
                (
                    summary["namespace"] or renderers.UnreadableValue(),
                    summary["name"] or renderers.UnreadableValue(),
                    row.pod_uid,
                    summary["tasks"],
                    summary["evidence"],
                    row.status,
                    row.source,
                    row.location,
                    row.reason,
                ),
            )

    return renderers.TreeGrid(
        [
            ("Namespace", str),
            ("Name", str),
            ("PodUID", str),
            ("ObservedTasks", int),
            ("Evidence", str),
            ("EvidenceStatus", str),
            ("Source", str),
            ("Location", str),
            ("Reason", str),
        ],
        values(),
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
