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
    """Render the compact Pod list with independently recoverable counts."""

    def values():
        for row in rows:
            if pod is not None and pod != row.pod_uid:
                continue
            summary = json.loads(row.text_value)
            counts = [summary[key] for key in ("running", "declared")]
            yield (
                0,
                (
                    row.pod_uid,
                    summary["namespace"] or renderers.UnreadableValue(),
                    summary["name"] or renderers.UnreadableValue(),
                    "/".join("?" if n is None else str(n) for n in counts),
                ),
            )

    return renderers.TreeGrid(
        [
            ("PodUID", str),
            ("Namespace", str),
            ("PodName", str),
            ("Containers", str),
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
