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


class _ShortID(str):
    """Format compactly for the CLI while preserving the full ID in the grid."""

    def __format__(self, spec):
        return format(self[:4] + "...", spec)


def pod_grid(rows) -> renderers.TreeGrid:
    def values():
        for uid, namespace, name, cid, pid, comm in rows:
            yield (
                0,
                (
                    _ShortID(uid),
                    namespace,
                    name,
                    _ShortID(cid) if isinstance(cid, str) else cid,
                    pid,
                    comm,
                ),
            )

    return renderers.TreeGrid(
        [
            ("POD UID", str),
            ("NAMESPACE", str),
            ("POD NAME", str),
            ("CONTAINER ID", str),
            ("PID", int),
            ("COMM", str),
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
