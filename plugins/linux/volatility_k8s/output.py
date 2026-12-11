"""Typed evidence rows shared by the workload analyses."""

import json
import re
import sys
from typing import NamedTuple, Union

from volatility3.cli import text_renderer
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


# Only these plugin-generated payloads contain analysis metadata. Recovered
# strings, paths and commands may themselves contain words such as "source".
STRUCTURED_FIELDS = {
    "workload_attribution": {"pod"},
    "volume_mapping": {"mount"},
    "storage_access": {"file"},
    "file_recovery": {"file"},
    "pod_network_topology": {"sandbox", "namespace", "interface"},
    "socket_connections": {"socket"},
    "dns_service_discovery": {"response", "dns_record", "negative_response"},
    "service_traffic_path": {
        "backend",
        "backend_candidate",
        "conntrack_translation",
        "ipvs_virtual_service",
        "ipvs_destination",
        "service_rule",
    },
}
PROVENANCE_KEYS = frozenset(
    {
        "basis",
        "backend_pod_local",
        "evidence",
        "issues",
        "location",
        "observed_locations",
        "origin",
        "scope_evidence",
        "source",
        "root_dentry",
        "superblock",
        "conntrack_address",
        "conntrack_netns_address",
        "device_address",
        "file_address",
        "netns_address",
        "peer_device_address",
        "peer_netns_address",
        "peer_sock_address",
        "sock_address",
        "socket_address",
        "task_address",
    }
)


def public_payload(value):
    if isinstance(value, dict):
        return {
            key: public_payload(item)
            for key, item in value.items()
            if key not in PROVENANCE_KEYS and not key.endswith(("_source", "_va"))
        }
    if isinstance(value, list):
        return [public_payload(item) for item in value]
    return value


def public_service_detail(detail):
    return re.sub(r", [\w ]+ VA 0x[0-9a-fA-F]+", "", detail)


def public_text(row):
    value = row.text_value
    if isinstance(value, str) and row.field in STRUCTURED_FIELDS.get(row.item, ()):
        original = json.loads(value)
        payload = public_payload(original)
        if (
            row.item == "service_traffic_path"
            and row.field
            in (
                "ipvs_virtual_service",
                "ipvs_destination",
                "service_rule",
            )
            and isinstance(payload.get("detail"), str)
        ):
            payload["detail"] = public_service_detail(payload["detail"])
        if row.item == "dns_service_discovery":
            payload.pop("sha256", None)
        if (
            row.item == "workload_attribution"
            and original.get("evidence") == "historical_metadata_only"
        ):
            payload["historical_only"] = True
        return json.dumps(payload, sort_keys=True)
    return value


class PodGrid(renderers.TreeGrid):
    def __init__(self, rows):
        super().__init__(
            [
                ("POD-UID", str),
                ("NAMESPACE", str),
                ("POD NAME", str),
                ("CONTAINER ID", str),
                ("PID", int),
                ("COMM", str),
            ],
            ((0, row) for row in rows),
        )


class PodQuickTextRenderer(text_renderer.QuickTextRenderer):
    """Use aligned columns for --get-pods in Volatility's default renderer."""

    name = "quick"

    def render(self, grid: interfaces.renderers.TreeGrid) -> None:
        if not isinstance(grid, PodGrid):
            return super().render(grid)

        ignored = self.ignored_columns(grid)
        visible = [
            (index, column.name)
            for index, column in enumerate(grid.columns)
            if column not in ignored
        ]
        render_value = self._type_renderers["default"]

        def collect(node, rows):
            values = [render_value(value) for value in node.values]
            if self.filter is None or not self.filter.filter(values):
                rows.append(tuple(printable(values[index]) for index, _ in visible))
            return rows

        rows = []
        if grid.populated:
            grid.visit(None, collect, rows)
        else:
            grid.populate(collect, rows)
        header = tuple(name for _, name in visible)
        sys.stdout.write("\n" + "\n".join(text_table(header, rows)) + "\n")


def scoped_rows(rows, pod):
    for row in rows:
        if row.field == "file_address":
            continue
        if pod is None or row.pod_uid == pod:
            yield row
        elif (
            row.item == "service_traffic_path"
            and row.field in ("backend", "conntrack_translation")
            and isinstance(row.text_value, str)
        ):
            value = json.loads(row.text_value)
            if value.get("backend_pod_uid") == pod and value.get("backend_pod_local"):
                na = renderers.NotApplicableValue()
                yield row._replace(pod_uid=pod, container_id=na, host_pid=na)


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
            ("Status", str),
        ],
        (
            (
                0,
                (
                    row.pod_uid,
                    row.container_id,
                    row.host_pid,
                    row.item,
                    row.field,
                    row.integer_value,
                    public_text(row),
                    row.status,
                ),
            )
            for row in scoped_rows(rows, pod)
        ),
    )
