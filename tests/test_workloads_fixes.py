"""Regression cases for memory-backed workload records and both report modes."""

import base64
import csv
import json
import re
import sqlite3
from dataclasses import asdict
from importlib import import_module
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import Mock

import pytest
from volatility3 import framework, plugins
from volatility3.cli import text_renderer

# Register the worktree before importing Volatility plugins, as the CLI does.
plugins.__path__.insert(0, str(Path(__file__).resolve().parents[1] / "plugins"))
from volatility3.plugins.linux.volatility_k8s import workload_index as index  # noqa: E402
from volatility3.plugins.linux.volatility_k8s.analysis import (  # noqa: E402
    execution,
    inspection,
    isolation,
    process_tree,
    security,
    workloads as w,
)
from volatility3.plugins.linux.volatility_k8s.records import (  # noqa: E402
    containerd,
    events,
    kine_sqlite,
    kubernetes as k,
    pod_go,
    pod_proto,
    sandbox,
)

UID = "8d85c7f7469610b1ed4717814f1be867"  # E01
UUID = "95428562-b457-46c9-a2aa-066b4ff86942"
CID, SID = "a" * 64, "b" * 64
IMAGE = "registry.k8s.io/kube-proxy:v1.32.13"
META = {"uid": UID, "name": "edge-static-pod", "namespace": "test"}


def test_get_pods_aligns_text_columns_and_preserves_structured_values(capsys):
    entry = import_module("volatility3.plugins.linux.volatility-k8s")
    rows = [
        (UUID, "exhibit", "ledger-a", CID, 4533, "ledger"),
        (UID, "kube-system", "kube-apiserver", SID, 1406, "kube-apiserver"),
    ]
    plugin = NS(config={"get_pods": True}, _rows=lambda *_: iter(rows))
    grid = entry.VolatilityK8s.run(plugin)
    cli_renderers = {
        cls.name.lower(): cls
        for cls in framework.class_subclasses(text_renderer.CLIRenderer)
    }
    cli_renderers["quick"]().render(grid)
    lines = capsys.readouterr().out.strip().splitlines()
    assert lines[0].startswith("POD-UID  ")
    assert re.search(r"exhibit {2,}ledger-a", lines[2])
    assert lines[0].index("POD NAME") == lines[2].index("ledger-a")
    assert lines[0].index("POD NAME") == lines[3].index("kube-apiserver")

    text_renderer.JsonLinesRenderer().render(grid)
    first = json.loads(capsys.readouterr().out.strip().splitlines()[0])
    assert first == {
        "POD-UID": UUID,
        "NAMESPACE": "exhibit",
        "POD NAME": "ledger-a",
        "CONTAINER ID": CID,
        "PID": 4533,
        "COMM": "ledger",
        "__children": [],
    }

    text_renderer.CSVRenderer().render(grid)
    csv_rows = csv.DictReader(capsys.readouterr().out.splitlines())
    assert next(csv_rows) == {
        "TreeDepth": "0",
        **{key: str(value) for key, value in first.items() if key != "__children"},
    }


class Memory:
    """One resident VMA. Run the actual Volatility scanner over its bytes."""

    def __init__(self, data):
        self.data = data

    def read(self, address, size, pad=False):
        assert 0 <= address <= address + size <= len(self.data)
        return self.data[address : address + size]

    def scan(self, context, scanner, sections):
        for address, size in sections:
            yield from scanner(self.read(address, size), address)


def varint(n):
    data = bytearray()
    while n >= 128:
        data.append((n & 127) | 128)
        n >>= 7
    data.append(n)
    return bytes(data)


def field(number, value):
    if isinstance(value, int):
        return varint(number * 8) + varint(value)
    if isinstance(value, str):
        value = value.encode()
    return varint(number * 8 + 2) + varint(len(value)) + value


def envelope(kind, body):
    return k.marker(kind) + varint(len(body)) + body + k.TRAILER


def scan(data, comm, kinds, **options):
    return list(
        k.memory_records(
            None, Memory(data), [(0, len(data))], comm, {UID}, kinds, **options
        )
    )


def record(cid=CID, pid=15, exit_state=0, comm="app", owner=None):
    task = NS(
        exit_state=exit_state,
        vol=NS(offset=pid),
        comm=comm,
        add_process_layer=lambda: comm,
    )
    return index.TaskRecord(
        task, pid, owner or index.Ownership("workload", UID, cid), []
    )


def identity(cid=CID, sid=SID):
    return containerd.identity(UID, cid, sid, "test", "edge-static-pod", "app", 0)


def cri_doc(cid=CID, sid=SID):
    cfg = {
        "labels": {
            "io.kubernetes.pod.uid": UID,
            "io.kubernetes.pod.namespace": "test",
            "io.kubernetes.pod.name": "edge-static-pod",
        },
        "metadata": {"name": "app", "attempt": 0},
        "image": {"image": IMAGE},
    }
    return {"Version": "v1", "Metadata": {"ID": cid, "SandboxID": sid, "Config": cfg}}


def pod(rv=None, ready=True, stamp=None, src="kube-apiserver runtime.Unknown", cid=CID):
    meta = dict(META)
    if rv is not None:
        meta["resourceVersion"] = str(rv)
    condition = {"type": "Ready", "status": str(ready)}
    if stamp:
        condition["lastTransitionTime"] = stamp
    return {
        "kind": "Pod",
        "metadata": meta,
        "_source": src,
        "_location": "VA " + str(rv),
        "status": {
            "conditions": [condition],
            "containerStatuses": [
                {
                    "containerID": "containerd://" + cid,
                    "name": "app",
                    "state": {"running": {}},
                    "ready": ready,
                }
            ],
        },
    }


def image_rows(metadata, records):
    return {
        r.text_value
        for r in metadata.rows(records, {"pod_details"})
        if r.field == "container_image" and r.status == "observed"
    }


@pytest.mark.parametrize(
    "raw,expected",
    [(UID, UID), (UID.upper(), UID), (UUID.replace("-", "_").upper(), UUID)],
)
def test_static_and_uuid_identity(raw, expected):
    path = f"/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod{raw}.slice/cri-containerd-{CID}.scope"
    owner = index.attribute([index.cgroups.CgroupPath(123, path)])
    assert (owner.status, owner.uid, owner.cid) == ("workload", expected, CID)
    assert containerd.identity(raw, CID, SID, "ns", "pod", "app", 0)[0] == expected
    assert (
        index.attribute(
            [
                index.cgroups.CgroupPath(
                    123, path.replace(raw + ".slice", CID + ".slice")
                )
            ]
        ).uid
        is None
    )
    assert not containerd.valid(containerd.UID, CID)
    assert not index.POD_FS.fullmatch("pod" + raw + "a")
    meta = field(1, "test") + field(3, "ns") + field(5, raw)
    assert k.parse("Pod", field(1, meta))["metadata"]["uid"] == expected
    assert (
        k.json_resource(
            {
                "kind": "Pod",
                "apiVersion": "v1",
                "metadata": {**META, "uid": raw},
                "spec": {"containers": [{"name": "app"}]},
            }
        )["metadata"]["uid"]
        == expected
    )
    event = {
        "kind": "Event",
        "apiVersion": "v1",
        "metadata": {**META, "uid": "c" * 32},
        "involvedObject": {**META, "uid": raw, "kind": "Pod"},
    }
    assert events.pod_event(event)["involvedObject"]["uid"] == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        UUID,
        UUID + "/image",
        UID + "/path",
        "bad name",
        "/abs",
        "\\abc",
        "x🍀",
        "a" * 513,
        "a\n",
        "a$b",
        None,
    ],
)
def test_image_ref_rejects_garbage(value):
    assert not pod_go.valid_image_ref(value)


def test_go_validation_keeps_fields_independently():
    status = {
        "phase": "Running",
        "podIP": "garbage",
        "hostIP": "not ip",
        "hostIPs": [{"ip": "2001:db8::1"}, {"ip": "no"}],
        "containerStatuses": [
            {
                "image": UUID + "/image",
                "ready": False,
                "restartCount": 1000001,
                "state": {"running": {}, "terminated": {}},
            }
        ],
    }
    pod_go.validate_status(status)
    assert status == {
        "phase": "Running",
        "hostIPs": [{"ip": "2001:db8::1"}],
        "containerStatuses": [{"ready": False}],
    }
    good = {
        "image": "host:5000/repo:v2@sha256:" + "a" * 64,
        "state": {"waiting": {}},
        "restartCount": 0,
    }
    st = {"ephemeralContainerStatuses": [dict(good)]}
    pod_go.validate_status(st)
    assert st["ephemeralContainerStatuses"] == [good]
    reader = pod_go.Reader(None)
    reader.record = lambda typ, at, schema: (
        {"containers": [{"name": "app", "image": UUID + "/tmp"}]}
        if schema is pod_proto.SPEC
        else {}
    )
    assert reader.pod(0, dict.fromkeys(("Spec", "Status", "ObjectMeta"), (0, 0)), META)[
        "_inspection_spec"
    ]["containers"] == [{"name": "app"}]


def test_light_go_status_checks_both_addresses(monkeypatch):
    values = {0: "Running", 1: "10.10.1.1", 2: "127.0.0.256"}
    monkeypatch.setattr(k, "go_string", lambda layer, at, limit: values[at])
    monkeypatch.setattr(k, "go_slices", lambda *args: [])
    layout = {
        key: (0, n) for n, key in enumerate(("Phase", "PodIP", "HostIP", "Conditions"))
    }
    st = k.go_status_fields(None, 0, layout)
    assert st["podIP"] == values[1] and "hostIP" not in st
    values.update({1: "bad", 2: "::1"})
    st = k.go_status_fields(None, 0, layout)
    assert st["hostIP"] == "::1" and "podIP" not in st


def test_cri_record_and_provenance(monkeypatch):
    doc = cri_doc()
    cfg = doc["Metadata"]["Config"]
    cfg["image"]["user_specified_image"] = "busybox"
    doc["Metadata"]["ImageRef"] = "sha256:" + "f" * 64
    assert containerd.cri_image(doc) == ("busybox", "Config.image.user_specified_image")
    cfg["image"]["user_specified_image"] = UUID + "/image"
    data = json.dumps(doc, separators=(",", ":")).encode()
    records = scan(data, "containerd", {"Pod"})
    assert records == [
        ("cri", identity(), 0),
        ("cri_image", (UID, CID, IMAGE, "Config.image.image"), 0),
    ]
    cfg.pop("image")
    assert containerd.cri_image(doc) == (
        doc["Metadata"]["ImageRef"],
        "Metadata.ImageRef",
    )
    index_map = {
        1: record(),
        2: record(
            None, 2, comm="containerd", owner=index.Ownership("host", None, None)
        ),
    }
    monkeypatch.setattr(w.utility, "array_to_string", str)
    monkeypatch.setattr(k, "memory_sections", lambda *args: ([], [], [(0, len(data))]))
    for item, expected in (("pod_details", True), ("workload_attribution", False)):
        metadata = w.collect_metadata(
            NS(layers={"containerd": Memory(data)}),
            None,
            index_map,
            [],
            inputs=w.MetadataInputs.for_items({item}),
        )
        assert metadata.attempts[UID, CID][0] == identity()
        assert bool(metadata.images.get((UID, CID))) == expected
        if expected:
            assert metadata.images[UID, CID] == [
                (
                    IMAGE,
                    "containerd CRI v1, Config.image.image, containerd PID 2, process VA 0x0",
                )
            ]


def test_partial_oci_prefix_anchors_live_application(monkeypatch):
    attrs = {
        "io.kubernetes.cri." + k: v
        for k, v in {
            "container-type": "container",
            "sandbox-id": SID,
            "sandbox-uid": UID,
            "sandbox-name": META["name"],
            "sandbox-namespace": "test",
            "container-name": "app",
            "image-name": IMAGE,
        }.items()
    }
    partial = b'{"annotations":' + json.dumps(attrs).encode() + b',"root":'
    inode = NS(i_size=4098, vol=NS(offset=45))
    monkeypatch.setattr(
        w.vfs,
        "read_inode",
        lambda i: NS(complete_bytes=lambda: None, ranges=[(0, partial)]),
    )
    metadata = w.collect_metadata(
        None,
        None,
        {1: record()},
        [(None, inode, f"/containerd/{CID}/config.json")],
        inputs=w.MetadataInputs.for_items({"pod_details"}),
    )
    ident, src, loc = metadata.attempts[UID, CID]
    assert (
        ident[:6] == identity()[:6]
        and src == "OCI config.json"
        and "resident file prefix" in loc
    )
    assert metadata.image_observations(UID, CID)[0][0] == IMAGE


def test_etcd_and_json_pod_scans(monkeypatch):
    meta = field(1, META["name"]) + field(3, "test") + field(5, UID) + field(6, "2463")
    running = (
        field(1, "app")
        + field(2, field(2, b""))
        + field(4, 1)
        + field(8, "containerd://" + CID)
    )
    status = (
        field(1, "Running")
        + field(2, field(1, "Ready") + field(2, "True"))
        + field(8, running)
        + field(6, "10.0.1.2")
    )
    body = (
        field(1, meta)
        + field(2, field(2, field(1, "app") + field(2, IMAGE)))
        + field(3, status)
    )
    data = envelope("Pod", body)
    host = record(None, 2003, comm="etcd", owner=index.Ownership("host", None, None))
    monkeypatch.setattr(w.utility, "array_to_string", str)
    monkeypatch.setattr(k, "memory_sections", lambda *args: ([(0, len(data))], [], []))
    metadata = w.collect_metadata(
        NS(layers={"etcd": Memory(data)}),
        None,
        {1: record(), 2: host},
        [],
        inputs=w.MetadataInputs.for_items({"pod_details"}),
    )
    obj = metadata.pods[UID]
    assert (
        obj["_source"] == "etcd runtime.Unknown"
        and obj["status"]["podIP"] == "10.0.1.2"
    )
    assert row_ready([obj]).text_value == "True"
    doc = {
        "metadata": META,
        "spec": obj["spec"],
        "status": {},
        "kind": "Pod",
        "apiVersion": "v1",
    }
    assert scan(json.dumps(doc).encode(), "kubelet", {"Pod"})[0][0] == "json"
    patch = {"metadata": {"uid": UID}, "status": {"phase": "Running"}}
    assert (
        scan(json.dumps(patch, separators=(",", ":")).encode(), "kubelet", {"Pod"})[0][
            0
        ]
        == "patch"
    )


def row_ready(objects):
    return next(
        r for r in w.status_rows(UID, {CID}, objects) if r.field == "kubelet_ready"
    )


def test_ready_ranking_and_provenance():
    patch = "kubelet status patch"
    a = pod(ready=False, stamp="2026-11-29T12:34:56Z", src=patch)
    b = pod(stamp="2026-11-29T12:35:56Z", src=patch)
    latest = pod(2463)
    assert w.latest_matches([(a, 0), (latest, 1)]) == [(latest, 1)]
    assert w.latest_matches([(a, 0), (b, 1)]) == [(a, 0), (b, 1)]
    assert row_ready([a, b]).text_value == "True"
    b["status"]["conditions"][0]["lastTransitionTime"] = a["status"]["conditions"][0][
        "lastTransitionTime"
    ]
    assert row_ready([a, b, latest]).status == "ambiguous"
    assert (
        row_ready([a, latest]).text_value == "False"
    )  # Direct producer wins in this field.
    row = row_ready([latest])
    assert (row.text_value, row.source, row.location) == (
        "True",
        latest["_source"],
        latest["_location"],
    )
    assert row_ready([latest, pod(2463, False)]).status == "ambiguous"
    assert (
        row_ready([{**latest, "_historical": True}, pod(9999, cid=SID)]).status
        == "unknown"
    )


def test_all_items_contains_each_inputs_and_same_files():
    items = import_module("volatility3.plugins.linux.volatility-k8s").ALL_ITEMS
    full = w.MetadataInputs.for_items(items)
    assert set(asdict(full)) == {
        "kinds",
        "security",
        "statuses",
        "pod_list",
        "volume_report",
        "topology_report",
        "dns_report",
    }
    assert all((full.volume_report, full.topology_report, full.dns_report))
    assert full.kinds == {
        k for item in items for k in w.MetadataInputs.for_items({item}).kinds
    }
    assert {
        "Event",
        "Pod",
        "Service",
        "EndpointSlice",
        "PersistentVolumeClaim",
        "PersistentVolume",
    } == full.kinds
    for path in (
        f"/results/net-{SID}-eth0",
        f"/overlay-containers/{CID}/userdata/config.json",
        "/data/state.db-wal",
    ):
        assert full.matches_file(path)


def test_go_pods_field_consensus(monkeypatch):
    monkeypatch.setattr(k, "go_layouts", lambda *args: [0, 1])
    monkeypatch.setattr(
        k, "scan", lambda ctx, layer, needles, sections: [(0, next(iter(needles)))]
    )
    candidates = [
        {
            "status": {"phase": "Running", "podIP": "10.0.0.1", "conditions": []},
            "_inspection_spec": {"hostPID": False, "priority": 3},
            "_declared_containers": ("app",),
        },
        {
            "status": {
                "phase": "Running",
                "podIP": "10.0.0.2",
                "hostIP": "::1",
                "containerStatuses": [],
            },
            "_inspection_spec": {"hostPID": False, "priority": 4, "hostNetwork": True},
        },
    ]
    monkeypatch.setattr(
        k,
        "go_status",
        lambda layer, addr, i, *args: {
            "kind": "Pod",
            "metadata": META,
            "_source": "Go",
            "_location": str(i),
            **candidates[i],
        },
    )
    (obj,) = k.go_pods(None, None, [], [], {UID: ("test", "app")})
    assert obj["status"] == {
        "phase": "Running",
        "conditions": [],
        "hostIP": "::1",
        "containerStatuses": [],
    }
    assert obj["_inspection_spec"] == {"hostPID": False, "hostNetwork": True}
    assert obj["_host_network"] is True and obj["_declared_containers"] == ("app",)


@pytest.mark.parametrize(
    "live,historical", [(True, False), (False, False), (False, True)]
)
def test_split_spec_status_image_and_report_parity(live, historical):
    metadata = w.Metadata()
    obj = pod(2463)
    obj["_historical"] = historical
    obj["status"]["containerStatuses"][0]["image"] = UUID + "/image"
    metadata.observations[UID].append(obj)
    metadata.pods[UID] = {
        "kind": "Pod",
        "metadata": dict(META),
        "_source": "spec",
        "_location": "VA 32",
        "_historical": historical,
        "spec": {"containers": [{"name": "app", "image": IMAGE}]},
    }
    records = {1: record()} if live else {}
    (report,) = inspection.reports(metadata, records, None)
    image = re.search(r"^    Image:\s+([^\n]+)", report, re.M)[1]
    assert {image} == image_rows(metadata, records) == {IMAGE}
    if not live:
        assert not any(
            r.field == "running_container_id"
            for r in metadata.rows(records, {"pod_details"})
        )


def test_image_corroboration_by_digest_and_tag():
    metadata = w.Metadata()
    digest = "sha256:" + "f" * 64
    for candidate in ("example/app@" + digest, "example/app:other"):
        obj = pod(10)
        obj["status"]["containerStatuses"][0]["image"] = candidate
        metadata.observations[UID].append(obj)
    metadata.images[UID, CID].append((digest, "CRI v1 ImageRef"))
    assert {v for v, _ in metadata.image_observations(UID, CID)} == {
        "example/app@" + digest
    }
    values = ["busybox", "example/app:other"]
    for obj, value in zip(metadata.observations[UID], values):
        obj["status"]["containerStatuses"][0]["image"] = value
    metadata.images[UID, CID] = [("docker.io/library/busybox:latest", "OCI")]
    assert {v for v, _ in metadata.image_observations(UID, CID)} == {"busybox"}
    metadata.images[UID, CID] = [
        (UUID + "/image", "Go"),
        ("other/busybox:latest", "CRI v1"),
    ]
    assert {v for v, _ in metadata.image_observations(UID, CID)} == set(values)
    metadata.observations.clear()
    metadata.images[UID, CID] = [(UUID + "/image", "Go")]
    assert not metadata.image_observations(UID, CID)


def test_inspection_ready_uses_exact_cid_rank_and_time():
    metadata = w.Metadata()
    old = pod(ready=False, stamp="2026-11-29T12:34:55Z")
    new = pod(ready=True, stamp="2026-11-29T12:34:56Z")
    other = pod(999, False, cid=SID)
    metadata.observations[UID] = [old, new, other]

    def ready():
        (report,) = inspection.reports(metadata, {1: record()}, None)
        return re.search(r"^    Ready:\s+([^\n]+)", report, re.M)[1]

    assert ready() == "true"
    old["status"]["conditions"] = new["status"]["conditions"]
    assert ready() == "CONFLICTING VALUES"
    old["metadata"]["resourceVersion"] = "3"
    assert ready() == "false"
    del old["status"]["containerStatuses"][0]["ready"]
    assert ready() == "true"


def test_typed_service_and_endpointslice_projection():
    service = {
        "kind": "Service",
        "apiVersion": "v1",
        "metadata": META,
        "spec": {
            "sessionAffinity": "ClientIP",
            "clusterIP": "10.0.0.4",
            "ports": [{"port": 80, "targetPort": "http"}],
            "selector": {"app": "web"},
            "irrelevant": 1,
        },
        "_source": "forged",
    }
    (obj,) = scan(json.dumps(service).encode(), "kube-proxy", {"Service"})
    spec = obj[1]["spec"]
    assert spec == {k: v for k, v in service["spec"].items() if k != "irrelevant"}
    assert "_source" not in obj[1]
    meta = field(1, "svc") + field(3, "ns") + field(5, UID)
    assert (
        k.parse("Service", field(1, meta) + field(2, field(7, "ClientIP")))["spec"][
            "sessionAffinity"
        ]
        == "ClientIP"
    )
    endpoint = {
        "apiVersion": "discovery.k8s.io/v1",
        "kind": "EndpointSlice",
        "addressType": "IPv6",
        "metadata": META,
        "endpoints": [
            {
                "addresses": ["::1"],
                "conditions": {"ready": False},
                "targetRef": {"kind": "Pod", "uid": UID},
                "extra": True,
            }
        ],
        "ports": [{"port": 53, "protocol": "UDP"}],
    }
    projected = k.json_resource(endpoint)
    assert projected["endpoints"][0] == {
        k: v for k, v in endpoint["endpoints"][0].items() if k != "extra"
    }
    assert projected["ports"] == endpoint["ports"]
    assert k.json_resource({**endpoint, "apiVersion": "v1"}) is None
    assert k.json_resource({**service, "spec": {"ports": [{"port": True}]}}) is None


def test_security_schema_and_optional_comparison():
    lsm = field(1, "system_u") + field(3, "container_t")
    profile = field(1, "Localhost") + field(2, "my-profile")
    pod_sc = (
        field(1, lsm) + field(4, 42) + field(4, 7) + field(5, 1000) + field(11, profile)
    )
    security_context = field(2, 0) + field(3, lsm) + field(6, 1) + field(12, profile)
    encoded = (
        field(2, field(1, "app") + field(15, security_context))
        + field(14, pod_sc)
        + field(11, 0)
        + field(12, 1)
        + field(13, 0)
        + field(27, 1)
    )
    spec = pod_proto.project(k.fields(encoded), pod_proto.SPEC, k.fields)
    assert spec["securityContext"]["fsGroup"] == 1000
    assert spec["securityContext"]["supplementalGroups"] == [42, 7]
    assert spec["containers"][0]["securityContext"]["privileged"] is False
    assert spec["containers"][0]["securityContext"]["readOnlyRootFilesystem"] is True
    assert spec["securityContext"]["seLinuxOptions"] == {
        "user": "system_u",
        "type": "container_t",
    }
    assert (
        spec["securityContext"]["appArmorProfile"]["localhostProfile"] == "my-profile"
    )
    assert k.json_shape({"spec": spec}, pod_proto.POD)
    first = security.security_context(spec, spec["containers"][0])
    second = dict(first)
    first.update(capabilitiesAdd=["NET_RAW", "CHOWN", "NET_RAW"], capabilitiesDrop=[])
    second.update(capabilitiesAdd=["CHOWN", "NET_RAW"], capabilitiesDrop=[])
    agreed = security.agreed_fields([first, second])
    assert (
        agreed["capabilitiesAdd"] == ["CHOWN", "NET_RAW"]
        and agreed["capabilitiesDrop"] == []
    )
    oci = containerd.declared_security(
        {
            "root": {"readonly": True},
            "process": {
                "user": {"additionalGids": [42, 7]},
                "apparmorProfile": "my-profile",
            },
            "linux": {"mountLabel": "container_file_t"},
        }
    )
    assert oci == {
        "oci_read_only_root_filesystem": True,
        "oci_additional_gids": "[7, 42]",
        "oci_apparmor_profile": "my-profile",
        "oci_selinux_mount_label": "container_file_t",
    }
    details = "\n".join(
        security.declared_details(agreed, oci, {"seccomp_filter_count": 3})
    )
    assert all(
        s in details
        for s in (
            "PodSpec false",
            "PodSpec true, OCI true",
            "1000",
            "[7, 42]",
            "my-profile",
            "container_file_t",
            "Seccomp Filter Count",
            ": 3",
        )
    )
    assert (
        "UNKNOWN" not in details and list(security.declared_details({}, {}, {})) == []
    )
    assert (
        security.agreed_fields(
            [
                security.security_context(
                    spec,
                    {"securityContext": {"_unreadable_fields": ["appArmorProfile"]}},
                    reflected=True,
                )
            ]
        ).get("appArmorProfile")
        is None
    )
    assert list(isolation.declared_flags([{**pod(10), "spec": spec}])) == [
        "  hostNetwork : false",
        "  hostPID : true",
        "  hostIPC : false",
        "  shareProcessNamespace : true",
    ]


@pytest.mark.parametrize(
    "left,right,expected",
    [
        ({None, 1, 2}, {1}, "UNREADABLE"),
        ({1, 2}, {1}, "MIXED"),
        ({1}, {1}, "SHARED"),
        ({2}, {1}, "ISOLATED"),
        (set(), {1}, "UNKNOWN"),
    ],
)
def test_isolation_accounts_for_unreadable_tasks(left, right, expected):
    assert isolation.relation(left, right) == expected


def test_crio_sandbox_survives_invalid_cni_and_unindexed_cache():
    attrs = {
        sandbox.CRIO + k: v
        for k, v in {
            "ContainerType": "sandbox",
            "SandboxID": SID,
            "ContainerID": SID,
            "Metadata": json.dumps(META),
            "KubeName": META["name"],
            "Namespace": "test",
        }.items()
    }
    attrs["io.container.manager"] = "cri-o"
    for damaged in (None, "{", "42", '{"interfaces":123}'):
        attrs[sandbox.CRIO + "CNIResult"] = damaged
        ident, _ = sandbox.crio_oci({"annotations": attrs}, SID)
        assert ident[:5] == (UID, SID, SID, "test", META["name"])
    cache = {
        "kind": "cniCacheV1",
        "networkName": "net",
        "containerId": SID,
        "ifName": "eth0",
        "config": base64.b64encode(b'{"name":"net","type":"bridge"}').decode(),
        "result": {
            "ips": [
                {"address": "2001:db8::1/64"},
                {"address": "not-an-ip"},
                {"interface": 1, "address": "10.0.0.4"},
            ]
        },
    }
    fact = sandbox.cni_cache(json.dumps(cache), SID, f"/results/net-{SID}-eth0")
    assert (
        fact["cni_result_ips"] == ("2001:db8::1",) and fact["cni_interface"] == "eth0"
    )


def test_kine_reads_complete_commit_only(tmp_path):
    path = tmp_path / "kine.db"
    with sqlite3.connect(path) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute(
            "CREATE TABLE kine(id INTEGER PRIMARY KEY,name TEXT,deleted INTEGER,value BLOB)"
        )
        db.commit()
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        db.execute("INSERT INTO kine VALUES (1,'/registry/pods/test/app',0,x'01')")
        db.commit()
        base, wal = path.read_bytes(), Path(str(path) + "-wal").read_bytes()
    assert list(kine_sqlite.records(base, wal, {"Pod"})) == [
        (1, "/registry/pods/test/app", b"\x01")
    ]
    for damaged in (wal[:-1], wal[:12], wal + b"x", wal[:-1] + bytes([wal[-1] ^ 1])):
        assert not list(kine_sqlite.records(base, damaged, {"Pod"}))


@pytest.mark.parametrize(
    "size,raw", [(kine_sqlite.MAX_DB + 1, None), (4096, b"partial"), (8192, None)]
)
def test_kine_collector_never_promotes_base_on_unavailable_wal(monkeypatch, size, raw):
    db = b"SQLite format 3\0" + bytes(4096 - 16)
    base = NS(vol=NS(offset=1), i_sb=4, i_size=len(db), content=db)
    wal = NS(vol=NS(offset=2), i_sb=4, i_size=size, content=raw)
    monkeypatch.setattr(
        w.vfs, "read_inode", lambda i: NS(complete_bytes=lambda: i.content)
    )
    rows = Mock(return_value=[])
    monkeypatch.setattr(kine_sqlite, "records", rows)
    w.collect_metadata(None, None, {}, [(0, wal, "/x.db-wal"), (0, base, "/x.db")])
    rows.assert_not_called()


def test_kine_mid_read_database_error_cannot_leak_earlier_rows(tmp_path, monkeypatch):
    path = tmp_path / "base.db"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE kine(id,name,deleted,value)")
    conn = Mock()

    class BrokenCursor:
        def __iter__(self):
            yield 1, "/registry/pods/test/app", b"stale"
            raise sqlite3.DatabaseError("broken leaf")

        def fetchall(self):
            return list(self)

    conn.execute.side_effect = [
        Mock(),
        Mock(fetchone=lambda: ("CREATE TABLE kine(id,name,deleted,value)",)),
        BrokenCursor(),
    ]
    monkeypatch.setattr(kine_sqlite.sqlite3, "connect", lambda *args, **kwargs: conn)
    assert list(kine_sqlite.records(path.read_bytes(), None, {"Pod"})) == []


def test_zombie_and_terminated_exit_code_without_podstatus():
    metadata = w.Metadata()
    metadata.attempts[UID, CID] = identity(), "OCI config.json", "VA 1"
    metadata.statuses[CID] = ("terminated", 0, 17), "status file"
    zombies = {1: record(exit_state=16)}
    rows = list(metadata.rows(zombies, {"pod_details"}))
    assert not any(r.field == "running_container_id" for r in rows)
    assert [
        (r.integer_value, r.source) for r in rows if r.field == "runtime_exit_code"
    ] == [(17, "containerd status")]
    (report,) = inspection.reports(metadata, zombies, None)
    assert re.search(r"State:\s+Terminated", report) and re.search(
        r"Exit Code:\s+17", report
    )
    rows = list(metadata.rows({**zombies, 2: record(pid=2)}, {"pod_details"}))
    assert sum(r.field == "running_container_id" for r in rows) == 1
    assert not any(r.field == "runtime_exit_code" for r in rows)


def test_unrelated_partial_container_does_not_taint_count():
    metadata = w.Metadata()
    metadata.attempts[UID, CID] = identity(), "CRI", "loc"
    obj = pod(3)
    obj["spec"] = {"containers": [{"name": "app"}, {"name": "pending"}]}
    metadata.observations[UID].append(obj)
    other_id = "c" * 64
    other = record(other_id, 23, owner=index.Ownership("unknown", None, other_id))
    other.paths = [index.cgroups.CgroupPath(0, "/system.slice", "unreadable")]
    (inventory,) = metadata.pod_rows({1: record(), 2: other}, listing=True)
    assert json.loads(inventory.text_value)["running"] == 1
    obj["status"]["containerStatuses"].append(
        {"name": "pending", "containerID": "cri-o://" + other_id}
    )
    (inventory,) = metadata.pod_rows({1: record(), 2: other}, listing=True)
    assert json.loads(inventory.text_value)["running"] is None


@pytest.mark.parametrize(
    "path,expected",
    [("/bin/worker", "observed"), (ValueError("cyclic path"), "unreadable")],
)
def test_lineage_and_partial_command(monkeypatch, path, expected):
    rec = record()

    class MM:
        exe_file = object()
        arg_start, arg_end = 4, 32

        def __int__(self):
            return 123

    rec.task.mm = MM()
    ctx = NS(layers={"app": None})
    reader = Mock(
        return_value=path, side_effect=path if isinstance(path, Exception) else None
    )
    monkeypatch.setattr(execution.vfs, "file_path", reader)
    monkeypatch.setattr(
        execution.tasks,
        "read_argv",
        lambda *args: (b"worker\0--part", "missing next page"),
    )
    rows = {r.field: r for r in execution.lineage(ctx, rec)}
    reader.assert_called_once_with(rec.task, rec.task.mm.exe_file)
    assert rows["exe"].status == expected
    if expected == "observed":
        assert rows["exe"].text_value == path
    monkeypatch.setattr(w.utility, "array_to_string", str)
    proc = process_tree.read_process(ctx, rec)
    assert proc.command == "worker --part ... [partial]"


def test_event_only_identity_in_both_reports():
    metadata = w.Metadata()
    metadata.events = [
        {
            "metadata": {"uid": UUID},
            "involvedObject": {**META, "kind": "Pod"},
            "_source": "etcd Event",
            "_location": "VA 1",
        }
    ]
    (inv,) = metadata.pod_rows({})
    assert inv.pod_uid == UID and json.loads(inv.text_value)["name"] == META["name"]
    (report,) = inspection.reports(metadata, {}, None)
    assert META["name"] in report and UID in report


def test_ready_timestamp_precision_and_invalid_date():
    before = pod(5, False, "2026-12-04T12:01:02.000000001Z")
    after = pod(5, True, "2026-12-04T21:01:02.000000002+09:00")
    assert row_ready([before, after]).text_value == "True"
    before["status"]["conditions"][0]["lastTransitionTime"] = "2026-02-31T12:00:01Z"
    after["status"]["conditions"][0].pop("lastTransitionTime")
    assert row_ready([before, after]).status == "ambiguous"
    after["status"]["conditions"][0]["lastProbeTime"] = "2026-12-04T12:01:03Z"
    before["status"]["conditions"][0]["lastProbeTime"] = "2026-12-04T12:01:02Z"
    assert row_ready([before, after]).text_value == "True"


def test_kine_tombstone_or_invalid_new_value_retires_previous(tmp_path):
    path = tmp_path / "kine.db"
    doc = {
        "kind": "Pod",
        "apiVersion": "v1",
        "metadata": META,
        "spec": {"containers": [{"name": "app"}]},
    }
    key = "/registry/pods/test/edge-static-pod"
    with sqlite3.connect(path) as conn:
        conn.execute(
            "CREATE TABLE kine(id INTEGER PRIMARY KEY,name TEXT,deleted INTEGER,value BLOB)"
        )
        conn.execute(
            "INSERT INTO kine VALUES (1,?,0,?)", (key, json.dumps(doc).encode())
        )
        conn.execute("INSERT INTO kine VALUES (2,?,0,?)", (key, "malformed text value"))
    out = []
    w.kine_resources({"db": (path.read_bytes(), "VA 1")}, out, set(), {"Pod"})
    assert len(out) == 1 and out[0]["_historical"] is True


def test_runtime_name_links_spec_without_any_status_and_excludes_other_uid():
    metadata = w.Metadata()
    metadata.attempts[UID, CID] = identity(), "OCI", "loc"
    metadata.pods[UID] = {
        **pod(4),
        "spec": {"containers": [{"name": "app", "image": IMAGE}]},
        "status": {},
    }
    metadata.observations[UID].append(
        {
            **pod(16),
            "metadata": {**META, "uid": UUID},
            "spec": {"containers": [{"name": "app", "image": "wrong"}]},
        }
    )
    assert {v for v, _ in metadata.image_observations(UID, CID)} == {IMAGE}
    assert not metadata.image_observations(UID, SID)


def test_kubernetes_scanner_ignores_nested_pod_and_finds_detached_unseen_uid():
    obj = {
        "metadata": {**META, "uid": UUID},
        "kind": "Pod",
        "apiVersion": "v1",
        "spec": {"containers": [{"name": "app"}]},
    }
    raw = json.dumps(obj, separators=(",", ":")).encode()
    assert scan(b'{"template":' + raw + b"}", "kubelet", {"Pod"}) == []
    (found,) = scan(raw, "kubelet", {"Pod"})
    assert found[0] == "json" and found[1]["metadata"]["uid"] == UUID


def test_cri_image_requires_current_app_attempt(monkeypatch):
    def data_for(cid, sid):
        doc = cri_doc(cid, sid)
        if not sid:
            doc["Metadata"]["Config"]["metadata"] = dict(META)
        return json.dumps(doc, separators=(",", ":")).encode()

    data = b"\0".join(
        (data_for(SID, None), data_for("c" * 64, SID), data_for(CID, SID))
    )
    tasks = {
        1: record(),
        2: record(SID, 16),
        3: record(
            None, 17, comm="containerd", owner=index.Ownership("host", None, None)
        ),
    }
    monkeypatch.setattr(w.utility, "array_to_string", str)
    monkeypatch.setattr(k, "memory_sections", lambda *args: ([(0, len(data))], [], []))
    metadata = w.collect_metadata(
        NS(layers={"containerd": Memory(data)}),
        None,
        tasks,
        [],
        inputs=w.MetadataInputs.for_items({"pod_details"}),
    )
    assert set(metadata.images) == {(UID, CID)}


def test_same_name_multiple_attempts_keep_each_image_and_ready():
    metadata = w.Metadata()
    expected = set()
    for cid, image, ready in ((CID, "worker:old", False), (SID, "worker:new", True)):
        obj = pod(ready=ready, cid=cid)
        obj["status"]["containerStatuses"][0]["image"] = image
        metadata.observations[UID].append(obj)
        expected.add((cid, image, str(ready).lower()))
    (report,) = inspection.reports(metadata, {}, None)
    attempts = set(
        re.findall(
            r"^    Container ID:\s+containerd://([0-9a-f]+)\n    Image:\s+([^\n]+)\n(?:(?!    Container ID:).)*?^    Ready:\s+(true|false)",
            report,
            re.M | re.S,
        )
    )
    assert attempts == expected
    full = {
        (r.container_id, r.text_value)
        for r in metadata.rows({}, {"pod_details"})
        if r.field == "container_image"
    }
    assert full == {(cid, img) for cid, img, _ in expected}


def test_packed_supplemental_groups():
    packed = field(4, varint(42) + varint(2000))
    assert pod_proto.project(k.fields(packed), pod_proto.POD_SECURITY, k.fields) == {
        "supplementalGroups": [42, 2000]
    }


def test_partial_newer_go_security_spec_keeps_exact_attempt_fs_group():
    metadata = w.Metadata()
    app = {"name": "app", "securityContext": {"readOnlyRootFilesystem": True}}
    full = dict(
        pod(src="etcd runtime.Unknown"),
        spec={"securityContext": {"fsGroup": 2000}, "containers": [app]},
    )
    partial = dict(
        pod(11131, src="kubelet Go Pod"), _inspection_spec={"containers": [app]}
    )
    stale = dict(
        pod(12000, cid="c" * 64),
        spec={"securityContext": {"fsGroup": 3}, "containers": [app]},
        _historical=True,
    )
    metadata.observations[UID] = [full, partial, stale]
    declared, _ = security.pod_declarations(metadata, UID, {CID})
    assert declared[CID][1] == {"readOnlyRootFilesystem": True, "fsGroup": 2000}
    metadata.observations[UID].append(dict(pod(12001), spec={"containers": [app]}))
    declared, _ = security.pod_declarations(metadata, UID, {CID})
    assert "fsGroup" not in declared[CID][1]


def test_consensus_keeps_independent_nested_security_fields():
    assert k.consensus(
        [
            {"securityContext": {"fsGroup": 2000, "runAsUser": 42}},
            {"securityContext": {"runAsUser": 0, "supplementalGroups": [7]}},
        ]
    ) == {"securityContext": {"fsGroup": 2000, "supplementalGroups": [7]}}


def test_security_report_displays_optional_kernel_filter_count(monkeypatch):
    rec = record()
    observed = rec.row(
        "process_security_context", "seccomp_filter_count", 3, "task.seccomp", "VA 1"
    )
    name = NS(text_value="app")
    monkeypatch.setattr(w.utility, "array_to_string", str)
    monkeypatch.setattr(
        security,
        "snapshots",
        lambda *args: [(UID, name, name, [(rec, CID, "app", {}, {}, [observed])])],
    )
    (report,) = security.reports(None, {}, w.Metadata(), None)
    assert re.search(r"Seccomp Filter Count\s+: 3", report)
    assert "Filesystem group (fsGroup)" not in report


def test_ready_from_exact_etcd_attempt_survives_newer_partial_go_pod():
    etcd = pod(src="etcd runtime.Unknown", stamp="2026-11-30T01:09:45Z")
    partial = pod(6677, src="kubelet Go Pod")
    partial["status"]["conditions"] = []
    startup = pod(ready=False, src="kubelet status patch", cid=SID)
    row = row_ready([startup, etcd, partial])
    assert (row.text_value, row.source, row.location) == (
        "True",
        etcd["_source"],
        etcd["_location"],
    )
    assert row_ready([partial, startup]).status == "unknown"
    assert row_ready([etcd, partial, pod(6678, ready=False)]).text_value == "False"


def test_etcd_scan_filters_unanchored_historical_pods_and_services(monkeypatch):
    ghost_uid = "99999999-8888-7777-6666-555555555555"
    live_meta = field(1, "live") + field(3, "test") + field(5, UID) + field(6, "10")
    ghost_meta = (
        field(1, "ghost") + field(3, "old-ns") + field(5, ghost_uid) + field(6, "5")
    )
    spec = field(2, field(1, "app") + field(2, IMAGE))
    live_pod = envelope("Pod", field(1, live_meta) + field(2, spec))
    ghost_pod = envelope("Pod", field(1, ghost_meta) + field(2, spec))
    svc_meta = field(1, "ghost-svc") + field(3, "old-ns") + field(5, ghost_uid)
    svc_spec = field(2, "10.96.1.2")
    ghost_svc = envelope("Service", field(1, svc_meta) + field(2, svc_spec))
    blob = live_pod + ghost_pod + ghost_svc
    host = record(None, 2003, comm="etcd", owner=index.Ownership("host", None, None))
    monkeypatch.setattr(w.utility, "array_to_string", str)
    monkeypatch.setattr(k, "memory_sections", lambda *args: ([(0, len(blob))], [], []))
    metadata = w.collect_metadata(
        NS(layers={"etcd": Memory(blob)}),
        None,
        {1: record(), 2: host},
        [],
        inputs=w.MetadataInputs.for_items({"pod_details", "service_traffic_path"}),
    )
    assert UID in metadata.pods
    assert ghost_uid not in metadata.pods
    assert metadata.services == []


def test_runtime_image_fallback_prefers_oci_and_named_over_cri_digest():
    metadata = w.Metadata()
    metadata.images[UID, CID] = [
        (
            "registry.k8s.io/kube-apiserver:v1.32.13",
            "OCI config.json, io.kubernetes.cri.image-name, /p",
        ),
        (
            "sha256:" + "a" * 64,
            "containerd CRI v1, Metadata.ImageRef, containerd PID 1",
        ),
    ]
    assert [v for v, _ in metadata.image_observations(UID, CID)] == [
        "registry.k8s.io/kube-apiserver:v1.32.13"
    ]
    metadata2 = w.Metadata()
    metadata2.images[UID, CID] = [
        (
            "registry.k8s.io/etcd:3.5.24-0",
            "containerd CRI v1, Config.image.user_specified_image, p",
        ),
        ("sha256:" + "b" * 64, "containerd CRI v1, Metadata.ImageRef, p"),
    ]
    assert [v for v, _ in metadata2.image_observations(UID, CID)] == [
        "registry.k8s.io/etcd:3.5.24-0"
    ]


def test_newer_versioned_ready_supersedes_older_startup_kubelet_patch():
    startup_patch = pod(
        ready=False, src="kubelet status patch", stamp="2026-12-04T01:00:00Z"
    )
    newer_api = pod(
        13683,
        ready=True,
        src="kube-apiserver runtime.Unknown",
        stamp="2026-12-04T01:00:15Z",
    )
    row = row_ready([startup_patch, newer_api])
    assert row.text_value == "True"
    assert row.source == newer_api["_source"]
