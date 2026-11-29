"""Regression cases for observations with missing owners or omitted wire defaults."""

from pathlib import Path
from types import SimpleNamespace

import json
import pytest
from volatility3.plugins import linux

linux.__path__.insert(0, str(Path(__file__).resolve().parents[1] / "plugins/linux"))
from volatility3.plugins.linux.volatility_k8s.analysis import services, volumes  # noqa: E402


def pod(claim, mount):
    return {
        "metadata": {"uid": "current", "resourceVersion": "2"},
        "spec": {
            "volumes": [{"name": "data", "persistentVolumeClaim": claim}],
            "containers": [
                {
                    "name": "app",
                    "volumeMounts": [{"name": "data", "mountPath": "/data", **mount}],
                }
            ],
        },
    }


@pytest.mark.parametrize(
    ("other_claim", "other_mount", "agree_claim", "agree_mount"),
    [
        (
            {"claimName": "shared", "readOnly": False},
            {"subPath": "", "subPathExpr": "", "readOnly": False},
            True,
            True,
        ),
        ({"claimName": "other"}, {"subPath": "other"}, False, False),
        ({"claimName": "shared", "readOnly": True}, {"readOnly": True}, False, False),
    ],
)
def test_volume_agreement(other_claim, other_mount, agree_claim, agree_mount):
    first = pod({"claimName": "shared"}, {})
    other = pod(other_claim, other_mount)
    former = pod({"claimName": "retired"}, {})
    metadata = SimpleNamespace(
        observations={"current": [first, other], "old": [former]}, pods={}
    )
    declared, mounts = volumes.pod_declarations(metadata, "current")
    assert bool(declared["data"]) is agree_claim
    assert bool(mounts["app", "/data"]) is agree_mount


def flow():
    return {
        "address": 1234,
        "family": 4,
        "protocol": 6,
        "netns_address": 10,
        "netns_inum": 7,
        "zone": 0,
        "status": 32,
        "original": ("10.0.0.5", 34000, "10.96.0.1", 80),
        "reply": ("10.0.0.8", 8080, "10.0.0.5", 34000),
        "tcp_state": "TCP_CONNTRACK_TIME_WAIT",
    }


def translations(entries, resources=(), host=10):
    metadata = SimpleNamespace(services=resources, endpoint_slices=[])
    topology = SimpleNamespace(host_netns=host, namespaces={})
    inventory = SimpleNamespace(tuples={}, observations=[])
    return [
        r
        for r in services.traffic_rows(
            metadata, inventory, topology, entries, assigned={}
        )
        if r.field == "conntrack_translation"
    ]


@pytest.mark.parametrize(
    "override",
    [
        {"zone": 1},
        {"zone": None},
        {"netns_address": 11},
        {"netns_address": None},
        {"status": 0},
        {"reply": None},
        {"reply": ("10.0.0.8", 8080, "10.0.0.77", 34000)},
    ],
)
def test_uncorroborated_host_translation(override):
    assert translations([{**flow(), **override}]) == []


def test_ambiguous_and_absent_host():
    assert translations([flow(), {**flow(), "address": 5432}]) == []
    assert translations([flow()], host=None) == []


@pytest.mark.parametrize("count", [0, 1, 2])
def test_socketless_dnat_does_not_attribute_an_owner(count):
    resources = [
        {
            "metadata": {"uid": str(i), "name": "web", "namespace": "test"},
            "spec": {"clusterIP": "10.96.0.1", "ports": [{"port": 80}]},
            "_source": "API",
            "_location": "sample",
        }
        for i in range(count)
    ]
    (row,) = translations([flow()], resources)
    value = json.loads(row.text_value)
    assert value["conntrack_only"] and value["backend_address"] == "10.0.0.8"
    assert value["tcp_state"] == "TCP_CONNTRACK_TIME_WAIT"
    assert not isinstance(row.pod_uid, str) and "backend_pod_uid" not in value
    assert bool(value["service"]) == (count == 1)


@pytest.mark.parametrize(
    ("variant", "expected"),
    [
        ("paired", True),
        ("no_child", False),
        ("no_sandbox", False),
        ("different_owner", False),
        ("active_uid", False),
        ("active_container", False),
        ("overlapping_child_id", False),
    ],
)
def test_detached_runtime_identity_needs_matching_sandbox_and_child(variant, expected):
    from collections import defaultdict
    from volatility3.plugins.linux.volatility_k8s.analysis import workloads

    table = defaultdict(dict)

    def add(uid, cid, sid):
        workloads.add_identity(
            table,
            (uid, cid, sid, "default", "client", None, 0),
            "containerd CRI v1",
            "process VA " + cid,
        )

    if variant != "no_sandbox":
        add("former", "sandbox", "sandbox")
    if variant != "no_child":
        add("other" if variant == "different_owner" else "former", "child", "sandbox")
    if variant == "overlapping_child_id":
        add("other", "child", "other-sandbox")
    seen = {"former"} if variant == "active_uid" else set()
    active = {"child"} if variant == "active_container" else set()
    result = list(workloads.detached_cri_identities(table, seen, active))
    assert bool(result) == expected
    if result:
        assert result[0]["metadata"] == {
            "name": "client",
            "uid": "former",
            "namespace": "default",
        }
        assert "no observed task" in result[0]["_source"]
        assert "status" not in result[0]
