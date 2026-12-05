"""Read a primary Pod reference from a typed Kubernetes Event."""

from volatility3.plugins.linux.volatility_k8s.records import containerd

GROUP = "events.k8s.io/v1"

# k8s.io/api v0.34.2 core/v1 and events/v1, generated.proto.
REFERENCE = {
    1: "kind",
    2: "namespace",
    3: "name",
    4: "uid",
    5: "apiVersion",
    6: "resourceVersion",
    7: "fieldPath",
}
SOURCE = {1: "component", 2: "host"}
SERIES = {1: ("count", "int32"), 2: ("lastObservedTime", "MicroTime")}
SCHEMAS = {
    "v1": {
        2: ("involvedObject", REFERENCE),
        3: "reason",
        4: "message",
        5: ("source", SOURCE),
        6: ("firstTimestamp", "Time"),
        7: ("lastTimestamp", "Time"),
        8: ("count", "int32"),
        9: "type",
        10: ("eventTime", "MicroTime"),
        11: ("series", SERIES),
        12: "action",
        14: "reportingComponent",
        15: "reportingInstance",
    },
    GROUP: {
        2: ("eventTime", "MicroTime"),
        3: ("series", SERIES),
        4: "reportingController",
        5: "reportingInstance",
        6: "action",
        7: "reason",
        8: ("regarding", REFERENCE),
        10: "note",
        11: "type",
        12: ("deprecatedSource", SOURCE),
        13: ("deprecatedFirstTimestamp", "Time"),
        14: ("deprecatedLastTimestamp", "Time"),
        15: ("deprecatedCount", "int32"),
    },
}


def identity(meta):
    return (
        isinstance(meta, dict)
        and containerd.valid(containerd.UID, meta.get("uid"))
        and all(isinstance(meta.get(k), str) and meta[k] for k in ("namespace", "name"))
    )


def pod_event(obj):
    """Normalize the two Event APIs to core/v1 field names, retaining source apiVersion."""
    modern = obj["apiVersion"] == GROUP
    ref = obj.get("regarding" if modern else "involvedObject")
    meta = obj["metadata"]
    if (
        not identity(meta)
        or not identity(ref)
        or ref.get("kind") != "Pod"
        or ref.get("apiVersion") not in (None, "", "v1")
        or ref["namespace"] != meta["namespace"]
        or containerd.normalized_uid(ref["uid"])
        == containerd.normalized_uid(meta["uid"])
    ):
        return
    out = {
        "kind": "Event",
        "apiVersion": obj["apiVersion"],
        "metadata": {**meta, "uid": containerd.normalized_uid(meta["uid"])},
        "involvedObject": {**ref, "uid": containerd.normalized_uid(ref["uid"])},
    }
    for name, modern_key in (
        ("reason", "reason"),
        ("message", "note"),
        ("type", "type"),
        ("action", "action"),
        ("reportingComponent", "reportingController"),
        ("reportingInstance", "reportingInstance"),
        ("eventTime", "eventTime"),
        ("firstTimestamp", "deprecatedFirstTimestamp"),
        ("lastTimestamp", "deprecatedLastTimestamp"),
    ):
        value = obj.get(modern_key if modern else name)
        if isinstance(value, str) and value:
            out[name] = value
    count = obj.get("deprecatedCount" if modern else "count")
    if type(count) is int and 0 <= count < 2**31:
        out["count"] = count
    source = obj.get("deprecatedSource" if modern else "source")
    if isinstance(source, dict):
        out["source"] = {
            k: v
            for k, v in source.items()
            if k in ("component", "host") and isinstance(v, str)
        }
    series = obj.get("series")
    if isinstance(series, dict):
        projected = {}
        if type(series.get("count")) is int and 0 <= series["count"] < 2**31:
            projected["count"] = series["count"]
        if (
            isinstance(series.get("lastObservedTime"), str)
            and series["lastObservedTime"]
        ):
            projected["lastObservedTime"] = series["lastObservedTime"]
        if projected:
            out["series"] = projected
    return out
