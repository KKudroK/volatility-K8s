"""Decode selected core/v1 and discovery/v1 evidence from bounded memory reads."""

import json
import re
import struct
from collections import defaultdict

from volatility3.framework.layers import scanners
from volatility3.plugins.linux.volatility_k8s import kernel
from volatility3.plugins.linux.volatility_k8s.records import (
    containerd,
    events,
    pod_proto,
)

from volatility3.plugins.linux.volatility_k8s.records.pod_proto import varint

LIMIT = 512 << 10
ERRORS = (
    *kernel.READ_ERRORS,
    KeyError,
    UnicodeError,
    TypeError,
    struct.error,
    RecursionError,
)
KINDS = ("Pod", "Service", "PersistentVolume", "PersistentVolumeClaim", "EndpointSlice")
# PodStatus protobuf field numbers from core/v1. All three use ContainerStatus.
STATUS_LISTS = {
    "containerStatuses": 8,
    "initContainerStatuses": 10,
    "ephemeralContainerStatuses": 13,
}
TRAILER = b"\x1a\x00\x22\x00"


def marker(kind, version=None):
    version = (
        version or ("discovery.k8s.io/v1" if kind == "EndpointSlice" else "v1")
    ).encode()
    encoded = kind.encode()
    typ = (
        b"\x0a"
        + bytes([len(version)])
        + version
        + b"\x12"
        + bytes([len(encoded)])
        + encoded
    )
    return b"k8s\0\x0a" + bytes([len(typ)]) + typ + b"\x12"


MARKERS = {marker(kind): kind for kind in (*KINDS, "Event")}
EVENTS_V1_MARKER = marker("Event", events.GROUP)
MARKERS[EVENTS_V1_MARKER] = "Event"


def fields(data):
    out = defaultdict(list)
    pos = 0
    while pos < len(data):
        tag, pos = varint(data, pos)
        key, wire = divmod(tag, 8)
        if not 0 < key < 2**29:
            raise ValueError("invalid protobuf tag")
        if wire == 0:
            value, pos = varint(data, pos)
        elif wire in (1, 2, 5):
            if wire == 2:
                size, pos = varint(data, pos)
            else:
                size = 8 if wire == 1 else 4
            if size > len(data) - pos:
                raise ValueError("truncated protobuf field")
            value = data[pos : pos + size]
            pos += size
        else:
            raise ValueError("invalid wire type")
        out[key].append(value)
    return out


def one(record, number, default=b""):
    values = record.get(number, ())
    if len(values) > 1:
        raise ValueError("duplicate singular field")
    return values[0] if values else default


def strings(record, keys):
    return {
        name: one(record, num).decode() for name, num in keys.items() if num in record
    }


def sub(record, number):
    return fields(one(record, number))


def children(record, number):
    return (fields(raw) for raw in record.get(number, ()))


REF = {"kind": 1, "namespace": 2, "name": 3, "uid": 4}


def parse(kind, data, version=None):
    root = fields(data)
    m = sub(root, 1)
    meta = strings(m, {"name": 1, "namespace": 3, "uid": 5, "resourceVersion": 6})
    if (
        not containerd.valid(containerd.UID, meta.get("uid"))
        or not meta.get("name")
        or (kind != "PersistentVolume" and not meta.get("namespace"))
    ):
        raise ValueError("missing object identity")
    meta["uid"] = containerd.normalized_uid(meta["uid"])
    obj = {
        "kind": kind,
        "metadata": meta,
        "apiVersion": "discovery.k8s.io/v1" if kind == "EndpointSlice" else "v1",
    }
    if kind == "Event":
        obj["apiVersion"] = version or "v1"
        obj.update(pod_proto.project(root, events.SCHEMAS[obj["apiVersion"]], fields))
        return events.pod_event(obj)
    if kind == "EndpointSlice":
        if 4 in root:
            obj["addressType"] = one(root, 4).decode()
        meta["labels"] = {
            one(e, 1).decode(): one(e, 2).decode() for e in children(m, 11)
        }
        meta["ownerReferences"] = [
            strings(e, {"kind": 1, "name": 3, "uid": 4}) for e in children(m, 13)
        ]
        obj["endpoints"] = [
            {
                "addresses": [a.decode() for a in e.get(1, ())],
                "conditions": {"ready": bool(one(sub(e, 2), 1))}
                if 1 in sub(e, 2)
                else {},
                "targetRef": strings(sub(e, 4), REF),
            }
            for e in children(root, 2)
        ]
        obj["ports"] = [
            {**strings(p, {"name": 1, "protocol": 2}), "port": one(p, 3, None)}
            for p in children(root, 3)
        ]
        return obj
    if kind == "Pod":
        obj.update(pod_proto.project(root, pod_proto.POD, fields))
        obj["metadata"]["uid"] = meta["uid"]
        return obj
    spec = sub(root, 2)
    if kind == "PersistentVolumeClaim":
        obj.update(pod_proto.project(root, pod_proto.CLAIM, fields))
    elif kind == "PersistentVolume":
        obj.update(pod_proto.project(root, pod_proto.PERSISTENT_VOLUME, fields))
    elif kind == "Service":
        ports = []
        for p in children(spec, 1):
            t = sub(p, 4)
            port = {**strings(p, {"name": 1, "protocol": 2}), "port": one(p, 3, None)}
            if 5 in p:
                port["nodePort"] = one(p, 5)
            if t:
                port["targetPort"] = (
                    one(t, 3).decode() if one(t, 1, 0) == 1 else one(t, 2, 0)
                )
            ports.append(port)
        obj["spec"] = {
            **strings(
                spec,
                {
                    "clusterIP": 3,
                    "type": 4,
                    "sessionAffinity": 7,
                    "loadBalancerIP": 8,
                    "externalName": 10,
                    "externalTrafficPolicy": 11,
                },
            ),
            "ports": ports,
        }
        if 2 in spec:
            obj["spec"].update(
                pod_proto.project(spec, {2: ("selector", "stringMap")}, fields)
            )
        if 18 in spec:
            obj["spec"]["clusterIPs"] = [ip.decode() for ip in spec[18]]
        if 5 in spec:
            obj["spec"]["externalIPs"] = [ip.decode() for ip in spec[5]]
        status = sub(root, 3)
        ingress = [
            strings(i, {"ip": 1, "hostname": 2, "ipMode": 3})
            for i in children(sub(status, 1), 1)
        ]
        if ingress:
            obj["status"] = {"loadBalancer": {"ingress": ingress}}
    return obj


def decode_envelope(raw):
    for mark, kind in MARKERS.items():
        if raw.startswith(mark):
            try:
                n, start = varint(raw, len(mark))
                if 0 < n <= LIMIT and raw[start + n :] == TRAILER:
                    return parse(
                        kind,
                        raw[start : start + n],
                        events.GROUP if mark == EVENTS_V1_MARKER else None,
                    )
            except ERRORS:
                return


def scan(context, layer, needles, sections):
    if needles and sections:
        yield from layer.scan(
            context, scanners.MultiStringScanner(list(needles)), sections=sections
        )


def unique_members(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON member")
    return obj


def read_json(layer, pos, end, *, strict=False):
    # Locate the end in a bounded padded preview, then require every source
    # byte of the chosen object to be resident and valid UTF-8.
    size = min(LIMIT, end - pos)
    preview = layer.read(pos, size, pad=True)
    _, count = json.JSONDecoder().raw_decode(preview.decode("latin1"))
    return json.loads(
        layer.read(pos, count), object_pairs_hook=unique_members if strict else None
    )


def memory_sections(context, task, layer):
    heaps, exe, runtime_db = [], [], []
    own = int(task.mm.exe_file.f_inode)
    total = 0
    for vm in task.mm.get_vma_iter():
        lo, hi = int(vm.vm_start), int(vm.vm_end)
        if not 0 < hi - lo <= 1 << 31 or not int(vm.vm_flags) & 1:
            continue
        if not vm.vm_file and int(vm.vm_flags) & 2:
            target = heaps
        elif vm.vm_file and int(vm.vm_file.f_inode) == own:
            target = exe
        elif vm.vm_file and (vm.get_name(context, task) or "").endswith("/meta.db"):
            target = runtime_db
        else:
            continue
        if total + hi - lo > 8 << 30:
            continue
        target.append((lo, hi - lo))
        total += hi - lo
    return heaps, exe, runtime_db


def qword(layer, address):
    return struct.unpack("<Q", layer.read(address, 8))[0]


def go_string(layer, address, limit=4096):
    ptr, length = struct.unpack("<QQ", layer.read(address, 16))
    if length > limit or (length and not ptr):
        raise ValueError("invalid Go string")
    return layer.read(ptr, length).decode() if length else ""


def field_table(layer, pointer, count):
    result = {}
    for name, typ, offset in struct.iter_unpack(
        "<QQQ", layer.read(pointer, 24 * count)
    ):
        length = layer.read(name + 1, 1)[0]
        if not 0 < length < 126 or offset > 1 << 16:
            raise ValueError("invalid Go field")
        key = layer.read(name + 2, length).decode("ascii")
        if key in result:
            raise ValueError("duplicate Go field")
        result[key] = (typ, offset)
    return result


def go_fields(layer, desc):
    header = layer.read(desc, 80)
    ptr, count, capacity = struct.unpack_from("<QQQ", header, 56)
    if header[23] & 31 != 25 or not 0 < count <= capacity <= 128:
        raise ValueError("invalid Go StructType")
    return field_table(layer, ptr, count)


def go_slices(layer, base, field):
    typ, off = field
    element = qword(layer, typ + 48)
    stride = qword(layer, element)
    ptr, n, capacity = struct.unpack("<QQQ", layer.read(base + off, 24))
    if not 0 <= n <= capacity <= 256 or not 0 < stride <= 4096 or (n and not ptr):
        raise ValueError("invalid Go slice")
    layout = go_fields(layer, element)
    for i in range(n):
        yield ptr + i * stride, layout


def resource_layouts(context, layer, exe):
    name_refs = {
        struct.pack("<Q", p - 1)
        for p, _ in scan(context, layer, [b"\x08TypeMeta"], exe)
    }
    for addr, _ in scan(context, layer, name_refs, exe):
        if addr % 8:
            continue
        try:
            pod = field_table(layer, addr, 4)
            if (
                list(pod) != ["TypeMeta", "ObjectMeta", "Spec", "Status"]
                or pod["TypeMeta"][1] != 0
            ):
                continue
            meta = go_fields(layer, pod["ObjectMeta"][0])
            if not {"UID", "Name", "Namespace", "ResourceVersion"} <= meta.keys():
                continue
            spec = go_fields(layer, pod["Spec"][0])
            yield addr, pod, meta, spec
        except ERRORS:
            continue


def go_layouts(context, layer, exe, pod_list=False):
    for addr, pod, meta, spec in resource_layouts(context, layer, exe):
        if not {"Volumes", "Containers", "InitContainers"} <= spec.keys():
            continue
        try:
            st = go_fields(layer, pod["Status"][0])
        except ERRORS:
            st = {}
        if {"Phase", "ContainerStatuses", "Conditions", "PodIP"} <= st.keys():
            yield addr, pod, meta, st
        elif pod_list:
            yield addr, pod, meta, {}


def go_container_statuses(layer, base_status, field):
    states = []
    for a, f in go_slices(layer, base_status, field):
        cid = go_string(layer, a + f["ContainerID"][1], 128)
        name = go_string(layer, a + f["Name"][1], 256)
        restart = struct.unpack("<i", layer.read(a + f["RestartCount"][1], 4))[0]
        ready = layer.read(a + f["Ready"][1], 1)[0]
        if (
            not name
            or cid
            and not containerd.valid(
                containerd.FULL_ID,
                cid.partition("://")[2],
            )
            or not 0 <= restart <= 1_000_000
            or ready > 1
        ):
            raise ValueError("invalid Go container status")
        form = go_fields(layer, f["State"][0])
        current = {
            s.lower(): {}
            for s in ("Running", "Waiting", "Terminated")
            if qword(layer, a + f["State"][1] + form[s][1])
        }
        if len(current) > 1:
            raise ValueError("invalid Go container status")
        c = {
            "name": name,
            "containerID": cid,
            "ready": bool(ready),
            "restartCount": restart,
            "state": current,
        }
        old = qword(layer, a + f["LastTerminationState"][1] + form["Terminated"][1])
        if old:
            of = go_fields(layer, qword(layer, form["Terminated"][0] + 48))
            prev = go_string(layer, old + of["ContainerID"][1], 128)
            code = struct.unpack("<i", layer.read(old + of["ExitCode"][1], 4))[0]
            c["lastState"] = {"terminated": {"containerID": prev, "exitCode": code}}
        states.append(c)
    return states


def declared_container_names(spec):
    """Return names of app containers and restartable init containers in a PodSpec."""
    if not spec.get("containers"):
        return None
    counted, seen = [], set()
    for group in ("containers", "initContainers"):
        for c in spec.get(group, ()):
            name = c.get("name", "")
            if (
                not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", name)
                or name in seen
            ):
                return None
            seen.add(name)
            policy = c.get("restartPolicy")
            if policy not in (None, "Always", "OnFailure", "Never"):
                return None
            if group == "containers" or policy == "Always":
                counted.append(name)
    return tuple(sorted(counted))


def go_container_names(layer, base, layout):
    spec = {}
    for field, key in (
        ("Containers", "containers"),
        ("InitContainers", "initContainers"),
    ):
        group = []
        for addr, fields in go_slices(layer, base, layout[field]):
            c = {"name": go_string(layer, addr + fields["Name"][1], 63)}
            if field == "InitContainers" and "RestartPolicy" in fields:
                ptr = qword(layer, addr + fields["RestartPolicy"][1])
                if ptr:
                    c["restartPolicy"] = go_string(layer, ptr, 16)
            group.append(c)
        spec[key] = group
    return declared_container_names(spec)


def go_status_fields(layer, base_status, st):
    phase = go_string(layer, base_status + st["Phase"][1], 16)
    if phase not in ("Pending", "Running", "Failed", "Succeeded", "Unknown"):
        return
    conditions = []
    for a, f in go_slices(layer, base_status, st["Conditions"]):
        if go_string(layer, a + f["Type"][1], 64) == "Ready":
            ready = go_string(layer, a + f["Status"][1], 16)
            if ready not in ("True", "False", "Unknown") or conditions:
                return
            conditions.append({"type": "Ready", "status": ready})
    states = {}
    for key in STATUS_LISTS:
        field = key[0].upper() + key[1:]
        if field in st:
            states[key] = go_container_statuses(layer, base_status, st[field])
    from volatility3.plugins.linux.volatility_k8s.records.pod_go import valid_pod_ip

    status = {"conditions": conditions, **states, "phase": phase}
    for field, key in (("PodIP", "podIP"), ("HostIP", "hostIP")):
        if field in st:
            try:
                value = go_string(layer, base_status + st[field][1], 64)
            except ERRORS:
                continue
            if valid_pod_ip(value):
                status[key] = value
    return status


def go_status(layer, address, layout, uid, known, pod_list=False, inspect_reader=None):
    desc, pod, meta, st = layout
    m = address - meta["UID"][1]
    base = m - pod["ObjectMeta"][1]
    identity = {
        dst: go_string(layer, m + meta[k][1], 256)
        for k, dst in (
            ("Name", "name"),
            ("Namespace", "namespace"),
            ("UID", "uid"),
            ("ResourceVersion", "resourceVersion"),
        )
    }
    identity["uid"] = containerd.normalized_uid(identity["uid"])
    if (
        identity["uid"] != uid
        or (identity["namespace"], identity["name"]) != known
        or not identity["resourceVersion"].isdigit()
    ):
        return
    if inspect_reader is not None:
        obj = inspect_reader.pod(base, pod, identity)
        if obj:
            obj["_source"] = "kubelet Go Pod"
            obj["_location"] = f"process VA {base:#x}, reflection field table {desc:#x}"
        return obj
    try:
        status = go_status_fields(layer, base + pod["Status"][1], st)
    except ERRORS:
        status = None
    if status is None and not pod_list:
        return
    obj = {
        "kind": "Pod",
        "metadata": identity,
        "status": status or {},
        "_source": "kubelet Go Pod",
        "_location": f"process VA {base:#x}, reflection field table {desc:#x}",
    }
    try:
        spec_type, spec_offset = pod["Spec"]
        spec_fields = go_fields(layer, spec_type)
    except ERRORS:
        return obj if status is not None else None
    if pod_list:
        # This projection cannot replace a full spec used for mount declarations.
        try:
            names = go_container_names(layer, base + spec_offset, spec_fields)
            if names is not None:
                obj["_declared_containers"] = names
        except ERRORS:
            pass
    from volatility3.plugins.linux.volatility_k8s.records.pod_go import Reader

    try:
        flags = Reader(layer).record(spec_type, base + spec_offset, ISOLATION_SPEC)
        if flags:
            obj["_inspection_spec"] = flags
    except ERRORS:
        pass
    return obj if status is not None or "_declared_containers" in obj else None


ISOLATION_SPEC = {n: pod_proto.SPEC[n] for n in (11, 12, 13, 27)}


def consensus(candidates):
    observed = defaultdict(list)
    for candidate in candidates:
        for key, value in candidate.items():
            observed[key].append(value)
    agreed = {}
    for key, values in observed.items():
        if all(value == values[0] for value in values):
            agreed[key] = values[0]
        elif all(isinstance(value, dict) for value in values):
            partial = consensus(values)
            if partial:
                agreed[key] = partial
    return agreed


def go_pods(context, layer, exe, heap, known, pod_list=False, inspect_pod=False):
    from volatility3.plugins.linux.volatility_k8s.records import pod_go

    reader = pod_go.Reader(layer) if inspect_pod else None
    layouts = list(go_layouts(context, layer, exe, pod_list or inspect_pod))
    if not layouts or not known:
        return
    pointers = {}
    spellings = {
        raw.encode(): uid
        for uid in known
        for spelling in (uid, uid.replace("-", "_"))
        for raw in (spelling, spelling.upper())
    }
    for address, raw_uid in scan(context, layer, spellings, heap):
        pointers[struct.pack("<QQ", address, len(raw_uid))] = spellings[raw_uid]
        if len(pointers) >= 65536:
            break
    for addr, ref in scan(context, layer, pointers, heap):
        if addr % 8:
            continue
        uid = pointers[ref]
        found = []
        for layout in layouts:
            try:
                pod = go_status(layer, addr, layout, uid, known[uid], pod_list, reader)
                if pod:
                    found.append(pod)
            except ERRORS:
                continue
        if not found:
            continue
        meta = consensus(p["metadata"] for p in found)
        if any(key not in meta for key in ("uid", "name", "namespace")) or (
            "resourceVersion" in found[0]["metadata"] and "resourceVersion" not in meta
        ):
            continue
        obj = {
            "kind": "Pod",
            "metadata": meta,
            "_source": found[0]["_source"],
            "_location": "; ".join(dict.fromkeys(p["_location"] for p in found)),
        }
        names = {
            p["_declared_containers"] for p in found if "_declared_containers" in p
        }
        if len(names) == 1:
            obj["_declared_containers"] = names.pop()
        obj["status"] = consensus(p["status"] for p in found)
        spec = consensus(p.get("_inspection_spec", {}) for p in found)
        if spec:
            obj["_inspection_spec"] = spec
        if "hostNetwork" in spec:
            obj["_host_network"] = spec["hostNetwork"]
        if obj["status"] or "_declared_containers" in obj or "_inspection_spec" in obj:
            yield obj


def patch_fields(record, types):
    return {k: record[k] for k, t in types.items() if type(record.get(k)) is t}


def patch_states(states):
    if not isinstance(states, list) or any(not isinstance(c, dict) for c in states):
        return
    projected = []
    for c in states:
        if "$patch" in c:
            return
        observed = patch_fields(
            c,
            {
                "name": str,
                "containerID": str,
                "image": str,
                "imageID": str,
                "ready": bool,
                "started": bool,
                "restartCount": int,
            },
        )
        for field in ("state", "lastState"):
            if field not in c:
                continue
            value = c[field]
            if not isinstance(value, dict):
                return
            details = {}
            for mode in ("running", "waiting", "terminated"):
                if mode in value:
                    if not isinstance(value[mode], dict):
                        return
                    details[mode] = patch_fields(
                        value[mode],
                        {
                            "exitCode": int,
                            "signal": int,
                            "reason": str,
                            "message": str,
                            "containerID": str,
                            "startedAt": str,
                            "finishedAt": str,
                        },
                    )
            if len(details) > 1:
                return
            observed[field] = details
        projected.append(observed)
    return projected


def status_patch(obj, uids):
    # PatchPodStatus emits a UID precondition and a status delta. The kubelet
    # heap also contains whole Pod documents used to compute this delta.
    if not isinstance(obj, dict) or obj.keys() != {"metadata", "status"}:
        return
    meta, status = obj["metadata"], obj["status"]
    if not isinstance(meta, dict) or not isinstance(status, dict):
        return
    meta = {**meta, "uid": containerd.normalized_uid(meta.get("uid"))}
    if meta["uid"] not in uids:
        return
    result = patch_fields(
        status,
        dict.fromkeys(
            ("phase", "reason", "message", "podIP", "hostIP", "qosClass", "startTime"),
            str,
        ),
    )
    for key in ("podIPs", "hostIPs", "conditions"):
        if key not in status:
            continue
        items = status[key]
        if not isinstance(items, list) or any(
            not isinstance(c, dict) or "$patch" in c for c in items
        ):
            return
        if key != "conditions":
            result[key] = [
                {"ip": c["ip"]} for c in items if isinstance(c.get("ip"), str)
            ]
            continue
        result[key] = [
            patch_fields(
                c,
                {
                    "type": str,
                    "status": str,
                    "reason": str,
                    "message": str,
                    "lastTransitionTime": str,
                    "lastProbeTime": str,
                    "observedGeneration": int,
                },
            )
            for c in items
            if isinstance(c.get("type"), str)
            and c.get("status") in ("True", "False", "Unknown")
        ]
    for key in STATUS_LISTS:
        if key in status:
            result[key] = patch_states(status[key])
            if result[key] is None:
                return
    if result:
        return {
            "kind": "Pod",
            "metadata": patch_fields(
                meta,
                dict.fromkeys(("uid", "resourceVersion", "name", "namespace"), str),
            ),
            "status": result,
        }


def json_shape(value, schema):
    """Check the JSON fields consumed by Pod readers against the same wire schema."""
    if isinstance(schema, dict):
        if not isinstance(value, dict):
            return False
        for entry in schema.values():
            key, shape = (entry, str) if isinstance(entry, str) else entry
            if key is None:
                if not json_shape(value, shape):
                    return False
            elif key in value:
                member = value[key]
                if member is None and (
                    key == "securityContext"
                    or schema
                    in (
                        pod_proto.POD_SECURITY,
                        pod_proto.SECURITY,
                        pod_proto.CAPABILITIES,
                        pod_proto.SECCOMP_PROFILE,
                    )
                ):
                    continue
                if not json_shape(member, shape):
                    return False
        return True
    if isinstance(schema, list):
        return isinstance(value, list) and all(json_shape(v, schema[0]) for v in value)
    if schema in ("stringMap", "quantityMap"):
        shape = str if schema == "stringMap" else "Quantity"
        return isinstance(value, dict) and all(
            json_shape(v, shape) for v in value.values()
        )
    if schema in ("Time", "MicroTime"):
        return value is None or isinstance(value, str)
    if schema == "Quantity":
        return type(value) in (str, int, float)
    if schema in ("int32", "int64"):
        return type(value) is int
    return type(value) is schema


STORAGE_SCHEMAS = {
    "PersistentVolume": pod_proto.PERSISTENT_VOLUME,
    "PersistentVolumeClaim": pod_proto.CLAIM,
}


SERVICE_PORT = {
    "name": str,
    "protocol": str,
    "port": int,
    "nodePort": int,
    "targetPort": (int, str),
}
SERVICE_SPEC = {
    **dict.fromkeys(
        (
            "clusterIP",
            "type",
            "sessionAffinity",
            "loadBalancerIP",
            "externalName",
            "externalTrafficPolicy",
        ),
        str,
    ),
    "ports": [SERVICE_PORT],
    "selector": "stringMap",
    "clusterIPs": [str],
    "externalIPs": [str],
}
NETWORK_META = {
    **dict.fromkeys(("uid", "name", "namespace", "resourceVersion"), str),
    "labels": "stringMap",
    "ownerReferences": [dict.fromkeys(("kind", "uid", "name"), str)],
}
NETWORK_FIELDS = {
    "Service": {
        "spec": SERVICE_SPEC,
        "status": {
            "loadBalancer": {
                "ingress": [dict.fromkeys(("ip", "hostname", "ipMode"), str)]
            }
        },
    },
    "EndpointSlice": {
        "addressType": str,
        "ports": [{"name": str, "protocol": str, "port": int}],
        "endpoints": [
            {
                "addresses": [str],
                "conditions": {"ready": bool},
                "targetRef": dict.fromkeys(REF, str),
            }
        ],
    },
}


def network_projection(value, shape):
    if isinstance(shape, dict) and isinstance(value, dict):
        return {
            key: network_projection(value[key], field)
            for key, field in shape.items()
            if key in value and value[key] is not None
        }
    if isinstance(shape, list) and isinstance(value, list):
        return [network_projection(item, shape[0]) for item in value]
    if (
        shape == "stringMap"
        and isinstance(value, dict)
        and all(isinstance(v, str) for v in value.values())
    ):
        return value
    if type(value) in (shape if isinstance(shape, tuple) else (shape,)):
        return value
    raise ValueError("invalid network resource field")


def json_resource(obj, comm=None, uids=()):
    """Accept typed resources or a cgroup-anchored untyped kubelet Pod."""
    if not isinstance(obj, dict):
        return
    kind = obj.get("kind")
    if isinstance(obj.get("metadata"), dict):
        meta = obj["metadata"]
        obj = {
            **obj,
            "metadata": {**meta, "uid": containerd.normalized_uid(meta.get("uid"))},
        }
    if isinstance(kind, str) and kind in STORAGE_SCHEMAS:
        meta = obj.get("metadata")
        if (
            obj.get("apiVersion") != "v1"
            or not isinstance(meta, dict)
            or not containerd.valid(containerd.UID, meta.get("uid"))
            or not isinstance(meta.get("name"), str)
            or not meta["name"]
            or (
                not events.identity(meta)
                if kind == "PersistentVolumeClaim"
                else bool(meta.get("namespace"))
            )
            or not isinstance(obj.get("spec"), dict)
            or not json_shape(obj, STORAGE_SCHEMAS[kind])
        ):
            return
        return {
            key: obj[key]
            for key in ("kind", "apiVersion", "metadata", "spec", "status")
            if key in obj
        }
    if not events.identity(obj.get("metadata")):
        return
    kind, version = obj.get("kind"), obj.get("apiVersion")
    if kind == "Event" and version in ("v1", events.GROUP):
        return events.pod_event(obj)
    if isinstance(kind, str) and kind in NETWORK_FIELDS:
        expected = "v1" if kind == "Service" else "discovery.k8s.io/v1"
        required = ("spec",) if kind == "Service" else ("addressType", "endpoints")
        if version != expected or any(obj.get(key) is None for key in required):
            return
        try:
            return network_projection(
                obj,
                {
                    "kind": str,
                    "apiVersion": str,
                    "metadata": NETWORK_META,
                    **NETWORK_FIELDS[kind],
                },
            )
        except ValueError:
            return
    typed = kind == "Pod" and version == "v1"
    kubelet_pod = (
        comm == "kubelet"
        and obj.keys() == {"metadata", "spec", "status"}
        and obj["metadata"]["uid"] in uids
    )
    if not (typed or kubelet_pod) or not json_shape(obj, pod_proto.POD):
        return
    spec = obj.get("spec", {})
    if not declared_container_names(spec):
        return
    # Internal evidence fields (e.g. _historical) cannot be asserted by JSON.
    return {
        "kind": "Pod",
        "apiVersion": "v1",
        "metadata": obj["metadata"],
        "spec": spec,
        "status": obj.get("status", {}),
    }


# Include each standard leading key of the two Event APIs and Pod. JSON member
# order and whitespace differ between Go serializers and human-readable buffers.
JSON_START = (
    rb'\{[ \t\r\n]*"(?:apiVersion|kind|metadata|spec|status|involvedObject|regarding|'
    rb"addressType|endpoints|ports|reason|message|note|type|eventTime|series|action|count|related|source|"
    rb"firstTimestamp|lastTimestamp|reportingComponent|reportingController|"
    rb'reportingInstance|deprecated(?:Count|Source|FirstTimestamp|LastTimestamp))"[ \t\r\n]*:'
)


class DescribeScanner(scanners.RegExScanner):
    """Scan serialized JSON and protobuf markers in the same pass over each VMA."""

    def __init__(self, marks):
        pattern = b"|".join(re.escape(mark) for mark in marks)
        self.marks = marks
        super().__init__(pattern + b"|" + JSON_START)

    def __call__(self, data, data_offset):
        for match in self.regex.finditer(data):
            pos = match.start()
            if pos < self.chunk_size:
                mark = match.group()
                yield pos + data_offset, mark if mark in self.marks else None


def resident_document(layer, pos, lo, end):
    # A JSON member value or list entry can be a Pod template or embedded copy.
    # Only attribute a complete standalone object, with its own opening brace.
    if pos > lo:
        before = layer.read(max(lo, pos - 128), min(128, pos - lo), pad=True).rstrip(
            b" \t\r\n"
        )
        if not before or before.endswith((b":", b"[", b",", b'"', b"\\")):
            return
    # Most heap objects fit in a page. Bound larger reads by the VMA and LIMIT.
    try:
        return read_json(layer, pos, min(end, pos + 4096), strict=True)
    except json.JSONDecodeError:
        if pos + 4096 < end:
            return read_json(layer, pos, end, strict=True)


def memory_records(
    context,
    layer,
    sections,
    comm,
    uids,
    kinds=KINDS,
    *,
    sandbox_network=False,
    pod_dns=False,
    pod_security=False,
):
    from volatility3.plugins.linux.volatility_k8s.records import sandbox

    if comm == "containerd":
        marks = {containerd.CRI_MARK: "cri"}
    else:
        marks = {mark: kind for mark, kind in MARKERS.items() if kind in kinds}
    if sandbox_network and comm in ("containerd", "crio"):
        marks.update(dict.fromkeys(sandbox.STATUS_MARKERS, "sandbox_status"))
    describe = comm != "containerd" and bool(set(kinds).intersection(MARKERS.values()))
    if not marks:
        return
    scanner = (
        DescribeScanner(marks) if describe else scanners.MultiStringScanner(list(marks))
    )
    for lo, length in sections:
        end = lo + length
        for pos, mark in layer.scan(context, scanner, sections=[(lo, length)]):
            try:
                if mark is None:
                    raw = resident_document(layer, pos, lo, end)
                    obj = json_resource(raw, comm, uids)
                    if obj and obj["kind"] in kinds:
                        yield "json", obj, pos
                    elif raw and comm == "kubelet" and "Pod" in kinds:
                        patch = status_patch(raw, uids)
                        if patch:
                            yield "patch", patch, pos
                    continue
                kind = marks[mark]
                if kind == "cri":
                    raw = read_json(layer, pos, end, strict=True)
                    ident = containerd.cri(raw)
                    if ident and ident[0] in uids:
                        yield "cri", ident, pos
                        if ident[1] != ident[2] and (
                            image := containerd.cri_image(raw)
                        ):
                            yield "cri_image", (ident[0], ident[1], *image), pos
                        if sandbox_network and ident[1] == ident[2]:
                            yield (
                                "sandbox_network",
                                (ident[0], ident[2], sandbox.containerd_metadata(raw)),
                                pos,
                            )
                elif kind == "sandbox_status":
                    fact = sandbox.cri_status(
                        read_json(layer, pos, end, strict=True),
                        "CRI-O" if comm == "crio" else "containerd",
                    )
                    if fact and fact[0] in uids:
                        yield "sandbox_network", fact, pos
                else:
                    length_at = pos + len(mark)
                    n, start = varint(
                        layer.read(length_at, min(10, end - length_at)), 0
                    )
                    start += length_at
                    if (
                        0 < n <= LIMIT
                        and start + n + 4 <= end
                        and layer.read(start + n, 4) == TRAILER
                    ):
                        obj = parse(
                            kind,
                            layer.read(start, n),
                            events.GROUP if mark == EVENTS_V1_MARKER else None,
                        )
                        if obj:
                            yield "object", obj, pos
            except ERRORS:
                continue
