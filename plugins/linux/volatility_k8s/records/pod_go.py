"""Read selected core/v1 fields using the kubelet executable's reflected types."""

import ipaddress
import re
import struct
from datetime import datetime, timedelta

from volatility3.plugins.linux.volatility_k8s.records import kubernetes as k

from volatility3.plugins.linux.volatility_k8s.records import pod_proto as proto
from volatility3.plugins.linux.volatility_k8s.records.containerd import valid_image_ref

# The JSON/protobuf projection also names each reflected field, except embedded
# structs (flattened by Kubernetes) and fields with a different Go name.
METADATA = proto.METADATA
EMBEDDED = {
    id(proto.LOCAL_REF): "LocalObjectReference",
    id(proto.CONTAINER): "EphemeralContainerCommon",
    id(proto.VOLUME_SOURCE): "VolumeSource",
    id(proto.PV_SOURCE): "PersistentVolumeSource",
}
ALIASES = {"lastState": "LastTerminationState", "metadata": "ObjectMeta"}
PHASES = {"Pending", "Running", "Succeeded", "Failed", "Unknown"}
INHERITED_SECURITY_FIELDS = (
    "runAsUser",
    "runAsGroup",
    "seccompProfile",
    "seLinuxOptions",
    "appArmorProfile",
)
CONDITION_NAME = re.compile(r"[A-Za-z0-9](?:[-_.A-Za-z0-9]{0,61}[A-Za-z0-9])?")
DNS_LABEL = re.compile(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?")


def valid_condition_name(value):
    prefix, slash, name = value.rpartition("/")
    return bool(CONDITION_NAME.fullmatch(name)) and (
        not slash
        or (
            len(prefix) <= 253
            and all(DNS_LABEL.fullmatch(p) for p in prefix.split("."))
        )
    )


def valid_pod_ip(value):
    if not isinstance(value, str):
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return "%" not in value


def validate_status(status):
    # A well-formed Go string may still point to reused heap storage. Keep the
    # valid fields from a partially damaged candidate before merging evidence.
    for key in ("podIP", "hostIP"):
        if key in status and not valid_pod_ip(status[key]):
            del status[key]
        plural = key + "s"
        if status.get(plural):
            status[plural] = [
                ip
                for ip in status[plural]
                if isinstance(ip, dict) and valid_pod_ip(ip.get("ip"))
            ]
            if not status[plural]:
                del status[plural]
    if status.get("conditions"):
        status["conditions"] = [
            condition
            for condition in status["conditions"]
            if valid_condition_name(condition.get("type", ""))
            and condition.get("status") in ("True", "False", "Unknown")
        ]
        if not status["conditions"]:
            del status["conditions"]
    for key in k.STATUS_LISTS:
        for container in status.get(key, ()):
            validate_container(container)
            if "restartCount" in container:
                count = container["restartCount"]
                if type(count) is not int or not 0 <= count <= 1_000_000:
                    del container["restartCount"]
            for field in ("state", "lastState"):
                if field in container:
                    state = container[field]
                    if (
                        not isinstance(state, dict)
                        or len(state) > 1
                        or not state.keys() <= {"running", "waiting", "terminated"}
                        or any(
                            not isinstance(details, dict) for details in state.values()
                        )
                    ):
                        del container[field]
            image_id = container.get("imageID")
            # Image IDs can be runtime-specific, including opaque identifiers.
            if image_id and (
                image_id.startswith(("/", "\\"))
                or not image_id.isprintable()
                or any(char.isspace() for char in image_id)
            ):
                del container["imageID"]


def validate_container(container):
    if "image" in container and not valid_image_ref(container["image"]):
        del container["image"]


class Reader:
    """Cache immutable reflection descriptors across objects in one process layer."""

    def __init__(self, layer):
        self.layer = layer
        self.types = {}
        self.layouts = {}
        self.names = {}
        self.remaining = 10000

    def header(self, typ):
        if typ not in self.types:
            raw = self.layer.read(typ, 24)
            size = struct.unpack_from("<Q", raw)[0]
            if not 0 < size <= 1 << 16:
                raise ValueError("invalid reflected type size")
            self.types[typ] = (raw[23] & 31, size)
        return self.types[typ]

    def fields(self, typ):
        if typ not in self.layouts:
            self.layouts[typ] = k.go_fields(self.layer, typ)
        return self.layouts[typ]

    def record(self, typ, at, selected):
        kind, size = self.header(typ)
        if kind != 25:
            raise ValueError("expected reflected struct")
        if typ not in self.names:
            self.names[typ] = {name.lower(): f for name, f in self.fields(typ).items()}
        layout = self.names[typ]
        result = {}
        for entry in selected.values():
            key, form = (entry, str) if isinstance(entry, str) else entry
            field = EMBEDDED.get(id(form)) if key is None else ALIASES.get(key, key)
            if not field or field.lower() not in layout:
                continue
            child, offset = layout[field.lower()]
            inherited = selected is proto.SECURITY and key in INHERITED_SECURITY_FIELDS
            security = form is proto.SECURITY
            try:
                child_kind, child_size = self.header(child)
                if offset + child_size > size:
                    raise ValueError("reflected field exceeds struct size")
                address = at + offset
                value = self.value(child, address, form)
                if (
                    value is None
                    and (inherited or security)
                    and (
                        (child_kind, child_size) != (22, 8)
                        or k.qword(self.layer, address)
                    )
                ):
                    raise ValueError("unreadable reflected security field")
            except k.ERRORS:
                # A nil pointer permits the Pod default. A failed read does
                # not establish that the container omitted its override.
                if inherited:
                    result.setdefault("_unreadable_fields", []).append(key)
                elif security:
                    result[key] = {
                        "_unreadable_fields": list(INHERITED_SECURITY_FIELDS)
                    }
                continue
            if value is None or value == "":
                continue
            if key is None:
                result.update(value)
            else:
                result[key] = value
        return result

    def value(self, typ, at, form):
        self.remaining -= 1
        if self.remaining <= 0:
            raise ValueError("Go object read budget exceeded")
        kind, size = self.header(typ)
        if kind == 22 and size == 8:
            ptr = k.qword(self.layer, at)
            if ptr:
                # Kubernetes projections contain at most one pointer at each edge.
                target = k.qword(self.layer, typ + 48)
                if self.header(target)[0] != 22:
                    return self.value(target, ptr, form)
        elif form is str and kind == 24 and size == 16:
            return k.go_string(self.layer, at, k.LIMIT)
        elif (form == "int32" and (kind, size) == (5, 4)) or (
            form == "int64" and (kind, size) == (6, 8)
        ):
            return int.from_bytes(self.layer.read(at, size), "little", signed=True)
        elif form is bool and kind == 1 and size == 1:
            flag = self.layer.read(at, 1)[0]
            if flag in (0, 1):
                return bool(flag)
        elif isinstance(form, list) and kind == 23 and size == 24:
            ptr, length, cap = struct.unpack("<QQQ", self.layer.read(at, 24))
            # A nil capability list does not record an explicit empty list.
            if not 0 <= length <= cap <= 256 or (
                not ptr
                and (
                    cap
                    or form is proto.CAPABILITY_NAMES
                    or form is proto.SUPPLEMENTAL_GROUPS
                )
            ):
                return
            elem = k.qword(self.layer, typ + 48)
            stride = self.header(elem)[1]
            values = [
                self.value(elem, ptr + n * stride, form[0]) for n in range(length)
            ]
            if all(v is not None and v != {} for v in values):
                if form is proto.CAPABILITY_NAMES or form is proto.SUPPLEMENTAL_GROUPS:
                    return sorted(set(values))
                return values
        elif form in ("stringMap", "quantityMap") and kind == 21 and size == 8:
            return self.string_keyed_map(
                typ, at, str if form == "stringMap" else "Quantity"
            )
        elif isinstance(form, dict) and kind == 25:
            return self.record(typ, at, form)
        elif kind == 25 and form == "Time":
            return self.timestamp(typ, at)
        elif kind == 25 and form == "Quantity":
            return self.quantity(typ, at)

    def quantity(self, typ, at):
        # resource.Quantity.s is its cached canonical serialization.
        cached = self.record(typ, at, {1: "s"}).get("s", "")
        if re.fullmatch(
            r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+|[numkKMGTPE]i?)?", cached
        ):
            return cached

        # A deep copy can clear the cached string. Decode exact integer
        # BinarySI quantities only when the alternate inf.Dec is nil.
        fields = self.fields(typ)
        d_type, d_off = fields["d"]
        ptr_type, ptr_off = self.fields(d_type)["Dec"]
        if self.header(ptr_type) != (22, 8) or k.qword(
            self.layer, at + d_off + ptr_off
        ):
            return
        exact = self.record(
            typ,
            at,
            {1: "format", 2: ("i", {1: ("value", "int64"), 2: ("scale", "int32")})},
        )
        amount = exact.get("i", {})
        if (
            exact.get("format") == "BinarySI"
            and amount.get("scale") == 0
            and "value" in amount
        ):
            value = amount["value"]
            for power, suffix in reversed(
                tuple(enumerate(("", "Ki", "Mi", "Gi", "Ti", "Pi", "Ei")))
            ):
                unit = 1024**power
                if value and value % unit == 0:
                    return f"{value // unit}{suffix}"
            return "0"

    def timestamp(self, typ, at):
        # metav1.Time embeds time.Time. Go time/time.go stores either seconds
        # since year 1 in ext or a monotonic-tagged wall offset since 1885.
        inner, off = self.fields(typ)["Time"]
        layout = self.fields(inner)
        wall_type, wall_off = layout["wall"]
        ext_type, ext_off = layout["ext"]
        if self.header(wall_type) != (11, 8) or self.header(ext_type) != (6, 8):
            return
        wall = k.qword(self.layer, at + off + wall_off)
        ext = struct.unpack("<q", self.layer.read(at + off + ext_off, 8))[0]
        if wall & ((1 << 30) - 1) >= 1_000_000_000:
            return
        if wall >> 63:
            epoch = datetime(1885, 1, 1)
            seconds = (wall >> 30) & ((1 << 33) - 1)
        else:
            epoch = datetime(1, 1, 1)
            seconds = ext
            if wall >> 30 or (not wall and not ext):
                return
        try:
            return (epoch + timedelta(seconds=seconds)).isoformat() + "Z"
        except OverflowError:
            return

    def string_keyed_map(self, typ, at, form):
        # internal/abi.SwissMapType: match the reflected ctrl/slots, slot
        # element and offsets before interpreting the runtime map header.
        obj = k.qword(self.layer, at)
        key, elem, group = struct.unpack("<QQQ", self.layer.read(typ + 48, 24))
        stride_group, stride, elem_off = struct.unpack(
            "<QQQ", self.layer.read(typ + 80, 24)
        )
        if self.header(key) != (24, 16) or self.header(group) != (25, stride_group):
            return
        layout = self.fields(group)
        ctrl_type, ctrl_off = layout["ctrl"]
        slots, slot_off = layout["slots"]
        slot = k.qword(self.layer, slots + 48)
        if (
            self.header(ctrl_type) != (11, 8)
            or ctrl_off != 0
            or slot_off != 8
            or (form is str and self.header(elem) != (24, 16))
            or self.header(slots) != (17, 8 * stride)
            or k.qword(self.layer, slots + 64) != 8
            or self.header(slot) != (25, stride)
            or self.fields(slot) != {"key": (key, 0), "elem": (elem, elem_off)}
            or elem_off + self.header(elem)[1] > stride
            or slot_off + 8 * stride > stride_group
        ):
            return
        if not obj:
            return {}
        used, _, ptr, directory, depth, shift, writing = struct.unpack(
            "<QQQQBBB", self.layer.read(obj, 35)
        )
        if used > 4096 or writing or (not ptr and (used or directory)):
            return
        result = {}
        for entries, start, count in self.map_tables(
            ptr, directory, depth, shift, used
        ):
            before = len(result)
            for n in range(count):
                base = start + n * stride_group
                for i, ctrl in enumerate(self.layer.read(base + ctrl_off, 8)):
                    if ctrl == 0x80 or (directory and ctrl == 0xFE):
                        continue
                    if ctrl & 0x80:
                        return
                    entry = base + slot_off + i * stride
                    name = k.go_string(self.layer, entry, 1024)
                    value = self.value(elem, entry + elem_off, form)
                    if not name or name in result or value is None:
                        return
                    result[name] = value
            if len(result) - before != entries:
                return
        return result if len(result) == used else None

    def map_tables(self, ptr, directory, depth, shift, used):
        # internal/runtime/maps.Map: small maps store one group directly.
        # Larger maps have an extendible hash directory. Validate each table's
        # self index, alias range, power-of-two capacity and group count.
        if not directory:
            if used > 8 or depth:
                raise ValueError("invalid small Swiss map")
            if ptr:
                yield used, ptr, 1
            return
        if depth > 8 or directory != 1 << depth or shift != 64 - depth:
            raise ValueError("invalid Swiss map directory")
        tables = struct.unpack(f"<{directory}Q", self.layer.read(ptr, 8 * directory))
        i = total_slots = 0
        while i < directory:
            used, cap, growth, local, index, groups, mask = struct.unpack(
                "<HHHBxqQQ", self.layer.read(tables[i], 32)
            )
            if (
                not groups
                or index != i
                or local > depth
                or not 8 <= cap <= 1024
                or cap & (cap - 1)
                or (mask + 1) * 8 != cap
                or used + growth > cap
            ):
                raise ValueError("invalid Swiss map table")
            aliases = 1 << (depth - local)
            if i % aliases or tables[i : i + aliases] != (tables[i],) * aliases:
                raise ValueError("invalid Swiss map table aliases")
            total_slots += cap
            if total_slots > 8192:
                raise ValueError("oversized Swiss map")
            yield used, groups, mask + 1
            i += aliases

    def pod(self, base, layout, identity):
        self.remaining = 10000
        parts = {}
        for field, selected in (
            ("Spec", proto.SPEC),
            ("Status", proto.STATUS),
            ("ObjectMeta", METADATA),
        ):
            try:
                typ, offset = layout[field]
                parts[field] = self.record(typ, base + offset, selected)
            except k.ERRORS:
                parts[field] = {}
        spec, status = parts["Spec"], parts["Status"]
        for group in ("containers", "initContainers", "ephemeralContainers"):
            for container in spec.get(group, ()):
                validate_container(container)
        validate_status(status)
        # A UID can also occur in a detached ObjectMeta. Require additional
        # evidence from an adjacent PodSpec or PodStatus at the reflected offsets.
        names = k.declared_container_names(spec) if spec.get("containers") else None
        if status.get("phase") not in PHASES:
            status.pop("phase", None)
            if not names:
                return
        obj = {
            "kind": "Pod",
            "metadata": {**parts["ObjectMeta"], **identity},
            "status": status,
        }
        if spec:
            obj["_inspection_spec"] = spec
        if names is not None:
            obj["_declared_containers"] = names
        return obj


def valid_storage(kind, spec, status):
    modes = spec.get("accessModes")
    if not modes or not set(modes) <= {
        "ReadWriteOnce",
        "ReadOnlyMany",
        "ReadWriteMany",
        "ReadWriteOncePod",
    }:
        return False
    phase = status.get("phase")
    if kind == "PersistentVolumeClaim":
        return phase in ("Pending", "Bound", "Lost")
    return phase in (
        "Pending",
        "Available",
        "Bound",
        "Released",
        "Failed",
    ) and k.events.identity(spec.get("claimRef"))


def storage_objects(context, layer, exe, heap, resources):
    """Follow Pod claim names, then claim targets, to reflected full API objects."""
    targets = {
        (
            o["metadata"].get("namespace"),
            (v.get("persistentVolumeClaim") or {}).get("claimName"),
        )
        for o in resources
        if o["kind"] == "Pod" and not o.get("_historical")
        for v in (o.get("spec", o.get("_inspection_spec", {})).get("volumes") or ())
    }
    targets = {(ns, name) for ns, name in targets if ns and name}
    if not targets:
        return
    layouts = {}
    for _, top, meta, spec in k.resource_layouts(context, layer, exe):
        if {"AccessModes", "VolumeName", "Resources"} <= spec.keys():
            kind = "PersistentVolumeClaim"
        elif {
            "PersistentVolumeSource",
            "ClaimRef",
            "Capacity",
            "AccessModes",
        } <= spec.keys():
            kind = "PersistentVolume"
        else:
            continue
        layouts.setdefault(kind, []).append((top, meta))
    claims = [
        o
        for o in resources
        if o["kind"] == "PersistentVolumeClaim" and not o.get("_historical")
    ]
    reader = Reader(layer)
    for kind in ("PersistentVolumeClaim", "PersistentVolume"):
        if kind == "PersistentVolume":
            targets = {
                ("", o["spec"]["volumeName"])
                for o in claims
                if (o["metadata"].get("namespace"), o["metadata"]["name"]) in targets
                and o.get("spec", {}).get("volumeName")
            }
        if not targets or kind not in layouts:
            continue
        names = {name.encode() for _, name in targets}
        refs = {}
        for pos, raw in k.scan(context, layer, names, heap):
            refs[struct.pack("<QQ", pos, len(raw))] = raw.decode()
            if len(refs) >= 65536:
                break
        schema = k.STORAGE_SCHEMAS[kind]
        for pos, ref in k.scan(context, layer, refs, heap):
            if pos % 8:
                continue
            for top, meta in layouts[kind]:
                try:
                    at = pos - meta["Name"][1]
                    identity = {
                        key: k.go_string(layer, at + meta[field][1], 256)
                        for field, key in (
                            ("Name", "name"),
                            ("Namespace", "namespace"),
                            ("UID", "uid"),
                            ("ResourceVersion", "resourceVersion"),
                        )
                    }
                    if (
                        identity["name"] != refs[ref]
                        or (identity["namespace"], identity["name"]) not in targets
                        or not k.containerd.valid(k.containerd.UID, identity["uid"])
                        or not re.fullmatch(r"[0-9]{1,20}", identity["resourceVersion"])
                    ):
                        continue
                    identity["uid"] = k.containerd.normalized_uid(identity["uid"])
                    base = at - top["ObjectMeta"][1]
                    reader.remaining = 10000
                    obj = {"kind": kind, "metadata": identity}
                    for number, field in ((2, "Spec"), (3, "Status")):
                        typ, off = top[field]
                        obj[field.lower()] = reader.record(
                            typ, base + off, schema[number][1]
                        )
                    if not valid_storage(kind, obj["spec"], obj["status"]):
                        continue
                    if kind == "PersistentVolumeClaim":
                        claims.append(obj)
                    yield obj, base
                    break
                except k.ERRORS:
                    continue
