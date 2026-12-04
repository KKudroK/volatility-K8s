"""Build one UID-scoped kubectl-style report from independently sourced observations."""

from collections import defaultdict

from volatility3.plugins.linux.volatility_k8s.analysis import workloads
from volatility3.plugins.linux.volatility_k8s.output import printable
from volatility3.plugins.linux.volatility_k8s.records import containerd, kubernetes


MISSING = "NOT RECOVERED"
GROUPS = (
    ("Containers", "containers", "containerStatuses"),
    ("Init Containers", "initContainers", "initContainerStatuses"),
    ("Ephemeral Containers", "ephemeralContainers", "ephemeralContainerStatuses"),
)


def source(obj):
    parts = [obj["_source"], obj["_location"]]
    rv = obj.get("metadata", {}).get("resourceVersion")
    if rv:
        parts.append("observed revision " + str(rv))
    if obj.get("_historical"):
        parts.append("historical record")
    return ", ".join(parts)


def latest(objects):
    return [
        obj for obj, _ in workloads.latest_matches([(obj, None) for obj in objects])
    ]


def fields(entries, key):
    return [(data[key], ref) for data, ref in entries if key in data]


def named(entries, key, name_key="name"):
    groups = defaultdict(list)
    for items, ref in fields(entries, key):
        if isinstance(items, list):
            for item in items:
                if (
                    isinstance(item, dict)
                    and isinstance(item.get(name_key), str)
                    and item[name_key]
                ):
                    groups[item[name_key]].append((item, ref))
    return groups


def dict_items(value):
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    return []


class Report:
    def __init__(self):
        self.lines = []

    def heading(self, label, indent=0):
        if not indent and self.lines:
            self.lines.append("")
        self.lines.append(" " * indent + printable(label) + ":")

    def show(self, label, values=(), indent=0, formatter=printable):
        alternatives = {}
        for value, _ in values:
            if value is None or value == "":
                continue
            rendered = formatter(value)
            if rendered is not None:
                alternatives[rendered or "<none>"] = None
        prefix = " " * indent
        if label:
            prefix += (printable(label) + ": ").ljust(18)
        if not alternatives:
            self.lines.append(prefix + MISSING)
            return
        if len(alternatives) > 1:
            self.lines.append(prefix + "CONFLICTING VALUES")
            prefix = " " * (indent + 2)
        for value in alternatives:
            self.lines.append(prefix + value.replace("\n", "\n" + " " * (indent + 2)))

    def finish(self):
        return "\n".join(self.lines) + "\n"


def key_values(mapping):
    if isinstance(mapping, dict):
        return "\n".join(
            f"{printable(k)}={printable(v)}" for k, v in sorted(mapping.items())
        )


def mapping_field(report, label, observations):
    entries = [
        (mapping, ref) for mapping, ref in observations if isinstance(mapping, dict)
    ]
    keys = sorted({key for mapping, _ in entries for key in mapping})
    if not keys:
        report.show(label, entries, formatter=key_values)
        return
    for i, key in enumerate(keys):
        report.show(
            label if i == 0 else "",
            fields(entries, key),
            0 if i == 0 else 2,
            lambda value: f"{printable(key)}={printable(value)}",
        )


def ports(items, key):
    if items == []:
        return "<none>"
    return (
        ", ".join(
            f"{p[key]}/{printable(p.get('protocol') or MISSING)}"
            for p in dict_items(items)
            if type(p.get(key)) is int
        )
        or None
    )


def environment(container):
    lines = []
    for item in dict_items(container.get("env")):
        if item.get("name"):
            value = item.get("valueFrom") or item.get("value", MISSING)
            lines.append(f"{printable(item['name'])}={printable(value)}")
    for ref in dict_items(container.get("envFrom")):
        lines.append("envFrom " + printable(ref))
    return "\n".join(lines)


def mounts(items):
    lines = []
    for mount in dict_items(items):
        mode = {True: " (ro)", False: " (rw)"}.get(mount.get("readOnly"), "")
        subpath = mount.get("subPath") or mount.get("subPathExpr")
        suffix = f", subPath={printable(subpath)}" if subpath else ""
        lines.append(
            f"{printable(mount.get('mountPath') or MISSING)} from "
            f"{printable(mount.get('name') or MISSING)}{mode}{suffix}"
        )
    return "\n".join(lines) if isinstance(items, list) else None


def container_state(report, label, observations, live=()):
    modes, details = [], []
    for state, ref in observations:
        if not isinstance(state, dict):
            continue
        for mode in ("running", "waiting", "terminated"):
            if isinstance(state.get(mode), dict):
                modes.append((mode.capitalize(), ref))
                details.append((state[mode], ref))
    report.show(label, modes or [("Running", ref) for _, ref in live], 4)
    indent = 4 if label == "State" else 6
    for key, title in (
        ("startedAt", "Started"),
        ("finishedAt", "Finished"),
        ("containerID", "Previous Container ID"),
        ("exitCode", "Exit Code"),
        ("signal", "Signal"),
        ("reason", "Reason"),
        ("message", "Message"),
    ):
        if key == "containerID" and label == "State":
            continue
        values = fields(details, key)
        if values or (key == "startedAt" and label == "State"):
            report.show(title, values, indent)


def container_attempts(names, states, runtime, ended):
    """Keep distinct executions of one named container in separate report entries."""
    for name in names:
        states_by_id = defaultdict(list)
        for state, ref in states[name]:
            states_by_id[workloads.full_cid(state.get("containerID"))].append(
                (state, ref)
            )
        live = dict(runtime.get(name, ()))
        retired = dict(ended.get(name, ()))
        ids = dict.fromkeys([*states_by_id, *live, *retired]) or {None: None}
        for cid in ids:
            yield name, cid, states_by_id[cid], live.get(cid), retired.get(cid)


def containers(report, specs, statuses, runtime, images, ready, ended):
    groups = [
        (heading, named(specs, spec_key), named(statuses, status_key))
        for heading, spec_key, status_key in GROUPS
    ]
    declared_names = {
        name
        for _, specs_by_name, states in groups
        for name in (*specs_by_name, *states)
    }
    for (heading, declared, states), (_, _, status_key) in zip(groups, GROUPS):
        names = dict.fromkeys([*declared, *states])
        if heading == "Containers":
            names.update(
                (name, None)
                for name in sorted(runtime.keys() | ended.keys())
                if name not in declared_names
            )
        elif not names:
            continue
        report.heading(heading)
        if not names:
            report.show("", indent=2)
        for name, cid, st, live_ref, retired in container_attempts(
            names, states, runtime, ended
        ):
            report.heading(name, 2)
            decl = declared[name]
            live = [(cid, live_ref)] if live_ref else []
            ids = [
                (value, ref)
                for value, ref in fields(st, "containerID")
                if workloads.full_cid(value)
            ]
            if cid and (not ids or len({value for value, _ in ids}) > 1):
                ids = [(cid, live_ref or (retired[1] if retired else st[0][1]))]
            terminated = []
            if retired and not live:
                (_, _, code), ref = retired
                terminated = [({"terminated": {"exitCode": code}}, ref)]
            report.show("Container ID", ids, 4)
            image = images.get(cid, ())
            if not cid:
                image = [
                    (v, ref)
                    for v, ref in fields(decl, "image") or fields(st, "image")
                    if containerd.valid_image_ref(v)
                ]
            report.show("Image", image, 4)
            report.show("Image ID", fields(st, "imageID"), 4)
            for label, key in (("Port", "containerPort"), ("Host Port", "hostPort")):
                report.show(label, fields(decl, "ports"), 4, lambda v: ports(v, key))
            container_state(report, "State", fields(st, "state") or terminated, live)
            ready_values = (
                ready.get((status_key, name, cid), ()) if cid else fields(st, "ready")
            )
            report.show("Ready", ready_values, 4)
            report.show("Restart Count", fields(st, "restartCount"), 4)
            resources = [
                (r, ref) for r, ref in fields(decl, "resources") if isinstance(r, dict)
            ]
            for key, label in (("limits", "Limits"), ("requests", "Requests")):
                quantities = fields(resources, key)
                if quantities:
                    report.show(label, quantities, 4, key_values)
            previous = [(v, ref) for v, ref in fields(st, "lastState") if v]
            if previous:
                container_state(report, "Last State", previous)
            report.show(
                "Environment",
                [(v, ref) for v, ref in decl if "env" in v or "envFrom" in v],
                4,
                environment,
            )
            report.show("Mounts", fields(decl, "volumeMounts"), 4, mounts)


def projections(items):
    lines = []
    for projection in dict_items(items):
        for typ, details in projection.items():
            if not isinstance(details, dict):
                continue
            lines.append(typ[:1].upper() + typ[1:] + ":")
            for key, value in sorted(details.items()):
                if value is None or value == "":
                    continue
                label = (
                    "ConfigMapName"
                    if (typ, key) == ("configMap", "name")
                    else key[:1].upper() + key[1:]
                )
                lines.append("  " + (label + ": ").ljust(18) + printable(value))
    return "\n".join(lines)


def tolerations(items):
    lines = []
    for item in dict_items(items):
        parts = [
            f"{key}={printable(item[key])}"
            for key in ("key", "operator", "value", "effect", "tolerationSeconds")
            if item.get(key) is not None and item[key] != ""
        ]
        if parts:
            lines.append(" ".join(parts))
    return "\n".join(lines)


def volumes(report, specs):
    report.heading("Volumes")
    groups = named(specs, "volumes")
    if not groups:
        report.show("", indent=2)
    for name, observations in groups.items():
        report.heading(name, 2)
        kinds = defaultdict(list)
        for volume, ref in observations:
            for key, body in volume.items():
                if key != "name" and isinstance(body, dict):
                    kinds[key].append((body, ref))
        report.show(
            "Type",
            [
                (kind[:1].upper() + kind[1:], ref)
                for kind, entries in kinds.items()
                for _, ref in entries
            ],
            4,
        )
        for kind, entries in kinds.items():
            if len(kinds) > 1:
                report.heading(kind, 4)
            for key in dict.fromkeys(k for body, _ in entries for k in body):
                values = fields(entries, key)
                if (kind, key) == ("projected", "sources"):
                    report.show("", values, 4, projections)
                else:
                    label = {
                        ("configMap", "name"): "ConfigMapName",
                        ("hostPath", "type"): "HostPathType",
                    }.get((kind, key), key[:1].upper() + key[1:])
                    report.show(label, values, 4)


def events(report, objects, uid, namespace, name):
    report.heading("Events")
    by_id = defaultdict(list)
    for obj in objects:
        target = obj.get("involvedObject", {})
        if (
            target.get("kind") == "Pod"
            and target.get("uid") == uid
            and (
                not isinstance(namespace, str)
                or target.get("namespace", namespace) == namespace
            )
            and (not isinstance(name, str) or target.get("name", name) == name)
        ):
            by_id[obj["metadata"]["uid"]].append(obj)
    if not by_id:
        report.show("", indent=2)
    for event_uid, observations in sorted(by_id.items()):
        entries = [(obj, source(obj)) for obj in latest(observations)]
        report.heading(event_uid, 2)
        event_names = [(obj["metadata"].get("name"), ref) for obj, ref in entries]
        if any(name for name, _ in event_names):
            report.show("Name", event_names, 4)
        for key, label in (
            ("type", "Type"),
            ("reason", "Reason"),
            ("message", "Message"),
            ("eventTime", "Event Time"),
            ("firstTimestamp", "First Seen"),
            ("lastTimestamp", "Last Seen"),
            ("action", "Action"),
            ("reportingComponent", "Reporting Component"),
            ("reportingInstance", "Reporting Instance"),
            ("source", "Source"),
            ("count", "Count"),
            ("series", "Series"),
        ):
            values = fields(entries, key)
            if values:
                report.show(label, values, 4)


def describe(metadata, records, inventory, identity, objects):
    uid = inventory.pod_uid
    name, namespace = identity
    report = Report()
    for label, row in (("Name", name), ("Namespace", namespace), ("UID", inventory)):
        value = uid if label == "UID" else row.text_value
        if not isinstance(value, str) and row.status == "ambiguous":
            value = "CONFLICTING VALUES"
        report.show(
            label,
            [(value, row.source + ", " + str(row.location))]
            if isinstance(value, str)
            else [],
        )
    current = [obj for obj in objects if not obj.get("_historical")] or objects
    meta = [
        (obj["metadata"], source(obj))
        for obj in latest(
            [o for o in current if o["_source"] != "kubelet status patch"]
        )
    ]
    specs = [
        (obj.get("spec", obj.get("_inspection_spec", {})), source(obj))
        for obj in latest(
            [o for o in current if "spec" in o or "_inspection_spec" in o]
        )
    ]
    live_ids, uncertain_ids = workloads.live_container_ids(
        records, require_attribution=True
    )
    sandbox = {
        identity[2]
        for (u, _), (identity, _, _) in metadata.attempts.items()
        if u == uid
    }
    live_ids -= sandbox
    selected, selected_containers = workloads.report_statuses(current, live_ids)
    statuses = [(st, source(obj)) for obj, st in selected]
    container_observations = [(st, source(obj)) for obj, st in selected_containers]
    ready = defaultdict(list)
    for obj in current:
        for key in kubernetes.STATUS_LISTS:
            for c in obj.get("status", {}).get(key, ()):
                cid = workloads.full_cid(c.get("containerID"))
                if cid and type(c.get("ready")) is bool:
                    ready[key, c.get("name"), cid].append((obj, c["ready"]))
    ready = {
        slot: [(v, source(o)) for o, v in workloads.latest_matches(entries, ready=True)]
        for slot, entries in ready.items()
    }
    names_by_id = defaultdict(set)
    for st, _ in container_observations:
        for c in workloads.container_statuses(st):
            if c.get("name"):
                names_by_id[workloads.full_cid(c.get("containerID"))].add(c["name"])
    runtime = defaultdict(list)
    for cid in sorted(live_ids):
        witness = next(
            r for r in records if r.owner.status == "workload" and r.owner.cid == cid
        )
        attempt = metadata.attempts.get((uid, cid))
        ref = "task cgroup, " + witness.location
        names = names_by_id[cid].copy()
        if attempt and attempt[0][5]:
            names.add(attempt[0][5])
            ref += ", " + attempt[1] + ", " + attempt[2]
        runtime[next(iter(names)) if len(names) == 1 else cid].append((cid, ref))
    report.show("Priority", fields(specs, "priority"))
    report.show("Service Account", fields(specs, "serviceAccountName"))
    nodes, addresses = fields(specs, "nodeName"), fields(statuses, "hostIP")
    if len({n for n, _ in nodes if n}) == len({a for a, _ in addresses if a}) == 1:
        node = next(n for n, _ in nodes if n)
        address = next(a for a, _ in addresses if a)
        report.show(
            "Node",
            [
                (f"{printable(node)}/{printable(address)}", ref)
                for value, ref in nodes + addresses
                if value
            ],
        )
    else:
        report.show("Node", nodes)
        if addresses:
            report.show("Host IP", addresses)
    report.show("Start Time", fields(statuses, "startTime"))
    mapping_field(report, "Labels", fields(meta, "labels"))
    mapping_field(report, "Annotations", fields(meta, "annotations"))
    report.show("Status", fields(statuses, "phase"))
    report.show("IP", fields(statuses, "podIP"))
    report.heading("IPs")
    report.show(
        "IP",
        fields(statuses, "podIPs")
        or [([{"ip": v}], ref) for v, ref in fields(statuses, "podIP")],
        2,
        lambda ips: (
            "\n".join(printable(ip["ip"]) for ip in dict_items(ips) if ip.get("ip"))
            or None
        ),
    )
    report_ids = live_ids | {
        workloads.full_cid(c.get("containerID"))
        for st, _ in container_observations
        for c in workloads.container_statuses(st)
    }
    ended = defaultdict(list)
    for (pod_uid, cid), (ident, _, _) in metadata.attempts.items():
        if (
            pod_uid != uid
            or cid in sandbox
            or cid in live_ids
            or cid in uncertain_ids
            or not ident[5]
        ):
            continue
        status = metadata.statuses.get(cid)
        if status and status[0][0] == "terminated" and not runtime.get(ident[5]):
            ended[ident[5]].append((cid, status))
    images = {
        cid: metadata.image_observations(uid, cid, historical=cid not in live_ids)
        for cid in report_ids
        if cid
    }
    containers(report, specs, container_observations, runtime, images, ready, ended)
    report.heading("Conditions")
    conditions = named(statuses, "conditions", "type")
    if not conditions:
        report.show("", indent=2)
    for typ, values in conditions.items():
        if typ == "Ready":
            values = [
                (c, source(obj))
                for obj, c in workloads.latest_matches(
                    [
                        (obj, c)
                        for obj, st in selected
                        for c in st.get("conditions", ())
                        if c.get("type") == "Ready"
                    ],
                    ready=True,
                )
            ]
        report.show(typ, fields(values, "status"), 2)
        for key in ("reason", "message", "lastTransitionTime", "lastProbeTime"):
            details = fields(values, key)
            if any(v for v, _ in details):
                report.show(key[:1].upper() + key[1:], details, 4)
    volumes(report, specs)
    report.lines.append("")
    report.show("QoS Class", fields(statuses, "qosClass"))
    mapping_field(report, "Node-Selectors", fields(specs, "nodeSelector"))
    report.show("Tolerations", fields(specs, "tolerations"), formatter=tolerations)
    events(report, metadata.events, uid, namespace.text_value, name.text_value)
    report.heading("Status Details")
    labels = {
        "observed_resource_version": "Observed Revision",
        "ready_at_revision": "Recorded Ready",
        "observed_ready_condition": "Observed Ready",
        "kubelet_ready": "Kubelet Ready",
        "api_freshness": "API Freshness",
    }
    observations_by_location = {
        (obj["_source"], obj["_location"]): source(obj) for obj in objects
    }
    for row in workloads.status_rows(uid, live_ids, objects):
        if row.field not in labels:
            continue
        values = []
        if row.status == "observed" or row.status == "ambiguous":
            value = (
                "CONFLICTING VALUES" if row.status == "ambiguous" else row.text_value
            )
            ref = observations_by_location.get(
                (row.source, row.location), row.source + ", " + str(row.location)
            )
            values = [(value, ref)]
        report.show(labels[row.field], values, 2)
    return report.finish()


def reports(metadata, index, selector):
    references = metadata.event_references()
    for records, inventory, identity in metadata.pod_identities(
        index, references=references
    ):
        uid = inventory.pod_uid
        if (
            selector is not None
            and selector != uid
            and (
                containerd.valid(containerd.UID, selector)
                or selector != identity[0].text_value
            )
        ):
            continue
        objects = list(metadata.observations.get(uid, ()))
        if uid in metadata.pods and metadata.pods[uid] not in objects:
            objects.append(metadata.pods[uid])
        yield describe(metadata, records, inventory, identity, objects)
