"""Report Pod volume declarations and the host paths visible from each container."""

import re
from collections import defaultdict

from volatility3.plugins.linux.volatility_k8s import output
from volatility3.plugins.linux.volatility_k8s.kernel import mounts as kernel_mounts
from volatility3.plugins.linux.volatility_k8s.records import containerd
from volatility3.plugins.linux.volatility_k8s.analysis import (
    inspection,
    storage,
    workloads,
)

MISSING = "NOT RECOVERED"
# Kubelet's on-disk plugin names. Match the observed suffix, independent of
# kubelet's configured root directory or the Kubernetes distribution.
PLUGINS = {
    "emptyDir": "empty-dir",
    "configMap": "configmap",
    "secret": "secret",
    "projected": "projected",
    "downwardAPI": "downward-api",
    "nfs": "nfs",
    "csi": "csi",
}
KUBELET_VOLUME_KINDS = {v: k for k, v in PLUGINS.items() if k != "csi"}


def source_of(volume):
    kinds = [(k, v) for k, v in volume.items() if k != "name" and isinstance(v, dict)]
    return storage.unique(kinds) or (None, {})


def describe_source(kind, src, namespace):
    if kind == "nfs":
        return f"{src.get('server') or MISSING}:{src.get('path') or MISSING}"
    if kind == "ephemeral" and "volumeClaimTemplate" in src:
        template = src.get("volumeClaimTemplate") or {}
        return "volumeClaimTemplate" + (
            f" {output.printable(template)}" if template else ""
        )
    if kind == "persistentVolumeClaim":
        return (
            f"{namespace}/{src['claimName']}"
            if src.get("claimName") and namespace
            else None
        )
    if kind == "emptyDir":
        medium = src.get("medium")
        return "Memory (tmpfs)" if medium == "Memory" else medium or "Default medium"
    if kind == "projected":
        parts = []
        for projection in inspection.dict_items(src.get("sources")):
            for key, detail in projection.items():
                if isinstance(detail, dict):
                    value = detail.get("name") or detail.get("path")
                    parts.append(f"{key}/{value}" if value else key)
        return ", ".join(parts)
    key = {
        "configMap": "name",
        "secret": "secretName",
        "hostPath": "path",
        "csi": "driver",
    }.get(kind)
    return src.get(key) if key else output.printable(src) if src else None


def pod_declarations(metadata, uid):
    objects = metadata.observations.get(uid, ())
    fallback = metadata.pods.get(uid)
    candidates = [
        o
        for o in (*objects, fallback)
        if o and not o.get("_historical") and ("spec" in o or "_inspection_spec" in o)
    ]
    latest = inspection.latest(candidates)
    # A wire/API spec preserves omitted defaults. Prefer it over a subset
    # projected from the Go object when both describe this revision.
    wire_spec = any(isinstance(o.get("spec"), dict) for o in latest)
    volumes, mounts = defaultdict(list), defaultdict(list)
    resolved_paths = defaultdict(set)
    for obj in latest:
        spec = obj.get("spec" if wire_spec else "_inspection_spec")
        if not isinstance(spec, dict):
            continue
        for vol in inspection.dict_items(spec.get("volumes")):
            if vol.get("name"):
                pvc = vol.get("persistentVolumeClaim")
                if wire_spec and isinstance(pvc, dict):
                    vol = {**vol, "persistentVolumeClaim": {"readOnly": False, **pvc}}
                volumes[vol["name"]].append(vol)
        for _, group, _ in inspection.GROUPS:
            for container in inspection.dict_items(spec.get(group)):
                for mp in inspection.dict_items(container.get("volumeMounts")):
                    if container.get("name") and mp.get("mountPath") and mp.get("name"):
                        normalized = dict(mp)
                        key = (container["name"], mp["mountPath"])
                        if mp.get("subPathExpr"):
                            resolved = storage.mount_subpath(mp, container, obj, spec)[
                                "sub_path"
                            ]
                            if resolved is not None:
                                resolved_paths[key].add(resolved)
                        if wire_spec:
                            normalized.setdefault("readOnly", False)
                            for field in ("subPath", "subPathExpr"):
                                normalized.setdefault(field, "")
                        mounts[key].append(normalized)

    def agreed(values):
        return values[0] if all(v == values[0] for v in values) else {}

    paths = {key: agreed(values) for key, values in mounts.items()}
    for key, mp in paths.items():
        if mp.get("subPathExpr"):
            mp["resolvedSubPath"] = storage.unique(resolved_paths[key])
    return {name: agreed(values) for name, values in volumes.items()}, paths


def verified_hosts(uid, name, kind, src, pv, mp, data):
    """Return observed aliases for the declared source and exact mounted subpath."""
    if kind == "persistentVolumeClaim":
        spec = pv.get("spec", {})
        kind = storage.unique(
            k for k in ("local", "hostPath", "csi") if isinstance(spec.get(k), dict)
        )
        src = spec.get(kind, {})
        name = pv.get("metadata", {}).get("name")
    aliases = data.get("host_aliases") or ()
    sub = {
        "sub_path": mp.get("resolvedSubPath")
        if mp.get("subPathExpr")
        else mp.get("subPath") or None,
        "sub_path_expr": mp.get("subPathExpr"),
    }
    if kind in ("local", "hostPath"):
        expected = storage.declared_source_path(
            {"declared_host_path": src.get("path"), **sub}
        )
        return storage.host_path_aliases(expected, aliases)
    if not name or kind not in PLUGINS:
        return []
    if (
        kind == "emptyDir"
        and src.get("medium") == "Memory"
        and data["fs_type"] != "tmpfs"
    ):
        return []
    if kind == "csi" and (
        not src.get("driver")
        or (src.get("fsType") and src["fsType"] != data["fs_type"])
    ):
        return []
    suffix = f"/pods/{uid}/volumes/kubernetes.io~{PLUGINS[kind]}/{name}"
    if kind == "csi":
        suffix += "/mount"
    suffix = storage.declared_source_path({"declared_host_path": suffix, **sub})
    return [a for a in aliases if suffix and a.endswith(suffix)]


def claim_resources(metadata, namespace, name):
    claim, pv = storage.bound_resources(namespace, name, metadata.pvcs, metadata.pvs)
    if pv:
        return claim, pv, True
    if claim and not (claim.get("spec") or {}).get("volumeName"):
        pv = storage.unique(
            v for v in metadata.pvs if storage.refers_to_claim(v, claim)
        )
    return claim or {}, pv or {}, False


def mounted_claim_resources(metadata, namespace, name, uid, vol, src, observations):
    claim, pv, confirmed = claim_resources(metadata, namespace, name)
    readable = [(mp, data) for mp, data in observations if data.get("host_aliases")]
    if not readable:
        return claim, pv, confirmed

    def matches(candidate, mp, data):
        return verified_hosts(
            uid, vol, "persistentVolumeClaim", src, candidate, mp, data
        )

    if claim:
        spec = pv.get("spec", {})
        # CSI drivers need not expose a local host directory. A kubelet CSI
        # mount directory, when visible, does identify the mounted PV by name.
        comparable = any(
            (spec.get(k) or {}).get("path") for k in ("local", "hostPath")
        ) or (
            (spec.get("csi") or {}).get("driver")
            and any(
                f"/pods/{uid}/volumes/kubernetes.io~csi/" in alias
                for _, data in readable
                for alias in data["host_aliases"]
            )
        )
        if confirmed and comparable:
            confirmed = any(matches(pv, mp, data) for mp, data in readable)
        return claim, pv, confirmed
    # A recreated claim can leave both generations in memory. Require the
    # mounted backing path, the PVC target name, and the reverse immutable UID.
    candidates = []
    for candidate in metadata.pvcs:
        c, p = storage.bound_resources(namespace, name, [candidate], metadata.pvs)
        if p and all(matches(p, mp, data) for mp, data in readable):
            candidates.append((c, p, True))
    return storage.unique(candidates) or (claim, pv, confirmed)


def mounted_pv_name(uid, namespace, claim_name, observations):
    """Identify the PV directory at this Pod's observed PVC mount point."""
    csi = f"/pods/{uid}/volumes/kubernetes.io~csi/"
    local_suffix = f"_{namespace}_{claim_name}"
    names = set()
    for data in observations:
        for path in (*(data.get("host_aliases") or ()), data.get("mount_root")):
            if not isinstance(path, str):
                continue
            base, sep, leaf = path.rpartition("/")
            if leaf == "mount" and csi in base:
                _, _, name = base.rpartition(csi)
            elif (
                namespace
                and claim_name
                and leaf.endswith(local_suffix)
                and (
                    base.endswith("/local-path-provisioner")
                    or base == "/var/lib/rancher/k3s/storage"
                )
            ):
                name = leaf.removesuffix(local_suffix)
            else:
                continue
            if re.fullmatch("pvc-" + containerd.UID.pattern, name):
                names.add(name)
    return storage.unique(names)


def claim_details(namespace, name, claim, pv, confirmed, mounted_name=None):
    cs, status = claim.get("spec") or {}, claim.get("status") or {}
    ps, csi = pv.get("spec") or {}, (pv.get("spec") or {}).get("csi") or {}
    capacity = (ps.get("capacity") or {}).get("storage") or (
        status.get("capacity") or {}
    ).get("storage")
    modes = status.get("accessModes") or cs.get("accessModes") or ps.get("accessModes")
    phase = status.get("phase")
    pv_phase = (pv.get("status") or {}).get("phase")
    binding = phase if phase != "Bound" else None
    if pv and not confirmed:
        binding = "PV claimRef only"
    if confirmed:
        binding = "Bound"
        if any(v and v != "Bound" for v in (phase, pv_phase)):
            binding = "References match, phases disagree with Bound"
    fields = {
        "PVC Name": name,
        "PVC Namespace": namespace,
        "PV Name": pv.get("metadata", {}).get("name") or cs.get("volumeName"),
        "Binding Status": binding,
        "Storage Class": cs.get("storageClassName", ps.get("storageClassName")),
        "Capacity": capacity,
        "Access Mode": ", ".join(modes) if isinstance(modes, list) else None,
        "Volume Mode": cs.get("volumeMode") or ps.get("volumeMode"),
        "CSI Driver": csi.get("driver")
        or ("N/A" if any(k in ps for k in ("local", "hostPath", "nfs")) else None),
    }
    if phase and phase != binding:
        fields["PVC Phase"] = phase
    if pv_phase and pv_phase != binding:
        fields["PV Phase"] = pv_phase
    if cs.get("volumeName") and not pv:
        fields["PVC Target (declared)"] = cs["volumeName"]
    if mounted_name:
        fields["PV directory (mounted)"] = mounted_name
    if csi.get("volumeHandle"):
        fields["CSI Volume Handle"] = csi["volumeHandle"]
    for label, value in fields.items():
        text = MISSING if value is None else output.printable(value) or "<none>"
        yield f"{label:<15}: {text}"


def observed_mounts(metadata, uid, records, observed):
    containers = {r.owner.cid for r in records if r.owner.status == "workload"}
    names = workloads.container_labels(metadata, uid, containers)
    paths = defaultdict(list)
    for r in records:
        if r.owner.status != "workload":
            continue
        container = names.get(r.owner.cid, r.owner.cid)
        for _, data in observed.mounts.get(r.task.vol.offset, ()):
            values = paths[container, data["path"]]
            if data not in values:
                values.append(data)
    return paths


def kernel_sources(uid, mp, data):
    # A CSI directory can be named after the PV, not the Pod volume.
    marker = f"/pods/{uid}/volumes/kubernetes.io~"
    for alias in data.get("host_aliases") or ():
        _, sep, tail = alias.rpartition(marker)
        if not sep:
            continue
        plugin, _, leaf = tail.partition("/")
        name = leaf.partition("/")[0]
        if mp.get("name") and name != mp["name"]:
            continue
        kind = KUBELET_VOLUME_KINDS.get(plugin)
        if kind and alias in verified_hosts(uid, name, kind, {}, {}, mp, data):
            yield name, kind


def kernel_volumes(uid, observed, volumes, mounts):
    inferred = defaultdict(set)
    for key, values in observed.items():
        mp = mounts.get(key, {})
        name = mp.get("name")
        if key in mounts and (not name or source_of(volumes.get(name, {}))[0]):
            continue
        found = {source for data in values for source in kernel_sources(uid, mp, data)}
        if len(found) == 1:
            alias_name, kind = found.pop()
            mounts.setdefault(key, {"name": alias_name})
            inferred[alias_name].add(
                (kind, all(d["fs_type"] == "tmpfs" for d in values))
            )
    for name, observations in inferred.items():
        kinds = {k for k, _ in observations}
        if len(kinds) == 1 and not source_of(volumes.get(name, {}))[0]:
            kind = kinds.pop()
            src = (
                {"medium": "Memory"}
                if kind == "emptyDir" and all(mem for _, mem in observations)
                else {}
            )
            volumes[name] = {"name": name, kind: src}


def mapping_lines(branches, prefix=" "):
    for n, (label, children) in enumerate(branches.items(), 1):
        last = n == len(branches)
        yield prefix + ("└── " if last else "├── ") + label
        yield from mapping_lines(children, prefix + ("    " if last else "│   "))


def volume_chain(vol, kind, src, namespace, pv, confirmed):
    labels = [f"Volume: {output.cell(vol)}"]
    if kind == "persistentVolumeClaim":
        labels.append("PVC: " + output.cell(describe_source(kind, src, namespace)))
        if not pv:
            return [*labels, "PV: " + MISSING]
        prefix = "PV: " if confirmed else "PV (claimRef only): "
        labels.append(prefix + output.cell(pv["metadata"]["name"]))
        ps = pv.get("spec") or {}
        if ps.get("csi"):
            labels.append("CSI Volume: " + output.cell(ps["csi"].get("volumeHandle")))
        for backing in ("hostPath", "local", "nfs"):
            if ps.get(backing):
                path = output.cell(ps[backing].get("path"))
                if backing == "nfs":
                    path = output.cell(ps[backing].get("server")) + ":" + path
                labels.append(f"{backing}: {path}")
    return labels


def mount_access(mp, kind, src):
    if not mp:
        return MISSING
    if (
        mp.get("readOnly")
        or src.get("readOnly")
        or kind in ("secret", "configMap", "downwardAPI", "projected")
    ):
        return "RO (declared)"
    return "RW (declared)" if mp.get("readOnly") is False else MISSING


def reports(metadata, index, observed, pod):
    for records, inventory, (pod_name, ns) in metadata.pod_identities(index):
        uid = inventory.pod_uid
        if pod is not None and uid != pod:
            continue
        name = output.cell(pod_name.text_value)
        namespace = ns.text_value if isinstance(ns.text_value, str) else None
        volumes, mounts = pod_declarations(metadata, uid)
        visible = observed_mounts(metadata, uid, records, observed)
        kernel_volumes(uid, visible, volumes, mounts)
        inventory_rows, mount_rows, details = [], set(), []
        branches, volume_branches, claims, unverified = {}, {}, {}, {}
        for vol, decl in sorted(volumes.items()):
            kind, src = source_of(decl)
            inventory_rows.append(
                (
                    output.cell(vol),
                    "PVC" if kind == "persistentVolumeClaim" else output.cell(kind),
                    output.cell(describe_source(kind, src, namespace) or None),
                )
            )
            pv, confirmed = {}, False
            if kind == "persistentVolumeClaim":
                claim_name = src.get("claimName")
                observations = [
                    (spec, data)
                    for key, spec in mounts.items()
                    if spec.get("name") == vol
                    for data in visible.get(key, ())
                ]
                claim, pv, confirmed = mounted_claim_resources(
                    metadata, namespace, claim_name, uid, vol, src, observations
                )
                claims[vol] = pv, confirmed
                mounted_name = mounted_pv_name(
                    uid, namespace, claim_name, (data for _, data in observations)
                )
                details.extend(
                    (
                        *claim_details(
                            namespace, claim_name, claim, pv, confirmed, mounted_name
                        ),
                        "",
                    )
                )
            branch = branches
            for label in volume_chain(vol, kind, src, namespace, pv, confirmed):
                branch = branch.setdefault(label, {})
            volume_branches[vol] = branch

        for (container, path), mp in sorted(mounts.items()):
            vol = mp.get("name")
            kind, src = source_of(volumes.get(vol, {}))
            values = visible.get((container, path), ())
            row = (output.cell(container), output.cell(vol), output.cell(path))
            unresolved = (
                f" (unresolved subPathExpr: {output.cell(mp['subPathExpr'])})"
                if mp.get("subPathExpr") and not mp.get("resolvedSubPath")
                else ""
            )
            if not values:
                mount_rows.add((*row, mount_access(mp, kind, src) + unresolved))
            for data in values:
                access = "RO" if data["read_only"] else "RW"
                pv, confirmed = claims.get(vol, ({}, False))
                hosts = verified_hosts(uid, vol, kind, src, pv, mp, data)
                display = access
                if not hosts:
                    display += " (visible mount)"
                elif pv and not confirmed:
                    display += " (PV mount, binding unconfirmed)"
                mount_rows.add((*row, display + unresolved))
                container_mount = f"Container Mount: {row[0]} {row[2]} ({access})"
                if hosts:
                    branch = volume_branches[vol]
                    for host in hosts:
                        branch.setdefault("Host Mount: " + output.cell(host), {})[
                            container_mount
                        ] = {}
                else:
                    branch = unverified.setdefault(container_mount, {})
                    for host in data.get("host_aliases") or [None]:
                        branch["Host Mount: " + output.cell(host)] = {}
        for (container, path), values in visible.items():
            if (
                (container, path) in mounts
                or not path
                or path
                in ("/", "/proc", "/sys", "/dev", "/dev/pts", "/dev/mqueue", "/dev/shm")
            ):
                continue
            for data in values:
                if data["fs_type"] in kernel_mounts.VIRTUAL_FS or (
                    data["fs_type"] == "tmpfs" and path.startswith(("/proc/", "/sys/"))
                ):
                    continue
                access = "RO" if data["read_only"] else "RW"
                runtime = path in (
                    "/etc/hosts",
                    "/etc/hostname",
                    "/etc/resolv.conf",
                    "/dev/termination-log",
                )
                mount_rows.add(
                    (
                        output.cell(container),
                        "runtime/kubelet" if runtime else MISSING,
                        output.cell(path),
                        access if runtime else access + " (visible mount)",
                    )
                )
        for branch in volume_branches.values():
            if not branch:
                branch["Host Mount: " + MISSING] = {}
        if unverified:
            branches["Visible mounts with unverified volume source"] = unverified
        lines = [
            f"POD: {name} ({output.cell(namespace)})",
            f"Pod UID: {uid}",
            "",
            "[VOLUME INVENTORY]",
            *output.text_table(("VOLUME", "TYPE", "SOURCE"), inventory_rows),
            *([] if inventory_rows else [MISSING]),
            "",
            "[CONTAINER MOUNTS]",
            *output.text_table(
                ("CONTAINER", "VOLUME", "MOUNT POINT", "ACCESS"), sorted(mount_rows)
            ),
            *([] if mount_rows else [MISSING]),
            "",
            "[PERSISTENT STORAGE DETAILS]",
            *(details or ["No PVC identified", ""]),
            "[STORAGE MAPPING]",
            f"Pod: {name}",
            *(mapping_lines(branches) if branches else [MISSING]),
        ]
        yield "\n".join(lines)
