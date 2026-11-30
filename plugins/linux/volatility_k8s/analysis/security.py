"""Compare configured and observed security values for each workload execution."""

import json
from collections import defaultdict

from volatility3.framework.constants import linux as linux_constants
from volatility3.plugins.linux.volatility_k8s.analysis import workloads
from volatility3.plugins.linux.volatility_k8s.kernel import credentials
from volatility3.plugins.linux.volatility_k8s.output import cell, printable, text_table

ITEM = "process_security_context"
UNKNOWN = "UNKNOWN"
GROUPS = (
    ("containers", "containerStatuses"),
    ("initContainers", "initContainerStatuses"),
    ("ephemeralContainers", "ephemeralContainerStatuses"),
)
INHERITED = ("runAsUser", "runAsGroup", "seccompProfile")
KUBERNETES_FIELDS = {
    "runAsUser": "kubernetes_run_as_user",
    "runAsGroup": "kubernetes_run_as_group",
    "allowPrivilegeEscalation": "kubernetes_allow_privilege_escalation",
    "capabilitiesAdd": "kubernetes_capabilities_add",
    "capabilitiesDrop": "kubernetes_capabilities_drop",
    "seccompProfile": "kubernetes_seccomp_profile",
}
CAPS = (
    ("Effective", "cap_effective", "CapEff"),
    ("Permitted", "cap_permitted", "CapPrm"),
    ("Bounding", "cap_bset", "CapBnd"),
    ("Inheritable", "cap_inheritable", "CapInh"),
    ("Ambient", "cap_ambient", "CapAmb"),
)
DETAILS = (
    ("UID / EUID", ("uid", "euid")),
    ("GID / EGID", ("gid", "egid")),
    ("Saved UID / FSUID", ("suid", "fsuid")),
    ("Saved GID / FSGID", ("sgid", "fsgid")),
    ("Namespace UID / EUID", ("namespace_uid", "namespace_euid")),
    ("Namespace GID / EGID", ("namespace_gid", "namespace_egid")),
    ("Namespace saved UID / FSUID", ("namespace_suid", "namespace_fsuid")),
    ("Namespace saved GID / FSGID", ("namespace_sgid", "namespace_fsgid")),
    ("User Namespace Inode", ("user_namespace_inum",)),
    *((f"Cap {label}", (key,)) for label, key, _ in CAPS),
    ("Seccomp Mode", ("seccomp_mode",)),
    ("Seccomp Filter", ("seccomp_filter",)),
    ("No New Privs", ("no_new_privs",)),
    ("AppArmor Profile", ("apparmor_profile",)),
    ("SELinux Context", ("selinux_context",)),
)
LABEL_WIDTH = max(len(label) for label, _ in DETAILS)


def agreed_fields(values):
    candidates = defaultdict(set)
    for source in values:
        for key, value in source.items():
            if value is not None:
                candidates[key].add(json.dumps(value, sort_keys=True))
    return {
        key: json.loads(next(iter(items)))
        for key, items in candidates.items()
        if len(items) == 1
    }


def security_context(spec, container, *, reflected=False):
    pod = spec.get("securityContext") or {}
    override = container.get("securityContext") or {}
    unreadable = override.get("_unreadable_fields", ()) if reflected else ()
    result = {
        key: override.get(key) if override.get(key) is not None else pod.get(key)
        for key in INHERITED
        if key not in unreadable
    }
    profile = result.get("seccompProfile")
    if profile is not None and (
        not isinstance(profile, dict) or not profile.get("type")
    ):
        del result["seccompProfile"]
    result["allowPrivilegeEscalation"] = override.get("allowPrivilegeEscalation")
    capabilities = override.get("capabilities") or {}
    result.update(
        capabilitiesAdd=capabilities.get("add"),
        capabilitiesDrop=capabilities.get("drop"),
    )
    return result


def pod_declarations(metadata, uid, container_ids):
    """Bind a PodSpec entry through the current full ID in the matching status list."""
    objects = [
        obj
        for obj in metadata.observations.get(uid) or [metadata.pods.get(uid, {})]
        if not obj.get("_historical") and obj.get("metadata", {}).get("uid") == uid
    ]
    matches = defaultdict(list)
    for obj in objects:
        status = obj.get("status") or {}
        for group, status_key in GROUPS:
            for entry in status.get(status_key, ()):
                cid = workloads.full_cid(entry.get("containerID"))
                if cid in container_ids and entry.get("name"):
                    state = entry.get("state") or {}
                    if len(state) == 1:
                        mode, value = next(iter(state.items()))
                        if mode in ("running", "waiting", "terminated") and isinstance(
                            value, dict
                        ):
                            matches[cid].append((obj, (group, entry["name"], mode)))

    declarations = {}
    for cid, observations in matches.items():
        states = {state for _, state in workloads.latest_matches(observations)}
        if len(states) != 1:
            continue
        group, name, mode = next(iter(states))
        if mode != "running":
            continue
        specs = []
        for obj in objects:
            reflected = "spec" not in obj and "_inspection_spec" in obj
            spec = obj.get("_inspection_spec" if reflected else "spec") or {}
            containers = [c for c in spec.get(group, ()) if c.get("name") == name]
            if len(containers) == 1:
                values = security_context(spec, containers[0], reflected=reflected)
                specs.append((obj, values))
        declarations[cid] = (
            name,
            agreed_fields(values for _, values in workloads.latest_matches(specs)),
        )
    return declarations


def snapshots(modules, index, metadata, selector):
    """Read each task once and attach the declarations for its exact execution."""
    sandbox_ids = defaultdict(set)
    for (uid, _), (ident, _, _) in metadata.attempts.items():
        sandbox_ids[uid].add(ident[2])
    for records, inventory, (name, namespace) in metadata.pod_identities(index):
        uid = inventory.pod_uid
        if not records or (selector is not None and selector != uid):
            continue
        sandboxes = sandbox_ids[uid]
        container_ids = {
            record.owner.cid for record in records if record.owner.status == "workload"
        } - sandboxes
        declared = pod_declarations(metadata, uid, container_ids)
        entries = []
        for record in sorted(
            records,
            key=lambda r: (
                r.pid if isinstance(r.pid, int) else float("inf"),
                r.task.vol.offset,
            ),
        ):
            cid = record.owner.cid if record.owner.status == "workload" else None
            if cid in sandboxes:
                continue
            oci, _ = (
                metadata.declarations.get((uid, cid), ({}, None)) if cid else ({}, None)
            )
            container_name, kubernetes = declared.get(cid, (None, {}))
            entries.append(
                (
                    record,
                    cid,
                    container_name,
                    kubernetes,
                    oci,
                    list(credentials.rows(record, modules)),
                )
            )
        if entries:
            yield uid, name, namespace, entries


def rows(modules, index, metadata, selector):
    for uid, _, _, entries in snapshots(modules, index, metadata, selector):
        for record, _, _, declared, oci, observed in entries:
            yield from (r._replace(pod_uid=uid) for r in observed)
            for key, value in declared.items():
                if type(value) is not int:
                    value = printable(value)
                yield record.row(ITEM, KUBERNETES_FIELDS[key], value, "PodSpec", "")
            for key, value in oci.items():
                value = (
                    printable(bool(value)) if key == "oci_no_new_privileges" else value
                )
                yield record.row(ITEM, key, value, "OCI", "")

    if selector is None:
        for record in index.values():
            if record.owner.status != "workload" and not record.owner.pod_path:
                yield from credentials.rows(record, modules)


def display(field, value):
    if value is None:
        return UNKNOWN
    if field.startswith("cap_"):
        if not 0 <= value < 1 << 64:
            return UNKNOWN
        names = [
            "CAP_" + linux_constants.CAPABILITIES[i].upper()
            if i < len(linux_constants.CAPABILITIES)
            else f"UNKNOWN_CAP_BIT_{i}"
            for i in range(value.bit_length())
            if value & (1 << i)
        ]
        return f"{value:#x} ({', '.join(names)})" if names else "0"
    if field == "seccomp_mode":
        return {0: "DISABLED", 1: "STRICT", 2: "FILTER"}.get(value, UNKNOWN)
    return printable(value)


def value_text(value):
    return UNKNOWN if value is None else printable(value)


def kernel_text(values, keys):
    return " / ".join(display(key, values.get(key)) for key in keys)


def comparisons(declared, oci, observed):
    for field, spec, start, ids in (
        ("UID / EUID", "runAsUser", "oci_uid", ("uid", "euid")),
        ("GID / EGID", "runAsGroup", "oci_gid", ("gid", "egid")),
    ):
        host = kernel_text(observed, ids)
        namespace = kernel_text(observed, tuple("namespace_" + key for key in ids))
        yield (
            field,
            value_text(declared.get(spec)),
            value_text(oci.get(start)),
            f"host {host}, namespace {namespace}",
        )
    start = oci.get("oci_no_new_privileges")
    yield (
        "AllowPrivilegeEscalation / NoNewPrivs",
        value_text(declared.get("allowPrivilegeEscalation")),
        value_text(None if start is None else bool(start)),
        kernel_text(observed, ("no_new_privs",)),
    )
    add, drop = (
        value_text(declared.get("capabilities" + key)) for key in ("Add", "Drop")
    )
    for label, key, short in CAPS:
        yield (
            f"Cap {label}",
            f"add={add} drop={drop}" if key == "cap_effective" else UNKNOWN,
            value_text(oci.get("oci_capabilities_" + label.lower())),
            f"{short}={kernel_text(observed, (key,))}",
        )
    yield (
        "Seccomp",
        value_text(declared.get("seccompProfile")),
        value_text(oci.get("oci_seccomp_default_action")),
        kernel_text(observed, ("seccomp_mode", "seccomp_filter")),
    )


def reports(modules, index, metadata, selector):
    for uid, name, namespace, entries in snapshots(modules, index, metadata, selector):
        groups, details = defaultdict(lambda: defaultdict(list)), []
        for record, cid, container_name, declared, oci, observed_rows in entries:
            pid = cell(record.pid)
            comm = cell(workloads.comm_row(record).text_value)
            observed = {
                row.field: row.integer_value
                if isinstance(row.integer_value, int)
                else row.text_value
                for row in observed_rows
                if row.status == "observed"
            }
            container = (
                f"{cell(container_name)} ({cid})" if container_name else cell(cid)
            )
            details.extend(
                (
                    "",
                    f"PID: {pid} ({comm})",
                    f"  {'Container':{LABEL_WIDTH}} : {container}",
                )
            )
            for field, keys in DETAILS:
                details.append(
                    f"  {field:{LABEL_WIDTH}} : {kernel_text(observed, keys)}"
                )
            for field, kube, start, effective in comparisons(declared, oci, observed):
                group = (container, field, None if cid else record.task.vol.offset)
                groups[group][kube, start, effective].append(pid)
        lines = [
            f"POD: {cell(name.text_value)} ({cell(namespace.text_value)})",
            f"UID: {uid}",
            "",
        ]
        lines.extend(
            text_table(
                (
                    "CONTAINER",
                    "PID",
                    "FIELD",
                    "KUBERNETES DECLARED",
                    "OCI INITIAL",
                    "KERNEL OBSERVED",
                ),
                (
                    (container, ", ".join(pids), field, kube, oci, kernel)
                    for (container, field, _), variants in groups.items()
                    for (kube, oci, kernel), pids in variants.items()
                ),
            )
        )
        lines.extend(("", "[SECURITY DETAILS]", *details))
        yield "\n".join(lines)
