"""Compare configured and observed security values for each workload execution."""

import json
from collections import Counter, defaultdict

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
INHERITED = (
    "runAsUser",
    "runAsGroup",
    "seccompProfile",
    "seLinuxOptions",
    "appArmorProfile",
)
KUBERNETES_FIELDS = {
    "runAsUser": "kubernetes_run_as_user",
    "runAsGroup": "kubernetes_run_as_group",
    "allowPrivilegeEscalation": "kubernetes_allow_privilege_escalation",
    "capabilitiesAdd": "kubernetes_capabilities_add",
    "capabilitiesDrop": "kubernetes_capabilities_drop",
    "seccompProfile": "kubernetes_seccomp_profile",
    "privileged": "kubernetes_privileged",
    "readOnlyRootFilesystem": "kubernetes_read_only_root_filesystem",
    "fsGroup": "kubernetes_fs_group",
    "supplementalGroups": "kubernetes_supplemental_groups",
    "seLinuxOptions": "kubernetes_selinux_options",
    "appArmorProfile": "kubernetes_apparmor_profile",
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
                if key in ("capabilitiesAdd", "capabilitiesDrop", "supplementalGroups"):
                    value = sorted(set(value))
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
    for key in ("seccompProfile", "appArmorProfile"):
        profile = result.get(key)
        if profile is not None and (
            not isinstance(profile, dict) or not profile.get("type")
        ):
            del result[key]
    if not result.get("seLinuxOptions"):
        result.pop("seLinuxOptions", None)
    for key in ("allowPrivilegeEscalation", "privileged", "readOnlyRootFilesystem"):
        result[key] = override.get(key)
    for key in ("fsGroup", "supplementalGroups"):
        result[key] = pod.get(key)
    capabilities = override.get("capabilities") or {}
    result.update(
        capabilitiesAdd=capabilities.get("add"),
        capabilitiesDrop=capabilities.get("drop"),
    )
    return result


def matches_runtime_name(metadata, uid, cid, name):
    names = metadata.runtime_container_names.get((uid, cid))
    if names:
        return names == {name}
    attempt = metadata.attempts.get((uid, cid))
    return not attempt or attempt[0][5] in (None, "", name)


def container_status_observations(status):
    entries = [
        (group, entry, workloads.full_cid(entry.get("containerID")))
        for group, status_key in GROUPS
        for entry in status.get(status_key, ())
    ]
    names = Counter((group, entry.get("name")) for group, entry, _ in entries)
    ids = Counter(cid for _, _, cid in entries)
    for group, entry, cid in entries:
        name = entry.get("name")
        state = entry.get("state") or {}
        if (
            not name
            or names[group, name] != 1
            or (cid and ids[cid] != 1)
            or (not cid and entry.get("containerID") not in (None, ""))
            or len(state) > 1
        ):
            continue
        mode, value = next(iter(state.items()), (None, {}))
        if mode not in (None, "running", "waiting", "terminated") or not isinstance(
            value, dict
        ):
            continue
        last_state = entry.get("lastState") or {}
        previous = last_state.get("terminated")
        previous_id = (
            workloads.full_cid(previous.get("containerID"))
            if last_state.keys() == {"terminated"} and isinstance(previous, dict)
            else None
        )
        if (cid and mode) or previous_id:
            yield cid, (group, name, mode, previous_id)


def pod_declarations(metadata, uid, container_ids, *, sandbox_ids=()):
    """Find PodSpec values for current executions and identify retired container IDs."""
    objects = [
        obj
        for obj in metadata.observations.get(uid) or [metadata.pods.get(uid, {})]
        if not obj.get("_historical") and obj.get("metadata", {}).get("uid") == uid
    ]
    matches = defaultdict(list)
    replacements = defaultdict(set)
    for obj in objects:
        for cid, state in container_status_observations(obj.get("status") or {}):
            if cid in sandbox_ids:
                continue
            if cid:
                matches[cid].append((obj, state))
            group, name, mode, previous_id = state
            # Waiting records and partial status patches may have no current ID.
            if (
                previous_id in container_ids
                and (not cid or (previous_id == cid and mode != "running"))
                and matches_runtime_name(metadata, uid, previous_id, name)
            ):
                replacements[previous_id].add((group, name))

    latest = {cid: workloads.latest_matches(states) for cid, states in matches.items()}
    slots = defaultdict(list)
    current = {}
    for cid, observations in latest.items():
        identities = {state[:2] for _, state in observations}
        if len(identities) != 1:
            continue
        group, name = next(iter(identities))
        if not matches_runtime_name(metadata, uid, cid, name):
            continue
        previous_ids = {
            state[3]
            for _, state in matches[cid]
            if state[:2] == (group, name) and state[3] and state[3] != cid
        }
        if len(previous_ids) == 1:
            previous_id = next(iter(previous_ids))
            if previous_id in container_ids and matches_runtime_name(
                metadata, uid, previous_id, name
            ):
                replacements[previous_id].add((group, name))

        # A patch with only lastState can identify an attempt without stating its mode.
        mode_observations = workloads.latest_matches(
            [
                (obj, state)
                for obj, state in matches[cid]
                if state[:2] == (group, name) and state[2] is not None
            ]
        )
        modes = {state[2] for _, state in mode_observations}
        if len(modes) != 1:
            continue
        mode = next(iter(modes))
        revision = max(workloads.rank(obj) for obj, _ in mode_observations)
        current[cid] = group, name, mode, revision
        if revision >= 0:
            slots[group, name].append((revision, cid))

    retired = set()
    for cid, claimed_slots in replacements.items():
        observed_slots = {state[:2] for _, state in latest.get(cid, ())}
        if len(claimed_slots) == 1 and (
            not observed_slots or observed_slots == claimed_slots
        ):
            retired.add(cid)

    declarations = {}
    for cid in (current.keys() & container_ids) - retired:
        group, name, mode, revision = current[cid]
        if mode == "terminated":
            retired.add(cid)
        if mode != "running":
            continue
        # A ranked status for a different execution in this slot can supersede it.
        other_revision = max(
            (rev for rev, other_cid in slots[group, name] if other_cid != cid),
            default=-1,
        )
        if 0 <= revision <= other_revision:
            if revision < other_revision:
                retired.add(cid)
            continue
        field_observations = defaultdict(list)
        for obj, state in matches[cid]:
            if state[:3] != (group, name, mode):
                continue
            reflected = "spec" not in obj and "_inspection_spec" in obj
            spec = obj.get("_inspection_spec" if reflected else "spec") or {}
            containers = [c for c in spec.get(group, ()) if c.get("name") == name]
            if len(containers) == 1:
                values = security_context(spec, containers[0], reflected=reflected)
                for key in KUBERNETES_FIELDS:
                    value = values.get(key)
                    # A reflected projection may miss a field that a complete
                    # PodSpec for this exact running attempt still records.
                    if value is not None or not reflected:
                        field_observations[key].append((obj, value))
        agreed = {}
        for key, observations in field_observations.items():
            latest_values = workloads.latest_matches(observations)
            if all(value is not None for _, value in latest_values):
                agreed.update(agreed_fields({key: value} for _, value in latest_values))
        declarations[cid] = name, agreed
    return declarations, retired


def snapshots(modules, index, metadata, selector):
    """Read each task once and attach the declarations for its exact execution."""
    sandbox_ids = defaultdict(set)
    for (uid, _), (ident, _, _) in metadata.attempts.items():
        sandbox_ids[uid].add(ident[2])
    for uid, cid in metadata.runtime_sandbox_ids:
        sandbox_ids[uid].add(cid)
    for records, inventory, (name, namespace) in metadata.pod_identities(index):
        uid = inventory.pod_uid
        if not records or (selector is not None and selector != uid):
            continue
        sandboxes = sandbox_ids[uid]
        container_ids = {
            record.owner.cid for record in records if record.owner.status == "workload"
        } - sandboxes
        declared, retired = pod_declarations(
            metadata, uid, container_ids, sandbox_ids=sandboxes
        )
        entries = []
        for record in sorted(
            records,
            key=lambda r: (
                r.pid if isinstance(r.pid, int) else float("inf"),
                r.task.vol.offset,
            ),
        ):
            cid = record.owner.cid if record.owner.status == "workload" else None
            oci, _ = (
                metadata.declarations.get((uid, cid), ({}, None))
                if cid in container_ids and cid not in retired
                else ({}, None)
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


def declared_details(declared, oci, observed):
    for label, field, runtime in (
        ("Privileged", "privileged", None),
        (
            "Read-only root filesystem",
            "readOnlyRootFilesystem",
            "oci_read_only_root_filesystem",
        ),
        ("Filesystem group (fsGroup)", "fsGroup", None),
        ("Supplemental groups", "supplementalGroups", "oci_additional_gids"),
        ("AppArmor profile", "appArmorProfile", "oci_apparmor_profile"),
        ("SELinux options", "seLinuxOptions", None),
        ("SELinux mount label", None, "oci_selinux_mount_label"),
    ):
        parts = []
        if declared.get(field) is not None:
            parts.append("PodSpec " + printable(declared[field]))
        if oci.get(runtime) is not None:
            parts.append("OCI " + printable(oci[runtime]))
        if parts:
            yield f"  {label:{LABEL_WIDTH}} : " + ", ".join(parts)
    count = observed.get("seccomp_filter_count")
    if type(count) is int and count >= 0:
        yield f"  {'Seccomp Filter Count':{LABEL_WIDTH}} : {count}"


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
            details.extend(declared_details(declared, oci, observed))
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
