"""Report Pod storage and the files recovered from its mount and FD evidence."""

from collections import defaultdict

from volatility3.plugins.linux.volatility_k8s import output
from volatility3.plugins.linux.volatility_k8s.analysis import (
    access,
    recovery,
    storage,
    volumes,
    workloads,
)
from volatility3.plugins.linux.volatility_k8s.kernel import overlay

MISSING = volumes.MISSING


def storage_type(mount, fs_type):
    if mount.kind == "emptyDir":
        if fs_type == "tmpfs":
            return "emptyDir (tmpfs)"
        if fs_type in ("hugetlbfs", "ramfs"):
            return f"emptyDir (memory, {fs_type})"
        if fs_type in ("ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "zfs"):
            return f"emptyDir (disk, {fs_type})"
        return f"emptyDir ({output.cell(fs_type)})"
    if mount.kind in ("secret", "configMap", "projected", "downwardAPI"):
        return mount.kind + f" ({fs_type})"
    if fs_type == "overlay":
        return "OverlayFS" if mount.access == "RW" else "OverlayFS (read-only)"
    if fs_type == "tmpfs" and mount.kind == "-":
        return "tmpfs"
    return None


def overlay_details(module, catalog, mount, upper_fields, option_fields):
    options = overlay.mount_options(module, mount.root, option_fields)
    real = storage.optional_read(
        lambda: overlay.upper_root(module, mount.root, upper_fields)
    )
    if real:
        aliases = storage.optional_read(
            lambda: catalog.aliases(
                int(real.mnt_sb) & catalog.mask, int(real.mnt_root) & catalog.mask
            )
        )
        if aliases:
            options["Host Snapshot Path"] = aliases
    return options


def status(result):
    if not result:
        return "UNAVAILABLE"
    if result["sha256"] is not None:
        return "COMPLETE"
    if result["recovered_bytes"]:
        return "PARTIAL"
    if result["unverified_ranges"]:
        return "UNVERIFIED"
    return "UNAVAILABLE"


def ranges(spans):
    return ", ".join(f"[{start}, {end})" for start, end in spans) or "None"


def artifact_groups(found, mounts_by_task, labels):
    """Preserve each container path and inode while grouping its FD and dentry witnesses."""
    groups = {}
    for item in found:
        record, mount, info, result = item.record, item.mount, item.info, item.result
        cid = record.owner.cid
        mounted = (
            mounts_by_task.get((record.task.vol.offset, mount.vfs)) if mount else None
        )
        path = info.get("path") or MISSING
        inode = (result["superblock"], result["inode_va"]) if result else None
        origin = info["origin"]
        layer = {
            "overlay_upper_dentry": "OverlayFS Upper Layer",
            "overlay_upper": "OverlayFS Upper Layer",
            "overlay_backing": "OverlayFS Lower Layer",
        }.get(origin)
        if layer is None and mounted and mounted.volume != "-":
            layer = mounted.kind
        if layer is None:
            layer = "Filesystem mount" if mounted else MISSING
        deleted = info.get("deleted", False)
        key = (cid, path, inode, mounted, layer, deleted)
        if key not in groups:
            groups[key] = {
                "container": labels.get(cid, cid),
                "result": result,
                "descriptors": set(),
                "scopes": set(),
                "backing": set(),
                "errors": set(),
            }
        group = groups[key]
        if "fd" in info:
            group["descriptors"].add((record.pid, info["fd"]))
        group["scopes"].add(info.get("path_scope", "container"))
        if info.get("backing_path"):
            group["backing"].add(info["backing_path"])
        if item.error:
            group["errors"].add(item.error)
    return groups


def artifact_details(path, cid, name, mounted, layer, deleted, group):
    result = group["result"]
    filesystem = result.get("filesystem") if result else None
    path = output.printable(path)
    source = "tmpfs" if filesystem == "tmpfs" else "Page Cache" if result else MISSING
    summary = [
        ("File Path", path),
        ("Pod", name),
        ("Container", group["container"]),
        ("Container ID", cid),
        ("Mount Point", mounted.path if mounted else MISSING),
        ("Volume", mounted.volume if mounted else "-"),
        ("Storage Layer", layer),
        ("Source", source),
        ("Path Scope", ", ".join(sorted(group["scopes"]))),
        ("Deleted", "YES" if deleted else "NO" if deleted is False else MISSING),
    ]
    if group["descriptors"]:
        summary.append(
            (
                "Open FDs",
                ", ".join(
                    sorted(
                        f"PID {output.cell(pid)} FD {fd}"
                        for pid, fd in group["descriptors"]
                    )
                ),
            )
        )
    if result:
        summary.extend(
            (
                ("Inode", output.cell(result["inode"])),
                ("Inode Address", f"{result['inode_va']:#x}"),
                ("File Size", f"{result['file_size']} bytes"),
                ("Recovered", f"{result['recovered_bytes']} bytes"),
                ("Recovered Ranges", ranges(result["ranges"])),
                ("Unavailable Ranges", ranges(result["missing"])),
                ("Unverified Ranges", ranges(result["unverified_ranges"])),
            )
        )
        if result["sha256"] is not None:
            summary.append(("SHA-256", result["sha256"]))
        for artifact in result["artifacts"]:
            kind = (
                "Unverified Output"
                if artifact.get("kind") == "unverified"
                else "Output File"
            )
            summary.append(
                (
                    kind,
                    f"{output.printable(artifact['name'])} (offset {artifact['offset']}, {artifact['length']} bytes)",
                )
            )
    for backing in sorted(group["backing"]):
        summary.append(("Backing Path", output.printable(backing)))
    summary.append(("Status", status(result)))
    for error in sorted(group["errors"]):
        summary.append(("Read/Export Error", output.printable(error)))
    yield from (f"{key:<19}: {value}" for key, value in summary)


def volume_file_members(groups):
    by_inode = defaultdict(set)
    for (_, _, inode, mount, _, _), group in groups.items():
        if inode and mount and mount.volume != "-":
            by_inode[mount.volume, inode].add((group["container"], mount.path))
    return by_inode


def artifact_attribution(
    path, cid, mounted, layer, name, group, members, container_roots
):
    yield output.printable(path)
    if mounted and mounted.volume != "-":
        yield f" └── Volume: {mounted.volume}"
        yield f"     └── Pod: {name}"
        members = sorted(members or [(group["container"], mounted.path)])
        for index, (container, mountpoint) in enumerate(members, 1):
            branch = "└──" if index == len(members) else "├──"
            yield f"         {branch} {container} ({mountpoint})"
    elif layer == "OverlayFS Upper Layer" and mounted in container_roots:
        yield " └── Container Writable Layer"
        yield f"     └── Container: {group['container']} ({cid})"
        yield f"         └── Pod: {name}"
    else:
        yield f" └── Container: {group['container']} ({cid})"
        if mounted:
            yield f"     ├── Mount Point: {mounted.path}"
        yield f"     └── Pod: {name}"


def reports(module, index, catalog, metadata, observed, pod, opener):
    pods = {
        inventory.pod_uid: (
            records,
            output.cell(name.text_value),
            output.cell(ns.text_value),
            ns.text_value,
        )
        for records, inventory, (name, ns) in metadata.pod_identities(index)
        if pod is None or inventory.pod_uid == pod
    }
    mounts_by_task, ephemeral, writable, labels = (
        {},
        defaultdict(set),
        defaultdict(dict),
        {},
    )
    overlay_paths, container_roots = {}, set()
    option_fields = overlay.layout(module, members=overlay.OPTION_FIELDS, partial=True)
    upper_fields = overlay.layout(module)
    mount_data = {
        (addr, m.vfs): data
        for addr, items in observed.mounts.items()
        for m, data in items
        if addr in index and index[addr].owner.uid in pods
    }

    for uid, (records, _, _, namespace) in pods.items():
        records = [r for r in records if r.owner.status == "workload"]
        labels[uid] = workloads.container_labels(
            metadata, uid, {r.owner.cid for r in records}
        )
        for addr, mount, entry, _ in access.observed_mounts(
            metadata, records, uid, namespace, observed, labels[uid]
        ):
            mounts_by_task[addr, mount.vfs] = entry
            data = mount_data[addr, mount.vfs]
            fs = data["fs_type"]
            kind = storage_type(entry, fs)
            if kind:
                ephemeral[uid].add((entry.container, entry.path, kind))
            if (
                fs == "overlay"
                and entry.path == "/"
                and storage.optional_read(lambda: mount.root == mount.root.d_sb.s_root)
            ):
                if entry.access == "RW":
                    container_roots.add(entry)
                key = (mount.sb, mount.root_dentry)
                if key not in overlay_paths:
                    overlay_paths[key] = overlay_details(
                        module, catalog, mount, upper_fields, option_fields
                    )
                writable[uid][
                    entry.cid, entry.container, entry.path, entry.access, key
                ] = overlay_paths[key]

    found = defaultdict(list)
    for item in recovery.scan(
        module, index, catalog, observed, pod, opener, report=True
    ):
        found[item.record.owner.uid].append(item)
    for uid, (records, name, ns, _) in pods.items():
        if not records and uid not in found:
            continue
        groups = artifact_groups(found[uid], mounts_by_task, labels[uid])
        file_members = volume_file_members(groups)
        lines = [f"POD: {name} ({ns})", f"Pod UID: {uid}", "", "[EPHEMERAL STORAGE]"]
        storage_rows = sorted(ephemeral[uid])
        lines.extend(
            output.text_table(
                ("CONTAINER", "MOUNT POINT", "STORAGE TYPE"), storage_rows
            )
            if storage_rows
            else [MISSING]
        )
        lines.extend(("", "[CONTAINER WRITABLE LAYER]"))
        for (cid, container, path, access_mode, _), paths in sorted(
            writable[uid].items()
        ):
            lines.extend(
                (
                    f"Container ID       : {cid}",
                    f"Container          : {container}",
                    "Filesystem         : overlay",
                    f"Mount Point        : {path}",
                    f"Mount Access       : {access_mode}",
                )
            )
            for label in (
                "LowerDir",
                "DataDir",
                "UpperDir",
                "WorkDir",
                "Host Snapshot Path",
            ):
                if label == "DataDir" and label not in paths:
                    continue
                values = paths.get(label) or [None]
                for value in values:
                    lines.append(
                        f"{label:<19}: {output.printable(value) if value else MISSING}"
                    )
            lines.append("")
        if not writable[uid]:
            lines.extend((MISSING, ""))

        table, details, attribution = [], [], []
        for (cid, path, inode, mounted, layer, deleted), group in sorted(
            groups.items(), key=lambda entry: (entry[0][1], entry[0][0])
        ):
            result = group["result"]
            source = (
                ("tmpfs" if result.get("filesystem") == "tmpfs" else "PageCache")
                if result
                else MISSING
            )
            recovered = (
                f"{result['recovered_bytes']}/{result['file_size']}"
                if result
                else MISSING
            )
            table.append(
                (
                    output.cell(path),
                    group["container"],
                    source,
                    recovered,
                    status(result),
                )
            )
            details.extend(
                (*artifact_details(path, cid, name, mounted, layer, deleted, group), "")
            )
            attribution.extend(
                (
                    *artifact_attribution(
                        path,
                        cid,
                        mounted,
                        layer,
                        name,
                        group,
                        file_members.get((mounted.volume, inode)) if mounted else None,
                        container_roots,
                    ),
                    "",
                )
            )
        lines.append("[RECOVERABLE FILE ARTIFACTS]")
        lines.extend(
            output.text_table(
                ("FILE PATH", "CONTAINER", "SOURCE", "RECOVERED", "STATUS"), table
            )
            if table
            else [MISSING]
        )
        lines.extend(
            (
                "",
                "[ARTIFACT DETAILS]",
                *(details or [MISSING, ""]),
                "[ARTIFACT ATTRIBUTION]",
                *(attribution or [MISSING]),
            )
        )
        yield "\n".join(lines).rstrip()
