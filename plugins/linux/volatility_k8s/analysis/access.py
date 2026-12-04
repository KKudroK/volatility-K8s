"""Render storage access from visible mount objects and captured file descriptors."""

from collections import defaultdict
from typing import NamedTuple, Optional

from volatility3.plugins.linux.volatility_k8s import output
from volatility3.plugins.linux.volatility_k8s.analysis import (
    storage,
    volumes,
    workloads,
)
from volatility3.plugins.linux.volatility_k8s.kernel import mounts

MISSING = volumes.MISSING

# Linux x86 f_flags from include/uapi/asm-generic/fcntl.h. The Python
# process may be running on macOS. O_CLOEXEC lives in the FD table bitmap.
OPEN_FLAGS = (
    (0o20200000, "O_TMPFILE"),
    (0o4010000, "O_SYNC"),
    (0o100, "O_CREAT"),
    (0o200, "O_EXCL"),
    (0o400, "O_NOCTTY"),
    (0o1000, "O_TRUNC"),
    (0o2000, "O_APPEND"),
    (0o4000, "O_NONBLOCK"),
    (0o10000, "O_DSYNC"),
    (0o20000, "O_ASYNC"),
    (0o40000, "O_DIRECT"),
    (0o100000, "O_LARGEFILE"),
    (0o200000, "O_DIRECTORY"),
    (0o400000, "O_NOFOLLOW"),
    (0o1000000, "O_NOATIME"),
)


def flags(value):
    if value is None:
        return MISSING
    if value < 0:
        return hex(value & 0xFFFFFFFF)
    if value & 0o10000000:
        names = ["O_PATH"]
        value &= ~0o10000000
    else:
        names = [("O_RDONLY", "O_WRONLY", "O_RDWR", "ACCMODE=0x3")[value & 3]]
        value &= ~3
    for mask, flag in OPEN_FLAGS:
        if value & mask == mask:
            names.append(flag)
            value &= ~mask
    if value:
        names.append(hex(value))
    return "|".join(names)


def propagation(fields):
    if fields is None:
        return MISSING
    kinds = []
    if any(f.startswith("shared:") for f in fields):
        kinds.append("SHARED")
    if any(f.startswith("master:") for f in fields):
        kinds.append("SLAVE")
    if "unbindable" in fields:
        kinds.append("UNBINDABLE")
    ids = ", ".join(field for field in fields if ":" in field)
    return ("+".join(kinds) or "PRIVATE") + (f" ({ids})" if ids else "")


class Mounted(NamedTuple):
    uid: str
    cid: str
    container: str
    path: str
    volume: str
    kind: str
    access: str
    filesystem_root: str
    subpath: str
    propagation: str
    hosts: tuple
    exposure: str
    claim: Optional[str] = None

    @property
    def display_volume(self):
        label = self.volume
        if self.claim and self.claim != self.volume:
            label += f" (PVC: {self.claim})"
        return label + " (declared)" if self.volume != "-" and not self.hosts else label


class OpenFile(NamedTuple):
    uid: str
    cid: str
    container: str
    pid: int
    fd: int
    path: str
    flags: str
    inode: str
    path_status: str
    mounted: Optional[Mounted]


def observed_mounts(metadata, records, uid, namespace, observed, labels):
    declarations, declared_paths = volumes.pod_declarations(metadata, uid)
    ids_by_name = defaultdict(list)
    for cid in {r.owner.cid for r in records}:
        if cid in labels:
            ids_by_name[labels[cid]].append(cid)
    mount_specs = {
        (cid, path): spec
        for (name, path), spec in declared_paths.items()
        for cid in ids_by_name[name]
    }
    raw = defaultdict(list)
    for record in records:
        for _, data in observed.mounts.get(record.task.vol.offset, ()):
            raw[record.owner.cid, data["path"]].append(data)
    volumes.kernel_volumes(uid, raw, declarations, mount_specs)

    claims = {}
    for name, decl in declarations.items():
        kind, source = volumes.source_of(decl)
        if kind == "persistentVolumeClaim":
            observations = [
                (mp, data)
                for key, mp in mount_specs.items()
                if mp.get("name") == name
                for data in raw.get(key, ())
            ]
            _, pv, confirmed = volumes.mounted_claim_resources(
                metadata,
                namespace,
                source.get("claimName"),
                uid,
                name,
                source,
                observations,
            )
            claims[name] = pv, confirmed

    for record in records:
        address = record.task.vol.offset
        cid = record.owner.cid
        for mount, data in observed.mounts.get(address, ()):
            spec = mount_specs.get((cid, data["path"]), {})
            name = spec.get("name")
            kind, source = volumes.source_of(declarations.get(name, {}))
            pv, confirmed = claims.get(name, ({}, False))
            hosts = volumes.verified_hosts(uid, name, kind, source, pv, spec, data)
            subpath = spec.get("subPathExpr") or spec.get("subPath")
            if spec.get("subPathExpr"):
                subpath = f"subPathExpr={subpath} ({spec.get('resolvedSubPath') or 'unresolved'})"
            exposure = kind if kind == "hostPath" else ""
            for backing in ("hostPath", "local"):
                if backing in pv.get("spec", {}):
                    exposure = f"PVC ({backing})"
            yield (
                address,
                mount,
                Mounted(
                    uid,
                    cid,
                    labels.get(cid, cid),
                    output.cell(data["path"]),
                    output.cell(name) if name else "-",
                    "PVC" if kind == "persistentVolumeClaim" else kind or "-",
                    "RO" if data["read_only"] else "RW",
                    output.cell(data["mount_root"]),
                    output.cell(subpath),
                    propagation(getattr(mount.info, "fields", None)),
                    tuple(map(output.cell, hosts)),
                    exposure if hosts else "",
                    source.get("claimName")
                    if kind == "persistentVolumeClaim"
                    else None,
                ),
                pv.get("metadata", {}).get("uid") if confirmed and hosts else None,
            )


def opened_file(record, data, mount, container):
    raw_path = data.get("visible_path") or data.get("path")
    if storage.anonymous_path(data.get("path")):
        raw_path, mount = data["path"], None
    path = output.cell(raw_path) if raw_path else MISSING
    if data.get("deleted"):
        path_status = "DELETED"
    elif data.get("visible_path") and not storage.anonymous_path(raw_path):
        path_status = "VISIBLE"
    elif raw_path:
        path_status = "RECOVERED PATH"
    else:
        path_status = "-"
    return OpenFile(
        record.owner.uid,
        record.owner.cid,
        container,
        record.pid,
        data["fd"],
        path,
        flags(data["flags"]),
        output.cell(data.get("inode")),
        path_status,
        mount,
    )


def shared_groups(groups, storage_roots):
    """Report confirmed shared storage with two or more workload owners."""
    seen = set()
    for key, members in groups.items():
        if key[0] == "root" and key not in storage_roots:
            continue
        owners = {(m.uid, m.cid) for m in members}
        if len(owners) > 1:
            members = frozenset(members)
            if members not in seen:
                seen.add(members)
                yield members


def peer_name(member, uid, identities):
    if member.uid == uid:
        return member.container
    name, namespace = identities[member.uid]
    return f"{name} ({namespace}, {member.uid}) / {member.container}"


def shared_lines(uid, identities, mount_groups, inode_groups):
    for group in mount_groups:
        names = sorted(
            {m.display_volume for m in group if m.hosts and m.volume != "-"}
            or {m.display_volume for m in group if m.volume != "-"}
        )
        kinds = sorted(
            {m.kind for m in group if m.hosts and m.kind != "-"}
            or {m.kind + " (declared)" for m in group if m.kind != "-"}
        )
        yield "Volume: " + (", ".join(names) or MISSING)
        yield "  Type: " + (", ".join(kinds) or MISSING)
        yield from sorted(
            {
                f"  {peer_name(m, uid, identities)} → {m.path} ({m.access})"
                for m in group
            }
        )
        yield "  Sharing: " + (
            "CROSS POD" if any(m.uid != uid for m in group) else "SAME POD"
        )
        yield ""

    for _, group in inode_groups:
        numbers = sorted({f.inode for f in group if f.inode != "-"})
        yield f"File inode: {', '.join(numbers) or MISSING}"
        yield from sorted(
            {
                f"  {peer_name(f, uid, identities)} PID {output.cell(f.pid)} FD {f.fd} → {f.path}"
                f"{' (DELETED)' if f.path_status == 'DELETED' else ''} ({f.flags})"
                for f in group
            }
        )
        yield ""


def reports(metadata, index, observed, pod):
    identities, mount_by_task, pod_mounts, pod_files = (
        {},
        {},
        defaultdict(set),
        defaultdict(list),
    )
    mount_groups, files_by_inode = defaultdict(set), defaultdict(set)
    storage_roots = set()
    unreadable_mounts, unreadable_fds = defaultdict(set), defaultdict(set)
    for records, inventory, (pod_name, ns) in metadata.pod_identities(index):
        uid = inventory.pod_uid
        records = [r for r in records if r.owner.status == "workload"]
        if not records:
            continue
        identities[uid] = output.cell(pod_name.text_value), output.cell(ns.text_value)
        labels = workloads.container_labels(
            metadata, uid, {r.owner.cid for r in records}
        )
        for address, mount, entry, pv_uid in observed_mounts(
            metadata, records, uid, ns.text_value, observed, labels
        ):
            root = ("root", mount.sb, mount.root_dentry)
            mount_by_task[address, mount.vfs] = entry
            pod_mounts[uid].add(entry)
            if mount.sb and mount.root_dentry:
                mount_groups[root].add(entry)
            if entry.hosts:
                storage_roots.add(root)
                # Verified subpaths of one declared volume can have different
                # root dentries. Only a confirmed PV joins different Pods here.
                key = ("pv", pv_uid) if pv_uid else ("volume", uid, entry.volume)
                mount_groups[key].add(entry)
        for record in records:
            address = record.task.vol.offset
            if address in observed.mount_errors:
                unreadable_mounts[uid].add(output.cell(record.pid))
            if address in observed.fd_table_errors:
                unreadable_fds[uid].add(output.cell(record.pid))
            for _, mount, data in observed.files.get(address, ()):
                entry = mount_by_task.get((address, mount.vfs)) if mount else None
                label = labels.get(record.owner.cid, record.owner.cid)
                file = opened_file(record, data, entry, label)
                if (
                    file.mounted
                    and entry.path != "/"
                    and mount.info
                    and getattr(mount.info, "mnt_type", None) not in mounts.VIRTUAL_FS
                ):
                    storage_roots.add(("root", mount.sb, mount.root_dentry))
                pod_files[uid].append(file)
                if data["superblock"] and data["inode_va"]:
                    files_by_inode[data["superblock"], data["inode_va"]].add(file)

    shared_mounts, shared_files = defaultdict(list), defaultdict(list)
    for group in shared_groups(mount_groups, storage_roots):
        for uid in {member.uid for member in group}:
            shared_mounts[uid].append(group)
    for (_, inode), group in files_by_inode.items():
        if len({(file.uid, file.cid) for file in group}) > 1:
            for uid in {member.uid for member in group}:
                shared_files[uid].append((inode, group))

    for uid, (name, namespace) in identities.items():
        if pod is not None and pod != uid:
            continue
        mount_rows = set()
        exposed = set()
        for m in pod_mounts[uid]:
            mount_rows.add(
                (
                    m.container,
                    m.path,
                    m.display_volume,
                    m.access,
                    m.filesystem_root,
                    m.subpath,
                )
            )
            if m.exposure:
                for host in m.hosts:
                    exposed.add(
                        (m.container, m.exposure, host, m.path, m.access, m.propagation)
                    )
        opened = [
            (
                f.container,
                output.cell(f.pid),
                str(f.fd),
                f.path,
                f.flags,
                f.inode,
                f.mounted.path if f.mounted else "-",
                f.mounted.display_volume if f.mounted else "-",
                f.path_status,
            )
            for f in sorted(
                pod_files[uid], key=lambda f: (f.container, output.cell(f.pid), f.fd)
            )
        ]
        lines = [
            f"POD: {name} ({namespace})",
            f"Pod UID: {uid}",
            "",
            "[STORAGE ACCESS]",
        ]
        lines.extend(
            output.text_table(
                (
                    "CONTAINER",
                    "MOUNT POINT",
                    "VOLUME",
                    "ACCESS",
                    "FILESYSTEM ROOT",
                    "DECLARED SUBPATH",
                ),
                sorted(mount_rows),
            )
            if mount_rows
            else [MISSING]
        )
        if unreadable_mounts[uid]:
            lines.append(
                "Incomplete mount view for PID "
                + ", ".join(sorted(unreadable_mounts[uid]))
            )
        lines.extend(("", "[HOST FILESYSTEM EXPOSURE]"))
        for container, exposure, host, path, access, prop in sorted(exposed):
            lines.extend(
                (
                    f"Container   : {container}",
                    f"Volume Type : {exposure}",
                    f"Host Source : {host}",
                    f"Mount Point : {path}",
                    f"Mount Mode  : {'READ-ONLY' if access == 'RO' else 'READ-WRITE'}",
                    f"Propagation : {prop}",
                    "",
                )
            )
        if not exposed:
            lines.extend(("No hostPath exposure confirmed", ""))
        lines.append("[OPEN FILE ACCESS]")
        lines.extend(
            output.text_table(
                (
                    "CONTAINER",
                    "PID",
                    "FD",
                    "FILE PATH",
                    "FLAGS",
                    "INODE",
                    "MOUNT POINT",
                    "VOLUME",
                    "PATH STATUS",
                ),
                opened,
            )
            if opened
            else [MISSING]
        )
        if unreadable_fds[uid]:
            lines.append(
                "Incomplete FD table for PID " + ", ".join(sorted(unreadable_fds[uid]))
            )
        lines.extend(("", "[SHARED STORAGE]"))
        lines.extend(
            shared_lines(uid, identities, shared_mounts[uid], shared_files[uid])
        )
        if lines[-1] == "[SHARED STORAGE]":
            lines.append("No shared volume or file confirmed")
        yield "\n".join(lines).rstrip()
