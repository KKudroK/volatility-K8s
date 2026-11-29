"""Recover held files and visible volume dentries using the same page-cache reader."""

import hashlib
import json
from itertools import count
from typing import NamedTuple, Optional

from volatility3.framework import renderers
from volatility3.plugins.linux.volatility_k8s import kernel
from volatility3.plugins.linux.volatility_k8s.analysis import storage
from volatility3.plugins.linux.volatility_k8s.kernel import mounts, overlay, vfs


OVERLAY_LAYERS = {
    "overlay_upper_dentry": "OverlayFS Upper Layer",
    "overlay_upper": "OverlayFS Upper Layer",
    "overlay_backing": "OverlayFS Lower Layer",
}


def backing_inode(module, fd):
    """Resolve an OverlayFS backing file only with the exact original user_path."""
    file = fd.file
    if not file.private_data or not module.has_type("backing_file"):
        return None
    ptr_size = module.get_type("pointer").size
    private = int(file.private_data)
    offset = module.get_type("backing_file").relative_child_offset("file")
    # OverlayFS has used both struct file * and struct ovl_file {realfile, upperfile}.
    # Require the kernel back-reference and mapping identity for either representation.
    for pos in (None, ptr_size, 0):
        try:
            address = (
                private
                if pos is None
                else int(module.object("pointer", offset=private + pos, absolute=True))
            )
            if not address:
                continue
            backing = module.object(
                "backing_file", offset=address - offset, absolute=True
            )
            if (
                backing.user_path.mnt != file.f_path.mnt
                or backing.user_path.dentry != file.f_path.dentry
            ):
                continue
            real = backing.file
            inode = real.f_inode
            mount = real.f_path.mnt
            if (
                not inode
                or not inode.is_reg
                or inode != real.f_path.dentry.d_inode
                or inode != real.f_mapping.host
                or inode.i_sb != mount.mnt_sb
            ):
                continue
            # OverlayFS marks its private lower mounts MNT_READONLY (Linux ovl_get_layers).
            return inode.dereference(), {
                "origin": "overlay_backing"
                if int(mount.mnt_flags) & 64
                else "overlay_upper",
                "backing_path": real.f_path.dentry.path(),
                "overlay_inode_va": fd.inode.vol.offset,
                "backing_file_va": real.vol.offset,
                "backing_mount_flags": int(mount.mnt_flags),
            }
        except kernel.READ_ERRORS:
            continue
    return None


def export(content, prefix, opener):
    spans = content.spans
    missing = content.missing
    artifacts = []
    digest = None if missing or content.unverified else hashlib.sha256()
    blocks = iter(content.ranges)
    for start, end in spans or ([(0, 0)] if content.size == 0 else []):
        filename = prefix + (f"-offset-{start}" if digest is None else "") + ".bin"
        with opener(filename) as output:
            offset = start
            while offset < end:
                _, data = next(blocks)
                output.write(data)
                if digest is not None:
                    digest.update(data)
                offset += len(data)
        artifacts.append(
            dict(name=output.preferred_filename, offset=start, length=end - start)
        )
    for index, (start, raw) in enumerate(content.unverified):
        with opener(f"{prefix}-unverified-{index}-offset-{start}.bin") as output:
            output.write(raw)
        artifacts.append(
            dict(
                name=output.preferred_filename,
                offset=start,
                length=len(raw),
                kind="unverified",
            )
        )
    return dict(
        file_size=content.size,
        recovered_bytes=sum(end - start for start, end in spans),
        ranges=spans,
        missing=missing,
        unverified_ranges=vfs.byte_spans(content.unverified),
        sha256=digest.hexdigest() if digest is not None else None,
        artifacts=artifacts,
        issues=content.issues,
    )


def recoverable_mount(data):
    if data["fs_type"] in mounts.VIRTUAL_FS:
        return False
    # A visible nested tmpfs or bind root is sufficient kernel evidence even
    # when no API object survives. A whole host root requires a declaration.
    return bool(
        data.get("volume_type")
        in (
            "emptyDir",
            "hostPath",
            "persistentVolumeClaim",
            "secret",
            "configMap",
            "projected",
            "downwardAPI",
        )
        or (
            data["path"] != "/"
            and (data["fs_type"] == "tmpfs" or data["mount_root"] not in ("", "/"))
        )
    )


class Artifact(NamedTuple):
    record: object
    mount: object
    location: str
    info: dict
    result: Optional[dict]
    error: Optional[str] = None
    held_error: bool = False


def scan(module, index, catalog, observed, pod, opener, *, report=False):
    exported = {}
    artifact_ids = count(1)
    walked = set()
    upper_layout = overlay.layout(module)
    # A remaining dentry establishes visibility to a container, not an FD or a PID.
    for address, record in index.items():
        if record.owner.status != "workload" or (
            pod is not None and pod != record.owner.uid
        ):
            continue
        tree = catalog.by_task.get(address)
        candidates = []
        for fd, mount, data in observed.files.get(address, ()):
            info = {
                "path": data["path"],
                "fd": fd.number,
                "deleted": data["deleted"],
                "origin": "unlinked_open" if data["deleted"] else "open",
            }
            if report:
                visible = data["visible_path"]
                if visible:
                    info["path"] = visible
                info["path_scope"] = "container" if visible else "FD path"
            try:
                fs = fd.inode.i_sb.get_type()
                if fs in mounts.VIRTUAL_FS:
                    continue
                inode = fd.inode
                if fs == "overlay":
                    backing = backing_inode(module, fd)
                    if backing:
                        inode, more = backing
                        info.update(more)
                candidates.append(
                    (inode, mount, info, f"FD {fd.number}, file VA {int(fd.file):#x}")
                )
            except kernel.READ_ERRORS as exc:
                yield Artifact(
                    record,
                    mount,
                    f"{record.location}, FD {fd.number}",
                    info,
                    None,
                    kernel.failure_reason(exc),
                    held_error=True,
                )
        for mount, data in observed.mounts.get(address, ()):
            key = (record.owner.uid, record.owner.cid, tree.scope, mount.vfs)
            if key in walked:
                continue
            walked.add(key)
            if data["fs_type"] == "overlay" and upper_layout:
                try:
                    real = overlay.upper_root(module, mount.root, upper_layout)
                    if real:
                        base = real.mnt_root.path()
                        for relative, inode in mounts.walk_dentries(
                            real.mnt_root,
                            int(real.mnt_sb) & catalog.mask,
                            "/",
                            catalog.mask,
                        ):
                            path = data["path"].rstrip("/") + relative
                            candidates.append(
                                (
                                    inode,
                                    mount,
                                    {
                                        "path": path,
                                        "path_scope": "upper layer",
                                        "origin": "overlay_upper_dentry",
                                        "backing_path": base.rstrip("/") + relative,
                                    },
                                    f"OverlayFS mount VA {mount.address:#x}, upper dentry {int(real.mnt_root):#x}",
                                )
                            )
                except kernel.READ_ERRORS:
                    pass
            if not recoverable_mount(data):
                continue
            for path, inode in mounts.walk(tree, mount, data["path"], catalog.mask):
                candidates.append(
                    (
                        inode,
                        mount,
                        {"path": path, "origin": "remaining_dentry"},
                        f"mount VA {mount.address:#x}",
                    )
                )
        for inode, mount, info, location in candidates:
            try:
                sb, address_ino = storage.file_identity(inode, catalog.mask)
                key = (sb, address_ino)
                if key not in exported:
                    exported[key] = export(
                        vfs.read_inode(inode), f"artifact-{next(artifact_ids)}", opener
                    )
                result = dict(
                    exported[key],
                    **info,
                    inode=storage.optional_read(lambda: int(inode.i_ino))
                    if report
                    else int(inode.i_ino),
                    inode_va=address_ino,
                    superblock=sb,
                )
                yield Artifact(record, mount, location, info, result)
            except (*kernel.READ_ERRORS, OSError) as exc:
                yield Artifact(
                    record, mount, location, info, None, kernel.failure_reason(exc)
                )


def rows(module, index, catalog, observed, pod, opener):
    for artifact in scan(module, index, catalog, observed, pod, opener):
        record, _, location, info, result, error, inode_error = artifact
        if result is None:
            yield record.row(
                "file_recovery",
                "inode" if inode_error else "file_error",
                None if inode_error else info.get("path"),
                "held file" if inode_error else "inode.i_mapping page cache",
                location,
                "unreadable",
                error,
            )
            continue
        if result["unverified_ranges"]:
            status, reason = "partial", "Unverified resident bytes exported separately"
        elif result["missing"]:
            status = "partial" if result["recovered_bytes"] else "unreadable"
            reason = "Page-cache ranges unavailable"
        else:
            status, reason = "observed", None
        if layer := OVERLAY_LAYERS.get(info["origin"]):
            result["storage_layer"] = layer
        row = record.row(
            "file_recovery",
            "file",
            json.dumps(result, sort_keys=True),
            "inode.i_mapping page cache",
            f"{location}, inode VA {result['inode_va']:#x}",
            status,
            reason,
        )
        if "fd" not in info:
            row = row._replace(host_pid=renderers.NotApplicableValue())
        yield row
