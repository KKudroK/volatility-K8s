"""Recover held files and visible volume dentries using the same page-cache reader."""

import hashlib
import json
import re
from dataclasses import dataclass
from itertools import count
from typing import NamedTuple, Optional

from volatility3.framework import renderers
from volatility3.plugins.linux.volatility_k8s import kernel
from volatility3.plugins.linux.volatility_k8s.analysis import access, storage, workloads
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


class ExportError(OSError):
    """An output failed or exceeded the run's export budget."""


@dataclass
class ExportBudget:
    bytes_left: int = 8 * 1024**3
    files_left: int = 65536

    def reserve(self, size, files):
        if size > self.bytes_left or files > self.files_left:
            raise ExportError(
                f"Run export limit reached: need {size} bytes and {files} files, "
                f"remaining {self.bytes_left} bytes and {self.files_left} files"
            )
        # Charge attempts too: a failed output may still occupy disk space.
        self.bytes_left -= size
        self.files_left -= files


def export(content, prefix, opener, budget=None):
    spans = content.spans
    missing = content.missing
    artifacts = []
    digest = None if missing or content.unverified else hashlib.sha256()
    blocks = iter(content.ranges)
    verified = spans or ([(0, 0)] if content.size == 0 else [])
    recovered = sum(end - start for start, end in verified)
    if budget is not None:
        budget.reserve(
            recovered + sum(len(data) for _, data in content.unverified),
            len(verified) + len(content.unverified),
        )

    def write_range(filename, start, end, chunks, unverified=False):
        output = None
        try:
            with opener(filename) as output:
                try:
                    offset = start
                    while offset < end:
                        pos, data = next(chunks, (None, None))
                        if pos != offset or not data or offset + len(data) > end:
                            raise OSError("Inconsistent recovered range")
                        if output.write(data) != len(data):
                            raise OSError("Short write")
                        if digest is not None:
                            digest.update(data)
                        offset += len(data)
                    # Catch buffered I/O failures before the handler publishes
                    # the final filename on context exit.
                    flush = getattr(output, "flush", None)
                    if flush:
                        flush()
                except Exception:
                    # Volatility's CLI commits even on exceptional context exit.
                    output.preferred_filename = filename + ".incomplete"
                    raise
        except Exception as exc:
            name = output.preferred_filename if output is not None else filename
            saved = ", ".join(a["name"] for a in artifacts) or "none"
            raise ExportError(
                f"Export failed for {name} [{start}, {end}): {exc}. "
                f"Previously completed ranges: {saved}"
            ) from exc
        artifact = dict(
            name=output.preferred_filename, offset=start, length=end - start
        )
        if unverified:
            artifact["kind"] = "unverified"
        artifacts.append(artifact)

    for start, end in verified:
        filename = prefix + (f"-offset-{start}" if digest is None else "") + ".bin"
        write_range(filename, start, end, blocks)
    for index, (start, raw) in enumerate(content.unverified):
        write_range(
            f"{prefix}-unverified-{index}-offset-{start}.bin",
            start,
            start + len(raw),
            iter(((start, raw),)),
            unverified=True,
        )
    return dict(
        file_size=content.size,
        recovered_bytes=recovered,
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
            "csi",
            "nfs",
            "ephemeral",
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


def projection_links(tree, mount, mask):
    """Only accept kubelet's two relative, single-directory link steps."""
    links = {}
    try:
        for child in mounts.iter_subdirs(mount.root, mask):
            try:
                if (
                    int(child.d_parent) & mask != mount.root_dentry
                    or not child.d_hash.pprev
                    or (mount.vfs, child.vol.offset & mask) in tree.children
                ):
                    continue
                name = mounts.dentry_name(child)
                if not mounts.component(name):
                    continue
                inode = child.d_inode
                target = None
                if (
                    inode
                    and inode.is_readable()
                    and int(inode.i_sb) & mask == mount.sb
                    and inode.is_link
                    and inode.is_valid()
                ):
                    target = mounts.symlink_target(inode.dereference())
                links[name] = target if name not in links else None
            except (*kernel.READ_ERRORS, KeyError, RecursionError):
                continue
    except (*kernel.READ_ERRORS, KeyError, RecursionError):
        return None, set()
    generation = links.get("..data")
    if not generation or not re.fullmatch(r"\.\.\d{4}_\d{2}_\d{2}_[\w.-]+", generation):
        return None, set()
    return generation, {
        name
        for name, target in links.items()
        if not name.startswith("..") and target == "..data/" + name
    }


def volume_files(tree, mount, path, mask):
    links = None
    base = path.rstrip("/") + "/"
    for backing, inode in mounts.walk(tree, mount, path, mask):
        info = {
            "path": backing,
            "path_scope": "container",
            "origin": "remaining_dentry",
        }
        if backing.startswith(base + ".."):
            generation, sep, relative = backing[len(base) :].partition("/")
            if sep:
                if links is None:
                    links = projection_links(tree, mount, mask)
                if generation == links[0] and relative.split("/", 1)[0] in links[1]:
                    info.update(path=base + relative, backing_path=backing)
        yield inode, info


def storage_layer(info, mounted, data):
    if storage.anonymous_path(info.get("path")):
        return "anonymous memory (memfd)" if info["path"].startswith("memfd:") else "-"
    if info["origin"] in OVERLAY_LAYERS:
        return OVERLAY_LAYERS[info["origin"]]
    if mounted and mounted.hosts:
        return mounted.kind
    fs = data.get("fs_type")
    if fs == "overlay" and mounted and mounted.path == "/":
        return "OverlayFS root"
    return f"{fs} mount" if fs else access.MISSING


def scan(module, index, catalog, observed, pod, opener, *, report=False):
    exported = {}
    export_errors = {}
    budget = ExportBudget()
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
            anonymous = storage.anonymous_path(data.get("path"))
            if anonymous:
                mount = None
            visible = None if anonymous else data["visible_path"]
            info = {
                "path": visible or data["path"],
                "path_scope": "container" if visible else "FD path",
                "fd": fd.number,
                "deleted": data["deleted"],
                "origin": "unlinked_open" if data["deleted"] else "open",
            }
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
            for inode, info in volume_files(tree, mount, data["path"], catalog.mask):
                candidates.append(
                    (
                        inode,
                        mount,
                        info,
                        f"mount VA {mount.address:#x}",
                    )
                )
        for inode, mount, info, location in candidates:
            try:
                sb, address_ino = storage.file_identity(inode, catalog.mask)
                key = (sb, address_ino)
                info.update(superblock=sb, inode_va=address_ino)
                if key not in exported and key not in export_errors:
                    try:
                        exported[key] = export(
                            vfs.read_inode(inode),
                            f"artifact-{next(artifact_ids)}",
                            opener,
                            budget,
                        )
                    except ExportError as exc:
                        export_errors[key] = str(exc)
                if key in export_errors:
                    info["export_error"] = True
                    yield Artifact(
                        record, mount, location, info, None, export_errors[key]
                    )
                    continue
                result = dict(
                    exported[key],
                    **info,
                    inode=storage.optional_read(lambda: int(inode.i_ino))
                    if report
                    else int(inode.i_ino),
                )
                yield Artifact(record, mount, location, info, result)
            except (*kernel.READ_ERRORS, OSError) as exc:
                yield Artifact(
                    record, mount, location, info, None, kernel.failure_reason(exc)
                )


def rows(module, index, catalog, observed, pod, opener):
    mounted_by_task = {}
    metadata = observed.metadata
    for records, inventory, (_, ns) in metadata.pod_identities(index):
        uid = inventory.pod_uid
        if pod is not None and uid != pod:
            continue
        records = [r for r in records if r.owner.status == "workload"]
        labels = workloads.container_labels(
            metadata, uid, {r.owner.cid for r in records}
        )
        for address, mount, entry, _ in access.observed_mounts(
            metadata, records, uid, ns.text_value, observed, labels
        ):
            mounted_by_task[address, mount.vfs] = entry
    for artifact in scan(module, index, catalog, observed, pod, opener):
        record, mount, location, info, result, error, inode_error = artifact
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
            if info.get("export_error"):
                # The public grid omits the reason column. Keep names of
                # incomplete files and completed ranges visible there too.
                yield record.row(
                    "file_recovery",
                    "export_error",
                    json.dumps({"path": info.get("path"), "error": error}),
                    "artifact output",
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
        mounted = (
            mounted_by_task.get((record.task.vol.offset, mount.vfs)) if mount else None
        )
        result.update(
            volume=mounted.display_volume
            if mounted and mounted.volume != "-"
            else None,
            path_scope=info["path_scope"],
            layer=storage_layer(
                info,
                mounted,
                {"fs_type": mount.info.mnt_type} if mount and mount.info else {},
            ),
        )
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
