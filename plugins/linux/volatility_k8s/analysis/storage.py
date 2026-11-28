"""Regular-file evidence derived from the shared FD observations."""

import json
import stat
from collections import defaultdict

from volatility3.framework.symbols import linux
from volatility3.plugins.linux.volatility_k8s import kernel
from volatility3.plugins.linux.volatility_k8s.kernel.mounts import component


def path_row(record, item, field, path, source, location, reason=None):
    if not path:
        return record.row(
            item,
            field,
            None,
            source,
            location,
            "unreadable",
            reason or "path not recovered",
        )
    if path.startswith(linux.LinuxUtilities.smear):
        return record.row(
            item,
            field,
            path,
            source,
            location,
            "partial",
            "Volatility could not resolve every path component",
        )
    return record.row(item, field, path, source, location)


def is_unlinked(file_ptr, inode):
    if int(inode.i_nlink) == 0:
        return 1
    dentry = file_ptr.get_dentry()
    return int(not dentry.is_root() and not dentry.d_hash.pprev)


def file_rows(record, fd, location):
    item = fd.item
    unlinked = record.read(
        item,
        "unlinked",
        "inode.i_nlink and dentry.d_hash",
        location,
        lambda: is_unlinked(fd.file, fd.inode),
    )
    yield unlinked
    yield path_row(
        record,
        item,
        "path",
        fd_path(fd.path, unlinked.integer_value == 1),
        "file.f_path",
        location,
        fd.path_error,
    )


def fd_path(path, deleted):
    # LinuxUtilities.do_get_path annotates zero links with both spaces.
    if deleted and path and path.startswith(" ") and path.endswith(" (deleted)"):
        return path[1 : -len(" (deleted)")]
    return path


def open_mode(flags):
    if flags & 0o10000000:  # Linux O_PATH
        return "path-only"
    return ("read-only", "write-only", "read-write", "unknown")[flags & 3]


def unique(items):
    values = list(items)
    return values[0] if len(values) == 1 else None


def bound_resources(namespace, name, pvcs, pvs):
    """Resolve both halves of a claim binding, including the immutable claim UID."""
    if not namespace or not name:
        return None, None
    claim = unique(
        c
        for c in pvcs
        if c["metadata"].get("namespace") == namespace
        and c["metadata"].get("name") == name
    )
    if not claim or not claim["metadata"].get("uid"):
        return None, None
    target = (claim.get("spec") or {}).get("volumeName")
    volume = unique(v for v in pvs if target and v["metadata"].get("name") == target)
    if volume and refers_to_claim(volume, claim):
        return claim, volume
    return claim, None


def refers_to_claim(volume, claim):
    ref = (volume.get("spec") or {}).get("claimRef") or {}
    meta = claim["metadata"]
    return all(
        meta.get(key) and ref.get(key) == meta[key]
        for key in ("namespace", "name", "uid")
    )


def binding(namespace, name, pvcs, pvs):
    result = {"pvc": name}
    claim, volume = bound_resources(namespace, name, pvcs, pvs)
    if claim:
        result.update(
            pvc_uid=claim["metadata"]["uid"], pvc_source=claim.get("_location")
        )
    if volume:
        spec = volume["spec"]
        source = unique(
            spec[key]
            for key in ("hostPath", "local")
            if isinstance(spec.get(key), dict)
        )
        result.update(
            pv=volume["metadata"]["name"],
            pv_uid=volume["metadata"].get("uid"),
            pv_source=volume.get("_location"),
            declared_host_path=(source or {}).get("path"),
        )
    return result


def declarations(record, metadata):
    uid, cid = record.owner.uid, record.owner.cid
    pod = metadata.pods.get(uid)
    name = metadata.container_names.get(cid)
    if not pod or not name or pod["metadata"].get("uid") != uid:
        return {}
    spec = pod.get("spec", {})
    containers = [
        c
        for field in ("containers", "initContainers", "ephemeralContainers")
        for c in (spec.get(field) or ())
        if isinstance(c, dict)
    ]
    container = unique(c for c in containers if c.get("name") == name)
    if not container:
        return {}
    paths = defaultdict(list)
    for mp in container.get("volumeMounts") or ():
        if not isinstance(mp, dict):
            continue
        volume = unique(
            v
            for v in (spec.get("volumes") or ())
            if isinstance(v, dict)
            if mp.get("name") and v.get("name") == mp["name"]
        )
        if not volume:
            continue
        kind = unique(
            k for k, value in volume.items() if k != "name" and isinstance(value, dict)
        )
        if not kind:
            continue
        data = {
            "volume_name": volume["name"],
            "volume_type": kind,
            "pod_source": pod.get("_location"),
        }
        if kind == "persistentVolumeClaim":
            claim = volume[kind].get("claimName")
            if claim:
                declared_binding = binding(
                    pod["metadata"].get("namespace"), claim, metadata.pvcs, metadata.pvs
                )
                data["declared_host_path"] = declared_binding.pop(
                    "declared_host_path", None
                )
                data["declared_binding"] = declared_binding
        elif kind == "hostPath":
            data["declared_host_path"] = volume[kind].get("path")
        if mp.get("subPathExpr"):
            data["sub_path_expr"] = mp["subPathExpr"]
        elif mp.get("subPath"):
            data["sub_path"] = mp["subPath"]
        paths[mp.get("mountPath")].append(data)
    return {path: v[0] for path, v in paths.items() if path and len(v) == 1}


def declared_source_path(data):
    """Exact host location of the declared mount root, when known."""
    base = data.get("declared_host_path")
    if (
        not isinstance(base, str)
        or not base.startswith("/")
        or data.get("sub_path_expr")
    ):
        return None
    parts = base[1:].rstrip("/").split("/") if base != "/" else []
    subpath = data.get("sub_path")
    if subpath is not None:
        if not isinstance(subpath, str):
            return None
        parts.extend(subpath.split("/"))
    if all(component(part) for part in parts):
        return "/" + "/".join(parts)
    return None


def file_identity(inode, mask):
    return (int(inode.i_sb) & mask, inode.vol.offset & mask)


def observed_file(fd, tree, mask):
    sb, address = file_identity(fd.inode, mask)
    ptr = int(fd.file.get_vfsmnt()) & mask
    mount = tree.mounts.get(ptr) if tree else None
    if mount and mount.sb != sb:
        mount = None
    deleted = bool(is_unlinked(fd.file, fd.inode))
    path = fd_path(fd.path, deleted)
    return dict(
        fd=fd.number,
        path=path,
        mode=open_mode(int(fd.file.f_flags)),
        deleted=deleted,
        inode=int(fd.inode.i_ino),
        inode_va=address,
        superblock=sb,
        mount_id=int(mount.info.mnt_id) if mount and mount.info else None,
        visible_path=tree.visible(ptr, int(fd.file.get_dentry()) & mask)
        if mount and not deleted
        else None,
    ), mount


class Observations:
    def __init__(self, index, catalog, metadata, files):
        self.mounts, self.files, self.errors = (
            defaultdict(list),
            defaultdict(list),
            defaultdict(list),
        )
        mount_owners, file_owners = defaultdict(set), defaultdict(set)
        mount_bindings, bound_owners = {}, defaultdict(set)
        # Tasks sharing a mount namespace and root need the same visibility walk.
        geometries, declarations_by_owner = {}, {}
        for address, record in index.items():
            if record.owner.status != "workload":
                continue
            owner = (record.owner.uid, record.owner.cid)
            if owner not in declarations_by_owner:
                declarations_by_owner[owner] = declarations(record, metadata)
            declared = declarations_by_owner[owner]
            tree = catalog.by_task.get(address)
            if tree and tree.scope not in geometries:
                visible = []
                for m in tree.mounts.values():
                    path = tree.visible(m.vfs, m.root_dentry)
                    if m.info and path:
                        visible.append((m, path))
                geometries[tree.scope] = visible
            for m, path in geometries[tree.scope] if tree else ():
                info = m.info
                aliases = catalog.aliases(m.sb, m.root_dentry)
                data = dict(
                    path=path,
                    mount_id=int(info.mnt_id),
                    device=info.st_dev,
                    fs_type=info.mnt_type,
                    mount_root=info.mnt_root_path,
                    read_only="ro" in (info.mnt_opts[0], info.sb_opts[0]),
                    host_aliases=aliases,
                    superblock=m.sb,
                    **declared.get(path, {}),
                )
                if data.get("declared_host_path"):
                    # PID 1 must reach this exact (superblock, root dentry) at
                    # the PV source. A Pod mountPath alone survives an overmount.
                    expected = declared_source_path(data)
                    matched = expected is not None and expected in aliases
                    data["declared_host_path_visible"] = True if matched else None
                    claim = data.get("declared_binding", {})
                    if matched and claim.get("pvc_uid") and claim.get("pv_uid"):
                        data.update(claim)
                        pair = (claim["pvc_uid"], claim["pv_uid"])
                        mount_bindings[address, m.vfs] = pair
                        bound_owners[pair].add(owner)
                self.mounts[address].append((m, data))
                mount_owners[m.sb, m.root_dentry].add(owner)
            for fd in files[address].entries if files is not None else ():
                if not stat.S_ISREG(fd.mode):
                    continue
                try:
                    data, m = observed_file(fd, tree, catalog.mask)
                    if not data["deleted"]:
                        data["host_aliases"] = catalog.aliases(
                            data["superblock"], int(fd.file.get_dentry()) & catalog.mask
                        )
                    self.files[address].append((fd, m, data))
                    file_owners[data["superblock"], data["inode_va"]].add(owner)
                except kernel.READ_ERRORS as exc:
                    self.errors[address].append((fd.number, kernel.failure_reason(exc)))

        def mount_holders(address, m):
            root = mount_owners[m.sb, m.root_dentry]
            same_root = sorted(root)
            holders = dict(
                root_dentry=m.root_dentry,
                mount_root_holders=same_root,
                volume_holders=same_root,
            )
            # Only this task's visible mount can supply a binding for its FD.
            pair = mount_bindings.get((address, m.vfs))
            if pair:
                bound = bound_owners[pair]
                holders.update(
                    pvc_uid=pair[0],
                    pv_uid=pair[1],
                    bound_volume_holders=sorted(bound),
                    volume_holders=sorted(root | bound),
                )
            return holders

        # Calculate sharing on the full capture, including for a filtered report.
        for address, values in self.mounts.items():
            for m, data in values:
                data.update(mount_holders(address, m))
        for address, values in self.files.items():
            for _, m, data in values:
                data["file_holders"] = sorted(
                    file_owners[data["superblock"], data["inode_va"]]
                )
                if m:
                    data.update(mount_holders(address, m))

    def rows(self, index, catalog, items=None):
        for address, record in index.items():
            if items is None or "volume_mapping" in items:
                yield from self.mount_rows(address, record, catalog)
            if items is None or "storage_access" in items:
                yield from self.file_rows(address, record)

    def mount_rows(self, address, record, catalog):
        if address in catalog.errors:
            yield record.row(
                "volume_mapping",
                "mounts",
                None,
                "task mount namespace",
                record.location,
                "unreadable",
                catalog.errors[address],
            )
        tree = catalog.by_task.get(address)
        if tree and tree.incomplete and record.owner.status == "workload":
            for m in tree.mounts.values():
                if m.info:
                    yield record.row(
                        "volume_mapping",
                        "namespace_mount_id",
                        int(m.info.mnt_id),
                        "mount namespace",
                        f"mount VA {m.address:#x}",
                        "partial",
                        tree.incomplete,
                    )
        for m, data in self.mounts.get(address, ()):
            yield record.row(
                "volume_mapping",
                "mount",
                json.dumps(data, sort_keys=True),
                "mountinfo, task mount namespace"
                + (", Pod volume declaration" if data.get("volume_name") else ""),
                f"mount VA {m.address:#x}",
            )

    def file_rows(self, address, record):
        for fd, _, data in self.files.get(address, ()):
            yield record.row(
                "storage_access",
                "file",
                json.dumps(data, sort_keys=True),
                "task FD, file.f_path, f_flags and inode",
                f"file VA {int(fd.file):#x}",
            )
        for n, error in self.errors.get(address, ()):
            yield record.row(
                "storage_access",
                "file_observation",
                None,
                "task FD and inode",
                f"{record.location}, FD {n}",
                "unreadable",
                error,
            )
