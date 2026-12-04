"""Regular-file evidence derived from the shared FD observations."""

import json
import re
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
    claim, volume = bound_resources(namespace, name, pvcs, pvs)
    return binding_values(name, claim, volume)


def binding_values(name, claim, volume):
    result = {"pvc": name}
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


def mount_subpath(mp, container, pod, spec):
    """Resolve Kubernetes $(VAR) and $$ using evidence from this container."""
    expr = mp.get("subPathExpr")
    if not expr:
        return {"sub_path": mp["subPath"]} if mp.get("subPath") else {}
    if not isinstance(expr, str):
        return {"sub_path_expr": expr, "sub_path": None}
    env = {}
    fields = {
        "metadata.name": pod["metadata"].get("name"),
        "metadata.namespace": pod["metadata"].get("namespace"),
        "metadata.uid": pod["metadata"].get("uid"),
        "spec.nodeName": spec.get("nodeName"),
        "status.podIP": (pod.get("status") or {}).get("podIP"),
    }

    def expand(value):
        missing = set()

        def replace(match):
            key = match.group(1)
            if key is None:
                return "$"
            if key not in env:
                missing.add(key)
                return match.group()
            return env[key]

        resolved = re.sub(r"\$\$|\$\(([^()]*)\)", replace, value)
        return resolved if not missing else None

    for item in container.get("env") or ():
        if not isinstance(item, dict) or not item.get("name"):
            continue
        ref = (item.get("valueFrom") or {}).get("fieldRef") or {}
        value = item.get("value")
        value = (
            expand(value)
            if isinstance(value, str)
            else fields.get(ref.get("fieldPath"))
        )
        env.pop(item["name"], None)
        if isinstance(value, str):
            env[item["name"]] = value
    return {"sub_path_expr": expr, "sub_path": expand(expr)}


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
        data.update(mount_subpath(mp, container, pod, spec))
        paths[mp.get("mountPath")].append(data)
    return {path: v[0] for path, v in paths.items() if path and len(v) == 1}


def declared_source_path(data):
    """Exact host location of the declared mount root, when known."""
    base = data.get("declared_host_path")
    if (
        not isinstance(base, str)
        or not base.startswith("/")
        or (data.get("sub_path_expr") and not data.get("sub_path"))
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


def canonical_host_path(path):
    """Compare host aliases on merged-/usr systems at component boundaries."""
    head = path.split("/", 2)
    if len(head) > 1 and not head[0] and head[1] in {"bin", "sbin", "lib", "lib64"}:
        return "/usr" + path
    return path


def host_path_aliases(expected, aliases):
    if expected is None:
        return []
    canonical = canonical_host_path(expected)
    return [
        a for a in aliases if isinstance(a, str) and canonical_host_path(a) == canonical
    ]


def anonymous_path(path):
    return isinstance(path, str) and path.startswith(
        ("memfd:", "pipe:[", "anon_inode:", "socket:[")
    )


def file_identity(inode, mask):
    return (int(inode.i_sb) & mask, inode.vol.offset & mask)


def optional_read(read):
    try:
        return read()
    except kernel.READ_ERRORS:
        return None


def observed_file(fd, tree, mask, access_report=False):
    def read(field):
        return optional_read(field) if access_report else field()

    identity = read(lambda: file_identity(fd.inode, mask))
    sb, address = identity if identity is not None else (None, None)
    ptr = read(lambda: int(fd.file.get_vfsmnt()) & mask)
    mount = tree.mounts.get(ptr) if tree else None
    if mount and (not sb or mount.sb != sb):
        mount = None
    deleted = read(lambda: bool(is_unlinked(fd.file, fd.inode)))
    path = fd_path(fd.path, deleted)
    if anonymous_path(path):
        mount = None
    flags = read(lambda: int(fd.file.f_flags))
    data = dict(
        fd=fd.number,
        path=path,
        mode=open_mode(flags) if flags is not None else None,
        deleted=deleted,
        inode=read(lambda: int(fd.inode.i_ino)),
        inode_va=address,
        superblock=sb,
        mount_id=read(lambda: int(mount.info.mnt_id)) if mount and mount.info else None,
        visible_path=read(lambda: tree.visible(ptr, int(fd.file.get_dentry()) & mask))
        if mount and deleted is False
        else None,
    )
    if access_report:
        data["flags"] = flags
    return data, mount


class Observations:
    def __init__(self, index, catalog, metadata, files, *, access_report=False):
        from volatility3.plugins.linux.volatility_k8s.analysis import volumes

        self.metadata = metadata
        self.mounts, self.files, self.errors = (
            defaultdict(list),
            defaultdict(list),
            defaultdict(list),
        )
        self.fd_table_errors = set()
        self.mount_errors = catalog.errors if access_report else {}
        mount_owners, file_owners = defaultdict(set), defaultdict(set)
        mount_bindings, bound_owners = {}, defaultdict(set)
        # Tasks sharing a mount namespace and root need the same visibility walk.
        geometries, declarations_by_owner = {}, {}
        for address, record in index.items():
            if record.owner.status != "workload":
                continue
            owner = (record.owner.uid, record.owner.cid)
            if owner not in declarations_by_owner and not access_report:
                declarations_by_owner[owner] = declarations(record, metadata)
            declared = declarations_by_owner.get(owner, {})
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
                if not access_report and not data.get("volume_type") and aliases:
                    mp = {
                        "name": data.get("volume_name"),
                        "subPath": data.get("sub_path"),
                        "subPathExpr": data.get("sub_path_expr"),
                        "resolvedSubPath": data.get("sub_path"),
                    }
                    source = unique(set(volumes.kernel_sources(owner[0], mp, data)))
                    if source:
                        data["volume_name"], data["volume_type"] = source
                if data.get("declared_host_path"):
                    # PID 1 must reach this exact (superblock, root dentry) at
                    # the PV source. A Pod mountPath alone survives an overmount.
                    expected = declared_source_path(data)
                    matched = host_path_aliases(expected, aliases)
                    data["declared_host_path_visible"] = True if matched else None
                self.mounts[address].append((m, data))
                if not access_report:
                    mount_owners[m.sb, m.root_dentry].add(owner)
            if files is None:
                continue
            if access_report and files[address].error:
                self.fd_table_errors.add(address)
            for fd in files[address].entries:
                if not stat.S_ISREG(fd.mode) and not (
                    access_report
                    and (
                        fd.error
                        or stat.S_IFMT(fd.mode)
                        in (stat.S_IFDIR, stat.S_IFBLK, stat.S_IFCHR, stat.S_IFLNK)
                        or (
                            stat.S_ISFIFO(fd.mode)
                            and fd.path
                            and fd.path.startswith("/")
                        )
                    )
                ):
                    continue
                try:
                    data, m = observed_file(fd, tree, catalog.mask, access_report)
                    if (
                        data["superblock"]
                        and data["deleted"] is False
                        and not anonymous_path(data["path"])
                        and not access_report
                    ):
                        data["host_aliases"] = catalog.aliases(
                            data["superblock"], int(fd.file.get_dentry()) & catalog.mask
                        )
                    self.files[address].append((fd, m, data))
                    if not access_report and data["superblock"] and data["inode_va"]:
                        file_owners[data["superblock"], data["inode_va"]].add(owner)
                except kernel.READ_ERRORS as exc:
                    self.errors[address].append((fd.number, kernel.failure_reason(exc)))

        if access_report:
            return

        # Resolve a recreated claim only after every mount for this Pod volume
        # is available. Sharing then uses the same generation as --pod-volumes.
        groups = defaultdict(list)
        for address, values in self.mounts.items():
            uid = index[address].owner.uid
            for m, data in values:
                claim_name = data.get("declared_binding", {}).get("pvc")
                if claim_name:
                    mp = {
                        "subPath": data.get("sub_path"),
                        "resolvedSubPath": data.get("sub_path"),
                        "subPathExpr": data.get("sub_path_expr"),
                    }
                    groups[uid, data["volume_name"], claim_name].append(
                        (address, m, mp, data)
                    )
        for (uid, vol, name), entries in groups.items():
            namespace = metadata.pods[uid]["metadata"].get("namespace")
            src = {"claimName": name}
            observations = [(mp, data) for _, _, mp, data in entries]
            claim, pv, confirmed = volumes.mounted_claim_resources(
                metadata, namespace, name, uid, vol, src, observations
            )
            if not confirmed or not pv.get("metadata", {}).get("uid"):
                continue
            values = binding_values(name, claim, pv)
            source_path = values.pop("declared_host_path")
            pair = (values["pvc_uid"], values["pv_uid"])
            for address, m, mp, data in entries:
                data["declared_binding"] = values
                data["declared_host_path"] = source_path
                if volumes.verified_hosts(
                    uid, vol, "persistentVolumeClaim", src, pv, mp, data
                ):
                    data.update(values)
                    if source_path:
                        data["declared_host_path_visible"] = True
                    mount_bindings[address, m.vfs] = pair
                    bound_owners[pair].add((uid, index[address].owner.cid))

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
