"""Regression tests for the storage reports using small, resident kernel views."""

import hashlib
import io
import json
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace as NS

import pytest
from volatility3 import plugins

plugins.__path__.insert(0, str(Path(__file__).resolve().parents[1] / "plugins"))
from volatility3.plugins.linux.volatility_k8s import output  # noqa: E402
from volatility3.plugins.linux.volatility_k8s.analysis import (  # noqa: E402
    access,
    artifacts,
    recovery,
    storage,
    volumes,
)


def record(cid="cid", address=1, pid=7490):
    def row(item, field, value, source, location, status, reason):
        return output.EvidenceRow(
            "uid", cid, pid, item, field, None, value, source, location, status, reason
        )

    return NS(
        owner=NS(cid=cid, uid="uid", status="workload"),
        pid=pid,
        task=NS(vol=NS(offset=address)),
        row=row,
        location=f"PID {pid}",
    )


def metadata(decls=(), mps=(), env=(), records=None):
    records = [record()] if records is None else records
    pod = {
        "metadata": {"uid": "uid", "name": "demo", "namespace": "ns"},
        "status": {"podIP": "10.1.2.3"},
        "spec": {
            "nodeName": "node",
            "volumes": list(decls),
            "containers": [
                {"name": "app", "volumeMounts": list(mps), "env": list(env)}
            ],
        },
    }
    return NS(
        pods={"uid": pod},
        observations={"uid": [pod]},
        pvcs=[],
        pvs=[],
        container_names={"cid": "app"},
        attempts={("uid", "cid"): [(None, None, "sandbox", None, None, "app")]},
        pod_identities=lambda index: [
            (records, NS(pod_uid="uid"), (NS(text_value="demo"), NS(text_value="ns")))
        ],
    )


def observation(path, *aliases, fs="ext4", vfs=1):
    mount = NS(sb=23, root_dentry=41, vfs=vfs, info=NS(mnt_type=fs), address=80)
    return mount, {
        "path": path,
        "host_aliases": list(aliases),
        "fs_type": fs,
        "mount_root": "/backing",
        "read_only": False,
    }


def observed(mounts=(), files=None):
    return NS(
        mounts={1: list(mounts)},
        files=files or {},
        mount_errors={},
        fd_table_errors=set(),
    )


@pytest.mark.parametrize("directory", ["lib", "lib64", "bin", "sbin"])
def test_merged_usr_returns_observed_alias_in_either_direction(directory):
    source = f"/{directory}/modules"
    alias = "/usr" + source
    for declared, actual in ((source, alias), (alias, source)):
        data = {"host_aliases": [actual, actual + "-extra"]}
        assert volumes.verified_hosts(
            "uid", "vol", "hostPath", {"path": declared}, {}, {}, data
        ) == [actual]
    assert not storage.host_path_aliases(
        source, [source.replace(directory, directory + "exec")]
    )


def test_incomplete_projected_declaration_keeps_mount_and_checks_pod_and_volume():
    mp = {"name": "token", "mountPath": "/token", "readOnly": True}
    decl = {"token": {"name": "token"}}
    mounts = {("app", "/token"): mp}
    base = "/k/pods/uid/volumes/kubernetes.io~projected/"
    data = observation("/token", base + "other")[1]
    obs = {("app", "/token"): [data]}
    volumes.kernel_volumes("uid", obs, decl, mounts)
    assert volumes.source_of(decl["token"]) == (None, {})
    data["host_aliases"] = [base.replace("/uid/", "/old/") + "token"]
    volumes.kernel_volumes("uid", obs, decl, mounts)
    assert volumes.source_of(decl["token"]) == (None, {})
    data["host_aliases"] = [base + "token"]
    volumes.kernel_volumes("uid", obs, decl, mounts)
    assert mounts["app", "/token"] == mp
    assert volumes.source_of(decl["token"]) == ("projected", {})
    assert (
        volumes.verified_hosts("uid", "token", "projected", {}, {}, mp, data)
        == data["host_aliases"]
    )


def claim_pair(generation, source):
    ref = {"name": "claim", "namespace": "ns", "uid": generation}
    name = "edge-pv-" + generation
    return (
        {"metadata": ref, "spec": {"volumeName": name}},
        {
            "metadata": {"name": name, "uid": "pv-" + generation},
            "spec": {"claimRef": ref, **source},
        },
    )


def mounted_claim(pairs, *aliases):
    claims, pvs = zip(*pairs)
    data = [({}, observation("/claim", *paths)[1]) for paths in aliases]
    return volumes.mounted_claim_resources(
        NS(pvcs=claims, pvs=pvs),
        "ns",
        "claim",
        "uid",
        "vol",
        {"claimName": "claim"},
        data,
    )


@pytest.mark.parametrize("backing", ["local", "hostPath"])
def test_single_claim_checks_readable_aliases(backing):
    pair = claim_pair("b", {backing: {"path": "/b"}})
    assert not mounted_claim([pair], ["/a"], [])[2]
    assert mounted_claim([pair], ["/a"], ["/b"])[2]
    assert mounted_claim([pair], [])[2]
    assert mounted_claim([claim_pair("b", {"nfs": {"path": "/export"}})], ["/cache"])[2]


def test_csi_claim_checks_identifiable_mounts_only():
    pair = claim_pair("b", {"csi": {"driver": "disk.example"}})
    base = "/k/pods/uid/volumes/kubernetes.io~csi/"
    assert mounted_claim([pair], ["/driver/private"])[2]
    assert not mounted_claim([pair], [base + "edge-pv-a/mount"])[2]
    assert mounted_claim([pair], [base + "edge-pv-b/mount"])[2]


def test_recreated_claim_requires_one_readable_match_and_no_conflicts():
    pairs = [claim_pair(gen, {"local": {"path": "/" + gen}}) for gen in ("a", "b")]
    assert mounted_claim(pairs, [], ["/b"], []) == (*pairs[1], True)
    assert not mounted_claim(pairs, [], [])[2]
    assert not mounted_claim(pairs, ["/a"], ["/b"])[2]
    assert not mounted_claim(pairs, ["/unrelated"])[2]


def test_runtime_and_unexpected_bind_visible_despite_declared_mount():
    meta = metadata(
        [{"name": "data", "hostPath": {"path": "/src"}}],
        [{"name": "data", "mountPath": "/data"}],
    )
    runtime = (
        "/etc/hostname",
        "/etc/hosts",
        "/etc/resolv.conf",
        "/dev/termination-log",
    )
    pseudo = {
        "/proc": "proc",
        "/proc/kcore": "tmpfs",
        "/sys": "sysfs",
        "/dev/pts": "devpts",
        "/dev/mqueue": "mqueue",
        "/dev/shm": "tmpfs",
        "/elsewhere": "cgroup2",
    }
    items = [observation("/data", "/src"), observation("/extra", "/other")]
    items.extend(observation(path, "/kubelet/file") for path in runtime)
    items.extend(observation(path, fs=fs) for path, fs in pseudo.items())
    report = next(volumes.reports(meta, {}, observed(items), None))
    rows = [line.split() for line in report.splitlines()]
    for path in runtime:
        assert ["app", "runtime/kubelet", path, "RW"] in rows
    for path in ("/extra", "/data"):
        assert any("app" in row and path in row for row in rows)
    assert not any(path in row for path in pseudo for row in rows)
    assert "Visible mounts with unverified volume source" not in report


def test_subpath_expr_uses_container_env_and_downward_fields_in_both_reports():
    fields = [
        "metadata.name",
        "metadata.namespace",
        "metadata.uid",
        "spec.nodeName",
        "status.podIP",
    ]
    env = [{"name": "DIR", "value": "logs"}] + [
        {"name": f"V{i}", "valueFrom": {"fieldRef": {"fieldPath": field}}}
        for i, field in enumerate(fields)
    ]
    expr = "$(DIR)/$(V0)/$(V1)/$(V2)/$(V3)/$(V4)/$$(literal)"
    mp = {"name": "dir", "mountPath": "/logs", "subPathExpr": expr}
    meta = metadata([{"name": "dir", "hostPath": {"path": "/src"}}], [mp], env)
    expected = "/src/logs/demo/ns/uid/node/10.1.2.3/$(literal)"
    decl = storage.declarations(record(), meta)["/logs"]
    assert storage.declared_source_path(decl) == expected
    items = observed([observation("/logs", expected)])
    assert "Host Mount: " + expected in next(volumes.reports(meta, {}, items, None))
    mp["subPathExpr"] = "$(MISSING)"
    assert (
        storage.declared_source_path(storage.declarations(record(), meta)["/logs"])
        is None
    )
    assert "unresolved subPathExpr: $(MISSING)" in next(
        volumes.reports(meta, {}, items, None)
    )
    mp["subPathExpr"] = "../$(DIR)"
    assert (
        storage.declared_source_path(storage.declarations(record(), meta)["/logs"])
        is None
    )


@pytest.mark.parametrize(
    ("kind", "source", "text"),
    [
        ("nfs", {"server": "nas", "path": "/export"}, "nas:/export"),
        (
            "ephemeral",
            {"volumeClaimTemplate": {"spec": {"storageClassName": "fast"}}},
            "fast",
        ),
    ],
)
def test_volume_sources_show_details(kind, source, text):
    meta = metadata(
        [{"name": "vol", kind: source}], [{"name": "vol", "mountPath": "/vol"}]
    )
    report = next(volumes.reports(meta, {}, observed(), None))
    assert kind in report and text in report


@pytest.mark.parametrize(
    "kind",
    [
        "persistentVolumeClaim",
        "projected",
        "configMap",
        "secret",
        "downwardAPI",
        "emptyDir",
        "hostPath",
        "nfs",
        "ephemeral",
    ],
)
def test_declared_mount_name_kind_claim_and_shared_fallback(kind):
    source = {"claimName": "claim-combo"} if kind == "persistentVolumeClaim" else {}
    meta = metadata(
        [{"name": "vol-combo", kind: source}],
        [{"name": "vol-combo", "mountPath": "/vol"}],
    )
    _, _, entry, _ = next(
        access.observed_mounts(
            meta,
            [record()],
            "uid",
            "ns",
            observed([observation("/vol")]),
            {"cid": "app"},
        )
    )
    expected_kind = "PVC" if kind == "persistentVolumeClaim" else kind
    expected_name = "vol-combo (PVC: claim-combo)" if source else "vol-combo"
    assert (entry.display_volume, entry.kind, entry.exposure) == (
        expected_name + " (declared)",
        expected_kind,
        "",
    )
    peer = entry._replace(cid="peer", container="peer")
    lines = list(access.shared_lines("uid", {}, [(entry, peer)], []))
    assert "Volume: " + entry.display_volume in lines
    assert f"  Type: {expected_kind} (declared)" in lines
    verified = peer._replace(
        hosts=("/host",), volume="confirmed", kind="hostPath", claim=None
    )
    assert "Volume: confirmed" in list(
        access.shared_lines("uid", {}, [(entry, verified)], [])
    )


def fd_observation(number, path="/data/file"):
    return {
        "fd": number,
        "path": path,
        "visible_path": path,
        "flags": 0,
        "inode": 121,
        "deleted": False,
        "superblock": 23,
        "inode_va": 412,
    }


def test_shared_inode_requires_distinct_workload_owners():
    files = {1: [(None, None, fd_observation(i)) for i in (8, 9)]}
    obs = observed(files=files)
    assert "No shared volume or file confirmed" in next(
        access.reports(metadata(), {}, obs, None)
    )
    obs.files[2] = [(None, None, fd_observation(3))]
    records = [record(), record("cid", 2, 8000)]
    assert "No shared volume or file confirmed" in next(
        access.reports(metadata(records=records), {}, obs, None)
    )
    records[1] = record("other", 2, 8000)
    assert "File inode: 121" in next(
        access.reports(metadata(records=records), {}, obs, None)
    )


@pytest.mark.parametrize(
    "path",
    ["memfd:edge-secret (deleted)", "pipe:[10]", "anon_inode:[eventfd]", "socket:[12]"],
)
def test_anonymous_fd_keeps_kernel_name_and_drops_root_attribution(path):
    raw = dict(fd_observation(8, path), visible_path="/", deleted=True)
    entry = access.opened_file(record(), raw, NS(path="/"), "app")
    assert entry.path == path and entry.mounted is None


class Writer(io.BytesIO):
    def __init__(self, name, saved):
        super().__init__()
        self.preferred_filename = name
        self.saved = saved

    def close(self):
        if not self.closed:
            self.saved[self.preferred_filename] = self.getvalue()
        super().close()


def test_per_run_export_budget_counts_bytes_files_unverified_and_empty():
    budget = recovery.ExportBudget(5, 3)
    saved = {}

    def write(content):
        return recovery.export(
            content, f"f{len(saved)}", lambda n: Writer(n, saved), budget
        )

    cached = recovery.vfs.CachedContent
    data = write(cached(5, ((0, b"ok"),), (), ((4, b"?"),)))
    assert [a["length"] for a in data["artifacts"]] == [2, 1]
    assert (budget.bytes_left, budget.files_left) == (2, 1)
    with pytest.raises(OSError, match="Run export limit"):
        write(cached(3, ((0, b"abc"),), ()))
    empty = write(cached(0, (), ()))
    assert empty["sha256"] == hashlib.sha256(b"").hexdigest()
    with pytest.raises(OSError, match="Run export limit"):
        write(cached(0, (), ()))
    assert len(saved) == 3


@pytest.mark.parametrize("short", [False, True])
def test_failed_second_range_marks_output_and_identifies_completed_range(short):
    saved = {}

    class FailingWriter(Writer):
        def write(self, raw):
            if raw == b"bad":
                super().write(raw[:1])
                if short:
                    return 1
                raise OSError("disk full")
            return super().write(raw)

    data = recovery.vfs.CachedContent(8, ((0, b"ok"), (5, b"bad")), ())
    with pytest.raises(OSError) as failure:
        recovery.export(data, "file", lambda n: FailingWriter(n, saved))
    assert saved == {"file-offset-0.bin": b"ok", "file-offset-5.bin.incomplete": b"b"}
    assert all(name in str(failure.value) for name in saved)
    assert ("Short write" if short else "disk full") in str(failure.value)


def test_summary_counts_distinct_inodes_and_preserves_failure_reasons():
    found = []
    for ino, fd in [(71, 8), (71, 9), (72, 10)]:
        result = dict(
            superblock=23,
            inode_va=ino,
            inode=ino,
            file_size=18,
            recovered_bytes=18,
            ranges=[(0, 18)],
            missing=[],
            unverified_ranges=[],
            artifacts=[],
            sha256=str(ino),
        )
        info = {"origin": "open", "path": "/dup.txt", "fd": fd}
        found.append(recovery.Artifact(record(), None, f"FD {fd}", info, result))
    for fd, reason in [(11, "page unreadable"), (12, "export failed")]:
        info = {"origin": "open", "path": "/dup.txt", "fd": fd}
        found.append(recovery.Artifact(record(), None, f"FD {fd}", info, None, reason))
    groups = artifacts.artifact_groups(found, {}, {"cid": "app"}, {})
    table, details, _ = artifacts.artifact_sections(groups, "demo", set())
    assert table == [
        ("/dup.txt", "app", "18/18, NOT RECOVERED", "COMPLETE (2 inodes), UNAVAILABLE")
    ]
    text = "\n".join(details)
    for value in ("71", "72", "page unreadable", "export failed", "PID 7490 FD 9"):
        assert value in text
    assert text.count("SHA-256") == 2


class Superblock(int):
    def get_type(self):
        return "tmpfs"


def dentry(address, parent, name, kind, target=None):
    inode = NS(
        i_sb=Superblock(23),
        i_ino=address + 100,
        vol=NS(offset=address + 1000),
        is_readable=lambda: True,
        is_valid=lambda: True,
        is_reg=kind == "file",
        is_dir=kind == "dir",
        is_link=kind == "link",
        target=target,
    )
    inode.dereference = lambda: inode
    children = []
    return NS(
        d_inode=inode,
        d_parent=parent,
        d_hash=NS(pprev=True),
        vol=NS(offset=address),
        d_name=NS(name_as_str=lambda: name),
        children=children,
        get_subdirs=lambda: iter(children),
    )


@pytest.fixture
def projection(monkeypatch):
    stamp = "..2026_12_04_12_00_00.123"
    mount, data = observation(
        "/mnt/cm", "/k/pods/uid/volumes/kubernetes.io~configmap/cm", fs="tmpfs"
    )
    data["volume_type"] = "configMap"
    mount.root = root = dentry(mount.root_dentry, 0, "cm", "dir")
    generation = dentry(50, 41, stamp, "dir")
    link = dentry(51, 41, "..data", "link", stamp)
    public = dentry(52, 41, "closed", "link", "..data/closed")
    regular = dentry(53, 50, "closed", "file")
    root.children.extend([generation, link, public])
    generation.children.append(regular)
    monkeypatch.setattr(recovery.mounts, "symlink_target", lambda inode: inode.target)
    monkeypatch.setattr(
        recovery.mounts,
        "iter_subdirs",
        lambda entry, mask, limit=65536: iter(entry.children),
    )
    monkeypatch.setattr(
        recovery.mounts,
        "dentry_name",
        lambda entry: entry.d_name.name_as_str(),
    )
    return NS(
        mount=mount,
        data=data,
        stamp=stamp,
        link=link,
        public=public,
        regular=regular,
        tree=NS(children={}, scope=(10, 1, 41)),
    )


def test_projection_alias_replaces_active_generation_only(projection):
    p = projection
    old = dentry(60, 41, "..2026_12_03_12_00_00.123", "dir")
    old.children.append(dentry(61, 60, "closed", "file"))
    p.mount.root.children.extend(
        [old, dentry(62, 41, "nested", "link", "..data/nested")]
    )
    nested = dentry(63, 50, "nested", "dir")
    nested.children.append(dentry(64, 63, "key", "file"))
    p.mount.root.children[0].children.append(nested)
    infos = [
        info for _, info in recovery.volume_files(p.tree, p.mount, "/mnt/cm", 0xFFFF)
    ]
    assert {info["path"] for info in infos} == {
        "/mnt/cm/closed",
        "/mnt/cm/nested/key",
        "/mnt/cm/..2026_12_03_12_00_00.123/closed",
    }
    assert {info.get("backing_path") for info in infos} == {
        "/mnt/cm/" + p.stamp + "/closed",
        "/mnt/cm/" + p.stamp + "/nested/key",
        None,
    }


@pytest.mark.parametrize(
    ("generation", "target", "covered"),
    [
        ("../outside", "..data/closed", False),
        ("/other", "..data/closed", False),
        ("..data", "..data/closed", False),
        (None, "..data/../outside", False),
        (None, "..data/closed", True),
        (None, "/mnt/cm/closed", False),
    ],
)
def test_projection_refuses_escapes_cycles_and_hidden_links(
    projection, generation, target, covered
):
    p = projection
    p.link.d_inode.target = generation or p.stamp
    p.public.d_inode.target = target
    if covered:
        p.tree.children[p.mount.vfs, p.public.vol.offset] = [33]
    [(_, info)] = recovery.volume_files(p.tree, p.mount, "/mnt/cm", 0xFFFF)
    assert info["path"] == "/mnt/cm/" + p.stamp + "/closed"
    assert "backing_path" not in info


def test_full_report_and_single_mode_share_volume_layer_and_logical_path(
    projection, monkeypatch
):
    p = projection
    rec = record()
    index = {1: rec}
    meta = metadata(
        [{"name": "cm", "configMap": {"name": "settings"}}],
        [{"name": "cm", "mountPath": "/mnt/cm"}],
        records=[rec],
    )
    inode = p.regular.d_inode
    fd = NS(number=8, file=83, inode=inode)
    path = "/mnt/cm/closed"
    raw = dict(fd_observation(8, path), path="/old-name")
    obs = observed([(p.mount, p.data)], {1: [(fd, p.mount, raw)]})
    obs.metadata = meta
    catalog = NS(by_task={1: p.tree}, mask=0xFFFF)
    monkeypatch.setattr(recovery.overlay, "layout", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        recovery.vfs,
        "read_inode",
        lambda inode: recovery.vfs.CachedContent(2, ((0, b"cm"),), ()),
    )
    saved = {}
    rows = list(
        recovery.rows(None, index, catalog, obs, None, lambda n: Writer(n, saved))
    )
    assert len(rows) == 2
    results = [json.loads(output.public_text(row)) for row in rows]
    assert all(
        (r["path"], r["volume"], r["layer"], r["path_scope"])
        == (path, "cm", "configMap", "container")
        for r in results
    )
    assert results[1]["backing_path"].endswith(p.stamp + "/closed")
    assert saved == {"artifact-1.bin": b"cm"}
    saved.clear()
    report = next(
        artifacts.reports(
            None, index, catalog, meta, obs, None, lambda n: Writer(n, saved)
        )
    )
    summary = report.split("[RECOVERABLE FILE ARTIFACTS]")[1].split(
        "[ARTIFACT DETAILS]"
    )[0]
    assert summary.count(path) == 1 and "2/2" in summary and "COMPLETE" in summary
    assert saved == {"artifact-1.bin": b"cm"}


def test_memfd_recovery_uses_no_volume_and_preserves_fd_path(monkeypatch):
    rec = record()
    meta = metadata(records=[rec])
    root, root_data = observation("/", fs="tmpfs")
    inode = dentry(42, 41, "anon", "file").d_inode
    raw = dict(
        fd_observation(8, "memfd:edge-secret (deleted)"), visible_path="/", deleted=True
    )
    fd = NS(number=8, file=83, inode=inode)
    obs = observed([(root, root_data)], {1: [(fd, root, raw)]})
    obs.metadata = meta
    monkeypatch.setattr(recovery.overlay, "layout", lambda module: None)
    monkeypatch.setattr(
        recovery.vfs, "read_inode", lambda i: recovery.vfs.CachedContent(0, (), ())
    )
    catalog = NS(by_task={1: NS(scope=(10, 1, 41))}, mask=0xFFFF)
    [row] = recovery.rows(None, {1: rec}, catalog, obs, None, lambda n: Writer(n, {}))
    result = json.loads(output.public_text(row))
    assert result["volume"] is None
    assert (result["path"], result["layer"], result["path_scope"]) == (
        raw["path"],
        "anonymous memory (memfd)",
        "FD path",
    )


def test_missing_or_conflicting_env_copy_keeps_declared_mount():
    mp = {"name": "data", "mountPath": "/data", "subPathExpr": "$(DIR)"}
    meta = metadata(
        [{"name": "data", "hostPath": {"path": "/src"}}],
        [mp],
        [{"name": "DIR", "value": "logs"}],
    )
    copy = deepcopy(meta.pods["uid"])
    env = copy["spec"]["containers"][0]["env"]
    env.clear()
    meta.observations["uid"].append(copy)
    assert (
        volumes.pod_declarations(meta, "uid")[1]["app", "/data"]["resolvedSubPath"]
        == "logs"
    )
    env.append({"name": "DIR", "value": "other"})
    spec = volumes.pod_declarations(meta, "uid")[1]["app", "/data"]
    assert spec["name"] == "data" and spec["resolvedSubPath"] is None
    assert "unresolved subPathExpr" in next(volumes.reports(meta, {}, observed(), None))


def test_full_mount_observations_join_projected_and_merged_usr():
    decls = [
        {"name": "token"},
        {"name": "modules", "hostPath": {"path": "/lib/modules"}},
    ]
    mps = [
        {"name": "token", "mountPath": "/token"},
        {"name": "modules", "mountPath": "/mods"},
    ]
    meta = metadata(decls, mps)
    mounts = {}
    paths = {}
    aliases = {}
    for vfs, (path, alias) in enumerate(
        [
            ("/token", "/k/pods/uid/volumes/kubernetes.io~projected/token"),
            ("/mods", "/usr/lib/modules"),
        ],
        1,
    ):
        mount, _ = observation(path, vfs=vfs)
        mount.root_dentry = vfs + 20
        mount.info = NS(
            mnt_id=vfs,
            st_dev="0:4",
            mnt_type="ext4",
            mnt_root_path=alias,
            mnt_opts=("rw",),
            sb_opts=("rw",),
        )
        mounts[vfs] = mount
        paths[vfs] = path
        aliases[mount.root_dentry] = [alias]
    tree = NS(mounts=mounts, scope=(1, 1, 41), visible=lambda ptr, root: paths[ptr])
    catalog = NS(by_task={1: tree}, aliases=lambda sb, root: aliases[root])
    obs = storage.Observations({1: record()}, catalog, meta, None)
    token, modules = [data for _, data in obs.mounts[1]]
    assert (token["volume_name"], token["volume_type"]) == ("token", "projected")
    assert modules["declared_host_path_visible"] is True


def test_one_summary_per_path_across_containers_keeps_all_details():
    result = dict(
        superblock=23,
        inode_va=42,
        inode=123,
        recovered_bytes=0,
        file_size=0,
        ranges=[],
        missing=[],
        unverified_ranges=[],
        artifacts=[],
        sha256="empty",
    )
    info = {"origin": "open", "path": "/shared"}
    found = [
        recovery.Artifact(record(cid), None, "FD 1", info, result)
        for cid in ("c1", "c2")
    ]
    groups = artifacts.artifact_groups(found, {}, {"c1": "reader", "c2": "writer"}, {})
    table, details, _ = artifacts.artifact_sections(groups, "demo", set())
    assert table == [("/shared", "reader, writer", "0/0", "COMPLETE")]
    assert sum("Container ID" in line for line in details) == 2


def test_failed_export_with_volatility_cli_is_flagged_and_not_retried(
    projection, monkeypatch, tmp_path
):
    from volatility3 import cli

    p = projection
    rec = record()
    meta = metadata(records=[rec])
    fd = NS(number=8, file=80, inode=p.regular.d_inode)
    obs = observed(
        [(p.mount, p.data)], {1: [(fd, p.mount, fd_observation(8, "/mnt/cm/closed"))]}
    )
    obs.metadata = meta
    command_line = cli.CommandLine()
    command_line.output_dir = str(tmp_path)
    handler = command_line.file_handler_class_factory()

    def opener(name):
        out = handler(name)
        if "offset-5" in name:
            write = out.write
            out.write = lambda data: write(data[:1])
        return out

    monkeypatch.setattr(recovery.overlay, "layout", lambda module: None)
    monkeypatch.setattr(
        recovery.vfs,
        "read_inode",
        lambda inode: recovery.vfs.CachedContent(8, ((0, b"ok"), (5, b"bad")), ()),
    )
    rows = list(
        recovery.rows(
            None, {1: rec}, NS(by_task={1: p.tree}, mask=0xFFFF), obs, None, opener
        )
    )
    assert {f.name: f.read_bytes() for f in tmp_path.iterdir()} == {
        "artifact-1-offset-0.bin": b"ok",
        "artifact-1-offset-5.bin.incomplete": b"b",
    }
    errors = [
        json.loads(output.public_text(r)) for r in rows if r.field == "export_error"
    ]
    assert len(errors) == 2 and errors[0] == errors[1]
    assert "Short write" in errors[0]["error"] and ".incomplete" in errors[0]["error"]
