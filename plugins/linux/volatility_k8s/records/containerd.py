"""Join containerd v1 CRI metadata and OCI specs using full Pod, sandbox and container IDs."""

import json
import re

FULL_ID = re.compile("[0-9a-f]{64}")
UID = re.compile("[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
CRI_MARK = b'{"Version":"v1","Metadata":{'


def valid(pattern, value):
    return isinstance(value, str) and bool(pattern.fullmatch(value))


def identity(uid, cid, sid, ns, name, container, attempt):
    if (
        valid(UID, uid)
        and valid(FULL_ID, cid)
        and valid(FULL_ID, sid)
        and all(isinstance(v, str) and v for v in (ns, name))
    ):
        return uid, cid, sid, ns, name, container, attempt


def cri(obj):
    if obj.get("Version") != "v1":
        return
    meta = obj.get("Metadata", {})
    cfg = meta.get("Config", {})
    attrs, labels = cfg.get("metadata", {}), cfg.get("labels", {})
    sid = meta.get("SandboxID")
    uid = labels.get("io.kubernetes.pod.uid")
    if sid:
        return identity(
            uid,
            meta.get("ID"),
            sid,
            labels.get("io.kubernetes.pod.namespace"),
            labels.get("io.kubernetes.pod.name"),
            attrs.get("name"),
            attrs.get("attempt"),
        )
    if attrs.get("uid") == uid:
        return identity(
            uid,
            meta.get("ID"),
            meta.get("ID"),
            attrs.get("namespace"),
            attrs.get("name"),
            None,
            attrs.get("attempt"),
        )


def oci(obj, cid):
    attrs = obj.get("annotations", {})

    def annotation(name):
        return attrs.get("io.kubernetes.cri." + name)

    typ = annotation("container-type")
    if typ not in ("sandbox", "container"):
        return
    sid = cid if typ == "sandbox" else annotation("sandbox-id")
    return identity(
        annotation("sandbox-uid"),
        cid,
        sid,
        annotation("sandbox-namespace"),
        annotation("sandbox-name"),
        annotation("container-name"),
        None,
    )


def status(obj):
    data = obj if obj.get("Version") == "v1" else obj.get("status", {})
    pid, finish = data.get("Pid"), data.get("FinishedAt")
    if type(pid) is not int or type(finish) is not int:
        return
    if pid == 0 and finish > 0 and type(data.get("ExitCode")) is int:
        return "terminated", pid, data["ExitCode"]
    if (
        pid > 0
        and finish == 0
        and isinstance(data.get("StartedAt"), int)
        and data["StartedAt"] > 0
    ):
        return "running", pid, None


def declared_security(spec):
    def object_field(obj, key):
        child = obj.get(key) if isinstance(obj, dict) else None
        return child if isinstance(child, dict) else {}

    process = object_field(spec, "process")
    user = object_field(process, "user")
    result = {
        "oci_" + name: user[name]
        for name in ("uid", "gid")
        if type(user.get(name)) is int and 0 <= user[name] < 1 << 32
    }
    if type(process.get("noNewPrivileges")) is bool:
        result["oci_no_new_privileges"] = int(process["noNewPrivileges"])
    sets = object_field(process, "capabilities")
    for name in ("effective", "permitted", "bounding", "inheritable", "ambient"):
        caps = sets.get(name)
        if isinstance(caps, list) and all(isinstance(cap, str) and cap for cap in caps):
            result["oci_capabilities_" + name] = json.dumps(sorted(caps))
    seccomp = object_field(object_field(spec, "linux"), "seccomp")
    action = seccomp.get("defaultAction")
    if isinstance(action, str) and action:
        result["oci_seccomp_default_action"] = action
    return result
