"""Normalize sandbox network facts from CRI, OCI and libcni cache records."""

import base64
import ipaddress
import json
import re

from volatility3.plugins.linux.volatility_k8s.records import containerd

# CRI-O v1.32 pkg/annotations/internal.go and server/sandbox_run_linux.go.
CRIO = "io.kubernetes.cri-o."
CRIO_FILE = re.compile(r"/overlay-containers/([0-9a-f]{64})/userdata/config\.json$")
CACHE_FILE = re.compile(r"/results/[^/]+-([0-9a-f]{64})-[^/]+$")
STATUS_MARKERS = (b'{"status":{"id":"', b'{"id":"')


def ip(value):
    if isinstance(value, str):
        try:
            return str(ipaddress.ip_interface(value).ip)
        except ValueError:
            return None


def addresses(values):
    if isinstance(values, (list, tuple)):
        return tuple(dict.fromkeys(addr for value in values if (addr := ip(value))))
    return ()


def crio_container_oci(obj, cid):
    # CRI-O internal/factory/container/container.go stores kubelet labels both
    # as a JSON object and flattened onto the spec (v1.32 and current main).
    attrs = obj.get("annotations") if isinstance(obj, dict) else None
    if not isinstance(attrs, dict) or (
        attrs.get("io.container.manager") != "cri-o"
        or attrs.get(CRIO + "ContainerType") != "container"
        or attrs.get(CRIO + "ContainerID") != cid
    ):
        return
    sid = attrs.get(CRIO + "SandboxID")
    if sid == cid:
        return
    try:
        labels = json.loads(attrs.get(CRIO + "Labels", "{}"))
        metadata = json.loads(attrs.get(CRIO + "Metadata", "{}"))
    except (TypeError, ValueError):
        return
    if not isinstance(labels, dict) or not isinstance(metadata, dict):
        return
    keys = (
        "io.kubernetes.pod.uid",
        "io.kubernetes.pod.namespace",
        "io.kubernetes.pod.name",
        "io.kubernetes.container.name",
    )
    if any(
        key in labels and key in attrs and labels[key] != attrs[key] for key in keys
    ):
        return
    uid, namespace, pod, name = (labels.get(key, attrs.get(key)) for key in keys)
    if name is not None and metadata.get("name", name) != name:
        return
    name = metadata.get("name", name)
    if name is not None and (not isinstance(name, str) or not name):
        return
    attempt = metadata.get("attempt")
    if type(attempt) is not int or not 0 <= attempt < 1 << 32:
        attempt = None
    return containerd.identity(uid, cid, sid, namespace, pod, name, attempt)


def crio_oci(obj, cid, *, network=True):
    attr = obj.get("annotations") or {}
    if (
        attr.get("io.container.manager") != "cri-o"
        or attr.get(CRIO + "ContainerType") != "sandbox"
    ):
        return None, None
    if attr.get(CRIO + "SandboxID") != cid or attr.get(CRIO + "ContainerID") != cid:
        return None, None
    try:
        metadata = json.loads(attr.get(CRIO + "Metadata"))
    except (TypeError, ValueError):
        return None, None
    if not isinstance(metadata, dict):
        return None, None
    if (attr.get(CRIO + "KubeName"), attr.get(CRIO + "Namespace")) != (
        metadata.get("name"),
        metadata.get("namespace"),
    ):
        return None, None
    identity = containerd.identity(
        metadata.get("uid"),
        cid,
        cid,
        metadata.get("namespace"),
        metadata.get("name"),
        None,
        metadata.get("attempt"),
    )
    if not identity:
        return None, None
    if not network:
        return identity, None
    fact = {"runtime": "CRI-O"}
    if attr.get(CRIO + "CNIResult"):
        try:
            result = json.loads(attr[CRIO + "CNIResult"])
        except (ValueError, TypeError):
            return identity, None
        if not isinstance(result, dict) or any(
            not isinstance(result.get(k, []), list) for k in ("interfaces", "ips")
        ):
            return identity, None
        namespace_paths = {
            ns["path"]
            for ns in (obj.get("linux") or {}).get("namespaces", ())
            if isinstance(ns, dict)
            and ns.get("type") == "network"
            and isinstance(ns.get("path"), str)
            and ns["path"]
        }
        if not namespace_paths:
            namespace_paths = {
                iface["sandbox"]
                for iface in result.get("interfaces") or ()
                if isinstance(iface, dict)
                and isinstance(iface.get("sandbox"), str)
                and iface["sandbox"]
            }
        if len(namespace_paths) == 1:
            fact["netns_path"] = namespace = next(iter(namespace_paths))
            fact["cni_result_ips"] = cni_ips(result, netns=namespace)
    return identity, fact


def containerd_metadata(obj):
    meta = obj["Metadata"]
    return {
        "runtime": "containerd",
        "ips": addresses((meta.get("IP"), *(meta.get("AdditionalIPs") or ()))),
        "netns_path": meta.get("NetNSPath"),
        "handler": meta.get("RuntimeHandler"),
    }


def cri_status(obj, runtime):
    status = obj.get("status", obj)
    meta, network = status.get("metadata"), status.get("network")
    created = status.get("created_at", status.get("createdAt"))
    sid = status.get("id")
    if not (
        isinstance(meta, dict)
        and isinstance(network, dict)
        and containerd.valid(containerd.FULL_ID, sid)
        and containerd.valid(containerd.UID, meta.get("uid"))
        and isinstance(created, (str, int))
        and str(created).isdecimal()
        and int(created) > 0
        and all(isinstance(meta.get(k), str) and meta[k] for k in ("name", "namespace"))
    ):
        return
    additional = network.get("additional_ips", network.get("additionalIps")) or ()
    fact = {
        "runtime": runtime,
        "identity": containerd.identity(
            meta["uid"],
            sid,
            sid,
            meta["namespace"],
            meta["name"],
            None,
            meta.get("attempt"),
        ),
        "ips": addresses(
            (
                network.get("ip"),
                *(entry.get("ip") for entry in additional if isinstance(entry, dict)),
            )
        ),
    }
    state = status.get("state")
    if type(state) in (str, int):
        fact["state"] = {
            0: "READY",
            1: "NOT READY",
            "SANDBOX_READY": "READY",
            "SANDBOX_NOTREADY": "NOT READY",
        }.get(state)
    return fact["identity"][0], sid, fact


def cni_ips(result, interface=None, netns=None):
    interfaces = result.get("interfaces") or ()
    ips = []
    for entry in result.get("ips") or ():
        if not isinstance(entry, dict):
            continue
        if "interface" not in entry and interface is not None:
            # The cache filename and payload establish the attachment; no interface index was recorded.
            ips.append(entry.get("address"))
            continue
        index = entry.get("interface")
        if type(index) is not int or not 0 <= index < len(interfaces):
            continue
        iface = interfaces[index]
        if not isinstance(iface, dict) or not iface.get("sandbox"):
            continue
        if (
            interface is not None
            and iface.get("name") != interface
            or netns is not None
            and iface["sandbox"] != netns
        ):
            continue
        ips.append(entry.get("address"))
    return addresses(ips)


def cni_cache(raw, sid, path):
    # CNI libcni/api.go cachedInfo. The filename and payload both name
    # the attachment, including the sandbox ID and interface.
    obj = json.loads(raw)
    name, iface = obj.get("networkName"), obj.get("ifName")
    if (
        obj.get("kind") != "cniCacheV1"
        or obj.get("containerId") != sid
        or not all(isinstance(v, str) and v for v in (name, iface))
        or path.rsplit("/", 1)[1] != f"{name}-{sid}-{iface}"
    ):
        return
    config = json.loads(base64.b64decode(obj["config"], validate=True))
    if config.get("name") != name:
        return
    plugins = config.get("plugins", [config])
    types = tuple(
        p["type"]
        for p in plugins
        if isinstance(p, dict) and isinstance(p.get("type"), str) and p["type"]
    )
    return {
        "cni": types,
        "cni_network": name,
        "cni_interface": iface,
        "netns_path": obj.get("netns"),
        "cni_result_ips": cni_ips(
            obj.get("result") or {}, iface, obj.get("netns") or None
        ),
    }
