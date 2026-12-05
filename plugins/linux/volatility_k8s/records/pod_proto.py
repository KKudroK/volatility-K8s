"""Project core/v1 Pod fields onto their Kubernetes JSON names.

Field numbers and embedded types come from k8s.io/api and apimachinery v0.34.2
generated.proto. A string names a string field. A (name, type) pair describes
other fields, a list denotes repetition, and None names an embedded Go struct
whose fields Kubernetes flattens in JSON.
"""

from datetime import datetime, timedelta, timezone


def varint(data, pos):
    number = 0
    for shift in range(0, 70, 7):
        byte = data[pos]
        pos += 1
        number |= (byte & 127) << shift
        if byte < 128:
            return number, pos
    raise ValueError("oversized protobuf varint")


def signed(raw, bits):
    if type(raw) is not int or not 0 <= raw < 1 << 64:
        raise ValueError("invalid protobuf integer")
    # Writers can sign-extend negative int32 values to a ten-byte varint.
    if raw >= 1 << 63:
        raw -= 1 << 64
    elif bits == 32 and 1 << 31 <= raw < 1 << 32:
        raw -= 1 << 32
    limit = 1 << (bits - 1)
    if not -limit <= raw < limit:
        raise ValueError("out-of-range signed integer")
    return raw


def timestamp(record, microseconds=False):
    # metav1.Time marshals its zero time as an empty message. Its Go codec
    # intentionally ignores nanos, matching metav1.Time's JSON precision.
    seconds = record.get(1)
    if not seconds:
        return None
    if len(seconds) != 1:
        raise ValueError("ambiguous timestamp")
    fraction = 0
    if microseconds:
        nanos = record.get(2, [0])
        if len(nanos) != 1 or type(nanos[0]) is not int or not 0 <= nanos[0] < 10**9:
            return None
        fraction = nanos[0] // 1000
    try:
        instant = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(
            seconds=signed(seconds[0], 64), microseconds=fraction
        )
    except OverflowError:
        return None
    return instant.isoformat(
        timespec="microseconds" if microseconds else "seconds"
    ).replace("+00:00", "Z")


def project(record, schema, fields):
    def decode(raw, shape):
        if shape is str:
            return raw.decode()
        if shape is bool:
            return bool(raw) if raw in (0, 1) else None
        if shape in ("int32", "int64"):
            return signed(raw, 32 if shape == "int32" else 64)
        children = fields(raw)
        if shape in ("Time", "MicroTime"):
            return timestamp(children, microseconds=shape == "MicroTime")
        if shape == "Quantity":
            values = children.get(1, ())
            return values[0].decode() if len(values) == 1 else None
        return project(children, shape, fields)

    result = {}
    for number, raw_values in record.items():
        if number not in schema:
            continue
        entry = schema[number]
        name, shape = (entry, str) if isinstance(entry, str) else entry
        if isinstance(shape, list):
            value = []
            for raw in raw_values:
                if shape[0] in ("int32", "int64") and isinstance(raw, bytes):
                    # Repeated numeric fields can also be packed into one wire value.
                    pos = 0
                    while pos < len(raw):
                        item, pos = varint(raw, pos)
                        value.append(decode(item, shape[0]))
                else:
                    value.append(decode(raw, shape[0]))
        elif shape in ("stringMap", "quantityMap"):
            value = {}
            for raw in raw_values:
                pair = fields(raw)
                if len(pair.get(1, ())) != 1 or len(pair.get(2, ())) != 1:
                    continue
                key = pair[1][0].decode()
                if key in value:
                    raise ValueError("duplicate map key")
                item = decode(pair[2][0], str if shape == "stringMap" else "Quantity")
                if item is not None:
                    value[key] = item
            if not value:
                continue
        else:
            if len(raw_values) != 1:
                raise ValueError("duplicate singular protobuf field")
            value = decode(raw_values[0], shape)
        if name is None:
            result.update(value)
        elif value is not None:
            result[name] = value
    return result


LOCAL_REF = {1: "name"}
FIELD_REF = {1: "apiVersion", 2: "fieldPath"}
RESOURCE_FIELD_REF = {1: "containerName", 2: "resource", 3: ("divisor", "Quantity")}
KEY_REF = {1: (None, LOCAL_REF), 2: "key", 3: ("optional", bool)}
ENV_SOURCE = {
    1: ("fieldRef", FIELD_REF),
    2: ("resourceFieldRef", RESOURCE_FIELD_REF),
    3: ("configMapKeyRef", KEY_REF),
    4: ("secretKeyRef", KEY_REF),
    5: ("fileKeyRef", {1: "volumeName", 2: "path", 3: "key", 4: ("optional", bool)}),
}
ENV_REF = {1: (None, LOCAL_REF), 2: ("optional", bool)}
PORT = {
    1: "name",
    2: ("hostPort", "int32"),
    3: ("containerPort", "int32"),
    4: "protocol",
    5: "hostIP",
}
MOUNT = {
    1: "name",
    2: ("readOnly", bool),
    3: "mountPath",
    4: "subPath",
    5: "mountPropagation",
    6: "subPathExpr",
    7: "recursiveReadOnly",
}
RESOURCES = {1: ("limits", "quantityMap"), 2: ("requests", "quantityMap")}
SUPPLEMENTAL_GROUPS = ["int64"]
CAPABILITY_NAMES = [str]
CAPABILITIES = {1: ("add", CAPABILITY_NAMES), 2: ("drop", CAPABILITY_NAMES)}
SECCOMP_PROFILE = {1: "type", 2: "localhostProfile"}
SELINUX_OPTIONS = {1: "user", 2: "role", 3: "type", 4: "level"}
SECURITY = {
    1: ("capabilities", CAPABILITIES),
    2: ("privileged", bool),
    3: ("seLinuxOptions", SELINUX_OPTIONS),
    6: ("readOnlyRootFilesystem", bool),
    12: ("appArmorProfile", SECCOMP_PROFILE),
    4: ("runAsUser", "int64"),
    7: ("allowPrivilegeEscalation", bool),
    8: ("runAsGroup", "int64"),
    11: ("seccompProfile", SECCOMP_PROFILE),
}
POD_SECURITY = {
    1: ("seLinuxOptions", SELINUX_OPTIONS),
    4: ("supplementalGroups", SUPPLEMENTAL_GROUPS),
    5: ("fsGroup", "int64"),
    11: ("appArmorProfile", SECCOMP_PROFILE),
    2: ("runAsUser", "int64"),
    6: ("runAsGroup", "int64"),
    10: ("seccompProfile", SECCOMP_PROFILE),
}
CONTAINER = {
    1: "name",
    2: "image",
    3: ("command", [str]),
    4: ("args", [str]),
    5: "workingDir",
    6: ("ports", [PORT]),
    7: ("env", [{1: "name", 2: "value", 3: ("valueFrom", ENV_SOURCE)}]),
    8: ("resources", RESOURCES),
    9: ("volumeMounts", [MOUNT]),
    15: ("securityContext", SECURITY),
    19: (
        "envFrom",
        [{1: "prefix", 2: ("configMapRef", ENV_REF), 3: ("secretRef", ENV_REF)}],
    ),
    24: "restartPolicy",
}
STATE = {
    1: ("waiting", {1: "reason", 2: "message"}),
    2: ("running", {1: ("startedAt", "Time")}),
    3: (
        "terminated",
        {
            1: ("exitCode", "int32"),
            2: ("signal", "int32"),
            3: "reason",
            4: "message",
            5: ("startedAt", "Time"),
            6: ("finishedAt", "Time"),
            7: "containerID",
        },
    ),
}
CONTAINER_STATUS = {
    1: "name",
    2: ("state", STATE),
    3: ("lastState", STATE),
    4: ("ready", bool),
    5: ("restartCount", "int32"),
    6: "image",
    7: "imageID",
    8: "containerID",
    9: ("started", bool),
}
CONDITION = {
    1: "type",
    2: "status",
    3: ("lastProbeTime", "Time"),
    4: ("lastTransitionTime", "Time"),
    5: "reason",
    6: "message",
}
STATUS = {
    1: "phase",
    2: ("conditions", [CONDITION]),
    3: "message",
    4: "reason",
    5: "hostIP",
    6: "podIP",
    7: ("startTime", "Time"),
    8: ("containerStatuses", [CONTAINER_STATUS]),
    9: "qosClass",
    10: ("initContainerStatuses", [CONTAINER_STATUS]),
    11: "nominatedNodeName",
    12: ("podIPs", [{1: "ip"}]),
    13: ("ephemeralContainerStatuses", [CONTAINER_STATUS]),
    16: ("hostIPs", [{1: "ip"}]),
}
OWNER_REF = {
    1: "kind",
    3: "name",
    4: "uid",
    5: "apiVersion",
    6: ("controller", bool),
    7: ("blockOwnerDeletion", bool),
}
METADATA = {
    1: "name",
    3: "namespace",
    5: "uid",
    6: "resourceVersion",
    8: ("creationTimestamp", "Time"),
    9: ("deletionTimestamp", "Time"),
    10: ("deletionGracePeriodSeconds", "int64"),
    11: ("labels", "stringMap"),
    12: ("annotations", "stringMap"),
    13: ("ownerReferences", [OWNER_REF]),
}
ITEMS = [{1: "key", 2: "path", 3: ("mode", "int32")}]
KEYS_PROJECTION = {1: (None, LOCAL_REF), 2: ("items", ITEMS), 4: ("optional", bool)}
DOWNWARD = {
    1: (
        "items",
        [
            {
                1: "path",
                2: ("fieldRef", FIELD_REF),
                3: ("resourceFieldRef", RESOURCE_FIELD_REF),
                4: ("mode", "int32"),
            }
        ],
    )
}
LABEL_SELECTOR = {
    1: ("matchLabels", "stringMap"),
    2: ("matchExpressions", [{1: "key", 2: "operator", 3: ("values", [str])}]),
}
PROJECTION = {
    1: ("secret", KEYS_PROJECTION),
    2: ("downwardAPI", DOWNWARD),
    3: ("configMap", KEYS_PROJECTION),
    4: (
        "serviceAccountToken",
        {1: "audience", 2: ("expirationSeconds", "int64"), 3: "path"},
    ),
    5: (
        "clusterTrustBundle",
        {
            1: "name",
            2: "signerName",
            3: ("labelSelector", LABEL_SELECTOR),
            4: "path",
            5: ("optional", bool),
        },
    ),
    6: (
        "podCertificate",
        {
            1: "signerName",
            2: "keyType",
            3: ("maxExpirationSeconds", "int32"),
            4: "credentialBundlePath",
            5: "keyPath",
            6: "certificateChainPath",
        },
    ),
}
CLAIM_SPEC = {
    1: ("accessModes", [str]),
    2: ("resources", RESOURCES),
    3: "volumeName",
    4: ("selector", LABEL_SELECTOR),
    5: "storageClassName",
    6: "volumeMode",
}
PVC_TEMPLATE = {1: ("metadata", METADATA), 2: ("spec", CLAIM_SPEC)}
CLAIM = {
    2: ("spec", CLAIM_SPEC),
    3: (
        "status",
        {1: "phase", 2: ("accessModes", [str]), 3: ("capacity", "quantityMap")},
    ),
}
PV_SOURCE = {
    3: ("hostPath", {1: "path", 2: "type"}),
    5: ("nfs", {1: "server", 2: "path", 3: ("readOnly", bool)}),
    20: ("local", {1: "path", 2: "fsType"}),
    22: (
        "csi",
        {
            1: "driver",
            2: "volumeHandle",
            3: ("readOnly", bool),
            4: "fsType",
        },
    ),
}
PERSISTENT_VOLUME = {
    2: (
        "spec",
        {
            1: ("capacity", "quantityMap"),
            2: (None, PV_SOURCE),
            3: ("accessModes", [str]),
            4: ("claimRef", {1: "kind", 2: "namespace", 3: "name", 4: "uid"}),
            6: "storageClassName",
            8: "volumeMode",
        },
    ),
    3: ("status", {1: "phase"}),
}
VOLUME_SOURCE = {
    1: ("hostPath", {1: "path", 2: "type"}),
    2: ("emptyDir", {1: "medium", 2: ("sizeLimit", "Quantity")}),
    3: (
        "gcePersistentDisk",
        {1: "pdName", 2: "fsType", 3: ("partition", "int32"), 4: ("readOnly", bool)},
    ),
    4: (
        "awsElasticBlockStore",
        {1: "volumeID", 2: "fsType", 3: ("partition", "int32"), 4: ("readOnly", bool)},
    ),
    5: ("gitRepo", {1: "repository", 2: "revision", 3: "directory"}),
    6: (
        "secret",
        {
            1: "secretName",
            2: ("items", ITEMS),
            3: ("defaultMode", "int32"),
            4: ("optional", bool),
        },
    ),
    7: ("nfs", {1: "server", 2: "path", 3: ("readOnly", bool)}),
    8: (
        "iscsi",
        {
            1: "targetPortal",
            2: "iqn",
            3: ("lun", "int32"),
            4: "iscsiInterface",
            5: "fsType",
            6: ("readOnly", bool),
            7: ("portals", [str]),
            8: ("chapAuthDiscovery", bool),
            11: ("chapAuthSession", bool),
            10: ("secretRef", LOCAL_REF),
            12: "initiatorName",
        },
    ),
    9: ("glusterfs", {1: "endpoints", 2: "path", 3: ("readOnly", bool)}),
    10: ("persistentVolumeClaim", {1: "claimName", 2: ("readOnly", bool)}),
    11: (
        "rbd",
        {
            1: ("monitors", [str]),
            2: "image",
            3: "fsType",
            4: "pool",
            5: "user",
            6: "keyring",
            7: ("secretRef", LOCAL_REF),
            8: ("readOnly", bool),
        },
    ),
    12: (
        "flexVolume",
        {
            1: "driver",
            2: "fsType",
            3: ("secretRef", LOCAL_REF),
            4: ("readOnly", bool),
            5: ("options", "stringMap"),
        },
    ),
    13: (
        "cinder",
        {
            1: "volumeID",
            2: "fsType",
            3: ("readOnly", bool),
            4: ("secretRef", LOCAL_REF),
        },
    ),
    14: (
        "cephfs",
        {
            1: ("monitors", [str]),
            2: "path",
            3: "user",
            4: "secretFile",
            5: ("secretRef", LOCAL_REF),
            6: ("readOnly", bool),
        },
    ),
    15: ("flocker", {1: "datasetName", 2: "datasetUUID"}),
    16: ("downwardAPI", {**DOWNWARD, 2: ("defaultMode", "int32")}),
    17: (
        "fc",
        {
            1: ("targetWWNs", [str]),
            2: ("lun", "int32"),
            3: "fsType",
            4: ("readOnly", bool),
            5: ("wwids", [str]),
        },
    ),
    18: ("azureFile", {1: "secretName", 2: "shareName", 3: ("readOnly", bool)}),
    19: ("configMap", {**KEYS_PROJECTION, 3: ("defaultMode", "int32")}),
    20: (
        "vsphereVolume",
        {1: "volumePath", 2: "fsType", 3: "storagePolicyName", 4: "storagePolicyID"},
    ),
    21: (
        "quobyte",
        {
            1: "registry",
            2: "volume",
            3: ("readOnly", bool),
            4: "user",
            5: "group",
            6: "tenant",
        },
    ),
    22: (
        "azureDisk",
        {
            1: "diskName",
            2: "diskURI",
            3: "cachingMode",
            4: "fsType",
            5: ("readOnly", bool),
            6: "kind",
        },
    ),
    23: ("photonPersistentDisk", {1: "pdID", 2: "fsType"}),
    26: ("projected", {1: ("sources", [PROJECTION]), 2: ("defaultMode", "int32")}),
    24: ("portworxVolume", {1: "volumeID", 2: "fsType", 3: ("readOnly", bool)}),
    25: (
        "scaleIO",
        {
            1: "gateway",
            2: "system",
            3: ("secretRef", LOCAL_REF),
            4: ("sslEnabled", bool),
            5: "protectionDomain",
            6: "storagePool",
            7: "storageMode",
            8: "volumeName",
            9: "fsType",
            10: ("readOnly", bool),
        },
    ),
    27: (
        "storageos",
        {
            1: "volumeName",
            2: "volumeNamespace",
            3: "fsType",
            4: ("readOnly", bool),
            5: ("secretRef", LOCAL_REF),
        },
    ),
    28: (
        "csi",
        {
            1: "driver",
            2: ("readOnly", bool),
            3: "fsType",
            4: ("volumeAttributes", "stringMap"),
            5: ("nodePublishSecretRef", LOCAL_REF),
        },
    ),
    29: ("ephemeral", {1: ("volumeClaimTemplate", PVC_TEMPLATE)}),
    30: ("image", {1: "reference", 2: "pullPolicy"}),
}
TOLERATION = {
    1: "key",
    2: "operator",
    3: "value",
    4: "effect",
    5: ("tolerationSeconds", "int64"),
}
SPEC = {
    1: ("volumes", [{1: "name", 2: (None, VOLUME_SOURCE)}]),
    2: ("containers", [CONTAINER]),
    6: "dnsPolicy",
    7: ("nodeSelector", "stringMap"),
    8: "serviceAccountName",
    10: "nodeName",
    11: ("hostNetwork", bool),
    12: ("hostPID", bool),
    13: ("hostIPC", bool),
    27: ("shareProcessNamespace", bool),
    14: ("securityContext", POD_SECURITY),
    20: ("initContainers", [CONTAINER]),
    22: ("tolerations", [TOLERATION]),
    24: "priorityClassName",
    25: ("priority", "int32"),
    26: (
        "dnsConfig",
        {
            1: ("nameservers", [str]),
            2: ("searches", [str]),
            3: ("options", [{1: "name", 2: "value"}]),
        },
    ),
    29: "runtimeClassName",
    34: ("ephemeralContainers", [{1: (None, CONTAINER), 2: "targetContainerName"}]),
}
POD = {1: ("metadata", METADATA), 2: ("spec", SPEC), 3: ("status", STATUS)}
