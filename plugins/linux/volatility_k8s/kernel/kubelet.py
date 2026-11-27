"""Read a custom cgroupfs root from the node kubelet's launch arguments."""

from volatility3.framework.objects import utility
from volatility3.framework.symbols import linux
from volatility3.plugins.linux.volatility_k8s import kernel
from volatility3.plugins.linux.volatility_k8s.kernel import tasks


# Kubernetes v1.37.1 BoolVar declarations in cmd/kubelet/app/options/options.go
# and staging/src/k8s.io/component-base/logs/api/v1/options.go.
_BOOL_FLAGS = {
    "--anonymous-auth",
    "--authentication-token-webhook",
    "--cgroups-per-qos",
    "--contention-profiling",
    "--cpu-cfs-quota",
    "--enable-controller-attach-detach",
    "--enable-debugging-handlers",
    "--enable-server",
    "--exit-on-lock-contention",
    "--experimental-allocatable-ignore-eviction",
    "--fail-cgroupv1",
    "--fail-swap-on",
    "--kernel-memcg-notification",
    "--local-storage-capacity-isolation",
    "--log-json-split-stream",
    "--log-text-split-stream",
    "--make-iptables-util-chains",
    "--protect-kernel-defaults",
    "--register-node",
    "--rotate-certificates",
    "--rotate-server-certificates",
    "--runonce",
    "--seccomp-default",
    "--serialize-image-pulls",
}
_TRUE_VALUES = {"1", "t", "T", "true", "True", "TRUE"}
_BOOL_VALUES = _TRUE_VALUES | {"0", "f", "F", "false", "False", "FALSE"}


def _launch_root(args):
    root = None
    args = iter(args)
    for arg in args:
        if arg == "--":
            return root if next(args, None) is None else None
        name, equals, value = arg.partition("=")
        if not name.startswith("-") or name in ("-", "--", "-h", "--help", "--version"):
            return None
        if name in _BOOL_FLAGS:
            # pflag uses true for a bare BoolVar and leaves the next token alone.
            if not equals:
                value = "true"
            if value not in _BOOL_VALUES or (
                name == "--cgroups-per-qos" and value not in _TRUE_VALUES
            ):
                return None
        elif not equals:
            # An option with unknown arity may consume even the next "--flag"
            # as a string. Only use option boundaries we can establish.
            value = next(args, None)
            if value is None or value.startswith("-"):
                return None
        if name == "--cgroup-root":
            if not value.startswith("/") or not value.isprintable():
                return None
            if value != "/" and any(
                part in ("", ".", "..") or len(part.encode()) > 255
                for part in value[1:].split("/")
            ):
                return None
            if root is not None and root != value:
                return None
            root = value
        elif name == "--cgroup-driver" and value != "cgroupfs":
            return None
        elif "_" in name and name.replace("_", "-") in (
            "--cgroup-root",
            "--cgroup-driver",
            "--cgroups-per-qos",
        ):
            return None
    return root


def _mount_scope(task):
    return (
        int(task.nsproxy.mnt_ns),
        int(task.fs.get_root_mnt()),
        int(task.fs.get_root_dentry()),
    )


def _host_context(record, init):
    groups = {p.path: p.address for p in record.paths}
    if groups.keys() == {"/"}:
        if init is not None and int(record.task.cred.euid.val) == 0:
            scope = _mount_scope(record.task)
            if all(scope) and scope == _mount_scope(init.task):
                return (
                    f"host PID 1 mount namespace and filesystem root ({init.location})"
                )
        return None
    # Systemd encodes every parent slice into its child unit's name.
    service = next((p for p in groups if p.endswith("/kubelet.service")), None)
    if not service or not service.startswith("/"):
        return None
    parents = service.split("/")[1:-1]
    if parents:
        names = parents[-1].rsplit(".", 1)[0].split("-")
        units = ["-".join(names[:i]) + ".slice" for i in range(1, len(names) + 1)]
        if not all(names) or parents != units:
            return None
    if all(
        path == "/" or path == service or service.startswith(path + "/")
        for path in groups
    ):
        return f"{service} at cgroup VA {groups[service]:#x}"
    return None


def cgroup_root(context, records):
    """Return the configured parent of kubepods and its location, when verified."""
    inits, candidates = [], []
    for record in records:
        if record.pid == 1:
            inits.append(record)
            continue
        if (
            record.owner.uid
            or record.owner.cid
            or not record.paths
            or any(p.error or not p.address for p in record.paths)
        ):
            continue
        try:
            if utility.array_to_string(record.task.comm) != "kubelet":
                continue
            if int(record.task.thread_pid.level) == 0:
                candidates.append(record)
        except kernel.READ_ERRORS:
            continue
    result = None
    for record in candidates:
        try:
            host = _host_context(record, inits[0] if len(inits) == 1 else None)
            if not host:
                continue
            task = record.task
            mm = task.mm
            exe = linux.LinuxUtilities.path_for_file(context, task, mm.exe_file)
            if not exe or not exe.startswith("/"):
                return None
            if not exe.endswith("/kubelet"):
                continue
            if result is not None or not isinstance(record.pid, int):
                return None
            layer_name = task.add_process_layer()
            if not layer_name:
                return None
            start, end = int(mm.arg_start), int(mm.arg_end)
            raw, error = tasks.read_argv(context.layers[layer_name], start, end)
            if error or len(raw) != end - start or not raw.endswith(b"\0"):
                return None
            argv = raw[:-1].decode().split("\0")
            if argv[0] not in (exe, "kubelet"):
                return None
            root = _launch_root(argv[1:])
            if root is None:
                return None
            result = (
                root,
                (
                    f"kubelet PID {record.pid}, {record.location}, {host}, "
                    f"mm.exe_file {exe}, mm.arg_start..arg_end process VA {start:#x}..{end:#x}, "
                    f"--cgroup-root={root}"
                ),
            )
        except kernel.READ_ERRORS:
            return None
    return result
