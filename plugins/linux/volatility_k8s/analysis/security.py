"""Present and compare the applied kernel security state of each Pod process."""

from collections import defaultdict

from volatility3.framework.constants import linux as linux_constants
from volatility3.plugins.linux.volatility_k8s.analysis import workloads
from volatility3.plugins.linux.volatility_k8s.kernel import credentials
from volatility3.plugins.linux.volatility_k8s.output import cell, printable, text_table

UNKNOWN = "UNKNOWN"
DETAILS = (
    ("UID / EUID", ("uid", "euid")),
    ("GID / EGID", ("gid", "egid")),
    ("Saved UID / FSUID", ("suid", "fsuid")),
    ("Saved GID / FSGID", ("sgid", "fsgid")),
    ("Cap Effective", ("cap_effective",)),
    ("Cap Permitted", ("cap_permitted",)),
    ("Cap Bounding", ("cap_bset",)),
    ("Cap Inheritable", ("cap_inheritable",)),
    ("Cap Ambient", ("cap_ambient",)),
    ("Seccomp Mode", ("seccomp_mode",)),
    ("Seccomp Filter", ("seccomp_filter",)),
    ("No New Privs", ("no_new_privs",)),
    ("AppArmor Profile", ("apparmor_profile",)),
    ("SELinux Context", ("selinux_context",)),
)


LABEL_WIDTH = max(len(label) for label, _ in DETAILS)


def display(field, value):
    if value is None:
        return UNKNOWN
    if field.startswith("cap_"):
        if not 0 <= value < 1 << 64:
            return UNKNOWN
        names = [
            "CAP_" + linux_constants.CAPABILITIES[i].upper()
            if i < len(linux_constants.CAPABILITIES)
            else f"UNKNOWN_CAP_BIT_{i}"
            for i in range(value.bit_length())
            if value & (1 << i)
        ]
        return ", ".join(names) or "NONE"
    if field == "seccomp_mode":
        return {0: "DISABLED", 1: "STRICT", 2: "FILTER"}.get(value, UNKNOWN)
    if field == "no_new_privs":
        return {0: "DISABLED", 1: "ENABLED"}.get(value, UNKNOWN)
    return printable(value)


def reports(modules, index, metadata, selector):
    for records, inventory, (name, namespace) in metadata.pod_identities(index):
        uid = inventory.pod_uid
        if not records or (selector is not None and selector != uid):
            continue
        table, details = [], []
        variants = defaultdict(lambda: defaultdict(list))
        for r in sorted(
            records,
            key=lambda r: (
                r.pid if isinstance(r.pid, int) else float("inf"),
                r.task.vol.offset,
            ),
        ):
            pid = cell(r.pid)
            cid = cell(r.owner.cid if r.owner.status == "workload" else None)
            comm = cell(workloads.comm_row(r).text_value)
            fields = {
                row.field: row.integer_value
                if isinstance(row.integer_value, int)
                else row.text_value
                for row in credentials.rows(r, modules)
                if row.status == "observed"
            }
            table.append(
                (
                    cid,
                    pid,
                    comm,
                    cell(fields.get("uid")),
                    cell(fields.get("euid")),
                    display("seccomp_mode", fields.get("seccomp_mode")),
                    cell(fields.get("no_new_privs")),
                )
            )
            details.extend(
                ("", f"PID: {pid} ({comm})", f"  {'Container':{LABEL_WIDTH}} : {cid}")
            )
            for label, keys in DETAILS:
                values = [display(key, fields.get(key)) for key in keys]
                details.append(f"  {label:{LABEL_WIDTH}} : " + " / ".join(values))
                for key, value in zip(keys, values):
                    title = key.upper() if len(keys) > 1 else label
                    variants[title][cid, value].append(pid)
        lines = [
            f"POD: {cell(name.text_value)} ({cell(namespace.text_value)})",
            f"UID: {uid}",
            "",
        ]
        lines.extend(
            text_table(
                ("CONTAINER", "PID", "COMM", "UID", "EUID", "SECCOMP", "NNP"), table
            )
        )
        lines.extend(("", "[SECURITY DETAILS]", *details))
        if len(records) > 1:
            lines.extend(("", "[SECURITY COMPARISON]"))
            # Compare the same field across tasks, including tasks in the same container.
            differences = []
            incomplete = False
            for label, groups in variants.items():
                values = {value for _, value in groups}
                incomplete |= UNKNOWN in values
                if len(values - {UNKNOWN}) >= 2:
                    differences.extend(
                        (label, cid, ", ".join(pids), value)
                        for (cid, value), pids in groups.items()
                    )
            if differences:
                lines.extend(
                    text_table(("FIELD", "CONTAINER", "PIDS", "VALUE"), differences)
                )
            else:
                lines.append(UNKNOWN if incomplete else "No differences")
        yield "\n".join(lines)
