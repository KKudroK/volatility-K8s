"""Present the processes attributed to each Pod as a table and container forests."""

import json
import shlex
from collections import defaultdict
from dataclasses import dataclass
from typing import Optional

from volatility3.plugins.linux.volatility_k8s import kernel
from volatility3.plugins.linux.volatility_k8s.analysis import execution, workloads
from volatility3.plugins.linux.volatility_k8s.output import cell, printable, text_table


@dataclass
class Process:
    address: int
    parent: Optional[int]
    container: Optional[str]
    pid: Optional[int]
    ppid: Optional[int]
    comm: str
    exe: str
    started: str
    command: str

    def label(self):
        return f"{cell(self.pid)} {self.comm}"


def read_process(context, record):
    fields = {
        row.field: row
        for row in execution.lineage(context, record)
        if row.status == "observed" or (row.field == "argv" and row.status == "partial")
    }
    parent = fields.get("parent_pid")
    try:
        address = record.task.real_parent.group_leader.dereference().vol.offset
    except kernel.READ_ERRORS:
        address = None
    try:
        started = record.task.get_create_time()
    except (*kernel.READ_ERRORS, OverflowError, TypeError):
        started = None
    argv = fields.get("argv")
    command = printable(shlex.join(json.loads(argv.text_value))) if argv else "-"
    if argv and argv.status == "partial":
        command += " ... [partial]"
    return Process(
        record.task.vol.offset,
        address,
        record.owner.cid if record.owner.status == "workload" else None,
        record.pid if isinstance(record.pid, int) else None,
        parent.integer_value if parent else None,
        cell(workloads.comm_row(record).text_value),
        cell(fields["exe"].text_value) if "exe" in fields else "-",
        started.isoformat().replace("+00:00", "Z") if started else "-",
        command,
    )


def parent_links(processes):
    """Match task addresses within one Pod. Discard contradictory and cyclic links."""
    parents = {}
    for addr, child in processes.items():
        parent = processes.get(child.parent)
        if parent and (
            child.ppid is None or parent.pid is None or child.ppid == parent.pid
        ):
            parents[addr] = child.parent
    done = set()
    for addr in processes:
        path = set()
        while addr in parents and addr not in done and addr not in path:
            path.add(addr)
            addr = parents[addr]
        while addr in path:
            # Only the edges in the cycle are suspect, not children leading into it.
            path.remove(addr)
            addr = parents.pop(addr)
        done.update(path)
    return parents


def tree_lines(roots, children):
    stack = []

    def push(group, prefix):
        for pos in reversed(range(len(group))):
            stack.append((group[pos], prefix, pos == len(group) - 1))

    push(roots, "")
    while stack:
        node, prefix, last = stack.pop()
        yield prefix + ("└── " if last else "├── ") + node.label()
        push(children[node.address], prefix + ("    " if last else "│   "))


def table_lines(processes):
    header = (
        "CONTAINER",
        "PID",
        "PPID",
        "COMM",
        "EXECUTABLE",
        "START TIME (UTC)",
        "COMMAND",
    )
    rows = []
    for p in processes:
        rows.append(
            (
                cell(p.container),
                cell(p.pid),
                cell(p.ppid),
                p.comm,
                p.exe,
                p.started,
                p.command,
            )
        )
    yield from text_table(header, rows)


def reports(context, index, metadata, pod):
    for records, inventory, (name, namespace) in metadata.pod_identities(index):
        uid = inventory.pod_uid
        if not records or (pod is not None and pod != uid):
            continue
        ordered = sorted(
            (read_process(context, r) for r in records),
            key=lambda p: (p.pid if p.pid is not None else float("inf"), p.address),
        )
        processes = {p.address: p for p in ordered}
        parents = parent_links(processes)
        groups, roots, children = (
            defaultdict(list),
            defaultdict(list),
            defaultdict(list),
        )
        cross = []
        for p in ordered:
            groups[p.container].append(p)
            parent = processes.get(parents.get(p.address))
            if p.container and parent and parent.container == p.container:
                children[parent.address].append(p)
            else:
                roots[p.container].append(p)
                if parent and parent.container and p.container:
                    cross.append(
                        f"{parent.container} {parent.label()} -> {p.container} {p.label()}"
                    )
        names = workloads.container_labels(metadata, uid, groups)
        lines = [
            f"POD: {cell(name.text_value)} ({cell(namespace.text_value)})",
            f"UID: {uid}",
            "",
        ]
        lines.extend(table_lines(p for group in groups.values() for p in group))
        lines.extend(("", "[PROCESS TREE]"))
        for cid in groups:
            label = f" ({names[cid]})" if cid in names else ""
            lines.extend(("", f"Container: {cell(cid)}{label}"))
            lines.extend(tree_lines(roots[cid], children))
        if cross:
            lines.extend(("", "[CROSS-CONTAINER RELATIONSHIPS]", *cross))
        yield "\n".join(lines)
