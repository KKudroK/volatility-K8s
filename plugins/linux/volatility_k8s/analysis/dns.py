"""Attach recovered DNS responses to their source processes and Services."""

import json
from collections import defaultdict

from volatility3.framework.objects import utility
from volatility3.plugins.linux.volatility_k8s import kernel
from volatility3.plugins.linux.volatility_k8s.analysis import services
from volatility3.plugins.linux.volatility_k8s.records import coredns


ITEM = "dns_service_discovery"
RECORD_TYPES = {1: "A", 28: "AAAA", 33: "SRV"}


def response_values(observations, resources):
    service_index = defaultdict(dict)
    for resource in resources:
        service = services.identity(resource)
        for address in services.addresses(resource):
            key = service["name"], service["namespace"], str(address)
            service_index[key][service["uid"]] = service

    copies = defaultdict(set)
    for _, memory, address, message in observations:
        copies[message.sha256].add((memory, address))

    for record, _, address, message in observations:
        for answer in message.answers:
            labels = answer.name.rstrip(".").split(".")
            service = suffix = None
            if (
                answer.type in (1, 28)
                and len(labels) > 3
                and labels[2] == "svc"
                and any(
                    question.name == answer.name
                    and question.type in (answer.type, 255)
                    and question.class_ in (1, 255)
                    for question in message.questions
                )
            ):
                suffix = ".".join(labels[3:]) + "."
                matching = service_index[labels[0], labels[1], answer.address]
                if len(matching) == 1:
                    service = next(iter(matching.values()))
            value = {
                "name": answer.name,
                "address": answer.address if answer.type in (1, 28) else None,
                "type": RECORD_TYPES[answer.type],
                "ttl": answer.ttl,
                "message_id": message.id,
                "process_va": address,
                "wire_length": message.length,
                "sha256": message.sha256,
                "observed_locations": len(copies[message.sha256]),
                "dns_suffix": suffix,
                # Service metadata does not establish the configured DNS zone.
                "cluster_domain": None,
                "service": service,
            }
            if answer.type == 33:
                value.update(
                    target=answer.target,
                    port=answer.port,
                    priority=answer.priority,
                    weight=answer.weight,
                )
            yield record, address, value


def response_rows(observations, resources):
    for record, address, value in response_values(observations, resources):
        yield record.row(
            ITEM,
            "response",
            json.dumps(value, sort_keys=True),
            "DNS wire response in process memory",
            f"PID {record.pid}, process VA {address:#x}",
        )


def _scan_address_space(context, layer, mm, scan_options):
    sections = []
    issues = set()
    try:
        for vma in mm.get_vma_iter():
            try:
                start, stop = int(vma.vm_start), int(vma.vm_end)
                if 0 < start < stop and int(vma.vm_flags) & 1:
                    sections.append((start, stop - start))
            except kernel.READ_ERRORS as exc:
                issues.add(f"Unreadable VMA: {kernel.failure_reason(exc)}")
    except kernel.READ_ERRORS as exc:
        issues.add(f"VMA enumeration stopped: {kernel.failure_reason(exc)}")

    messages = []
    status = "partial" if sections else "unreadable"
    try:
        messages.extend(coredns.scan(context, layer, sections, **scan_options))
    except kernel.READ_ERRORS as exc:
        issues.add(f"DNS memory scan stopped: {kernel.failure_reason(exc)}")
        status = "partial" if messages else "unreadable"
    return messages, issues, status


def memory_observations(
    context, index, dns_servers, *, limitations=None, report_servers=None
):
    by_mm = {}
    for task_address, record in index.items():
        if not isinstance(record.pid, int) or record.pid <= 0:
            continue
        try:
            if (
                record.owner.status != "workload"
                and task_address not in dns_servers
                and utility.array_to_string(record.task.comm)
                not in ("coredns", "kube-dns")
            ):
                continue
            mm = record.task.mm
            address = int(mm)
            if not address:
                continue
            broad = report_servers is not None and task_address in report_servers
            key = address, broad
            if key not in by_mm:
                layer = record.task.add_process_layer()
                if not layer:
                    continue
                options = (
                    {"queries": True, "server": broad}
                    if report_servers is not None
                    else {}
                )
                by_mm[key] = _scan_address_space(
                    context, context.layers[layer], mm, options
                )
            messages, issues, status = by_mm[key]
            if issues and limitations is not None:
                limitations.append(
                    record.row(
                        ITEM,
                        "dns_collection",
                        None,
                        "Process virtual memory areas",
                        f"PID {record.pid}, kernel mm VA {address:#x}",
                        status,
                        "; ".join(sorted(issues)),
                    )
                )
            for position, message in messages:
                yield record, address, position, message
        except kernel.READ_ERRORS:
            continue


def rows(context, index, metadata, dns_servers):
    limitations = []
    observations = list(
        memory_observations(context, index, dns_servers, limitations=limitations)
    )
    yield from response_rows(observations, metadata.services)
    yield from limitations
