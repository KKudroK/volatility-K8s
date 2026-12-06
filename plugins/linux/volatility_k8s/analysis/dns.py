"""Attach recovered DNS responses to their source processes and Services."""

import json
from collections import defaultdict
from dataclasses import replace

from volatility3.framework.objects import utility
from volatility3.plugins.linux.volatility_k8s import kernel
from volatility3.plugins.linux.volatility_k8s.analysis import services
from volatility3.plugins.linux.volatility_k8s.records import coredns


ITEM = "dns_service_discovery"
RECORD_TYPES = coredns.RECORD_TYPES


def dns_listener(sock):
    protocol, state = sock.get("protocol"), sock.get("state")
    return (
        bool(sock.get("sock_address"))
        and sock.get("local_port") == 53
        and "sock_backlink" not in sock.get("issues", {})
        and (
            (
                protocol == "UDP"
                and state == "UNCONNECTED"
                and not sock.get("remote_port")
            )
            or (protocol in ("TCP", "MPTCP") and state == "LISTEN")
        )
    )


def listener_tasks(inventory):
    return {
        owner["task_address"]
        for _, _, owner, sock in inventory.observations
        if dns_listener(sock)
    }


def response_values(observations, resources, zones=()):
    domains = {z.lower().rstrip(".") for z in zones} or {"cluster.local"}
    service_index = defaultdict(dict)
    for resource in resources:
        service = services.identity(resource)
        key = service["name"], service["namespace"]
        for address in services.addresses(resource):
            service_index[key + (str(address),)][service["uid"]] = service
        for port in resource.get("spec", {}).get("ports", ()):
            if port.get("name"):
                port_key = (
                    "_" + port["name"],
                    "_" + (port.get("protocol") or "TCP").lower(),
                )
                service_index[key + port_key][service["uid"]] = service

    copies = defaultdict(set)
    for _, memory, address, message in observations:
        copies[message.sha256].add((memory, address))

    for record, _, address, message in observations:
        for answer in message.answers:
            labels = answer.name.rstrip(".").split(".")
            service = suffix = None
            key = None
            is_srv = (
                answer.type == 33
                and len(labels) > 5
                and labels[0].startswith("_")
                and labels[1].startswith("_")
            )
            base = 2 if is_srv else 0
            if (
                not message.rcode
                and len(labels) > base + 3
                and labels[base + 2] == "svc"
            ):
                domain = ".".join(labels[base + 3 :])
                if domain in domains:
                    suffix = domain + "."
                    if is_srv:
                        key = (*labels[2:4], *labels[:2])
                    elif answer.type in (1, 28):
                        key = labels[0], labels[1], answer.address
            if key and len(service_index[key]) == 1:
                service = next(iter(service_index[key].values()))
            value = {
                "name": answer.name,
                "address": answer.address
                if isinstance(answer, coredns.DNSAnswer)
                else None,
                "type": RECORD_TYPES.get(answer.type)
                or coredns.NEGATIVE_TYPES.get(answer.type, f"TYPE{answer.type}"),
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
            if message.rcode:
                value.update(rcode=message.rcode, answer=answer.answer)
                if message.peer_confirmed:
                    value["validation"] = (
                        "matching DNS wire in listener and client address spaces"
                    )
            elif isinstance(answer, coredns.RecordAnswer):
                value["answer"] = answer.answer
                if answer.strings:
                    value["strings"] = answer.strings
            elif answer.type == 33:
                value.update(
                    target=answer.target,
                    port=answer.port,
                    priority=answer.priority,
                    weight=answer.weight,
                )
            yield record, address, value


def response_rows(observations, resources, zones=()):
    for record, address, value in response_values(observations, resources, zones):
        field = (
            "negative_response"
            if value.get("rcode")
            else "dns_record"
            if "answer" in value
            else "response"
        )
        yield record.row(
            ITEM,
            field,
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
    server_packets = set()
    listener_spaces = set()
    negative_listeners = defaultdict(set)
    negative_clients = defaultdict(set)
    pending = []
    # Scan listeners first so even an earlier-indexed client can be checked
    # against an independently resident server packet.
    for task_address in sorted(index, key=lambda address: address not in dns_servers):
        record = index[task_address]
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
            broad = task_address in dns_servers or (
                report_servers is not None and task_address in report_servers
            )
            key = address, broad
            if broad:
                listener_spaces.add(address)
            if key not in by_mm:
                layer = record.task.add_process_layer()
                if not layer:
                    continue
                options = {
                    "queries": report_servers is not None,
                    "server": broad,
                    "peer_check": True,
                }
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
                if message.rcode:
                    if task_address in dns_servers:
                        negative_listeners[message.sha256].add(address)
                    elif not broad and record.owner.status == "workload":
                        negative_clients[message.sha256].add(address)
                    if message.framed:
                        yield record, address, position, message
                    elif task_address in dns_servers or not broad:
                        pending.append((record, address, position, message))
                    continue
                if task_address in dns_servers and message.answers:
                    server_packets.add(message.sha256)
                # Valid RR lengths alone do not establish where a client
                # receive buffer ended inside a larger readable heap mapping.
                if (
                    not message.answers
                    or message.framed
                    or message.sha256 in server_packets
                ):
                    yield record, address, position, message
        except kernel.READ_ERRORS:
            continue

    # Separate task entries can share an mm. Exclude every known server mm
    # from client witnesses, even when a duplicate task had no socket record.
    for record, address, position, message in pending:
        digest = message.sha256
        clients = negative_clients[digest] - listener_spaces
        if (
            clients
            and negative_listeners[digest]
            and (address in clients or address in negative_listeners[digest])
        ):
            yield record, address, position, replace(message, peer_confirmed=True)


def rows(context, index, metadata, dns_servers):
    limitations = []
    observations = list(
        memory_observations(context, index, dns_servers, limitations=limitations)
    )
    yield from response_rows(observations, metadata.services)
    yield from limitations
