"""Join Kubernetes Service declarations and observed conntrack translations."""

import ipaddress
import json
from collections import defaultdict

from volatility3.framework import renderers
from volatility3.plugins.linux.volatility_k8s.analysis import workloads
from volatility3.plugins.linux.volatility_k8s.kernel import conntrack


ITEM = "service_traffic_path"
PROTOCOLS = {6: "TCP", 17: "UDP"}
CONNTRACK_SOURCE = "struct nf_conn.tuplehash and status"
SOCKET_NAMESPACE_UNAVAILABLE = "Socket network namespace unavailable"


def identity(obj):
    meta = obj["metadata"]
    return {
        "uid": meta["uid"],
        "name": meta["name"],
        "namespace": meta["namespace"],
        "source": obj["_source"],
        "location": obj["_location"],
    }


def addresses(obj):
    spec = obj.get("spec", {})
    primary = spec.get("clusterIP")
    ips = spec.get("clusterIPs", ())
    # ServiceSpec requires clusterIPs[0] to agree with clusterIP.
    raw = ips if ips and (not primary or ips[0] == primary) else (primary,)
    for value in dict.fromkeys(raw):
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        if not address.is_unspecified:
            yield address


def port_index(metadata):
    index = defaultdict(list)
    for obj in metadata.services:
        service = identity(obj)
        for address in addresses(obj):
            address = getattr(address, "ipv4_mapped", None) or address
            for port in obj.get("spec", {}).get("ports", ()):
                number = port.get("port")
                if not valid_port(number):
                    continue
                key = address, number, port.get("protocol") or "TCP"
                if service not in index[key]:
                    index[key].append(service)
    return index


def valid_port(number):
    return type(number) is int and 0 < number <= 65535


def service_owner(endpoint_slice, by_uid):
    meta = endpoint_slice["metadata"]
    namespace = meta["namespace"]
    label = meta.get("labels", {}).get("kubernetes.io/service-name")
    owners = {
        (ref.get("uid"), ref.get("name"))
        for ref in meta.get("ownerReferences", ())
        if ref.get("kind") == "Service"
    }
    reference = {"namespace": namespace, "name": label, "uid": None}
    if len(owners) != 1:
        return None, reference
    uid, name = next(iter(owners))
    if not uid or not name or (label and label != name):
        return None, reference
    reference.update(uid=uid, name=name)
    service = by_uid.get(uid)
    if (
        service
        and service["metadata"]["namespace"] == namespace
        and service["metadata"]["name"] == name
    ):
        return service, reference
    return None, reference


def matched_port(service, endpoint_port):
    if service is None:
        return None
    name = endpoint_port.get("name") or ""
    protocol = endpoint_port.get("protocol") or "TCP"
    port = endpoint_port.get("port")
    matches = []
    for declared in service.get("spec", {}).get("ports", ()):
        if (declared.get("protocol") or "TCP") != protocol or (
            declared.get("name") or ""
        ) != name:
            continue
        target = declared.get("targetPort") or declared.get("port")
        # A named targetPort can resolve to different ports on different Pods.
        if valid_port(declared.get("port")) and (
            target == port or isinstance(target, str)
        ):
            matches.append(declared["port"])
    if len(matches) == 1:
        return matches[0]


def candidate_values(metadata):
    by_uid = {obj["metadata"]["uid"]: obj for obj in metadata.services}
    for obj in metadata.endpoint_slices:
        endpoint_slice = identity(obj)
        service, reference = service_owner(obj, by_uid)
        address_type = obj.get("addressType")
        for port in obj.get("ports") or ({},):
            address_port = port.get("port")
            if not valid_port(address_port):
                address_port = None
            service_port = (
                matched_port(service, port) if address_port is not None else None
            )
            for endpoint in obj.get("endpoints", ()):
                for value in endpoint.get("addresses", ()):
                    try:
                        address = ipaddress.ip_address(value)
                    except ValueError:
                        continue
                    if address.is_unspecified or (
                        address_type and address_type != f"IPv{address.version}"
                    ):
                        continue
                    ready = endpoint.get("conditions", {}).get("ready")
                    yield {
                        "service": identity(service)
                        if service_port is not None
                        else None,
                        "service_reference": reference,
                        "service_port": service_port,
                        "endpoint_slice": endpoint_slice,
                        "backend_address": str(address),
                        "backend_port": address_port,
                        "protocol": (port.get("protocol") or "TCP") if port else None,
                        "ready": ready if type(ready) is bool else None,
                        "target_ref": endpoint.get("targetRef") or None,
                    }


def candidate_row(value, field="backend_candidate", **kwargs):
    endpoint_slice = value["endpoint_slice"]
    return workloads.evidence(
        renderers.NotApplicableValue(),
        field,
        json.dumps(value, sort_keys=True),
        endpoint_slice["source"],
        endpoint_slice["location"],
        item=ITEM,
        **kwargs,
    )


def host_links(topology, assignments):
    links = defaultdict(set)
    host = topology.host_netns
    if host is None:
        return {}
    for ns, info in topology.namespaces.items():
        for device in info.get("interfaces", ()):
            if (
                ns == host
                or device.get("peer_status") != "observed"
                or device.get("peer_netns_address") != host
            ):
                continue
            for value in device.get("addresses", ()):
                try:
                    address = ipaddress.ip_address(value)
                except ValueError:
                    continue
                address = getattr(address, "ipv4_mapped", None) or address
                if assignments.get(address) == {ns} and not address.is_link_local:
                    links[ns, address].add(device["device_address"])
    return {
        (ns, address): next(iter(devices))
        for (ns, address), devices in links.items()
        if len(devices) == 1
    }


def tuple_key(record, side):
    value = record.get(side)
    protocol = PROTOCOLS.get(record.get("protocol"))
    if value is not None and protocol is not None:
        source, sport, destination, dport = value
        source, destination = (
            ipaddress.ip_address(source),
            ipaddress.ip_address(destination),
        )
        family = record["family"]
        if (
            valid_port(sport)
            and valid_port(dport)
            and all(
                address.version == family
                and not (address.is_unspecified or address.is_link_local)
                for address in (source, destination)
            )
        ):
            return family, protocol, source, sport, destination, dport


def has_destination_translation(entry):
    reply = entry.get("reply")
    status = entry.get("status")
    # Linux nf_nat_setup_info sets IPS_DST_NAT when the destination in the
    # original direction is rewritten, and stores the inverse in REPLY.
    return (
        tuple_key(entry, "reply") is not None
        and isinstance(status, int)
        and bool(status & conntrack.IPS_DST_NAT)
        and reply[:2] != entry["original"][2:]
    )


def has_source_translation(entry):
    return (
        tuple_key(entry, "reply") is not None
        and isinstance(entry.get("status"), int)
        and bool(entry["status"] & conntrack.IPS_SRC_NAT)
        and entry["reply"][2:] != entry["original"][:2]
    )


def unexplained_reply_destination(entry):
    return (
        not entry["status"] & conntrack.IPS_SRC_NAT
        and entry["reply"][2:] != entry["original"][:2]
    )


def scoped_conntrack(entries, socket_ns, local, host, links, *, allow_snat=False):
    if socket_ns is None:
        return None, SOCKET_NAMESPACE_UNAVAILABLE
    device = links.get((socket_ns, local))
    scope = {socket_ns}
    if device is not None:
        scope.add(host)
    matches = [
        entry
        for entry in entries
        if entry.get("netns_address") in scope or entry.get("netns_address") is None
    ]
    if len(matches) != 1:
        return None, "No unique conntrack match in the observed network scope"
    entry = matches[0]
    ns = entry.get("netns_address")
    if ns is None or entry.get("zone") != 0:
        return None, "Conntrack namespace or default zone not confirmed"
    if not (
        has_destination_translation(entry)
        or (
            allow_snat
            and has_source_translation(entry)
            and entry["reply"][:2] == entry["original"][2:]
        )
    ):
        return None, "No observed conntrack destination translation"
    scope_evidence = {"socket_netns_address": socket_ns}
    if ns != socket_ns:
        scope_evidence["source_veth_address"] = device
    return entry, scope_evidence


def scoped_sockets(key, inventory, ns, host, links):
    matching, unresolved = set(), set()
    for sock, peer_ns, _ in inventory.tuples.get(key, ()):
        if peer_ns is None:
            unresolved.add(sock)
        elif peer_ns == ns or (ns == host and (peer_ns, key[2]) in links):
            matching.add(sock)
    return matching, unresolved - matching


def translated_holders(entry, inventory, host, links):
    matching, unresolved = scoped_sockets(
        tuple_key(entry, "reply"), inventory, entry["netns_address"], host, links
    )
    if len(matching) == 1 and not unresolved:
        return inventory.holders["sock", next(iter(matching))]
    return []


def translation_value(entry, protocol):
    backend, port = entry["reply"][:2]
    value = {
        "backend_address": backend,
        "backend_port": port,
        "conntrack_address": entry["address"],
        "conntrack_netns_address": entry["netns_address"],
        "conntrack_netns_inum": entry.get("netns_inum"),
        "zone": entry["zone"],
        "conntrack_status": entry["status"],
        "protocol": protocol,
    }
    for side in ("original", "reply"):
        src, sport, dst, dport = entry[side]
        value[side] = {
            "src_address": src,
            "src_port": sport,
            "dst_address": dst,
            "dst_port": dport,
        }
    return value


def translation_row(
    entry, protocol, reason, limitation, *, ownerless=False, service=None
):
    value = translation_value(entry, protocol)
    if ownerless:
        value.update(
            service=service, conntrack_only=True, tcp_state=entry.get("tcp_state")
        )
    return workloads.evidence(
        renderers.NotApplicableValue(),
        "conntrack_translation",
        json.dumps(value, sort_keys=True),
        CONNTRACK_SOURCE,
        f"nf_conn VA {entry['address']:#x}",
        status="partial" if limitation else "observed",
        reason=reason,
        item=ITEM,
    )


def traffic_rows(
    metadata,
    inventory,
    topology,
    records,
    limitation=None,
    *,
    assigned,
    exposure_index=None,
):
    candidates = list(candidate_values(metadata))
    for candidate in candidates:
        yield candidate_row(candidate)
    if limitation:
        absent = renderers.NotApplicableValue()
        yield workloads.evidence(
            absent,
            "conntrack_collection",
            None,
            CONNTRACK_SOURCE,
            absent,
            item=ITEM,
            status="partial" if records else "unreadable",
            reason=limitation,
        )

    by_original = defaultdict(list)
    for entry in records:
        if key := tuple_key(entry, "original"):
            by_original[key].append(entry)
    socket_keys = {
        sock: key
        for key, refs in inventory.tuples.items()
        if key[1] in PROTOCOLS.values()
        for sock, _, _ in refs
    }
    host = topology.host_netns
    links = host_links(topology, assigned)
    ports = port_index(metadata) if exposure_index is None else exposure_index
    assessed_services = set()
    ambiguous_translations = {}
    unresolved_sources = {}
    for record, (kind, address), holder, socket in inventory.observations:
        key = socket_keys.get(address) if kind == "sock" else None
        if key is None:
            continue
        _, protocol, local, _, remote, remote_port = key
        matching = ports.get((remote, remote_port, protocol), ())
        service = matching[0] if len(matching) == 1 else None
        entries = by_original.get(key, ())
        socket_ns = socket.get("netns_address")
        if socket_ns is None and entries:
            unresolved_sources[key] = entries
        entry, evidence = scoped_conntrack(
            entries,
            socket_ns,
            local,
            host,
            links,
            allow_snat=exposure_index is not None,
        )
        if entry is None and not matching:
            if socket_ns is not None or not any(
                (candidate.get("status") or 0) & conntrack.IPS_DST_NAT
                for candidate in entries
            ):
                continue
        value = {
            "service": service,
            "backend_address": None,
            "backend_port": None,
            "fd": holder["fd"],
            "socket_address": address,
        }
        location = f"{record.location}, FD {holder['fd']}, sock VA {address:#x}"
        if service:
            assessed_services.add((service["uid"], remote_port, protocol))
        reason = None
        if entry is None:
            reason = limitation or evidence
        elif unexplained_reply_destination(entry):
            reason = "Conntrack reply destination differs from original source with IPS_SRC_NAT unset"
            location += f", nf_conn VA {entry['address']:#x}"
        elif len(inventory.tuples[key]) > 1:
            conntrack_address = entry["address"]
            reason = ambiguous_translations.get(conntrack_address)
            if reason is None:
                scoped, unresolved = scoped_sockets(
                    key, inventory, entry["netns_address"], host, links
                )
                if len(scoped) + len(unresolved) > 1:
                    reason = (
                        "Multiple distinct sockets share the original conntrack tuple and a candidate's network namespace is unavailable"
                        if unresolved
                        else "Multiple distinct sockets match the original conntrack tuple in the observed network scope"
                    )
                    ambiguous_translations[conntrack_address] = reason
                    yield translation_row(entry, protocol, reason, limitation)
            if reason:
                location += f", nf_conn VA {conntrack_address:#x}"
        if reason:
            yield record.row(
                ITEM,
                "backend",
                json.dumps(value, sort_keys=True),
                CONNTRACK_SOURCE,
                location,
                "unknown",
                reason,
            )
            continue
        holders = translated_holders(entry, inventory, host, links)
        uids = {holder.get("pod_uid") for holder in holders}
        conntrack_address = entry["address"]
        value.update(
            translation_value(entry, protocol),
            backend_holders=holders,
            backend_pod_uid=next(iter(uids)) if len(uids) == 1 else None,
            scope_evidence=evidence,
        )
        yield record.row(
            ITEM,
            "backend",
            json.dumps(value, sort_keys=True),
            CONNTRACK_SOURCE,
            f"{location}, nf_conn VA {conntrack_address:#x}",
            "partial" if limitation else "observed",
            f"Conntrack match among readable records: {limitation}"
            if limitation
            else None,
        )

    # A socket with an unreadable namespace can identify an original tuple
    # of interest. The translation itself comes from the complete nf_conn.
    for key, entries in unresolved_sources.items():
        for entry in entries:
            address = entry["address"]
            if (
                address in ambiguous_translations
                or entry.get("netns_address") is None
                or entry.get("zone") is None
                or not has_destination_translation(entry)
                or unexplained_reply_destination(entry)
            ):
                continue
            ambiguous_translations[address] = SOCKET_NAMESPACE_UNAVAILABLE
            yield translation_row(
                entry, key[1], SOCKET_NAMESPACE_UNAVAILABLE, limitation
            )

    unassessed = set()
    # A socket may have closed while its host NAT entry is still resident.
    # Match only the declared ClusterIP; an address does not identify a Pod.
    cluster_ports = port_index(metadata)
    for key, entries in by_original.items():
        if host is None or key in inventory.tuples:
            continue
        _, protocol, _, _, destination, port = key
        matching = cluster_ports.get((destination, port, protocol), ())
        service = matching[0] if len(matching) == 1 else None
        scoped = [
            e
            for e in entries
            if e.get("netns_address") in (None, host) and e.get("zone") in (None, 0)
        ]
        if len(scoped) != 1:
            continue
        entry = scoped[0]
        if (
            entry.get("netns_address") != host
            or entry.get("zone") != 0
            or not has_destination_translation(entry)
            or unexplained_reply_destination(entry)
        ):
            continue
        reason = "Host conntrack translation; no source socket owner recovered"
        if limitation:
            reason += f". Partial table: {limitation}"
        yield translation_row(
            entry, protocol, reason, limitation, ownerless=True, service=service
        )
        if service:
            assessed_services.add((service["uid"], port, protocol))

    for candidate in candidates:
        service = candidate["service"]
        group = (
            service["uid"] if service else candidate["endpoint_slice"]["uid"],
            candidate["service_port"] if service else candidate["backend_port"],
            candidate["protocol"],
        )
        if group in assessed_services or group in unassessed:
            continue
        unassessed.add(group)
        yield candidate_row(
            {
                key: candidate[key]
                for key in (
                    "service",
                    "service_reference",
                    "service_port",
                    "endpoint_slice",
                    "protocol",
                )
            }
            | {"backend_address": None, "backend_port": None},
            "backend",
            status="unknown",
            reason="EndpointSlice candidates without a matching socket and conntrack translation",
        )
