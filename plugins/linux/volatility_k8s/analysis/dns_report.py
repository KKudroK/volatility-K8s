"""Render standalone DNS and Service discovery from resident evidence."""

import json
from collections import defaultdict
from ipaddress import ip_address
from pathlib import PurePosixPath

from volatility3.framework import interfaces
from volatility3.framework.symbols import linux
from volatility3.plugins.linux.volatility_k8s import kernel, output
from volatility3.plugins.linux.volatility_k8s.analysis import (
    communication,
    dns,
    network,
    services,
    volumes,
    workloads,
)
from volatility3.plugins.linux.volatility_k8s.analysis.dns import (
    dns_listener,
    listener_tasks,
)
from volatility3.plugins.linux.volatility_k8s.kernel import tasks, vfs
from volatility3.plugins.linux.volatility_k8s.records import dns_config

MISSING = "NOT RECOVERED"
COMPONENTS = {
    "coredns": "CoreDNS",
    "kube-dns": "KubeDNS",
    "node-cache": "NodeLocal DNSCache",
    "node-local-dns": "NodeLocal DNSCache",
}


def field(label, value):
    text = (
        MISSING
        if value is None or isinstance(value, interfaces.renderers.BaseAbsentValue)
        else output.printable(value)
    )
    return f"{label:<19}: {text}"


def listed(values):
    return ", ".join(str(value) for value in values) if values else None


def heading(title, lines):
    yield ""
    yield f"[{title}]"
    yield from lines or [MISSING]


def pod_name(pods, uid):
    if uid in pods:
        name, ns = pods[uid]
        if name is not None:
            return f"{name} ({ns or MISSING})"
    return uid


def owner_uid(record):
    return record.owner.uid if record.owner.status == "workload" else None


def format_endpoint(address, port):
    if port is None:
        return address
    if ":" in address:
        address = f"[{address}]"
    return f"{address}:{port}"


def component_process(context, record):
    executable, configured = None, None
    task = record.task
    try:
        executable = linux.LinuxUtilities.path_for_file(context, task, task.mm.exe_file)
    except kernel.READ_ERRORS:
        pass
    try:
        mm = task.mm
        layer = task.add_process_layer()
        if not layer:
            return executable, None
        raw, error = tasks.read_argv(
            context.layers[layer], int(mm.arg_start), int(mm.arg_end)
        )
        if error or not raw.endswith(b"\x00"):
            return executable, None
        configured = dns_config.corefile_argument(raw[:-1].decode().split("\x00")[1:])
    except (KeyError, *kernel.READ_ERRORS):
        pass
    return executable, configured


def recover_components(context, index):
    return {
        address: (COMPONENTS[comm], *component_process(context, record))
        for address, record in index.items()
        if isinstance((comm := workloads.comm_row(record).text_value), str)
        and comm in COMPONENTS
    }


def config_file(catalog, address, path):
    inode = catalog.file_at(address, path)
    if inode is not None:
        try:
            if 0 < int(inode.i_size) <= 256 * 1024:
                data = vfs.read_inode(inode).complete_bytes()
                if data is not None:
                    return data, f"{path}, inode VA {inode.vol.offset:#x}"
        except kernel.READ_ERRORS:
            pass
    return None, None


def component_config(catalog, address, component, configured, task):
    if configured in ("", "stdin"):
        return ()
    if configured is not None and PurePosixPath(configured).is_absolute():
        paths = (configured,)
    else:
        try:
            fs = task.fs
            cwd = linux.LinuxUtilities.do_get_path(
                fs.get_root_dentry(), fs.get_root_mnt(), fs.pwd.dentry, fs.pwd.mnt
            )
        except kernel.READ_ERRORS:
            cwd = None
        if configured is not None:
            paths = (
                (cwd.rstrip("/") + "/" + configured,)
                if cwd and cwd.startswith("/")
                else ()
            )
        elif component == "NodeLocal DNSCache":
            paths = ("/etc/Corefile",)
        else:
            paths = (
                (cwd.rstrip("/") + "/Corefile",) if cwd and cwd.startswith("/") else ()
            )
    for path in paths:
        raw, _ = config_file(catalog, address, path)
        if raw:
            try:
                blocks = dns_config.corefile(raw)
            except ValueError:
                continue
            if blocks:
                return blocks
    return ()


def pod_declarations(objects):
    declarations = []
    for obj in objects:
        if obj.get("_historical"):
            continue
        for key in ("spec", "_inspection_spec"):
            spec = obj.get(key, {})
            settings = {k: spec[k] for k in ("dnsPolicy", "dnsConfig") if k in spec}
            if settings:
                declarations.append((obj, settings))
    return workloads.latest_matches(declarations)


def resolver_lines(index, metadata, pods, catalog, selected):
    by_uid = defaultdict(dict)
    checked = {}
    for addr, record in index.items():
        uid = owner_uid(record)
        if uid not in selected:
            continue
        tree = catalog.by_task.get(addr)
        if tree is None:
            continue
        if tree.scope not in checked:
            raw, loc = config_file(catalog, addr, "/etc/resolv.conf")
            try:
                config = dns_config.resolver(raw) if raw else None
            except UnicodeError:
                config = None
            checked[tree.scope] = config, loc
        config, loc = checked[tree.scope]
        if config:
            values = by_uid[uid].setdefault(loc, (config, set()))
            values[1].add(record.owner.cid)

    lines = []
    for uid in sorted(selected):
        declared = pod_declarations(metadata.observations.get(uid, ()))
        lines.extend((field("Pod", pod_name(pods, uid)), field("Pod UID", uid)))
        if not declared:
            lines.append(field("DNS Policy", None))
        seen = set()
        for _, spec in declared:
            policy = spec.get("dnsPolicy")
            values = (
                field("DNS Policy", policy if policy in dns_config.POLICIES else None),
                field("Declared DNSConfig", spec.get("dnsConfig")),
            )
            if values not in seen:
                lines.extend(values)
                seen.add(values)
        if not by_uid[uid]:
            lines.append(field("Resolver File", None))
        for _, (config, cids) in sorted(by_uid[uid].items()):
            namespace = pods[uid][1]
            prefix = f"{namespace}.svc." if namespace else None
            search_domains = (
                [
                    name[len(prefix) :]
                    for name in config["searches"]
                    if name.startswith(prefix)
                ]
                if prefix
                else []
            )
            lines.extend(
                (
                    field("DNS Server", listed(config["nameservers"])),
                    field("Search Domains", listed(config["searches"])),
                    field("Service Search Domain", listed(search_domains)),
                    field("Resolver Options", listed(config["options"])),
                    field("Container IDs", listed(sorted(cids))),
                )
            )
        lines.append("")
    return lines


def kube_dns_service_link(context, task):
    # kubelet envvars.FromServices publishes this snapshot in the Pod's environment.
    try:
        layer = context.layers[task.add_process_layer()]
        raw, error = tasks.read_argv(
            layer, int(task.mm.env_start), int(task.mm.env_end)
        )
        if error or not raw.endswith(b"\0"):
            return None
        hosts, ports = set(), set()
        for entry in raw.split(b"\0"):
            key, _, value = entry.partition(b"=")
            if key == b"KUBE_DNS_SERVICE_HOST":
                hosts.add(ip_address(value.decode("ascii")))
            elif key == b"KUBE_DNS_SERVICE_PORT":
                ports.add(value)
        if len(hosts) == 1 and ports == {b"53"}:
            host = hosts.pop()
            if not (
                host.is_unspecified
                or host.is_multicast
                or host.is_loopback
                or host.is_link_local
            ):
                return str(host)
    except (KeyError, *kernel.READ_ERRORS):
        pass


def component_values(
    index, components, pods, inventory, metadata, candidates, *, context=None
):
    listeners = defaultdict(set)
    for _, _, holder, sock in inventory.observations:
        if dns_listener(sock) and sock.get("local_address") is not None:
            listeners[holder["task_address"]].add(
                f"{communication.endpoint(sock, 'local')}/{sock['protocol']}"
            )

    dns_targets = defaultdict(set)
    for candidate in candidates:
        ref, service = candidate["target_ref"], candidate["service"]
        if (
            ref
            and ref.get("kind") == "Pod"
            and service
            and (
                candidate["service_port"] == 53
                and candidate["protocol"] in ("TCP", "UDP")
            )
        ):
            dns_targets[service["uid"]].add(
                (ref.get("uid"), ref.get("namespace") or service["namespace"])
            )
    service_uids = set()
    linked_pods = set()
    for item in candidates:
        service = item.get("service_reference") or {}
        target = item.get("target_ref") or {}
        if (
            service.get("uid")
            and service.get("name") == "kube-dns"
            and service.get("namespace") == "kube-system"
            and item.get("backend_port") == 53
            and item.get("protocol") in ("TCP", "UDP")
        ):
            service_uids.add(service["uid"])
            if (
                target.get("kind") == "Pod"
                and target.get("uid")
                and target.get("namespace", "kube-system") == "kube-system"
            ):
                linked_pods.add(target.get("uid"))
    declarations = []
    for resource in metadata.services:
        spec = resource.get("spec", {})
        if any(
            port.get("port") == 53 and (port.get("protocol") or "TCP") in ("TCP", "UDP")
            for port in spec.get("ports", ())
        ):
            declarations.append((resource, spec.get("selector") or {}))

    for addr, (name, executable, _) in components.items():
        record = index[addr]
        uid = owner_uid(record)
        ns = pods.get(uid, (None, None))[1]
        if ns is None and uid in linked_pods:
            # The EndpointSlice targetRef supplies an explicit namespace and Pod UID.
            ns = "kube-system"
        served = set()
        observations = workloads.latest_matches(
            [
                (obj, obj["metadata"].get("labels"))
                for obj in metadata.observations.get(uid, ())
                if not obj.get("_historical")
                and obj["metadata"].get("namespace") == ns
                and obj["metadata"].get("labels")
            ]
        )
        for resource, selector in declarations:
            service = resource["metadata"]
            if uid and (
                (uid, ns) in dns_targets[service["uid"]]
                or (
                    ns == service["namespace"]
                    and selector
                    and any(
                        labels and all(labels.get(k) == v for k, v in selector.items())
                        for _, labels in observations
                    )
                    and all(
                        all(
                            k not in (labels or {}) or labels[k] == v
                            for k, v in selector.items()
                        )
                        for _, labels in observations
                    )
                )
            ):
                served.update(str(ip) for ip in services.addresses(resource))
        if (
            not served
            and context
            and name in ("CoreDNS", "KubeDNS")
            and uid
            and ns == "kube-system"
            and listeners[addr]
            and (not linked_pods or uid in linked_pods)
            and len(service_uids) <= 1
            and not any(
                r["metadata"].get("name") == "kube-dns"
                and r["metadata"].get("namespace") == ns
                for r in metadata.services
            )
        ):
            if host := kube_dns_service_link(context, record.task):
                served.add(host)
        yield (
            addr,
            {
                "component": name,
                "pod_uid": uid,
                "namespace": ns,
                "pid": record.pid,
                "executable": executable,
                "listeners": sorted(listeners[addr]),
                "service_addresses": sorted(served),
            },
        )


def component_lines(
    index, components, pods, inventory, metadata, candidates, *, context=None
):
    lines = []
    for _, observed in component_values(
        index, components, pods, inventory, metadata, candidates, context=context
    ):
        lines.extend(
            (
                field("Component", observed["component"]),
                field("Pod", pod_name(pods, observed["pod_uid"])),
                field("Pod UID", observed["pod_uid"]),
                field("Namespace", observed["namespace"]),
                field("Process PID", observed["pid"]),
                field("Executable", observed["executable"]),
                field("DNS Listeners", listed(observed["listeners"])),
                field("DNS Service", listed(observed["service_addresses"])),
                "",
            )
        )
    return lines


def component_rows(context, index, metadata, inventory, components=None):
    pods = {
        item.pod_uid: (
            n.text_value if isinstance(n.text_value, str) else None,
            ns.text_value if isinstance(ns.text_value, str) else None,
        )
        for _, item, (n, ns) in metadata.pod_identities(index)
    }
    for addr, observed in component_values(
        index,
        recover_components(context, index) if components is None else components,
        pods,
        inventory,
        metadata,
        list(services.candidate_values(metadata)),
        context=context,
    ):
        yield index[addr].row(
            dns.ITEM,
            "dns_component",
            json.dumps(
                {
                    k: None
                    if isinstance(v, interfaces.renderers.BaseAbsentValue)
                    else v
                    for k, v in observed.items()
                },
                sort_keys=True,
            ),
            "DNS process, socket and Kubernetes records",
            index[addr].location,
        )


def component_config_lines(catalog, index, components):
    lines, zones = [], set()
    for addr, (component, _, configured) in components.items():
        blocks = component_config(
            catalog, addr, component, configured, index[addr].task
        )
        pid = index[addr].pid
        lines.append(
            field(
                "Server Process",
                f"{component} PID {pid}" if isinstance(pid, int) else component,
            )
        )
        if configured:
            lines.append(field("Corefile Argument", configured))
        for block in blocks:
            lines.extend(
                (
                    field("Server Zones", listed(block["zones"])),
                    field("Domain", listed(block["domains"])),
                    field(
                        "Cache Enabled",
                        str(block["cache"]).lower()
                        if block["cache"] is not None
                        else None,
                    ),
                )
            )
            for directive in block["directives"]:
                lines.append(field("Directive", " ".join(directive)))
            zones.update(block["domains"])
        lines.append("")
    return lines, zones


def socket_links(metadata, inventory, pod):
    ports = services.port_index(metadata)
    links = defaultdict(set)
    for _, _, owner, sock in inventory.observations:
        uid = owner["pod_uid"]
        if not uid or (pod is not None and uid != pod):
            continue
        if (
            not sock.get("sock_address")
            or not sock.get("state")
            or sock["state"] == "CLOSE"
            or "sock_backlink" in sock.get("issues", {})
        ):
            continue
        target = network.remote_endpoint(sock)
        if not target:
            continue
        protocol, address, port = target
        service_ids = {
            s["uid"]
            for s in ports[address, port, "TCP" if protocol == "MPTCP" else protocol]
        }
        if len(service_ids) == 1:
            sid = next(iter(service_ids))
            links[sid].add(
                (
                    uid,
                    owner["container_id"],
                    owner["pid"],
                    owner["fd"],
                    communication.endpoint(sock, "local"),
                    communication.endpoint(sock, "remote"),
                    protocol,
                    sock["state"],
                )
            )
    return links


def backend_index(metadata, candidates):
    indexed = defaultdict(set)
    current = {obj["metadata"]["uid"]: obj for obj in metadata.services}
    slices = {obj["metadata"]["uid"]: obj for obj in metadata.endpoint_slices}
    for candidate in candidates:
        ref = candidate["endpoint_slice"]
        service, _ = services.service_owner(slices[ref["uid"]], current)
        if not service:
            continue
        address = candidate["backend_address"]
        port = candidate["backend_port"]
        if candidate["service"] is None:
            port = None
        key = (
            address,
            port,
            candidate["protocol"],
            candidate["ready"],
            candidate["service_port"],
        )
        indexed[service["metadata"]["uid"]].add(key)
    return indexed


def discovery_records(metadata, observations, backends, zones=()):
    values = defaultdict(set)
    identities = defaultdict(set)
    for svc in metadata.services:
        meta = svc["metadata"]
        identities[meta["name"], meta["namespace"]].add(meta["uid"])
    headless = defaultdict(set)
    for svc in metadata.services:
        if svc.get("spec", {}).get("clusterIP") == "None":
            meta = svc["metadata"]
            name, ns, sid = meta["name"], meta["namespace"], meta["uid"]
            if identities[name, ns] == {sid}:
                for address, *_ in backends[sid]:
                    headless[name, ns, address].add(sid)
    for _, _, item in dns.response_values(observations, metadata.services, zones):
        if item["service"]:
            values[item["service"]["uid"], item["name"]].add(
                (
                    item["type"],
                    f"{item['priority']} {item['weight']} {item['port']} {item['target']}"
                    if item["type"] == "SRV"
                    else item["address"],
                )
            )
            continue
        if item["dns_suffix"] and item["address"]:
            name, ns, *_ = item["name"].split(".")
            candidates = headless[name, ns, item["address"]]
            if len(candidates) == 1:
                values[next(iter(candidates)), item["name"]].add(
                    (item["type"], item["address"])
                )
    return values


def service_sections(metadata, matched, zones, backends, sockets, pods, scoped):
    discovery, relation = [], []
    fqdn = defaultdict(set)
    for sid, name in matched:
        fqdn[sid].add(name)
    for resource in metadata.services:
        meta = resource["metadata"]
        sid = meta["uid"]
        observed = fqdn.get(sid, set())
        if scoped and not observed and not sockets.get(sid):
            continue
        inferred = {f"{meta['name']}.{meta['namespace']}.svc.{zone}." for zone in zones}
        names = observed | inferred
        discovery.extend(
            (
                field("Service Name", meta["name"]),
                field("Namespace", meta["namespace"]),
                field("Service UID", sid),
                field("FQDN", listed(sorted(observed))),
                *(
                    (
                        field(
                            "Configured FQDN Candidate",
                            listed(sorted(inferred - observed)),
                        ),
                    )
                    if inferred - observed
                    else ()
                ),
                field(
                    "ClusterIP",
                    listed([str(ip) for ip in services.addresses(resource)])
                    or resource.get("spec", {}).get("clusterIP"),
                ),
                field(
                    "Service Port",
                    listed(
                        sorted(
                            {
                                f"{p['port']}/{p.get('protocol') or 'TCP'}"
                                for p in resource.get("spec", {}).get("ports", ())
                                if services.valid_port(p.get("port"))
                            }
                        )
                    ),
                ),
                "",
            )
        )
        children = {}
        for key in sorted(backends[sid], key=str):
            address, port, protocol, ready, service_port = key
            label = format_endpoint(address, port)
            label += f"/{protocol}" if protocol and port else ""
            detail = f", ready={str(ready).lower()}" if ready is not None else ""
            detail += f", service port={service_port}" if service_port else ""
            children[f"Backend Candidate: {label}{detail}"] = {}
        for uid, cid, pid, fd, local, remote, protocol, state in sorted(
            sockets[sid], key=str
        ):
            children[
                f"Service Socket: {pod_name(pods, uid)}, Pod UID {uid}, "
                f"container {cid}, PID {pid} FD {fd}, {protocol} {local} → {remote} ({state})"
            ] = {}
        service_branch = {f"Service: {meta['name']} ({meta['namespace']})": children}
        for name in sorted(names or {f"{meta['namespace']}/{meta['name']}"}):
            answers = matched.get((sid, name))
            if answers:
                branches = {
                    f"{kind} Record: {address}": service_branch
                    for kind, address in sorted(answers)
                }
            elif name in inferred:
                branches = {"Configured-zone FQDN candidate": service_branch}
            else:
                branches = service_branch
            relation.extend((name, *volumes.mapping_lines(branches), ""))
    return discovery, relation


def wire_sections(observations):
    recovered, queries = defaultdict(set), defaultdict(set)
    for _, _, _, message in observations:
        for answer in message.answers:
            if message.rcode or hasattr(answer, "answer"):
                result = answer.answer
            else:
                result = (
                    f"{answer.priority} {answer.weight} {answer.port} {answer.target}"
                    if answer.type == 33
                    else answer.address
                )
            kind = message.rcode or dns.RECORD_TYPES[answer.type]
            ttls = recovered[answer.name, kind, result]
            if answer.ttl is not None:
                ttls.add(answer.ttl)
        if not message.answers:
            q = message.questions[0]
            queries[q.name, dns.RECORD_TYPES.get(q.type, "ANY")].add(message.id)
    rows = [
        (n, t, a, listed(sorted(ttls)) or "-")
        for (n, t, a), ttls in sorted(recovered.items())
    ]
    query_rows = [
        (n, t, listed(sorted(ids))) for (n, t), ids in sorted(queries.items())
    ]
    return rows, query_rows


def full_rows(context, index, metadata, inventory, catalog):
    components = recover_components(context, index)
    yield from component_rows(context, index, metadata, inventory, components)
    _, zones = component_config_lines(catalog, index, components)
    limitations = []
    observations = list(
        dns.memory_observations(
            context,
            index,
            listener_tasks(inventory),
            limitations=limitations,
            report_servers=components.keys(),
        )
    )
    yield from dns.response_rows(observations, metadata.services, zones)
    yield from limitations


def reports(context, module, index, files, catalog, metadata, pod):
    pods = {
        item.pod_uid: (
            n.text_value if isinstance(n.text_value, str) else None,
            ns.text_value if isinstance(ns.text_value, str) else None,
        )
        for _, item, (n, ns) in metadata.pod_identities(index)
    }
    if pod is not None and pod not in pods:
        return
    selected = {pod} if pod is not None else pods.keys()
    scope = (
        index
        if pod is None
        else {addr: rec for addr, rec in index.items() if owner_uid(rec) == pod}
    )
    inventory = network.collect_sockets(context, module, index, files)
    all_components = recover_components(context, index)
    components = {addr: info for addr, info in all_components.items() if addr in scope}
    dns_servers = listener_tasks(inventory)
    scan_index = {
        addr: rec for addr, rec in index.items() if addr in scope or addr in dns_servers
    }
    limitations = []
    observations = list(
        dns.memory_observations(
            context,
            scan_index,
            dns_servers,
            limitations=limitations,
            report_servers=all_components.keys(),
        )
    )
    if pod is not None:
        observations = [obs for obs in observations if owner_uid(obs[0]) == pod]
    resolver = resolver_lines(index, metadata, pods, catalog, selected)
    config, zones = component_config_lines(catalog, index, components)
    candidates = list(services.candidate_values(metadata))
    lines = list(
        heading(
            "DNS COMPONENTS",
            component_lines(
                index,
                components,
                pods,
                inventory,
                metadata,
                candidates,
                context=context,
            ),
        )
    )
    lines += heading("DNS CONFIGURATION", config + resolver)
    recovered, query_rows = wire_sections(observations)
    lines += heading(
        "RECOVERED DNS RECORDS",
        list(output.text_table(("DNS NAME", "TYPE", "ANSWER", "TTL"), recovered))
        if recovered
        else [],
    )
    if limitations:
        lines.append(field("DNS Scan Status", "INCOMPLETE"))
    if query_rows:
        lines.extend(("", "DNS QUERY ARTIFACTS"))
        lines.extend(output.text_table(("DNS NAME", "TYPE", "MESSAGE ID"), query_rows))
    backends = backend_index(metadata, candidates)
    if components != all_components:
        _, zones = component_config_lines(catalog, index, all_components)
    matched = discovery_records(metadata, observations, backends, zones)
    links = socket_links(metadata, inventory, pod)
    discovery, relation = service_sections(
        metadata, matched, zones, backends, links, pods, pod is not None
    )
    lines += heading("SERVICE DISCOVERY", discovery)
    lines += heading("DNS RESOLUTION RELATION", relation)
    yield "\n".join(map(output.printable, lines)).strip()
