"""Public network/DNS report contracts, with resident wire bytes and kernel evidence."""

import importlib
import json
import struct
from collections import defaultdict
from ipaddress import ip_address
from pathlib import Path
from types import SimpleNamespace as NS

import pytest
from volatility3 import plugins
from volatility3.framework import exceptions, interfaces, renderers

# The local plugin path must be registered before importing its modules.
# ruff: noqa: E402
plugins.__path__.insert(0, str(Path(__file__).resolve().parents[1] / "plugins"))
from volatility3.plugins.linux.volatility_k8s import output, workload_index
from volatility3.plugins.linux.volatility_k8s.analysis import (
    communication,
    dns,
    dns_report,
    network,
    services,
    topology,
    traffic,
)
from volatility3.plugins.linux.volatility_k8s.kernel import (
    conntrack,
    dataplane,
    networking,
    routes,
)
from volatility3.plugins.linux.volatility_k8s.records import coredns, dns_config

CLI = importlib.import_module("volatility3.plugins.linux.volatility-k8s")
ABSENT = interfaces.renderers.BaseAbsentValue
NODE = "192.0.2.8"
VIP = "10.96.0.10"
BACKEND = "10.244.0.68"


def task(pid=11, uid="client"):
    owner = (
        workload_index.Ownership("workload", uid, "container-" + uid)
        if uid
        else workload_index.Ownership("host", None, None)
    )
    obj = NS(vol=NS(offset=7), mm=pid, add_process_layer=lambda: str(pid))
    return workload_index.TaskRecord(obj, pid, owner, [])


def dev(name, *ips, **kwargs):
    return dict(name=name, addresses=ips, **kwargs)


def service(**spec):
    return dict(
        metadata=dict(name="web", namespace="edge", uid="svc"),
        _source="API",
        _location="memory",
        spec=dict(
            clusterIP=VIP,
            ports=[
                dict(
                    name="http",
                    port=8080,
                    targetPort=9000,
                    nodePort=30080,
                    protocol="UDP",
                )
            ],
            **spec,
        ),
    )


def metadata(svcs=(), slices=(), obs=None):
    return NS(
        services=svcs,
        endpoint_slices=slices,
        observations=obs or {},
        pod_identities=lambda index: (),
    )


def endpoint_slice(uid="server"):
    return dict(
        metadata=dict(
            name="web-1",
            uid="slice",
            namespace="edge",
            ownerReferences=[dict(kind="Service", uid="svc", name="web")],
        ),
        _source="API",
        _location="memory",
        addressType="IPv4",
        ports=[dict(name="http", protocol="UDP", port=9000)],
        endpoints=[
            dict(
                addresses=[BACKEND],
                targetRef=dict(kind="Pod", uid=uid, namespace="edge", name="server"),
            )
        ],
    )


def inventory():
    return network.SocketInventory({}, [], defaultdict(list), defaultdict(set), {})


def grid_values(grid):
    found = []
    grid.populate(lambda node, _: found.append(tuple(node.values)), None)
    return found


def test_primary_host_ip_requires_unique_physical_or_default_route():
    devices = [
        dev(
            "eth0",
            NODE,
            "fe80::1",
            "fec0::5054:ff:fe12:3456",
            device_address=17,
            ifindex=2,
        ),
        dev("cni0", "10.244.0.1"),
        dev("lo", "127.0.0.1"),
        dev("ens5", "198.51.100.9", device_address=18, ifindex=3),
    ]
    net = networking.Topology(host_netns=1, namespaces={1: {"interfaces": devices}})

    def addresses(**kw):
        return topology.pod_addresses("pod", metadata(), (), {1}, net, **kw)

    assert addresses() == ((), None)
    route = routes.Route(254, "0.0.0.0/0", None, "192.0.2.1", 17, 2, 1, 0, True)
    expected = ((NODE,), "Host network namespace primary interface")
    assert addresses(route_data={1: ([route], ())}) == expected
    devices.pop()
    assert addresses() == expected


@pytest.mark.parametrize("api_ip,other", [(BACKEND, "fd00::68"), ("fd00::68", BACKEND)])
def test_dual_stack_adds_only_unambiguous_missing_family(api_ip, other):
    meta = metadata(obs={"pod": [{"metadata": {}, "status": {"podIP": api_ip}}]})
    devices = [dev("eth0", api_ip, other, "fe80::1")]
    net = networking.Topology(host_netns=1, namespaces={2: {"interfaces": devices}})
    assert topology.pod_addresses("pod", meta, (), {2}, net) == (
        (api_ip, other),
        "Pod status + Kernel interface",
    )
    devices.append(dev("eth1", "fd00::2" if ":" in other else "10.0.0.2"))
    assert topology.pod_addresses("pod", meta, (), {2}, net) == (
        (api_ip,),
        "Pod status",
    )


def test_netns_errors_isolate_namespace_and_family():
    net = networking.Topology(
        namespaces={
            1: {
                "interfaces": [
                    dev("eth0", NODE, "fd00::1", issues={"ip_ptr": "partial"})
                ]
            },
            2: {"issues": {"net.dev_base_head": "unreadable"}, "interfaces": []},
            3: {"interfaces": [dev("eth0", BACKEND, "fd00::3", NODE)]},
            4: {"interfaces": [dev("eth0", "10.0.0.9", issues={"nd_net": "mismatch"})]},
        }
    )
    assert network.namespace_addresses(net) == {
        ip_address("fd00::1"): {1},
        ip_address(BACKEND): {3},
        ip_address("fd00::3"): {3},
    }


@pytest.mark.parametrize("family", [4, 6])
def test_nodeport_addresses_require_correct_interface_and_family(family):
    virtual = (
        "kube-ipvs0",
        "cni0",
        "flannel.1",
        "cali1",
        "cilium_host",
        "docker0",
        "veth1",
        "virbr0",
        "br-a",
        "dummy1",
        "tunl0",
        "vxlan1",
    )
    devices = [
        dev("eth0", NODE, "fd00::8"),
        *(dev(n, f"10.1.0.{i}", f"fd01::{i}") for i, n in enumerate(virtual, 1)),
    ]
    net = networking.Topology(host_netns=1, namespaces={1: {"interfaces": devices}})
    svc = service(type="NodePort")
    if family == 6:
        svc["spec"]["clusterIP"] = "fd42::1"
    ports, exposure = network.frontends(
        metadata([svc]), net, network.namespace_addresses(net)
    )
    host = NODE if family == 4 else "fd00::8"
    assert {key for key in ports if key[1] == 30080} == {
        (ip_address(host), 30080, "UDP")
    }
    assert exposure[ip_address(host), 30080, "UDP", "svc"] == "NodePort"


@pytest.mark.parametrize(
    ("virtual_ip", "dest_ip", "frontend_text"),
    [
        ("192.0.2.200", BACKEND, "192.0.2.200:8081/TCP"),
        ("fd00::200", "fd00::68", "[fd00::200]:8081/TCP"),
    ],
)
def test_full_and_single_dataplane_rows_with_no_conntrack(
    monkeypatch, virtual_ip, dest_ip, frontend_text
):
    net = networking.Topology(host_netns=1)
    frontend = (ip_address(VIP), 8080, "UDP")
    orphan = (ip_address(virtual_ip), 8081, "TCP")
    rules = [
        dataplane.Evidence(
            "Kernel Service Rule",
            "nftables reject",
            "nftables",
            "no-endpoint-services",
            frontend,
        ),
        dataplane.Evidence(
            "IPVS Virtual Service",
            f"{virtual_ip} port 8081/TCP, virtual service VA 0x100",
            "ipvs",
            frontend=orphan,
        ),
        dataplane.Evidence(
            "IPVS Destination",
            f"{dest_ip} port 9000 (for {virtual_ip}:8081/TCP), "
            "ip_vs_dest VA 0x200, virtual service VA 0x100",
            "ipvs",
            frontend=orphan,
            destination=(dest_ip, 9000),
        ),
    ]
    rules.append(rules[-1]._replace(detail=rules[-1].detail.replace("0x200", "0x201")))
    issue = "nftables: kernel list backlink mismatch"
    monkeypatch.setattr(dataplane, "collect", lambda *args: (rules, [issue]))
    monkeypatch.setattr(
        conntrack, "collect", lambda *args: ([], "conntrack incomplete")
    )
    monkeypatch.setattr(network, "collect_topology", lambda *args: net)
    monkeypatch.setattr(network, "collect_sockets", lambda *args: inventory())
    empty_slice = endpoint_slice()
    empty_slice["endpoints"] = None
    meta = metadata([service(sessionAffinity="ClientIP")], [empty_slice])
    rows = list(network.rows(None, None, {}, None, meta, {services.ITEM}))
    assert all(isinstance(r.pod_uid, ABSENT) for r in rows)
    data = {
        r.field: json.loads(output.public_text(r))
        for r in rows
        if r.field != "conntrack_collection"
    }
    assert data["service_rule"] == dict(
        detail="nftables reject",
        mode="nftables",
        chain="no-endpoint-services",
        frontend_ip=VIP,
        frontend_port=8080,
        protocol="UDP",
        service_uid="svc",
    )
    assert data["ipvs_virtual_service"]["frontend_port"] == 8081
    assert data["ipvs_destination"] == dict(
        frontend_ip=virtual_ip,
        frontend_port=8081,
        protocol="TCP",
        destination_ip=dest_ip,
        destination_port=9000,
        mode="ipvs",
        detail=f"{dest_ip} port 9000 (for {virtual_ip}:8081/TCP)",
    )
    limit = next(r for r in rows if r.field == "conntrack_collection")
    assert all(x in limit.text_value for x in (issue, "conntrack incomplete"))
    (report,) = traffic.reports(None, None, {}, None, None, meta, None)
    lines = report.splitlines()
    for label, val in (
        ("Proxy Mode", "nftables (observed)"),
        ("Service Rules", "nftables reject"),
        ("Session Affinity", "ClientIP"),
        ("IPVS Virtual Service", f"{virtual_ip} port 8081/TCP"),
        ("IPVS Destination", f"{dest_ip} port 9000 (for {frontend_text})"),
    ):
        assert lines.count(traffic.field(label, val)) == 1
    assert "[UNMATCHED KERNEL IPVS SERVICES]" in report
    assert "Collection Limitation" not in report

    def unreadable(*args):
        raise ValueError("no table")

    monkeypatch.setattr(conntrack, "collect", unreadable)
    entries, limitation, recovered = network.collect_service_connections(
        None, None, net, {}
    )
    assert (
        not entries
        and recovered == rules
        and issue in limitation
        and "no table" in limitation
    )


def test_service_details_deduplicate_visible_rule_locations():
    frontend = (ip_address(VIP), 8080, "UDP")
    detail = "nat/KUBE-SVC-AAAAAAAAAAAAAAAA"
    reject = "iptables filter/KUBE-SERVICES, REJECT, edge/web:http has no endpoints"
    comment = (
        "iptables IPv4 filter/KUBE-SVC-AAAAAAAAAAAAAAAA, DROP, "
        "map ID 42 with token 0xfeed, owner VA 0x1234 deadline, nft_rule VA 0xbeef"
    )
    map_details = [
        f"nftables ip kube-proxy/no-endpoint-services, {VIP}:{port}/UDP -> goto reject"
        for port in (8080, 8081)
    ]
    first = dataplane.Evidence(
        "Kernel Netfilter Rule",
        f"{detail}, nft_rule VA 0x100",
        "iptables",
        chain="KUBE-SVC-AAAAAAAAAAAAAAAA",
    )
    rules = [
        first,
        first._replace(detail=f"{detail}, nft_rule VA 0x200"),
        dataplane.Evidence(
            "Kernel Service Rule",
            f"{reject}, nft_rule VA 0x300",
            "iptables",
            service_port_name="edge/web:http",
        ),
        dataplane.Evidence("Kernel Service Rule", comment, "iptables", first.chain),
        *(
            dataplane.Evidence(
                "Kernel Service Rule",
                rule,
                "nftables",
                "no-endpoint-services",
                (ip_address(VIP), port, "UDP"),
            )
            for rule, port in zip(map_details, (8080, 8081))
        ),
        dataplane.Evidence(
            "IPVS Destination",
            f"{BACKEND} port 9000, ip_vs_dest VA 0x400",
            "ipvs",
            frontend=frontend,
            destination=(BACKEND, 9000),
        ),
    ]
    lines = traffic.service_details([service()], set(), {"svc": rules})
    assert [line for line in lines if line.startswith("Service Rules")] == [
        traffic.field("Service Rules", value)
        for value in (detail, reject, comment, *map_details)
    ]
    assert (
        traffic.field("IPVS Destination", f"{BACKEND} port 9000 (for {VIP}:8080/UDP)")
        in lines
    )


@pytest.mark.parametrize("kind", ["CoreDNS", "KubeDNS"])
def test_dns_service_link_without_slice_and_unreadable_pid(monkeypatch, kind):
    rec = task(renderers.UnreadableValue(), "dns")
    inv = inventory()
    inv.observations.append(
        (
            None,
            None,
            {"task_address": 1},
            {
                "family": "AF_INET",
                "sock_address": 9,
                "local_port": 53,
                "local_address": "0.0.0.0",
                "state": "UNCONNECTED",
                "protocol": "UDP",
            },
        )
    )
    meta = metadata()
    meta.pod_identities = lambda index: [
        (None, NS(pod_uid="dns"), (NS(text_value="dns"), NS(text_value="kube-system")))
    ]
    monkeypatch.setattr(dns_report, "kube_dns_service_link", lambda *args: VIP)
    components = {1: (kind, renderers.UnreadableValue(), None)}
    (row,) = dns_report.component_rows(object(), {1: rec}, meta, inv, components)
    value = json.loads(output.public_text(row))
    assert (
        value["pid"] is None
        and value["executable"] is None
        and value["service_addresses"] == [VIP]
    )

    def linked(candidates, ns="kube-system"):
        return next(
            dns_report.component_values(
                {1: rec},
                components,
                {"dns": ("dns", ns)},
                inv,
                meta,
                candidates,
                context=object(),
            )
        )[1]["service_addresses"]

    assert linked([], ns="edge") == []
    other = dict(
        target_ref=dict(kind="Pod", uid="other", namespace="kube-system"),
        service=None,
        service_reference=dict(name="kube-dns", namespace="kube-system", uid="svc"),
        backend_port=53,
        protocol="UDP",
    )
    assert linked([other]) == []
    existing = service()
    existing["metadata"].update(name="kube-dns", namespace="kube-system")
    meta.services = [existing]
    assert linked([]) == []
    meta.services = []
    inv.observations.clear()
    assert linked([]) == []


def name_wire(name):
    return (
        b"".join(
            bytes([len(label)]) + label.encode("ascii")
            for label in name.rstrip(".").split(".")
        )
        + b"\0"
    )


PTR = b"\xc0\x0c"
NAME = "web.edge.svc.cluster.local."


def rr(typ, data, owner=PTR, ttl=30):
    return owner + struct.pack("!HHIH", typ, 1, ttl, len(data)) + data


def packet(name=NAME, typ=1, answers=(), flags=0x8580, ns=(), ident=30770):
    return (
        struct.pack("!6H", ident, flags, 1, len(answers), len(ns), 0)
        + name_wire(name)
        + struct.pack("!HH", typ, 1)
        + b"".join((*answers, *ns))
    )


@pytest.mark.parametrize("qtype", [1, 5, 28, 255])
def test_wire_records_and_backwards_compatible_response_fields(qtype):
    # A compressed target is reused as the owner of the next A/AAAA answer.
    suffix = struct.pack("!H", 0xC000 + 12 + 4)
    target = b"\x05alias" + suffix
    cname = rr(5, target)
    offset = 12 + len(name_wire(NAME)) + 4 + 12
    alias = struct.pack("!H", 0xC000 + offset)
    packets = [
        packet(
            typ=qtype,
            answers=(
                cname,
                rr(1, ip_address(BACKEND).packed, alias),
                rr(28, ip_address("fd00::1").packed, alias),
            ),
        ),
        packet(typ=12, answers=[rr(12, PTR)]),
        packet(typ=16, answers=[rr(16, b"\x03one\x03two")]),
        packet(flags=0x8503, ns=[rr(6, PTR + PTR + struct.pack("!5I", 1, 2, 3, 4, 5))]),
    ]
    messages = [coredns.parse_response(p, exact=True) for p in packets]
    obs = [(task(), 1, i, m) for i, m in enumerate(messages)]
    rows = list(dns.response_rows(obs, []))
    assert [r.field for r in rows] == [
        "dns_record",
        "response",
        "response",
        "dns_record",
        "dns_record",
        "negative_response",
    ]
    values = [json.loads(output.public_text(r)) for r in rows]
    assert (
        values[0]["answer"] == "alias.edge.svc.cluster.local."
        and values[1]["name"] == values[0]["answer"]
    )
    assert values[3]["answer"] == NAME and values[4]["strings"] == ["one", "two"]
    assert (
        values[5]["type"] == "A"
        and values[5]["answer"] == values[5]["rcode"] == "NXDOMAIN"
    )
    assert all("process_va" not in v and "sha256" not in v for v in values)
    wire, _ = dns_report.wire_sections(obs)
    assert {r[1] for r in wire} == {"CNAME", "PTR", "TXT", "A", "AAAA", "NXDOMAIN"}
    assert {
        (v["name"], v["type"], v["address"])
        for r, v in zip(rows, values)
        if r.field == "response"
    } == {r[:3] for r in wire if r[1] in ("A", "AAAA", "SRV")}


@pytest.mark.parametrize(
    "raw",
    [
        packet(flags=0x8503) + b"trailing",
        packet(flags=0x0503),
        packet(flags=0x8D03),
        packet(flags=0x8703),
        packet(flags=0x8503, name="bad..name."),
        packet(flags=0x8503, answers=[rr(1, b"1234")]),
        packet(typ=16, answers=[rr(16, b"\x05ab")]),
        packet(typ=16, answers=[rr(16, b"\x02a\xff")]),
        packet(typ=12, answers=[rr(12, b"\xc0\xff")]),
        packet(answers=[rr(1, b"1234", ttl=0xFFFFFFFF)]),
    ],
)
def test_reject_invalid_wire(raw):
    assert coredns.parse_response(raw) is None


def test_dns_suffix_and_srv_service_discovery():
    svc = service()
    meta = metadata([svc])

    def matches(zone, configured=()):
        name = f"web.edge.svc.{zone}."
        srv = f"_http._udp.{name}"
        packets = [
            packet(name, answers=[rr(1, ip_address(VIP).packed)]),
            packet(
                srv, 33, [rr(33, struct.pack("!3H", 0, 100, 9000) + name_wire(name))]
            ),
        ]
        obs = [(task(), 1, i, coredns.parse_response(p)) for i, p in enumerate(packets)]
        found = dns_report.discovery_records(meta, obs, defaultdict(set), configured)
        rows = list(dns.response_rows(obs, [svc], configured))
        data = json.loads(output.public_text(rows[1]))
        assert rows[1].field == "response" and [
            data[k] for k in ("priority", "weight", "port", "target")
        ] == [0, 100, 9000, name]
        return set(found)

    assert matches("cluster.local") == {("svc", NAME), ("svc", "_http._udp." + NAME)}
    assert matches("example.com") == set()
    assert matches("cluster.local", {"custom.test"}) == set()
    assert len(matches("custom.test", {"custom.test"})) == 2
    assert dns_config.resolver(b"search edge.svc.cluster.local .\n")["searches"] == [
        "edge.svc.cluster.local",
        ".",
    ]


class Layer:
    def __init__(self, data):
        self.data = data

    def read(self, addr, size, pad=False):
        if addr < 0 or addr + size > len(self.data):
            raise exceptions.InvalidAddressException("heap", addr)
        return self.data[addr : addr + size]

    def scan(self, context, scanner, sections):
        for start, size in sections:
            yield from scanner(self.data[start : start + size], start)


def test_e01_heap_tail_requires_independent_frame_or_server_copy(monkeypatch):
    name = "svc-headless.ns-edge-a.svc.cluster.local."

    def reply(ip, ident):
        return packet(
            name,
            answers=[rr(1, ip_address(ip).packed, owner=name_wire(name))],
            ident=ident,
        )

    # The six client-only discrepancies in the archived E01 rows shared
    # QNAME, QID, TTL (30), and wire length (114) with genuine server replies.
    bad = [
        (30770, "10.244.112.1"),
        (52379, "10.244.112.1"),
        (57102, "10.244.112.1"),
        (7724, "10.244.160.0"),
        (1165, "10.244.0.4"),
        (61251, "10.244.48.12"),
    ]
    good = [reply(BACKEND, i) for i, _ in bad]
    broken = [reply(ip, i) for i, ip in bad]
    assert all(len(p) == 114 and coredns.parse_response(p) for p in broken)
    framed = reply("10.244.160.0", 27)
    client = b"padding".join(
        [b"prefix", *broken, good[0], struct.pack("!H", len(framed)) + framed, b"tail"]
    )
    layers = {"13927": Layer(client), "2818": Layer(b"padding".join(good))}

    def scan(ctx, layer, mm, options):
        return (
            list(coredns.scan(ctx, layer, [(0, len(layer.data))], **options)),
            set(),
            "observed",
        )

    monkeypatch.setattr(dns, "_scan_address_space", scan)
    records = {1: task(13927, "client"), 2: task(2818, "coredns")}
    observed = list(
        dns.memory_observations(NS(layers=layers), records, {2}, report_servers={2})
    )
    assert {
        (rec.pid, m.id, m.answers[0].address) for rec, _, _, m in observed if m.answers
    } == {
        *((2818, i, BACKEND) for i, _ in bad),
        (13927, 30770, BACKEND),
        (13927, 27, "10.244.160.0"),
    }


def test_negative_scan_requires_a_matching_packet_length():
    raw = packet(flags=0x8503)
    for prefix, expected in (
        (b"abcdef", 0),
        (struct.pack("!H", len(raw)), 1),
        (struct.pack("!4H", 53, 34567, len(raw) + 8, 0), 1),
        (struct.pack("!H", len(raw) + 1), 0),
    ):
        data = prefix + raw + b"garbage"
        for server in (True, False):
            results = list(
                coredns.scan(None, Layer(data), [(0, len(data))], server=server)
            )
            assert len(results) == expected
            if results:
                assert results[0][1].rcode == "NXDOMAIN"


def test_negative_reply_in_length_checked_python_receive_buffer():
    raw = packet(flags=0x8503)
    heap = bytearray(1024)
    heap[32:38] = b"bytes\0"
    struct.pack_into("<3Q", heap, 128 + 24, 32, 33, 1)
    struct.pack_into("<4Q", heap, 512 - 32, 1, 128, len(raw), 0)
    heap[512 : 512 + len(raw)] = raw

    def scan():
        return list(coredns.scan(None, Layer(heap), [(400, 400)]))

    assert scan()[0][1].rcode == "NXDOMAIN"
    heap[32:38] = b"other\0"
    assert not scan()


def test_negative_soa_in_separate_listener_and_client_heaps(monkeypatch):
    def response(serial=1, owner="cluster.local."):
        soa = rr(
            6, PTR + PTR + struct.pack("!5I", serial, 2, 3, 4, 5), name_wire(owner)
        )
        return packet(flags=0x8503, ns=[soa])

    def scan(ctx, layer, mm, options):
        return (
            list(coredns.scan(ctx, layer, [(0, len(layer.data))], **options)),
            set(),
            "observed",
        )

    monkeypatch.setattr(dns, "_scan_address_space", scan)
    wire = response()

    def observations(server, client, *, same_mm=False, listeners=(2,)):
        a, b = task(301, "client"), task(302, "resolver")
        if same_mm:
            a.task.mm = b.task.mm
        layers = {
            "301": Layer(b"abcdef" + client + b"trailing"),
            "302": Layer(b"abcdef" + server + b"trailing"),
        }
        return list(
            dns.memory_observations(NS(layers=layers), {1: a, 2: b}, set(listeners))
        )

    hits = observations(wire, wire)
    assert {
        (rec.pid, m.length, m.rcode, m.framed, m.peer_confirmed)
        for rec, _, _, m in hits
    } == {(pid, len(wire), "NXDOMAIN", False, True) for pid in (301, 302)}
    assert not observations(wire, response(2))
    assert not observations(wire, packet(flags=0x0100))
    assert not observations(wire, wire, same_mm=True)
    assert not observations(wire, wire, listeners=())
    assert not observations(wire, wire, listeners=(1, 2))
    for data in (response(owner="luster.local."), wire[:-1], packet(flags=0x8503)):
        if data == wire[:-1]:
            # An unpadded read must fail when the last byte is unavailable.
            assert not list(
                coredns.scan(None, Layer(data), [(0, len(data))], peer_check=True)
            )
        else:
            assert not observations(data, data)


def flow_fixture(uid="client", target="server"):
    meta = metadata([service(type="NodePort")], [endpoint_slice(target)])
    net = networking.Topology(
        host_netns=1,
        task_netns={1: 1, 2: 2},
        namespaces={
            1: {"interfaces": [dev("eth0", NODE)]},
            2: {"interfaces": [dev("eth0", BACKEND)]},
        },
    )
    original = (NODE, 42100, NODE, 30080)
    entry = dict(
        protocol=17,
        family=4,
        address=5,
        netns_address=1,
        zone=0,
        status=conntrack.IPS_DST_NAT,
        original=original,
        reply=(BACKEND, 9000, NODE, 42100),
    )
    sock = dict(
        sock_address=7,
        netns_address=1,
        family="AF_INET",
        protocol="UDP",
        state="ESTABLISHED",
        local_address=NODE,
        local_port=42100,
        remote_address=NODE,
        remote_port=30080,
    )
    rec = task(11, uid)
    holder = dict(
        task_address=1,
        fd=8,
        file_address=6,
        pod_uid=uid,
        container_id=rec.owner.cid,
        pid=11,
    )
    inv = inventory()
    inv.decoded[6] = inv.sockets_by_address[7] = sock
    inv.observations.append((rec, ("sock", 7), holder, sock))
    inv.holders["sock", 7].append(holder)
    inv.tuples[network.endpoint_tuple(sock)].add((7, 1, 0))
    return meta, net, inv, entry, {1: rec, 2: task(12, "server")}


@pytest.mark.parametrize(
    "client,target,tracked_only",
    [
        ("client", "server", False),
        (None, "server", False),
        (None, "server", True),
        ("client", "remote", False),
        (None, "remote", True),
    ],
)
def test_nodeport_backend_assessment_and_filtered_tree_grid(
    monkeypatch, client, target, tracked_only
):
    meta, net, inv, entry, index = flow_fixture(client, target)
    if tracked_only:
        inv = inventory()
    monkeypatch.setattr(network, "collect_topology", lambda *args: net)
    monkeypatch.setattr(network, "collect_sockets", lambda *args: inv)
    monkeypatch.setattr(
        network, "collect_service_connections", lambda *args: ([entry], None, [])
    )
    rows = list(network.rows(None, None, index, None, meta, {services.ITEM}))
    candidate, flow = rows
    assert candidate.field == "backend_candidate" and flow.field == (
        "conntrack_translation" if tracked_only else "backend"
    )
    payload = json.loads(output.public_text(flow))
    assert payload["source_pod_uid"] == client and payload["backend_pod_uid"] == target
    assert (
        payload["destination_pod_evidence"]
        == "translated endpoint matches EndpointSlice Pod targetRef"
    )
    if target == "server":
        assert candidate.pod_uid == target
        assert flow.pod_uid == (client or target)
        selected = grid_values(output.tree_grid(rows, target))
        assert len(selected) == 2 and all(r[0] == target for r in selected)
        row = next(r for r in selected if r[4] == flow.field)
        assert isinstance(row[1], ABSENT) and isinstance(row[2], ABSENT)
        assert json.loads(row[6])["source_pod_uid"] == client
    else:
        assert isinstance(candidate.pod_uid, ABSENT)
        assert not grid_values(output.tree_grid(rows, target))
        assert (
            isinstance(flow.pod_uid, ABSENT) if not client else flow.pod_uid == client
        )
    if client:
        assert len(grid_values(output.tree_grid(rows, client))) == 1


def test_udp_flow_shows_backend_uid_and_preserves_each_service_port(monkeypatch):
    meta, net, inv, entry, index = flow_fixture()
    meta.services[0]["spec"]["ports"].append(
        dict(name="http2", port=8081, targetPort=9000, protocol="UDP")
    )
    meta.endpoint_slices[0]["ports"].append(
        dict(name="http2", protocol="UDP", port=9000)
    )
    monkeypatch.setattr(network, "collect_topology", lambda *args: net)
    monkeypatch.setattr(network, "collect_sockets", lambda *args: inv)
    monkeypatch.setattr(
        network,
        "collect_service_connections",
        lambda *args: ([entry], "14 incomplete nf_conntrack buckets", []),
    )
    monkeypatch.setattr(traffic, "proxy_modes", lambda *args: ())
    (text,) = traffic.reports(None, None, index, None, None, meta, None)
    assert traffic.field("Frontend", "NodePort") in text
    assert traffic.field("Destination Pod UID", "server") in text
    assert not [
        line
        for line in text.splitlines()
        if line.startswith(("Destination Pod Evidence", "Collection Limitation"))
    ]
    header, _, first, second = (
        text.split("[SERVICE BACKENDS]\n")[1].split("\n\n")[0].splitlines()
    )
    assert "SERVICE PORT" in header and "POD UID" in header
    assert (
        "8080" in first
        and "8081" in second
        and all("9000" in r for r in (first, second))
    )
    # Conflicting Slice UIDs cannot establish a Pod owner.
    meta.endpoint_slices[0]["endpoints"].append(
        {"addresses": [BACKEND], "targetRef": {"kind": "Pod", "uid": "other"}}
    )
    (text,) = traffic.reports(None, None, index, None, None, meta, None)
    assert "Destination Pod UID" not in text


def test_conntrack_only_report_shows_source_uid_without_evidence_line(monkeypatch):
    meta, net, _, entry, index = flow_fixture()
    source = "10.244.0.42"
    net.task_netns[1] = 3
    net.namespaces[3] = {"interfaces": [dev("eth0", source)]}
    entry.update(
        original=(source, 42100, NODE, 30080), reply=(BACKEND, 9000, source, 42100)
    )
    inv = inventory()
    monkeypatch.setattr(network, "collect_topology", lambda *args: net)
    monkeypatch.setattr(network, "collect_sockets", lambda *args: inv)
    monkeypatch.setattr(
        network, "collect_service_connections", lambda *args: ([entry], None, [])
    )
    monkeypatch.setattr(traffic, "proxy_modes", lambda *args: ())
    (text,) = traffic.reports(None, None, index, None, None, meta, None)
    assert traffic.field("Socket Owner", "NO SOCKET OWNER") in text
    assert traffic.field("Source Pod UID", "client") in text
    assert "Source Pod Evidence" not in text


def test_snat_describes_translated_source_and_no_selected_backend():
    flow = dict(
        kind="SNAT",
        source_uid="client",
        local="10.0.0.1:33",
        remote="192.0.2.1:80",
        protocol="TCP",
        state="ESTABLISHED",
        nat={"SNAT": ("10.0.0.1:33", "192.0.2.2:444")},
    )
    lines, *_ = traffic.flow_details([flow], {})
    assert traffic.field("Translated Source", "192.0.2.2:444") in lines
    assert not any("Selected Backend" in line for line in lines)


def test_proxy_config_and_mixed_modes():
    header = b"---\nkind: KubeProxyConfiguration\napiVersion: kubeproxy.config.k8s.io/v1alpha1\n"
    configured = traffic.proxy_config(header + b'mode: ""\n...\n')
    assert configured == "iptables (configured default)"
    assert traffic.proxy_config(header + b"mode: nftables\n... # end\n") == "nftables"
    assert traffic.proxy_config(header + b'mode: ""\n...\n---\nkind: Other\n') is None
    assert traffic.proxy_config(header + b"mode:\n") is None
    rules = {
        "svc": [
            dataplane.Evidence("Kernel Service Chain", "chain", "iptables"),
            dataplane.Evidence("IPVS Virtual Service", "virtual service", "ipvs"),
        ]
    }
    assert traffic.field(
        "Proxy Mode", "iptables, ipvs (observed)"
    ) in traffic.service_details([service()], set(), rules)
    assert traffic.field("Proxy Mode", configured) in traffic.service_details(
        [service()], {configured}, rules
    )


def test_nodeport_remote_in_socket_grid_and_pod_sockets(monkeypatch):
    meta, net, inv, _, index = flow_fixture()
    meta.pod_identities = lambda _: [
        (None, NS(pod_uid="client"), (NS(text_value="client"), NS(text_value="edge")))
    ]
    monkeypatch.setattr(network, "collect_topology", lambda *args: net)
    monkeypatch.setattr(network, "collect_sockets", lambda *args: inv)
    monkeypatch.setattr(
        communication.workloads, "comm_row", lambda *args: NS(text_value="client")
    )
    monkeypatch.setattr(communication.workloads, "container_labels", lambda *args: {})
    (row,) = network.socket_rows(None, None, index, None, net, meta, inv)
    assert json.loads(output.public_text(row))["remote_service"]["uid"] == "svc"
    (report,) = communication.reports(
        None,
        None,
        index,
        {i: NS(error=None, entries=[]) for i in index},
        meta,
        "client",
    )
    assert (
        communication.field("Destination Type", "SERVICE") in report
        and communication.field("Service UID", "svc") in report
    )


@pytest.mark.parametrize(
    "selector,expected",
    [
        (None, None),
        (
            " ABCDEF01_2345_6789_ABCD_EF0123456789 ",
            "abcdef01-2345-6789-abcd-ef0123456789",
        ),
        ("A" * 32, "a" * 32),
        ("  dup-app  ", "dup-app"),
        ("Nonexistent", "Nonexistent"),
        ("", ""),
        ("   ", ""),
    ],
)
@pytest.mark.parametrize("switch", [None, *CLI.FEATURES])
def test_normalized_selector_reaches_every_mode(selector, expected, switch, caplog):
    received = []

    def collect(items, pod):
        received.append((items, pod))
        return ()

    config = {"pod": selector}
    if switch:
        config[switch] = True
    plugin = NS(config=config, _rows=collect)
    assert grid_values(CLI.VolatilityK8s.run(plugin)) == []
    if expected == "":
        assert received == [] and "must not be empty" in caplog.text
    else:
        assert received == [
            ({CLI.FEATURES[switch][0]} if switch else CLI.ALL_ITEMS, expected)
        ]


def test_full_report_uses_normalized_uid_to_render_backend_side():
    backend = "abcdabcd-abcd-abcd-abcd-abcdef123456"
    meta, net, inv, entry, _ = flow_fixture(target=backend)
    assigned = network.namespace_addresses(net)
    ports, exposures = network.frontends(meta, net, assigned)

    def collect(items, pod):
        return services.traffic_rows(
            meta,
            inv,
            net,
            [entry],
            assigned=assigned,
            exposure_index=ports,
            exposure=exposures,
            local_pods={"client", backend},
        )

    selector = backend.upper().replace("-", "_")
    rows = grid_values(
        CLI.VolatilityK8s.run(NS(config={"pod": selector}, _rows=collect))
    )
    assert {r[4] for r in rows} == {"backend", "backend_candidate"}
    assert all(r[0] == backend for r in rows)


def test_native_nodeport_map_and_ambiguous_service_match():
    svc = service(type="NodePort")
    net = networking.Topology(
        host_netns=1, namespaces={1: {"interfaces": [dev("ens3", NODE)]}}
    )
    ports, _ = network.frontends(metadata([svc]), net, network.namespace_addresses(net))
    key = (ip_address(NODE), 30080, "UDP")
    rule = dataplane.Evidence(
        "Kernel Service Rule",
        "nftables drop",
        "nftables",
        chain="no-endpoint-nodeports",
        frontend=key,
    )
    assert services.service_rules([svc], ports, [rule]) == {"svc": [rule]}
    ports[key].append({"uid": "a different generation"})
    assert not services.service_rules([svc], ports, [rule])


def test_negative_other_question_type_preserves_qtype():
    message = coredns.parse_response(packet(typ=15, flags=0x8503))
    (row,) = dns.response_rows([(task(), 1, 2, message)], [])
    assert (
        row.field == "negative_response" and json.loads(row.text_value)["type"] == "MX"
    )
