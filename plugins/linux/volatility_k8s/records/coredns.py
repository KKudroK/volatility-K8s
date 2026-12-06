"""Recover resident DNS address responses from Kubernetes process VMAs."""

import hashlib
import ipaddress
import re
import struct
from bisect import bisect_right
from dataclasses import dataclass, replace
from typing import Optional, Tuple, Union

from volatility3.framework import exceptions
from volatility3.framework.layers import scanners

_HEADER = struct.Struct("!6H")
_QUESTION = struct.Struct("!2H")
_RR = struct.Struct("!HHIH")
RECORD_TYPES = {
    1: "A",
    5: "CNAME",
    12: "PTR",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    255: "ANY",
}
NEGATIVE_TYPES = {
    2: "NS",
    6: "SOA",
    15: "MX",
    35: "NAPTR",
    43: "DS",
    48: "DNSKEY",
    64: "SVCB",
    65: "HTTPS",
    257: "CAA",
}
_ADDRESS_SIZE = {1: 4, 28: 16}
# RR types with domain RDATA defined by RFC 1035 and related DNS records.
_NAME_ONLY = {2, 3, 4, 5, 7, 8, 9, 12, 39}
_PREFIXED_NAME = {15: 2, 18: 2, 21: 2, 33: 6, 36: 2}
_MAX_MESSAGE = 65535
_LABEL = re.compile(rb"[A-Za-z0-9_*-]+")
_SERVICE_LABEL = b"\x03svc"
# The match begins at the flags, two bytes after the DNS message ID. Restrict
# the broader scan to named DNS components and still validate the full message.
_SERVER_HEADER = (
    rb"(?:[\x80\x81\x84\x85][\x00\x10\x20\x30\x80\x90\xa0\xb0]\x00\x01(?!\x00\x00).{6}"
    rb"|[\x80\x81\x84\x85][\x03\x13\x23\x33\x83\x93\xa3\xb3]\x00\x01\x00\x00.{4}"
    rb"|[\x00\x01][\x00\x10\x20\x30]\x00\x01\x00{5}[\x00\x01])"
    rb"[\x01-\x3f][A-Za-z0-9_]"
)


@dataclass(frozen=True)
class DNSQuestion:
    name: str
    type: int
    class_: int


@dataclass(frozen=True)
class DNSAnswer:
    name: str
    address: str
    type: int
    ttl: int


@dataclass(frozen=True)
class SRVAnswer:
    name: str
    priority: int
    weight: int
    port: int
    target: str
    ttl: int
    type: int = 33


@dataclass(frozen=True)
class RecordAnswer:
    name: str
    type: int
    answer: str
    ttl: Optional[int]
    strings: Tuple[str, ...] = ()


@dataclass(frozen=True)
class DNSMessage:
    id: int
    questions: Tuple[DNSQuestion, ...]
    answers: Tuple[Union[DNSAnswer, SRVAnswer, RecordAnswer], ...]
    length: int
    sha256: str
    rcode: Optional[str] = None
    framed: bool = False
    authority_soa: bool = False
    peer_confirmed: bool = False


def _positive_response(flags):
    # QR is set; opcode, truncation, reserved bit and RCODE are zero.
    return flags & 0xFA4F == 0x8000


def _negative_response(flags, qd, an):
    return flags & 0xFA4F == 0x8003 and qd == 1 and an == 0


def _query_header(flags, qd, an, ns, ar):
    return flags & ~0x0130 == 0 and qd == 1 and not (an or ns) and ar in (0, 1)


def _name(data, pos, boundaries, end=None):
    labels = []
    positions = []
    consumed = None
    expanded = 1
    limit = len(data) if end is None else end
    while pos < limit:
        if consumed is None:
            positions.append(pos)
        size = data[pos]
        if size == 0:
            boundaries.update(positions)
            return ".".join(labels) + ".", consumed or pos + 1
        if size & 0xC0 == 0xC0:
            if pos + 2 > limit:
                break
            target = ((size & 0x3F) << 8) | data[pos + 1]
            if target >= pos or target not in boundaries:
                break
            # Reached bytes must precede the pointer, even after following labels.
            # Shrinking the bound at every pointer also excludes label/pointer cycles.
            consumed = consumed or pos + 2
            limit, pos = pos, target
            continue
        end = pos + 1 + size
        expanded += 1 + size
        if size > 63 or end > limit or expanded > 255:
            break
        label = data[pos + 1 : end]
        if not _LABEL.fullmatch(label):
            break
        labels.append(label.decode("ascii").lower())
        pos = end
    raise ValueError("invalid DNS name")


def _edns_options(data, pos, end):
    while pos < end:
        if pos + 4 > end:
            break
        _, length = _QUESTION.unpack_from(data, pos)
        pos += 4 + length
    return pos == end


def _valid_domain_rdata(data, pos, end, typ, boundaries):
    if typ in _NAME_ONLY or typ in _PREFIXED_NAME:
        _, after = _name(data, pos + _PREFIXED_NAME.get(typ, 0), boundaries, end)
        return after == end
    if typ in (6, 14, 17):
        _, after = _name(data, pos, boundaries, end)
        _, after = _name(data, after, boundaries, end)
        return after + (20 if typ == 6 else 0) == end
    return True


def _txt(data, pos, end):
    if not 0 < end - pos <= 4096:
        raise ValueError("invalid TXT size")
    strings = []
    while pos < end:
        size = data[pos]
        pos += 1
        if pos + size > end or any(
            not 32 <= ch <= 126 for ch in data[pos : pos + size]
        ):
            raise ValueError("invalid TXT string")
        strings.append(data[pos : pos + size].decode("ascii"))
        pos += size
    return tuple(strings)


def parse_response(data, *, exact=False, allow_soa_prefix=False):
    """Decode complete sections; an unframed SOA prefix needs a peer witness."""
    if len(data) > _MAX_MESSAGE:
        return None
    try:
        ident, flags, qd, an, ns, ar = _HEADER.unpack_from(data)
        negative = _negative_response(flags, qd, an)
        if not negative and (not _positive_response(flags) or qd != 1 or not an):
            return None
        # Only validated question, owner and domain RDATA offsets can be targets.
        boundaries = set()
        qname, pos = _name(data, _HEADER.size, boundaries)
        qtype, qclass = _QUESTION.unpack_from(data, pos)
        if (
            qname == "."
            or qclass != 1
            or not qtype
            or (not negative and qtype not in RECORD_TYPES)
        ):
            return None
        if negative and not re.fullmatch(
            r"(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?\.){2,}", qname
        ):
            return None
        pos += _QUESTION.size
        answers = []
        owners = {qname}
        opt_seen = False
        authority_soa = False
        for section, count in enumerate((an, ns, ar)):
            for _ in range(count):
                name, pos = _name(data, pos, boundaries)
                typ, cls, ttl, length = _RR.unpack_from(data, pos)
                pos += _RR.size
                end = pos + length
                if (
                    not typ
                    or end > len(data)
                    or not _valid_domain_rdata(data, pos, end, typ, boundaries)
                ):
                    return None
                if typ == 41:
                    if (
                        opt_seen
                        or section != 2
                        or name != "."
                        or ttl >> 16
                        or not _edns_options(data, pos, end)
                    ):
                        return None
                    opt_seen = True
                if cls == 1 and typ in _ADDRESS_SIZE and length != _ADDRESS_SIZE[typ]:
                    return None
                if cls == 1 and typ != 41 and ttl > 0x7FFFFFFF:
                    return None
                if (
                    section == 1
                    and typ == 6
                    and cls == 1
                    and (name == "." or qname == name or qname.endswith("." + name))
                ):
                    authority_soa = True
                if (
                    cls == 1
                    and section == 0
                    and name in owners
                    and (
                        qtype in (typ, 255)
                        or typ == 5
                        or (name != qname and typ in _ADDRESS_SIZE)
                    )
                ):
                    if typ in _ADDRESS_SIZE:
                        answers.append(
                            DNSAnswer(
                                name, str(ipaddress.ip_address(data[pos:end])), typ, ttl
                            )
                        )
                    elif typ == 33:
                        priority, weight, port = struct.unpack_from("!3H", data, pos)
                        target, _ = _name(data, pos + 6, boundaries, end)
                        answers.append(
                            SRVAnswer(name, priority, weight, port, target, ttl)
                        )
                    elif typ in (5, 12):
                        target, _ = _name(data, pos, boundaries, end)
                        answers.append(RecordAnswer(name, typ, target, ttl))
                        if typ == 5:
                            owners.add(target)
                    elif typ == 16:
                        strings = _txt(data, pos, end)
                        answers.append(
                            RecordAnswer(name, typ, " ".join(strings), ttl, strings)
                        )
                pos = end
    except (struct.error, ValueError):
        return None
    if pos != len(data) and (
        exact or (negative and not (allow_soa_prefix and authority_soa))
    ):
        return None
    if negative:
        answers.append(RecordAnswer(qname, qtype, "NXDOMAIN", None))
    if answers:
        return DNSMessage(
            ident,
            (DNSQuestion(qname, qtype, qclass),),
            tuple(answers),
            pos,
            hashlib.sha256(data[:pos]).hexdigest(),
            "NXDOMAIN" if negative else None,
            authority_soa=authority_soa,
        )


def parse_query(data):
    """Decode a resident standard address query, including an optional OPT RR."""
    data = data[:_MAX_MESSAGE]
    try:
        ident, flags, qd, an, ns, ar = _HEADER.unpack_from(data)
        if not _query_header(flags, qd, an, ns, ar):
            return None
        name, pos = _name(data, _HEADER.size, set())
        typ, cls = _QUESTION.unpack_from(data, pos)
        if name == "." or cls != 1 or typ not in RECORD_TYPES:
            return None
        pos += _QUESTION.size
        if ar:
            if data[pos : pos + 1] != b"\x00":
                return None
            kind, _, ttl, length = _RR.unpack_from(data, pos + 1)
            pos += _RR.size + 1
            end = pos + length
            if (
                kind != 41
                or ttl >> 16
                or end > len(data)
                or not _edns_options(data, pos, end)
            ):
                return None
            pos = end
        return DNSMessage(
            ident,
            (DNSQuestion(name, typ, cls),),
            (),
            pos,
            hashlib.sha256(data[:pos]).hexdigest(),
        )
    except (struct.error, ValueError):
        return None


def _candidate_offsets(prefix, queries=False):
    # Locate the header before a question of the form service.namespace.svc.<domain>.
    for offset in range(len(prefix) - _HEADER.size - 3):
        _, flags, qd, an, ns, ar = _HEADER.unpack_from(prefix, offset)
        if not (
            (_positive_response(flags) and qd == 1 and an)
            or _negative_response(flags, qd, an)
            or (queries and _query_header(flags, qd, an, ns, ar))
        ):
            continue
        position = offset + _HEADER.size
        for count in range(1, 5):
            size = prefix[position]
            position += size + 1
            if not 0 < size <= 63 or position > len(prefix):
                break
            if position == len(prefix):
                # service.namespace or _port._proto.service.namespace before "svc".
                if count in (2, 4):
                    yield offset
                break


def _service_locations(context, layer, sections, starts, queries):
    scanner = scanners.RegExScanner(_SERVICE_LABEL, re.IGNORECASE)
    for anchor in layer.scan(context, scanner, sections=sections):
        section_start, size = sections[bisect_right(starts, anchor) - 1]
        section_end = section_start + size
        # A DNS name occupies at most 255 octets on the wire.
        before = max(section_start, anchor - _HEADER.size - 255)
        if anchor - before < _HEADER.size + 4:
            continue
        try:
            prefix = layer.read(before, anchor - before, pad=True)
        except exceptions.InvalidAddressException:
            continue
        for offset in _candidate_offsets(prefix, queries):
            yield before + offset, section_end


def _server_locations(context, layer, sections, starts):
    scanner = scanners.RegExScanner(_SERVER_HEADER, re.DOTALL)
    for anchor in layer.scan(context, scanner, sections=sections):
        position = bisect_right(starts, anchor) - 1
        if position >= 0:
            start, size = sections[position]
            if anchor >= start + 2:
                yield anchor - 2, start + size


def _frame_lengths(layer, address, start, available):
    # TCP lengths and UDP headers can survive beside a DNS packet.
    before = min(32, address - start)
    try:
        prefix = layer.read(address - before, before) if before else b""
    except exceptions.InvalidAddressException:
        return
    if len(prefix) >= 8:
        src, dst, size, _ = struct.unpack("!4H", prefix[-8:])
        if src == 53 and dst and 8 < size <= available + 8:
            yield size - 8
    if len(prefix) >= 2:
        yield int.from_bytes(prefix[-2:], "big")
    if len(prefix) != 32:
        return
    # The E01 client keeps Python bytes returned by recv/read. A live 64-bit
    # little-endian PyBytesObject has an independent size even after the
    # transport header has been discarded. Verify the type before using it.
    refs, type_ptr, size = struct.unpack_from("<QQq", prefix)
    if (
        not 0 < refs < 1 << 31
        or not type_ptr
        or type_ptr % 8
        or not _HEADER.size < size <= min(_MAX_MESSAGE, available - 1)
    ):
        return
    try:
        name, base_size, item_size = struct.unpack("<3Q", layer.read(type_ptr + 24, 24))
        if (
            (base_size, item_size) == (33, 1)
            and layer.read(name, 6) == b"bytes\0"
            and layer.read(address + size, 1) == b"\0"
        ):
            yield size
    except exceptions.InvalidAddressException:
        return


def scan(context, layer, sections, *, queries=False, server=False, peer_check=False):
    """Yield fully resident DNS messages at validated process addresses."""
    sections = sorted(sections)
    if not sections:
        return
    starts = [start for start, _ in sections]
    locations = _service_locations(context, layer, sections, starts, queries)
    if server:
        locations = _server_locations(context, layer, sections, starts)
    seen = set()
    for address, section_end in locations:
        if address in seen:
            continue
        seen.add(address)
        try:
            available = section_end - address
            start = starts[bisect_right(starts, address) - 1]
            preview = layer.read(address, min(available, 512), pad=True)
            message = parse_response(preview, allow_soa_prefix=peer_check) or (
                parse_query(preview) if queries else None
            )
            lengths = (
                set(_frame_lengths(layer, address, start, available))
                if message is None or message.answers
                else set()
            )
            if not message and len(preview) >= _HEADER.size:
                _, flags, qd, an, ns, _ = _HEADER.unpack_from(preview)
                if _negative_response(flags, qd, an):
                    for length in sorted(lengths):
                        if _HEADER.size < length <= min(available, _MAX_MESSAGE):
                            message = parse_response(
                                layer.read(address, length, pad=True), exact=True
                            )
                            if message:
                                break
                    if not message and peer_check and ns and len(preview) < available:
                        message = parse_response(
                            layer.read(address, min(available, _MAX_MESSAGE), pad=True),
                            allow_soa_prefix=True,
                        )
                elif len(preview) < available:
                    preview = layer.read(
                        address, min(available, _MAX_MESSAGE), pad=True
                    )
                    message = parse_response(preview) or (
                        parse_query(preview) if queries else None
                    )
            if not message:
                continue
            framed = message.length in lengths
            if message.rcode and not (framed or (peer_check and message.authority_soa)):
                continue
            # Padded previews may cross absent pages. Verify the entire claimed message.
            resident = layer.read(address, message.length)
            if hashlib.sha256(resident).hexdigest() != message.sha256:
                continue
            message = replace(message, framed=framed)
        except exceptions.InvalidAddressException:
            continue
        yield address, message
