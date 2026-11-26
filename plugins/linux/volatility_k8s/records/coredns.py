"""Recover resident DNS address responses from Kubernetes process VMAs."""

import hashlib
import ipaddress
import re
import struct
from bisect import bisect_right
from dataclasses import dataclass
from typing import Tuple

from volatility3.framework import exceptions
from volatility3.framework.layers import scanners

_HEADER = struct.Struct("!6H")
_QUESTION = struct.Struct("!2H")
_RR = struct.Struct("!HHIH")
_ADDRESS_SIZE = {1: 4, 28: 16}
# RR types with domain RDATA defined by RFC 1035 and related DNS records.
_NAME_ONLY = {2, 3, 4, 5, 7, 8, 9, 12, 39}
_PREFIXED_NAME = {15: 2, 18: 2, 21: 2, 33: 6, 36: 2}
_MAX_MESSAGE = 65535
_LABEL = re.compile(rb"[A-Za-z0-9_*-]+")
_SERVICE_LABEL = b"\x03svc"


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
class DNSMessage:
    id: int
    questions: Tuple[DNSQuestion, ...]
    answers: Tuple[DNSAnswer, ...]
    length: int
    sha256: str


def _positive_response(flags):
    # QR is set; opcode, truncation, reserved bit and RCODE are zero.
    return flags & 0xFA4F == 0x8000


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


def parse_response(data):
    """Decode a positive standard address response at offset zero of a preview."""
    data = data[:_MAX_MESSAGE]
    try:
        ident, flags, qd, an, ns, ar = _HEADER.unpack_from(data)
        if not _positive_response(flags) or qd != 1 or not an:
            return None
        # Only validated question, owner and domain RDATA offsets can be targets.
        boundaries = set()
        qname, pos = _name(data, _HEADER.size, boundaries)
        qtype, qclass = _QUESTION.unpack_from(data, pos)
        if qname == "." or qclass != 1 or qtype not in (1, 28, 255):
            return None
        pos += _QUESTION.size
        answers = []
        opt_seen = False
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
                if cls == 1 and typ in _ADDRESS_SIZE:
                    if length != _ADDRESS_SIZE[typ]:
                        return None
                    if section == 0 and name == qname and qtype in (typ, 255):
                        address = str(ipaddress.ip_address(data[pos:end]))
                        answers.append(DNSAnswer(name, address, typ, ttl))
                pos = end
    except (struct.error, ValueError):
        return None
    if answers:
        return DNSMessage(
            ident,
            (DNSQuestion(qname, qtype, qclass),),
            tuple(answers),
            pos,
            hashlib.sha256(data[:pos]).hexdigest(),
        )


def _candidate_offsets(prefix):
    # Locate the header before a question of the form service.namespace.svc.<domain>.
    for offset in range(len(prefix) - _HEADER.size - 3):
        _, flags, qd, an, _, _ = _HEADER.unpack_from(prefix, offset)
        if not _positive_response(flags) or qd != 1 or not an:
            continue
        first = offset + _HEADER.size
        service_size = prefix[first]
        second = first + 1 + service_size
        if 0 < service_size <= 63 and second < len(prefix):
            namespace_size = prefix[second]
            if 0 < namespace_size <= 63 and second + 1 + namespace_size == len(prefix):
                yield offset


def scan(context, layer, sections):
    """Yield the virtual address and decoded message for each resident copy."""
    sections = sorted(sections)
    if not sections:
        return
    starts = [start for start, _ in sections]
    scanner = scanners.RegExScanner(_SERVICE_LABEL, re.IGNORECASE)
    seen = set()
    for anchor in layer.scan(context, scanner, sections=sections):
        section_start, size = sections[bisect_right(starts, anchor) - 1]
        section_end = section_start + size
        # Two DNS labels of at most 63 octets each can precede the svc label.
        before = max(section_start, anchor - _HEADER.size - 2 * 64)
        if anchor - before < _HEADER.size + 4:
            continue
        try:
            prefix = layer.read(before, anchor - before, pad=True)
        except exceptions.InvalidAddressException:
            continue
        for offset in _candidate_offsets(prefix):
            address = before + offset
            if address in seen:
                continue
            try:
                preview = layer.read(
                    address, min(section_end - address, _MAX_MESSAGE), pad=True
                )
                message = parse_response(preview)
                if message is None:
                    continue
                # A padded preview can cross absent pages. Require the actual bytes.
                if layer.read(address, message.length) != preview[: message.length]:
                    continue
            except exceptions.InvalidAddressException:
                continue
            seen.add(address)
            yield address, message
