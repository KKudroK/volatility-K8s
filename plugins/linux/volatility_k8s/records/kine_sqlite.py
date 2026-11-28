"""Read Kine registry rows from a resident SQLite file and its committed WAL prefix."""

import sqlite3
import struct
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

MAX_DB = 64 << 20
PREFIXES = {
    "Pod": "/registry/pods/",
    "Event": "/registry/events/",
    "Service": "/registry/services/specs/",
    "EndpointSlice": "/registry/endpointslices/",
    "PersistentVolume": "/registry/persistentvolumes/",
    "PersistentVolumeClaim": "/registry/persistentvolumeclaims/",
}


def wal_prefix(content):
    """Only a contiguous WAL prefix can participate in its rolling checksum."""
    prefix = bytearray()
    for offset, data in content.ranges:
        if offset != len(prefix):
            break
        prefix.extend(data)
    return prefix


def checksum(data, state, endian):
    first, second = state
    for x, y in struct.iter_unpack(endian + "II", data):
        first = (first + x + second) & 0xFFFFFFFF
        second = (second + y + first) & 0xFFFFFFFF
    return first, second


def snapshot(db, wal):
    if not db or len(db) < 100 or len(db) > MAX_DB or db[:16] != b"SQLite format 3\x00":
        return
    page_size = int.from_bytes(db[16:18], "big")
    page_size = 65536 if page_size == 1 else page_size
    if (
        not 512 <= page_size <= 65536
        or page_size & (page_size - 1)
        or len(db) % page_size
    ):
        return
    if not wal:
        return db
    if len(wal) < 32 or len(wal) > MAX_DB:
        return
    magic, version, ps = struct.unpack_from(">III", wal)
    if magic not in (0x377F0682, 0x377F0683) or version != 3007000 or ps != page_size:
        return
    endian = "<" if magic == 0x377F0682 else ">"
    state = checksum(wal[:24], (0, 0), endian)
    if state != struct.unpack_from(">II", wal, 24):
        return
    image = bytearray(db)
    pending = {}
    for off in range(32, len(wal) - 23 - ps, 24 + ps):
        page, count = struct.unpack_from(">II", wal, off)
        if (
            not page
            or max(page, count) > MAX_DB // ps
            or wal[off + 8 : off + 16] != wal[16:24]
        ):
            break
        chunk = wal[off + 24 : off + 24 + ps]
        state = checksum(wal[off : off + 8] + chunk, state, endian)
        if state != struct.unpack_from(">II", wal, off + 16):
            break
        pending[page] = chunk
        if count:
            length = count * ps
            if length > len(image):
                # SQLite may extend only through pages supplied by this transaction.
                if any(
                    i not in pending for i in range(len(image) // ps + 1, count + 1)
                ):
                    return
                image.extend(bytes(length - len(image)))
            del image[length:]
            for number, data in pending.items():
                if number <= count:
                    image[(number - 1) * ps : number * ps] = data
            pending.clear()
    return image


def records(db, wal, kinds=PREFIXES):
    prefixes = [prefix + "*" for kind, prefix in PREFIXES.items() if kind in kinds]
    if not prefixes:
        return
    image = snapshot(db, wal)
    if not image:
        return
    # Open an immutable copy. SQLite handles B-trees and overflow chains, and
    # cannot acquire or mutate a journal beside the original evidence.
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / "snapshot.db"
        path.write_bytes(image)
        with closing(sqlite3.connect(path.as_uri() + "?immutable=1", uri=True)) as conn:
            conn.execute("PRAGMA trusted_schema=OFF")
            try:
                schema = conn.execute(
                    "SELECT sql FROM sqlite_master WHERE type='table' AND name='kine'"
                ).fetchone()
                if not schema or not schema[0].upper().startswith("CREATE TABLE"):
                    return
                # A cached secondary index can omit rows present in the Kine table.
                sql = (
                    "SELECT id, name, CASE WHEN deleted=0 THEN value END "
                    "FROM kine NOT INDEXED WHERE "
                    + " OR ".join("name GLOB ?" for _ in prefixes)
                    + " ORDER BY id"
                )
                for rev, key, data in conn.execute(sql, prefixes):
                    if (
                        isinstance(rev, int)
                        and isinstance(key, str)
                        and (data is None or isinstance(data, bytes))
                    ):
                        yield rev, key, data
            except sqlite3.DatabaseError:
                return
