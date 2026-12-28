"""Bounded, read-only reader for the published systemd Journal File Format."""
from __future__ import annotations

import base64
import bisect
import datetime as dt
import lzma
import os
import re
import struct
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO

from ..core.collector_errors import REASON_CUT
from ..core.evidence_volumes import unix_volume_roots
from ..core.models import ArtifactRecord
from ..core.unread_evidence import note_damaged_start
from ._coverage import UNSUPPORTED_COMPRESSION, is_deleted_copy, with_unread_files
from ._lz4 import Lz4Error, decode_lz4_block
from ._walk import iter_evidence_paths
from ._zstd import zstd_module

FORMAT_REFERENCE = "https://systemd.io/JOURNAL_FILE_FORMAT/"
MAX_FILES = 64
MAX_ENTRIES = 10_000
MAX_BYTES = 256 * 1024 * 1024  # I/O plus inflated payloads, shared across the collection
MAX_PAYLOAD = 1024 * 1024  # compressed or decoded bytes per field
MAX_FIELDS = 256
MAX_DATA_REFS = 500_000  # bounds aggregate per-field output, including damaged/empty references
MAX_ARRAYS = 4096
XZ_MEMORY = 64 * 1024 * 1024
EPOCH = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
FIELD_NAME = re.compile(rb"[A-Z_0-9]{1,64}")
STATE = ("offline", "online", "archived")
HEADER_SIZE = 208  # through tail_entry_monotonic, present in every format revision
OBJECT_HEADER = struct.Struct("<BB6xQ")
REALTIME_LIMIT = 1 << 55  # systemd's VALID_REALTIME(): 0 < realtime < 2^55 microseconds
MONOTONIC_LIMIT = 1 << 55  # systemd's VALID_MONOTONIC(): monotonic < 2^55 microseconds
_M32 = 0xFFFFFFFF
_M64 = 0xFFFFFFFFFFFFFFFF


def _jenkins_hash64(data: bytes) -> int:
    """Bob Jenkins' lookup3 ``hashlittle2`` with zero seeds, combined as ``(c << 32) | b``.

    This is the DATA hash of journals without the keyed-hash flag. The algorithm is
    public domain (lookup3.c, 2006); zero-padding the final block matches its tail rules.
    """
    length = len(data)
    a = b = c = (0xDEADBEEF + length) & _M32
    if not length:
        return c << 32 | b
    pad = -length % 12
    words = struct.unpack(f"<{(length + pad) // 4}I", data + bytes(pad))
    last = len(words) - 3
    for i in range(0, last, 3):
        a = (a + words[i]) & _M32
        b = (b + words[i + 1]) & _M32
        c = (c + words[i + 2]) & _M32
        a = ((a - c) & _M32) ^ ((c << 4 | c >> 28) & _M32)
        c = (c + b) & _M32
        b = ((b - a) & _M32) ^ ((a << 6 | a >> 26) & _M32)
        a = (a + c) & _M32
        c = ((c - b) & _M32) ^ ((b << 8 | b >> 24) & _M32)
        b = (b + a) & _M32
        a = ((a - c) & _M32) ^ ((c << 16 | c >> 16) & _M32)
        c = (c + b) & _M32
        b = ((b - a) & _M32) ^ ((a << 19 | a >> 13) & _M32)
        a = (a + c) & _M32
        c = ((c - b) & _M32) ^ ((b << 4 | b >> 28) & _M32)
        b = (b + a) & _M32
    a = (a + words[last]) & _M32
    b = (b + words[last + 1]) & _M32
    c = (c + words[last + 2]) & _M32
    c = ((c ^ b) - ((b << 14 | b >> 18) & _M32)) & _M32
    a = ((a ^ c) - ((c << 11 | c >> 21) & _M32)) & _M32
    b = ((b ^ a) - ((a << 25 | a >> 7) & _M32)) & _M32
    c = ((c ^ b) - ((b << 16 | b >> 16) & _M32)) & _M32
    a = ((a ^ c) - ((c << 4 | c >> 28) & _M32)) & _M32
    b = ((b ^ a) - ((a << 14 | a >> 18) & _M32)) & _M32
    c = ((c ^ b) - ((b << 24 | b >> 8) & _M32)) & _M32
    return c << 32 | b


def _siphash24(data: bytes, key: bytes) -> int:
    """SipHash-2-4 with a 64-bit result: the DATA hash of keyed-hash journals (key = file ID)."""
    k0, k1 = struct.unpack("<QQ", key)
    v0, v1 = k0 ^ 0x736F6D6570736575, k1 ^ 0x646F72616E646F6D
    v2, v3 = k0 ^ 0x6C7967656E657261, k1 ^ 0x7465646279746573
    length = len(data)
    whole = length & ~7
    final = int.from_bytes(data[whole:], "little") | (length & 0xFF) << 56
    for message in (*struct.unpack(f"<{whole // 8}Q", data[:whole]), final):
        v3 ^= message
        for _ in range(2):
            v0 = (v0 + v1) & _M64
            v1 = (v1 << 13 | v1 >> 51) & _M64 ^ v0
            v0 = (v0 << 32 | v0 >> 32) & _M64
            v2 = (v2 + v3) & _M64
            v3 = (v3 << 16 | v3 >> 48) & _M64 ^ v2
            v0 = (v0 + v3) & _M64
            v3 = (v3 << 21 | v3 >> 43) & _M64 ^ v0
            v2 = (v2 + v1) & _M64
            v1 = (v1 << 17 | v1 >> 47) & _M64 ^ v2
            v2 = (v2 << 32 | v2 >> 32) & _M64
        v0 ^= message
    v2 ^= 0xFF
    for _ in range(4):
        v0 = (v0 + v1) & _M64
        v1 = (v1 << 13 | v1 >> 51) & _M64 ^ v0
        v0 = (v0 << 32 | v0 >> 32) & _M64
        v2 = (v2 + v3) & _M64
        v3 = (v3 << 16 | v3 >> 48) & _M64 ^ v2
        v0 = (v0 + v3) & _M64
        v3 = (v3 << 21 | v3 >> 43) & _M64 ^ v0
        v2 = (v2 + v1) & _M64
        v1 = (v1 << 17 | v1 >> 47) & _M64 ^ v2
        v2 = (v2 << 32 | v2 >> 32) & _M64
    return v0 ^ v1 ^ v2 ^ v3


class JournalError(ValueError):
    def __init__(self, reason: str, offset: int, **details: object):
        super().__init__(reason)
        self.details = {"reason": reason, "source_offset": offset, **details}


class _Budget:
    def __init__(self):
        self.bytes_left = MAX_BYTES
        self.entries_left = MAX_ENTRIES
        self.fields_left = MAX_DATA_REFS

    def charge(self, size: int, offset: int) -> None:
        if size > self.bytes_left:
            raise JournalError("byte-limit", offset)
        self.bytes_left -= size


def _row(path: Path, kind: str, offset: int, **details: object) -> ArtifactRecord:
    return ArtifactRecord(
        provider=JournaldProvider.name, artifact_type="linux-journald-" + kind,
        path=str(path), supported=kind == "entry",
        details={
            "parser": "linux-journald", "parser_version": "journald-v6",
            "source_path": str(path), "source_offset": offset, "source_offset_unit": "byte",
            "reportability": "triage", "coverage_status": "partial", **details,
        },
    )


def _diagnostic(path: Path, issue: JournalError) -> ArtifactRecord:
    details = issue.details.copy()
    return _row(path, "diagnostic", details.pop("source_offset"), **details)


class _Reader:
    def __init__(self, stream: BinaryIO, budget: _Budget):
        self.stream = stream
        self.budget = budget
        self.end = os.fstat(stream.fileno()).st_size
        header = self.read(0, HEADER_SIZE)
        if header[:8] != b"LPKSHHRH":
            raise JournalError("invalid-signature", 0)
        self.flags = struct.unpack_from("<I", header, 12)[0]
        if self.flags & ~31:
            raise JournalError("unsupported-incompatible-flags", 12, incompatible_flags=self.flags)
        if header[16] >= len(STATE):
            raise JournalError("invalid-state", 16)
        self.state = STATE[header[16]]
        self.compact = bool(self.flags & 16)
        self.keyed = bool(self.flags & 4)
        self.file_id = header[24:40]
        self.computed_hashes: dict[int, int] = {}
        self.start, arena_size = struct.unpack_from("<QQ", header, 88)
        if self.start < HEADER_SIZE or self.start % 8 or self.start > self.end:
            raise JournalError("invalid-header-size", 88)
        self.truncated = self.end < self.start + arena_size
        self.end = min(self.end, self.start + arena_size)
        self.n_entries = struct.unpack_from("<Q", header, 152)[0]
        self.array_offset = struct.unpack_from("<Q", header, 176)[0]
        self.skipped_entries = 0
        self.damage_named = self.truncated

    def read(self, offset: int, size: int) -> bytes:
        if offset + size > self.end:
            raise JournalError("truncated-read", offset)
        self.budget.charge(size, offset)
        self.stream.seek(offset)
        data = self.stream.read(size)
        if len(data) != size:
            raise JournalError("truncated-read", offset)
        return data

    def object(self, offset: int, expected: int, minimum: int) -> tuple[int, int, bool]:
        if offset < self.start or offset % 8 or offset > self.end - OBJECT_HEADER.size:
            raise JournalError("invalid-object-offset", offset)
        kind, flags, size = OBJECT_HEADER.unpack(self.read(offset, OBJECT_HEADER.size))
        if kind != expected:
            raise JournalError("unexpected-object-type", offset, object_type=kind)
        if size < minimum or (expected != 1 and flags):
            raise JournalError("invalid-object-header", offset)
        clipped = size > self.end - offset
        if clipped and expected != 6:
            raise JournalError("truncated-object", offset)
        return flags, min(size, self.end - offset), clipped

    def field(self, offset: int, item_hash: int | None, reference: int, issues: list[dict]) -> tuple[str, object]:
        prefix = 72 if self.compact else 64
        flags, size, _ = self.object(offset, 1, prefix + 1)
        file_flag = {0: 0, 1: 1, 2: 2, 4: 8}.get(flags)
        if file_flag is None or self.flags & file_flag != file_flag:
            raise JournalError("invalid-compression-flags", offset)
        data_hash, = struct.unpack("<Q", self.read(offset + 16, 8))
        if item_hash is not None and data_hash != item_hash:
            issues.append({"reason": "item-hash-mismatch", "source_offset": offset, "reference_offset": reference,
                           "item_hash": f"{item_hash:016x}", "data_hash": f"{data_hash:016x}"})
        if size - prefix > MAX_PAYLOAD:
            raise JournalError("field-size-limit", offset)
        payload = self.read(offset + prefix, size - prefix)
        if flags == 2:
            payload = self.unpacked_lz4(payload, offset)
        elif flags == 4:
            payload = self.unpacked_zstd(payload, offset)
        elif flags == 1:
            decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=XZ_MEMORY)
            try:
                payload = decoder.decompress(payload, max_length=min(self.budget.bytes_left, MAX_PAYLOAD) + 1)
            except lzma.LZMAError as error:
                raise JournalError("invalid-or-over-limit-xz", offset) from error
            self.budget.charge(len(payload), offset)
            if len(payload) > MAX_PAYLOAD:
                raise JournalError("field-size-limit", offset)
            if not decoder.eof or decoder.unused_data:
                raise JournalError("invalid-xz", offset)
        # The stored hash covers the uncompressed "NAME=value" payload. A DATA object
        # shared by many entries is hashed once per file.
        computed = self.computed_hashes.get(offset)
        if computed is None:
            computed = _siphash24(payload, self.file_id) if self.keyed else _jenkins_hash64(payload)
            self.computed_hashes[offset] = computed
        if computed != data_hash:
            issues.append({"reason": "data-hash-mismatch", "source_offset": offset, "reference_offset": reference,
                           "hash_function": "siphash24" if self.keyed else "jenkins-lookup3",
                           "data_hash": f"{data_hash:016x}", "computed_hash": f"{computed:016x}"})
        name, separator, value = payload.partition(b"=")
        if not separator or not FIELD_NAME.fullmatch(name):
            raise JournalError("invalid-field-name", offset)
        try:
            decoded = value.decode("utf-8")
        except UnicodeDecodeError:
            return name.decode("ascii"), {"encoding": "base64", "data": base64.b64encode(value).decode("ascii")}
        return name.decode("ascii"), decoded

    def unpacked_lz4(self, payload: bytes, offset: int) -> bytes:
        # WHY: format rule: systemd stores the unpacked size (64-bit) before one raw LZ4 block (compress_blob_lz4).
        size = int.from_bytes(payload[:8], "little")
        if size > MAX_PAYLOAD:
            raise JournalError("field-size-limit", offset)
        self.budget.charge(size, offset)
        try:
            return decode_lz4_block(payload[8:], size)
        except Lz4Error as error:
            raise JournalError("invalid-lz4", offset) from error

    def unpacked_zstd(self, payload: bytes, offset: int) -> bytes:
        zstd = zstd_module()
        if zstd is None:
            raise JournalError(UNSUPPORTED_COMPRESSION, offset, codec="ZSTD", format_reference=FORMAT_REFERENCE)
        decoder = zstd.ZstdDecompressor()
        try:
            unpacked = decoder.decompress(payload, max_length=min(self.budget.bytes_left, MAX_PAYLOAD) + 1)
        except zstd.ZstdError as error:
            raise JournalError("invalid-zstd", offset) from error
        self.budget.charge(len(unpacked), offset)
        if len(unpacked) > MAX_PAYLOAD:
            raise JournalError("field-size-limit", offset)
        if not decoder.eof or decoder.unused_data:
            raise JournalError("invalid-zstd", offset)
        return unpacked

    def entry(self, path: Path, offset: int, array: int) -> ArtifactRecord:
        _, size, _ = self.object(offset, 3, 64)
        seq, realtime, monotonic, boot = struct.unpack("<QQQ16s8x", self.read(offset + 16, 48))
        item = struct.Struct("<I" if self.compact else "<QQ")
        count, remainder = divmod(size - 64, item.size)
        issues = []
        if not count or remainder:
            issues.append({"reason": "invalid-item-list", "source_offset": offset + 64})
        if count > MAX_FIELDS:
            issues.append({"reason": "field-count-limit", "source_offset": offset + 64 + MAX_FIELDS * item.size})
        count = min(count, MAX_FIELDS)
        if count > self.budget.fields_left:
            raise JournalError("data-reference-limit", offset + 64)
        self.budget.fields_left -= count
        raw_items = self.read(offset + 64, count * item.size)
        fields: dict[str, object] = {}
        data_offsets = []
        for index, reference in enumerate(item.iter_unpack(raw_items)):
            reference_offset = offset + 64 + index * item.size
            address = reference[0]
            data_offsets.append(address)
            try:
                key, value = self.field(address, None if self.compact else reference[1], reference_offset, issues)
            except JournalError as error:
                if error.details["reason"] == "byte-limit":
                    raise
                issues.append({**error.details, "reference_offset": reference_offset})
                continue
            if key == "_BOOT_ID" and (not isinstance(value, str) or value.lower() != boot.hex()):
                issues.append({"reason": "boot-id-mismatch", "source_offset": address,
                               "reference_offset": reference_offset, "entry_boot_id_offset": offset + 40})
            if key in fields:
                prior = fields[key]
                if isinstance(prior, list):
                    prior.append(value)
                else:
                    fields[key] = [prior, value]
            else:
                fields[key] = value
        # The entry header is authoritative for both clocks (realtime_raw/monotonic_raw).
        # A stored DATA field with a reserved name keeps its own value and is flagged.
        for key, value, position in (("__REALTIME_TIMESTAMP", realtime, 24), ("__MONOTONIC_TIMESTAMP", monotonic, 32)):
            if key in fields:
                issues.append({"reason": "reserved-timestamp-field", "source_offset": offset + position, "field": key})
            else:
                fields[key] = value
        fields.setdefault("_BOOT_ID", boot.hex())
        # systemd check_object() rejects an entry whose seqnum is 0 or whose clocks fail
        # VALID_REALTIME/VALID_MONOTONIC. The raw values stay; each bad field is cited.
        if seq == 0:
            issues.append({"reason": "invalid-sequence-number", "source_offset": offset + 16})
        timestamp = None
        if 0 < realtime < REALTIME_LIMIT:
            timestamp = (EPOCH + dt.timedelta(microseconds=realtime)).isoformat()
        else:
            issues.append({"reason": "timestamp-out-of-range", "source_offset": offset + 24})
        if monotonic >= MONOTONIC_LIMIT:
            issues.append({"reason": "monotonic-out-of-range", "source_offset": offset + 32})
        return _row(
            path, "entry", offset, length=size, entry_array_offset=array, data_offsets=data_offsets,
            sequence_number=seq, timestamp=timestamp, realtime_raw=realtime, monotonic_raw=monotonic,
            boot_id=boot.hex(), fields=fields,
            journal_state=self.state, compact=self.compact, keyed_hash=self.keyed,
            limitations=issues, coverage_status="partial" if issues else "parsed",
        )

    def rows(self, path: Path) -> Iterator[ArtifactRecord]:
        """Entries in the order of the index. A limit leaves out the oldest ones and says how many."""
        if self.truncated:
            row = _diagnostic(path, JournalError("truncated-arena", self.end))
            if not is_deleted_copy(path):
                row.details.update(
                    parser_error=True,
                    collection_status="unreadable-partial",
                    reason_ko=f"{path.name} 저널 파일이 머리글에 적힌 크기보다 짧습니다. 잘린 부분에 있던 기록은 결과에 없습니다.",
                )
            yield row
        if self.state == "online":
            yield _diagnostic(path, JournalError("online-state", 16))
        slots: list[tuple[int, int, int]] = []
        index_error = None
        try:
            yield from self.index(path, slots)
        except JournalError as error:
            index_error = error
        # WHY: evidence completeness: when a limit ends the read, the newest entries are the ones that are kept.
        found: list[ArtifactRecord] = []
        limit = None
        skipped = self.skipped_entries
        while slots:
            array, position, offset = slots.pop()
            self.budget.entries_left -= 1
            try:
                found.append(self.entry(path, offset, array))
            except JournalError as error:
                if error.details["reason"] in ("byte-limit", "data-reference-limit"):
                    limit, skipped = error, skipped + len(slots) + 1
                    break
                error.details["reference_offset"] = position
                row = _diagnostic(path, error)
                found.append(row if self.damage_named else _named_damage(path, row))
                self.damage_named = True
        yield from reversed(found)
        if limit is None and skipped:
            limit = JournalError("entry-limit", self.array_offset)
        if limit is not None:
            times = [row.details["timestamp"] for row in found if row.details.get("timestamp")]
            limit.details.update(skipped_older_entries=skipped, earliest_event_read=min(times, default=None))
            raise limit
        if index_error is not None:
            raise index_error

    def index(self, path: Path, slots: list[tuple[int, int, int]]) -> Iterator[ArtifactRecord]:
        """Fill ``slots`` with (array, slot, entry) offsets of the newest entries that the budget allows.

        Entry offsets grow along the index. Slots that break that order are left out with an ``invalid-entry-order``
        row, the fewest possible: one slot that points at a later valid entry costs that slot, not the entries
        between."""
        try:
            yield from self._index(path, slots)
        except JournalError:
            yield from self._in_order(path, slots)
            raise
        yield from self._in_order(path, slots)

    @staticmethod
    def _in_order(path: Path, slots: list[tuple[int, int, int]]) -> Iterator[ArtifactRecord]:
        # WHY: evidence completeness: the longest increasing run of offsets keeps every slot that agrees with its
        # neighbours (patience sorting, the earliest slot of an equal offset is replaced by the later one).
        tails: list[int] = []
        tail_slots: list[int] = []
        previous = [-1] * len(slots)
        for index, (_, _, offset) in enumerate(slots):
            place = bisect.bisect_left(tails, offset)
            if place == len(tails):
                tails.append(offset)
                tail_slots.append(index)
            else:
                tails[place], tail_slots[place] = offset, index
            previous[index] = tail_slots[place - 1] if place else -1
        keep = set()
        index = tail_slots[-1] if tail_slots else -1
        while index >= 0:
            keep.add(index)
            index = previous[index]
        if len(keep) == len(slots):
            return
        ordered = []
        for index, (array, position, offset) in enumerate(slots):
            if index in keep:
                ordered.append((array, position, offset))
            else:
                yield _diagnostic(path, JournalError("invalid-entry-order", position, target_offset=offset))
        slots[:] = ordered

    def _index(self, path: Path, slots: list[tuple[int, int, int]]) -> Iterator[ArtifactRecord]:
        remaining = self.n_entries
        self.skipped_entries = max(0, remaining - self.budget.entries_left)
        skip = self.skipped_entries
        array = self.array_offset
        seen = set()
        slot = struct.Struct("<I" if self.compact else "<Q")
        while array and remaining:
            if array in seen:
                raise JournalError("entry-array-cycle", array)
            if len(seen) == MAX_ARRAYS:
                raise JournalError("array-limit", array)
            seen.add(array)
            _, size, clipped = self.object(array, 6, 24)
            if size < 24:
                raise JournalError("truncated-array", array)
            next_array, = struct.unpack("<Q", self.read(array + 16, 8))
            capacity, remainder = divmod(size - 24, slot.size)
            if remainder or clipped:
                yield _diagnostic(path, JournalError("truncated-array", array))
            count = min(capacity, remaining)
            first = min(skip, count)
            skip -= first
            contents = self.read(array + 24 + first * slot.size, (count - first) * slot.size)
            for index, (offset,) in enumerate(slot.iter_unpack(contents), first):
                position = array + 24 + index * slot.size
                # WHY: a corrupt high offset must not disqualify every later slot, so a previous target is rechecked only when the
                # offsets go backwards.
                while slots and offset < slots[-1][2]:
                    _, previous_slot, previous = slots[-1]
                    try:
                        self.object(previous, 3, 64)
                    except JournalError as error:
                        if error.details["reason"] == "byte-limit":
                            raise
                        slots.pop()
                        self.budget.entries_left -= 1
                        error.details["reference_offset"] = previous_slot
                        yield _diagnostic(path, error)
                    else:
                        break
                if not offset:
                    yield _diagnostic(path, JournalError("invalid-entry-order", position, target_offset=offset))
                    continue
                if slots and offset < slots[-1][2]:
                    # WHY: evidence completeness: a slot going backwards must point at an entry before it may join the
                    # order run; a run of such slots at non-entries would otherwise outvote the intact entries before.
                    try:
                        self.object(offset, 3, 64)
                    except JournalError as error:
                        if error.details["reason"] == "byte-limit":
                            raise
                        self.budget.entries_left -= 1
                        error.details["reference_offset"] = position
                        yield _diagnostic(path, error)
                        continue
                slots.append((array, position, offset))
            remaining -= count
            array = next_array
        if remaining:
            raise JournalError("incomplete-entry-index", array or 176, missing_entries=remaining)


def _named_damage(path: Path, row: ArtifactRecord) -> ArtifactRecord:
    """``row``, which also names the journal as one with records that could not be read."""
    if not is_deleted_copy(path):
        row.details.update(
            parser_error=True,
            collection_status="unreadable-partial",
            reason_code=REASON_CUT,
            reason_ko=f"{path.name} 저널 파일의 일부가 손상되어 읽지 못한 기록이 있습니다. 이 저널에 어떤 기록이 없다고 판단하지 마세요.",
        )
    return row


def _newest_entry_time(path: Path) -> int:
    """``tail_entry_realtime`` of the header; 0 when the file has none to read."""
    try:
        with path.open("rb") as stream:
            header = stream.read(HEADER_SIZE)
    except OSError:
        return 0
    return struct.unpack_from("<Q", header, 192)[0] if len(header) == HEADER_SIZE and header[:8] == b"LPKSHHRH" else 0


def _costs_entries(diagnostic: ArtifactRecord) -> bool:
    # WHY: a journal copied from a running system is in the online state; that alone leaves no entry of the evidence unread.
    return diagnostic.details["reason"] != "online-state"


# WHY: these notes of an entry say what is odd about its bytes; the values themselves are in the record.
_VALUES_PRESENT = frozenset(
    {
        "item-hash-mismatch", "data-hash-mismatch", "boot-id-mismatch", "reserved-timestamp-field",
        "invalid-sequence-number", "timestamp-out-of-range", "monotonic-out-of-range",
    }
)


def _lost_values(entry: ArtifactRecord) -> list[dict]:
    return [note for note in entry.details["limitations"] if note["reason"] not in _VALUES_PRESENT]  # type: ignore[attr-defined]


class JournaldProvider:
    name = "linux-journald"
    collector_kind = "linux-journald"
    target_platform = "linux"
    description = "Linux systemd journal entries"

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterator[ArtifactRecord]:
        for volume in unix_volume_roots(root):
            yield from with_unread_files(
                self.name,
                self.collect_volume(volume),
                subject_ko="시스템 저널을",
                is_loss=_costs_entries,
                lost_values=_lost_values,
            )

    def collect_volume(self, root: Path) -> Iterator[ArtifactRecord]:
        directory = root.resolve()
        for component in ("var", "log", "journal"):
            directory = directory / component
            if directory.is_symlink() or not directory.is_dir():
                return
        budget = _Budget()
        files = 0
        # WHY: evidence order: the newest journal first, then by path, so a limit cuts old files and never by chance.
        candidates = sorted(path for path in iter_evidence_paths(directory)
                            if path.name.endswith((".journal", ".journal~"))
                            and not path.is_symlink() and path.is_file() and path.resolve().is_relative_to(directory))
        candidates.sort(key=_newest_entry_time, reverse=True)
        for path in candidates:
            if files >= MAX_FILES:
                yield _diagnostic(path, JournalError("file-limit", 0))
                return
            files += 1
            reader = None
            try:
                with path.open("rb") as stream:
                    reader = _Reader(stream, budget)
                    yield from reader.rows(path)
            except JournalError as error:
                if error.details["reason"] in ("entry-limit", "byte-limit", "data-reference-limit"):
                    error.details["unread_journal_files"] = len(candidates) - files
                    yield _diagnostic(path, error)
                    return
                row = _diagnostic(path, error)
                if error.details["reason"] == "invalid-signature":
                    if path.stat().st_size:
                        note_damaged_start(path)
                elif not error.details["reason"].startswith("unsupported") and not (reader and reader.damage_named):
                    row = _named_damage(path, row)
                yield row
            except OSError as error:
                yield _diagnostic(path, JournalError("read-error", 0, errno=error.errno))
