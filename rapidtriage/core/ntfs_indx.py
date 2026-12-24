"""Bounded NTFS directory index (``$I30`` / ``INDX``) parser: allocated entries and slack.

A directory's ``$INDEX_ALLOCATION`` stream is a sequence of index buffers
(``INDX`` records). When a file is deleted its index entry is not erased: the
node's used length (``index_length``) shrinks and the entry bytes stay behind
in the node's *slack*, so the name and the four ``$FILE_NAME`` FILETIMEs
survive even after the MFT record has been reused. Recovering those names is
what this module does; the allocated entries are parsed as well so a slack
name can be told apart from a name that is still live.

Layout (same fields the repository already decodes elsewhere -- the
``$FILE_NAME`` body is byte-for-byte what
``artifacts/windows/filesystem.parse_file_name_attribute`` reads, and the test
volume generator ``tests/ntfs_volume_gen`` writes the same buffers):

* index buffer header: ``INDX`` magic, update sequence array offset/count
  (0x04/0x06), ``$LogFile`` sequence number (0x08), the buffer's VCN (0x10);
* index node header at 0x18: first entry offset, used length
  (``index_length``) and allocated length, all relative to 0x18, then flags;
* index entry: MFT reference of the indexed file (0x00), entry length (0x08),
  key ($FILE_NAME) length (0x0A), flags (0x0C; 0x01 sub-node, 0x02 last entry),
  then the ``$FILE_NAME`` key at 0x10 -- parent reference, created / modified /
  MFT-modified / accessed FILETIMEs, allocated and real size, file attributes,
  name length, namespace and the UTF-16LE name.

Every buffer's fixups are validated and applied before any entry is read
(:func:`rapidtriage.core.ntfs_logfile.apply_fixups`); a buffer whose update
sequence numbers do not match is still parsed, with every row of it flagged
``usa-fixup-failed`` instead of silently trusting the four bytes per sector
that the array would have restored.

Slack is carved at 8-byte alignment (the alignment NTFS writes entries at).
When the last entry of a leaf is removed, the 16-byte end entry moves down over
that entry's header and leaves its ``$FILE_NAME`` key behind; such a key is read
without a file reference (``index-entry-header-overwritten``).
A candidate becomes a row only when it passes the plausibility gate of
:func:`parse_index_entry`; every rejection is counted by reason in
:class:`IndxScan` (``rejected_reasons``) with bounded samples, so a slack
region that produced nothing says why. Read and entry caps are disclosed as
``scan_truncated`` / ``buffer_cap_reached`` / ``entry_cap_reached`` rather
than cutting the output silently.
"""

from __future__ import annotations

import struct
from collections.abc import Iterator
from dataclasses import dataclass, field

from .filetime import filetime_to_iso
from .ntfs_logfile import (
    FILETIME_MAX_PLAUSIBLE,
    FILETIME_MIN_PLAUSIBLE,
    FixupError,
    apply_fixups,
)

PARSER_NAME = "rapidtriage-ntfs-indx"
PARSER_VERSION = "1"
ARTIFACT_TYPE_SLACK = "indx-slack-entry"
ARTIFACT_TYPE_ALLOCATED = "indx-allocated-entry"

INDX_MAGIC = b"INDX"
SECTOR_SIZE = 512
NODE_HEADER_OFFSET = 0x18
ENTRY_HEADER_SIZE = 0x10
FILE_NAME_HEADER_SIZE = 0x42  # parent ref + 4 FILETIMEs + sizes + flags + name length/namespace
SLACK_ALIGNMENT = 8
DEFAULT_INDEX_BUFFER_SIZE = 4096
# An index buffer is a whole number of sectors, at least one sector and at most 64 KiB
# (NTFS writes 4 KiB on every default-formatted volume).
MIN_INDEX_BUFFER_SIZE = 512
MAX_INDEX_BUFFER_SIZE = 65536

# Caps of one parse; the read cap belongs to the caller (artifacts: INDX_SCAN_LIMIT).
MAX_BUFFERS = 65_536
MAX_ENTRIES = 200_000
MAX_ENTRIES_PER_BUFFER = 4096
MAX_NAME_CHARS = 255
MAX_REJECT_SAMPLES = 50
# A $FILE_NAME size field is a 64-bit byte count; no NTFS file is near 2^48 bytes (256 TiB),
# so a larger value is uninitialised slack rather than a size.
MAX_PLAUSIBLE_SIZE = 1 << 48
# $FILE_NAME namespaces (POSIX, Win32, DOS, Win32&DOS); anything else is not a name record.
MAX_NAMESPACE = 3
NAMESPACE_NAMES = {0: "POSIX", 1: "Win32", 2: "DOS", 3: "Win32&DOS"}
# Characters NTFS cannot store in a name; finding one means the bytes are not a name.
ILLEGAL_NAME_CHARS = '\\/:*?"<>|'

FILE_ATTRIBUTE_DIRECTORY = 0x10000000  # $FILE_NAME "has an index present" flag


@dataclass
class IndxScan:
    """Counters of one bounded parse (goes into the inventory row)."""

    source_size: int = 0
    scan_bytes: int = 0
    scan_truncated: bool = False
    index_buffer_size: int = DEFAULT_INDEX_BUFFER_SIZE
    index_buffer_size_basis: str = "not-determined"
    buffers: int = 0
    truncated_buffers: int = 0
    fixup_failed_buffers: int = 0
    malformed_buffers: int = 0
    allocated_entries: int = 0
    slack_entries: int = 0
    rejected_candidates: int = 0
    rejected_reasons: dict[str, int] = field(default_factory=dict)
    rejected_samples: list[dict[str, object]] = field(default_factory=list)
    buffer_cap_reached: bool = False
    entry_cap_reached: bool = False
    warnings: list[str] = field(default_factory=list)

    def reject(self, offset: int, reason: str) -> None:
        self.rejected_candidates += 1
        self.rejected_reasons[reason] = self.rejected_reasons.get(reason, 0) + 1
        if len(self.rejected_samples) < MAX_REJECT_SAMPLES:
            self.rejected_samples.append({"offset": offset, "reason": reason})

    def warn(self, message: str) -> None:
        if message not in self.warnings:
            self.warnings.append(message)

    def summary(self) -> dict[str, object]:
        return {
            "parser": PARSER_NAME,
            "parser_version": PARSER_VERSION,
            "source_size": self.source_size,
            "scan_bytes": self.scan_bytes,
            "scan_truncated": self.scan_truncated,
            "index_buffer_size": self.index_buffer_size,
            "index_buffer_size_basis": self.index_buffer_size_basis,
            "index_buffer_count": self.buffers,
            "truncated_index_buffer_count": self.truncated_buffers,
            "fixup_failed_index_buffer_count": self.fixup_failed_buffers,
            "malformed_index_buffer_count": self.malformed_buffers,
            "allocated_entry_count": self.allocated_entries,
            "slack_entry_count": self.slack_entries,
            "rejected_candidate_count": self.rejected_candidates,
            "rejected_candidate_reasons": dict(sorted(self.rejected_reasons.items())),
            "rejected_candidate_samples": list(self.rejected_samples),
            "index_buffer_cap_reached": self.buffer_cap_reached,
            "entry_cap_reached": self.entry_cap_reached,
            "scan_warnings": list(self.warnings),
        }


def _filetime_plausible(value: int) -> bool:
    """The FILETIME window the ``$LogFile`` name carver already uses."""
    return FILETIME_MIN_PLAUSIBLE <= value <= FILETIME_MAX_PLAUSIBLE


def split_reference(value: int) -> tuple[int, int]:
    """An MFT file reference as ``(record number, sequence number)``."""
    return value & 0x0000FFFFFFFFFFFF, (value >> 48) & 0xFFFF


def parse_index_entry(
    data: bytes, offset: int, *, region: str, limit: int | None = None, header_overwritten: bool = False
) -> tuple[dict[str, object] | None, str]:
    """Decode one index entry at ``offset``; ``(row, "")`` or ``(None, reject reason)``.

    ``limit`` is the end of the region the entry must fit in (the node's used
    area, or the slack that follows it); an entry whose name runs past it is a
    rejected candidate, not a name.

    The gate is deliberately strict for slack: random bytes trivially look like
    an entry header, so a candidate must carry four plausible FILETIMEs, a known
    namespace, a non-zero parent reference and a name NTFS can store whose length
    fits the region. An entry of the used area is named by the node itself: an
    unusual time, size or name character is a warning there, not a reason to
    leave the file out.

    ``header_overwritten``: the 16 header bytes belong to the node's end entry,
    so the row has no file reference.
    """
    lenient = region == "allocated"
    warnings: list[str] = []
    end = min(len(data), limit if limit is not None else len(data))
    if offset + ENTRY_HEADER_SIZE + FILE_NAME_HEADER_SIZE > end:
        return None, "entry-past-end-of-buffer"
    file_reference, entry_length, key_length, entry_flags = struct.unpack_from("<QHHH", data, offset)
    key = offset + ENTRY_HEADER_SIZE
    parent_reference = int.from_bytes(data[key : key + 8], "little")
    parent_record, parent_sequence = split_reference(parent_reference)
    if parent_record == 0:
        # Record 0 is $MFT; it holds no directory index, so a zero parent is
        # uninitialised slack (or the node's end entry), never a real name.
        return None, "parent-reference-zero"
    times = struct.unpack_from("<QQQQ", data, key + 8)
    if not all(_filetime_plausible(value) for value in times):
        if not lenient:
            return None, "filetime-implausible"
        warnings.append("filetime-implausible")
    allocated_size, file_size = struct.unpack_from("<QQ", data, key + 40)
    if allocated_size >= MAX_PLAUSIBLE_SIZE or file_size >= MAX_PLAUSIBLE_SIZE:
        if not lenient:
            return None, "size-field-implausible"
        warnings.append("size-field-implausible")
    file_attributes = int.from_bytes(data[key + 56 : key + 60], "little")
    name_length = data[key + 64]
    namespace = data[key + 65]
    if name_length == 0 or name_length > MAX_NAME_CHARS:
        return None, "name-length-out-of-range"
    if namespace > MAX_NAMESPACE:
        return None, "namespace-invalid"
    name_end = key + FILE_NAME_HEADER_SIZE + 2 * name_length
    if name_end > end:
        return None, "name-past-end-of-buffer"
    name_bytes = data[key + FILE_NAME_HEADER_SIZE : name_end]
    file_name = name_bytes.decode("utf-16le", errors="replace")
    name_issue = (
        "name-not-utf16" if file_name.encode("utf-16le") != name_bytes
        # WHY: Record format: names hold any UTF-16 unit; U+202E (hides an extension), U+00A0 and U+3000 are no control characters.
        else "name-control-characters" if any(char < " " for char in file_name)
        # WHY: Record format: a POSIX name can hold every character but NUL and "/".
        else "name-illegal-characters" if any(char in ("/" if lenient and namespace == 0 else ILLEGAL_NAME_CHARS) for char in file_name)
        else ""
    )
    if name_issue:
        if not lenient:
            return None, name_issue
        warnings.append(name_issue)
    record_number: int | None
    sequence_number: int | None
    record_number, sequence_number = split_reference(file_reference)
    if header_overwritten:
        file_reference = record_number = sequence_number = None
        entry_length = key_length = entry_flags = 0
        warnings.append("index-entry-header-overwritten")
    consumed = max(entry_length if region == "allocated" else 0, name_end - offset)
    return (
        {
            "entry_region": region,
            "entry_offset": offset,
            "entry_length": entry_length,
            "entry_flags": entry_flags,
            "has_sub_node": bool(entry_flags & 0x01),
            "key_length": key_length,
            "consumed_bytes": consumed,
            "file_reference": file_reference,
            "file_record_number": record_number,
            "file_sequence_number": sequence_number,
            "parent_reference": parent_reference,
            "parent_record_number": parent_record,
            "parent_sequence_number": parent_sequence,
            "file_name": file_name,
            "name_length": name_length,
            "namespace": NAMESPACE_NAMES.get(namespace, str(namespace)),
            "namespace_raw": namespace,
            "created_at": filetime_to_iso(times[0]),
            "modified_at": filetime_to_iso(times[1]),
            "mft_modified_at": filetime_to_iso(times[2]),
            "accessed_at": filetime_to_iso(times[3]),
            "created_filetime": times[0],
            "modified_filetime": times[1],
            "mft_modified_filetime": times[2],
            "accessed_filetime": times[3],
            "allocated_size": allocated_size,
            "file_size": file_size,
            "file_attributes": file_attributes,
            "directory": bool(file_attributes & FILE_ATTRIBUTE_DIRECTORY),
            "warnings": warnings,
        },
        "",
    )


def _index_buffer_size(blob: bytes, offset: int, scan: IndxScan) -> int:
    """Buffer length from the node header's own allocated length, validated.

    ``allocated_size`` at 0x20 counts from the node header (0x18), so the buffer
    is ``0x18 + allocated_size``; a value that is not a whole number of sectors
    in range falls back to the 4 KiB NTFS default.
    """
    allocated = int.from_bytes(blob[offset + 0x20 : offset + 0x24], "little")
    size = NODE_HEADER_OFFSET + allocated
    if MIN_INDEX_BUFFER_SIZE <= size <= MAX_INDEX_BUFFER_SIZE and size % SECTOR_SIZE == 0:
        if scan.index_buffer_size_basis == "not-determined":
            scan.index_buffer_size = size
            scan.index_buffer_size_basis = "node-header-allocated-size"
        return size
    if scan.index_buffer_size_basis == "not-determined":
        scan.index_buffer_size = DEFAULT_INDEX_BUFFER_SIZE
        scan.index_buffer_size_basis = "assumed-default-4096"
    scan.warn(f"index-buffer-allocated-size-implausible:{allocated}")
    return DEFAULT_INDEX_BUFFER_SIZE


def _walk_allocated(
    buffer: bytes, first: int, used_end: int, scan: IndxScan
) -> tuple[list[dict[str, object]], int]:
    """Entries of the node's used area; returns them with the offset its walk stopped at."""
    rows: list[dict[str, object]] = []
    offset = first
    while offset + ENTRY_HEADER_SIZE <= used_end and len(rows) < MAX_ENTRIES_PER_BUFFER:
        entry_length, _key_length, entry_flags = struct.unpack_from("<HHH", buffer, offset + 8)
        if entry_flags & 0x02:  # last entry of the node: no $FILE_NAME key
            return rows, offset + max(entry_length, ENTRY_HEADER_SIZE)
        if entry_length < ENTRY_HEADER_SIZE or entry_length % SLACK_ALIGNMENT or offset + entry_length > used_end:
            scan.reject(offset, f"allocated-entry-length-invalid:{entry_length}")
            for row in _carve(buffer, offset + SLACK_ALIGNMENT, used_end, scan):
                rows.append({**row, "entry_region": "allocated", "warnings": [*row["warnings"], "found-after-damaged-entry"]})
            return rows, used_end
        row, reason = parse_index_entry(buffer, offset, region="allocated", limit=used_end)
        if row is None:
            scan.reject(offset, f"allocated:{reason}")
        else:
            rows.append(row)
        offset += entry_length
    return rows, offset


def _overwritten_header_entry(buffer: bytes, used_end: int, end: int) -> dict[str, object] | None:
    """The removed entry whose header the node's 16-byte end entry now covers, if its key survived."""
    offset = used_end - ENTRY_HEADER_SIZE
    entry_length, _key_length, entry_flags = struct.unpack_from("<HHH", buffer, offset + 8)
    if entry_length != ENTRY_HEADER_SIZE or not entry_flags & 0x02:
        return None
    return parse_index_entry(buffer, offset, region="slack", limit=end, header_overwritten=True)[0]


def _carve(buffer: bytes, start: int, end: int, scan: IndxScan) -> list[dict[str, object]]:
    """Carve index entries from the node slack or from the used area behind a damaged entry, 8-byte aligned."""
    rows: list[dict[str, object]] = []
    offset = start + (-start % SLACK_ALIGNMENT)
    while offset + ENTRY_HEADER_SIZE + FILE_NAME_HEADER_SIZE <= end and len(rows) < MAX_ENTRIES_PER_BUFFER:
        row, reason = parse_index_entry(buffer, offset, region="slack", limit=end)
        if row is None:
            if reason != "parent-reference-zero":
                # Zeroed slack is the normal case and would drown the reason counts.
                scan.reject(offset, f"slack:{reason}")
            offset += SLACK_ALIGNMENT
            continue
        rows.append(row)
        consumed = int(row["consumed_bytes"]) or SLACK_ALIGNMENT
        offset += consumed + (-consumed % SLACK_ALIGNMENT)
    return rows


def parse_index_buffer(buffer: bytes, scan: IndxScan) -> list[dict[str, object]]:
    """Allocated and slack entries of one ``INDX`` buffer (fixups applied first)."""
    fixup_applied = True
    fixup_error = ""
    try:
        data = apply_fixups(buffer, sector_size=SECTOR_SIZE)
    except FixupError as exc:
        # Parsed anyway: the array only restores the last two bytes of each sector,
        # so the rest of the node is still readable -- but every row says so.
        data = buffer
        fixup_applied = False
        fixup_error = str(exc)
        scan.fixup_failed_buffers += 1

    vcn = int.from_bytes(data[0x10:0x18], "little")
    first_entry_offset, index_length, allocated_length = struct.unpack_from("<III", data, NODE_HEADER_OFFSET)
    node_flags = data[NODE_HEADER_OFFSET + 0x0C]
    first = NODE_HEADER_OFFSET + first_entry_offset
    used_end = NODE_HEADER_OFFSET + index_length
    allocated_end = min(NODE_HEADER_OFFSET + allocated_length, len(data))
    node_warnings: list[str] = []
    if not fixup_applied:
        node_warnings.append(f"usa-fixup-failed:{fixup_error}")

    malformed = (
        first_entry_offset < ENTRY_HEADER_SIZE
        or first > len(data)
        or index_length < first_entry_offset
        or used_end > len(data)
        or allocated_length < index_length
    )
    if malformed:
        scan.malformed_buffers += 1
        node_warnings.append(
            f"index-node-header-implausible:first={first_entry_offset},used={index_length},allocated={allocated_length}"
        )
        # The header cannot say where the used area ends, so nothing is "allocated":
        # the whole node body is carved as slack and every row carries the warning.
        allocated_rows: list[dict[str, object]] = []
        slack_rows = _carve(data, NODE_HEADER_OFFSET + ENTRY_HEADER_SIZE, len(data), scan)
    else:
        allocated_rows, stopped_at = _walk_allocated(data, first, used_end, scan)
        slack_start = max(stopped_at, used_end)
        removed = _overwritten_header_entry(data, used_end, allocated_end) if slack_start == used_end else None
        if removed is not None:
            slack_start = int(removed["entry_offset"]) + int(removed["consumed_bytes"])  # type: ignore[call-overload]
        slack_rows = [*([removed] if removed is not None else []), *_carve(data, slack_start, allocated_end, scan)]

    for row in (*allocated_rows, *slack_rows):
        row["index_buffer_vcn"] = vcn
        row["index_node_flags"] = node_flags
        row["usa_fixup_applied"] = fixup_applied
        if node_warnings:
            row["warnings"] = [*row["warnings"], *node_warnings]
    return [*allocated_rows, *slack_rows]


def iter_indx_rows(blob: bytes, scan: IndxScan, *, max_entries: int = MAX_ENTRIES) -> Iterator[dict[str, object]]:
    """Every allocated and slack entry of the ``INDX`` buffers in ``blob``.

    Buffers are found by their ``INDX`` magic at sector alignment, so a stream
    with a partial first buffer, or $I30 buffers carved out of a larger file,
    still parse.
    """
    scan.scan_bytes = len(blob)
    emitted = 0
    offset = 0
    while offset < len(blob):
        found = blob.find(INDX_MAGIC, offset)
        if found < 0:
            return
        if found % SECTOR_SIZE:
            offset = found + len(INDX_MAGIC)
            continue
        if scan.buffers >= MAX_BUFFERS:
            scan.buffer_cap_reached = True
            return
        size = _index_buffer_size(blob, found, scan)
        buffer = blob[found : found + size]
        if len(buffer) < size:
            scan.truncated_buffers += 1
        scan.buffers += 1
        for row in parse_index_buffer(buffer, scan):
            if emitted >= max_entries:
                scan.entry_cap_reached = True
                return
            row["buffer_offset"] = found
            row["entry_offset"] = found + int(row["entry_offset"])
            if row["entry_region"] == "slack":
                scan.slack_entries += 1
            else:
                scan.allocated_entries += 1
            emitted += 1
            yield row
        offset = found + max(size, SECTOR_SIZE)


def _mark_live_slack_names(rows: list[dict[str, object]]) -> None:
    """Tell slack copies of names and files that are still in the index from names that left it."""
    # A file reference includes both the MFT record number and its reuse sequence.
    names: dict[object, dict[str, str]] = {}
    for row in rows:
        if row["entry_region"] == "allocated":
            names.setdefault(row["file_reference"], {})[str(row["file_name"]).casefold()] = str(row["file_name"])
    buffers = {(row["buffer_offset"], row["file_reference"], str(row["file_name"]).casefold()) for row in rows if row["entry_region"] == "allocated"}
    buffer_names = {(offset, name) for offset, _reference, name in buffers}
    for row in rows:
        row["also_in_allocated"] = False
        if row["entry_region"] != "slack":
            continue
        name, live = str(row["file_name"]).casefold(), names.get(row["file_reference"], {})
        if row["file_reference"] is None:
            if (row["buffer_offset"], name) in buffer_names:
                row["also_in_allocated"] = True
                row["warnings"] = [*row["warnings"], "name-also-allocated-in-same-node"]
            continue
        if name in live:
            row["also_in_allocated"] = True
            # WHY: Record format: a node that is full is split; its upper half moves to another index buffer and the
            # old bytes stay behind as slack.
            same_node = (row["buffer_offset"], row["file_reference"], name) in buffers
            row["warnings"] = [*row["warnings"], f"name-also-allocated-in-{'same' if same_node else 'another'}-node"]
        elif live:
            row["current_file_name"] = next(iter(live.values()))
            row["warnings"] = [*row["warnings"], "file-reference-allocated-under-another-name"]


def parse_indx_blob(blob: bytes, *, source_size: int | None = None) -> tuple[list[dict[str, object]], IndxScan]:
    """Rows and counters of one bounded ``$I30`` read."""
    scan = IndxScan(source_size=source_size if source_size is not None else len(blob))
    scan.scan_truncated = scan.source_size > len(blob)
    rows = list(iter_indx_rows(blob, scan))
    _mark_live_slack_names(rows)
    return rows, scan


def has_indx_signature(blob: bytes) -> bool:
    """True when ``blob`` holds a sector-aligned ``INDX`` buffer."""
    offset = blob.find(INDX_MAGIC)
    while offset >= 0:
        if offset % SECTOR_SIZE == 0:
            return True
        offset = blob.find(INDX_MAGIC, offset + len(INDX_MAGIC))
    return False
