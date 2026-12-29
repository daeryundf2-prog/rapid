"""Volume Shadow Snapshot (VSS) **discovery** on an NTFS volume.

Windows keeps persistent shadow copies in ``\\System Volume Information`` of the
volume itself, in files named after the VSS identifier GUID
``3808876b-c176-4e48-b7ae-04046e6cc752``:

* the **catalog** metadata file ``{3808876b-c176-4e48-b7ae-04046e6cc752}``
* one **store** metadata file ``{%GUID%}{3808876b-c176-4e48-b7ae-04046e6cc752}``
  per shadow copy, where ``%GUID%`` is the store identifier of a catalog entry.

This module reads only what the published format documents, so the analyst
learns *that an image carries past points in time* and *when they were taken*:

* VSS volume header (offset 0x1E00 of the volume / of an extracted ``$Boot``):
  VSS identifier, version, catalog offset, maximum store size.
* catalog blocks (16 KiB each, 128-byte header + 128-byte entries): entry type
  0x02 gives the store identifier, the volume size and the **shadow copy
  creation time** (FILETIME); entry type 0x03 adds the store's volume offsets.
* store information of a store metadata file: shadow copy / shadow copy set
  identifier, snapshot context, attribute flags, operating and service machine.

What it does **not** do: the store block list (diff area table) is not decoded,
so no previous version of a file is reconstructed here. Every row says so in
``block_remap_status`` -- an empty value is always explained, never guessed.

Format reference: libyal libvshadow, "Volume Shadow Snapshot (VSS) format"
0.0.17 (sections "Volume header", "Catalog", "Catalog entry type 0x02/0x03",
"Store information"), cross-checked against libvshadow
``libvshadow_io_handle.c`` (``vshadow_vss_identifier``, catalog block walk at
128-byte steps) and ``libvshadow_store_descriptor.c``
(``libvshadow_store_descriptor_read_catalog_entry``).

Stdlib only; never raises on corrupt input -- the ``*_status`` fields say why a
part was not decoded.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from .filetime import MIN_PLAUSIBLE, datetime_to_filetime, filetime_to_iso_7

# vshadow_vss_identifier (libvshadow_io_handle.c): the GUID VSS stamps on every
# metadata record and uses in the metadata file names.
VSS_IDENTIFIER = uuid.UUID("3808876b-c176-4e48-b7ae-04046e6cc752")
VSS_IDENTIFIER_BYTES = VSS_IDENTIFIER.bytes_le

# The VSS volume header lives at offset 7680 of the volume, i.e. inside $Boot (8 KiB).
VOLUME_HEADER_OFFSET = 0x1E00
VOLUME_HEADER_BYTES = 128
# Catalog and store blocks are 16 KiB; every block starts with a 128-byte header.
BLOCK_BYTES = 0x4000
RECORD_BYTES = 128

RECORD_TYPE_VOLUME_HEADER = 0x01
RECORD_TYPE_CATALOG_BLOCK = 0x02
RECORD_TYPE_STORE_HEADER = 0x04

ENTRY_TYPE_EMPTY = 0x00
ENTRY_TYPE_UNUSED = 0x01
ENTRY_TYPE_STORE = 0x02
ENTRY_TYPE_STORE_LOCATION = 0x03

# Bounds. A volume with more than MAX_SHADOW_COPIES shadow copies is unheard of
# (Windows caps the diff area long before that); the rest is marked, not dropped silently.
MAX_SHADOW_COPIES = 256
MAX_CATALOG_BLOCKS = 1024
MAX_CATALOG_BYTES = MAX_CATALOG_BLOCKS * BLOCK_BYTES
MAX_VSS_DIRECTORIES = 16
# Store metadata files are gigabytes; the store header is found by scanning
# 16 KiB-aligned blocks for a type 0x04 record, bounded to the first 1 MiB.
STORE_HEADER_SCAN_BLOCKS = 64
# Longest machine name the store information may carry (UTF-16, bytes).
MAX_MACHINE_NAME_BYTES = 512

# WHY: Windows writes the catalog and store files below NTFS, so any file copy of this evidence holds only zeros.
CONTENT_ZERO_STATUS = "content-all-zero"

_VSS_COPY_FOLDER = ("_system", "vss")
VSS_COPY_INDEX_NAME = "vss-metadata.json"
CATALOG_COPY_NAME = "catalog.bin"

CATALOG_FILE_NAME_RE = re.compile(r"^\{?3808876b-c176-4e48-b7ae-04046e6cc752\}?$", re.IGNORECASE)
STORE_FILE_NAME_RE = re.compile(
    r"^\{?(?P<store>[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\}?"
    r"\{?3808876b-c176-4e48-b7ae-04046e6cc752\}?$",
    re.IGNORECASE,
)
SYSTEM_VOLUME_INFORMATION = "system volume information"

# Store snapshot context (VSS_SNAPSHOT_CONTEXT); format documentation "Store snapshot context".
SNAPSHOT_CONTEXTS = {
    0x00000000: "VSS_CTX_BACKUP",
    0x00000009: "VSS_CTX_APP_ROLLBACK",
    0x0000000D: "VSS_CTX_CLIENT_ACCESSIBLE_WRITERS",
    0x00000010: "VSS_CTX_FILE_SHARE_BACKUP",
    0x00000019: "VSS_CTX_NAS_ROLLBACK",
    0x0000001D: "VSS_CTX_CLIENT_ACCESSIBLE",
    0xFFFFFFFF: "VSS_CTX_ALL",
}

# Store attribute flags (_VSS_VOLUME_SNAPSHOT_ATTRIBUTES); format documentation
# "Store attribute flags".
ATTRIBUTE_FLAGS = (
    (0x00000001, "VSS_VOLSNAP_ATTR_PERSISTENT"),
    (0x00000002, "VSS_VOLSNAP_ATTR_NO_AUTORECOVERY"),
    (0x00000004, "VSS_VOLSNAP_ATTR_CLIENT_ACCESSIBLE"),
    (0x00000008, "VSS_VOLSNAP_ATTR_NO_AUTO_RELEASE"),
    (0x00000010, "VSS_VOLSNAP_ATTR_NO_WRITERS"),
    (0x00000020, "VSS_VOLSNAP_ATTR_TRANSPORTABLE"),
    (0x00000040, "VSS_VOLSNAP_ATTR_NOT_SURFACED"),
    (0x00000080, "VSS_VOLSNAP_ATTR_NOT_TRANSACTED"),
    (0x00010000, "VSS_VOLSNAP_ATTR_HARDWARE_ASSISTED"),
    (0x00020000, "VSS_VOLSNAP_ATTR_DIFFERENTIAL"),
    (0x00040000, "VSS_VOLSNAP_ATTR_PLEX"),
    (0x00080000, "VSS_VOLSNAP_ATTR_IMPORTED"),
    (0x00100000, "VSS_VOLSNAP_ATTR_EXPOSED_LOCALLY"),
    (0x00200000, "VSS_VOLSNAP_ATTR_EXPOSED_REMOTELY"),
    (0x00400000, "VSS_VOLSNAP_ATTR_AUTORECOVER"),
    (0x00800000, "VSS_VOLSNAP_ATTR_ROLLBACK_RECOVERY"),
    (0x01000000, "VSS_VOLSNAP_ATTR_DELAYED_POSTSNAPSHOT"),
    (0x02000000, "VSS_VOLSNAP_ATTR_TXF_RECOVERY"),
)

# The block list (diff area table) is not decoded: discovery only.
BLOCK_REMAP_STATUS = "block-remap-not-implemented"
BLOCK_REMAP_NOTE = (
    "이 행은 쉐도 복사본의 존재와 생성 시각만 확인한 것입니다. "
    "스토어 블록 목록(diff area table) 디코딩은 구현하지 않았으므로 과거 시점 파일 내용은 복원되지 않습니다."
)

_MIN_PLAUSIBLE_FILETIME = datetime_to_filetime(MIN_PLAUSIBLE)
# Nothing a Windows volume created is past 2200-01-01: a larger value is not a creation time.
_MAX_PLAUSIBLE_FILETIME = datetime_to_filetime(dt.datetime(2200, 1, 1, tzinfo=dt.timezone.utc))


def _u16(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 2], "little")


def _u32(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 4], "little")


def _u64(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 8], "little")


def _guid(data: bytes, offset: int) -> str:
    """A Microsoft GUID (little-endian first three parts) as its canonical text."""
    blob = data[offset : offset + 16]
    if len(blob) < 16:
        return ""
    return str(uuid.UUID(bytes_le=blob))


def _is_vss_identifier(data: bytes, offset: int = 0) -> bool:
    return data[offset : offset + 16] == VSS_IDENTIFIER_BYTES


def catalog_block_offsets(block: bytes) -> tuple[int, int] | None:
    """``(own volume offset, next block's volume offset)`` of a catalog block; None for any other block."""
    if len(block) < RECORD_BYTES or not _is_vss_identifier(block) or _u32(block, 20) != RECORD_TYPE_CATALOG_BLOCK:
        return None
    return _u64(block, 32), _u64(block, 40)


def is_store_header(block: bytes) -> bool:
    return len(block) >= RECORD_BYTES and _is_vss_identifier(block) and _u32(block, 20) == RECORD_TYPE_STORE_HEADER


def creation_time_fields(ticks: int) -> dict[str, object]:
    """``shadow_copy_created_at`` plus why it is empty when the FILETIME is not a time."""
    if ticks == 0:
        return {"shadow_copy_created_at": "", "creation_time_status": "empty-filetime"}
    if ticks < _MIN_PLAUSIBLE_FILETIME or ticks > _MAX_PLAUSIBLE_FILETIME:
        return {"shadow_copy_created_at": "", "creation_time_status": "implausible-filetime"}
    text = filetime_to_iso_7(ticks)
    if not text:
        return {"shadow_copy_created_at": "", "creation_time_status": "undecodable-filetime"}
    return {"shadow_copy_created_at": text, "creation_time_status": "parsed"}


def snapshot_context_name(value: int) -> str:
    return SNAPSHOT_CONTEXTS.get(value, "")


def attribute_flag_names(value: int) -> list[str]:
    return [name for mask, name in ATTRIBUTE_FLAGS if value & mask]


def parse_vss_volume_header(data: bytes, offset: int = VOLUME_HEADER_OFFSET) -> dict[str, object]:
    """The VSS volume header at ``offset`` of a volume (or of an extracted ``$Boot``).

    ``vss_volume_header_status``: ``parsed`` / ``truncated`` / ``no-vss-identifier``.
    """
    block = data[offset : offset + VOLUME_HEADER_BYTES]
    if len(block) < VOLUME_HEADER_BYTES:
        return {"vss_volume_header_status": "truncated"}
    if not _is_vss_identifier(block):
        return {"vss_volume_header_status": "no-vss-identifier"}
    record_type = _u32(block, 20)
    return {
        "vss_volume_header_status": "parsed" if record_type == RECORD_TYPE_VOLUME_HEADER else "unexpected-record-type",
        "vss_version": _u32(block, 16),
        "vss_record_type": record_type,
        "vss_volume_header_offset": _u64(block, 24),
        "vss_catalog_offset": _u64(block, 48),
        "vss_maximum_store_size_bytes": _u64(block, 56),
        "vss_volume_identifier": _guid(block, 64),
        "vss_storage_volume_identifier": _guid(block, 80),
    }


@dataclass
class CatalogEntry:
    """A catalog entry type 0x02 merged with its type 0x03 entry (when present)."""

    store_identifier: str
    volume_size_bytes: int
    creation_filetime: int
    catalog_flags: int
    catalog_sequence_number: int
    catalog_entry_offset: int
    store_header_offset: int | None = None
    store_block_list_offset: int | None = None
    store_block_range_list_offset: int | None = None
    store_bitmap_offset: int | None = None
    store_previous_bitmap_offset: int | None = None
    store_allocated_size_bytes: int | None = None
    ntfs_file_reference: int | None = None

    @property
    def store_entry_present(self) -> bool:
        return self.store_header_offset is not None

    def payload(self) -> dict[str, object]:
        fields: dict[str, object] = {
            "store_identifier": self.store_identifier,
            "volume_size_bytes": self.volume_size_bytes,
            "creation_filetime": self.creation_filetime,
            "catalog_flags": f"0x{self.catalog_flags:08x}",
            "catalog_sequence_number": self.catalog_sequence_number,
            "catalog_entry_offset": self.catalog_entry_offset,
            "store_entry_present": self.store_entry_present,
            **creation_time_fields(self.creation_filetime),
        }
        if self.store_entry_present:
            fields.update(
                {
                    "store_header_offset": self.store_header_offset,
                    "store_block_list_offset": self.store_block_list_offset,
                    "store_block_range_list_offset": self.store_block_range_list_offset,
                    "store_bitmap_offset": self.store_bitmap_offset,
                    "store_previous_bitmap_offset": self.store_previous_bitmap_offset,
                    "store_allocated_size_bytes": self.store_allocated_size_bytes,
                    "ntfs_file_reference": self.ntfs_file_reference,
                }
            )
        else:
            fields["store_location_status"] = "no-catalog-entry-type-3"
        return fields


@dataclass
class CatalogResult:
    """Shadow copies of one catalog, in catalog order, plus why parsing stopped."""

    shadow_copies: list[CatalogEntry] = field(default_factory=list)
    status: str = "parsed"
    block_count: int = 0
    unused_entry_count: int = 0
    truncated: bool = False
    truncated_reason: str = ""

    def summary(self) -> dict[str, object]:
        return {
            "catalog_parse_status": self.status,
            "catalog_block_count": self.block_count,
            "shadow_copy_count": len(self.shadow_copies),
            "unused_catalog_entry_count": self.unused_entry_count,
            "scan_truncated": self.truncated,
            "scan_truncated_reason": self.truncated_reason,
        }


def parse_vss_catalog(data: bytes, *, max_shadow_copies: int = MAX_SHADOW_COPIES) -> CatalogResult:
    """Follow the catalog's volume-offset links from the first metadata block.

    A zero link ends the chain. Each nonzero link must uniquely identify a
    complete catalog block in the bounded file prefix. Entries decoded before
    a missing, ambiguous, cyclic or truncated link remain in the result, with
    a status explaining why the walk stopped. A short first block can still
    supply complete entries and is explicitly reported as truncated.
    """
    result = CatalogResult()
    if not data:
        return CatalogResult(status="empty-file")
    if not _is_vss_identifier(data):
        return CatalogResult(status="not-a-vss-catalog" if any(data) else CONTENT_ZERO_STATUS)
    if len(data) < RECORD_BYTES:
        return CatalogResult(status="truncated-last-block")
    scan_length = min(len(data), MAX_CATALOG_BLOCKS * BLOCK_BYTES)
    if scan_length < len(data):
        result.truncated = True
        result.truncated_reason = f"catalog-block-limit-{MAX_CATALOG_BLOCKS}"
    by_identifier: dict[str, CatalogEntry] = {}
    # Header links are volume offsets, whereas catalog_entry_offset is a byte
    # offset in the extracted file. Index headers so a link can skip slack or
    # cross non-contiguous volume extents without confusing the two spaces.
    file_offsets: dict[int, int | None] = {}
    for pos in range(0, scan_length - RECORD_BYTES + 1, BLOCK_BYTES):
        if _is_vss_identifier(data, pos) and _u32(data, pos + 20) == RECORD_TYPE_CATALOG_BLOCK:
            volume_offset = _u64(data, pos + 32)
            file_offsets[volume_offset] = None if volume_offset in file_offsets else pos
    visited: set[int] = set()
    offset = 0
    while offset + RECORD_BYTES <= scan_length:
        visited.add(offset)
        block = data[offset : offset + BLOCK_BYTES]
        if not _is_vss_identifier(block):
            result.status = "corrupt-block-header"
            break
        if _u32(block, 20) != RECORD_TYPE_CATALOG_BLOCK:
            result.status = "unexpected-block-record-type"
            break
        if len(block) < BLOCK_BYTES:
            result.block_count += 1
            _parse_catalog_block(block, offset, result, by_identifier, max_shadow_copies)
            result.status = "truncated-last-block"
            break
        result.block_count += 1
        if _parse_catalog_block(block, offset, result, by_identifier, max_shadow_copies):
            break
        next_volume_offset = _u64(block, 40)
        if next_volume_offset == 0:
            # Retain the malformed trailing-header diagnostic, without decoding
            # any trailing entries after the end of the active chain.
            trailer = offset + BLOCK_BYTES
            if trailer + RECORD_BYTES <= scan_length and not _is_vss_identifier(data, trailer):
                result.status = "corrupt-block-header"
            break
        next_offset = file_offsets.get(next_volume_offset)
        if next_offset is None or next_offset in visited:
            result.status = "unresolved-catalog-link" if next_offset is None else "catalog-link-cycle"
            break
        if next_offset + BLOCK_BYTES > scan_length:
            result.status = "truncated-linked-block"
            break
        offset = next_offset
    if result.status == "parsed" and not result.shadow_copies:
        result.status = "no-shadow-copies"
    return result


def _parse_catalog_block(
    block: bytes,
    block_offset: int,
    result: CatalogResult,
    by_identifier: dict[str, CatalogEntry],
    max_shadow_copies: int,
) -> bool:
    """Entries of one catalog block into ``result``; True when the walk must stop."""
    entry_offset = RECORD_BYTES
    while entry_offset + RECORD_BYTES <= len(block):
        entry = block[entry_offset : entry_offset + RECORD_BYTES]
        entry_type = _u64(entry, 0)
        absolute = block_offset + entry_offset
        entry_offset += RECORD_BYTES
        if entry_type == ENTRY_TYPE_EMPTY:
            return False  # trailing empty entries: rest of the block is unused
        if entry_type == ENTRY_TYPE_UNUSED:
            result.unused_entry_count += 1
            continue
        if entry_type == ENTRY_TYPE_STORE:
            identifier = _guid(entry, 16)
            if identifier == str(uuid.UUID(int=0)):
                result.status = "empty-store-identifier"
                return True
            if len(result.shadow_copies) >= max_shadow_copies:
                result.truncated = True
                result.truncated_reason = f"shadow-copy-limit-{max_shadow_copies}"
                return True
            record = CatalogEntry(
                store_identifier=identifier,
                volume_size_bytes=_u64(entry, 8),
                creation_filetime=_u64(entry, 48),
                catalog_flags=_u64(entry, 40),
                catalog_sequence_number=_u64(entry, 32),
                catalog_entry_offset=absolute,
            )
            result.shadow_copies.append(record)
            by_identifier[identifier] = record
            continue
        if entry_type == ENTRY_TYPE_STORE_LOCATION:
            record = by_identifier.get(_guid(entry, 16))
            if record is not None:
                record.store_block_list_offset = _u64(entry, 8)
                record.store_header_offset = _u64(entry, 32)
                record.store_block_range_list_offset = _u64(entry, 40)
                record.store_bitmap_offset = _u64(entry, 48)
                record.ntfs_file_reference = _u64(entry, 56)
                record.store_allocated_size_bytes = _u64(entry, 64)
                record.store_previous_bitmap_offset = _u64(entry, 72)
            continue
        result.status = f"unknown-catalog-entry-type-{entry_type}"
        return True
    return False


def parse_vss_store_information(block: bytes) -> dict[str, object]:
    """Store information that follows a 128-byte store block header of record type 0x04."""
    if len(block) < RECORD_BYTES:
        return {"store_information_status": "truncated"}
    if not _is_vss_identifier(block):
        return {"store_information_status": "no-vss-identifier"}
    if _u32(block, 20) != RECORD_TYPE_STORE_HEADER:
        return {"store_information_status": "not-a-store-header"}
    information_size = _u64(block, 48)
    # WHY: libvshadow format documentation, "Store block header": the size is 0 in a header that states none, which is no limit.
    body = block[RECORD_BYTES:min(BLOCK_BYTES, RECORD_BYTES + information_size) if information_size else BLOCK_BYTES]
    if len(body) < 64:
        return {"store_information_status": "truncated-store-information"}
    context = _u32(body, 48)
    flags = _u32(body, 56)
    fields: dict[str, object] = {
        "store_information_status": "parsed",
        "store_information_size_bytes": information_size,
        "shadow_copy_identifier": _guid(body, 16),
        "shadow_copy_set_identifier": _guid(body, 32),
        "snapshot_context": f"0x{context:08x}",
        "snapshot_context_name": snapshot_context_name(context),
        "store_attribute_flags": f"0x{flags:08x}",
        "store_attribute_flag_names": attribute_flag_names(flags),
    }
    name, offset = _utf16_sized_string(body, 64)
    fields["operating_machine"] = name
    service, end = _utf16_sized_string(body, offset)
    if not end or information_size > len(body):
        fields["store_information_status"] = "truncated-store-information"
    fields["service_machine"] = service
    return fields


def _utf16_sized_string(data: bytes, offset: int) -> tuple[str, int]:
    """``(text, next offset)`` of a 2-byte size followed by UTF-16LE without a terminator.

    The next offset is 0 only when the field could not be read at all; a recorded size
    of 0 is an empty name and still points at the field after it (the service machine
    name follows the operating machine name with no padding between them).
    """
    if offset <= 0 or offset + 2 > len(data):
        return "", 0
    size = _u16(data, offset)
    start = offset + 2
    if size % 2 or size > MAX_MACHINE_NAME_BYTES or start + size > len(data):
        return "", 0
    text = data[start : start + size].decode("utf-16-le", errors="replace").rstrip("\x00")
    return text, start + size


def read_store_information(path: Path, *, scan_blocks: int = STORE_HEADER_SCAN_BLOCKS) -> dict[str, object]:
    """Store information of a store metadata file.

    The catalog's store header offset is relative to the start of the **volume**, so
    for a file lifted out of the volume it does not locate anything. The header is
    found instead by checking 16 KiB-aligned blocks for a record of type 0x04 -- a
    structural match on the VSS identifier and the record type, bounded to the first
    ``scan_blocks`` blocks. Nothing is reported when no such record is in range.
    """
    only_zeros = True
    try:
        with path.open("rb") as handle:
            for index in range(max(1, scan_blocks)):
                handle.seek(index * BLOCK_BYTES)
                block = handle.read(BLOCK_BYTES)
                if len(block) < RECORD_BYTES:
                    empty = only_zeros and index > 0
                    return {"store_information_status": CONTENT_ZERO_STATUS if empty else "store-header-not-found"}
                if not is_store_header(block):
                    only_zeros = only_zeros and not any(block)
                    continue
                fields = parse_vss_store_information(block)
                fields["store_header_block_index"] = index
                fields["store_header_file_offset"] = index * BLOCK_BYTES
                return fields
    except OSError as exc:
        return {"store_information_status": f"unreadable: {type(exc).__name__}"}
    return {
        "store_information_status": CONTENT_ZERO_STATUS if only_zeros else "store-header-not-found-within-scan-limit",
        "store_header_scan_blocks": scan_blocks,
    }


@dataclass
class VssDirectory:
    """One ``System Volume Information`` folder holding VSS metadata files."""

    directory: Path
    catalog_path: Path | None
    store_paths: dict[str, Path]
    boot_path: Path | None = None

    @property
    def volume_root(self) -> Path:
        return self.directory.parent

    @property
    def in_system_volume_information(self) -> bool:
        return self.directory.name.lower() == SYSTEM_VOLUME_INFORMATION


def classify_vss_file(path: Path) -> tuple[str, str]:
    """``("catalog"|"store"|"", store identifier)`` for a VSS metadata file name."""
    name = path.name
    if CATALOG_FILE_NAME_RE.match(name):
        return "catalog", ""
    match = STORE_FILE_NAME_RE.match(name)
    if match:
        return "store", match.group("store").lower()
    return "", ""


def group_vss_directories(paths: list[Path], *, limit: int = MAX_VSS_DIRECTORIES) -> tuple[list[VssDirectory], bool]:
    """Group VSS metadata files by folder (path order); True when ``limit`` cut the list."""
    groups: dict[Path, VssDirectory] = {}
    truncated = False
    for path in sorted(paths, key=lambda item: str(item).lower()):
        kind, identifier = classify_vss_file(path)
        if not kind:
            continue
        parent = path.parent
        group = groups.get(parent)
        if group is None:
            if len(groups) >= limit:
                truncated = True
                continue
            group = VssDirectory(directory=parent, catalog_path=None, store_paths={})
            groups[parent] = group
        if kind == "catalog" and group.catalog_path is None:
            group.catalog_path = path
        elif kind == "store":
            group.store_paths.setdefault(identifier, path)
    for group in groups.values():
        group.boot_path = _volume_boot_file(group.volume_root)
    return [groups[key] for key in sorted(groups, key=lambda item: str(item).lower())], truncated


def _volume_boot_file(volume_root: Path) -> Path | None:
    """``$Boot`` of the volume root, when the extraction kept it (holds the VSS volume header)."""
    try:
        for child in volume_root.iterdir():
            if child.name.lower() == "$boot" and child.is_file() and not child.is_symlink():
                return child
    except OSError:
        return None
    return None


def read_vss_volume_header(boot_path: Path | None) -> dict[str, object]:
    """VSS volume header from an extracted ``$Boot`` (offset 0x1E00 is inside its 8 KiB)."""
    if boot_path is None:
        return {"vss_volume_header_status": "boot-file-not-found"}
    try:
        with boot_path.open("rb") as handle:
            handle.seek(VOLUME_HEADER_OFFSET)
            block = handle.read(VOLUME_HEADER_BYTES)
    except OSError as exc:
        return {"vss_volume_header_status": f"unreadable: {type(exc).__name__}"}
    fields = parse_vss_volume_header(block, offset=0)
    if fields.get("vss_volume_header_status") == "parsed":
        fields["vss_volume_header_source_path"] = str(boot_path.resolve())
    return fields


def read_catalog(path: Path, *, max_bytes: int = MAX_CATALOG_BYTES) -> tuple[CatalogResult, int, int]:
    """``(result, bytes read, file size)`` of a catalog metadata file, bounded by ``max_bytes``."""
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            data = handle.read(max_bytes)
    except OSError as exc:
        result = CatalogResult(status=f"unreadable: {type(exc).__name__}")
        return result, 0, 0
    result = parse_vss_catalog(data)
    if size > len(data):
        result.truncated = True
        result.truncated_reason = result.truncated_reason or f"catalog-read-limit-{max_bytes}"
    return result, len(data), size


def vss_copy_folder(root: Path) -> Path:
    return root.parent.joinpath(*_VSS_COPY_FOLDER)


@dataclass(frozen=True)
class VssVolumeCopy:
    """The VSS blocks an extraction read from the volume of one recovered tree; ``reason`` says why there are none."""

    catalog_path: Path | None
    catalog_volume_offset: int
    store_paths: Mapping[str, Path]
    method: str
    reason: str


def load_vss_volume_copy(root: Path) -> VssVolumeCopy | None:
    """The blocks kept for the recovered tree ``root``; None for a folder no image extraction wrote."""
    folder = vss_copy_folder(root)
    try:
        index = json.loads((folder / VSS_COPY_INDEX_NAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(index, dict):
        return None
    if "extract_root" in index:
        if index["extract_root"] != root.name:
            return None
    else:
        from .extraction_failures.stage_files import (
            E01_EXTRACT_DIR_NAME,
            E01_LEGACY_EXTRACT_DIR_NAMES,
            E01_STAGE_STATUS_NAME,
            RAW_IMAGE_STAGE_STATUS_NAME,
            _load_json,
        )
        from .source_paths import recorded_path

        names = (E01_EXTRACT_DIR_NAME, *E01_LEGACY_EXTRACT_DIR_NAMES)
        owners = set()
        for status in (E01_STAGE_STATUS_NAME, RAW_IMAGE_STAGE_STATUS_NAME):
            checkpoint = _load_json(root.parent / status) or {}
            manifest = checkpoint.get("recovered_root_manifest")
            recorded = checkpoint.get("extract_dir") or (manifest.get("root") if isinstance(manifest, dict) else "")
            if recorded:
                owners.add(recorded_path(str(recorded)).name)
        if not owners:
            owners = {name for name in names if (root.parent / name).is_dir()}
        if owners != {root.name}:
            return None
    return VssVolumeCopy(
        catalog_path=folder / CATALOG_COPY_NAME if index["catalog_read"] else None,
        catalog_volume_offset=index["catalog_volume_offset"],
        store_paths={identifier: folder / name for identifier, name in index["stores"].items()},
        method=index["method"],
        reason=index["reason"],
    )
