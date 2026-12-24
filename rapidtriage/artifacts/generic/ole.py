"""Property sets, encryption markers and metadata of OLE documents."""

from __future__ import annotations

import contextlib
import mmap
import re
import struct
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path

from ...core.doc_text.msoffice import ppt_is_encrypted
from .compound_file import CompoundFile
from .values import (
    decode_ansi_text,
    filetime_to_iso,
    seconds_to_iso_duration,
    unique_values,
)

SUMMARY_INFORMATION_PIDS = {
    2: "title",
    3: "subject",
    4: "author",
    5: "keywords",
    6: "comments",
    7: "template",
    8: "last_modified_by",
    9: "revision",
    10: "total_edit_time",
    11: "last_printed_at",
    12: "created_at",
    13: "modified_at",
    14: "page_count",
    15: "word_count",
    16: "char_count",
    18: "application",
    19: "doc_security",
}
# HwpSummaryInformation reuses the SummaryInformation PIDs, but Hangul stores its program
# version string in PID 9 and a formatted date string in PID 20.
HWP_SUMMARY_INFORMATION_PIDS = {
    2: "title",
    3: "subject",
    4: "author",
    5: "keywords",
    6: "comments",
    8: "last_modified_by",
    9: "application_version",
    11: "last_printed_at",
    12: "created_at",
    13: "modified_at",
    20: "date_string",
}
DOC_SUMMARY_INFORMATION_PIDS = {
    2: "category",
    3: "presentation_format",
    4: "byte_count",
    5: "line_count",
    6: "paragraph_count",
    7: "slide_count",
    8: "note_count",
    9: "hidden_count",
    14: "manager",
    15: "company",
}


def parse_property_set(data: bytes) -> list[dict[int, object]]:
    """Parse an OLE property set stream ([MS-OLEPS]); one dict per section."""
    if len(data) < 48 or struct.unpack_from("<H", data, 0)[0] != 0xFFFE:
        return []
    section_count = struct.unpack_from("<I", data, 24)[0]
    sections: list[dict[int, object]] = []
    for section_index in range(min(section_count, 4)):
        header = 28 + section_index * 20
        if header + 20 > len(data):
            break
        offset = struct.unpack_from("<I", data, header + 16)[0]
        if offset + 8 > len(data):
            continue
        count = struct.unpack_from("<I", data, offset + 4)[0]
        entries: list[tuple[int, int]] = []
        for index in range(min(count, 4096)):
            position = offset + 8 + index * 8
            if position + 8 > len(data):
                break
            entries.append(struct.unpack_from("<II", data, position))
        codepage: int | None = None
        for pid, relative in entries:
            if pid == 1:
                value = read_typed_property(data, offset + relative, None)
                if isinstance(value, int):
                    codepage = value & 0xFFFF
        values: dict[int, object] = {}
        for pid, relative in entries:
            if pid in (0, 1):
                continue
            value = read_typed_property(data, offset + relative, codepage)
            if value is not None:
                values[pid] = value
        sections.append(values)
    return sections


def read_typed_property(data: bytes, position: int, codepage: int | None) -> object:
    if position + 4 > len(data):
        return None
    vt = struct.unpack_from("<I", data, position)[0] & 0xFFFF
    body = position + 4
    try:
        if vt == 0x02:
            return struct.unpack_from("<h", data, body)[0]
        if vt in (0x03, 0x16):
            return struct.unpack_from("<i", data, body)[0]
        if vt in (0x13, 0x17):
            return struct.unpack_from("<I", data, body)[0]
        if vt == 0x0B:
            return struct.unpack_from("<h", data, body)[0] != 0
        if vt == 0x05:
            return struct.unpack_from("<d", data, body)[0]
        if vt == 0x40:
            return ("filetime", struct.unpack_from("<Q", data, body)[0])
        if vt == 0x1E:
            size = struct.unpack_from("<I", data, body)[0]
            raw = data[body + 4 : body + 4 + min(size, 1 << 20)]
            if codepage == 1200:
                return raw.decode("utf-16le", errors="replace").split("\x00", 1)[0]
            return decode_ansi_text(raw, codepage)
        if vt == 0x1F:
            count = struct.unpack_from("<I", data, body)[0]
            raw = data[body + 4 : body + 4 + min(count, 1 << 19) * 2]
            return raw.decode("utf-16le", errors="replace").split("\x00", 1)[0]
    except struct.error:
        return None
    return None


def property_set_metadata(sections: Sequence[Mapping[int, object]], pid_map: Mapping[int, str]) -> dict[str, object]:
    metadata: dict[str, object] = {}
    if not sections:
        return metadata
    for pid, value in sections[0].items():
        key = pid_map.get(pid)
        if not key:
            continue
        if isinstance(value, tuple) and value and value[0] == "filetime":
            raw = int(value[1])
            if key == "total_edit_time":
                # PIDSI_EDITTIME is a duration in 100 ns units, not a point in time.
                seconds = raw // 10_000_000
                metadata["total_edit_time_seconds"] = seconds
                metadata["total_edit_time"] = seconds_to_iso_duration(seconds)
                continue
            iso = filetime_to_iso(raw)
            if iso:
                metadata[key] = iso
            elif raw:
                metadata[f"{key}_raw_filetime"] = raw
            continue
        if isinstance(value, str):
            cleaned = value.strip()
            if cleaned:
                metadata[key] = cleaned[:1000]
            continue
        metadata[key] = value
    return metadata


def ole_document_profile(path: Path, suffix: str, content: bytes | None = None) -> dict[str, object]:
    family = suffix.lstrip(".")
    try:
        with document_bytes(path, content) as data:
            compound = CompoundFile(data)
            return ole_profile_from_compound(compound, family)
    except (OSError, ValueError, struct.error) as exc:
        return {
            "profile_version": "document-metadata-risk-profile-v2",
            "analysis_status": "ole-parse-failed",
            "document_family": family,
            "container_format": "ole2-cfb",
            "error": str(exc)[:200],
            "encryption": {"encrypted": False},
            "risk_flags": ["document-metadata-profile", "document-parse-failed"],
        }


def ole_object_storages(stream_names: Sequence[str]) -> set[str]:
    """Storages of embedded objects: ``ObjectPool/_<id>`` of a DOC file, ``MBD<id>`` of an XLS file ([MS-DOC] 2.1.10, [MS-XLS] 2.1.7)."""
    found = {re.match(r"(?i)(?:ObjectPool/[^/]+|MBD[0-9A-F]{8})(?=/)", name) for name in stream_names}
    return {match.group(0) for match in found if match}


# WHY: the format lists fields per text part, [MS-DOC] 2.5.6 FibRgFcLcb97 (at 0x9A, fc and lcb pairs): the Plcfld of
# WHY: the main text, headers, footnotes, comments, endnotes, text boxes and header text boxes (byte offsets).
WORD_FIELD_TABLES = (16, 17, 18, 19, 48, 57, 59)
WORD_DDE_FIELD_TYPES = (0x2D, 0x2E)  # WHY: flt values of the format for DDE and DDEAUTO


def word_dde_fields(compound: CompoundFile) -> bool | None:
    """Whether a DOC file holds a DDE or DDEAUTO field; ``None`` when its field tables cannot be read.

    [MS-DOC] 2.8.25 Plcfld: n+1 character positions, then n ``Fld`` of 2 bytes; the byte after a
    field begin mark (0x13) is the field type of the last parse.
    """
    word = compound.read_stream("WordDocument") or b""
    if len(word) < 0x9A or struct.unpack_from("<H", word, 0)[0] != 0xA5EC:
        return None
    pair_count = struct.unpack_from("<H", word, 0x98)[0]
    flags = struct.unpack_from("<H", word, 0x0A)[0]
    table = compound.read_stream("1Table" if flags & 0x0200 else "0Table")
    if flags & 0x0100 or table is None:
        return None
    for index in WORD_FIELD_TABLES:
        at = 0x9A + index * 8
        if index >= pair_count or at + 8 > len(word):
            continue
        offset, size = struct.unpack_from("<II", word, at)
        if size < 10:
            continue
        if offset + size > len(table):
            return None
        marks = table[offset + 4 * ((size - 4) // 6 + 1) : offset + size]
        if any(mark & 0x1F == 0x13 and kind in WORD_DDE_FIELD_TYPES for mark, kind in zip(marks[::2], marks[1::2], strict=False)):
            return True
    return False


def ole_profile_from_compound(compound: CompoundFile, family: str) -> dict[str, object]:
    stream_names = sorted(name for name, index in compound.paths.items() if compound.entries[index]["type"] == 2)
    metadata: dict[str, object] = {}
    property_sets: list[str] = []
    for stream_name, pid_map in (
        ("\x05SummaryInformation", SUMMARY_INFORMATION_PIDS),
        ("\x05HwpSummaryInformation", HWP_SUMMARY_INFORMATION_PIDS),
        ("\x05DocumentSummaryInformation", DOC_SUMMARY_INFORMATION_PIDS),
    ):
        data = compound.read_stream(stream_name)
        if not data:
            continue
        parsed = property_set_metadata(parse_property_set(data), pid_map)
        if parsed:
            property_sets.append(stream_name.lstrip("\x05"))
            for key, value in parsed.items():
                metadata.setdefault(key, value)
    container = "ole2-cfb"
    encryption: dict[str, object] = {"encrypted": False}
    hwp_header: dict[str, object] = {}
    if compound.has_stream("EncryptionInfo") and compound.has_stream("EncryptedPackage"):
        container = "ole2-encrypted-ooxml"
        encryption = {"encrypted": True, "encryption_reason": "ooxml-encrypted-package"}
        info = compound.read_stream("EncryptionInfo") or b""
        if len(info) >= 4:
            major, minor = struct.unpack_from("<HH", info, 0)
            encryption["encryption_info_version"] = f"{major}.{minor}"
            encryption["encryption_scheme"] = (
                "agile" if (major, minor) == (4, 4) else "standard" if minor == 2 else "extensible" if minor == 3 else "unknown"
            )
    elif compound.has_stream("FileHeader"):
        container = "hwp5-cfb"
        family = "hwp"
        hwp_header = parse_hwp_file_header(compound.read_stream("FileHeader") or b"")
        if hwp_header.get("encrypted_reasons"):
            encryption = {
                "encrypted": True,
                "encryption_reason": ",".join(str(item) for item in hwp_header["encrypted_reasons"]),
            }
    elif compound.has_stream("WordDocument"):
        encryption = word_fib_encryption(compound.read_stream("WordDocument") or b"")
    elif compound.has_stream("Workbook") or compound.has_stream("Book"):
        encryption = biff_filepass_encryption(compound.read_stream("Workbook") or compound.read_stream("Book") or b"")
    elif compound.has_stream("PowerPoint Document"):
        if compound.has_stream("EncryptedSummary"):
            encryption = {"encrypted": True, "encryption_reason": "powerpoint-encrypted-summary-stream"}
        elif ppt_is_encrypted(compound.read_stream("PowerPoint Document") or b"", compound.read_stream("Current User") or b""):
            encryption = {"encrypted": True, "encryption_reason": "powerpoint-encryption-session"}
    macro_paths = [name for name in stream_names if name.lower().startswith(("macros/", "_vba_project_cur/", "vba/")) or "/vba/" in name.lower()]
    author_candidates = unique_values(
        [str(metadata.get(key) or "") for key in ("author", "last_modified_by", "company", "manager")]
    )
    timestamp_candidates = {
        key: metadata[key] for key in ("created_at", "modified_at", "last_printed_at") if metadata.get(key)
    }
    flags = ["document-metadata-profile"]
    if author_candidates:
        flags.append("document-author-metadata")
    if macro_paths:
        flags.append("document-macro-present")
    if timestamp_candidates:
        flags.append("document-timestamp-metadata")
    if encryption.get("encrypted"):
        flags.append("document-encrypted")
    profile: dict[str, object] = {
        "profile_version": "document-metadata-risk-profile-v2",
        "analysis_status": "parsed" if property_sets or encryption.get("encrypted") or hwp_header else "ole-no-property-set",
        "document_family": family,
        "container_format": container,
        "properties": {key: value for key, value in metadata.items()},
        "normalized_metadata": metadata,
        "property_sets": property_sets,
        "ole_object_count": len(ole_object_storages(stream_names)),
        "ole_stream_count": len(stream_names),
        "ole_streams": stream_names[:200],
        "ole_streams_truncated": len(stream_names) > 200,
        "encryption": encryption,
        "author_candidates": author_candidates,
        "timestamp_candidates": timestamp_candidates,
        "timestamp_timezone": "UTC (FILETIME)",
        "macro_profile": {
            "macro_present": bool(macro_paths),
            "macro_paths": macro_paths[:20],
            "macro_path_count": len(macro_paths),
            "macro_scan_status": "vba-storage-present" if macro_paths else "not-detected",
        },
        "external_reference_candidates": [],
        "risk_flags": flags,
        "values_are_candidates": True,
        "validation_guidance": "OLE2 요약 정보 속성은 문서 작성 프로그램이 기록한 값입니다. 다른 도구로 교차 검증하세요.",
    }
    if hwp_header:
        profile["hwp_file_header"] = hwp_header
    dde = word_dde_fields(compound) if compound.has_stream("WordDocument") else None
    if dde is not None:
        profile["dde_present"] = dde
    return profile


HWP_PROPERTY_BITS = (
    (0, "compressed"),
    (1, "password_encrypted"),
    (2, "distribution_document"),
    (3, "script_saved"),
    (4, "drm_protected"),
    (5, "xml_template_storage"),
    (6, "document_history"),
    (7, "digital_signature"),
    (8, "public_key_encrypted"),
    (9, "signature_certificate_saved"),
    (10, "certificate_drm"),
    (11, "ccl_document"),
    (12, "mobile_optimized"),
    (13, "privacy_security_document"),
    (14, "track_changes"),
    (15, "kogl_copyright"),
    (16, "video_control"),
    (17, "toc_field"),
)


def parse_hwp_file_header(data: bytes) -> dict[str, object]:
    if len(data) < 40 or not data.startswith(b"HWP Document File"):
        return {"status": "invalid-file-header"}
    version = struct.unpack_from("<I", data, 32)[0]
    properties = struct.unpack_from("<I", data, 36)[0]
    flags = {name: bool(properties & (1 << bit)) for bit, name in HWP_PROPERTY_BITS}
    encrypted_reasons = [
        f"hwp-{name.replace('_', '-')}"
        for name in ("password_encrypted", "distribution_document", "drm_protected", "public_key_encrypted", "certificate_drm")
        if flags.get(name)
    ]
    return {
        "status": "parsed",
        "version": f"{(version >> 24) & 0xFF}.{(version >> 16) & 0xFF}.{(version >> 8) & 0xFF}.{version & 0xFF}",
        "properties_raw": properties,
        "flags": flags,
        "encrypted_reasons": encrypted_reasons,
    }


def word_fib_encryption(stream: bytes) -> dict[str, object]:
    if len(stream) < 12 or struct.unpack_from("<H", stream, 0)[0] != 0xA5EC:
        return {"encrypted": False, "fib_status": "fib-not-recognized"}
    flags = struct.unpack_from("<H", stream, 0x0A)[0]
    encrypted = bool(flags & 0x0100)
    obfuscated = bool(flags & 0x8000)
    result: dict[str, object] = {"encrypted": encrypted, "fib_flags": flags}
    if encrypted:
        result["encryption_reason"] = "word-fib-fObfuscated-xor" if obfuscated else "word-fib-fEncrypted"
    return result


def biff_filepass_encryption(stream: bytes) -> dict[str, object]:
    position = 0
    records = 0
    while position + 4 <= len(stream) and records < 100_000:
        record_type, length = struct.unpack_from("<HH", stream, position)
        if record_type == 0x002F:
            scheme = struct.unpack_from("<H", stream, position + 4)[0] if length >= 2 else -1
            return {
                "encrypted": True,
                "encryption_reason": "biff-filepass-record",
                "encryption_scheme": "xor-obfuscation" if scheme == 0 else "rc4" if scheme == 1 else "unknown",
            }
        if record_type == 0x000A and records:
            break
        position += 4 + length
        records += 1
    return {"encrypted": False}


@contextlib.contextmanager
def document_bytes(path: Path, data: bytes | None) -> Iterator[bytes | mmap.mmap]:
    if data is not None:
        yield data
        return
    with path.open("rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
        yield mapped
