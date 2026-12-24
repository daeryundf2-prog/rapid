"""Archive inventory: entries, extraction risks and review priority."""

from __future__ import annotations

import contextlib
import io
import re
import struct
import zipfile
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import BinaryIO
from zipfile import ZipInfo

from ...core.carving_formats import PE_PROBE_BYTES, pe_image_file_end
from ...core.doc_text.inflate import ZIP_MEMBER_ERRORS
from ...core.models import ArtifactRecord
from ...core.zip_names import ZIP_DIRECTORY_ERRORS, zip_datetime_iso, zip_entry_name
from .._shared import HashedSnapshot, hashed_snapshot
from .._walk import sorted_evidence_files
from .constants import (
    ARCHIVE_BOMB_RATIO_THRESHOLD,
    ARCHIVE_BOMB_SIZE_THRESHOLD,
    ARCHIVE_ENTRY_SAMPLE_LIMIT,
    ARCHIVE_EXECUTABLE_SUFFIXES,
    ARCHIVE_NESTED_SUFFIXES,
    ARCHIVE_RISK_ENTRY_LIMIT,
    ARCHIVE_SUFFIXES,
    EXTENDED_ARCHIVE_FORMATS,
    LARGE_FILE_HASH_DEFER_BYTES,
    NESTED_ZIP_MAX_DEPTH,
    NESTED_ZIP_READ_BYTES,
    PARSER_VERSION,
    PROVIDER_NAME,
)
from .values import safe_stat, unhashed_source_hashes


def collect_archive_inventory(root: Path) -> Iterable[ArtifactRecord]:
    for path in sorted_evidence_files(root):
        overlay = path.suffix.lower() == ".exe" and pe_zip_overlay_profile(path) is not None
        if not overlay and path.suffix.lower() not in ARCHIVE_SUFFIXES:
            continue
        stat_result = safe_stat(path)
        profile, source_hashes = archive_profile_and_hashes(path, int(stat_result.get("size", 0) or 0))
        risk_flags = archive_risk_flags(profile)
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="archive-file-inventory",
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "archive-file-inventory",
                "parser_version": PARSER_VERSION,
                "source_path": str(path.resolve()),
                "source_hashes": source_hashes,
                "source_size": stat_result.get("size", 0),
                "source_file_mtime": stat_result.get("modified_at", ""),
                "archive_format": "zip" if overlay else archive_format_hint(path),
                "archive_inventory_profile": profile,
                "entry_count": profile.get("entry_count", 0),
                "encrypted_entry_count": profile.get("encrypted_entry_count", 0),
                "path_traversal_entry_count": profile.get("path_traversal_entry_count", 0),
                "executable_entry_count": profile.get("executable_entry_count", 0),
                "nested_archive_entry_count": profile.get("nested_archive_entry_count", 0),
                "compression_ratio": profile.get("compression_ratio", 0.0),
                "coverage_status": profile.get("analysis_status", "archive-inventory"),
                "archive_review_profile": archive_review_profile(profile),
                "validation_required": True,
                "commercial_grade_ready": False,
                "commercial_grade_blockers": [
                    "archive-recursive-extraction-sandbox-required",
                    "password-candidate-workflow-not-implemented",
                    "archive-family-trusted-parser-diff-required",
                ],
                "risk_flags": risk_flags,
            },
        )


def archive_profile_and_hashes(path: Path, size: int) -> tuple[dict[str, object], dict[str, str]]:
    """Archive profile and source hashes from one read when the archive is small enough to hash."""
    if size and size <= LARGE_FILE_HASH_DEFER_BYTES:
        try:
            with hashed_snapshot(path) as snapshot:
                return archive_inventory_profile(path, snapshot), snapshot.hashes
        except OSError:
            pass
    return archive_inventory_profile(path), unhashed_source_hashes(path, size)


def archive_inventory_profile(path: Path, snapshot: HashedSnapshot | None = None) -> dict[str, object]:
    """Profile of the archive at ``path``, read from ``snapshot`` when given."""
    if path.suffix.lower() in EXTENDED_ARCHIVE_FORMATS:
        source = snapshot.local_path() if snapshot is not None else path
        return extended_archive_profile(source, EXTENDED_ARCHIVE_FORMATS[path.suffix.lower()])
    if path.suffix.lower() == ".exe" and (overlay := pe_zip_overlay_profile(path, snapshot)) is not None:
        return overlay
    if path.suffix.lower() != ".zip":
        try:
            with snapshot.open() if snapshot is not None else path.open("rb") as stream:
                return archive_metadata_only_profile(path, stream)
        except OSError:
            return archive_metadata_only_profile(path, io.BytesIO())
    try:
        with (
            snapshot.open() if snapshot is not None else contextlib.nullcontext(path) as source,
            zipfile.ZipFile(source) as archive,
        ):
            return {**zip_inventory_profile(archive.infolist()), **zip_nesting(archive)}
    except (OSError, *ZIP_DIRECTORY_ERRORS) as exc:
        return unreadable_zip_profile(path, snapshot, exc)


def zip_nesting(archive: zipfile.ZipFile) -> dict[str, object]:
    """How deep ZIPs lie inside ZIPs (1: none inside), reading at most ``NESTED_ZIP_READ_BYTES`` of inner archives in memory."""
    budget = NESTED_ZIP_READ_BYTES
    deepest = 1
    complete = True
    pending = [(archive, 1)]
    while pending:
        current, depth = pending.pop()
        deepest = max(deepest, depth)
        for info in current.infolist():
            if not info.filename.lower().endswith(".zip"):
                continue
            # WHY: zipfile returns no more than the size in the ZIP directory format, so that size bounds the read.
            if info.flag_bits & 0x1 or info.file_size > budget or depth >= NESTED_ZIP_MAX_DEPTH:
                complete = False
                continue
            budget -= info.file_size
            try:
                pending.append((zipfile.ZipFile(io.BytesIO(current.read(info))), depth + 1))
            except (*ZIP_MEMBER_ERRORS, *ZIP_DIRECTORY_ERRORS):
                complete = False
    return {"max_nested_depth": deepest, "nested_depth_scan_status": "complete" if complete else "partial"}


def unreadable_zip_profile(path: Path, snapshot: HashedSnapshot | None, error: Exception) -> dict[str, object]:
    """Profile of a ZIP without a readable entry list: an encrypted central directory, or a damaged file."""
    try:
        with snapshot.open() if snapshot is not None else path.open("rb") as stream:
            hidden = zip_directory_encrypted(stream)
    except OSError:
        hidden = False
    return {
        "profile_version": "archive-inventory-profile-v1",
        "analysis_status": "zip-central-directory-encrypted" if hidden else "zip-open-failed",
        **({"header_encrypted": True} if hidden else {}),
        "entry_count": 0,
        "sample_entries": [],
        "open_error": f"{type(error).__name__}: {error}"[:300],
        "validation_guidance": "The ZIP file list itself is encrypted; entries need the password."
        if hidden
        else "ZIP metadata could not be opened. Validate with a dedicated archive parser.",
    }


ZIP_TAIL_BYTES = 22 + 0xFFFF


def zip_directory_encrypted(stream: BinaryIO) -> bool:
    """Whether the ZIP hides its central directory (PKWARE APPNOTE 6.3.10, 4.4.4 bit 13 and 7.3.4).

    The version 2 ZIP64 end record then carries, after its 56 fixed bytes, compression method (2),
    compressed and original size (8, 8) and the encryption algorithm id (2). The first local header
    has general purpose bit 13, which masks its name and sizes.
    """
    stream.seek(0)
    head = stream.read(8)
    if head[:4] == b"PK\x03\x04" and len(head) == 8 and int.from_bytes(head[6:8], "little") & 0x2000:
        return True
    size = stream.seek(0, 2)
    start = max(0, size - ZIP_TAIL_BYTES - 20)
    stream.seek(start)
    tail = stream.read(ZIP_TAIL_BYTES + 20)
    end = tail.rfind(b"PK\x05\x06")
    if end < 20 or tail[end - 20 : end - 16] != b"PK\x06\x07":
        return False
    offset = int.from_bytes(tail[end - 12 : end - 4], "little")
    if offset > size:
        return False
    stream.seek(offset)
    record = stream.read(76)
    if len(record) < 76 or record[:4] != b"PK\x06\x06" or int.from_bytes(record[4:12], "little") < 64:
        return False
    return record[14] >= 62 and int.from_bytes(record[74:76], "little") != 0


MAX_FILE_OFFSET = (1 << 63) - 64
EXTENDED_ARCHIVE_NOTES = {
    "egg": "EGG 시각은 파일 헤더의 Windows FILETIME(UTC) 또는 POSIX 시각입니다. AZO 압축·암호화·솔리드 항목은 목록만 냅니다.",
    "alz": "ALZ 시각은 DOS 시각(압축 당시 PC의 로컬 시각, 시간대 없음)입니다. ALZ는 목록만 냅니다(해제하지 않음).",
    "iso9660": "ISO 9660 디렉터리 레코드의 기록 시각(GMT 오프셋 포함)입니다. UDF는 존재만 표시합니다.",
}


def extended_archive_profile(path: Path, fmt: str) -> dict[str, object]:
    """Archive inventory profile of an EGG / ALZ / ISO 9660 file (R5 L3); a corrupt file is isolated."""
    from ...core.egg_archive import list_alz, list_egg
    from ...core.iso9660 import list_iso

    readers = {"egg": list_egg, "alz": list_alz, "iso9660": list_iso}
    try:
        listing = readers[fmt](path)
    except (ValueError, OSError, EOFError, struct.error) as exc:
        return {
            "profile_version": "archive-inventory-profile-v1",
            "analysis_status": f"{fmt}-open-failed",
            "format_hint": fmt,
            "entry_count": 0,
            "sample_entries": [],
            "open_error": f"{type(exc).__name__}: {exc}"[:300],
            "validation_guidance": "압축 헤더를 읽지 못했습니다(손상·잘림·다른 형식). 전용 도구로 확인하세요.",
        }
    entries = list(listing.get("entries") or [])
    sample_entries: list[dict[str, object]] = []
    suspicious_entries: list[dict[str, object]] = []
    counts = {"encrypted": 0, "traversal": 0, "executable": 0, "nested": 0}
    for index, raw in enumerate(entries):
        name = str(raw.get("name") or "")
        suffix = Path(name).suffix.lower()
        entry = {"source_index": index, **raw}
        flags: list[str] = []
        if raw.get("encrypted"):
            counts["encrypted"] += 1
            flags.append("archive-encrypted-entry")
        traversal = archive_entry_path_traversal_risk(name)
        executable = suffix in ARCHIVE_EXECUTABLE_SUFFIXES
        nested = suffix in ARCHIVE_NESTED_SUFFIXES or suffix in EXTENDED_ARCHIVE_FORMATS
        for hit, key, flag in (
            (traversal, "traversal", "archive-path-traversal-entry"),
            (executable, "executable", "archive-executable-or-script-entry"),
            (nested, "nested", "archive-nested-container-entry"),
        ):
            if hit:
                counts[key] += 1
                flags.append(flag)
        entry.update({"path_traversal_risk": traversal, "executable_or_script": executable, "nested_archive": nested, "risk_flags": flags})
        if len(sample_entries) < ARCHIVE_ENTRY_SAMPLE_LIMIT:
            sample_entries.append(entry)
        if flags and len(suspicious_entries) < ARCHIVE_RISK_ENTRY_LIMIT:
            suspicious_entries.append(entry)
    total_compressed = int(listing.get("total_compressed_size") or 0)
    total_uncompressed = int(listing.get("total_uncompressed_size") or 0)
    ratio = float(total_uncompressed / max(total_compressed, 1)) if total_uncompressed else 0.0
    profile: dict[str, object] = {
        "profile_version": "archive-inventory-profile-v1",
        "analysis_status": listing.get("analysis_status"),
        "format_hint": fmt,
        "parser_version": listing.get("parser_version"),
        "entry_count": len(entries),
        "sample_entries": sample_entries,
        "suspicious_entries": suspicious_entries,
        "encrypted_entry_count": counts["encrypted"],
        "path_traversal_entry_count": counts["traversal"],
        "executable_entry_count": counts["executable"],
        "nested_archive_entry_count": counts["nested"],
        "total_compressed_size": total_compressed,
        "total_uncompressed_size": total_uncompressed,
        "compression_ratio": round(ratio, 3),
        "zip_bomb_candidate": total_uncompressed >= ARCHIVE_BOMB_SIZE_THRESHOLD and ratio >= ARCHIVE_BOMB_RATIO_THRESHOLD,
        "header_encrypted": bool(listing.get("header_encrypted")),
        "split_archive": bool(listing.get("split")),
        "solid_archive": bool(listing.get("solid")),
        "listing_notes": list(listing.get("notes") or []),
        "truncated_entries": len(entries) > ARCHIVE_ENTRY_SAMPLE_LIMIT,
        "sample_entries_truncated": len(entries) > ARCHIVE_ENTRY_SAMPLE_LIMIT,
        "sample_entry_limit": ARCHIVE_ENTRY_SAMPLE_LIMIT,
        "entry_time_note": EXTENDED_ARCHIVE_NOTES[fmt],
        "values_are_metadata_only": True,
        "validation_guidance": "항목 목록은 헤더 메타데이터입니다. 내용 검토는 격리된 환경에서 전용 도구로 해제한 뒤 하세요.",
    }
    if fmt == "iso9660":
        profile["udf_present"] = bool(listing.get("udf_present"))
        profile["iso_volume"] = listing.get("volume") or {}
        profile["motw_note"] = (
            "ISO 안의 파일은 마운트 후 실행 시 Zone.Identifier(MOTW)가 붙지 않을 수 있습니다 — "
            "같은 ISO 경로의 Zone.Identifier(안티 포렌식 › ADS) 행과 대조하세요"
        )
    return profile


SEVEN_ZIP_HEADER_MAX_BYTES = 16 * 1024 * 1024
SEVEN_ZIP_AES_CODER = b"\x24\x06\xf1\x07\x01"


def encrypted_file_list(stream: BinaryIO) -> bool | None:
    """Whether a RAR or 7z archive hides its file list behind the password; ``None`` when its headers cannot be read.

    RAR 5: an archive encryption header (type 4) follows the signature. RAR 4: flag 0x0080 of the main header.
    7z: the end header is an encoded header (id 0x17) whose coder is AES-256 + SHA-256 (06F10701)."""
    stream.seek(0)
    head = stream.read(32)
    if head.startswith(b"Rar!\x1a\x07\x01\x00"):
        position = 12
        for _ in range(3):
            if position >= len(head):
                return None
            if not head[position] & 0x80:
                break
            position += 1
        return head[position + 1] == 4 if position + 1 < len(head) else None
    if head.startswith(b"Rar!\x1a\x07\x00"):
        return bool(int.from_bytes(head[10:12], "little") & 0x0080) if len(head) >= 12 and head[9] == 0x73 else None
    if head.startswith(b"7z\xbc\xaf\x27\x1c") and len(head) == 32:
        offset, size = struct.unpack_from("<QQ", head, 12)
        if not size:
            return False
        if size > SEVEN_ZIP_HEADER_MAX_BYTES or offset > MAX_FILE_OFFSET:
            return None
        stream.seek(32 + offset)
        header = stream.read(size)
        if len(header) != size or header[0] not in (0x01, 0x17):
            return None
        return header[0] == 0x17 and SEVEN_ZIP_AES_CODER in header
    return None


def archive_metadata_only_profile(path: Path, stream: BinaryIO) -> dict[str, object]:
    signature = stream.read(8).hex()
    hidden = encrypted_file_list(stream)
    return {
        "profile_version": "archive-inventory-profile-v1",
        "analysis_status": "archive-metadata-only",
        "format_hint": archive_format_hint(path),
        "signature_hex": signature,
        **({"header_encrypted": hidden} if hidden is not None else {}),
        "entry_count": 0,
        "encrypted_entry_count": 0,
        "path_traversal_entry_count": 0,
        "executable_entry_count": 0,
        "nested_archive_entry_count": 0,
        "compression_ratio": 0.0,
        "sample_entries": [],
        "suspicious_entries": [],
        "values_are_metadata_only": True,
        "validation_guidance": "RAR/7z metadata is inventoried without extraction. Use a sandboxed parser for entry-level review.",
    }


def zip_entry_profile(info: ZipInfo, index: int) -> dict[str, object]:
    name, name_encoding = zip_entry_name(info)
    suffix = Path(name).suffix.lower()
    risk_flags: list[str] = []
    encrypted = bool(info.flag_bits & 0x1)
    traversal = archive_entry_path_traversal_risk(name)
    executable = suffix in ARCHIVE_EXECUTABLE_SUFFIXES
    nested = suffix in ARCHIVE_NESTED_SUFFIXES
    if encrypted:
        risk_flags.append("archive-encrypted-entry")
    if traversal:
        risk_flags.append("archive-path-traversal-entry")
    if executable:
        risk_flags.append("archive-executable-or-script-entry")
    if nested:
        risk_flags.append("archive-nested-container-entry")
    if info.file_size >= ARCHIVE_BOMB_SIZE_THRESHOLD and info.file_size / max(info.compress_size, 1) >= ARCHIVE_BOMB_RATIO_THRESHOLD:
        risk_flags.append("archive-high-compression-ratio-entry")
    return {
        "source_index": index,
        "name": name[:500],
        "name_encoding": name_encoding,
        "is_dir": info.is_dir(),
        "compressed_size": int(info.compress_size),
        "uncompressed_size": int(info.file_size),
        "compression_type": int(info.compress_type),
        "encrypted": encrypted,
        "path_traversal_risk": traversal,
        "executable_or_script": executable,
        "nested_archive": nested,
        "last_modified": zip_datetime_iso(info),
        # ZIP DOS date/time has no zone: it is the writer's local wall clock.
        "timezone": "local-unknown",
        "crc32": f"{info.CRC:08x}",
        "risk_flags": risk_flags,
    }


def archive_entry_path_traversal_risk(name: str) -> bool:
    normalized = name.replace("\\", "/")
    parts = [part for part in normalized.split("/") if part]
    return (
        normalized.startswith("/")
        or normalized.startswith("//")
        or bool(re.match(r"(?i)^[a-z]:/", normalized))
        or any(part == ".." for part in parts)
    )


def archive_risk_flags(profile: Mapping[str, object]) -> list[str]:
    flags = ["archive-file-inventory"]
    if str(profile.get("analysis_status") or "").endswith("-open-failed"):
        flags.append("archive-open-failed")
    if int(profile.get("encrypted_entry_count") or 0):
        flags.append("archive-encrypted-entry")
    if int(profile.get("path_traversal_entry_count") or 0):
        flags.append("archive-path-traversal-risk")
    if int(profile.get("executable_entry_count") or 0):
        flags.append("archive-executable-or-script-entry")
    if int(profile.get("nested_archive_entry_count") or 0):
        flags.append("archive-nested-container-entry")
    if profile.get("zip_bomb_candidate"):
        flags.append("archive-zip-bomb-candidate")
    if profile.get("analysis_status") == "archive-metadata-only":
        flags.append("archive-metadata-only")
    return flags


def archive_review_profile(profile: Mapping[str, object]) -> dict[str, object]:
    return {
        "profile_version": "archive-review-profile-v1",
        "analysis_status": profile.get("analysis_status", ""),
        "entry_count": profile.get("entry_count", 0),
        "encrypted_entry_count": profile.get("encrypted_entry_count", 0),
        "path_traversal_entry_count": profile.get("path_traversal_entry_count", 0),
        "executable_entry_count": profile.get("executable_entry_count", 0),
        "nested_archive_entry_count": profile.get("nested_archive_entry_count", 0),
        "review_priority": archive_review_priority(profile),
        "source_viewer_hint": "Open the archive metadata row first; extract only through a sandboxed recursive workflow.",
        "not_proof_of": [
            "archive-content-review-without-extraction",
            "password-success-or-decryption",
            "malicious-intent",
        ],
        "report_blockers": [
            "sandboxed-recursive-extraction-required",
            "entry-hash-manifest-required",
            "trusted-archive-parser-diff-required",
        ],
    }


def archive_review_priority(profile: Mapping[str, object]) -> str:
    if int(profile.get("path_traversal_entry_count") or 0):
        return "high-review-path-traversal-entry"
    if int(profile.get("encrypted_entry_count") or 0):
        return "review-encrypted-archive-workflow"
    if int(profile.get("executable_entry_count") or 0):
        return "review-executable-archive-entry"
    if profile.get("zip_bomb_candidate"):
        return "high-review-compression-bomb-candidate"
    if profile.get("analysis_status") == "archive-metadata-only":
        return "review-with-dedicated-archive-parser"
    return "review-archive-metadata"


def archive_format_hint(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix == ".zip":
        return "zip"
    if suffix == ".rar":
        return "rar"
    if suffix == ".7z":
        return "7z"
    if suffix in EXTENDED_ARCHIVE_FORMATS:
        return EXTENDED_ARCHIVE_FORMATS[suffix]
    return suffix.lstrip(".")


def pe_zip_overlay_profile(path: Path, snapshot: HashedSnapshot | None = None) -> dict[str, object] | None:
    """Profile of the ZIP archive appended to a PE image; ``None`` when no member lies past the image."""
    try:
        with snapshot.open() if snapshot is not None else path.open("rb") as source:
            return _zip_after_image(source)
    except (OSError, ValueError, EOFError, NotImplementedError, zipfile.BadZipFile):
        return None


def _zip_after_image(source: BinaryIO) -> dict[str, object] | None:
    image_end = pe_image_file_end(source.read(PE_PROBE_BYTES))
    if not image_end or source.seek(0, 2) <= image_end:
        return None
    with zipfile.ZipFile(source) as archive:
        entries = archive.infolist()
    archive_offset = min((entry.header_offset for entry in entries), default=0)
    if archive_offset < image_end:
        return None
    source.seek(archive_offset)
    if source.read(4) != b"PK\x03\x04":
        return None
    return {**zip_inventory_profile(entries), "sfx": True, "pe_image_end": image_end, "archive_offset": archive_offset}


def zip_inventory_profile(entries: Sequence[ZipInfo]) -> dict[str, object]:
    sample_entries: list[dict[str, object]] = []
    total_compressed = 0
    total_uncompressed = 0
    encrypted_count = 0
    path_traversal_count = 0
    executable_count = 0
    nested_archive_count = 0
    suspicious_entries: list[dict[str, object]] = []
    for index, info in enumerate(entries):
        entry = zip_entry_profile(info, index)
        total_compressed += int(entry["compressed_size"])
        total_uncompressed += int(entry["uncompressed_size"])
        if entry["encrypted"]:
            encrypted_count += 1
        if entry["path_traversal_risk"]:
            path_traversal_count += 1
        if entry["executable_or_script"]:
            executable_count += 1
        if entry["nested_archive"]:
            nested_archive_count += 1
        if len(sample_entries) < ARCHIVE_ENTRY_SAMPLE_LIMIT:
            sample_entries.append(entry)
        if entry["risk_flags"] and len(suspicious_entries) < ARCHIVE_RISK_ENTRY_LIMIT:
            suspicious_entries.append(entry)
    ratio = float(total_uncompressed / max(total_compressed, 1)) if total_uncompressed else 0.0
    return {
        "profile_version": "archive-inventory-profile-v1",
        "analysis_status": "zip-central-directory-parsed",
        "entry_count": len(entries),
        "sample_entries": sample_entries,
        "suspicious_entries": suspicious_entries,
        "encrypted_entry_count": encrypted_count,
        "path_traversal_entry_count": path_traversal_count,
        "executable_entry_count": executable_count,
        "nested_archive_entry_count": nested_archive_count,
        "total_compressed_size": total_compressed,
        "total_uncompressed_size": total_uncompressed,
        "compression_ratio": round(ratio, 3),
        "zip_bomb_candidate": total_uncompressed >= ARCHIVE_BOMB_SIZE_THRESHOLD and ratio >= ARCHIVE_BOMB_RATIO_THRESHOLD,
        "truncated_entries": len(entries) > ARCHIVE_ENTRY_SAMPLE_LIMIT,
        "sample_entries_truncated": len(entries) > ARCHIVE_ENTRY_SAMPLE_LIMIT,
        "sample_entry_limit": ARCHIVE_ENTRY_SAMPLE_LIMIT,
        "entry_time_timezone": "local-unknown",
        "entry_time_note": "ZIP DOS 시각은 압축 당시 PC의 로컬 시각이며 시간대 정보가 없습니다.",
        "values_are_metadata_only": True,
        "validation_guidance": (
            "ZIP central-directory metadata is safe to review, but extraction, passwords, path traversal, and nested "
            "archives require a sandboxed recursive workflow before reporting file contents."
        ),
    }
