"""Alternate data streams: live enumeration, exported stream files and recovered streams."""

from __future__ import annotations

import ctypes
import errno
import hashlib
import os
import time
from collections.abc import Iterable, Mapping
from functools import cache
from itertools import chain
from pathlib import Path

from ....core import collection_index
from ....core.collector_errors import REASON_IO
from ....core.content_signatures import WINDOWS_PE_KIND
from ....core.extraction_failures import (
    ADS_SOURCE_ID,
    NATIVE_ADS_SOURCE_ID,
    extended_length_path,
    iter_recovered_ads_rows,
)
from ....core.files.recorded_times import FileTime, file_modified
from ....core.models import ArtifactRecord
from ....core.unread_evidence import note_unread
from ..._shared import mapping_field
from ..._walk import iter_evidence_paths, sorted_evidence_files
from .constants import PARSER_VERSION, PROVIDER_NAME
from .signatures import detect_file_signature
from .source_files import file_hashes, read_prefix

# WHY: Stream format: HostUrl and ReferrerUrl hold whole URLs and a signed download link alone can pass 4 KiB, so a
# Zone.Identifier is decoded up to the read limit and any other stream up to the content limit.
ADS_PREFIX_SCAN_LIMIT = 64 * 1024
ADS_CONTENT_SCAN_LIMIT = 4096
ADS_TEXT_PREVIEW_LIMIT = 2048
ADS_SCAN_SECONDS = 300
ERROR_HANDLE_EOF = 38
# WHY: Volume format: ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED and ERROR_INVALID_PARAMETER come from volumes without streams (FAT).
NO_STREAM_SUPPORT_ERRORS = frozenset({1, 50, 87})
ADS_SUSPICIOUS_STREAM_SUFFIXES = {
    ".bat",
    ".cmd",
    ".com",
    ".dll",
    ".exe",
    ".hta",
    ".js",
    ".jse",
    ".lnk",
    ".ps1",
    ".scr",
    ".sys",
    ".vbe",
    ".vbs",
    ".wsf",
}
ADS_SUSPICIOUS_STREAM_TERMS = (
    "payload",
    "secret",
    "hidden",
    "dropper",
    "shell",
    "script",
    "powershell",
    "encodedcommand",
)


def collect_ads_stream_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    yield from collect_native_ads_stream_artifacts(root)
    for path in sorted_evidence_files(root):
        parsed = parse_ads_export_name(path.name)
        if not parsed:
            continue
        stat_result = path.stat()
        blob = decoded_part(read_prefix(path, ADS_PREFIX_SCAN_LIMIT), parsed["stream_name"])
        host_path = path.with_name(parsed["host_name"])
        source_path = str(path.resolve())
        yield _ads_stream_record(
            coverage_status="ads-export-file-inventory",
            source_path=source_path,
            source_format="ads-export-file",
            source_hashes=file_hashes(path),
            source_size=stat_result.st_size,
            modified=file_modified(path, stat_result),
            host_path=host_path,
            host_present=host_path.is_file(),
            stream_name=parsed["stream_name"],
            stream_type=parsed["stream_type"],
            blob=blob,
            locator_path=source_path,
            validation_guidance=(
                "ADS rows are generated from mounted/exported stream files such as name:stream or "
                "name.Zone.Identifier. Validate native stream existence with the original NTFS image, MFT/USN, "
                "and extraction logs before reporting concealment or download provenance."
            ),
        )


def decoded_part(content: bytes, stream_name: str) -> bytes:
    """The part of a stream that is decoded: a whole ``Zone.Identifier``, the prefix of any other stream."""
    return content if stream_name.lower() == "zone.identifier" else content[:ADS_CONTENT_SCAN_LIMIT]


def read_live_stream(path: Path) -> tuple[bytes, dict[str, str]]:
    """``(first 64 KiB, hashes of the whole stream)`` from one read of a live stream, empty when it cannot be read."""
    try:
        with open(extended_length_path(path), "rb") as handle:
            head = handle.read(ADS_PREFIX_SCAN_LIMIT)
            digest = hashlib.sha256(head)
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        return b"", {}
    return head, {"sha256": digest.hexdigest()}


def _ads_stream_record(
    *,
    coverage_status: str,
    source_path: str,
    source_format: str,
    source_hashes: Mapping[str, str],
    source_size: int,
    modified: FileTime,
    host_path: Path,
    host_present: bool,
    stream_name: str,
    stream_type: str,
    blob: bytes,
    locator_path: str,
    validation_guidance: str,
) -> ArtifactRecord:
    detected = detect_file_signature(blob)
    zone_fields = parse_ads_zone_identifier_fields(blob, truncated=source_size > len(blob)) if stream_name.lower() == "zone.identifier" else {}
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="ads-stream-candidate",
        path=source_path,
        supported=True,
        details={
            "parser": "windows-ads-stream-inventory",
            "parser_version": PARSER_VERSION,
            "coverage_status": coverage_status,
            "reportability": "triage",
            "source_path": source_path,
            "source_format": source_format,
            "source_hashes": source_hashes,
            "source_size": source_size,
            "scan_truncated": source_size > len(blob),
            **modified.fields("modified_at"),
            "host_file_name": host_path.name,
            "host_file_path_candidate": str(host_path.resolve()),
            "host_file_present": host_present,
            "stream_name": stream_name,
            "stream_type": stream_type,
            "stream_family": ads_stream_family(stream_name, detected, zone_fields),
            "stream_suffix": Path(stream_name).suffix.lower(),
            "detected_signature_kind": detected.get("kind", "") if detected else "",
            "signature_hex": detected.get("signature_hex", "") if detected else "",
            "zone_identifier_fields": zone_fields,
            "zone_id": zone_fields.get("ZoneId", ""),
            "referrer_url": zone_fields.get("ReferrerUrl", ""),
            "host_url": zone_fields.get("HostUrl", ""),
            "bounded_preview": ads_text_preview(blob),
            "source_locator": {
                "viewer": "source-hex-range",
                "path": locator_path,
                "byte_offset": 0,
                "byte_length": len(blob),
                "stream_name": stream_name,
            },
            "ads_review_profile": ads_review_profile(
                host_name=host_path.name,
                stream_name=stream_name,
                host_present=host_present,
                detected=detected,
                zone_fields=zone_fields,
            ),
            "risk_flags": ads_risk_flags(stream_name, blob, detected, zone_fields, host_present),
            "validation_required": True,
            "validation_guidance": validation_guidance,
            "commercial_grade_ready": False,
            "commercial_grade_blockers": [
                "native-ntfs-ads-enumeration-required",
                "host-file-mft-usn-correlation-required",
                "trusted-ads-parser-or-extraction-log-diff-required",
            ],
        },
    )


ZONE_IDENTIFIER_ZONE_NAMES = {
    "0": "local-machine",
    "1": "local-intranet",
    "2": "trusted-sites",
    "3": "internet",
    "4": "restricted-sites",
}


def parse_zone_identifier(blob: bytes, *, truncated: bool = False) -> dict[str, object]:
    """Parse a ``Zone.Identifier`` stream (``[ZoneTransfer]`` INI) into typed fields."""
    fields = parse_ads_zone_identifier_fields(blob, truncated=truncated)
    zone_id = fields.get("ZoneId", "").strip()
    return {
        "zone_id": zone_id,
        "zone_name": ZONE_IDENTIFIER_ZONE_NAMES.get(zone_id, "unknown" if zone_id else ""),
        "host_url": fields.get("HostUrl", ""),
        "referrer_url": fields.get("ReferrerUrl", ""),
        "last_writer_package_family_name": fields.get("LastWriterPackageFamilyName", ""),
        "app_zone_id": fields.get("AppZoneId", ""),
        "has_zone_transfer_section": "[zonetransfer]" in decode_ads_text(blob).lower(),
        "fields": fields,
    }


def collect_recovered_ads_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    """Rows for ADS streams the image extraction recovered next to the tree (ads-map.json).

    ``Zone.Identifier`` streams become ``zone-identifier`` rows (download
    provenance: ZoneId, HostUrl, ReferrerUrl); other streams become
    ``ads-stream-candidate`` rows. Paths are the original NTFS host paths.
    """
    for row in iter_recovered_ads_rows(root):
        stream_name = str(row.get("stream_name") or "")
        content_path = Path(str(row.get("recovered_path")))
        status = str(row.get("status") or "")
        try:
            head = collection_index.read_current_head(content_path, ADS_PREFIX_SCAN_LIMIT)
            size = int(row.get("size") or 0)
            expected = str(row.get("sha256") or "").lower()
            if len(head) != min(size, ADS_PREFIX_SCAN_LIMIT):
                status, blob = "size-mismatch", b""
            elif expected and size <= ADS_PREFIX_SCAN_LIMIT and hashlib.sha256(head).hexdigest() != expected:
                # WHY: Older NTFS extractions could overwrite a stream with the same attribute number, leaving its URL unverified.
                status, blob = "hash-mismatch", b""
            else:
                blob = decoded_part(head, stream_name)
        except OSError:
            status, blob = "read-failed", b""
        source_id = str(row.get("source_id") or ADS_SOURCE_ID)
        reader = "native" if source_id == NATIVE_ADS_SOURCE_ID else "icat"
        host_relative = str(row.get("host_relative_path") or "")
        host_path = root.joinpath(*[part for part in host_relative.split("/") if part])
        stream_path = f"{host_path}:{stream_name}"
        timestamps = mapping_field(row, "timestamps")
        common = {
            "parser_version": PARSER_VERSION,
            "reportability": "triage",
            "source_path": str(content_path),
            "source_format": f"{reader}-recovered-ads-stream",
            "source_id": source_id,
            "source_hashes": {"sha256": str(row.get("sha256") or "")},
            "source_size": int(row.get("size") or 0),
            "listing_size": row.get("listing_size"),
            "content_status": status,
            "scan_truncated": int(row.get("size") or 0) > len(blob),
            "parser_error": status != "recovered",
            "mft_ref": row.get("inode"),
            "attribute_type": row.get("attr_type"),
            "attribute_id": row.get("attr_id"),
            "host_file_path": str(host_path),
            "host_relative_path": host_relative,
            "host_file_name": host_path.name,
            "host_timestamps": dict(timestamps),
            "stream_name": stream_name,
            "name_lossy": bool(row.get("name_lossy")),
            "source_locator": {
                "viewer": "source-hex-range",
                "path": str(content_path),
                "byte_offset": 0,
                "byte_length": len(blob),
                "stream_name": stream_name,
            },
            "validation_required": True,
            "commercial_grade_ready": False,
        }
        if stream_name.lower() == "zone.identifier":
            zone = parse_zone_identifier(blob, truncated=bool(common["scan_truncated"]))
            details = {
                **common,
                "parser": "windows-zone-identifier",
                "coverage_status": f"{reader}-recovered-zone-identifier",
                **{key: value for key, value in zone.items() if key != "fields"},
                "zone_identifier_fields": zone["fields"],
                "bounded_preview": ads_text_preview(blob),
                "validation_guidance": (
                    "Zone.Identifier recovered by inode-attribute id from the source image. HostUrl/ReferrerUrl "
                    "are written by the downloading application and can be absent or altered; corroborate with "
                    "browser history before reporting download provenance."
                ),
            }
            yield ArtifactRecord(
                provider=PROVIDER_NAME,
                artifact_type="zone-identifier",
                path=stream_path,
                supported=True,
                details=details,
            )
            continue
        detected = detect_file_signature(blob)
        details = {
            **common,
            "parser": "windows-ads-stream-inventory",
            "coverage_status": f"{reader}-recovered-ads-stream",
            "stream_type": "$DATA",
            "stream_family": ads_stream_family(stream_name, detected, {}),
            "detected_signature_kind": detected.get("kind", "") if detected else "",
            "bounded_preview": ads_text_preview(blob),
            "risk_flags": ads_risk_flags(stream_name, blob, detected, {}, True),
        }
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="ads-stream-candidate",
            path=stream_path,
            supported=True,
            details=details,
        )


class _FindStreamData(ctypes.Structure):
    """``WIN32_FIND_STREAM_DATA``."""

    _fields_ = (("size", ctypes.c_longlong), ("name", ctypes.c_wchar * (260 + 36)))


@cache
def _stream_api() -> ctypes.WinDLL:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.FindFirstStreamW.argtypes = (ctypes.c_wchar_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32)
    kernel32.FindFirstStreamW.restype = ctypes.c_void_p
    kernel32.FindNextStreamW.argtypes = (ctypes.c_void_p, ctypes.c_void_p)
    kernel32.FindClose.argtypes = (ctypes.c_void_p,)
    return kernel32


def named_streams(path: Path) -> list[tuple[str, int]]:
    """``(name, length)`` of every alternate ``$DATA`` stream of a file or folder on a live NTFS volume."""
    kernel32 = _stream_api()
    data = _FindStreamData()
    handle = kernel32.FindFirstStreamW(extended_length_path(path), 0, ctypes.byref(data), 0)
    found: list[tuple[str, int]] = []
    if handle != ctypes.c_void_p(-1).value:
        try:
            while True:
                # WHY: Name format of the API: ":stream:$DATA", and "::$DATA" for the content of a file.
                name = data.name[1:].rsplit(":", 1)[0]
                if name:
                    found.append((name, data.size))
                if not kernel32.FindNextStreamW(handle, ctypes.byref(data)):
                    break
        finally:
            error = ctypes.get_last_error()
            kernel32.FindClose(handle)
    else:
        error = ctypes.get_last_error()
    if error != ERROR_HANDLE_EOF:
        raise ctypes.WinError(error)
    return found


def _streams_supported(root: Path) -> bool:
    """Whether ``root`` is on a live volume that has alternate streams."""
    if os.name != "nt":
        return False
    try:
        named_streams(root)
    except OSError as exc:
        return exc.winerror not in NO_STREAM_SUPPORT_ERRORS
    return True


def collect_native_ads_stream_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    if not _streams_supported(root):
        return
    emitted: set[tuple[str, str]] = set()
    unreadable: list[str] = []
    deadline = time.monotonic() + ADS_SCAN_SECONDS
    examined = 0
    for host_path in chain((root,), iter_evidence_paths(root)):
        if time.monotonic() > deadline:
            yield _incomplete_scan_record(root, "alternate stream scan stopped at the time limit", examined, unreadable)
            return
        examined += 1
        try:
            streams = named_streams(host_path)
        except FileNotFoundError:
            continue
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EPERM):
                # WHY: provenance: the refusal is about the file itself, which is named as one that could not be read.
                if not host_path.is_dir():
                    note_unread(host_path, exc)
            else:
                unreadable.append(str(host_path))
            continue
        for stream_name, length in streams:
            stream_key = (str(host_path.resolve()), stream_name)
            if stream_key not in emitted:
                emitted.add(stream_key)
                yield _live_stream_record(host_path, stream_name, length)
    if unreadable:
        yield _incomplete_scan_record(root, "alternate streams of some paths could not be listed", examined, unreadable)


def _incomplete_scan_record(root: Path, reason: str, examined: int, unreadable: list[str]) -> ArtifactRecord:
    name = str(root.absolute())
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="collection-error",
        path=name,
        supported=True,
        details={
            "source_path": name,
            "parser_error": True,
            "reason": reason,
            "collection_status": "unreadable-partial",
            "time_limit_seconds": ADS_SCAN_SECONDS,
            "examined_path_count": examined,
            "unreadable_path_count": len(unreadable),
            "unreadable_path_samples": unreadable[:25],
            "reason_code": REASON_IO,
            "reason_ko": f"파일 {len(unreadable):,}개의 대체 데이터 스트림 목록을 읽지 못했습니다. 그 파일에 숨은 스트림이 없다고 판단하지 마세요."
            if unreadable
            else f"대체 데이터 스트림 찾기를 시간 상한에서 멈춰 파일 {examined:,}개까지만 확인했습니다.",
        },
    )


def _live_stream_record(host_path: Path, stream_name: str, length: int) -> ArtifactRecord:
    stream_path = Path(f"{host_path}:{stream_name}:$DATA")
    content, source_hashes = read_live_stream(stream_path)
    record = _ads_stream_record(
        coverage_status="native-ads-dir-r-inventory",
        source_path=str(stream_path),
        source_format="native-ntfs-ads",
        source_hashes=source_hashes,
        source_size=length,
        modified=file_modified(host_path),
        host_path=host_path,
        host_present=True,
        stream_name=stream_name,
        stream_type="$DATA",
        blob=decoded_part(content, stream_name),
        locator_path=str(host_path.resolve()),
        validation_guidance=(
            "ADS row is enumerated from the live NTFS view (FindFirstStreamW, files and folders). Correlate with "
            "MFT/USN and extraction logs before reporting concealment or download provenance."
        ),
    )
    if stream_name.casefold() == "zone.identifier":
        record.artifact_type = "zone-identifier"
        record.details.update(parser="windows-zone-identifier", target_name=host_path.name)
    record.details["scan_truncated"] = length > len(content)
    record.details["host_is_directory"] = host_path.is_dir()
    return record


def parse_ads_export_name(name: str) -> dict[str, str] | None:
    if name.lower().endswith(".zone.identifier") and ":" not in name:
        host_name = name[: -len(".Zone.Identifier")]
        if host_name:
            return {"host_name": host_name, "stream_name": "Zone.Identifier", "stream_type": "sidecar-export"}
    if ":" not in name:
        return None
    parts = name.split(":")
    if len(parts) < 2 or not parts[0] or not parts[1]:
        return None
    stream_type = "named-stream-export"
    stream_parts = parts[1:]
    if stream_parts[-1].upper() == "$DATA":
        stream_type = "$DATA"
        stream_parts = stream_parts[:-1]
    stream_name = ":".join(stream_parts).strip()
    if not stream_name:
        return None
    return {"host_name": parts[0], "stream_name": stream_name, "stream_type": stream_type}


def parse_ads_zone_identifier_fields(blob: bytes, *, truncated: bool = False) -> dict[str, str]:
    from ..system.zone_identifier import zone_fields_from_text

    text = decode_ads_text(blob)
    if truncated and not text.endswith(("\r", "\n")):
        text = text[:max(text.rfind("\r"), text.rfind("\n")) + 1]
    return zone_fields_from_text(text)


def decode_ads_text(blob: bytes) -> str:
    if blob.startswith(b"\xff\xfe"):
        return blob.decode("utf-16le", errors="replace")
    if blob.startswith(b"\xfe\xff"):
        return blob.decode("utf-16be", errors="replace")
    return blob.decode("utf-8", errors="replace")


def ads_text_preview(blob: bytes) -> str:
    text = decode_ads_text(blob)
    printable = "".join(character if character.isprintable() or character in "\r\n\t" else " " for character in text)
    return " ".join(printable.split())[:ADS_TEXT_PREVIEW_LIMIT]


def ads_stream_family(
    stream_name: str,
    detected: Mapping[str, object] | None,
    zone_fields: Mapping[str, str],
) -> str:
    if stream_name.lower() == "zone.identifier" or zone_fields:
        return "download-provenance"
    suffix = Path(stream_name).suffix.lower()
    if suffix in ADS_SUSPICIOUS_STREAM_SUFFIXES:
        return "executable-or-script-stream"
    if detected:
        return f"embedded-{detected.get('kind')}"
    if any(term in stream_name.lower() for term in ADS_SUSPICIOUS_STREAM_TERMS):
        return "suspicious-named-stream"
    return "named-data-stream"


def ads_risk_flags(
    stream_name: str,
    blob: bytes,
    detected: Mapping[str, object] | None,
    zone_fields: Mapping[str, str],
    host_present: bool,
) -> list[str]:
    lowered_name = stream_name.lower()
    lowered_preview = ads_text_preview(blob).lower()
    flags = ["alternate-data-stream-candidate"]
    if not host_present:
        flags.append("ads-host-file-not-present-in-export")
    if stream_name.lower() == "zone.identifier" or zone_fields:
        flags.append("ads-zone-identifier-download-provenance")
        if str(zone_fields.get("ZoneId", "")).strip() == "3":
            flags.append("internet-zone-download")
    if Path(stream_name).suffix.lower() in ADS_SUSPICIOUS_STREAM_SUFFIXES:
        flags.append("ads-suspicious-stream-extension")
    if any(term in lowered_name for term in ADS_SUSPICIOUS_STREAM_TERMS):
        flags.append("ads-suspicious-stream-name")
    if detected:
        flags.append("ads-embedded-file-signature")
        if detected.get("kind") == WINDOWS_PE_KIND:
            flags.append("ads-executable-payload-candidate")
    if any(term in lowered_preview for term in ("powershell", "encodedcommand", "cmd.exe", "wscript", "mshta")):
        flags.append("ads-script-payload-candidate")
    return flags


def ads_review_profile(
    *,
    host_name: str,
    stream_name: str,
    host_present: bool,
    detected: Mapping[str, object] | None,
    zone_fields: Mapping[str, str],
) -> dict[str, object]:
    return {
        "profile_version": "ads-review-profile-v1",
        "host_file_name": host_name,
        "stream_name": stream_name,
        "host_file_present": host_present,
        "stream_family": ads_stream_family(stream_name, detected, zone_fields),
        "download_provenance_present": bool(zone_fields),
        "payload_signature_present": bool(detected),
        "review_priority": ads_review_priority(stream_name, detected, zone_fields, host_present),
        "correlation_targets": [
            "$MFT:$DATA named attributes",
            "$UsnJrnl STREAM_CHANGE records",
            "browser downloads",
            "Zone.Identifier provenance",
            "execution traces",
        ],
        "not_proof_of": [
            "native-stream-existence-without-original-ntfs-correlation",
            "user-intent-to-hide-data",
            "file-execution",
        ],
        "report_blockers": [
            "native-ntfs-ads-enumeration-required",
            "host-file-mft-usn-correlation-required",
            "trusted-extraction-manifest-required",
        ],
    }


def ads_review_priority(
    stream_name: str,
    detected: Mapping[str, object] | None,
    zone_fields: Mapping[str, str],
    host_present: bool,
) -> str:
    if detected and detected.get("kind") == WINDOWS_PE_KIND:
        return "high-review-embedded-executable-stream"
    if Path(stream_name).suffix.lower() in ADS_SUSPICIOUS_STREAM_SUFFIXES:
        return "high-review-script-or-executable-stream"
    if zone_fields:
        return "review-download-provenance"
    if not host_present:
        return "review-orphaned-stream-export"
    return "review-named-stream"
