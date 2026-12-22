"""Alternate data streams: live enumeration, exported stream files and recovered streams."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import subprocess
from collections.abc import Iterable, Mapping
from pathlib import Path

from ....core.content_signatures import WINDOWS_PE_KIND
from ....core.extraction_failures import ADS_SOURCE_ID, iter_recovered_ads_rows
from ....core.models import ArtifactRecord
from ..._walk import sorted_evidence_files
from .constants import PARSER_VERSION, PROVIDER_NAME
from .signatures import detect_file_signature
from .source_files import file_hashes, read_prefix

ADS_SCAN_FILE_LIMIT = 10000
ADS_PREFIX_SCAN_LIMIT = 4096
ADS_TEXT_PREVIEW_LIMIT = 2048
# WHY: the live ADS root reaches PowerShell as data, so evidence paths holding quote characters never become script text.
ADS_ROOT_ENV = "RAPIDTRIAGE_ADS_ROOT"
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
    scanned = 0
    for path in sorted_evidence_files(root):
        scanned += 1
        if scanned > ADS_SCAN_FILE_LIMIT:
            break
        parsed = parse_ads_export_name(path.name)
        if not parsed:
            continue
        host_name = parsed["host_name"]
        stream_name = parsed["stream_name"]
        stat_result = path.stat()
        blob = read_prefix(path, ADS_PREFIX_SCAN_LIMIT)
        detected = detect_file_signature(blob)
        zone_fields = parse_ads_zone_identifier_fields(blob) if stream_name.lower() == "zone.identifier" else {}
        host_path = path.with_name(host_name)
        details = {
            "parser": "windows-ads-stream-inventory",
            "parser_version": PARSER_VERSION,
            "coverage_status": "ads-export-file-inventory",
            "reportability": "triage",
            "source_path": str(path.resolve()),
            "source_format": "ads-export-file",
            "source_hashes": file_hashes(path),
            "source_size": stat_result.st_size,
            "modified_at": dt.datetime.fromtimestamp(stat_result.st_mtime, dt.timezone.utc).isoformat(),
            "host_file_name": host_name,
            "host_file_path_candidate": str(host_path.resolve()),
            "host_file_present": host_path.is_file(),
            "stream_name": stream_name,
            "stream_type": parsed["stream_type"],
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
                "path": str(path.resolve()),
                "byte_offset": 0,
                "byte_length": min(len(blob), ADS_PREFIX_SCAN_LIMIT),
                "stream_name": stream_name,
            },
            "ads_review_profile": ads_review_profile(
                host_name=host_name,
                stream_name=stream_name,
                host_present=host_path.is_file(),
                detected=detected,
                zone_fields=zone_fields,
            ),
            "risk_flags": ads_risk_flags(stream_name, blob, detected, zone_fields, host_path.is_file()),
            "validation_required": True,
            "validation_guidance": (
                "ADS rows are generated from mounted/exported stream files such as name:stream or "
                "name.Zone.Identifier. Validate native stream existence with the original NTFS image, MFT/USN, "
                "and extraction logs before reporting concealment or download provenance."
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": [
                "native-ntfs-ads-enumeration-required",
                "host-file-mft-usn-correlation-required",
                "trusted-ads-parser-or-extraction-log-diff-required",
            ],
        }
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="ads-stream-candidate",
            path=str(path.resolve()),
            supported=True,
            details=details,
        )


ZONE_IDENTIFIER_ZONE_NAMES = {
    "0": "local-machine",
    "1": "local-intranet",
    "2": "trusted-sites",
    "3": "internet",
    "4": "restricted-sites",
}


def parse_zone_identifier(blob: bytes) -> dict[str, object]:
    """Parse a ``Zone.Identifier`` stream (``[ZoneTransfer]`` INI) into typed fields."""
    fields = parse_ads_zone_identifier_fields(blob)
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
    """Rows for ADS streams the E01 gap stage recovered with ``icat`` (ads-map.json).

    ``Zone.Identifier`` streams become ``zone-identifier`` rows (download
    provenance: ZoneId, HostUrl, ReferrerUrl); other streams become
    ``ads-stream-candidate`` rows. Paths are the original NTFS host paths.
    """
    for row in iter_recovered_ads_rows(root):
        stream_name = str(row.get("stream_name") or "")
        content_path = Path(str(row.get("recovered_path")))
        try:
            blob = read_prefix(content_path, ADS_PREFIX_SCAN_LIMIT)
        except OSError:
            continue
        host_relative = str(row.get("host_relative_path") or "")
        host_path = root.joinpath(*[part for part in host_relative.split("/") if part])
        stream_path = f"{host_path}:{stream_name}"
        timestamps = row.get("timestamps") if isinstance(row.get("timestamps"), Mapping) else {}
        common = {
            "parser_version": PARSER_VERSION,
            "reportability": "triage",
            "source_path": str(content_path),
            "source_format": "icat-recovered-ads-stream",
            "source_id": ADS_SOURCE_ID,
            "source_hashes": {"sha256": str(row.get("sha256") or "")},
            "source_size": int(row.get("size") or 0),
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
                "byte_length": min(len(blob), ADS_PREFIX_SCAN_LIMIT),
                "stream_name": stream_name,
            },
            "validation_required": True,
            "commercial_grade_ready": False,
        }
        if stream_name.lower() == "zone.identifier":
            zone = parse_zone_identifier(blob)
            details = {
                **common,
                "parser": "windows-zone-identifier",
                "coverage_status": "icat-recovered-zone-identifier",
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
            "coverage_status": "icat-recovered-ads-stream",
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


def collect_native_ads_stream_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    if os.name != "nt":
        return
    try:
        completed = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                (
                    "$ErrorActionPreference='SilentlyContinue'; "
                    f"$root=$env:{ADS_ROOT_ENV}; "
                    "Get-ChildItem -LiteralPath $root -Recurse -File -Force | "
                    "ForEach-Object { Get-Item -LiteralPath $_.FullName -Stream * } | "
                    "Where-Object { $_.Stream -ne ':$DATA' } | "
                    "Select-Object FileName,Stream,Length | ConvertTo-Json -Compress"
                ),
            ],
            env={**os.environ, ADS_ROOT_ENV: str(root)},
            capture_output=True,
            check=False,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return
    try:
        payload = json.loads(completed.stdout) if completed.stdout.strip() else []
    except json.JSONDecodeError:
        return
    if isinstance(payload, dict):
        rows = [payload]
    elif isinstance(payload, list):
        rows = [row for row in payload if isinstance(row, dict)]
    else:
        return
    emitted: set[tuple[str, str]] = set()
    for row in rows:
        file_name = str(row.get("FileName") or "")
        stream_name = str(row.get("Stream") or "")
        if not file_name or not stream_name or stream_name == ":$DATA":
            continue
        host_path = Path(file_name)
        if not host_path.is_file():
            continue
        stream_path = Path(f"{file_name}:{stream_name}:$DATA")
        stream_key = (str(host_path.resolve()), stream_name)
        if stream_key in emitted:
            continue
        emitted.add(stream_key)
        blob = read_prefix(stream_path, ADS_PREFIX_SCAN_LIMIT)
        detected = detect_file_signature(blob)
        zone_fields = parse_ads_zone_identifier_fields(blob) if stream_name.lower() == "zone.identifier" else {}
        modified_at = ""
        try:
            modified_at = dt.datetime.fromtimestamp(host_path.stat().st_mtime, dt.timezone.utc).isoformat()
        except OSError:
            pass
        try:
            source_size = int(row.get("Length") or len(blob))
        except (TypeError, ValueError):
            source_size = len(blob)
        details = {
            "parser": "windows-ads-stream-inventory",
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-ads-dir-r-inventory",
            "reportability": "triage",
            "source_path": str(stream_path),
            "source_format": "native-ntfs-ads",
            "source_hashes": {"sha256": hashlib.sha256(blob).hexdigest()} if blob else {},
            "source_size": source_size,
            "modified_at": modified_at,
            "host_file_name": host_path.name,
            "host_file_path_candidate": str(host_path.resolve()),
            "host_file_present": True,
            "stream_name": stream_name,
            "stream_type": "$DATA",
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
                "path": str(host_path.resolve()),
                "byte_offset": 0,
                "byte_length": min(len(blob), ADS_PREFIX_SCAN_LIMIT),
                "stream_name": stream_name,
            },
            "ads_review_profile": ads_review_profile(
                host_name=host_path.name,
                stream_name=stream_name,
                host_present=True,
                detected=detected,
                zone_fields=zone_fields,
            ),
            "risk_flags": ads_risk_flags(stream_name, blob, detected, zone_fields, True),
            "validation_required": True,
            "validation_guidance": (
                "ADS row is enumerated from the live NTFS view with dir /r. Correlate with MFT/USN and extraction "
                "logs before reporting concealment or download provenance."
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": [
                "native-ntfs-ads-enumeration-required",
                "host-file-mft-usn-correlation-required",
                "trusted-ads-parser-or-extraction-log-diff-required",
            ],
        }
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="ads-stream-candidate",
            path=str(stream_path),
            supported=True,
            details=details,
        )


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


def parse_ads_zone_identifier_fields(blob: bytes) -> dict[str, str]:
    text = decode_ads_text(blob)
    fields: dict[str, str] = {}
    for line in text.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        cleaned_key = key.strip()
        if cleaned_key:
            fields[cleaned_key] = value.strip()[:500]
    return fields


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
