"""Inventory and manifest of provider export ZIP archives."""

from __future__ import annotations

import zipfile
from collections.abc import Mapping, Sequence
from pathlib import Path

from .constants import (
    CLOUD_ARCHIVE_ENTRY_LIMIT,
    CLOUD_ARCHIVE_PARSE_ENTRY_LIMIT,
    CLOUD_ZIP_DOS_TIMEZONE,
)
from .row_checks import cloud_blockers
from .scope import CloudExportScope
from .values import stable_cloud_json_sha256, zip_datetime_iso


def cloud_archive_row_context(
    info: zipfile.ZipInfo,
    *,
    archive_index: int,
    row_index: int,
    source_format: str,
    row_index_key: str,
) -> dict[str, object]:
    return {
        "source_format": source_format,
        "archive_entry_name": info.filename,
        "archive_entry_index": archive_index,
        "archive_entry_crc32": f"{info.CRC:08x}",
        "archive_entry_size": int(info.file_size),
        "archive_entry_modified_at": zip_datetime_iso(info),
        "archive_entry_modified_at_timezone": CLOUD_ZIP_DOS_TIMEZONE,
        row_index_key: row_index,
    }


def normalize_cloud_archive(
    path: Path,
    *,
    source_hashes: Mapping[str, str],
    scope: CloudExportScope,
) -> dict[str, object]:
    source_path = str(path.resolve())
    entry_manifest: list[dict[str, object]] = []
    product_counts: dict[str, int] = {}
    provider_counts: dict[str, int] = {}
    suffix_counts: dict[str, int] = {}
    total_uncompressed = 0
    total_compressed = 0
    truncated = False
    archive_opened = False
    archive_error = ""

    try:
        with zipfile.ZipFile(path) as archive:
            archive_opened = True
            entries = [info for info in archive.infolist() if not info.is_dir()]
            for index, info in enumerate(sorted(entries, key=lambda item: item.filename.lower())):
                product = infer_cloud_archive_product(info.filename)
                provider = cloud_archive_provider_for_product(product, info.filename)
                suffix = Path(info.filename).suffix.lower() or "(none)"
                product_counts[product] = product_counts.get(product, 0) + 1
                provider_counts[provider] = provider_counts.get(provider, 0) + 1
                suffix_counts[suffix] = suffix_counts.get(suffix, 0) + 1
                total_uncompressed += int(info.file_size)
                total_compressed += int(info.compress_size)
                if len(entry_manifest) >= CLOUD_ARCHIVE_ENTRY_LIMIT:
                    truncated = True
                    continue
                entry_manifest.append(
                    {
                        "index": index,
                        "name": info.filename,
                        "suffix": suffix,
                        "product_family": product,
                        "provider_family": provider,
                        "uncompressed_size": int(info.file_size),
                        "compressed_size": int(info.compress_size),
                        "crc32": f"{info.CRC:08x}",
                        "modified_at": zip_datetime_iso(info),
                        "modified_at_timezone": CLOUD_ZIP_DOS_TIMEZONE,
                        "json_candidate": suffix == ".json",
                        "csv_candidate": suffix == ".csv",
                    }
                )
    except (OSError, zipfile.BadZipFile, zipfile.LargeZipFile) as exc:
        archive_error = str(exc)

    service = scope.service
    entry_count = sum(product_counts.values())
    embedded_candidate_count = sum(suffix_counts.get(item, 0) for item in (".mbox", ".json", ".csv"))
    json_entry_count = suffix_counts.get(".json", 0)
    csv_entry_count = suffix_counts.get(".csv", 0)
    archive_manifest = build_cloud_archive_manifest(
        source_path=source_path,
        source_hashes=source_hashes,
        service=service,
        entry_count=entry_count,
        json_entry_count=json_entry_count,
        csv_entry_count=csv_entry_count,
        product_counts=product_counts,
        provider_counts=provider_counts,
        suffix_counts=suffix_counts,
        total_uncompressed=total_uncompressed,
        total_compressed=total_compressed,
        entry_manifest=entry_manifest,
        truncated=truncated,
        archive_opened=archive_opened,
        archive_error=archive_error,
    )
    risk_flags = ["provider-export-archive"]
    if total_uncompressed >= 10 * 1024 * 1024 * 1024:
        risk_flags.append("large-cloud-export-archive")
    if product_counts.get("gmail") or product_counts.get("icloud-mail") or product_counts.get("exchange"):
        risk_flags.append("contains-mail-export")
    if product_counts.get("location-history"):
        risk_flags.append("contains-location-export")
    if product_counts.get("teams"):
        risk_flags.append("contains-team-chat-export")

    return {
        "service": service,
        "event_type": "cloud-export-archive",
        "timestamp": "",
        "archive_entry_count": entry_count,
        "archive_json_entry_count": json_entry_count,
        "archive_csv_entry_count": csv_entry_count,
        "archive_total_uncompressed_size": total_uncompressed,
        "archive_total_compressed_size": total_compressed,
        "archive_manifest_truncated": truncated,
        "archive_entry_manifest_limit": CLOUD_ARCHIVE_ENTRY_LIMIT,
        "archive_embedded_parse_candidate_count": embedded_candidate_count,
        "archive_embedded_parse_entry_limit": CLOUD_ARCHIVE_PARSE_ENTRY_LIMIT,
        "archive_embedded_parse_truncated": embedded_candidate_count > CLOUD_ARCHIVE_PARSE_ENTRY_LIMIT,
        "archive_entry_time_basis": "zip-dos-local-time",
        "archive_entry_timezone": CLOUD_ZIP_DOS_TIMEZONE,
        "archive_error": archive_error,
        "product_counts": dict(sorted(product_counts.items())),
        "provider_counts": dict(sorted(provider_counts.items())),
        "suffix_counts": dict(sorted(suffix_counts.items())),
        "cloud_archive_manifest": archive_manifest,
        "cloud_archive_manifest_hash": archive_manifest["manifest_sha256"],
        "risk_flags": risk_flags,
        "validation_checks": {
            "archive_opened": archive_opened,
            "archive_entry_manifest_emitted": True,
            "has_required_field_candidate": archive_opened and entry_count > 0,
            "provider_export_schema_validated": False,
            "provider_scope_verified": False,
            "provider_known_answer_validated": False,
            "original_export_hash_verified": bool(source_hashes.get("sha256")),
            "timezone_semantics_verified": False,
            "json_entry_count": json_entry_count,
            "csv_entry_count": csv_entry_count,
            "product_family_count": len(product_counts),
        },
        "commercial_grade_blockers": cloud_blockers(service)
        + [
            "provider-selected-products-or-workload-scope-manifest-required",
            "split-archive-completeness-and-password-state-required",
            "provider-native-export-or-api-diff-required",
        ],
        "legal_warning": "Provider export archives may contain broad account, tenant, mail, file, and location data. Preserve the original archive hash and verify export scope before reporting.",
        "raw": {
            "archive_name": path.name,
            "entry_manifest_sample": entry_manifest,
            "entry_manifest_truncated": truncated,
        },
    }


def infer_cloud_archive_product(name: str) -> str:
    lowered = name.lower().replace("\\", "/")
    if "gmail" in lowered or "/mail/" in lowered or lowered.endswith(".mbox"):
        return "gmail"
    if "location history" in lowered or "semantic location" in lowered or "records.json" in lowered:
        return "location-history"
    if "my activity" in lowered or "/activity/" in lowered:
        return "my-activity"
    if "google photos" in lowered or "/photos/" in lowered:
        return "photos"
    if "/drive/" in lowered or "my drive" in lowered or "google drive" in lowered:
        return "drive"
    if "teams" in lowered or "team chat" in lowered:
        return "teams"
    if "onedrive" in lowered:
        return "onedrive"
    if "sharepoint" in lowered:
        return "sharepoint"
    if "exchange" in lowered or "purview" in lowered or "ediscovery" in lowered:
        return "exchange"
    if "audit" in lowered or "unified audit" in lowered:
        return "m365-audit"
    if "icloud" in lowered and ("photo" in lowered or "album" in lowered):
        return "icloud-photos"
    if "icloud" in lowered and "mail" in lowered:
        return "icloud-mail"
    if "icloud" in lowered or "apple" in lowered:
        return "icloud-drive"
    if "account" in lowered or "profile" in lowered:
        return "account"
    return "unknown"


def cloud_archive_provider_for_product(product: str, name: str) -> str:
    lowered = name.lower()
    if product in {"gmail", "location-history", "my-activity", "photos", "drive"} or "takeout" in lowered:
        return "google"
    if product in {"teams", "onedrive", "sharepoint", "exchange", "m365-audit"} or any(
        token in lowered for token in ("m365", "microsoft", "office 365", "purview", "ediscovery")
    ):
        return "microsoft-365"
    if product in {"icloud-photos", "icloud-mail", "icloud-drive"} or any(token in lowered for token in ("icloud", "apple")):
        return "apple-icloud"
    return "unknown"


def build_cloud_archive_manifest(
    *,
    source_path: str,
    source_hashes: Mapping[str, str],
    service: str,
    entry_count: int,
    json_entry_count: int,
    csv_entry_count: int,
    product_counts: Mapping[str, int],
    provider_counts: Mapping[str, int],
    suffix_counts: Mapping[str, int],
    total_uncompressed: int,
    total_compressed: int,
    entry_manifest: Sequence[Mapping[str, object]],
    truncated: bool,
    archive_opened: bool,
    archive_error: str,
) -> dict[str, object]:
    manifest: dict[str, object] = {
        "manifest_version": "cloud-export-archive-manifest-v1",
        "source_path": source_path,
        "source_sha256": source_hashes.get("sha256", ""),
        "service": service,
        "archive_opened": archive_opened,
        "archive_error": archive_error,
        "entry_count": entry_count,
        "json_entry_count": json_entry_count,
        "csv_entry_count": csv_entry_count,
        "product_counts": dict(sorted(product_counts.items())),
        "provider_counts": dict(sorted(provider_counts.items())),
        "suffix_counts": dict(sorted(suffix_counts.items())),
        "total_uncompressed_size": total_uncompressed,
        "total_compressed_size": total_compressed,
        "entry_manifest_limit": CLOUD_ARCHIVE_ENTRY_LIMIT,
        "entry_manifest_truncated": truncated,
        "entry_manifest": [dict(item) for item in entry_manifest],
        "source_viewer_locator": {
            "viewer": "cloud-provider-archive-manifest",
            "source_path": source_path,
            "service": service,
            "entry_manifest_limit": CLOUD_ARCHIVE_ENTRY_LIMIT,
        },
        "validation_status": "archive-inventoried-scope-validation-required",
        "commercial_blockers": [
            "provider-selected-products-or-workload-scope-manifest-required",
            "split-archive-completeness-and-password-state-required",
            "provider-native-export-or-api-diff-required",
            "known-answer-cloud-export-corpus-required",
        ],
    }
    manifest["manifest_sha256"] = stable_cloud_json_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest
