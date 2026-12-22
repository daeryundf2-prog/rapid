"""Explorer thumbnail and icon cache artifacts."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from pathlib import Path

from ....core.audit import compute_sha256
from ....core.models import ArtifactRecord
from ..._shared import read_prefix
from ..._walk import sorted_evidence_files
from ..common import isoformat_from_timestamp
from ..thumbcache import DAMAGED_ENTRY_STATUSES as THUMBCACHE_DAMAGED_STATUSES
from ..thumbcache import PARSER_VERSION as THUMBCACHE_PARSER_VERSION
from ..thumbcache import parse_thumbcache_file
from .constants import PROVIDER_NAME
from .values import source_details, unique_preserve_order


def collect_explorer_cache_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    for path in sorted_evidence_files(root):
        name = path.name.lower()
        if not (name.startswith("thumbcache_") or name.startswith("iconcache_")):
            continue
        if path.suffix.lower() not in {".db", ".dat"}:
            continue
        artifact_type = "thumbnail-cache-file" if name.startswith("thumbcache_") else "icon-cache-file"
        stat_result = path.stat()
        source_sha256 = compute_sha256(path)
        signature_profile = explorer_cache_signature_profile(path)
        cache_profile = parse_thumbcache_file(path)
        entry_summary = explorer_cache_entry_summary(cache_profile)
        decoded_entries = int(entry_summary["decoded_image_count"])
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type=artifact_type,
            path=str(path.resolve()),
            supported=True,
            details={
                **source_details(path, "windows-explorer-cache"),
                "source_hashes": {"sha256": source_sha256},
                "cache_signature_profile": signature_profile,
                "thumbcache_entry_profile": entry_summary,
                "cache_family": "thumbnail" if artifact_type == "thumbnail-cache-file" else "icon",
                "cache_name": path.name,
                "cache_size_class": entry_summary["size_class"],
                "size": stat_result.st_size,
                "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
                "coverage_status": (
                    "cache-entries-decoded" if decoded_entries else
                    "cache-entries-undecoded" if entry_summary["entry_count"] else "cache-file-inventory"
                ),
                "reportability": "triage",
                "parser_confidence": "medium",
                "validation_required": True,
                "validation_guidance": (
                    "Explorer thumbnail/icon cache file is inventoried for review; decoded cache entries are "
                    "emitted as thumbcache-entry rows. The cache stores no source file path, so entry hashes "
                    "must be matched against thumbcache_idx.db or the Windows.edb System.ThumbnailCacheId "
                    "property, and a trusted thumbnail-cache diff is still required before report-grade "
                    "image-viewing conclusions."
                ),
                "commercial_grade_ready": False,
                "commercial_grade_blockers": (
                    ([] if decoded_entries else ["thumbnail-cache-entry-decoder-produced-no-image"])
                    + [
                        "thumbnail-cache-source-path-correlation-required",
                        "thumbnail-cache-known-answer-corpus-required",
                    ]
                ),
            },
        )
        yield from build_explorer_cache_candidate_records(
            path,
            parent_artifact_type=artifact_type,
            signature_profile=signature_profile,
            source_sha256=source_sha256,
        )
        yield from build_thumbcache_entry_records(
            path,
            parent_artifact_type=artifact_type,
            cache_profile=cache_profile,
            source_sha256=source_sha256,
        )


def build_explorer_cache_candidate_records(
    path: Path,
    *,
    parent_artifact_type: str,
    signature_profile: Mapping[str, object],
    source_sha256: str,
) -> Iterable[ArtifactRecord]:
    cache_family = "thumbnail" if parent_artifact_type == "thumbnail-cache-file" else "icon"
    source_path = str(path.resolve())
    entries = signature_profile.get("cache_entry_candidates")
    if isinstance(entries, list):
        for entry in entries:
            if not isinstance(entry, Mapping):
                continue
            offset = explorer_cache_candidate_int(entry.get("offset"))
            length = explorer_cache_candidate_int(entry.get("candidate_length"))
            nearest_media = entry.get("nearest_embedded_media") if isinstance(entry.get("nearest_embedded_media"), Mapping) else {}
            row_hash = explorer_cache_candidate_hash(source_sha256, "entry", entry)
            yield ArtifactRecord(
                provider=PROVIDER_NAME,
                artifact_type=f"{cache_family}-cache-entry-candidate",
                path=source_path,
                supported=True,
                details={
                    **source_details(path, "windows-explorer-cache-entry"),
                    "source_hashes": {"sha256": source_sha256},
                    "parent_artifact_type": parent_artifact_type,
                    "cache_family": cache_family,
                    "cache_name": path.name,
                    "entry_index": explorer_cache_candidate_int(entry.get("entry_index")),
                    "signature": str(entry.get("signature") or ""),
                    "offset": offset,
                    "candidate_end_offset": explorer_cache_candidate_int(entry.get("candidate_end_offset")),
                    "candidate_length": length,
                    "context_sha256": str(entry.get("context_sha256") or ""),
                    "context_preview_hex": str(entry.get("context_preview_hex") or ""),
                    "nearest_embedded_media": dict(nearest_media) if nearest_media else {},
                    "row_hash": row_hash,
                    "source_locator": {
                        "viewer": "hex",
                        "source_path": source_path,
                        "parent_artifact_type": parent_artifact_type,
                        "offset": offset,
                        "length": length,
                        "source_sha256": source_sha256,
                        "row_hash": row_hash,
                    },
                    "cache_entry_review_profile": {
                        "profile_version": "explorer-cache-entry-review-v1",
                        "decode_status": str(entry.get("decode_status") or "signature-window-candidate"),
                        "embedded_media_nearby": bool(nearest_media),
                        "nearest_media_type": str(nearest_media.get("type") or "") if nearest_media else "",
                        "nearest_media_offset": nearest_media.get("offset") if nearest_media else None,
                        "nearest_media_sha256": str(nearest_media.get("sha256") or "") if nearest_media else "",
                        "reportability": "triage-cache-entry-candidate",
                        "next_validation": [
                            "validate with a dedicated thumbnail/icon cache decoder",
                            "correlate with file open evidence such as LNK, JumpList, ShellBags, MFT, and USN",
                        ],
                    },
                    "risk_flags": unique_preserve_order(
                        [
                            "explorer-cache-entry-candidate",
                            f"{cache_family}-cache-entry-candidate",
                            "embedded-media-near-entry" if nearest_media else "",
                        ]
                    ),
                    "validation_required": True,
                    "validation_guidance": "CMMM signature windows are review pivots, not full thumbnail-cache entry decoding.",
                    "commercial_grade_ready": False,
                    "commercial_grade_blockers": [
                        "thumbnail-cache-entry-structure-decoder-required",
                        "thumbnail-cache-trusted-tool-diff-required",
                    ],
                },
            )
    media_candidates = signature_profile.get("embedded_media_candidates")
    if isinstance(media_candidates, list):
        for index, media in enumerate(media_candidates):
            if not isinstance(media, Mapping):
                continue
            offset = explorer_cache_candidate_int(media.get("offset"))
            length = explorer_cache_candidate_int(media.get("length"))
            row_hash = explorer_cache_candidate_hash(source_sha256, "embedded-media", media)
            yield ArtifactRecord(
                provider=PROVIDER_NAME,
                artifact_type=f"{cache_family}-cache-media-candidate",
                path=source_path,
                supported=True,
                details={
                    **source_details(path, "windows-explorer-cache-embedded-media"),
                    "source_hashes": {"sha256": source_sha256},
                    "parent_artifact_type": parent_artifact_type,
                    "cache_family": cache_family,
                    "cache_name": path.name,
                    "media_index": index,
                    "media_type": str(media.get("type") or ""),
                    "offset": offset,
                    "end_offset": explorer_cache_candidate_int(media.get("end_offset")),
                    "length": length,
                    "media_sha256": str(media.get("sha256") or ""),
                    "header_hex": str(media.get("header_hex") or ""),
                    "footer_hex": str(media.get("footer_hex") or ""),
                    "extraction_status": str(media.get("extraction_status") or "bounded-candidate"),
                    "row_hash": row_hash,
                    "source_locator": {
                        "viewer": "embedded-media-range",
                        "source_path": source_path,
                        "parent_artifact_type": parent_artifact_type,
                        "offset": offset,
                        "length": length,
                        "media_type": str(media.get("type") or ""),
                        "source_sha256": source_sha256,
                        "row_hash": row_hash,
                    },
                    "cache_media_review_profile": {
                        "profile_version": "explorer-cache-media-review-v1",
                        "bounded_extraction_available": True,
                        "image_content_not_rendered_inline": True,
                        "reportability": "triage-embedded-media-candidate",
                        "next_validation": [
                            "export and hash the candidate range before report inclusion",
                            "correlate with source file path evidence and user activity artifacts",
                        ],
                    },
                    "risk_flags": unique_preserve_order(
                        [
                            "explorer-cache-embedded-media-candidate",
                            f"{cache_family}-cache-media-candidate",
                        ]
                    ),
                    "validation_required": True,
                    "validation_guidance": "Embedded media signatures inside Explorer cache are bounded candidates; confirm with a full cache decoder and source-file correlation.",
                    "commercial_grade_ready": False,
                    "commercial_grade_blockers": [
                        "thumbnail-cache-media-extraction-validation-required",
                        "thumbnail-cache-source-file-correlation-required",
                    ],
                },
            )


def explorer_cache_entry_summary(cache_profile: Mapping[str, object]) -> dict[str, object]:
    """Header-level view of the decoded cache entries, carried on the cache file row."""
    entries = cache_profile.get("entries")
    entry_list = [entry for entry in entries if isinstance(entry, Mapping)] if isinstance(entries, list) else []
    status_counts: dict[str, int] = {}
    format_counts: dict[str, int] = {}
    for entry in entry_list:
        status = str(entry.get("decode_status") or "")
        status_counts[status] = status_counts.get(status, 0) + 1
        data_format = str(entry.get("data_format") or "")
        if data_format:
            format_counts[data_format] = format_counts.get(data_format, 0) + 1
    return {
        "profile_version": "thumbcache-entry-profile-v1",
        "parser": THUMBCACHE_PARSER_VERSION,
        "header_status": str(cache_profile.get("header_status") or ""),
        "format_version": explorer_cache_candidate_int(cache_profile.get("format_version")),
        "format_version_label": str(cache_profile.get("format_version_label") or ""),
        "cache_type": cache_profile.get("cache_type"),
        "cache_type_name": str(cache_profile.get("cache_type_name") or ""),
        "size_class": str(cache_profile.get("size_class") or ""),
        "first_entry_offset": cache_profile.get("first_entry_offset"),
        "first_available_entry_offset": cache_profile.get("first_available_entry_offset"),
        "reported_entry_count": cache_profile.get("reported_entry_count"),
        "entry_count": len(entry_list),
        "entry_limit": explorer_cache_candidate_int(cache_profile.get("entry_limit")),
        "entries_truncated": bool(cache_profile.get("entries_truncated")),
        "scan_bytes": explorer_cache_candidate_int(cache_profile.get("scan_bytes")),
        "scan_truncated": bool(cache_profile.get("scan_truncated")),
        "decoded_image_count": explorer_cache_candidate_int(cache_profile.get("decoded_image_count")),
        "decode_status_counts": status_counts,
        "data_format_counts": format_counts,
        "source_path_recoverable": False,
        "validation_required": True,
    }


def build_thumbcache_entry_records(
    path: Path,
    *,
    parent_artifact_type: str,
    cache_profile: Mapping[str, object],
    source_sha256: str,
) -> Iterable[ArtifactRecord]:
    """One ``thumbcache-entry`` row per decoded cache entry (image bytes stay in memory)."""
    entries = cache_profile.get("entries")
    if not isinstance(entries, list):
        return
    cache_family = "thumbnail" if parent_artifact_type == "thumbnail-cache-file" else "icon"
    source_path = str(path.resolve())
    stat_result = path.stat()
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        data_offset = explorer_cache_candidate_int(entry.get("data_offset"))
        data_size = explorer_cache_candidate_int(entry.get("data_size"))
        entry_hash = str(entry.get("entry_hash") or "")
        identifier = str(entry.get("identifier_string") or "")
        thumbnail_cache_id = str(entry.get("thumbnail_cache_id") or "")
        decode_status = str(entry.get("decode_status") or "")
        decoded = decode_status == "decoded"
        preview = entry.get("thumbnail_preview") if isinstance(entry.get("thumbnail_preview"), Mapping) else {}
        row_hash = explorer_cache_candidate_hash(
            source_sha256,
            "thumbcache-entry",
            {
                "offset": entry.get("entry_offset"),
                "length": entry.get("entry_size"),
                "sha256": entry.get("data_sha256") or entry_hash,
            },
        )
        details: dict[str, object] = {
            **source_details(path, "windows-thumbcache-entry"),
            "source_hashes": {"sha256": source_sha256},
            "parent_artifact_type": parent_artifact_type,
            "cache_family": cache_family,
            "cache_name": path.name,
            "cache_size_class": str(cache_profile.get("size_class") or ""),
            "cache_type_name": str(cache_profile.get("cache_type_name") or ""),
            "format_version": explorer_cache_candidate_int(cache_profile.get("format_version")),
            "format_version_label": str(cache_profile.get("format_version_label") or ""),
            "entry_index": explorer_cache_candidate_int(entry.get("entry_index")),
            "entry_offset": explorer_cache_candidate_int(entry.get("entry_offset")),
            "entry_size": explorer_cache_candidate_int(entry.get("entry_size")),
            "entry_hash": entry_hash,
            "thumbnail_cache_id": thumbnail_cache_id,
            "identifier_string": identifier,
            "identifier_string_size": explorer_cache_candidate_int(entry.get("identifier_string_size")),
            "padding_size": explorer_cache_candidate_int(entry.get("padding_size")),
            "data_offset": data_offset,
            "data_size": data_size,
            "data_format": str(entry.get("data_format") or ""),
            "data_sha256": str(entry.get("data_sha256") or ""),
            "data_header_hex": str(entry.get("data_header_hex") or ""),
            "data_checksum": str(entry.get("data_checksum") or ""),
            "header_checksum": str(entry.get("header_checksum") or ""),
            "decode_status": decode_status,
            "decode_reason": str(entry.get("decode_reason") or ""),
            "decoded": decode_status == "decoded",
            # Cache entries carry no timestamp of their own; the cache file time is the only one.
            "source_file_mtime": isoformat_from_timestamp(stat_result.st_mtime),
            "timestamp": None,
            "timestamp_absent_reason": "thumbcache-entry-has-no-embedded-timestamp",
            "source_file_path_known": False,
            "source_file_path_status": "not-stored-in-thumbcache",
            "row_hash": row_hash,
            "source_locator": {
                "viewer": "embedded-media-range",
                "source_path": source_path,
                "parent_artifact_type": parent_artifact_type,
                "offset": data_offset,
                "length": data_size,
                "media_type": str(entry.get("data_format") or ""),
                "source_sha256": source_sha256,
                "row_hash": row_hash,
            },
            "correlation_keys": {
                "entry_hash": entry_hash,
                "thumbnail_cache_id": thumbnail_cache_id,
                "windows_search_edb_property": "System.ThumbnailCacheId",
                "windows_search_edb_artifact_types": ["windows-search-edb-row-candidate", "windows-search-edb-file"],
                "thumbcache_index_file": "thumbcache_idx.db",
            },
            "thumbcache_entry_review_profile": {
                "profile_version": "thumbcache-entry-review-v1",
                "decode_status": decode_status,
                "image_recovered_without_source_file": decode_status == "decoded",
                "preview_inline_only": True,
                "preview_written_to_disk": False,
                "source_path_recoverable": False,
                "reportability": "triage-thumbcache-entry",
                "next_validation": [
                    "match the entry hash against thumbcache_idx.db (IMMM) and Windows.edb System.ThumbnailCacheId",
                    *(["correlate the recovered picture with MFT/USN, LNK, JumpList and ShellBags file evidence"] if decoded else []),
                    "diff against a trusted thumbnail cache tool before report-grade conclusions",
                ],
            },
            "risk_flags": unique_preserve_order(
                [
                    "thumbcache-entry",
                    f"{cache_family}-cache-entry",
                    *(["thumbnail-image-recovered-from-cache"] if decode_status == "decoded" else []),
                    *(["thumbcache-entry-undecoded"] if decode_status != "decoded" else []),
                    *(["thumbcache-entry-damaged"] if decode_status in THUMBCACHE_DAMAGED_STATUSES else []),
                ]
            ),
            "validation_required": True,
            "validation_guidance": (
                "Thumbcache cache entries do not store the original file path: this row proves a thumbnail "
                "existed in the cache, not which file it came from. Match entry_hash / thumbnail_cache_id "
                "against thumbcache_idx.db (IMMM index) or the Windows.edb System.ThumbnailCacheId property, "
                "then corroborate with file-system and shell artifacts. The preview is an inline, bounded "
                "re-encode held in memory; no extracted image is written to disk."
                if decoded else
                "The parser did not establish a thumbnail image at this offset. Inspect the decode reason "
                "and compare the source bytes with a trusted cache parser before drawing conclusions."
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": [
                "thumbnail-cache-source-path-correlation-required",
                "thumbnail-cache-trusted-tool-diff-required",
            ],
        }
        if preview:
            details["thumbnail_preview"] = dict(preview)
        for optional_key in ("decode_error", "decoder", "width", "height", "file_extension"):
            if entry.get(optional_key) not in (None, ""):
                details[optional_key] = entry[optional_key]
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="thumbcache-entry",
            path=source_path,
            supported=decode_status not in THUMBCACHE_DAMAGED_STATUSES and decode_status != "beyond-scan-window",
            details=details,
        )


def explorer_cache_candidate_int(value: object) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def explorer_cache_candidate_hash(source_sha256: str, candidate_kind: str, candidate: Mapping[str, object]) -> str:
    payload = {
        "source_sha256": source_sha256,
        "candidate_kind": candidate_kind,
        "offset": candidate.get("offset"),
        "length": candidate.get("candidate_length") or candidate.get("length"),
        "sha256": candidate.get("sha256") or candidate.get("context_sha256"),
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def explorer_cache_signature_profile(path: Path) -> dict[str, object]:
    blob = read_prefix(path, 2 * 1024 * 1024)
    embedded_media_candidates = extract_embedded_media_candidates(blob)
    cache_entry_candidates = explorer_cache_entry_candidates(blob, embedded_media_candidates)
    signatures = {
        "cmmm_count": blob.count(b"CMMM"),
        "jpeg_count": blob.count(b"\xff\xd8\xff"),
        "png_count": blob.count(b"\x89PNG\r\n\x1a\n"),
        "bmp_count": blob.count(b"BM"),
    }
    embedded_offsets = {
        "cmmm": find_signature_offsets(blob, b"CMMM"),
        "jpeg": find_signature_offsets(blob, b"\xff\xd8\xff"),
        "png": find_signature_offsets(blob, b"\x89PNG\r\n\x1a\n"),
        "bmp": find_signature_offsets(blob, b"BM"),
    }
    return {
        "profile_version": "explorer-cache-signature-profile-v1",
        "scan_bytes": len(blob),
        "signatures": signatures,
        "embedded_offsets": embedded_offsets,
        "embedded_media_signature_count": signatures["jpeg_count"] + signatures["png_count"] + signatures["bmp_count"],
        "embedded_media_candidate_count": len(embedded_media_candidates),
        "embedded_media_candidates": embedded_media_candidates,
        "candidate_cache_entry_count": signatures["cmmm_count"],
        "cache_entry_candidate_count": len(cache_entry_candidates),
        "cache_entry_candidates": cache_entry_candidates,
        "entry_decode_status": "cmmm-entry-candidates" if cache_entry_candidates else ("bounded-embedded-media-candidates" if embedded_media_candidates else "signature-only"),
        "validation_required": True,
    }


def explorer_cache_entry_candidates(
    blob: bytes,
    embedded_media_candidates: list[dict[str, object]],
    *,
    limit: int = 25,
) -> list[dict[str, object]]:
    cmmm_offsets = find_signature_offsets(blob, b"CMMM", limit=limit)
    entries: list[dict[str, object]] = []
    for index, offset in enumerate(cmmm_offsets):
        next_offset = cmmm_offsets[index + 1] if index + 1 < len(cmmm_offsets) else min(len(blob), offset + 4096)
        end_offset = max(offset + 4, min(len(blob), next_offset))
        context_end = min(len(blob), offset + 256)
        context = blob[offset:context_end]
        nearest_media = nearest_embedded_media_candidate(offset, embedded_media_candidates)
        entries.append(
            {
                "entry_index": index,
                "signature": "CMMM",
                "offset": offset,
                "candidate_end_offset": end_offset,
                "candidate_length": end_offset - offset,
                "context_sha256": hashlib.sha256(context).hexdigest(),
                "context_preview_hex": context[:64].hex(),
                "nearest_embedded_media": nearest_media,
                "decode_status": "signature-window-candidate",
                "reportability": "triage-cache-entry-candidate",
                "validation_required": True,
            }
        )
    return entries


def nearest_embedded_media_candidate(offset: int, embedded_media_candidates: list[dict[str, object]]) -> dict[str, object] | None:
    nearest: dict[str, object] | None = None
    nearest_distance: int | None = None
    for candidate in embedded_media_candidates:
        candidate_offset = candidate.get("offset")
        if not isinstance(candidate_offset, int):
            continue
        distance = abs(candidate_offset - offset)
        if nearest_distance is None or distance < nearest_distance:
            nearest_distance = distance
            nearest = {
                "type": candidate.get("type"),
                "offset": candidate_offset,
                "length": candidate.get("length"),
                "sha256": candidate.get("sha256"),
                "distance_from_entry": distance,
            }
    return nearest


def extract_embedded_media_candidates(blob: bytes, *, limit: int = 25, max_candidate_bytes: int = 10 * 1024 * 1024) -> list[dict[str, object]]:
    candidates: list[dict[str, object]] = []
    for media_type, start, end in iter_embedded_media_ranges(blob):
        if len(candidates) >= limit:
            break
        length = end - start
        if length <= 0 or length > max_candidate_bytes:
            continue
        sample = blob[start:end]
        candidates.append(
            {
                "type": media_type,
                "offset": start,
                "end_offset": end,
                "length": length,
                "sha256": hashlib.sha256(sample).hexdigest(),
                "header_hex": sample[:16].hex(),
                "footer_hex": sample[-16:].hex() if len(sample) >= 16 else sample.hex(),
                "extraction_status": "bounded-candidate",
                "reportability": "triage-preview-candidate",
                "validation_required": True,
            }
        )
    return candidates


def iter_embedded_media_ranges(blob: bytes) -> Iterable[tuple[str, int, int]]:
    for offset in find_signature_offsets(blob, b"\xff\xd8\xff", limit=100):
        end_marker = blob.find(b"\xff\xd9", offset + 3)
        if end_marker > offset:
            yield ("jpeg", offset, end_marker + 2)
    for offset in find_signature_offsets(blob, b"\x89PNG\r\n\x1a\n", limit=100):
        iend = blob.find(b"IEND", offset + 8)
        if iend > offset and iend + 8 <= len(blob):
            yield ("png", offset, iend + 8)
    for offset in find_signature_offsets(blob, b"BM", limit=100):
        if offset + 6 > len(blob):
            continue
        size = int.from_bytes(blob[offset + 2 : offset + 6], "little", signed=False)
        if size >= 14 and offset + size <= len(blob):
            yield ("bmp", offset, offset + size)


def find_signature_offsets(blob: bytes, signature: bytes, *, limit: int = 25) -> list[int]:
    offsets: list[int] = []
    start = 0
    while len(offsets) < limit:
        offset = blob.find(signature, start)
        if offset < 0:
            break
        offsets.append(offset)
        start = offset + max(1, len(signature))
    return offsets
