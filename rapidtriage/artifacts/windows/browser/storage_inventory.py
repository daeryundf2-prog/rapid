"""Browser storage inventory, source context and storage manifests."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..._walk import iter_evidence_paths
from ..common import isoformat_from_timestamp, open_sqlite_snapshot
from .constants import (
    BROWSER_COMMERCIAL_BLOCKERS,
    BROWSER_NATIVE_CAPABILITIES,
    BROWSER_PRIVACY_WARNING,
    BROWSER_REPORT_GRADE_BLOCKERS,
    BROWSER_STORAGE_LOCATIONS,
    FUNCTIONAL_SOURCE_BATCH_ID,
    MAX_BROWSER_INVENTORY_FILES,
    MAX_BROWSER_INVENTORY_HASH_BYTES,
    MAX_BROWSER_INVENTORY_SAMPLE_FILES,
    MAX_BROWSER_STORAGE_CONTEXT_BYTES,
    MAX_BROWSER_STORAGE_CONTEXT_FILES,
    PARSER_VERSION,
    QC_PREP_BROWSER_CACHE_CONTRACT,
    QC_PREP_BROWSER_CACHE_ITEM,
    QC_PREP_BROWSER_SESSION_CONTRACT,
    QC_PREP_BROWSER_SESSION_ITEM,
)
from .values import (
    count_field,
    file_hashes,
    relative_profile_path,
    stable_browser_sha256,
)


def build_browser_storage_citation_manifest(
    *,
    browser: str,
    profile: str,
    user: str,
    profile_dir: Path,
    storage_inventory: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    context_profiles = [
        row.get("source_context_profile")
        for row in storage_inventory
        if isinstance(row.get("source_context_profile"), Mapping)
    ]
    citations = [
        browser_storage_row_citation(
            browser=browser,
            profile=profile,
            user=user,
            profile_dir=profile_dir,
            row=row,
            source_index=index,
        )
        for index, row in enumerate(storage_inventory[:MAX_BROWSER_INVENTORY_FILES])
    ]
    manifest: dict[str, object] = {
        "manifest_version": "browser-storage-citation-manifest-v1",
        "item_number": 47,
        "batch_id": FUNCTIONAL_SOURCE_BATCH_ID,
        "gap_id": "#47",
        "commercial_gap_ids": ["#19", "#42", "#47"],
        "browser": browser,
        "profile": profile,
        "user": user,
        "profile_dir": str(profile_dir.resolve()),
        "inventory_count": len(storage_inventory),
        "citation_row_count": len(citations),
        "sensitive_citation_count": sum(1 for row in citations if row.get("sensitive")),
        "sample_file_hash_count": sum(
            len(row.get("sample_file_hashes") or []) for row in citations if isinstance(row.get("sample_file_hashes"), list)
        ),
        "source_context_profile_count": len(context_profiles),
        "source_context_profile_hash_count": sum(1 for row in citations if row.get("source_context_profile_hash")),
        "extension_manifest_candidate_count": sum(
            len(profile.get("extension_manifest_candidates") or []) for profile in context_profiles
        ),
        "cache_signature_candidate_count": sum(
            len(profile.get("cache_signature_candidates") or []) for profile in context_profiles
        ),
        "sqlite_schema_inventory_count": sum(
            len(profile.get("sqlite_schema_inventories") or []) for profile in context_profiles
        ),
        "session_structure_candidate_count": sum(
            len(profile.get("session_structure_candidates") or []) for profile in context_profiles
        ),
        "storage_type_counts": count_field(storage_inventory, "storage_type"),
        "citations": citations,
        "large_data_controls": {
            "max_browser_inventory_files": MAX_BROWSER_INVENTORY_FILES,
            "max_browser_storage_context_files_per_store": MAX_BROWSER_STORAGE_CONTEXT_FILES,
            "max_browser_storage_context_bytes_per_file": MAX_BROWSER_STORAGE_CONTEXT_BYTES,
            "inventory_bounded": len(storage_inventory) > len(citations),
            "source_context_profiles_bounded": any(bool(profile.get("context_entries_bounded")) for profile in context_profiles),
            "secret_values_redacted_by_default": True,
            "raw_store_open_requires_authority": True,
        },
        "review_workflow": {
            "default_view": "storage-grouped-by-type-with-source-context",
            "source_viewer": "file-or-sqlite-as-applicable",
            "metadata_collapsed_by_default": True,
            "recommended_grouping": ["storage_type", "sensitive", "storage_name"],
            "required_before_report": [
                "verify raw store scope and legal authority before opening sensitive stores",
                "do not report password/cookie/session values from inventory rows",
                "attach trusted browser storage diff for cache/session/extension/cookie semantic claims",
            ],
        },
        "validation_status": "inventory-implemented-validation-required",
    }
    manifest["manifest_sha256"] = stable_browser_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_browser_storage_depth_manifest(
    *,
    browser: str,
    profile: str,
    user: str,
    profile_dir: Path,
    storage_inventory: Sequence[Mapping[str, object]],
    storage_review_profile: Mapping[str, object],
    storage_citation_manifest: Mapping[str, object],
) -> dict[str, object]:
    storage_type_counts = count_field(storage_inventory, "storage_type")
    storage_name_counts = count_field(storage_inventory, "storage_name")
    storage_type_map = {str(row.get("value") or ""): int(row.get("count") or 0) for row in storage_type_counts}
    manifest: dict[str, object] = {
        "manifest_version": "browser-storage-depth-manifest-v1",
        "parser_version": PARSER_VERSION,
        "commercial_batch_id": "commercial-uplift-016-020",
        "item_number": 19,
        "gap_id": "#19",
        "qc_prep_item_numbers": [QC_PREP_BROWSER_CACHE_ITEM, QC_PREP_BROWSER_SESSION_ITEM],
        "qc_prep_contracts": [
            dict(QC_PREP_BROWSER_CACHE_CONTRACT),
            dict(QC_PREP_BROWSER_SESSION_CONTRACT),
        ],
        "browser": browser,
        "profile": profile,
        "user": user,
        "profile_dir": str(profile_dir.resolve()),
        "storage_scope": {
            "inventory_count": len(storage_inventory),
            "storage_type_counts": storage_type_counts,
            "storage_name_counts": storage_name_counts,
            "cache_present": bool(storage_type_map.get("cache")),
            "session_present": bool(storage_type_map.get("session")),
            "extension_present": bool(storage_type_map.get("extension")),
            "sync_present": bool(storage_type_map.get("sync")),
            "cookie_present": bool(storage_type_map.get("cookie")),
            "credential_present": bool(storage_type_map.get("credential")),
            "local_storage_or_indexeddb_present": bool(storage_type_map.get("storage")),
            "sensitive_inventory_count": sum(1 for row in storage_inventory if row.get("sensitive")),
            "total_bytes": int(storage_review_profile.get("total_bytes") or 0),
            "truncated_inventory_count": int(storage_review_profile.get("truncated_inventory_count") or 0),
        },
        "native_depth": {
            "browser_storage_inventory": bool(BROWSER_NATIVE_CAPABILITIES["browser_storage_inventory"]),
            "full_cache_entry_decode": bool(BROWSER_NATIVE_CAPABILITIES["full_cache_entry_decode"]),
            "extension_schema_specific_decode": bool(BROWSER_NATIVE_CAPABILITIES["extension_schema_specific_decode"]),
            "sync_engine_state_decode": bool(BROWSER_NATIVE_CAPABILITIES["sync_engine_state_decode"]),
            "cross_browser_deleted_session_recovery": bool(BROWSER_NATIVE_CAPABILITIES["cross_browser_deleted_session_recovery"]),
            "cookie_value_decryption": bool(BROWSER_NATIVE_CAPABILITIES["cookie_value_decryption"]),
            "password_cookie_session_secret_extraction": bool(
                BROWSER_NATIVE_CAPABILITIES["password_cookie_session_secret_extraction"]
            ),
            "legal_scope_gate": bool(BROWSER_NATIVE_CAPABILITIES["legal_scope_gate"]),
        },
        "review_controls": {
            "review_priority": str(storage_review_profile.get("review_priority") or ""),
            "recommended_view": str(storage_review_profile.get("recommended_view") or ""),
            "secret_values_redacted_by_default": True,
            "raw_values_extracted": False,
            "metadata_collapsed_by_default": True,
            "sample_hash_file_count": int(storage_review_profile.get("sample_hash_file_count") or 0),
            "source_context_profile_count": int(storage_review_profile.get("source_context_profile_count") or 0),
            "extension_manifest_candidate_count": int(storage_review_profile.get("extension_manifest_candidate_count") or 0),
            "cache_signature_candidate_count": int(storage_review_profile.get("cache_signature_candidate_count") or 0),
            "sqlite_schema_inventory_count": int(storage_review_profile.get("sqlite_schema_inventory_count") or 0),
            "session_structure_candidate_count": int(storage_review_profile.get("session_structure_candidate_count") or 0),
        },
        "citation_refs": [
            {
                "kind": "browser-profile-directory",
                "profile_dir": str(profile_dir.resolve()),
                "browser": browser,
                "profile": profile,
            },
            {
                "kind": "browser-storage-citation-manifest",
                "manifest_sha256": str(storage_citation_manifest.get("manifest_sha256") or ""),
                "citation_row_count": int(storage_citation_manifest.get("citation_row_count") or 0),
                "sample_file_hash_count": int(storage_citation_manifest.get("sample_file_hash_count") or 0),
                "source_context_profile_hash_count": int(
                    storage_citation_manifest.get("source_context_profile_hash_count") or 0
                ),
                "extension_manifest_candidate_count": int(
                    storage_citation_manifest.get("extension_manifest_candidate_count") or 0
                ),
                "cache_signature_candidate_count": int(
                    storage_citation_manifest.get("cache_signature_candidate_count") or 0
                ),
                "sqlite_schema_inventory_count": int(storage_citation_manifest.get("sqlite_schema_inventory_count") or 0),
                "session_structure_candidate_count": int(
                    storage_citation_manifest.get("session_structure_candidate_count") or 0
                ),
            },
            {
                "kind": "browser-storage-type-inventory",
                "storage_type_counts": storage_type_counts,
                "storage_name_counts": storage_name_counts,
            },
        ],
        "reportability": {
            "allowed_use": "browser-storage-inventory-triage-pivot",
            "decision": "do-not-report-browser-cache-session-extension-sync-as-fully-decoded",
            "commercial_grade_ready": False,
            "secret_values_redacted_by_default": True,
            "blockers": list(BROWSER_REPORT_GRADE_BLOCKERS),
        },
        "required_before_commercial_grade": [
            "decode Chrome/Edge/Firefox cache entries and session restore schemas for target browser versions",
            "decode extension-specific state only with extension ID/name provenance and schema validation",
            "decode sync engine state with account/scope handling and legal review",
            "validate deleted/session recovery and cache semantics against known-answer profiles",
            "attach Hindsight/BrowserHistoryView/Velociraptor or browser-native trusted diff for critical rows",
        ],
    }
    manifest["manifest_sha256"] = stable_browser_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def browser_storage_row_citation(
    *,
    browser: str,
    profile: str,
    user: str,
    profile_dir: Path,
    row: Mapping[str, object],
    source_index: int,
) -> dict[str, object]:
    source_path = str(row.get("source_path") or "")
    source_context = row.get("source_context_profile") if isinstance(row.get("source_context_profile"), Mapping) else {}
    source_context_summary = {
        "profile_version": str(source_context.get("profile_version") or ""),
        "profile_sha256": str(row.get("source_context_profile_hash") or source_context.get("profile_sha256") or ""),
        "context_file_count": int(source_context.get("context_file_count") or 0),
        "context_entry_count": int(source_context.get("context_entry_count") or 0),
        "context_entries_bounded": bool(source_context.get("context_entries_bounded")),
        "extension_manifest_candidate_count": len(source_context.get("extension_manifest_candidates") or []),
        "cache_signature_candidate_count": len(source_context.get("cache_signature_candidates") or []),
        "sqlite_schema_inventory_count": len(source_context.get("sqlite_schema_inventories") or []),
        "session_structure_candidate_count": len(source_context.get("session_structure_candidates") or []),
    }
    sample_file_hashes = []
    for sample in row.get("sample_files") or []:
        if not isinstance(sample, Mapping):
            continue
        hashes = sample.get("hashes") if isinstance(sample.get("hashes"), Mapping) else {}
        if hashes.get("sha256"):
            sample_file_hashes.append(
                {
                    "relative_path": str(sample.get("relative_path") or ""),
                    "sha256": str(hashes.get("sha256") or ""),
                    "hash_scope": str(hashes.get("hash_scope") or ""),
                }
            )
    citation_payload = {
        "browser": browser,
        "profile": profile,
        "user": user,
        "source_index": source_index,
        "storage_type": str(row.get("storage_type") or ""),
        "storage_name": str(row.get("storage_name") or ""),
        "relative_path": str(row.get("relative_path") or ""),
        "source_path": source_path,
        "file_count": int(row.get("file_count") or 0),
        "total_bytes": int(row.get("total_bytes") or 0),
        "sensitive": bool(row.get("sensitive")),
        "inventory_truncated": bool(row.get("inventory_truncated")),
        "sample_file_hashes": sample_file_hashes,
        "source_context_profile_hash": source_context_summary["profile_sha256"],
        "source_context_summary": source_context_summary,
    }
    return {
        **citation_payload,
        "row_hash": stable_browser_sha256(citation_payload),
        "source_viewer_locator": {
            "viewer": "file" if not bool(row.get("is_file")) else "sqlite-or-file",
            "profile_dir": str(profile_dir.resolve()),
            "relative_path": str(row.get("relative_path") or ""),
            "source_path": source_path,
            "open_requires_authority": bool(row.get("sensitive")),
            "source_context_profile_hash": source_context_summary["profile_sha256"],
        },
        "raw_values_extracted": False,
        "validation_status": "storage-inventory-citation-candidate",
    }


def browser_storage_review_profile(storage_inventory: Sequence[Mapping[str, object]]) -> dict[str, object]:
    sensitive_count = sum(1 for row in storage_inventory if row.get("sensitive"))
    total_bytes = sum(int(row.get("total_bytes") or 0) for row in storage_inventory)
    truncated_count = sum(1 for row in storage_inventory if row.get("inventory_truncated"))
    context_profiles = [
        row.get("source_context_profile")
        for row in storage_inventory
        if isinstance(row.get("source_context_profile"), Mapping)
    ]
    extension_manifest_count = sum(
        len(profile.get("extension_manifest_candidates") or []) for profile in context_profiles
    )
    cache_signature_count = sum(len(profile.get("cache_signature_candidates") or []) for profile in context_profiles)
    sqlite_schema_inventory_count = sum(
        len(profile.get("sqlite_schema_inventories") or []) for profile in context_profiles
    )
    session_structure_count = sum(
        len(profile.get("session_structure_candidates") or []) for profile in context_profiles
    )
    priority = "normal"
    if sensitive_count:
        priority = "legal-scope-review"
    if truncated_count or total_bytes > MAX_BROWSER_INVENTORY_HASH_BYTES:
        priority = "large-profile-review"
    return {
        "profile_version": "browser-storage-review-profile-v1",
        "inventory_count": len(storage_inventory),
        "sensitive_inventory_count": sensitive_count,
        "storage_type_counts": count_field(storage_inventory, "storage_type"),
        "total_bytes": total_bytes,
        "sample_hash_file_count": sum(
            len(row.get("sample_files") or []) for row in storage_inventory if isinstance(row.get("sample_files"), list)
        ),
        "source_context_profile_count": len(context_profiles),
        "extension_manifest_candidate_count": extension_manifest_count,
        "cache_signature_candidate_count": cache_signature_count,
        "sqlite_schema_inventory_count": sqlite_schema_inventory_count,
        "session_structure_candidate_count": session_structure_count,
        "truncated_inventory_count": truncated_count,
        "review_priority": priority,
        "recommended_view": "group-by-storage-type-then-review-source-context",
        "secret_values_redacted_by_default": True,
    }


def inventory_browser_storage_artifacts(profile_dir: Path) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    seen: set[Path] = set()
    for storage_type, storage_name, relative_parts, artifact_hint, sensitive in BROWSER_STORAGE_LOCATIONS:
        source = profile_dir.joinpath(*relative_parts)
        if source in seen or not source.exists():
            continue
        seen.add(source)
        row = inventory_browser_storage_path(
            profile_dir=profile_dir,
            source=source,
            storage_type=storage_type,
            storage_name=storage_name,
            artifact_hint=artifact_hint,
            sensitive=sensitive,
        )
        if row:
            rows.append(row)
    return rows


def inventory_browser_storage_path(
    *,
    profile_dir: Path,
    source: Path,
    storage_type: str,
    storage_name: str,
    artifact_hint: str,
    sensitive: bool,
) -> dict[str, object]:
    file_count = 0
    total_bytes = 0
    sample_files: list[dict[str, object]] = []
    truncated = False
    candidates = [source] if source.is_file() else sorted(iter_evidence_paths(source, "*"), key=lambda item: str(item).lower())
    for candidate in candidates:
        if not candidate.is_file():
            continue
        if file_count >= MAX_BROWSER_INVENTORY_FILES:
            truncated = True
            break
        try:
            stat = candidate.stat()
        except OSError:
            continue
        file_count += 1
        total_bytes += int(stat.st_size)
        if len(sample_files) >= MAX_BROWSER_INVENTORY_SAMPLE_FILES:
            continue
        sample_files.append(
            {
                "relative_path": relative_profile_path(profile_dir, candidate),
                "size": int(stat.st_size),
                "modified_at": isoformat_from_timestamp(stat.st_mtime),
                "hashes": safe_sample_hashes(candidate, int(stat.st_size)),
            }
        )
    if source.is_file() and file_count == 0:
        try:
            stat = source.stat()
        except OSError:
            return {}
        file_count = 1
        total_bytes = int(stat.st_size)
    context_profile = browser_storage_source_context_profile(
        profile_dir=profile_dir,
        source=source,
        storage_type=storage_type,
        storage_name=storage_name,
        sensitive=sensitive,
    )
    return {
        "storage_type": storage_type,
        "storage_name": storage_name,
        "artifact_hint": artifact_hint,
        "relative_path": relative_profile_path(profile_dir, source),
        "source_path": str(source.resolve()),
        "exists": True,
        "is_file": source.is_file(),
        "file_count": file_count,
        "total_bytes": total_bytes,
        "sample_files": sample_files,
        "source_context_profile": context_profile,
        "source_context_profile_hash": context_profile["profile_sha256"],
        "inventory_truncated": truncated,
        "sensitive": sensitive,
        "raw_values_extracted": False,
        "privacy_legal_warning": BROWSER_PRIVACY_WARNING if sensitive else "",
        "validation_status": "inventory-candidate",
        "commercial_grade_ready": False,
        "commercial_grade_blockers": BROWSER_COMMERCIAL_BLOCKERS,
    }


def browser_storage_source_context_profile(
    *,
    profile_dir: Path,
    source: Path,
    storage_type: str,
    storage_name: str,
    sensitive: bool,
) -> dict[str, object]:
    files = (
        [source]
        if source.is_file()
        else [
            item
            for item in sorted(iter_evidence_paths(source, "*"), key=lambda path: str(path).lower())
            if item.is_file()
        ]
    )
    entries: list[dict[str, object]] = []
    extension_manifests: list[dict[str, object]] = []
    cache_signatures: list[dict[str, object]] = []
    sqlite_inventories: list[dict[str, object]] = []
    session_structures: list[dict[str, object]] = []
    for file_path in files[:MAX_BROWSER_STORAGE_CONTEXT_FILES]:
        entry = browser_storage_source_entry(profile_dir, file_path, storage_type=storage_type)
        entries.append(entry)
        if entry.get("extension_manifest"):
            extension_manifests.append(dict(entry["extension_manifest"]))
        if entry.get("cache_signature"):
            cache_signatures.append(dict(entry["cache_signature"]))
        if entry.get("sqlite_schema"):
            sqlite_inventories.append(dict(entry["sqlite_schema"]))
        if entry.get("structured_preview"):
            session_structures.append(dict(entry["structured_preview"]))
    profile: dict[str, object] = {
        "profile_version": "browser-storage-source-context-profile-v1",
        "parser_version": PARSER_VERSION,
        "storage_type": storage_type,
        "storage_name": storage_name,
        "relative_path": relative_profile_path(profile_dir, source),
        "source_path": str(source.resolve()),
        "is_file": source.is_file(),
        "sensitive": sensitive,
        "raw_values_extracted": False,
        "context_file_count": len(files),
        "context_entries_bounded": len(files) > len(entries),
        "context_entry_count": len(entries),
        "entries": entries,
        "extension_manifest_candidates": extension_manifests[:10],
        "cache_signature_candidates": cache_signatures[:10],
        "sqlite_schema_inventories": sqlite_inventories[:10],
        "session_structure_candidates": session_structures[:10],
        "viewer_guidance": {
            "default_view": "metadata-first-storage-context",
            "open_raw_store_requires_authority": sensitive,
            "collapse_raw_values_by_default": True,
            "recommended_tabs": ["source locator", "sample hashes", "schema/signature hints", "legal warning"],
        },
        "reportability": {
            "allowed_use": "browser-storage-source-context-triage",
            "commercial_grade_ready": False,
            "warning": (
                "Source context identifies candidate store structure only; validate browser version, schema, "
                "deleted state, and trusted parser diffs before reporting cache/session/extension/sync conclusions."
            ),
            "blockers": list(BROWSER_REPORT_GRADE_BLOCKERS),
        },
    }
    hash_payload = json.loads(json.dumps(profile, ensure_ascii=False, default=str))
    hash_payload["source_path"] = ""
    for entry in hash_payload["entries"]:
        if isinstance(entry, dict):
            entry["source_path"] = ""
    profile["profile_sha256"] = stable_browser_sha256(hash_payload)
    return profile


def browser_storage_source_entry(
    profile_dir: Path,
    file_path: Path,
    *,
    storage_type: str,
) -> dict[str, object]:
    try:
        stat = file_path.stat()
    except OSError:
        stat = None
    header = read_browser_prefix(file_path, min(MAX_BROWSER_STORAGE_CONTEXT_BYTES, 4096))
    entry: dict[str, object] = {
        "relative_path": relative_profile_path(profile_dir, file_path),
        "source_path": str(file_path.resolve()),
        "size": int(stat.st_size) if stat else 0,
        "modified_at": isoformat_from_timestamp(stat.st_mtime) if stat else "",
        "file_kind": browser_storage_file_kind(file_path, header),
        "signature_flags": browser_storage_signature_flags(file_path, header),
        "source_viewer_locator": {
            "viewer": browser_storage_viewer_for_file(file_path, header),
            "relative_path": relative_profile_path(profile_dir, file_path),
            "open_requires_authority": storage_type in {"cookie", "credential", "session", "storage", "sync"},
        },
    }
    extension_manifest = browser_extension_manifest_context(file_path)
    if extension_manifest:
        entry["extension_manifest"] = extension_manifest
    cache_signature = browser_cache_signature_context(file_path, header)
    if cache_signature:
        entry["cache_signature"] = cache_signature
    sqlite_schema = browser_sqlite_schema_context(file_path, header)
    if sqlite_schema:
        entry["sqlite_schema"] = sqlite_schema
    structured_preview = browser_structured_preview_context(file_path, header)
    if structured_preview:
        entry["structured_preview"] = structured_preview
    entry["entry_hash"] = stable_browser_sha256(
        {key: value for key, value in entry.items() if key != "source_path"}
    )
    return entry


def read_browser_prefix(path: Path, limit: int) -> bytes:
    try:
        with path.open("rb") as handle:
            return handle.read(limit)
    except OSError:
        return b""


def browser_storage_file_kind(path: Path, header: bytes) -> str:
    lowered_name = path.name.lower()
    suffix = path.suffix.lower()
    if header.startswith(b"SQLite format 3\x00"):
        return "sqlite"
    if lowered_name == "manifest.json":
        return "extension-manifest-json"
    if suffix in {".json", ".log", ".ldb"} and b"{" in header[:256]:
        return "structured-text-or-leveldb-fragment"
    if b"HTTP/" in header[:512] or b"content-type:" in header[:1024].lower():
        return "cache-http-fragment"
    if suffix in {".plist", ".binarycookies"}:
        return suffix.removeprefix(".")
    return suffix.removeprefix(".") or "browser-store-file"


def browser_storage_signature_flags(path: Path, header: bytes) -> list[str]:
    flags: list[str] = []
    lowered = header[:4096].lower()
    if header.startswith(b"SQLite format 3\x00"):
        flags.append("sqlite-header")
    if b"http/" in lowered:
        flags.append("http-cache-header")
    if b"content-type:" in lowered:
        flags.append("content-type-header")
    if b"https://" in lowered or b"http://" in lowered:
        flags.append("url-string-present")
    if path.name.lower() == "manifest.json":
        flags.append("extension-manifest-name")
    if b"session" in lowered:
        flags.append("session-token-term")
    return flags


def browser_storage_viewer_for_file(path: Path, header: bytes) -> str:
    if header.startswith(b"SQLite format 3\x00"):
        return "sqlite-schema-first"
    if path.name.lower() == "manifest.json":
        return "json-extension-manifest"
    if path.suffix.lower() in {".json", ".log", ".ldb"}:
        return "bounded-text-fragment"
    if path.suffix.lower() == ".plist":
        return "plist-metadata"
    return "file-metadata-and-hex-preview"


def browser_extension_manifest_context(path: Path) -> dict[str, object]:
    if path.name.lower() != "manifest.json":
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8", errors="replace")[:MAX_BROWSER_STORAGE_CONTEXT_BYTES])
    except (OSError, json.JSONDecodeError):
        return {}
    permissions = payload.get("permissions")
    host_permissions = payload.get("host_permissions")
    return {
        "relative_manifest_path": path.name,
        "extension_id_hint": path.parent.parent.name if path.parent.parent != path.parent else "",
        "name": str(payload.get("name") or ""),
        "version": str(payload.get("version") or ""),
        "manifest_version": payload.get("manifest_version"),
        "permission_count": len(permissions) if isinstance(permissions, list) else 0,
        "host_permission_count": len(host_permissions) if isinstance(host_permissions, list) else 0,
        "permissions_sample": [str(item) for item in permissions[:10]] if isinstance(permissions, list) else [],
        "validation_status": "extension-manifest-candidate",
    }


def browser_cache_signature_context(path: Path, header: bytes) -> dict[str, object]:
    lowered = header[:4096].lower()
    if (
        b"http/" not in lowered
        and b"content-type:" not in lowered
        and b"https://" not in lowered
        and b"http://" not in lowered
    ):
        return {}
    text = header[:4096].decode("utf-8", errors="replace")
    content_type = ""
    for line in text.splitlines():
        if line.lower().startswith("content-type:"):
            content_type = line.split(":", 1)[1].strip()[:120]
            break
    urls = re.findall(r"https?://[^\s\x00\"'<>]{4,200}", text, flags=re.IGNORECASE)
    return {
        "relative_path": path.name,
        "has_http_header": "HTTP/" in text.upper(),
        "content_type": content_type,
        "url_candidate_count": len(urls),
        "url_candidates": urls[:5],
        "validation_status": "cache-signature-candidate",
    }


def browser_sqlite_schema_context(path: Path, header: bytes) -> dict[str, object]:
    if not header.startswith(b"SQLite format 3\x00"):
        return {}
    try:
        with open_sqlite_snapshot(path) as connection:
            table_rows = connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name LIMIT 25"
            ).fetchall()
            tables = [str(row[0]) for row in table_rows]
    except (sqlite3.DatabaseError, OSError):
        return {
            "relative_path": path.name,
            "sqlite_header_present": True,
            "opened_readonly": False,
            "tables": [],
            "validation_status": "sqlite-header-only",
        }
    return {
        "relative_path": path.name,
        "sqlite_header_present": True,
        "opened_readonly": True,
        "table_count": len(tables),
        "tables": tables,
        "validation_status": "sqlite-schema-inventory",
    }


def browser_structured_preview_context(path: Path, header: bytes) -> dict[str, object]:
    suffix = path.suffix.lower()
    lowered = path.name.lower()
    if lowered == "manifest.json" or suffix not in {".json", ".log", ".ldb", ".plist"}:
        return {}
    text = header[:MAX_BROWSER_STORAGE_CONTEXT_BYTES].decode("utf-8", errors="replace")
    if "{" not in text and suffix != ".plist":
        return {}
    keys = sorted(set(re.findall(r'"([A-Za-z0-9_.:-]{2,64})"\s*:', text)))[:20]
    return {
        "relative_path": path.name,
        "format_hint": "plist" if suffix == ".plist" else "json-or-leveldb-fragment",
        "key_sample": keys,
        "preview_sha256": hashlib.sha256(text[:512].encode("utf-8", errors="replace")).hexdigest(),
        "raw_preview_redacted": True,
        "validation_status": "structured-fragment-candidate",
    }


def safe_sample_hashes(path: Path, size: int) -> dict[str, object]:
    if size > MAX_BROWSER_INVENTORY_HASH_BYTES:
        return {
            "sha256": None,
            "hash_scope": "not-hashed-large-file",
            "reason": f"file exceeds {MAX_BROWSER_INVENTORY_HASH_BYTES} byte bounded inventory limit",
        }
    try:
        return {**file_hashes(path), "hash_scope": "full-file"}
    except OSError:
        return {"sha256": None, "hash_scope": "unreadable"}
