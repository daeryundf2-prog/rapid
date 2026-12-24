"""AI service export file and archive records."""

from __future__ import annotations

import hashlib
import zipfile
from collections.abc import Iterable, Mapping
from pathlib import Path

from ....core.doc_text.inflate import ZIP_MEMBER_ERRORS
from ....core.models import ArtifactRecord
from ....core.zip_names import ZIP_DIRECTORY_ERRORS, zip_datetime_iso
from ..._coverage import (
    failed_source_record,
    truncated_source_record,
    unreadable_path_record,
)
from ..._shared import (
    changed_source_record,
    hashed_source_or_refusal,
    stable_json_sha256,
)
from ..._walk import evidence_relative_path, sorted_evidence_files
from ..common import isoformat_from_timestamp
from .ai_export_rows import extract_ai_export_rows, parse_ai_export_payloads
from .ai_storage import decode_storage_blob, deduplicate_conversation_rows
from .ai_transcript import (
    ai_transcript_evidence,
    build_ai_transcript_schema_validation_manifest,
    count_direction,
)
from .ai_transcript_review import (
    ai_transcript_analyst_review_profile,
    ai_transcript_commercial_uplift_evidence,
    ai_transcript_core_accuracy_gates,
)
from .constants import (
    AI_EXPORT_ENTRY_SUFFIXES,
    AI_EXPORT_PATH_TERMS,
    AI_EXPORT_SUFFIXES,
    BROWSER_PRIVACY_WARNING,
    MAX_AI_CONVERSATION_ROWS,
    MAX_AI_EXPORT_ARCHIVE_ENTRIES,
    MAX_AI_EXPORT_ARCHIVE_ENTRY_BYTES,
    MAX_AI_EXPORT_FILE_BYTES,
    MAX_AI_EXPORT_FILES,
    PARSER_VERSION,
    PROVIDER_NAME,
)
from .urls import detect_ai_service, infer_ai_service_from_path
from .values import count_field, safe_browser_file_hashes, windows_browser_user_profile


def collect_ai_service_export_artifacts(
    root: Path,
    *,
    provider: str | None = None,
    parser_version: str | None = None,
) -> Iterable[ArtifactRecord]:
    provider = provider or PROVIDER_NAME
    parser_version = parser_version or PARSER_VERSION
    candidates = [
        path
        for path in sorted_evidence_files(root)
        if path.suffix.lower() in AI_EXPORT_SUFFIXES and is_ai_export_candidate_name(evidence_relative_path(path, root))
    ]
    if len(candidates) > MAX_AI_EXPORT_FILES:
        yield truncated_source_record(
            provider,
            root,
            f"AI 서비스 내보내기 후보 파일 {len(candidates):,}개 중 상한인 {MAX_AI_EXPORT_FILES:,}개까지만 읽었습니다. "
            "폴더를 나누어 다시 분석하세요.",
            rows_read=MAX_AI_EXPORT_FILES,
            rows_total=len(candidates),
            limit_kind="ai-export-files",
        )
    for path in candidates[:MAX_AI_EXPORT_FILES]:
        if path.suffix.lower() == ".zip":
            yield from collect_ai_service_export_archive_artifacts(
                path, root=root, provider=provider, parser_version=parser_version
            )
            continue
        record = build_ai_service_export_artifact(path, root=root, provider=provider, parser_version=parser_version)
        if record:
            yield record


def collect_ai_service_export_archive_artifacts(
    archive_path: Path,
    *,
    root: Path,
    provider: str = PROVIDER_NAME,
    parser_version: str = PARSER_VERSION,
) -> Iterable[ArtifactRecord]:
    try:
        archive_stat = archive_path.stat()
    except OSError as exc:
        yield unreadable_path_record(provider, archive_path, exc)
        return
    if archive_stat.st_size <= 0:
        return
    if archive_stat.st_size > MAX_AI_EXPORT_FILE_BYTES:
        yield oversized_ai_export_record(provider, archive_path, archive_stat.st_size)
        return
    source = hashed_source_or_refusal(provider, archive_path)
    if isinstance(source, ArtifactRecord):
        yield source
        return
    relative_archive = evidence_relative_path(archive_path, root)
    try:
        with source.open() as stream, zipfile.ZipFile(stream) as archive:
            candidates = [
                info
                for info in sorted(archive.infolist(), key=lambda item: item.filename.lower())
                if not info.is_dir()
                and Path(info.filename).suffix.lower() in AI_EXPORT_ENTRY_SUFFIXES
                and is_ai_export_candidate_name(f"{relative_archive}::{info.filename}")
            ]
            entries = [info for info in candidates if info.file_size <= MAX_AI_EXPORT_ARCHIVE_ENTRY_BYTES]
            entries = entries[:MAX_AI_EXPORT_ARCHIVE_ENTRIES]
            if len(entries) < len(candidates):
                yield truncated_source_record(
                    provider,
                    archive_path,
                    f"압축 파일 안의 AI 서비스 내보내기 후보 {len(candidates):,}개 중 {len(entries):,}개만 읽었습니다"
                    f"(항목 {MAX_AI_EXPORT_ARCHIVE_ENTRIES:,}개, 항목당 {MAX_AI_EXPORT_ARCHIVE_ENTRY_BYTES:,}바이트까지). "
                    "압축을 푼 폴더를 입력으로 다시 분석하세요.",
                    rows_read=len(entries),
                    rows_total=len(candidates),
                    limit_kind="ai-export-archive-entries",
                    source_hashes=source.hashes,
                )
            for archive_index, info in enumerate(entries):
                try:
                    data = archive.read(info)
                except ZIP_MEMBER_ERRORS as exc:
                    yield unread_ai_archive_record(provider, archive_path, exc, source.hashes, info.filename)
                    continue
                entry_modified_at = zip_datetime_iso(info)
                record = build_ai_service_export_artifact_from_bytes(
                    archive_path,
                    data,
                    root=root,
                    provider=provider,
                    parser_version=parser_version,
                    source_suffix=Path(info.filename).suffix.lower(),
                    source_size=int(info.file_size),
                    modified_at=entry_modified_at or isoformat_from_timestamp(archive_stat.st_mtime),
                    archive_context={
                        "archive_entry_name": info.filename,
                        "archive_entry_index": archive_index,
                        "archive_entry_crc32": f"{info.CRC:08x}",
                        "archive_entry_size": int(info.file_size),
                        "archive_entry_modified_at": entry_modified_at,
                        "archive_entry_modified_at_timezone": "local-unknown" if entry_modified_at else "",
                    },
                    source_hashes=source.hashes,
                )
                if record:
                    yield record
    except (OSError, *ZIP_DIRECTORY_ERRORS):
        # WHY: the archive inventory (generic-documents) already has the evidence row of a ZIP that does not open.
        return


def oversized_ai_export_record(provider: str, path: Path, size: int) -> ArtifactRecord:
    return truncated_source_record(
        provider,
        path,
        f"파일 크기 {size:,}바이트가 AI 서비스 내보내기 파일의 상한 {MAX_AI_EXPORT_FILE_BYTES:,}바이트를 넘어 읽지 않았습니다. "
        "파일을 나누어 다시 분석하세요.",
        rows_read=0,
        limit_kind="ai-export-bytes",
        source_size=size,
        file_byte_limit=MAX_AI_EXPORT_FILE_BYTES,
    )


def unread_ai_archive_record(
    provider: str, path: Path, exc: Exception, source_hashes: Mapping[str, str], entry_name: str
) -> ArtifactRecord:
    return failed_source_record(
        provider,
        path,
        f"압축 파일 안의 {entry_name} 항목을 읽지 못했습니다({type(exc).__name__}: {str(exc)[:200]}). "
        "원본 파일을 직접 확인하세요.",
        reason="archive-unreadable",
        error_type=type(exc).__name__,
        source_hashes=dict(source_hashes),
        archive_entry_name=entry_name,
    )


def is_ai_export_candidate_name(value: object) -> bool:
    lowered = str(value).lower()
    return any(term in lowered for term in AI_EXPORT_PATH_TERMS)


def build_ai_service_export_artifact(
    path: Path,
    *,
    root: Path,
    provider: str = PROVIDER_NAME,
    parser_version: str = PARSER_VERSION,
) -> ArtifactRecord | None:
    try:
        stat_result = path.stat()
    except OSError as exc:
        return unreadable_path_record(provider, path, exc)
    if stat_result.st_size <= 0:
        return None
    if stat_result.st_size > MAX_AI_EXPORT_FILE_BYTES:
        return oversized_ai_export_record(provider, path, stat_result.st_size)
    source = hashed_source_or_refusal(provider, path, retain=MAX_AI_EXPORT_FILE_BYTES + 1)
    if isinstance(source, ArtifactRecord):
        return source
    data, source_hashes = source.read(), source.hashes
    if len(data) > MAX_AI_EXPORT_FILE_BYTES:
        return changed_source_record(provider, path)
    return build_ai_service_export_artifact_from_bytes(
        path,
        data,
        root=root,
        provider=provider,
        parser_version=parser_version,
        source_suffix=path.suffix.lower(),
        source_size=len(data),
        modified_at=isoformat_from_timestamp(stat_result.st_mtime),
        source_hashes=source_hashes,
    )


def build_ai_service_export_artifact_from_bytes(
    path: Path,
    data: bytes,
    *,
    root: Path,
    provider: str = PROVIDER_NAME,
    parser_version: str = PARSER_VERSION,
    source_suffix: str,
    source_size: int,
    modified_at: str | None,
    archive_context: Mapping[str, object] | None = None,
    source_hashes: Mapping[str, str] | None = None,
) -> ArtifactRecord | None:
    text = decode_storage_blob(data)
    if not text:
        return None
    payloads = parse_ai_export_payloads(text, suffix=source_suffix)
    if not payloads:
        return None
    archive_entry_name = str((archive_context or {}).get("archive_entry_name") or "")
    service_hint = infer_ai_service_from_path(Path(archive_entry_name)) if archive_entry_name else ""
    service_hint = (
        service_hint
        or infer_ai_service_from_path(evidence_relative_path(path, root))
        or detect_ai_service(text[:16000], "")
    )
    rows: list[dict[str, object]] = []
    source_hash = hashlib.sha256(data).hexdigest()
    for payload in payloads:
        payload_rows = extract_ai_export_rows(
            payload,
            source=path,
            root=root,
            source_text=text,
            source_sha256=source_hash,
            source_size=source_size,
            source_modified_at=modified_at,
            service_hint=service_hint,
        )
        if archive_context:
            payload_rows = [
                with_ai_export_archive_context(row, archive_path=path, root=root, archive_context=archive_context)
                for row in payload_rows
            ]
        rows.extend(payload_rows)
        if len(rows) >= MAX_AI_CONVERSATION_ROWS:
            break
    limit_reached = len(rows) >= MAX_AI_CONVERSATION_ROWS
    rows = deduplicate_conversation_rows(rows)[:MAX_AI_CONVERSATION_ROWS]
    if not rows:
        return None
    record = build_ai_service_export_record(
        provider=provider,
        source=path,
        root=root,
        conversation_rows=rows,
        parser_version=parser_version,
        source_size=source_size,
        modified_at=modified_at,
        source_format_override="zip-json-entry" if archive_context else None,
        archive_context=archive_context,
        source_hashes=source_hashes,
    )
    record.details["conversation_row_limit"] = MAX_AI_CONVERSATION_ROWS
    record.details["conversation_row_limit_reached"] = limit_reached
    return record


def with_ai_export_archive_context(
    row: Mapping[str, object],
    *,
    archive_path: Path,
    root: Path,
    archive_context: Mapping[str, object],
) -> dict[str, object]:
    payload = dict(row)
    entry_name = str(archive_context.get("archive_entry_name") or "")
    try:
        archive_relative = str(archive_path.resolve().relative_to(root.resolve()))
    except ValueError:
        archive_relative = archive_path.name
    payload.update(
        {
            **archive_context,
            "storage_area": "service-export-archive",
            "source_storage_kind": "service-export-zip-json",
            "source_relative_path": f"{archive_relative}::{entry_name}",
            "source_path": f"{archive_path.resolve()}::{entry_name}",
            "service_detection_source": "service-export-zip-json",
            "export_schema": "service-export-zip-json",
            "evidence_note": (
                "Recovered from a JSON/JSONL entry inside a service export ZIP; preserve the archive hash and "
                "verify provider schema/version and account scope before reporting completeness."
            ),
        }
    )
    return payload


def build_ai_service_export_record(
    *,
    provider: str,
    source: Path,
    root: Path,
    conversation_rows: list[dict[str, object]],
    parser_version: str,
    source_size: int,
    modified_at: str | None,
    source_format_override: str | None = None,
    archive_context: Mapping[str, object] | None = None,
    source_hashes: Mapping[str, str] | None = None,
) -> ArtifactRecord:
    profile = windows_browser_user_profile(source, root=root)
    service = str(conversation_rows[0].get("ai_service") or infer_ai_service_from_path(evidence_relative_path(source, root)) or "AI service")
    location = {
        "browser": "service-export",
        "profile": service,
        "user": str(profile.get("profile_name") or ""),
        "profile_dir": source.parent,
    }
    evidence = ai_transcript_evidence(**location, conversation_rows=conversation_rows)
    transcript = evidence["transcript"]
    source_summary = evidence["source_summary"]
    candidate_manifest = evidence["candidate_manifest"]
    schema_manifest = build_ai_transcript_schema_validation_manifest(
        **location,
        conversation_rows=conversation_rows,
        transcript=transcript,
        source_summary=source_summary,
        candidate_manifest=candidate_manifest,
    )
    export_manifest = build_ai_service_export_parser_manifest(
        source=source,
        service=service,
        source_summary=source_summary,
        transcript=transcript,
        source_size=source_size,
        modified_at=modified_at,
        source_format_override=source_format_override,
        archive_context=archive_context,
    )
    validation_checks = {
        "has_candidate_transcript_rows": bool(conversation_rows),
        "has_service_label": bool(count_field(conversation_rows, "ai_service")),
        "has_question_answer_pair": bool(transcript["complete_pair_count"]),
        "has_source_hashes": all(bool(row.get("source_sha256")) for row in conversation_rows),
        "has_source_storage_area": all(bool(row.get("storage_area")) for row in conversation_rows),
        "has_source_json_pointers": all(bool(row.get("source_json_pointer")) for row in conversation_rows),
        "has_row_citation_hashes": all(bool(row.get("row_citation_hash")) for row in conversation_rows),
        "has_text_hashes": all(bool(row.get("text_sha256")) for row in conversation_rows),
        "has_export_schema_profiles": all(bool(row.get("export_schema_id")) for row in conversation_rows),
        "service_side_export_parsed": True,
        "service_side_export_validated": False,
        "trusted_export_diff_attached": False,
        "schema_validation_manifest_present": True,
    }
    review_context = {
        "source_path": str(source.resolve()),
        "browser": "service-export",
        "profile": service,
        "conversation_rows": conversation_rows,
        "transcript": transcript,
        "source_summary": source_summary,
        "ai_transcript_candidate_manifest": candidate_manifest,
        "ai_transcript_schema_validation_manifest": schema_manifest,
        "transcript_validation_checks": validation_checks,
    }
    details: dict[str, object] = {
        "parser": "ai-service-export-parser",
        "parser_version": parser_version,
        "coverage_status": "service-export-json-candidate",
        "reportability": "review",
        "source_path": str(source.resolve()),
        "source_format": source_format_override or source.suffix.lower().lstrip(".") or "json",
        "source_hashes": dict(source_hashes) if source_hashes is not None else safe_browser_file_hashes(source),
        "source_profile": profile,
        "size": source_size,
        "modified_at": modified_at,
        "timestamp": modified_at,
        "timestamp_source": "export_file_modified_at",
        "timestamp_timezone": str((archive_context or {}).get("archive_entry_modified_at_timezone") or "UTC"),
        "user": location["user"],
        "browser": "service-export",
        "profile": service,
        "ai_conversation_candidate_count": len(conversation_rows),
        "question_count": count_direction(conversation_rows, "question"),
        "answer_count": count_direction(conversation_rows, "answer"),
        "ai_service_counts": count_field(conversation_rows, "ai_service"),
        "transcript_pair_count": transcript["pair_count"],
        "complete_pair_count": transcript["complete_pair_count"],
        "orphan_question_count": transcript["orphan_question_count"],
        "orphan_answer_count": transcript["orphan_answer_count"],
        "transcript_completeness_score": transcript["completeness_score"],
        "transcript_validation_status": transcript["validation_status"],
        "pairing_confidence_summary": transcript["pairing_confidence_summary"],
        "source_storage_summary": source_summary,
        "ai_transcript_candidate_manifest": candidate_manifest,
        "ai_transcript_candidate_manifest_hash": candidate_manifest["manifest_sha256"],
        "ai_transcript_schema_validation_manifest": schema_manifest,
        "ai_transcript_schema_validation_manifest_hash": schema_manifest["manifest_sha256"],
        "ai_service_export_parser_manifest": export_manifest,
        "ai_service_export_parser_manifest_hash": export_manifest["manifest_sha256"],
        "transcript_validation_checks": validation_checks,
        "ai_transcript_analyst_review_profile": ai_transcript_analyst_review_profile(review_context),
        "commercial_uplift_evidence": ai_transcript_commercial_uplift_evidence(review_context),
        "core_accuracy_gates": ai_transcript_core_accuracy_gates(review_context),
        "conversation_candidates": conversation_rows,
        "transcript_pairs": transcript["pairs"],
        "privacy_legal_warning": BROWSER_PRIVACY_WARNING,
        "validation_required": True,
        "validation_guidance": (
            "Service export rows are parsed from JSON/JSONL and preserve source hashes/citations. "
            "Provider schema version, account scope, export completeness, and trusted export diffs are still required."
        ),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "provider-specific-export-schema-version-fixtures-required",
            "trusted-ai-export-diff-required",
            "export-account-scope-and-completeness-validation-required",
            "deleted-fragment-recovery-and-fp-fn-corpus-required",
        ],
    }
    if archive_context:
        details["archive_context"] = dict(archive_context)
        details["archive_entry_name"] = str(archive_context.get("archive_entry_name") or "")
        details["archive_entry_index"] = archive_context.get("archive_entry_index")
        details["archive_entry_crc32"] = str(archive_context.get("archive_entry_crc32") or "")
        details["archive_entry_size"] = int(archive_context.get("archive_entry_size") or 0)
        details["archive_entry_modified_at"] = str(archive_context.get("archive_entry_modified_at") or "")
        details["archive_entry_modified_at_timezone"] = str(archive_context.get("archive_entry_modified_at_timezone") or "")
        details["coverage_status"] = "service-export-zip-json-candidate"
        details["validation_guidance"] = (
            "Service export rows were parsed from a ZIP entry and preserve both archive-level and entry-level "
            "source references. Provider schema version, account scope, archive completeness, and trusted export "
            "diffs are still required."
        )
    return ArtifactRecord(
        provider=provider,
        artifact_type="ai-service-export-conversation",
        path=str(source.resolve()),
        supported=True,
        details=details,
    )


def build_ai_service_export_parser_manifest(
    *,
    source: Path,
    service: str,
    source_summary: Mapping[str, object],
    transcript: Mapping[str, object],
    source_size: int,
    modified_at: str | None,
    source_format_override: str | None = None,
    archive_context: Mapping[str, object] | None = None,
) -> dict[str, object]:
    manifest: dict[str, object] = {
        "manifest_version": "ai-service-export-parser-manifest-v1",
        "parser_version": PARSER_VERSION,
        "source_path": str(source.resolve()),
        "source_file_name": source.name,
        "source_format": source_format_override or source.suffix.lower().lstrip(".") or "json",
        "source_size": source_size,
        "source_modified_at": modified_at,
        "archive_context": dict(archive_context or {}),
        "detected_service": service,
        "service_side_export_parsed": True,
        "schema_version_known": False,
        "json_pointer_locator_count": int(source_summary.get("json_pointer_count") or 0),
        "export_schema_id_counts": source_summary.get("export_schema_id_counts") or [],
        "candidate_row_count": int(transcript.get("question_count") or 0) + int(transcript.get("answer_count") or 0),
        "detected_service_counts": source_summary.get("service_counts") or [],
        "pair_count": int(transcript.get("pair_count") or 0),
        "complete_pair_count": int(transcript.get("complete_pair_count") or 0),
        "large_data_controls": {
            "max_ai_export_files": MAX_AI_EXPORT_FILES,
            "max_ai_export_file_bytes": MAX_AI_EXPORT_FILE_BYTES,
            "max_ai_export_archive_entries": MAX_AI_EXPORT_ARCHIVE_ENTRIES,
            "max_ai_export_archive_entry_bytes": MAX_AI_EXPORT_ARCHIVE_ENTRY_BYTES,
            "max_ai_conversation_rows": MAX_AI_CONVERSATION_ROWS,
        },
        "review_workflow": {
            "default_view": "chat-like-export-review",
            "metadata_collapsed_by_default": True,
            "source_viewer": "json-source-file",
            "required_before_report": [
                "confirm provider and account scope for this export",
                "record provider export schema/version or export date",
                "diff rows against trusted provider export or vendor parser output",
                "document missing/deleted/orphan conversation limitations",
            ],
        },
        "validation_status": "service-export-parsed-validation-required",
    }
    manifest["manifest_sha256"] = stable_json_sha256(manifest)
    return manifest
