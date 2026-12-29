"""AI service export file and archive records."""

from __future__ import annotations

import codecs
import hashlib
import re
import zipfile
from collections.abc import Iterable, Mapping
from pathlib import Path

from ....core.files.recorded_times import FileTime, file_modified
from ....core.filetime import UNDECLARED_WALL_CLOCK_TIMEZONE
from ....core.models import ArtifactRecord
from ....core.zip_names import ZIP_DIRECTORY_ERRORS, zip_datetime_iso
from ..._coverage import failed_source_record
from ..._json_prefix import TOO_DEEP
from ..._shared import hashed_source_or_refusal, stable_json_sha256
from ..._walk import sorted_evidence_files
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
    scanned = 0
    for path in sorted_evidence_files(root):
        if scanned >= MAX_AI_EXPORT_FILES:
            break
        if path.suffix.lower() not in AI_EXPORT_SUFFIXES:
            continue
        if not is_ai_export_candidate_name(path):
            continue
        scanned += 1
        if path.suffix.lower() == ".zip":
            yield from collect_ai_service_export_archive_artifacts(
                path,
                root=root,
                provider=provider or PROVIDER_NAME,
                parser_version=parser_version or PARSER_VERSION,
            )
            continue
        yield from ai_service_export_file_records(
            path,
            root=root,
            provider=provider or PROVIDER_NAME,
            parser_version=parser_version or PARSER_VERSION,
        )


def collect_ai_service_export_archive_artifacts(
    archive_path: Path,
    *,
    root: Path,
    provider: str = PROVIDER_NAME,
    parser_version: str = PARSER_VERSION,
) -> Iterable[ArtifactRecord]:
    try:
        archive_stat = archive_path.stat()
    except OSError:
        return
    if archive_stat.st_size <= 0 or archive_stat.st_size > MAX_AI_EXPORT_FILE_BYTES:
        return
    try:
        with zipfile.ZipFile(archive_path) as archive:
            entries = [
                info
                for info in sorted(archive.infolist(), key=lambda item: item.filename.lower())
                if not info.is_dir()
                and Path(info.filename).suffix.lower() in AI_EXPORT_ENTRY_SUFFIXES
                and info.file_size <= MAX_AI_EXPORT_ARCHIVE_ENTRY_BYTES
                and is_ai_export_candidate_name(f"{archive_path}::{info.filename}")
            ][:MAX_AI_EXPORT_ARCHIVE_ENTRIES]
            for archive_index, info in enumerate(entries):
                try:
                    data = archive.read(info)
                except (RuntimeError, OSError, zipfile.BadZipFile):
                    continue
                entry_modified_at = zip_datetime_iso(info)
                entry_modified = FileTime(entry_modified_at, UNDECLARED_WALL_CLOCK_TIMEZONE) if entry_modified_at else None
                yield from ai_service_export_records(
                    archive_path,
                    data,
                    root=root,
                    provider=provider,
                    parser_version=parser_version,
                    source_suffix=Path(info.filename).suffix.lower(),
                    source_size=int(info.file_size),
                    modified=entry_modified or file_modified(archive_path, archive_stat),
                    archive_context={
                        "archive_entry_name": info.filename,
                        "archive_entry_index": archive_index,
                        "archive_entry_crc32": f"{info.CRC:08x}",
                        "archive_entry_size": int(info.file_size),
                        "archive_entry_modified_at": entry_modified_at,
                        "archive_entry_modified_at_timezone": UNDECLARED_WALL_CLOCK_TIMEZONE if entry_modified_at else "",
                    },
                )
    except (OSError, *ZIP_DIRECTORY_ERRORS):
        return


def is_ai_export_candidate_name(value: object) -> bool:
    lowered = str(value).lower()
    return any(term in lowered for term in AI_EXPORT_PATH_TERMS)


def ai_service_export_file_records(
    path: Path,
    *,
    root: Path,
    provider: str = PROVIDER_NAME,
    parser_version: str = PARSER_VERSION,
) -> Iterable[ArtifactRecord]:
    try:
        stat_result = path.stat()
    except OSError:
        return
    if stat_result.st_size <= 0 or stat_result.st_size > MAX_AI_EXPORT_FILE_BYTES:
        return
    source = hashed_source_or_refusal(provider, path, retain=MAX_AI_EXPORT_FILE_BYTES + 1)
    if isinstance(source, ArtifactRecord):
        yield source
        return
    data, source_hashes = source.read(), source.hashes
    if len(data) > MAX_AI_EXPORT_FILE_BYTES:
        return
    yield from ai_service_export_records(
        path,
        data,
        root=root,
        provider=provider,
        parser_version=parser_version,
        source_suffix=path.suffix.lower(),
        source_size=len(data),
        modified=file_modified(path, stat_result),
        source_hashes=source_hashes,
    )


# WHY: conversations are read from these members, so damaged JSON evidence without them (a settings file with comments)
# is no unread conversation.
_CONVERSATION_MEMBER_RE = re.compile(
    r'"(?:mapping|messages|chat_messages|turns|conversations?|message|role|sender|author|actor|prompt|question|query'
    r'|user_prompt|title|create_time)"\s*:'
)


def _may_hold_conversations(name: str, text: str) -> bool:
    return "conversation" in name.lower() or _CONVERSATION_MEMBER_RE.search(text) is not None


def ai_service_export_records(
    path: Path,
    data: bytes,
    *,
    root: Path,
    provider: str = PROVIDER_NAME,
    parser_version: str = PARSER_VERSION,
    source_suffix: str,
    source_size: int,
    modified: FileTime,
    archive_context: Mapping[str, object] | None = None,
    source_hashes: Mapping[str, str] | None = None,
) -> Iterable[ArtifactRecord]:
    """The conversation record of one export, and a row that names what could not be read of it."""
    # WHY: format: a byte order mark may stand before the JSON of an export saved again by an editor.
    text = decode_storage_blob(data.removeprefix(codecs.BOM_UTF8))
    if not text:
        return
    problems: list[str] = []
    payloads = parse_ai_export_payloads(text, suffix=source_suffix, problems=problems)
    archive_entry_name = str((archive_context or {}).get("archive_entry_name") or "")
    service_hint = infer_ai_service_from_path(Path(archive_entry_name)) if archive_entry_name else ""
    service_hint = service_hint or infer_ai_service_from_path(path) or detect_ai_service(text[:16000], "")
    rows: list[dict[str, object]] = []
    source_hash = hashlib.sha256(data).hexdigest()
    for document_index, payload in enumerate(payloads):
        payload_rows = extract_ai_export_rows(
            payload,
            source=path,
            root=root,
            source_text=text,
            document_index=document_index,
            source_sha256=source_hash,
            source_size=source_size,
            source_modified=modified,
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
    rows = deduplicate_conversation_rows(rows)[:MAX_AI_CONVERSATION_ROWS]
    name = archive_entry_name or path.name
    if problems and (rows or TOO_DEEP in problems[0] or _may_hold_conversations(name, text)):
        title = "AI 대화 내보내기" if rows or "conversation" in name.lower() else "AI 대화일 수 있는 파일"
        yield failed_source_record(
            provider,
            path,
            f"{title} {name}에서 {len(problems):,}곳을 끝까지 해석하지 못했습니다(첫 번째: "
            f"{problems[0]}). 메시지 {len(rows):,}개는 읽었고, 나머지 부분에 대화가 더 있는지 확인하지 못했습니다. "
            "원본 파일을 직접 확인하세요.",
            rows_read=len(rows),
            **(archive_context or {}),
        )
    if not rows:
        return
    yield build_ai_service_export_record(
        provider=provider,
        source=path,
        root=root,
        conversation_rows=rows,
        parser_version=parser_version,
        source_size=source_size,
        modified=modified,
        source_format_override="zip-json-entry" if archive_context else None,
        archive_context=archive_context,
        source_hashes=source_hashes,
    )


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
    modified: FileTime,
    source_format_override: str | None = None,
    archive_context: Mapping[str, object] | None = None,
    source_hashes: Mapping[str, str] | None = None,
) -> ArtifactRecord:
    profile = windows_browser_user_profile(source, root=root)
    service = str(conversation_rows[0].get("ai_service") or infer_ai_service_from_path(source) or "AI service")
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
        modified=modified,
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
        "timestamp_timezone": "UTC",
        **modified.fields("modified_at", "timestamp"),
        "timestamp_source": "export_file_modified_at",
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
    modified: FileTime,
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
        **modified.fields("source_modified_at"),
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
