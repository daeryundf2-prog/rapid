"""Browser profile summary records."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from ....core.models import ArtifactRecord
from ....core.sqlite_snapshot import DatabaseCopy
from .ai_storage import extract_ai_conversation_candidates
from .ai_transcript import (
    build_ai_transcript_summary,
    count_direction,
    summarize_ai_conversation_sources,
)
from .constants import (
    AI_STORAGE_READ_LIMITATION,
    AI_TRANSCRIPT_LIMITATIONS,
    BROWSER_PRIVACY_WARNING,
    BROWSER_SECRET_HANDLING_WARNING,
    BROWSER_STORAGE_HEADER_BYTES,
    MAX_BROWSER_STORAGE_CONTEXT_BYTES,
    PARSER_VERSION,
)
from .review import browser_validation_checks
from .storage_inventory import (
    browser_storage_review_profile,
    inventory_browser_storage_artifacts,
)
from .timeline import (
    browser_timeline_integrity_profile,
    build_unified_browser_timeline,
)
from .urls import extract_ai_usage, summarize_internet_usage
from .values import count_field, file_hashes


def build_browser_storage_only_artifacts(
    *,
    provider: str,
    user: str,
    browser: str,
    profile: str,
    profile_dir: Path,
    parser_version: str = PARSER_VERSION,
    ai_conversation_artifact_type: str = "browser-ai-conversation",
    storage_inventory_artifact_type: str = "browser-storage-inventory",
) -> list[ArtifactRecord]:
    reached_limits: list[str] = []
    conversation_rows = extract_ai_conversation_candidates(profile_dir, reached_limits=reached_limits)
    storage_inventory = inventory_browser_storage_artifacts(profile_dir)
    location = {"user": user, "browser": browser, "profile": profile, "profile_dir": profile_dir}
    records: list[ArtifactRecord] = []
    if storage_inventory:
        records.append(
            build_browser_storage_inventory_record(
                provider=provider,
                artifact_type=storage_inventory_artifact_type,
                **location,
                storage_inventory=storage_inventory,
                parser_version=parser_version,
            )
        )
    if conversation_rows:
        records.append(
            build_ai_conversation_record(
                provider=provider,
                artifact_type=ai_conversation_artifact_type,
                **location,
                conversation_rows=conversation_rows,
                transcript=build_ai_transcript_summary(conversation_rows),
                conversation_limit_reached=bool(reached_limits),
                parser_version=parser_version,
            )
        )
    return records


def build_browser_artifacts(
    *,
    provider: str,
    artifact_type: str,
    user: str,
    browser: str,
    profile: str,
    source_path: Path,
    database_copy: DatabaseCopy,
    history_rows: list[dict[str, object]],
    download_rows: list[dict[str, object]],
    parser: str | None = None,
    parser_version: str = PARSER_VERSION,
    ai_artifact_type: str = "browser-ai-usage",
    ai_conversation_artifact_type: str = "browser-ai-conversation",
    storage_inventory_artifact_type: str = "browser-storage-inventory",
) -> list[ArtifactRecord]:
    """Records of one profile; ``database_copy`` is the copy of ``source_path`` the history rows were read from."""
    usage_rows = summarize_internet_usage(history_rows)
    ai_rows = extract_ai_usage(history_rows)
    profile_dir = source_path.parent
    source_hashes = database_copy.hashes or file_hashes(source_path)
    reached_limits: list[str] = []
    conversation_rows = extract_ai_conversation_candidates(profile_dir, reached_limits=reached_limits)
    storage_inventory = inventory_browser_storage_artifacts(profile_dir)
    location = {"user": user, "browser": browser, "profile": profile, "profile_dir": profile_dir}
    history_record = build_browser_history_record(
        provider=provider,
        artifact_type=artifact_type,
        user=user,
        browser=browser,
        profile=profile,
        source_path=source_path,
        source_hashes=source_hashes,
        history_rows=history_rows,
        download_rows=download_rows,
        usage_rows=usage_rows,
        ai_rows=ai_rows,
        conversation_rows=conversation_rows,
        storage_inventory=storage_inventory,
        parser=parser or "browser-history",
        parser_version=parser_version,
    )
    history_record.details.update(database_copy.citation())
    records = [history_record]
    transcript = build_ai_transcript_summary(conversation_rows)
    if ai_rows:
        usage_record = build_browser_ai_usage_record(
            provider=provider,
            artifact_type=ai_artifact_type,
            user=user,
            browser=browser,
            profile=profile,
            source_path=source_path,
            source_hashes=source_hashes,
            ai_rows=ai_rows,
            conversation_rows=conversation_rows,
            transcript=transcript,
            storage_inventory_count=len(storage_inventory),
            parser_version=parser_version,
        )
        usage_record.details.update(database_copy.citation())
        records.append(usage_record)
    if conversation_rows:
        records.append(
            build_ai_conversation_record(
                provider=provider,
                artifact_type=ai_conversation_artifact_type,
                **location,
                conversation_rows=conversation_rows,
                transcript=transcript,
                conversation_limit_reached=bool(reached_limits),
                parser_version=parser_version,
            )
        )
    if storage_inventory:
        records.append(
            build_browser_storage_inventory_record(
                provider=provider,
                artifact_type=storage_inventory_artifact_type,
                **location,
                storage_inventory=storage_inventory,
                parser_version=parser_version,
            )
        )
    return records


def build_browser_history_record(
    *,
    provider: str,
    artifact_type: str,
    user: str,
    browser: str,
    profile: str,
    source_path: Path,
    source_hashes: Mapping[str, str],
    history_rows: list[dict[str, object]],
    download_rows: list[dict[str, object]],
    usage_rows: list[dict[str, object]],
    ai_rows: list[dict[str, object]],
    conversation_rows: list[dict[str, object]],
    storage_inventory: list[dict[str, object]],
    parser: str,
    parser_version: str,
) -> ArtifactRecord:
    """The profile's history/download summary with its unified timeline and storage context."""
    storage_review_profile = browser_storage_review_profile(storage_inventory)
    source_profile = build_source_profile_metadata(user=user, browser=browser, profile=profile, source_path=source_path)
    sensitive_count = sum(1 for row in storage_inventory if row.get("sensitive"))
    top_domains = count_field(usage_rows, "domain", limit=20)
    unified_timeline = build_unified_browser_timeline(
        browser=browser,
        profile=profile,
        user=user,
        source_path=source_path,
        source_hashes=source_hashes,
        history_rows=history_rows,
        download_rows=download_rows,
        ai_rows=ai_rows,
    )
    timeline_integrity_profile = browser_timeline_integrity_profile(unified_timeline)
    validation_checks = browser_validation_checks(
        history_rows=history_rows,
        download_rows=download_rows,
        storage_inventory=storage_inventory,
        conversation_rows=conversation_rows,
        unified_timeline=unified_timeline,
    )
    details = {
        "parser": parser,
        "parser_version": parser_version,
        "coverage_status": "parsed",
        "reportability": "triage",
        "source_path": str(source_path.resolve()),
        "source_hashes": source_hashes,
        "source_profile": source_profile,
        "user": user,
        "browser": browser,
        "profile": profile,
        "history_count": len(history_rows),
        "download_count": len(download_rows),
        "internet_usage_count": len(usage_rows),
        "ai_usage_count": len(ai_rows),
        "ai_conversation_candidate_count": len(conversation_rows),
        "browser_storage_inventory_count": len(storage_inventory),
        "browser_sensitive_inventory_count": sensitive_count,
        "unified_timeline_count": len(unified_timeline),
        "internet_category_counts": count_field(usage_rows, "category"),
        "top_domains": top_domains,
        "history": history_rows,
        "downloads": download_rows,
        "internet_usage": usage_rows,
        "ai_usage": ai_rows,
        "ai_conversation_candidates": conversation_rows[:25],
        "browser_storage_inventory": storage_inventory,
        "browser_storage_review_profile": storage_review_profile,
        "unified_timeline": unified_timeline,
        "browser_timeline_integrity_profile": timeline_integrity_profile,
        "browser_validation_checks": validation_checks,
        "privacy_legal_warning": BROWSER_PRIVACY_WARNING,
    }
    return ArtifactRecord(
        provider=provider,
        artifact_type=artifact_type,
        path=str(source_path.resolve()),
        supported=True,
        details=details,
    )


def build_browser_ai_usage_record(
    *,
    provider: str,
    artifact_type: str,
    user: str,
    browser: str,
    profile: str,
    source_path: Path,
    source_hashes: Mapping[str, str],
    ai_rows: list[dict[str, object]],
    conversation_rows: list[dict[str, object]],
    transcript: Mapping[str, object],
    storage_inventory_count: int,
    parser_version: str,
) -> ArtifactRecord:
    """AI-service visits of the history, with the transcript candidates of the same profile."""
    seen = sorted(str(row.get("last_visited_at")) for row in ai_rows if row.get("last_visited_at"))
    return ArtifactRecord(
        provider=provider,
        artifact_type=artifact_type,
        path=str(source_path.resolve()),
        supported=True,
        details={
            "parser": "browser-ai-usage",
            "parser_version": parser_version,
            "coverage_status": "detected",
            "reportability": "review",
            "source_path": str(source_path.resolve()),
            "source_hashes": source_hashes,
            "source_profile": build_source_profile_metadata(
                user=user,
                browser=browser,
                profile=profile,
                source_path=source_path,
            ),
            "user": user,
            "browser": browser,
            "profile": profile,
            "ai_usage_count": len(ai_rows),
            "ai_conversation_candidate_count": len(conversation_rows),
            "ai_service_counts": count_field(ai_rows, "ai_service"),
            "first_seen_at": seen[0] if seen else None,
            "last_seen_at": seen[-1] if seen else None,
            "ai_usage": ai_rows,
            "ai_conversation_candidates": conversation_rows[:25],
            "browser_storage_inventory_count": storage_inventory_count,
            "ai_transcript_validation_status": transcript["validation_status"],
            "privacy_legal_warning": BROWSER_PRIVACY_WARNING,
            "risk_flags": ["ai-service-usage"],
            "triage_recommendation": (
                "Browser history proves visits to AI services only. Review page titles, URL query hints, "
                "browser cache, downloads, synced cloud exports, and app logs before claiming prompt content."
            ),
        },
    )


def build_ai_conversation_record(
    *,
    provider: str,
    artifact_type: str,
    user: str,
    browser: str,
    profile: str,
    profile_dir: Path,
    conversation_rows: list[dict[str, object]],
    transcript: Mapping[str, object],
    conversation_limit_reached: bool,
    parser_version: str,
) -> ArtifactRecord:
    question_count = count_direction(conversation_rows, "question")
    answer_count = count_direction(conversation_rows, "answer")
    validation_checks = {
        "has_service_label": bool(count_field(conversation_rows, "ai_service")),
        "has_question_answer_pair": bool(transcript["complete_pair_count"]),
        "has_source_hashes": all(bool(row.get("source_sha256")) for row in conversation_rows),
        "has_source_storage_area": all(bool(row.get("storage_area")) for row in conversation_rows),
        "has_orphans": bool(transcript["orphan_question_count"] or transcript["orphan_answer_count"]),
        "service_side_export_validated": False,
    }
    return ArtifactRecord(
        provider=provider,
        artifact_type=artifact_type,
        path=str(profile_dir.resolve()),
        supported=True,
        details={
            "parser": "browser-ai-conversation-storage",
            "parser_version": parser_version,
            "coverage_status": "candidate",
            "reportability": "review",
            "source_path": str(profile_dir.resolve()),
            "user": user,
            "browser": browser,
            "profile": profile,
            "ai_conversation_candidate_count": len(conversation_rows),
            "question_count": question_count,
            "answer_count": answer_count,
            "ai_service_counts": count_field(conversation_rows, "ai_service"),
            "transcript_pair_count": transcript["pair_count"],
            "complete_pair_count": transcript["complete_pair_count"],
            "orphan_question_count": transcript["orphan_question_count"],
            "orphan_answer_count": transcript["orphan_answer_count"],
            "transcript_completeness_score": transcript["completeness_score"],
            "transcript_validation_status": transcript["validation_status"],
            "pairing_confidence_summary": transcript["pairing_confidence_summary"],
            "source_storage_summary": summarize_ai_conversation_sources(conversation_rows),
            "transcript_validation_checks": validation_checks,
            "conversation_candidates": conversation_rows,
            "transcript_pairs": transcript["pairs"],
            "privacy_legal_warning": BROWSER_PRIVACY_WARNING,
            "legal_limitations": [BROWSER_PRIVACY_WARNING, *AI_TRANSCRIPT_LIMITATIONS, AI_STORAGE_READ_LIMITATION],
            "conversation_limit_reached": conversation_limit_reached,
            "risk_flags": ["ai-conversation-storage-candidate"],
            "triage_recommendation": (
                "Review these recovered browser-storage snippets against the raw source files. "
                "Pairs with both question and answer are stronger review pivots, but still not guaranteed complete AI transcripts."
            ),
        },
    )


def build_browser_storage_inventory_record(
    *,
    provider: str,
    artifact_type: str,
    user: str,
    browser: str,
    profile: str,
    profile_dir: Path,
    storage_inventory: Sequence[Mapping[str, object]],
    parser_version: str,
) -> ArtifactRecord:
    storage_review_profile = browser_storage_review_profile(storage_inventory)
    sensitive_count = sum(1 for row in storage_inventory if row.get("sensitive"))
    storage_type_counts = count_field(storage_inventory, "storage_type")
    return ArtifactRecord(
        provider=provider,
        artifact_type=artifact_type,
        path=str(profile_dir.resolve()),
        supported=True,
        details={
            "parser": "browser-storage-sensitive-inventory",
            "parser_version": parser_version,
            "coverage_status": "inventory-candidate",
            "reportability": "review",
            "source_path": str(profile_dir.resolve()),
            "user": user,
            "browser": browser,
            "profile": profile,
            "inventory_count": len(storage_inventory),
            "sensitive_inventory_count": sensitive_count,
            "storage_type_counts": storage_type_counts,
            "browser_storage_review_profile": storage_review_profile,
            "storage_inventory": list(storage_inventory),
            "privacy_legal_warning": BROWSER_PRIVACY_WARNING,
            "legal_limitations": [
                BROWSER_PRIVACY_WARNING,
                f"Of a sampled file at most {MAX_BROWSER_STORAGE_CONTEXT_BYTES:,} characters (extension manifest) or "
                f"{BROWSER_STORAGE_HEADER_BYTES:,} bytes (any other file) are searched for names, keys and addresses.",
            ],
            "browser_secret_legal_warning": BROWSER_SECRET_HANDLING_WARNING,
            "validation_checks": {
                "raw_secret_values_extracted": False,
                "bounded_inventory": True,
                "sample_file_hashes_present": any(row.get("sample_files") for row in storage_inventory),
                "requires_scope_review": sensitive_count > 0,
            },
            "triage_recommendation": (
                "Use this row to decide which browser stores require scoped manual review. "
                "The parser inventories cache/session/extension/sync/cookie/credential stores but does not decrypt secrets."
            ),
        },
    )


def build_source_profile_metadata(*, user: str, browser: str, profile: str, source_path: Path) -> dict[str, object]:
    return {
        "user": user,
        "browser": browser,
        "profile": profile,
        "source_database": source_path.name,
        "profile_dir": str(source_path.parent.resolve()),
        "source_platform": "macos" if "Library" in source_path.parts else "windows",
    }
