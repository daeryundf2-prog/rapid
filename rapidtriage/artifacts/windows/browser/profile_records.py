"""Browser profile summary records."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from ....core.models import ArtifactRecord
from ..common import build_forensic_review
from .ai_storage import extract_ai_conversation_candidates
from .ai_transcript import (
    build_ai_transcript_candidate_manifest,
    build_ai_transcript_schema_validation_manifest,
    build_ai_transcript_summary,
    summarize_ai_conversation_sources,
)
from .ai_transcript_review import (
    ai_transcript_analyst_review_profile,
    ai_transcript_commercial_uplift_evidence,
    ai_transcript_core_accuracy_gates,
)
from .constants import (
    AI_TRANSCRIPT_BLOCKERS,
    BROWSER_NATIVE_CAPABILITIES,
    BROWSER_PRIVACY_WARNING,
    BROWSER_REPORT_GRADE_BLOCKERS,
    BROWSER_SECRET_HANDLING_WARNING,
    PARSER_VERSION,
)
from .review import (
    browser_analyst_review_profile,
    browser_commercial_uplift_evidence,
    browser_core_accuracy_gates,
    browser_report_grade_assessment,
    browser_validation_checks,
    browser_validation_matrix,
)
from .secret_review import (
    browser_secret_authority_manifest,
    browser_secret_authority_profile,
    browser_secret_commercial_uplift_evidence,
    browser_secret_handling_assessment,
    browser_secret_handling_validation_checks,
    browser_secret_report_grade_validation_plan,
)
from .storage_inventory import (
    browser_storage_review_profile,
    build_browser_storage_citation_manifest,
    build_browser_storage_depth_manifest,
    inventory_browser_storage_artifacts,
)
from .timeline import (
    browser_timeline_integrity_profile,
    build_browser_history_download_citation_manifest,
    build_browser_timeline_depth_manifest,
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
    conversation_rows = extract_ai_conversation_candidates(profile_dir)
    storage_inventory = inventory_browser_storage_artifacts(profile_dir)
    records: list[ArtifactRecord] = []
    if storage_inventory:
        records.append(
            build_browser_storage_inventory_record(
                provider=provider,
                artifact_type=storage_inventory_artifact_type,
                user=user,
                browser=browser,
                profile=profile,
                profile_dir=profile_dir,
                storage_inventory=storage_inventory,
                parser_version=parser_version,
            )
        )
    if conversation_rows:
        records.append(
            build_ai_conversation_record(
                provider=provider,
                artifact_type=ai_conversation_artifact_type,
                user=user,
                browser=browser,
                profile=profile,
                profile_dir=profile_dir,
                conversation_rows=conversation_rows,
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
    history_rows: list[dict[str, object]],
    download_rows: list[dict[str, object]],
    parser: str | None = None,
    parser_version: str = PARSER_VERSION,
    ai_artifact_type: str = "browser-ai-usage",
    ai_conversation_artifact_type: str = "browser-ai-conversation",
    storage_inventory_artifact_type: str = "browser-storage-inventory",
) -> list[ArtifactRecord]:
    usage_rows = summarize_internet_usage(history_rows)
    ai_rows = extract_ai_usage(history_rows)
    profile_dir = source_path.parent
    source_hashes = file_hashes(source_path)
    conversation_rows = extract_ai_conversation_candidates(profile_dir)
    storage_inventory = inventory_browser_storage_artifacts(profile_dir)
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
    storage_review_profile = browser_storage_review_profile(storage_inventory)
    storage_citation_manifest = build_browser_storage_citation_manifest(
        browser=browser,
        profile=profile,
        user=user,
        profile_dir=profile_dir,
        storage_inventory=storage_inventory,
    )
    storage_depth_manifest = build_browser_storage_depth_manifest(
        browser=browser,
        profile=profile,
        user=user,
        profile_dir=profile_dir,
        storage_inventory=storage_inventory,
        storage_review_profile=storage_review_profile,
        storage_citation_manifest=storage_citation_manifest,
    )
    timeline_integrity_profile = browser_timeline_integrity_profile(unified_timeline)
    citation_manifest = build_browser_history_download_citation_manifest(
        browser=browser,
        profile=profile,
        user=user,
        source_path=source_path,
        source_hashes=source_hashes,
        history_rows=history_rows,
        download_rows=download_rows,
        unified_timeline=unified_timeline,
    )
    timeline_depth_manifest = build_browser_timeline_depth_manifest(
        browser=browser,
        profile=profile,
        user=user,
        source_path=source_path,
        source_hashes=source_hashes,
        history_rows=history_rows,
        download_rows=download_rows,
        unified_timeline=unified_timeline,
        timeline_integrity_profile=timeline_integrity_profile,
        citation_manifest=citation_manifest,
    )
    validation_checks = browser_validation_checks(
        history_rows=history_rows,
        download_rows=download_rows,
        storage_inventory=storage_inventory,
        conversation_rows=conversation_rows,
        unified_timeline=unified_timeline,
        citation_manifest=citation_manifest,
    )
    report_grade = browser_report_grade_assessment(validation_checks)
    base_details = {
        "parser": parser or "browser-history",
        "parser_version": parser_version,
        "coverage_status": "parsed",
        "reportability": "triage",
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
        "history_count": len(history_rows),
        "download_count": len(download_rows),
        "internet_usage_count": len(usage_rows),
        "ai_usage_count": len(ai_rows),
        "ai_conversation_candidate_count": len(conversation_rows),
        "browser_storage_inventory_count": len(storage_inventory),
        "browser_sensitive_inventory_count": sum(1 for row in storage_inventory if row.get("sensitive")),
        "unified_timeline_count": len(unified_timeline),
        "internet_category_counts": count_field(usage_rows, "category"),
        "top_domains": count_field(usage_rows, "domain", limit=20),
        "history": history_rows,
        "downloads": download_rows,
        "internet_usage": usage_rows,
        "ai_usage": ai_rows,
        "ai_conversation_candidates": conversation_rows[:25],
        "browser_storage_inventory": storage_inventory,
        "browser_storage_review_profile": storage_review_profile,
        "browser_storage_citation_manifest": storage_citation_manifest,
        "browser_storage_citation_manifest_hash": storage_citation_manifest["manifest_sha256"],
        "browser_storage_depth_manifest": storage_depth_manifest,
        "browser_storage_depth_manifest_hash": storage_depth_manifest["manifest_sha256"],
        "unified_timeline": unified_timeline,
        "browser_history_download_citation_manifest": citation_manifest,
        "browser_history_download_citation_manifest_hash": citation_manifest["manifest_sha256"],
        "browser_timeline_depth_manifest": timeline_depth_manifest,
        "browser_timeline_depth_manifest_hash": timeline_depth_manifest["manifest_sha256"],
        "browser_timeline_integrity_profile": timeline_integrity_profile,
        "browser_validation_checks": validation_checks,
        "core_accuracy_gates": browser_core_accuracy_gates(
            {
                "source_path": str(source_path.resolve()),
                "source_hashes": source_hashes,
                "source_profile": build_source_profile_metadata(
                    user=user,
                    browser=browser,
                    profile=profile,
                    source_path=source_path,
                ),
                "history_rows": history_rows,
                "download_rows": download_rows,
                "storage_inventory": storage_inventory,
                "storage_review_profile": storage_review_profile,
                "browser_storage_citation_manifest": storage_citation_manifest,
                "unified_timeline": unified_timeline,
                "timeline_integrity_profile": timeline_integrity_profile,
                "browser_history_download_citation_manifest": citation_manifest,
                "browser": browser,
                "profile": profile,
                "validation_checks": validation_checks,
            }
        ),
        "browser_validation_matrix": browser_validation_matrix(validation_checks),
        "browser_report_grade_assessment": report_grade,
        "browser_native_capabilities": dict(BROWSER_NATIVE_CAPABILITIES),
        "commercial_uplift_evidence": browser_commercial_uplift_evidence(
            {
                "source_path": str(source_path.resolve()),
                "source_hashes": source_hashes,
                "artifact_type": artifact_type,
                "browser": browser,
                "profile": profile,
                "browser_validation_matrix": browser_validation_matrix(validation_checks),
                "browser_report_grade_assessment": report_grade,
                "history_count": len(history_rows),
                "download_count": len(download_rows),
                "downloads": download_rows,
                "top_domains": count_field(usage_rows, "domain", limit=20),
                "storage_inventory_count": len(storage_inventory),
                "sensitive_inventory_count": sum(1 for row in storage_inventory if row.get("sensitive")),
                "browser_storage_citation_manifest": storage_citation_manifest,
                "browser_storage_citation_manifest_hash": storage_citation_manifest["manifest_sha256"],
                "unified_timeline_count": len(unified_timeline),
                "browser_history_download_citation_manifest": citation_manifest,
                "browser_history_download_citation_manifest_hash": citation_manifest["manifest_sha256"],
                "timeline_integrity_profile": timeline_integrity_profile,
                "storage_review_profile": storage_review_profile,
            }
        ),
        "forensic_review": build_forensic_review(
            gap_id="#20",
            artifact_goal="Unified browser history/download timeline with cache/session/extension/sync inventory context",
            primary_evidence=[
                f"browser={browser}",
                f"profile={profile}",
                f"history_rows={len(history_rows)}",
                f"download_rows={len(download_rows)}",
                f"timeline_rows={len(unified_timeline)}",
                f"storage_inventory={len(storage_inventory)}",
            ],
            validation_required=True,
            report_grade_assessment=report_grade,
            blockers=BROWSER_REPORT_GRADE_BLOCKERS,
            caveats=[
                "Timeline rows are normalized candidates; browser-specific transition and deletion semantics require validation.",
                "Cache/session/extension/sync stores are inventoried, not fully schema-decoded.",
            ],
        ),
        "privacy_legal_warning": BROWSER_PRIVACY_WARNING,
        "commercial_grade_ready": False,
        "commercial_grade_blockers": BROWSER_REPORT_GRADE_BLOCKERS,
    }
    base_details["browser_analyst_review_profile"] = browser_analyst_review_profile(
        artifact_type=artifact_type,
        browser=browser,
        profile=profile,
        report_grade=report_grade,
        validation_checks=validation_checks,
        storage_review_profile=storage_review_profile,
        timeline_integrity_profile=timeline_integrity_profile,
        evidence_fields={
            "history_count": len(history_rows),
            "download_count": len(download_rows),
            "unified_timeline_count": len(unified_timeline),
            "browser_storage_inventory_count": len(storage_inventory),
            "browser_sensitive_inventory_count": sum(1 for row in storage_inventory if row.get("sensitive")),
            "top_domains": count_field(usage_rows, "domain", limit=10),
        },
    )
    records = [
        ArtifactRecord(
            provider=provider,
            artifact_type=artifact_type,
            path=str(source_path.resolve()),
            supported=True,
            details=base_details,
        )
    ]
    if ai_rows:
        seen = sorted([str(row.get("last_visited_at")) for row in ai_rows if row.get("last_visited_at")])
        ai_transcript = build_ai_transcript_summary(conversation_rows)
        ai_source_summary = summarize_ai_conversation_sources(conversation_rows)
        ai_candidate_manifest = build_ai_transcript_candidate_manifest(
            browser=browser,
            profile=profile,
            user=user,
            profile_dir=profile_dir,
            conversation_rows=conversation_rows,
            transcript=ai_transcript,
            source_summary=ai_source_summary,
        )
        records.append(
            ArtifactRecord(
                provider=provider,
                artifact_type=ai_artifact_type,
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
                    "ai_transcript_candidate_manifest": ai_candidate_manifest,
                    "ai_transcript_candidate_manifest_hash": ai_candidate_manifest["manifest_sha256"],
                    "browser_storage_inventory_count": len(storage_inventory),
                    "ai_transcript_validation_status": (
                        ai_transcript["validation_status"] if conversation_rows else "none"
                    ),
                    "ai_transcript_analyst_review_profile": ai_transcript_analyst_review_profile(
                        {
                            "source_path": str(source_path.resolve()),
                            "browser": browser,
                            "profile": profile,
                            "ai_usage_count": len(ai_rows),
                            "conversation_rows": conversation_rows,
                            "transcript": ai_transcript,
                            "source_summary": ai_source_summary,
                            "ai_transcript_candidate_manifest": ai_candidate_manifest,
                        }
                    ),
                    "privacy_legal_warning": BROWSER_PRIVACY_WARNING,
                    "commercial_uplift_evidence": ai_transcript_commercial_uplift_evidence(
                        {
                            "source_path": str(source_path.resolve()),
                            "browser": browser,
                            "profile": profile,
                            "ai_usage_count": len(ai_rows),
                            "conversation_rows": conversation_rows,
                            "transcript": ai_transcript,
                            "source_summary": ai_source_summary,
                            "ai_transcript_candidate_manifest": ai_candidate_manifest,
                            "transcript_validation_checks": {
                                "has_ai_usage": bool(ai_rows),
                                "has_candidate_transcript_rows": bool(conversation_rows),
                                "service_side_export_validated": False,
                            },
                        }
                    ),
                    "commercial_grade_ready": False,
                    "commercial_grade_blockers": AI_TRANSCRIPT_BLOCKERS,
                    "browser_report_grade_assessment": {
                        **report_grade,
                        "commercial_gap_ids": ["#20", "#21"],
                    },
                    "browser_native_capabilities": dict(BROWSER_NATIVE_CAPABILITIES),
                    "forensic_review": build_forensic_review(
                        gap_id="#21",
                        artifact_goal="AI service browser usage and candidate transcript pivots",
                        primary_evidence=[
                            f"ai_usage_count={len(ai_rows)}",
                            f"conversation_candidates={len(conversation_rows)}",
                            f"first_seen_at={seen[0] if seen else ''}",
                            f"last_seen_at={seen[-1] if seen else ''}",
                        ],
                        validation_required=True,
                        report_grade_assessment={**report_grade, "commercial_gap_ids": ["#20", "#21"]},
                        blockers=AI_TRANSCRIPT_BLOCKERS,
                        caveats=[
                            "History proves AI-service visits, not full prompt/answer content by itself.",
                            "Transcript content must be verified against raw browser storage or service-side exports.",
                        ],
                    ),
                    "risk_flags": ["ai-service-usage"],
                    "triage_recommendation": (
                        "Browser history proves visits to AI services only. Review page titles, URL query hints, "
                        "browser cache, downloads, synced cloud exports, and app logs before claiming prompt content."
                    ),
                },
            )
        )
    if conversation_rows:
        records.append(
            build_ai_conversation_record(
                provider=provider,
                artifact_type=ai_conversation_artifact_type,
                user=user,
                browser=browser,
                profile=profile,
                profile_dir=profile_dir,
                conversation_rows=conversation_rows,
                parser_version=parser_version,
            )
        )
    if storage_inventory:
        records.append(
            build_browser_storage_inventory_record(
                provider=provider,
                artifact_type=storage_inventory_artifact_type,
                user=user,
                browser=browser,
                profile=profile,
                profile_dir=profile_dir,
                storage_inventory=storage_inventory,
                parser_version=parser_version,
            )
        )
    return records


def build_ai_conversation_record(
    *,
    provider: str,
    artifact_type: str,
    user: str,
    browser: str,
    profile: str,
    profile_dir: Path,
    conversation_rows: list[dict[str, object]],
    parser_version: str,
) -> ArtifactRecord:
    transcript = build_ai_transcript_summary(conversation_rows)
    source_summary = summarize_ai_conversation_sources(conversation_rows)
    candidate_manifest = build_ai_transcript_candidate_manifest(
        browser=browser,
        profile=profile,
        user=user,
        profile_dir=profile_dir,
        conversation_rows=conversation_rows,
        transcript=transcript,
        source_summary=source_summary,
    )
    schema_manifest = build_ai_transcript_schema_validation_manifest(
        browser=browser,
        profile=profile,
        user=user,
        profile_dir=profile_dir,
        conversation_rows=conversation_rows,
        transcript=transcript,
        source_summary=source_summary,
        candidate_manifest=candidate_manifest,
    )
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
            "question_count": sum(1 for row in conversation_rows if row.get("direction") == "question"),
            "answer_count": sum(1 for row in conversation_rows if row.get("direction") == "answer"),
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
            "ai_transcript_analyst_review_profile": ai_transcript_analyst_review_profile(
                {
                    "source_path": str(profile_dir.resolve()),
                    "browser": browser,
                    "profile": profile,
                    "conversation_rows": conversation_rows,
                    "transcript": transcript,
                    "source_summary": source_summary,
                    "ai_transcript_candidate_manifest": candidate_manifest,
                    "ai_transcript_schema_validation_manifest": schema_manifest,
                }
            ),
            "transcript_validation_checks": {
                "has_service_label": bool(count_field(conversation_rows, "ai_service")),
                "has_question_answer_pair": bool(transcript["complete_pair_count"]),
                "has_source_hashes": all(bool(row.get("source_sha256")) for row in conversation_rows),
                "has_source_storage_area": all(bool(row.get("storage_area")) for row in conversation_rows),
                "has_orphans": bool(transcript["orphan_question_count"] or transcript["orphan_answer_count"]),
                "service_side_export_validated": False,
                "schema_validation_manifest_present": True,
            },
            "commercial_uplift_evidence": ai_transcript_commercial_uplift_evidence(
                {
                    "source_path": str(profile_dir.resolve()),
                    "browser": browser,
                    "profile": profile,
                    "conversation_rows": conversation_rows,
                    "transcript": transcript,
                    "source_summary": source_summary,
                    "ai_transcript_candidate_manifest": candidate_manifest,
                    "ai_transcript_schema_validation_manifest": schema_manifest,
                    "transcript_validation_checks": {
                        "has_service_label": bool(count_field(conversation_rows, "ai_service")),
                        "has_question_answer_pair": bool(transcript["complete_pair_count"]),
                        "has_source_hashes": all(bool(row.get("source_sha256")) for row in conversation_rows),
                        "has_source_storage_area": all(bool(row.get("storage_area")) for row in conversation_rows),
                        "has_orphans": bool(transcript["orphan_question_count"] or transcript["orphan_answer_count"]),
                        "service_side_export_validated": False,
                        "schema_validation_manifest_present": True,
                    },
                }
            ),
            "core_accuracy_gates": ai_transcript_core_accuracy_gates(
                {
                    "source_path": str(profile_dir.resolve()),
                    "browser": browser,
                    "profile": profile,
                    "conversation_rows": conversation_rows,
                    "transcript": transcript,
                    "source_summary": source_summary,
                    "ai_transcript_candidate_manifest": candidate_manifest,
                }
            ),
            "conversation_candidates": conversation_rows,
            "transcript_pairs": transcript["pairs"],
            "privacy_legal_warning": BROWSER_PRIVACY_WARNING,
            "commercial_grade_ready": False,
            "commercial_grade_blockers": AI_TRANSCRIPT_BLOCKERS,
            "browser_report_grade_assessment": {
                "status": "validation-required",
                "commercial_gap_ids": ["#21"],
                "failed_check_ids": ["service-side-transcript-export", "schema-version-validation"],
                "blockers": list(AI_TRANSCRIPT_BLOCKERS),
                "ready_for_court_report": False,
                "recommended_validation": [
                    "Validate recovered browser-storage snippets against service-side exports when legally available.",
                    "Confirm question/answer pairing and source offsets in the raw storage files before reporting transcript content.",
                ],
            },
            "browser_native_capabilities": {
                **BROWSER_NATIVE_CAPABILITIES,
                "ai_question_answer_pairing": True,
                "service_side_transcript_export_validation": False,
                "deleted_ai_transcript_fragment_recovery": False,
                "service_schema_version_tracking": False,
            },
            "forensic_review": build_forensic_review(
                gap_id="#21",
                artifact_goal="AI service question/answer transcript candidate pairing",
                primary_evidence=[
                    f"question_count={sum(1 for row in conversation_rows if row.get('direction') == 'question')}",
                    f"answer_count={sum(1 for row in conversation_rows if row.get('direction') == 'answer')}",
                    f"complete_pairs={transcript['complete_pair_count']}",
                    f"source_files={source_summary['source_file_count']}",
                ],
                validation_required=True,
                report_grade_assessment={
                    "status": "validation-required",
                    "commercial_gap_ids": ["#21"],
                    "blockers": list(AI_TRANSCRIPT_BLOCKERS),
                    "ready_for_court_report": False,
                },
                blockers=AI_TRANSCRIPT_BLOCKERS,
                caveats=[
                    "Question/answer pairing is order-based candidate logic.",
                    "Service-side export/schema validation is required before report-grade transcript conclusions.",
                ],
            ),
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
    sensitive_count = sum(1 for row in storage_inventory if row.get("sensitive"))
    secret_validation_checks = browser_secret_handling_validation_checks(sensitive_count)
    storage_review_profile = browser_storage_review_profile(storage_inventory)
    storage_citation_manifest = build_browser_storage_citation_manifest(
        browser=browser,
        profile=profile,
        user=user,
        profile_dir=profile_dir,
        storage_inventory=storage_inventory,
    )
    storage_depth_manifest = build_browser_storage_depth_manifest(
        browser=browser,
        profile=profile,
        user=user,
        profile_dir=profile_dir,
        storage_inventory=storage_inventory,
        storage_review_profile=storage_review_profile,
        storage_citation_manifest=storage_citation_manifest,
    )
    secret_authority_profile = browser_secret_authority_profile(
        browser=browser,
        profile=profile,
        storage_inventory=storage_inventory,
        checks=secret_validation_checks,
    )
    secret_authority_manifest = browser_secret_authority_manifest(
        browser=browser,
        profile=profile,
        user=user,
        profile_dir=profile_dir,
        storage_inventory=storage_inventory,
        checks=secret_validation_checks,
    )
    secret_report_grade_validation_plan = browser_secret_report_grade_validation_plan(
        browser=browser,
        profile=profile,
        user=user,
        profile_dir=profile_dir,
        storage_inventory=storage_inventory,
        checks=secret_validation_checks,
        authority_profile=secret_authority_profile,
        authority_manifest=secret_authority_manifest,
    )
    validation_context = {
        "storage_inventory_present": bool(storage_inventory),
        "sensitive_storage_inventory_present": sensitive_count > 0,
        "commercial_validation_required": True,
        "full_cache_entry_decode": False,
        "cookie_values_decrypted": False,
        "extension_schema_validated": False,
        "sync_state_validated": False,
        "unified_timeline_present": False,
        "storage_review_profile_present": bool(storage_review_profile.get("inventory_count")),
    }
    report_grade = browser_report_grade_assessment(validation_context)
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
            "storage_type_counts": count_field(storage_inventory, "storage_type"),
            "browser_storage_review_profile": storage_review_profile,
            "browser_storage_citation_manifest": storage_citation_manifest,
            "browser_storage_citation_manifest_hash": storage_citation_manifest["manifest_sha256"],
            "browser_storage_depth_manifest": storage_depth_manifest,
            "browser_storage_depth_manifest_hash": storage_depth_manifest["manifest_sha256"],
            "storage_inventory": list(storage_inventory),
            "privacy_legal_warning": BROWSER_PRIVACY_WARNING,
            "browser_secret_legal_warning": BROWSER_SECRET_HANDLING_WARNING,
            "validation_checks": {
                "raw_secret_values_extracted": False,
                "bounded_inventory": True,
                "sample_file_hashes_present": any(row.get("sample_files") for row in storage_inventory),
                "requires_scope_review": sensitive_count > 0,
            },
            "core_accuracy_gates": browser_core_accuracy_gates(
                {
                    "source_path": str(profile_dir.resolve()),
                    "source_profile": {
                        "user": user,
                        "browser": browser,
                        "profile": profile,
                        "profile_dir": str(profile_dir.resolve()),
                    },
                    "storage_inventory": storage_inventory,
                    "storage_review_profile": storage_review_profile,
                    "browser_storage_citation_manifest": storage_citation_manifest,
                    "browser": browser,
                    "profile": profile,
                    "validation_checks": validation_context,
                    "secret_validation_checks": secret_validation_checks,
                    "browser_secret_authority_profile": secret_authority_profile,
                    "browser_secret_authority_manifest": secret_authority_manifest,
                    "browser_secret_report_grade_validation_plan": secret_report_grade_validation_plan,
                }
            ),
            "secret_handling_validation_checks": secret_validation_checks,
            "browser_secret_authority_profile": secret_authority_profile,
            "browser_secret_authority_manifest": secret_authority_manifest,
            "browser_secret_report_grade_validation_plan": secret_report_grade_validation_plan,
            "browser_secret_report_grade_validation_plan_hash": secret_report_grade_validation_plan[
                "validation_plan_sha256"
            ],
            "browser_secret_handling_assessment": browser_secret_handling_assessment(secret_validation_checks),
            "secret_handling_commercial_uplift_evidence": browser_secret_commercial_uplift_evidence(
                {
                    "source_path": str(profile_dir.resolve()),
                    "browser": browser,
                    "profile": profile,
                    "inventory_count": len(storage_inventory),
                    "sensitive_inventory_count": sensitive_count,
                    "storage_inventory": storage_inventory,
                    "secret_handling_validation_checks": secret_validation_checks,
                    "browser_secret_authority_profile": secret_authority_profile,
                    "browser_secret_authority_manifest": secret_authority_manifest,
                    "browser_secret_report_grade_validation_plan": secret_report_grade_validation_plan,
                    "browser_secret_handling_assessment": browser_secret_handling_assessment(secret_validation_checks),
                }
            ),
            "secret_handling_forensic_review": build_forensic_review(
                gap_id="#42",
                artifact_goal="Browser password/cookie/session artifact handling with strict legal warning and no secret reveal",
                primary_evidence=[
                    f"sensitive_inventory_count={sensitive_count}",
                    f"raw_secret_values_extracted={False}",
                    f"browser={browser}",
                    f"profile={profile}",
                ],
                validation_required=True,
                report_grade_assessment=browser_secret_handling_assessment(secret_validation_checks),
                blockers=browser_secret_handling_assessment(secret_validation_checks)["blockers"],
                caveats=[
                    "This parser inventories sensitive stores only; it does not decrypt cookies, passwords, or session tokens.",
                    "Any secret review must be explicit, authorized, audited, and independently validated.",
                ],
            ),
            "browser_validation_matrix": browser_validation_matrix(validation_context),
            "browser_report_grade_assessment": report_grade,
            "browser_native_capabilities": dict(BROWSER_NATIVE_CAPABILITIES),
            "commercial_uplift_evidence": browser_commercial_uplift_evidence(
                {
                    "source_path": str(profile_dir.resolve()),
                    "artifact_type": artifact_type,
                    "browser": browser,
                    "profile": profile,
                    "browser_validation_matrix": browser_validation_matrix(validation_context),
                    "browser_report_grade_assessment": report_grade,
                    "storage_inventory_count": len(storage_inventory),
                    "sensitive_inventory_count": sensitive_count,
                    "storage_review_profile": storage_review_profile,
                    "browser_storage_citation_manifest": storage_citation_manifest,
                    "browser_storage_citation_manifest_hash": storage_citation_manifest["manifest_sha256"],
                }
            ),
            "forensic_review": build_forensic_review(
                gap_id="#19",
                artifact_goal="Browser cache/session/extension/sync/cookie/credential inventory and legal-scope review",
                primary_evidence=[
                    f"inventory_count={len(storage_inventory)}",
                    f"sensitive_inventory_count={sensitive_count}",
                    f"profile={profile}",
                    f"browser={browser}",
                ],
                validation_required=True,
                report_grade_assessment=report_grade,
                blockers=BROWSER_REPORT_GRADE_BLOCKERS,
                caveats=[
                    "Sensitive stores are inventory-only; RapidTriage does not decrypt cookies, passwords, or session tokens here.",
                    "Open raw browser stores only after scope and legal authority are documented.",
                ],
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": BROWSER_REPORT_GRADE_BLOCKERS,
            "browser_analyst_review_profile": browser_analyst_review_profile(
                artifact_type=artifact_type,
                browser=browser,
                profile=profile,
                report_grade=report_grade,
                validation_checks=validation_context,
                storage_review_profile=storage_review_profile,
                evidence_fields={
                    "inventory_count": len(storage_inventory),
                    "sensitive_inventory_count": sensitive_count,
                    "storage_type_counts": count_field(storage_inventory, "storage_type"),
                },
            ),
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
