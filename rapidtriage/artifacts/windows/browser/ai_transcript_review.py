"""AI transcript review profiles, uplift evidence and accuracy gates."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ....core.forensic_accuracy import build_accuracy_gate
from .constants import (
    AI_SERVICE_DOMAINS,
    AI_TRANSCRIPT_BLOCKERS,
    FUNCTIONAL_SOURCE_BATCH_ID,
    MAX_AI_CONVERSATION_ROWS,
    MAX_AI_STORAGE_FILE_BYTES,
    MAX_AI_STORAGE_FILES,
    QC_PREP_AI_TRANSCRIPT_CONTRACT,
    QC_PREP_AI_TRANSCRIPT_GOAL,
    QC_PREP_AI_TRANSCRIPT_ITEM,
)
from .values import count_field


def ai_transcript_analyst_review_profile(details: Mapping[str, object]) -> dict[str, object]:
    transcript = details.get("transcript") if isinstance(details.get("transcript"), Mapping) else {}
    source_summary = details.get("source_summary") if isinstance(details.get("source_summary"), Mapping) else {}
    conversation_rows = [row for row in details.get("conversation_rows") or [] if isinstance(row, Mapping)]
    candidate_manifest = (
        details.get("ai_transcript_candidate_manifest")
        if isinstance(details.get("ai_transcript_candidate_manifest"), Mapping)
        else {}
    )
    schema_manifest = (
        details.get("ai_transcript_schema_validation_manifest")
        if isinstance(details.get("ai_transcript_schema_validation_manifest"), Mapping)
        else {}
    )
    service_counts = source_summary.get("service_counts") if isinstance(source_summary.get("service_counts"), Mapping) else {}
    source_field_values = {
        "source_path": str(details.get("source_path") or ""),
        "browser": str(details.get("browser") or ""),
        "profile": str(details.get("profile") or ""),
        "ai_usage_count": int(details.get("ai_usage_count") or 0),
        "conversation_candidate_count": len(conversation_rows),
        "question_count": int(transcript.get("question_count") or sum(1 for row in conversation_rows if row.get("direction") == "question")),
        "answer_count": int(transcript.get("answer_count") or sum(1 for row in conversation_rows if row.get("direction") == "answer")),
        "complete_pair_count": int(transcript.get("complete_pair_count") or 0),
        "orphan_question_count": int(transcript.get("orphan_question_count") or 0),
        "orphan_answer_count": int(transcript.get("orphan_answer_count") or 0),
        "completeness_score": transcript.get("completeness_score"),
        "candidate_manifest_hash": str(candidate_manifest.get("manifest_sha256") or ""),
        "schema_validation_manifest_hash": str(schema_manifest.get("manifest_sha256") or ""),
        "service_schema_validation_status": str(schema_manifest.get("service_schema_validation_status") or ""),
        "source_file_count": int(source_summary.get("source_file_count") or 0),
        "service_counts": dict(service_counts),
        "json_pointer_locator_count": int(source_summary.get("json_pointer_count") or 0),
        "export_schema_id_counts": source_summary.get("export_schema_id_counts") or [],
    }
    has_pairs = int(source_field_values["complete_pair_count"] or 0) > 0
    has_manifest = bool(candidate_manifest.get("manifest_sha256"))
    return {
        "profile_version": "ai-transcript-analyst-review-profile-v1",
        "gap_id": "#21",
        "qc_prep_item_number": QC_PREP_AI_TRANSCRIPT_ITEM,
        "qc_prep_item_goal": QC_PREP_AI_TRANSCRIPT_GOAL,
        "qc_prep_contract": dict(QC_PREP_AI_TRANSCRIPT_CONTRACT),
        "artifact_type": "ai-transcript-candidate",
        "severity": "high" if conversation_rows and has_pairs else "medium",
        "summary": "AI transcript rows are candidate Q/A pairings from browser storage and must be verified against raw source or service exports.",
        "evidence_interpretation": "Shows possible AI service prompts/responses with source storage provenance, hashes, offsets, and pairing confidence where available.",
        "not_proof_of": [
            "complete service-side transcript",
            "deleted conversation recovery",
            "authoritative answer attribution",
            "service schema/version completeness",
        ],
        "analyst_questions": [
            "Can the Q/A pair be opened in the raw browser storage source locator?",
            "Does a service-side export or trusted parser output confirm the same question and answer?",
            "Are orphan questions/answers or low-confidence pairs excluded from the report?",
            "Does the case authority allow review of browser storage and synchronized AI content?",
        ],
        "primary_pivots": [
            "browser",
            "profile",
            "service_counts",
            "question_count",
            "answer_count",
            "complete_pair_count",
            "candidate_manifest_hash",
            "schema_validation_manifest_hash",
        ],
        "source_field_values": source_field_values,
        "correlation_targets": [
            "browser history",
            "browser cache/storage source viewer",
            "service export",
            "downloads",
            "documents",
            "cloud exports",
        ],
        "risk_tags": [
            tag
            for tag, enabled in {
                "ai-service-usage": bool(details.get("ai_usage_count") or service_counts),
                "candidate-transcript-content": bool(conversation_rows),
                "qa-pairing-present": has_pairs,
                "service-export-validation-missing": True,
                "candidate-manifest-present": has_manifest,
            }.items()
            if enabled
        ],
        "validation_required": True,
        "failed_validation_checks": [
            "service-side-ai-export-not-validated",
            "ai-service-schema-version-not-validated",
            *([] if has_manifest else ["ai-transcript-candidate-manifest-not-emitted"]),
            *([] if has_pairs else ["ai-question-answer-pair-not-present"]),
        ],
        "report_grade_ready": False,
        "commercial_blockers": list(AI_TRANSCRIPT_BLOCKERS),
        "report_guidance": "Use only as an AI transcript review pivot until service export/trusted diff and raw source locators confirm the content.",
    }


def ai_transcript_commercial_uplift_evidence(details: Mapping[str, object]) -> dict[str, object]:
    checks = (
        details.get("transcript_validation_checks")
        if isinstance(details.get("transcript_validation_checks"), Mapping)
        else {}
    )
    transcript = details.get("transcript") if isinstance(details.get("transcript"), Mapping) else {}
    source_summary = details.get("source_summary") if isinstance(details.get("source_summary"), Mapping) else {}
    conversation_rows = [row for row in details.get("conversation_rows") or [] if isinstance(row, Mapping)]
    trusted_diff = (
        details.get("ai_transcript_trusted_diff")
        if isinstance(details.get("ai_transcript_trusted_diff"), Mapping)
        else {"status": "not-attached", "commercial_grade_evidence": False}
    )
    candidate_manifest = (
        details.get("ai_transcript_candidate_manifest")
        if isinstance(details.get("ai_transcript_candidate_manifest"), Mapping)
        else {}
    )
    schema_manifest = (
        details.get("ai_transcript_schema_validation_manifest")
        if isinstance(details.get("ai_transcript_schema_validation_manifest"), Mapping)
        else {}
    )
    reportability_decision = ai_transcript_reportability_decision(
        details,
        checks=checks,
        transcript=transcript,
        conversation_rows=conversation_rows,
        trusted_diff=trusted_diff,
    )
    return {
        "batch_id": "commercial-uplift-021-025",
        "item_numbers": [21],
        "qc_prep_item_numbers": [QC_PREP_AI_TRANSCRIPT_ITEM],
        "qc_prep_contracts": [dict(QC_PREP_AI_TRANSCRIPT_CONTRACT)],
        "functional_priority_profile": ai_transcript_functional_profile(
            details,
            checks=checks,
            transcript=transcript,
            source_summary=source_summary,
            conversation_rows=conversation_rows,
            trusted_diff=trusted_diff,
        ),
        "implementation_track": "ai-transcript-parser-validation",
        "objective": "Expose AI service question/answer candidate pairing evidence, source storage provenance, and validation blockers without claiming complete transcript recovery.",
        "reportability_decision": reportability_decision,
        "ai_transcript_trusted_diff": trusted_diff,
        "source_refs": [
            f"source_path:{details.get('source_path', '')}",
            f"browser:{details.get('browser', '')}",
            f"profile:{details.get('profile', '')}",
            f"source_file_count:{source_summary.get('source_file_count', 0)}",
            f"candidate_manifest_sha256:{candidate_manifest.get('manifest_sha256', '')}",
            f"schema_validation_manifest_sha256:{schema_manifest.get('manifest_sha256', '')}",
        ],
        "passed_validation_check_ids": [str(key) for key, value in checks.items() if bool(value) and key != "has_orphans"],
        "failed_validation_check_ids": [str(key) for key, value in checks.items() if not bool(value)],
        "candidate_quality": {
            "conversation_candidate_count": len(conversation_rows),
            "question_count": int(transcript.get("question_count") or sum(1 for row in conversation_rows if row.get("direction") == "question")),
            "answer_count": int(transcript.get("answer_count") or sum(1 for row in conversation_rows if row.get("direction") == "answer")),
            "complete_pair_count": int(transcript.get("complete_pair_count") or 0),
            "orphan_question_count": int(transcript.get("orphan_question_count") or 0),
            "orphan_answer_count": int(transcript.get("orphan_answer_count") or 0),
            "completeness_score": transcript.get("completeness_score"),
        },
        "commercial_blockers": list(AI_TRANSCRIPT_BLOCKERS),
        "large_data_controls": {
            "max_ai_storage_files": MAX_AI_STORAGE_FILES,
            "max_ai_storage_file_bytes": MAX_AI_STORAGE_FILE_BYTES,
            "max_ai_conversation_rows": MAX_AI_CONVERSATION_ROWS,
            "source_storage_area_count": len(source_summary.get("storage_area_counts") or {}),
            "candidate_manifest_hash": str(candidate_manifest.get("manifest_sha256") or ""),
            "candidate_citation_count": int(candidate_manifest.get("candidate_citation_count") or 0),
            "pair_citation_count": len(candidate_manifest.get("pair_citations") or []),
            "schema_validation_manifest_hash": str(schema_manifest.get("manifest_sha256") or ""),
            "service_schema_validation_status": str(schema_manifest.get("service_schema_validation_status") or ""),
            "service_schema_version_corpus_required": True,
            "service_side_export_validation_required": True,
        },
        "next_internal_step": "Add service-specific export/schema validators, deleted-fragment recovery fixtures, and FP/FN measurement for ChatGPT/Claude/Gemini/Perplexity.",
        "external_evidence_required": True,
    }


def ai_transcript_functional_profile(
    details: Mapping[str, object],
    *,
    checks: Mapping[str, object],
    transcript: Mapping[str, object],
    source_summary: Mapping[str, object],
    conversation_rows: Sequence[Mapping[str, object]],
    trusted_diff: Mapping[str, object],
) -> dict[str, object]:
    question_count = int(transcript.get("question_count") or sum(1 for row in conversation_rows if row.get("direction") == "question"))
    answer_count = int(transcript.get("answer_count") or sum(1 for row in conversation_rows if row.get("direction") == "answer"))
    failed_checks: list[str] = []
    if not conversation_rows:
        failed_checks.append("ai-transcript-candidate-rows-not-present")
    if int(transcript.get("complete_pair_count") or 0) == 0:
        failed_checks.append("ai-question-answer-pair-not-present")
    if not checks.get("service_side_export_validated"):
        failed_checks.append("service-side-ai-export-not-validated")
    if not checks.get("service_schema_version_known"):
        failed_checks.append("ai-service-schema-version-not-validated")
    if trusted_diff.get("status") != "pass":
        failed_checks.append("ai-transcript-trusted-export-diff-required")
    candidate_manifest = (
        details.get("ai_transcript_candidate_manifest")
        if isinstance(details.get("ai_transcript_candidate_manifest"), Mapping)
        else {}
    )
    if not candidate_manifest.get("manifest_sha256"):
        failed_checks.append("ai-transcript-candidate-manifest-not-emitted")
    schema_manifest = (
        details.get("ai_transcript_schema_validation_manifest")
        if isinstance(details.get("ai_transcript_schema_validation_manifest"), Mapping)
        else {}
    )
    if not schema_manifest.get("manifest_sha256"):
        failed_checks.append("ai-transcript-schema-validation-manifest-not-emitted")
    service_counts = source_summary.get("service_counts") if isinstance(source_summary.get("service_counts"), Mapping) else {}
    passed_checks = [
        "ai-service-domain-detection-enabled",
        "browser-storage-fragment-source-hash-preserved",
        "question-answer-candidate-pairing-attempted",
        "pairing-confidence-summary-emitted",
    ]
    if candidate_manifest.get("manifest_sha256"):
        passed_checks.append("ai-transcript-candidate-manifest-emitted")
    if schema_manifest.get("manifest_sha256"):
        passed_checks.append("ai-transcript-schema-validation-manifest-emitted")
    if int(candidate_manifest.get("candidate_citation_count") or 0) >= len(conversation_rows):
        passed_checks.append("ai-candidate-source-locators-emitted")
    if int(source_summary.get("json_pointer_count") or 0) >= len(conversation_rows):
        passed_checks.append("ai-json-pointer-source-locators-emitted")
    if source_summary.get("export_schema_id_counts"):
        passed_checks.append("ai-service-export-schema-profile-emitted")
    if len(candidate_manifest.get("pair_citations") or []) >= int(transcript.get("pair_count") or 0):
        passed_checks.append("ai-pair-source-locators-emitted")
    return {
        "item_number": 48,
        "batch_id": FUNCTIONAL_SOURCE_BATCH_ID,
        "status": "complete" if not failed_checks else "partial",
        "implemented_controls": {
            "supported_ai_services": list(dict.fromkeys(label for _, label in AI_SERVICE_DOMAINS)),
            "detected_service_counts": dict(service_counts),
            "conversation_candidate_count": len(conversation_rows),
            "question_count": question_count,
            "answer_count": answer_count,
            "complete_pair_count": int(transcript.get("complete_pair_count") or 0),
            "completeness_score": transcript.get("completeness_score"),
            "source_file_count": int(source_summary.get("source_file_count") or 0),
            "trusted_diff_status": str(trusted_diff.get("status") or "missing"),
            "candidate_manifest_hash": str(candidate_manifest.get("manifest_sha256") or ""),
            "schema_validation_manifest_hash": str(schema_manifest.get("manifest_sha256") or ""),
            "service_schema_validation_status": str(schema_manifest.get("service_schema_validation_status") or ""),
            "candidate_citation_count": int(candidate_manifest.get("candidate_citation_count") or 0),
            "pair_citation_count": len(candidate_manifest.get("pair_citations") or []),
            "json_pointer_locator_count": int(source_summary.get("json_pointer_count") or 0),
            "export_schema_id_counts": source_summary.get("export_schema_id_counts") or [],
            "browser": str(details.get("browser") or ""),
            "profile": str(details.get("profile") or ""),
        },
        "passed_validation_check_ids": passed_checks,
        "failed_validation_check_ids": failed_checks,
        "reportability_decision": {
            "allowed_use": "ai-transcript-candidate-review-pivot",
            "commercial_claim_allowed": not failed_checks,
            "operator_warning": "Treat Q/A pairs as candidates until service-side export or trusted browser fixture diff confirms them.",
        },
    }


def ai_transcript_reportability_decision(
    details: Mapping[str, object],
    *,
    checks: Mapping[str, object],
    transcript: Mapping[str, object],
    conversation_rows: Sequence[Mapping[str, object]],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    blockers = set(AI_TRANSCRIPT_BLOCKERS)
    if not checks.get("service_side_export_validated"):
        blockers.add("service-side-export-not-validated")
    if not checks.get("service_schema_version_known"):
        blockers.add("service-schema-version-not-validated")
    if not checks.get("deleted_fragment_recovery_validated"):
        blockers.add("deleted-fragment-recovery-not-validated")
    if transcript.get("orphan_question_count") or transcript.get("orphan_answer_count"):
        blockers.add("orphan-question-answer-candidates-present")
    if not transcript.get("complete_pair_count"):
        blockers.add("no-complete-question-answer-pairs")
    if not trusted_diff or trusted_diff.get("status") != "pass":
        blockers.add("ai-transcript-trusted-export-diff-required")
    source_summary = details.get("source_summary") if isinstance(details.get("source_summary"), Mapping) else {}
    return {
        "profile_version": "ai-transcript-reportability-decision-v1",
        "commercial_gap_ids": ["#21"],
        "decision": "do-not-report-ai-transcript-as-complete",
        "allowed_use": "ai-conversation-triage-pivot",
        "blockers": sorted(blockers),
        "candidate_row_count": len(conversation_rows),
        "complete_pair_count": int(transcript.get("complete_pair_count") or 0),
        "source_file_count": int(source_summary.get("source_file_count") or 0),
        "raw_secret_or_account_values_redacted": True,
        "required_before_report": [
            "validate the same transcript with a service-side export or trusted browser profile fixture",
            "record service/schema version for ChatGPT, Claude, Gemini, Perplexity or the detected provider",
            "document orphan prompt/answer handling and deleted-fragment limitations",
            "cite source storage files and hashes for every reportable Q/A pair",
        ],
    }


def ai_transcript_core_accuracy_gates(details: Mapping[str, object]) -> list[dict[str, object]]:
    rows = [item for item in details.get("conversation_rows") or [] if isinstance(item, Mapping)]
    transcript = details.get("transcript") if isinstance(details.get("transcript"), Mapping) else {}
    source_summary = details.get("source_summary") if isinstance(details.get("source_summary"), Mapping) else {}
    trusted_diff = (
        details.get("ai_transcript_trusted_diff")
        if isinstance(details.get("ai_transcript_trusted_diff"), Mapping)
        else {}
    )
    candidate_manifest = (
        details.get("ai_transcript_candidate_manifest")
        if isinstance(details.get("ai_transcript_candidate_manifest"), Mapping)
        else {}
    )
    evidence_refs = [
        f"source_path:{details.get('source_path', '')}",
        f"browser:{details.get('browser', '')}",
        f"profile:{details.get('profile', '')}",
    ]
    for source_hash in list(source_summary.get("source_sha256s") or [])[:3]:
        evidence_refs.append(f"source_sha256:{source_hash}")

    satisfied: list[str] = []
    if count_field(rows, "ai_service"):
        satisfied.append("service/schema version detection")
    if transcript.get("pair_count") or transcript.get("pairing_confidence_summary"):
        satisfied.append("question/answer pairing confidence")
    if any(isinstance(pair, Mapping) and pair.get("pairing_evidence") for pair in transcript.get("pairs") or []):
        satisfied.append("pair-level source citation")
    if candidate_manifest.get("manifest_sha256"):
        satisfied.append("AI transcript candidate manifest")
    if int(candidate_manifest.get("candidate_citation_count") or 0) >= len(rows):
        satisfied.append("candidate source viewer locators")
    if rows and all(row.get("source_json_pointer") for row in rows):
        satisfied.append("JSON pointer source locators")
    if rows and all(row.get("row_citation_hash") and row.get("text_sha256") for row in rows):
        satisfied.append("row/text hashes for transcript candidates")
    if count_field(rows, "export_schema_id"):
        satisfied.append("service export schema profile")
    if len(candidate_manifest.get("pair_citations") or []) >= int(transcript.get("pair_count") or 0):
        satisfied.append("pair source viewer locators")
    if "orphan_question_count" in transcript and "orphan_answer_count" in transcript:
        satisfied.append("orphan prompt/answer tracking")
    if rows and all(row.get("source_path") and row.get("source_sha256") for row in rows):
        satisfied.append("source offset/storage provenance")
    satisfied.append("privacy and completeness warnings")
    if trusted_diff.get("status") == "pass":
        satisfied.append("trusted AI transcript export diff pass")
    return [build_accuracy_gate(21, satisfied_checks=satisfied, evidence_refs=evidence_refs)]
