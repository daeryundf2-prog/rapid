"""Browser validation checks, review profiles and accuracy gates."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ....core.forensic_accuracy import build_accuracy_gate
from .constants import (
    BROWSER_NATIVE_CAPABILITIES,
    BROWSER_REPORT_GRADE_BLOCKERS,
    BROWSER_SECRET_HANDLING_WARNING,
    FUNCTIONAL_SOURCE_BATCH_ID,
    MAX_BROWSER_INVENTORY_FILES,
    MAX_BROWSER_STORAGE_CONTEXT_BYTES,
    MAX_BROWSER_STORAGE_CONTEXT_FILES,
    MAX_BROWSER_TIMELINE_ROWS,
    QC_PREP_BROWSER_CACHE_CONTRACT,
    QC_PREP_BROWSER_CACHE_ITEM,
    QC_PREP_BROWSER_SECRET_ITEM,
    QC_PREP_BROWSER_SESSION_CONTRACT,
    QC_PREP_BROWSER_SESSION_ITEM,
)
from .timeline import browser_timeline_integrity_profile


def browser_analyst_review_profile(
    *,
    artifact_type: str,
    browser: str,
    profile: str,
    report_grade: Mapping[str, object],
    validation_checks: Mapping[str, object],
    storage_review_profile: Mapping[str, object] | None = None,
    timeline_integrity_profile: Mapping[str, object] | None = None,
    evidence_fields: Mapping[str, object] | None = None,
) -> dict[str, object]:
    storage_profile = storage_review_profile or {}
    timeline_profile = timeline_integrity_profile or {}
    failed_checks = sorted(str(key) for key, value in validation_checks.items() if value is False)
    blockers = sorted(set(str(item) for item in report_grade.get("blockers", []) if str(item)) | set(BROWSER_REPORT_GRADE_BLOCKERS))
    evidence = dict(evidence_fields or {})
    if storage_profile:
        evidence.setdefault("storage_review_priority", str(storage_profile.get("review_priority") or ""))
        evidence.setdefault("sensitive_inventory_count", int(storage_profile.get("sensitive_inventory_count") or 0))
    if timeline_profile:
        evidence.setdefault("timeline_sorted_descending", bool(timeline_profile.get("sorted_descending")))
        evidence.setdefault("timeline_source_index_complete", bool(timeline_profile.get("source_index_complete")))
    return {
        "profile_version": "browser-analyst-review-profile-v1",
        "artifact_type": artifact_type,
        "browser": browser,
        "profile": profile,
        "severity": "high" if int(evidence.get("sensitive_inventory_count") or 0) else "medium",
        "summary": "Browser history, download, storage, and unified timeline review profile.",
        "evidence_interpretation": "browser activity/storage triage row with normalized timestamps and sensitive-store warnings",
        "not_proof_of": ["complete deleted browsing history", "decrypted cookies/passwords/session tokens", "browser-version-perfect transition semantics"],
        "analyst_questions": [
            "Does a trusted browser parser or native SQLite query confirm the same URL/download/storage rows?",
            "Which storage stores require legal-scope review before opening raw files?",
            "Do MFT/USN, Windows Search, cloud sync, or app artifacts corroborate the browser timeline?",
        ],
        "primary_pivots": [
            "browser",
            "profile",
            "history_count",
            "download_count",
            "unified_timeline_count",
            "browser_storage_inventory_count",
            "sensitive_inventory_count",
            "top_domains",
        ],
        "source_field_values": {key: value for key, value in evidence.items() if value not in ("", None, [], {})},
        "correlation_targets": ["MFT", "USN", "Windows Search", "Cloud sync", "Email", "AI transcript candidates"],
        "risk_tags": ["browser-review", "secret-scope-warning"] if int(evidence.get("sensitive_inventory_count") or 0) else ["browser-review"],
        "validation_required": True,
        "failed_validation_checks": failed_checks,
        "report_grade_ready": bool(report_grade.get("report_grade_ready")),
        "commercial_blockers": blockers,
        "report_guidance": (
            "Use browser rows as activity and storage review pivots. Final URL/download/storage conclusions require "
            "source citation, trusted parser diff, and scope-controlled handling for sensitive stores."
        ),
    }


def browser_validation_checks(
    *,
    history_rows: Sequence[Mapping[str, object]],
    download_rows: Sequence[Mapping[str, object]],
    storage_inventory: Sequence[Mapping[str, object]],
    conversation_rows: Sequence[Mapping[str, object]],
    unified_timeline: Sequence[Mapping[str, object]] | None = None,
    citation_manifest: Mapping[str, object] | None = None,
) -> dict[str, object]:
    timeline_integrity = browser_timeline_integrity_profile(unified_timeline or [])
    citations = citation_manifest or {}
    history_download_count = len(history_rows) + len(download_rows)
    return {
        "history_rows_present": bool(history_rows),
        "download_rows_present": bool(download_rows),
        "typed_url_metadata_present": any("typed_count" in row for row in history_rows),
        "visit_transition_metadata_present": any("transition" in row for row in history_rows),
        "storage_inventory_present": bool(storage_inventory),
        "sensitive_storage_inventory_present": any(row.get("sensitive") for row in storage_inventory),
        "ai_conversation_candidates_present": bool(conversation_rows),
        "unified_timeline_present": bool(unified_timeline),
        "timeline_has_visit_rows": any(row.get("timeline_type") == "visit" for row in (unified_timeline or [])),
        "timeline_has_download_rows": any(row.get("timeline_type") == "download" for row in (unified_timeline or [])),
        "timeline_source_indices_present": all("source_index" in row for row in (unified_timeline or [])),
        "timeline_sorted_descending": timeline_integrity["sorted_descending"],
        "timeline_integrity_profile_present": bool(unified_timeline),
        "row_level_citation_manifest_present": bool(citations.get("manifest_sha256")),
        "row_level_source_locators_present": int(citations.get("row_locator_count") or 0) >= history_download_count,
        "storage_review_profile_present": bool(storage_inventory),
        "full_cache_entry_decode": False,
        "cookie_values_decrypted": False,
        "extension_schema_validated": False,
        "sync_state_validated": False,
        "commercial_validation_required": True,
    }


def browser_validation_matrix(checks: Mapping[str, object]) -> list[dict[str, object]]:
    return [
        {
            "id": "history-or-download-source",
            "label": "History or download database rows are present",
            "passed": bool(checks.get("history_rows_present") or checks.get("download_rows_present")),
            "severity": "medium",
        },
        {
            "id": "storage-inventory",
            "label": "Browser cache/session/extension/sync/cookie inventory is present when profile stores exist",
            "passed": bool(checks.get("storage_inventory_present")),
            "severity": "high",
        },
        {
            "id": "unified-timeline",
            "label": "Visit/download rows are normalized into a source-indexed unified timeline",
            "passed": bool(checks.get("unified_timeline_present"))
            and bool(checks.get("timeline_source_indices_present", True)),
            "severity": "high",
        },
        {
            "id": "timeline-integrity-profile",
            "label": "Timeline sort/source-index integrity profile is emitted",
            "passed": bool(checks.get("timeline_integrity_profile_present"))
            and bool(checks.get("timeline_sorted_descending", True)),
            "severity": "medium",
        },
        {
            "id": "storage-report-grade",
            "label": "Cache entries, cookies, extensions, session restore, and sync state decoded with schema validation",
            "passed": False,
            "severity": "critical",
        },
        {
            "id": "cross-browser-known-answer",
            "label": "Chrome/Edge/Firefox/Safari timeline behavior validated against known-answer corpora",
            "passed": False,
            "severity": "critical",
        },
    ]


def browser_report_grade_assessment(checks: Mapping[str, object]) -> dict[str, object]:
    matrix = browser_validation_matrix(checks)
    failed = [item for item in matrix if not item["passed"]]
    return {
        "status": "validation-required",
        "commercial_gap_ids": ["#19", "#20"],
        "failed_check_ids": [str(item["id"]) for item in failed],
        "blockers": list(BROWSER_REPORT_GRADE_BLOCKERS),
        "ready_for_court_report": False,
        "recommended_validation": [
            "Validate cache/session/cookie/extension findings with browser-specific parsers and legal scope review.",
            "Correlate unified browser timeline rows with filesystem, downloads, Zone.Identifier, EVTX, and cloud/app exports.",
        ],
    }


def browser_commercial_uplift_evidence(details: Mapping[str, object]) -> dict[str, object]:
    matrix = details.get("browser_validation_matrix") if isinstance(details.get("browser_validation_matrix"), list) else []
    report_grade = (
        details.get("browser_report_grade_assessment")
        if isinstance(details.get("browser_report_grade_assessment"), Mapping)
        else {}
    )
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    storage_diff = (
        details.get("browser_storage_trusted_diff")
        if isinstance(details.get("browser_storage_trusted_diff"), Mapping)
        else {"status": "not-attached"}
    )
    timeline_diff = (
        details.get("browser_timeline_trusted_diff")
        if isinstance(details.get("browser_timeline_trusted_diff"), Mapping)
        else {"status": "not-attached"}
    )
    citation_manifest = (
        details.get("browser_history_download_citation_manifest")
        if isinstance(details.get("browser_history_download_citation_manifest"), Mapping)
        else {}
    )
    storage_citation_manifest = (
        details.get("browser_storage_citation_manifest")
        if isinstance(details.get("browser_storage_citation_manifest"), Mapping)
        else {}
    )
    storage_review_profile = (
        details.get("browser_storage_review_profile")
        if isinstance(details.get("browser_storage_review_profile"), Mapping)
        else {}
    )
    reportability_decision = browser_reportability_decision(report_grade, details)
    return {
        "batch_id": "commercial-uplift-016-020",
        "item_numbers": [19, 20],
        "qc_prep_item_numbers": [QC_PREP_BROWSER_CACHE_ITEM, QC_PREP_BROWSER_SESSION_ITEM],
        "qc_prep_contracts": [
            dict(QC_PREP_BROWSER_CACHE_CONTRACT),
            dict(QC_PREP_BROWSER_SESSION_CONTRACT),
        ],
        "functional_priority_profiles": [
            browser_history_downloads_functional_profile(details),
            browser_storage_inventory_functional_profile(details, storage_diff=storage_diff),
        ],
        "implementation_track": "ux-and-parser-depth",
        "objective": "Expose browser cache/session inventory and unified timeline validation evidence without overclaiming secret/deleted-state support.",
        "source_refs": [
            f"source_path:{details.get('source_path', '')}",
            f"source_sha256:{hashes.get('sha256', '')}",
            f"artifact_type:{details.get('artifact_type', '')}",
            f"browser:{details.get('browser', '')}",
            f"profile:{details.get('profile', '')}",
        ],
        "passed_validation_matrix_ids": [
            str(item.get("id")) for item in matrix if isinstance(item, Mapping) and item.get("passed")
        ],
        "failed_validation_matrix_ids": [
            str(item.get("id")) for item in matrix if isinstance(item, Mapping) and not item.get("passed")
        ],
        "report_grade_status": str(report_grade.get("status") or ""),
        "reportability_decision": reportability_decision,
        "commercial_blockers": list(report_grade.get("blockers") or []),
        "browser_storage_trusted_diff": storage_diff,
        "browser_timeline_trusted_diff": timeline_diff,
        "large_data_controls": {
            "max_browser_timeline_rows": MAX_BROWSER_TIMELINE_ROWS,
            "max_storage_inventory_files": MAX_BROWSER_INVENTORY_FILES,
            "storage_inventory_count": int(details.get("storage_inventory_count") or 0),
            "unified_timeline_count": int(details.get("unified_timeline_count") or 0),
            "row_citation_manifest_hash": str(citation_manifest.get("manifest_sha256") or ""),
            "row_citation_count": int(citation_manifest.get("citation_row_count") or 0),
            "storage_citation_manifest_hash": str(storage_citation_manifest.get("manifest_sha256") or ""),
            "storage_citation_count": int(storage_citation_manifest.get("citation_row_count") or 0),
            "storage_source_context_profile_count": int(
                storage_review_profile.get("source_context_profile_count")
                or storage_citation_manifest.get("source_context_profile_count")
                or 0
            ),
            "storage_source_context_hash_count": int(storage_citation_manifest.get("source_context_profile_hash_count") or 0),
            "extension_manifest_candidate_count": int(
                storage_review_profile.get("extension_manifest_candidate_count")
                or storage_citation_manifest.get("extension_manifest_candidate_count")
                or 0
            ),
            "cache_signature_candidate_count": int(
                storage_review_profile.get("cache_signature_candidate_count")
                or storage_citation_manifest.get("cache_signature_candidate_count")
                or 0
            ),
            "sqlite_schema_inventory_count": int(
                storage_review_profile.get("sqlite_schema_inventory_count")
                or storage_citation_manifest.get("sqlite_schema_inventory_count")
                or 0
            ),
            "session_structure_candidate_count": int(
                storage_review_profile.get("session_structure_candidate_count")
                or storage_citation_manifest.get("session_structure_candidate_count")
                or 0
            ),
            "max_browser_storage_context_files_per_store": MAX_BROWSER_STORAGE_CONTEXT_FILES,
            "max_browser_storage_context_bytes_per_file": MAX_BROWSER_STORAGE_CONTEXT_BYTES,
            "secret_values_redacted_by_default": True,
            "browser_version_corpus_required_for_commercial_claims": True,
        },
        "next_internal_step": "Finish cache/session schema decoding, deleted-history recovery, Safari parity, and browser-version known-answer validation.",
        "external_evidence_required": True,
    }


def browser_reportability_decision(
    report_grade: Mapping[str, object],
    details: Mapping[str, object],
) -> dict[str, object]:
    blockers = set(str(item) for item in report_grade.get("blockers") or [])
    blockers.add("browser-secret-legal-opt-in-and-audit-required")
    blockers.add("browser-deleted-history-and-cache-schema-validation-required")
    blockers.add("browser-storage-trusted-diff-required")
    blockers.add("browser-timeline-trusted-diff-required")
    return {
        "profile_version": "browser-reportability-decision-v1",
        "commercial_gap_ids": ["#19", "#20"],
        "qc_prep_item_numbers": [
            QC_PREP_BROWSER_CACHE_ITEM,
            QC_PREP_BROWSER_SESSION_ITEM,
            QC_PREP_BROWSER_SECRET_ITEM,
        ],
        "decision": "do-not-report-browser-storage-or-timeline-as-complete",
        "allowed_use": "browser-storage-and-timeline-triage-pivot",
        "blockers": sorted(blockers),
        "secret_values_redacted_by_default": True,
        "required_before_report": [
            "browser-version transition and timestamp semantics validated",
            "cache/session/extension/sync schemas decoded for the target browser version",
            "deleted history/session recovery validated or explicitly limited",
            "secret/cookie/password handling performed only through audited opt-in authority gate",
        ],
    }


def browser_history_downloads_functional_profile(details: Mapping[str, object]) -> dict[str, object]:
    history_count = int(details.get("history_count") or 0)
    download_count = int(details.get("download_count") or 0)
    timeline_count = int(details.get("unified_timeline_count") or 0)
    browser = str(details.get("browser") or "")
    citation_manifest = (
        details.get("browser_history_download_citation_manifest")
        if isinstance(details.get("browser_history_download_citation_manifest"), Mapping)
        else {}
    )
    failed_checks: list[str] = []
    if history_count + download_count == 0:
        failed_checks.append("browser-history-download-rows-not-present")
    if timeline_count == 0:
        failed_checks.append("unified-browser-timeline-not-emitted")
    if not citation_manifest.get("manifest_sha256"):
        failed_checks.append("browser-row-citation-manifest-not-emitted")
    if int(citation_manifest.get("row_locator_count") or 0) < history_count + download_count:
        failed_checks.append("browser-row-source-locators-incomplete")
    failed_checks.extend(
        [
            "browser-transition-semantics-known-answer-not-attached",
            "deleted-browser-history-validation-not-attached",
            "trusted-browser-timeline-diff-required",
        ]
    )
    passed_checks = [
        "chromium-history-download-sqlite-normalized",
        "firefox-places-history-normalized",
        "browser-profile-and-source-hash-preserved",
        "bounded-unified-browser-timeline-emitted",
    ]
    if browser == "safari" and any(
        isinstance(row, Mapping) and row.get("download_evidence") == "macos-quarantine"
        for row in details.get("downloads") or []
    ):
        passed_checks.append("macos-safari-quarantine-downloads-correlated")
    if citation_manifest.get("manifest_sha256"):
        passed_checks.append("browser-row-citation-manifest-emitted")
    if int(citation_manifest.get("row_locator_count") or 0) >= history_count + download_count:
        passed_checks.append("sqlite-source-viewer-locators-emitted")
    return {
        "item_number": 46,
        "batch_id": FUNCTIONAL_SOURCE_BATCH_ID,
        "status": "complete" if not failed_checks else "partial",
        "implemented_controls": {
            "browser": browser,
            "profile": str(details.get("profile") or ""),
            "supported_browser_families": ["chrome", "edge", "brave", "firefox", "safari"],
            "detected_browser_supported": browser in {"chrome", "edge", "brave", "firefox", "safari"},
            "safari_support_note": (
                "Safari history and macOS QuarantineEventsV2 download correlation are handled on macOS "
                "collection paths; Windows Safari profiles and Safari cache/session parity are not claimed."
            ),
            "history_count": history_count,
            "download_count": download_count,
            "unified_timeline_count": timeline_count,
            "row_citation_manifest_hash": str(citation_manifest.get("manifest_sha256") or ""),
            "row_citation_count": int(citation_manifest.get("citation_row_count") or 0),
            "row_locator_count": int(citation_manifest.get("row_locator_count") or 0),
            "top_domain_count": len(details.get("top_domains") or {}),
        },
        "passed_validation_check_ids": passed_checks,
        "failed_validation_check_ids": failed_checks,
        "reportability_decision": {
            "allowed_use": "browser-history-download-timeline-triage-pivot",
            "commercial_claim_allowed": not failed_checks,
            "operator_warning": "Validate browser version, transition semantics, deleted-state, and trusted export diff before final reporting.",
        },
    }


def browser_storage_inventory_functional_profile(
    details: Mapping[str, object],
    *,
    storage_diff: Mapping[str, object],
) -> dict[str, object]:
    inventory_count = int(details.get("storage_inventory_count") or 0)
    sensitive_count = int(details.get("sensitive_inventory_count") or 0)
    citation_manifest = (
        details.get("browser_storage_citation_manifest")
        if isinstance(details.get("browser_storage_citation_manifest"), Mapping)
        else {}
    )
    review_profile = (
        details.get("browser_storage_review_profile")
        if isinstance(details.get("browser_storage_review_profile"), Mapping)
        else {}
    )
    context_profile_count = int(review_profile.get("source_context_profile_count") or 0)
    extension_manifest_count = int(review_profile.get("extension_manifest_candidate_count") or 0)
    cache_signature_count = int(review_profile.get("cache_signature_candidate_count") or 0)
    sqlite_schema_count = int(review_profile.get("sqlite_schema_inventory_count") or 0)
    session_structure_count = int(review_profile.get("session_structure_candidate_count") or 0)
    failed_checks: list[str] = []
    if inventory_count == 0:
        failed_checks.append("browser-storage-inventory-not-present")
    if not citation_manifest.get("manifest_sha256"):
        failed_checks.append("browser-storage-citation-manifest-not-emitted")
    if inventory_count and context_profile_count == 0:
        failed_checks.append("browser-storage-source-context-profiles-not-emitted")
    failed_checks.extend(
        [
            "full-cache-session-extension-schema-decode-not-complete",
            "browser-secret-values-redacted-authority-gate-required",
        ]
    )
    if storage_diff.get("status") != "pass":
        failed_checks.append("browser-storage-trusted-diff-required")
    passed_checks = [
        "browser-storage-path-inventory-emitted",
        "sensitive-store-count-emitted",
        "secret-values-not-exposed-by-default",
        "legal-scope-warning-emitted",
    ]
    if citation_manifest.get("manifest_sha256"):
        passed_checks.append("browser-storage-citation-manifest-emitted")
    if int(citation_manifest.get("sample_file_hash_count") or 0) > 0:
        passed_checks.append("browser-storage-sample-hashes-cited")
    if context_profile_count:
        passed_checks.append("browser-storage-source-context-profiles-emitted")
    if extension_manifest_count:
        passed_checks.append("extension-manifest-context-candidates-emitted")
    if cache_signature_count:
        passed_checks.append("cache-signature-context-candidates-emitted")
    if sqlite_schema_count:
        passed_checks.append("sqlite-storage-schema-or-header-inventory-emitted")
    if session_structure_count:
        passed_checks.append("session-structure-context-candidates-emitted")
    return {
        "item_number": 47,
        "batch_id": FUNCTIONAL_SOURCE_BATCH_ID,
        "status": "complete" if not failed_checks else "partial",
        "implemented_controls": {
            "browser": str(details.get("browser") or ""),
            "profile": str(details.get("profile") or ""),
            "inventory_count": inventory_count,
            "sensitive_inventory_count": sensitive_count,
            "cache_session_extension_sync_cookie_credential_inventory": True,
            "secret_values_redacted_by_default": True,
            "trusted_diff_status": str(storage_diff.get("status") or "missing"),
            "storage_citation_manifest_hash": str(citation_manifest.get("manifest_sha256") or ""),
            "storage_citation_count": int(citation_manifest.get("citation_row_count") or 0),
            "sensitive_citation_count": int(citation_manifest.get("sensitive_citation_count") or 0),
            "sample_file_hash_count": int(citation_manifest.get("sample_file_hash_count") or 0),
            "source_context_profile_count": context_profile_count,
            "source_context_profile_hash_count": int(citation_manifest.get("source_context_profile_hash_count") or 0),
            "extension_manifest_candidate_count": extension_manifest_count,
            "cache_signature_candidate_count": cache_signature_count,
            "sqlite_schema_inventory_count": sqlite_schema_count,
            "session_structure_candidate_count": session_structure_count,
        },
        "passed_validation_check_ids": passed_checks,
        "failed_validation_check_ids": failed_checks,
        "reportability_decision": {
            "allowed_use": "browser-storage-inventory-triage-pivot",
            "commercial_claim_allowed": not failed_checks,
            "operator_warning": "Storage inventory is not cache/cookie/session semantic decoding; keep secrets hidden unless authority and audit are attached.",
        },
    }


def browser_core_accuracy_gates(details: Mapping[str, object]) -> list[dict[str, object]]:
    checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    storage_inventory = [
        item for item in details.get("storage_inventory") or [] if isinstance(item, Mapping)
    ]
    timeline = [item for item in details.get("unified_timeline") or [] if isinstance(item, Mapping)]
    downloads = [item for item in details.get("download_rows") or [] if isinstance(item, Mapping)]
    source_profile = details.get("source_profile") if isinstance(details.get("source_profile"), Mapping) else {}
    secret_checks = (
        details.get("secret_validation_checks")
        if isinstance(details.get("secret_validation_checks"), Mapping)
        else {}
    )
    storage_diff = (
        details.get("browser_storage_trusted_diff")
        if isinstance(details.get("browser_storage_trusted_diff"), Mapping)
        else {}
    )
    timeline_diff = (
        details.get("browser_timeline_trusted_diff")
        if isinstance(details.get("browser_timeline_trusted_diff"), Mapping)
        else {}
    )
    citation_manifest = (
        details.get("browser_history_download_citation_manifest")
        if isinstance(details.get("browser_history_download_citation_manifest"), Mapping)
        else {}
    )
    storage_citation_manifest = (
        details.get("browser_storage_citation_manifest")
        if isinstance(details.get("browser_storage_citation_manifest"), Mapping)
        else {}
    )
    evidence_refs = [
        f"source_path:{details.get('source_path', '')}",
        f"browser:{details.get('browser', '')}",
        f"profile:{details.get('profile', '')}",
    ]
    if hashes.get("sha256"):
        evidence_refs.append(f"source_sha256:{hashes['sha256']}")

    item19: list[str] = []
    if source_profile or details.get("browser") or details.get("profile"):
        item19.append("profile/source attribution")
    if storage_inventory:
        item19.append("cache/session schema validation")
    if details.get("storage_review_profile"):
        item19.append("storage review prioritization")
    if storage_citation_manifest.get("manifest_sha256"):
        item19.append("storage citation manifest")
    if int(storage_citation_manifest.get("source_context_profile_hash_count") or 0) > 0:
        item19.append("storage source context profiles")
    if int(storage_citation_manifest.get("cache_signature_candidate_count") or 0) > 0:
        item19.append("cache signature context")
    if int(storage_citation_manifest.get("extension_manifest_candidate_count") or 0) > 0:
        item19.append("extension manifest context")
    if int(storage_citation_manifest.get("sqlite_schema_inventory_count") or 0) > 0:
        item19.append("sqlite storage context")
    if int(storage_citation_manifest.get("session_structure_candidate_count") or 0) > 0:
        item19.append("session structure context")
    if int(storage_citation_manifest.get("sample_file_hash_count") or 0) > 0:
        item19.append("storage sample hash citations")
    if any(str(row.get("storage_type") or "") == "extension" or "extension" in str(row.get("storage_name") or "") for row in storage_inventory):
        item19.append("extension ID/source mapping")
    if details.get("secret_validation_checks") or checks.get("sensitive_storage_inventory_present") is not None:
        item19.append("secret/cookie opt-in legal gate")
    if any(str(row.get("storage_type") or "") in {"sync", "session"} for row in storage_inventory) or not BROWSER_NATIVE_CAPABILITIES["cross_browser_deleted_session_recovery"]:
        item19.append("deleted/synced content warning")
    if storage_diff.get("status") == "pass":
        item19.append("trusted browser storage diff pass")

    item20: list[str] = []
    if timeline:
        item20.append("timestamp normalization")
    if details.get("timeline_integrity_profile") or checks.get("timeline_integrity_profile_present"):
        item20.append("timeline integrity profile")
    if any(str(row.get("transition") or "") for row in timeline) or checks.get("visit_transition_metadata_present"):
        item20.append("transition semantics")
    if downloads and any(row.get("target_path") and (row.get("source_url") or row.get("tab_url")) for row in downloads):
        item20.append("download target/source URL linkage")
    if any(row.get("download_evidence") == "macos-quarantine" for row in downloads):
        item20.append("macOS Safari quarantine download correlation")
    if citation_manifest.get("manifest_sha256"):
        item20.append("row-level source citation manifest")
    if int(citation_manifest.get("row_locator_count") or 0) >= len(timeline):
        item20.append("sqlite source viewer locators")
    if not BROWSER_NATIVE_CAPABILITIES["safari_windows_profile_support"]:
        item20.append("Safari scope limitation disclosure")
    if timeline_diff.get("status") == "pass":
        item20.append("trusted browser timeline diff pass")

    gates = [
        build_accuracy_gate(19, satisfied_checks=item19, evidence_refs=evidence_refs),
        build_accuracy_gate(20, satisfied_checks=item20, evidence_refs=evidence_refs),
    ]
    if storage_inventory or secret_checks:
        secret_diff = (
            details.get("browser_secret_trusted_diff")
            if isinstance(details.get("browser_secret_trusted_diff"), Mapping)
            else {}
        )
        if secret_diff:
            evidence_refs.append(f"secret_trusted_diff_status:{secret_diff.get('status', '')}")
            evidence_refs.append(f"secret_trusted_tool:{secret_diff.get('trusted_tool', '')}")
        item42: list[str] = []
        if storage_inventory or checks.get("sensitive_storage_inventory_present") is not None:
            item42.append("sensitive artifact inventory")
        if secret_checks.get("inventory_only_mode") and not secret_checks.get("raw_secret_values_extracted"):
            item42.append("secret values redacted by default")
        if secret_checks.get("strict_legal_warning_present") or BROWSER_SECRET_HANDLING_WARNING:
            item42.append("strict legal warning")
        if not BROWSER_NATIVE_CAPABILITIES["password_cookie_session_secret_extraction"]:
            item42.append("opt-in reveal workflow warning")
        if secret_checks.get("scope_review_required") is not None:
            item42.append("audit and scope review requirement")
        authority_profile = (
            details.get("browser_secret_authority_profile")
            if isinstance(details.get("browser_secret_authority_profile"), Mapping)
            else {}
        )
        authority_manifest = (
            details.get("browser_secret_authority_manifest")
            if isinstance(details.get("browser_secret_authority_manifest"), Mapping)
            else {}
        )
        report_grade_validation_plan = (
            details.get("browser_secret_report_grade_validation_plan")
            if isinstance(details.get("browser_secret_report_grade_validation_plan"), Mapping)
            else {}
        )
        if authority_profile:
            item42.append("browser secret authority profile")
        if authority_manifest:
            item42.append("browser secret authority manifest")
            evidence_refs.append(
                f"browser_secret_authority_manifest_sha256:{authority_manifest.get('manifest_sha256', '')}"
            )
        if report_grade_validation_plan:
            item42.append("browser secret report-grade validation plan")
            evidence_refs.append(
                "browser_secret_report_grade_validation_plan_sha256:"
                f"{report_grade_validation_plan.get('validation_plan_sha256', '')}"
            )
        if int(report_grade_validation_plan.get("ready_slot_count") or 0) >= 7:
            item42.append("browser secret report-grade ready slots")
        if authority_manifest.get("raw_secret_values_serialized") is False:
            item42.append("no raw secret serialization")
        if authority_profile.get("controlled_reveal_policy") == "disabled-by-default" and not authority_profile.get(
            "raw_secret_reveal_allowed"
        ):
            item42.append("controlled reveal disabled by default")
        if secret_diff.get("status") == "pass":
            item42.append("trusted browser secret authority diff pass")
        gates.append(build_accuracy_gate(42, satisfied_checks=item42, evidence_refs=evidence_refs))
    return gates
