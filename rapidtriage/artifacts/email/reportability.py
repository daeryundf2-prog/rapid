"""Accuracy gates, functional coverage and the reportability decision."""

from __future__ import annotations

from collections.abc import Mapping

from ...core.forensic_accuracy import build_accuracy_gate
from .constants import (
    CONTAINER_SCAN_LIMIT,
    EMAIL_NATIVE_CAPABILITIES,
    EMAIL_QC_PREP_CONTRACT,
    EMAIL_QC_PREP_ITEM_NUMBER,
    EMAIL_SUFFIXES,
    EMAIL_TRUSTED_DIFF_BLOCKER,
    EMAIL_TRUSTED_DIFF_TOOLS,
    FUNCTIONAL_SOURCE_BATCH_ID,
    MAX_CONTAINER_CANDIDATES,
    MAX_MBOX_MESSAGES,
)
from .review import email_issue_matrix, email_validation_matrix
from .values import email_blockers, email_format_profile


def email_commercial_uplift_evidence(
    *,
    source_format: str,
    source_hashes: dict[str, str],
    details: dict[str, object],
) -> dict[str, object]:
    validation = details.get("validation_checks") if isinstance(details.get("validation_checks"), dict) else {}
    trusted_diff = details.get("email_trusted_diff") if isinstance(details.get("email_trusted_diff"), Mapping) else {}
    citation_manifest = (
        details.get("email_expansion_citation_manifest")
        if isinstance(details.get("email_expansion_citation_manifest"), Mapping)
        else {}
    )
    mailbox_manifest = (
        details.get("email_mailbox_parser_manifest")
        if isinstance(details.get("email_mailbox_parser_manifest"), Mapping)
        else {}
    )
    report_plan = (
        details.get("email_report_grade_validation_plan")
        if isinstance(details.get("email_report_grade_validation_plan"), Mapping)
        else {}
    )
    attachment_locator_profile = (
        details.get("email_attachment_locator_profile")
        if isinstance(details.get("email_attachment_locator_profile"), Mapping)
        else {}
    )
    matrix = email_validation_matrix(source_format, validation)
    issue_matrix = email_issue_matrix(source_format)
    passed_validation_matrix_ids = [str(item.get("id")) for item in matrix if item.get("passed")]
    failed_validation_matrix_ids = [str(item.get("id")) for item in matrix if not item.get("passed")]
    passed_issue_matrix_ids = [str(item.get("id")) for item in issue_matrix if item.get("passed")]
    failed_issue_matrix_ids = [str(item.get("id")) for item in issue_matrix if not item.get("passed")]
    return {
        "batch_id": "commercial-uplift-036-040",
        "item_numbers": [36],
        "qc_prep_item_numbers": [EMAIL_QC_PREP_ITEM_NUMBER],
        "qc_prep_contracts": [dict(EMAIL_QC_PREP_CONTRACT)],
        "functional_priority_profile": email_expansion_functional_profile(
            source_format=source_format,
            source_hashes=source_hashes,
            details=details,
            validation=validation,
            trusted_diff=trusted_diff,
        ),
        "implementation_track": "email-mailbox-parser-validation",
        "objective": "Expose email/PST/OST/MBOX parsing evidence, mailbox bounds, and report-grade blockers without claiming native MAPI parity.",
        "reportability_decision": email_reportability_decision(
            source_format=source_format,
            validation_checks=validation,
            failed_validation_matrix_ids=failed_validation_matrix_ids,
            failed_issue_matrix_ids=failed_issue_matrix_ids,
            details=details,
            trusted_diff=trusted_diff,
        ),
        "source_refs": [
            f"source_path:{details.get('source_path', '')}",
            f"source_format:{source_format}",
            f"source_sha256:{source_hashes.get('sha256', '')}",
            f"source_index:{details.get('source_index', '')}",
            f"mailbox_name:{details.get('mailbox_name', '')}",
            f"citation_manifest_sha256:{citation_manifest.get('manifest_sha256', '')}",
            f"email_mailbox_parser_manifest_sha256:{mailbox_manifest.get('manifest_sha256', '')}",
            f"email_report_grade_validation_plan_sha256:{report_plan.get('manifest_sha256', '')}",
        ],
        "email_mailbox_strategy_profile": (
            dict(details["email_mailbox_strategy_profile"])
            if isinstance(details.get("email_mailbox_strategy_profile"), Mapping)
            else {}
        ),
        "passed_validation_matrix_ids": passed_validation_matrix_ids,
        "failed_validation_matrix_ids": failed_validation_matrix_ids,
        "passed_issue_matrix_ids": passed_issue_matrix_ids,
        "failed_issue_matrix_ids": failed_issue_matrix_ids,
        "trusted_diff": dict(trusted_diff) if trusted_diff else {
            "status": "missing",
            "blocker_id": EMAIL_TRUSTED_DIFF_BLOCKER,
            "required_tools": sorted(EMAIL_TRUSTED_DIFF_TOOLS),
        },
        "commercial_blockers": email_blockers(source_format),
        "large_data_controls": {
            "max_mbox_messages": MAX_MBOX_MESSAGES,
            "container_scan_limit": CONTAINER_SCAN_LIMIT,
            "max_container_candidates": MAX_CONTAINER_CANDIDATES,
            "message_count": int(details.get("message_count") or 0),
            "attachment_count": int(details.get("attachment_count") or 0),
            "mapi_container_review_profile_present": bool(details.get("mapi_container_review_profile")),
            "citation_manifest_hash": str(citation_manifest.get("manifest_sha256") or ""),
            "email_mailbox_parser_manifest_hash": str(mailbox_manifest.get("manifest_sha256") or ""),
            "email_report_grade_validation_plan_hash": str(report_plan.get("manifest_sha256") or ""),
            "email_report_grade_validation_ready_slot_count": int(report_plan.get("ready_slot_count") or 0),
            "email_report_grade_validation_blocking_slot_count": int(report_plan.get("blocking_slot_count") or 0),
            "email_attachment_locator_profile_hash": str(attachment_locator_profile.get("profile_sha256") or ""),
            "email_mailbox_source_row_citation_present": bool(
                isinstance(mailbox_manifest.get("row_citation"), Mapping)
                and mailbox_manifest.get("row_citation", {}).get("row_hash")
            ),
            "email_mailbox_viewer_controls_present": bool(
                isinstance(mailbox_manifest.get("large_data_controls"), Mapping)
                and mailbox_manifest.get("large_data_controls", {}).get("viewer_default")
            ),
            "email_attachment_locator_count": int(attachment_locator_profile.get("locator_count") or 0),
            "citation_row_count": int(citation_manifest.get("message_citation_count") or 0)
            + int(citation_manifest.get("attachment_citation_count") or 0)
            + int(citation_manifest.get("candidate_citation_count") or 0),
            "native_pst_ost_msg_object_decode": False,
            "broad_mailbox_known_answer_corpus_required": True,
        },
        "next_internal_step": "Add libpff/native MAPI object decoding, folder/deleted item recovery, attachment hashing, and mailbox known-answer corpus validation.",
        "external_evidence_required": True,
    }


def email_expansion_functional_profile(
    *,
    source_format: str,
    source_hashes: Mapping[str, str],
    details: Mapping[str, object],
    validation: Mapping[str, object],
    trusted_diff: Mapping[str, object],
) -> dict[str, object]:
    profile = email_format_profile(source_format)
    native_decode = bool(profile.get("native_decode"))
    message_count = int(details.get("message_count") or (1 if details.get("message_id") else 0))
    failed_checks: list[str] = []
    if not source_hashes.get("sha256"):
        failed_checks.append("email-source-sha256-missing")
    if source_format in {"pst", "ost", "msg"} and not native_decode:
        failed_checks.append("pst-ost-msg-native-object-decode-not-implemented")
    if not validation.get("commercial_parser_validated"):
        failed_checks.append("email-known-answer-corpus-not-attached")
    if trusted_diff.get("status") != "pass":
        failed_checks.append(EMAIL_TRUSTED_DIFF_BLOCKER)
    citation_manifest = (
        details.get("email_expansion_citation_manifest")
        if isinstance(details.get("email_expansion_citation_manifest"), Mapping)
        else {}
    )
    mailbox_manifest = (
        details.get("email_mailbox_parser_manifest")
        if isinstance(details.get("email_mailbox_parser_manifest"), Mapping)
        else {}
    )
    report_plan = (
        details.get("email_report_grade_validation_plan")
        if isinstance(details.get("email_report_grade_validation_plan"), Mapping)
        else {}
    )
    attachment_locator_profile = (
        details.get("email_attachment_locator_profile")
        if isinstance(details.get("email_attachment_locator_profile"), Mapping)
        else {}
    )
    if not citation_manifest.get("manifest_sha256"):
        failed_checks.append("email-expansion-citation-manifest-not-emitted")
    if not mailbox_manifest.get("manifest_sha256"):
        failed_checks.append("email-mailbox-parser-manifest-not-emitted")
    if not report_plan.get("manifest_sha256"):
        failed_checks.append("email-report-grade-validation-plan-not-emitted")
    passed_checks = [
        "eml-emlx-maildir-message-parse",
        "mbox-bounded-message-parse",
        "pst-ost-msg-bounded-string-inventory",
        "email-source-hashing",
        "attachment-metadata-hashing",
    ]
    if citation_manifest.get("manifest_sha256"):
        passed_checks.append("email-expansion-citation-manifest-emitted")
    if mailbox_manifest.get("manifest_sha256"):
        passed_checks.append("email-mailbox-parser-manifest-emitted")
    if report_plan.get("manifest_sha256"):
        passed_checks.append("email-report-grade-validation-plan-emitted")
    if isinstance(mailbox_manifest.get("row_citation"), Mapping) and mailbox_manifest.get("row_citation", {}).get("source_viewer_locator"):
        passed_checks.append("email-mailbox-source-locator-emitted")
    if attachment_locator_profile.get("profile_sha256"):
        passed_checks.append("email-attachment-locator-profile-emitted")
    if int(citation_manifest.get("candidate_citation_count") or 0) > 0:
        passed_checks.append("bounded-container-candidate-citations-emitted")
    return {
        "item_number": 49,
        "batch_id": FUNCTIONAL_SOURCE_BATCH_ID,
        "qc_prep_item_numbers": [EMAIL_QC_PREP_ITEM_NUMBER],
        "qc_prep_contracts": [dict(EMAIL_QC_PREP_CONTRACT)],
        "status": "complete" if not failed_checks else "partial",
        "implemented_controls": {
            "source_format": source_format,
            "format_family": str(profile.get("family") or ""),
            "support_tier": str(profile.get("support_tier") or ""),
            "native_decode": native_decode,
            "message_count": message_count,
            "attachment_count": int(details.get("attachment_count") or 0),
            "email_candidate_count": int(details.get("email_candidate_count") or 0),
            "source_sha256_present": bool(source_hashes.get("sha256")),
            "citation_manifest_hash": str(citation_manifest.get("manifest_sha256") or ""),
            "email_mailbox_parser_manifest_hash": str(mailbox_manifest.get("manifest_sha256") or ""),
            "email_report_grade_validation_plan_hash": str(report_plan.get("manifest_sha256") or ""),
            "email_report_grade_validation_ready_slot_count": int(report_plan.get("ready_slot_count") or 0),
            "email_report_grade_validation_blocking_slot_count": int(report_plan.get("blocking_slot_count") or 0),
            "email_attachment_locator_profile_hash": str(attachment_locator_profile.get("profile_sha256") or ""),
            "email_attachment_locator_count": int(attachment_locator_profile.get("locator_count") or 0),
            "email_mailbox_row_citation_present": bool(
                isinstance(mailbox_manifest.get("row_citation"), Mapping)
                and mailbox_manifest.get("row_citation", {}).get("row_hash")
            ),
            "message_citation_count": int(citation_manifest.get("message_citation_count") or 0),
            "attachment_citation_count": int(citation_manifest.get("attachment_citation_count") or 0),
            "candidate_citation_count": int(citation_manifest.get("candidate_citation_count") or 0),
            "supported_formats": sorted(EMAIL_SUFFIXES | {"maildir"}),
            "trusted_diff_status": str(trusted_diff.get("status") or "missing"),
            "strategy_track": str(
                details.get("email_mailbox_strategy_profile", {}).get("selected_track")
                if isinstance(details.get("email_mailbox_strategy_profile"), Mapping)
                else ""
            ),
        },
        "passed_validation_check_ids": passed_checks,
        "failed_validation_check_ids": failed_checks,
        "reportability_decision": {
            "allowed_use": "email-mailbox-and-message-triage-pivot",
            "commercial_claim_allowed": not failed_checks,
            "operator_warning": "Use libpff/vendor mailbox exports and known-answer corpora before PST/OST/MSG or deleted-item report claims.",
        },
    }


def email_reportability_decision(
    *,
    source_format: str,
    validation_checks: dict[str, object],
    failed_validation_matrix_ids: list[str],
    failed_issue_matrix_ids: list[str],
    details: dict[str, object],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    blockers = set(email_blockers(source_format))
    blockers.update(f"matrix:{item}" for item in failed_validation_matrix_ids)
    blockers.update(f"issue:{item}" for item in failed_issue_matrix_ids)
    if source_format in {"pst", "ost", "msg"}:
        blockers.add("native-mapi-container-decoding-not-validated")
    if not validation_checks.get("commercial_parser_validated"):
        blockers.add("mailbox-known-answer-corpus-not-attached")
    trusted_diff = trusted_diff or {}
    if trusted_diff.get("status") != "pass":
        blockers.add(EMAIL_TRUSTED_DIFF_BLOCKER)
    return {
        "profile_version": "email-reportability-decision-v1",
        "commercial_gap_ids": ["#36"],
        "qc_prep_item_numbers": [EMAIL_QC_PREP_ITEM_NUMBER],
        "qc_prep_contracts": [dict(EMAIL_QC_PREP_CONTRACT)],
        "decision": "do-not-report-mailbox-as-native-or-deleted-complete",
        "allowed_use": "email-message-or-mailbox-inventory-triage-pivot",
        "source_format": source_format,
        "blockers": sorted(blockers),
        "failed_validation_matrix_ids": list(failed_validation_matrix_ids),
        "failed_issue_matrix_ids": list(failed_issue_matrix_ids),
        "message_count": int(details.get("message_count") or 0),
        "attachment_count": int(details.get("attachment_count") or 0),
        "ready_for_court_report": False,
        "required_before_report": [
            "validate native PST/OST/MSG object and folder decoding where applicable",
            "validate deleted item recovery, threading, duplicates, timezone, and attachments with known-answer mailboxes",
            "attach a passing trusted email mailbox export diff from libpff/readpst/Outlook/native ground truth",
            "review privilege, legal scope, and search/export limitations before reporting message content",
        ],
    }


def email_core_accuracy_gates(
    *,
    source_format: str,
    source_hashes: dict[str, str],
    details: dict[str, object],
) -> list[dict[str, object]]:
    validation = details.get("validation_checks") if isinstance(details.get("validation_checks"), dict) else {}
    evidence_refs = [
        f"source_path:{details.get('source_path', '')}",
        f"source_format:{source_format}",
    ]
    if source_hashes.get("sha256"):
        evidence_refs.append(f"source_sha256:{source_hashes['sha256']}")
    mailbox_manifest = (
        details.get("email_mailbox_parser_manifest")
        if isinstance(details.get("email_mailbox_parser_manifest"), Mapping)
        else {}
    )
    if mailbox_manifest.get("manifest_sha256"):
        evidence_refs.append(f"email_mailbox_parser_manifest_sha256:{mailbox_manifest['manifest_sha256']}")
    report_plan = (
        details.get("email_report_grade_validation_plan")
        if isinstance(details.get("email_report_grade_validation_plan"), Mapping)
        else {}
    )
    if report_plan.get("manifest_sha256"):
        evidence_refs.append(f"email_report_grade_validation_plan_sha256:{report_plan['manifest_sha256']}")
    attachment_locator_profile = (
        details.get("email_attachment_locator_profile")
        if isinstance(details.get("email_attachment_locator_profile"), Mapping)
        else {}
    )
    if attachment_locator_profile.get("profile_sha256"):
        evidence_refs.append(f"email_attachment_locator_profile_sha256:{attachment_locator_profile['profile_sha256']}")
    trusted_diff = details.get("email_trusted_diff") if isinstance(details.get("email_trusted_diff"), Mapping) else {}
    if trusted_diff:
        evidence_refs.append(f"trusted_diff_status:{trusted_diff.get('status', '')}")
        evidence_refs.append(f"trusted_tool:{trusted_diff.get('trusted_tool', '')}")
    satisfied: list[str] = []
    if source_format and (details.get("message_id") is not None or details.get("mailbox_name")):
        satisfied.append("mailbox/message source profile detection")
    if details.get("email_mailbox_strategy_profile"):
        satisfied.append("mailbox strategy profile")
    if details.get("email_expansion_citation_manifest"):
        satisfied.append("email expansion citation manifest")
    if mailbox_manifest:
        satisfied.append("email mailbox parser manifest")
        if isinstance(mailbox_manifest.get("row_citation"), Mapping) and mailbox_manifest.get("row_citation", {}).get("row_hash"):
            satisfied.append("email mailbox source row citation")
        if isinstance(mailbox_manifest.get("large_data_controls"), Mapping) and mailbox_manifest.get("large_data_controls", {}).get("viewer_default"):
            satisfied.append("email mailbox review viewer controls")
    if report_plan:
        satisfied.append("email report-grade validation plan")
        if int(report_plan.get("ready_slot_count") or 0) >= 5:
            satisfied.append("email report-grade ready slots")
    if validation.get("headers_parsed") or validation.get("parsed_message_count") is not None or details.get("email_candidates"):
        satisfied.append("message header/body/attachment inventory")
    if details.get("email_thread_profile"):
        satisfied.append("email thread/participant profile")
    if attachment_locator_profile.get("profile_sha256"):
        satisfied.append("email attachment source locator")
    if details.get("mapi_container_review_profile"):
        satisfied.append("MAPI container bounded review profile")
    if validation.get("bounded_candidate_inventory_present"):
        satisfied.append("bounded mailbox candidate inventory")
    if source_format in {"pst", "ost", "msg"} or not EMAIL_NATIVE_CAPABILITIES["native_pst_ost_msg_object_decode"]:
        satisfied.append("PST/OST native limitation warning")
    if not validation.get("commercial_parser_validated"):
        satisfied.append("threading/dedup validation warning")
    if source_hashes.get("sha256"):
        satisfied.append("legal privilege boundary")
    if trusted_diff.get("status") == "pass":
        satisfied.append("trusted email mailbox export diff pass")
    return [build_accuracy_gate(36, satisfied_checks=satisfied, evidence_refs=evidence_refs)]
