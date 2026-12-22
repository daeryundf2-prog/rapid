"""Parser manifest and report-grade validation plan of a mailbox or message."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from .._shared import sha256_text
from .constants import (
    CONTAINER_SCAN_LIMIT,
    EMAIL_ATTACHMENT_PREVIEW_BYTES,
    EMAIL_MAILBOX_STRATEGY_TRACKS,
    EMAIL_QC_PREP_CONTRACT,
    EMAIL_QC_PREP_GOAL,
    EMAIL_QC_PREP_ITEM_NUMBER,
    EMAIL_REPORT_GRADE_VALIDATION_BLOCKERS,
    EMAIL_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    MAX_CONTAINER_CANDIDATES,
    MAX_MBOX_MESSAGES,
)
from .values import email_blockers, email_format_profile, stable_email_sha256


def build_email_mailbox_parser_manifest(
    *,
    source_format: str,
    source_path: Path,
    source_hashes: Mapping[str, str],
    details: Mapping[str, object],
) -> dict[str, object]:
    """#36 source manifest for mailbox/message review and court-citation boundaries."""
    artifact_type = str(details.get("artifact_type") or "email-mailbox")
    validation = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    citation_manifest = (
        details.get("email_expansion_citation_manifest")
        if isinstance(details.get("email_expansion_citation_manifest"), Mapping)
        else {}
    )
    attachment_locator_profile = (
        details.get("email_attachment_locator_profile")
        if isinstance(details.get("email_attachment_locator_profile"), Mapping)
        else {}
    )
    thread_profile = (
        details.get("email_thread_profile") if isinstance(details.get("email_thread_profile"), Mapping) else {}
    )
    mapi_profile = (
        details.get("mapi_container_review_profile")
        if isinstance(details.get("mapi_container_review_profile"), Mapping)
        else {}
    )
    email_candidates = details.get("email_candidates") if isinstance(details.get("email_candidates"), list) else []
    subject_candidates = details.get("subject_candidates") if isinstance(details.get("subject_candidates"), list) else []
    message_payload = {
        "artifact_type": artifact_type,
        "source_format": source_format,
        "source_path": str(source_path.resolve()),
        "source_sha256": source_hashes.get("sha256", ""),
        "source_index": details.get("source_index"),
        "message_id": str(details.get("message_id") or ""),
        "mailbox_name": str(details.get("mailbox_name") or source_path.name),
        "subject_sha256": sha256_text(str(details.get("subject") or "")) if details.get("subject") else "",
        "body_sha256": str(details.get("body_sha256") or ""),
        "attachment_count": int(details.get("attachment_count") or 0),
        "message_count": int(details.get("message_count") or (1 if details.get("message_id") else 0)),
    }
    native_container = source_format in {"pst", "ost", "msg"}
    manifest: dict[str, object] = {
        "manifest_version": "email-mailbox-parser-manifest-v1",
        "item_number": 36,
        "batch_id": "commercial-uplift-036-040",
        "gap_id": "#36",
        "qc_prep_item_number": EMAIL_QC_PREP_ITEM_NUMBER,
        "qc_prep_item_goal": EMAIL_QC_PREP_GOAL,
        "qc_prep_contract": dict(EMAIL_QC_PREP_CONTRACT),
        "artifact_type": artifact_type,
        "source_format": source_format,
        "format_family": email_format_profile(source_format)["family"],
        "support_tier": email_format_profile(source_format)["support_tier"],
        "source_path": str(source_path.resolve()),
        "source_sha256": source_hashes.get("sha256", ""),
        "row_citation": {
            **message_payload,
            "row_hash": stable_email_sha256(message_payload),
            "source_viewer_locator": {
                "viewer": "email-message-row" if artifact_type == "email-message" else "email-mailbox-inventory",
                "source_path": str(source_path.resolve()),
                "source_index": details.get("source_index"),
                "message_id": str(details.get("message_id") or ""),
                "mailbox_name": str(details.get("mailbox_name") or source_path.name),
            },
        },
        "parser_tracks": [
            {
                "track": EMAIL_MAILBOX_STRATEGY_TRACKS.get(source_format, "generic-mailbox-inventory-validation"),
                "status": "implemented" if not native_container else "bounded-inventory-only",
                "reportable_as": "triage-message-or-mailbox-inventory",
            },
            {
                "track": "native-pst-ost-msg-object-decode",
                "status": "external-parser-or-native-decoder-required" if native_container else "not-required-for-format",
                "reportable_as": "not-native-mapi-complete",
            },
            {
                "track": "deleted-thread-attachment-known-answer-validation",
                "status": "known-answer-required",
                "reportable_as": "not-deleted-or-thread-complete",
            },
        ],
        "message_review": {
            "present": artifact_type == "email-message",
            "message_id": str(details.get("message_id") or ""),
            "thread_root_id": str(thread_profile.get("thread_root_id") or ""),
            "normalized_subject": str(thread_profile.get("normalized_subject") or ""),
            "participant_count": int(thread_profile.get("participant_count") or 0),
            "date_utc": str(thread_profile.get("date_utc") or ""),
            "body_hash_present": bool(details.get("body_sha256")),
            "attachment_count": int(details.get("attachment_count") or 0),
            "attachment_metadata_only": bool(validation.get("attachment_metadata_only", True)),
        },
        "mailbox_review": {
            "present": artifact_type == "email-mailbox",
            "mailbox_name": str(details.get("mailbox_name") or source_path.name),
            "message_count": int(details.get("message_count") or 0),
            "candidate_email_count": int(details.get("email_candidate_count") or len(email_candidates)),
            "candidate_subject_count": int(details.get("subject_candidate_count") or len(subject_candidates)),
            "mapi_container_review_profile_present": bool(mapi_profile),
            "bounded_inventory_only": native_container,
            "folder_candidate_count": int(mapi_profile.get("folder_path_candidate_count") or 0),
            "deleted_item_hint_count": int(mapi_profile.get("deleted_item_hint_count") or 0),
        },
        "citation_manifest": {
            "manifest_sha256": str(citation_manifest.get("manifest_sha256") or ""),
            "message_citation_count": int(citation_manifest.get("message_citation_count") or 0),
            "attachment_citation_count": int(citation_manifest.get("attachment_citation_count") or 0),
            "candidate_citation_count": int(citation_manifest.get("candidate_citation_count") or 0),
        },
        "attachment_locator_profile": {
            "profile_sha256": str(attachment_locator_profile.get("profile_sha256") or ""),
            "locator_count": int(attachment_locator_profile.get("locator_count") or 0),
            "preview_bytes_per_attachment": int(
                attachment_locator_profile.get("preview_bytes_per_attachment") or EMAIL_ATTACHMENT_PREVIEW_BYTES
            ),
            "endpoint": str(attachment_locator_profile.get("endpoint") or "/api/runs/{run_id}/source-email-attachment"),
            "export_warning": str(attachment_locator_profile.get("export_warning") or ""),
        },
        "validation": {
            "source_hash_present": bool(source_hashes.get("sha256")),
            "headers_or_candidates_present": bool(
                validation.get("headers_parsed")
                or validation.get("parsed_message_count")
                or validation.get("bounded_candidate_inventory_present")
            ),
            "thread_profile_emitted": bool(thread_profile) or artifact_type == "email-mailbox",
            "trusted_mailbox_diff_attached": False,
            "native_pst_ost_msg_decode_complete": False,
            "deleted_item_recovery_complete": False,
            "commercial_grade": False,
        },
        "large_data_controls": {
            "metadata_collapsed_by_default": True,
            "viewer_default": "threaded-email-or-bounded-mailbox-review",
            "max_mbox_messages": MAX_MBOX_MESSAGES,
            "container_scan_limit": CONTAINER_SCAN_LIMIT,
            "max_container_candidates": MAX_CONTAINER_CANDIDATES,
            "body_preview_hash_only_for_reporting": True,
        },
        "commercial_blockers": email_blockers(source_format),
        "required_before_report": [
            "attach a trusted mailbox export/native parser diff for each reported message or mailbox",
            "validate thread graph, duplicate handling, timezone interpretation, and attachment bytes",
            "validate PST/OST/MSG folder tree, deleted/recoverable items, and MAPI properties where applicable",
            "review privilege/scope before exporting or citing mailbox content",
        ],
        "reporting_status": "email-review-ready-not-commercial-grade",
    }
    manifest["manifest_sha256"] = stable_email_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_email_report_grade_validation_plan(
    *,
    source_format: str,
    source_path: Path,
    source_hashes: Mapping[str, str],
    details: Mapping[str, object],
) -> dict[str, object]:
    """Report-grade evidence contract for #36 without overstating native mailbox support."""
    artifact_type = str(details.get("artifact_type") or "email-mailbox")
    validation = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    mailbox_manifest = (
        details.get("email_mailbox_parser_manifest")
        if isinstance(details.get("email_mailbox_parser_manifest"), Mapping)
        else {}
    )
    citation_manifest = (
        details.get("email_expansion_citation_manifest")
        if isinstance(details.get("email_expansion_citation_manifest"), Mapping)
        else {}
    )
    thread_profile = (
        details.get("email_thread_profile") if isinstance(details.get("email_thread_profile"), Mapping) else {}
    )
    attachment_locator_profile = (
        details.get("email_attachment_locator_profile")
        if isinstance(details.get("email_attachment_locator_profile"), Mapping)
        else {}
    )
    mapi_profile = (
        details.get("mapi_container_review_profile")
        if isinstance(details.get("mapi_container_review_profile"), Mapping)
        else {}
    )
    row_citation = mailbox_manifest.get("row_citation") if isinstance(mailbox_manifest.get("row_citation"), Mapping) else {}
    row_locator = (
        row_citation.get("source_viewer_locator")
        if isinstance(row_citation.get("source_viewer_locator"), Mapping)
        else {}
    )
    native_container = source_format in {"pst", "ost", "msg"}

    def slot(
        slot_id: str,
        status: str,
        *,
        description: str,
        evidence_ref: str = "",
        blocking: bool = False,
        blocker_id: str = "",
    ) -> dict[str, object]:
        return {
            "id": slot_id,
            "status": status,
            "description": description,
            "evidence_ref": evidence_ref,
            "blocking": blocking,
            "blocker_id": blocker_id,
        }

    row_hash = str(row_citation.get("row_hash") or "")
    message_or_candidate_present = bool(
        validation.get("headers_parsed")
        or validation.get("parsed_message_count")
        or validation.get("bounded_candidate_inventory_present")
        or details.get("email_candidates")
        or details.get("subject_candidates")
    )
    thread_slot_status = "complete" if thread_profile else ("not-applicable" if artifact_type == "email-mailbox" else "missing")
    mapi_slot_status = "complete" if native_container and mapi_profile else ("not-applicable" if not native_container else "missing")
    body_hash_policy_ready = bool(
        isinstance(mailbox_manifest.get("large_data_controls"), Mapping)
        and mailbox_manifest.get("large_data_controls", {}).get("body_preview_hash_only_for_reporting")
    )
    attachment_locator_count = int(attachment_locator_profile.get("locator_count") or 0)
    evidence_slots = [
        slot(
            "source-mailbox-hash-integrity",
            "complete" if source_hashes.get("sha256") else "missing",
            description="Original message/mailbox source hash is recorded for report provenance.",
            evidence_ref=f"source_sha256:{source_hashes.get('sha256', '')}",
        ),
        slot(
            "message-or-mailbox-row-citation",
            "complete" if row_hash else "missing",
            description="Stable row citation hash and source viewer locator are available.",
            evidence_ref=f"row_hash:{row_hash}",
        ),
        slot(
            "header-body-attachment-inventory",
            "complete" if message_or_candidate_present else "missing",
            description="Headers/body hash/attachment metadata or bounded mailbox candidates are inventoried.",
            evidence_ref=f"validation_checks:{stable_email_sha256(dict(validation)) if validation else ''}",
        ),
        slot(
            "thread-participant-profile",
            thread_slot_status,
            description="Message-ID, References/In-Reply-To, normalized subject, participants, and UTC date are available for threaded review where applicable.",
            evidence_ref=f"thread_root_id:{thread_profile.get('thread_root_id', '')}",
        ),
        slot(
            "bounded-mapi-inventory-boundary",
            mapi_slot_status,
            description="PST/OST/MSG native decode is not claimed; bounded MAPI candidate inventory and limitation state are explicit.",
            evidence_ref=f"mapi_profile:{mapi_profile.get('profile_version', '')}",
        ),
        slot(
            "source-viewer-locator",
            "complete" if row_locator else "missing",
            description="Reviewer can jump back to the message row or bounded mailbox inventory row.",
            evidence_ref=f"viewer:{row_locator.get('viewer', '')}",
        ),
        slot(
            "hash-only-body-policy",
            "complete" if body_hash_policy_ready else "missing",
            description="Body preview is treated as review aid; reporting should carry hashes/citations rather than raw bulk content by default.",
            evidence_ref=f"mailbox_manifest:{mailbox_manifest.get('manifest_sha256', '')}",
        ),
        slot(
            "attachment-source-locator",
            "complete" if attachment_locator_count else ("not-applicable" if artifact_type == "email-mailbox" else "missing"),
            description="Attachment source-viewer locators and bounded preview hashes are available when attachments exist.",
            evidence_ref=f"attachment_locator_count:{attachment_locator_count}",
        ),
        slot(
            "trusted-mailbox-export-native-diff",
            "pending-cross-tool-validate",
            description="Rapid rows must match libpff/readpst/Outlook/Purview/native mailbox rows before report-grade claims.",
            evidence_ref="email_trusted_diff",
            blocking=True,
            blocker_id="trusted-email-mailbox-export-native-diff-required",
        ),
        slot(
            "native-mapi-object-decoding",
            "external-native-parser-required" if native_container else "not-applicable",
            description="PST/OST/MSG folder tree, message flags, properties, embedded attachments, and sync state need native or trusted-export decoding.",
            evidence_ref=source_format,
            blocking=native_container,
            blocker_id="native-mapi-object-decoding-or-trusted-export-required" if native_container else "",
        ),
        slot(
            "deleted-item-recovery-corpus",
            "external-corpus-required",
            description="Deleted/recoverable/orphaned item behavior must be validated with known-answer mailboxes.",
            evidence_ref="known-answer-mailbox-corpus",
            blocking=True,
            blocker_id="deleted-item-recovery-corpus-required",
        ),
        slot(
            "thread-dedup-timezone-corpus",
            "external-corpus-required",
            description="Thread graph, duplicate handling, and timezone interpretation need known-answer validation.",
            evidence_ref="known-answer-thread-corpus",
            blocking=True,
            blocker_id="thread-dedup-timezone-corpus-required",
        ),
        slot(
            "attachment-byte-validation",
            "external-corpus-required",
            description="Attachment bytes, nested messages, hashes, and extraction paths need trusted mailbox validation.",
            evidence_ref="known-answer-attachment-corpus",
            blocking=True,
            blocker_id="attachment-byte-validation-required",
        ),
        slot(
            "auth-signature-crypto-validation",
            "external-corpus-required",
            description="DKIM/ARC/SPF plus S/MIME/OpenPGP state must be validated before authentication or crypto conclusions.",
            evidence_ref="auth-signature-crypto-corpus",
            blocking=True,
            blocker_id="auth-signature-crypto-validation-required",
        ),
        slot(
            "privilege-scope-review",
            "legal-review-required",
            description="Mailbox content may be privileged or out of scope; authority and redaction review must be attached.",
            evidence_ref="analyst-privilege-scope-review",
            blocking=True,
            blocker_id="privilege-scope-review-required",
        ),
        slot(
            "independent-mailbox-review",
            "external-review-required",
            description="Independent reviewer/lab signoff is required for commercial-grade mailbox claims.",
            evidence_ref="independent-review",
            blocking=True,
            blocker_id="independent-mailbox-review-required",
        ),
    ]
    ready_slot_count = sum(1 for item in evidence_slots if item["status"] == "complete")
    blocking_slot_count = sum(1 for item in evidence_slots if item.get("blocking"))
    plan: dict[str, object] = {
        "profile_version": EMAIL_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 36,
        "batch_id": "commercial-uplift-036-040",
        "gap_id": "#36",
        "qc_prep_item_number": EMAIL_QC_PREP_ITEM_NUMBER,
        "qc_prep_item_goal": EMAIL_QC_PREP_GOAL,
        "artifact_type": artifact_type,
        "source_format": source_format,
        "format_family": email_format_profile(source_format)["family"],
        "support_tier": email_format_profile(source_format)["support_tier"],
        "source_path": str(source_path.resolve()),
        "source_sha256": source_hashes.get("sha256", ""),
        "mailbox_parser_manifest_sha256": str(mailbox_manifest.get("manifest_sha256") or ""),
        "citation_manifest_sha256": str(citation_manifest.get("manifest_sha256") or ""),
        "target_capability": "full mailbox folder/message/header/attachment/thread/deleted-item parser",
        "validation_status": "report-validation-blocked",
        "commercial_grade": False,
        "ready_slot_count": ready_slot_count,
        "blocking_slot_count": blocking_slot_count,
        "evidence_slots": evidence_slots,
        "validation_commands": [
            {
                "id": "source-email-manifest",
                "command": "rapidtriage artifacts <case-root> --kind email --output email-artifacts.json",
                "purpose": "Generate source hashes, parser manifests, row citations, and review pivots.",
            },
            {
                "id": "email-external-parse",
                "command": "rapidtriage email-external-parse <pst|ost|msg> --output-dir <out>",
                "purpose": "Capture libpff/readpst/Outlook/Purview external parser evidence when available.",
            },
            {
                "id": "trusted-mailbox-diff",
                "command": "rapidtriage cross-tool-validate --family email --rapid email-artifacts.json --trusted <trusted-export.json>",
                "purpose": "Diff Rapid email rows against trusted mailbox/native export rows.",
            },
            {
                "id": "mailbox-known-answer-run",
                "command": "rapidtriage commercial-readiness --validation-package <mailbox-known-answer.json> --json",
                "purpose": "Prove deleted items, threading, timezone, attachment, and MAPI semantics on known-answer corpora.",
            },
            {
                "id": "privilege-scope-review",
                "command": "case review mark --artifact <row> --status scoped-reviewed",
                "purpose": "Attach authorization, privilege/scope decision, and redaction note before report export.",
            },
        ],
        "blockers": list(EMAIL_REPORT_GRADE_VALIDATION_BLOCKERS),
        "report_guidance": [
            "Use current rows as triage and review pivots until all blocking slots are satisfied.",
            "Do not claim native PST/OST/MSG object completeness from bounded string inventory.",
            "Carry source hash, row citation hash, parser version, trusted diff, and privilege review into report exhibits.",
        ],
    }
    plan["manifest_sha256"] = stable_email_sha256(
        {key: value for key, value in plan.items() if key != "manifest_sha256"}
    )
    return plan
