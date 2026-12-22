"""Validation matrix, open issues and analyst review profile of a mail row."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from ..review import build_forensic_review
from .constants import (
    EMAIL_FORMAT_PROFILES,
    EMAIL_MAILBOX_STRATEGY_TRACKS,
    EMAIL_REPORT_GRADE_BLOCKERS,
    EMAIL_REQUIRED_TOOLS_BY_FORMAT,
    EMAIL_TRUSTED_DIFF_BLOCKER,
)
from .values import email_blockers, email_format_profile


def email_risk_flags(subject: str, body: str, attachments: list[dict[str, object]]) -> list[str]:
    lowered = f"{subject} {body}".lower()
    flags: list[str] = []
    if any(token in lowered for token in ("password", "otp", "invoice", "wire", "payment", "credential")):
        flags.append("sensitive-email-content")
    if attachments:
        flags.append("email-attachments")
    return flags


def email_validation_matrix(source_format: str, checks: dict[str, object]) -> list[dict[str, object]]:
    native_container = source_format in {"pst", "ost", "msg"}
    return [
        {
            "id": "source-hash-and-basic-parse",
            "label": "Source is hashed and basic email/mailbox fields are extracted",
            "passed": True,
            "severity": "critical",
        },
        {
            "id": "message-content-present",
            "label": "Message headers/body or mailbox candidates are present",
            "passed": bool(
                checks.get("headers_parsed")
                or checks.get("parsed_message_count")
                or checks.get("email_candidate_count")
                or checks.get("subject_candidate_count")
            ),
            "severity": "high",
        },
        {
            "id": "native-container-object-decode",
            "label": "PST/OST/MSG folder/message/deleted object model decoded",
            "passed": not native_container,
            "severity": "critical",
        },
        {
            "id": "thread-dedup-validation",
            "label": "Conversation threading, duplicates, timezone, and attachment behavior validated",
            "passed": False,
            "severity": "critical",
        },
    ]


def email_mailbox_strategy_profile(
    source_format: str,
    *,
    source_path: Path,
    message_count: int,
    attachment_count: int,
    validation_checks: Mapping[str, object],
) -> dict[str, object]:
    profile = email_format_profile(source_format)
    native_container = source_format in {"pst", "ost", "msg"}
    blockers = [
        "email-known-answer-corpus-not-attached",
        EMAIL_TRUSTED_DIFF_BLOCKER,
        "thread-dedup-timezone-validation-required",
    ]
    if native_container:
        blockers.extend(
            [
                "native-mapi-container-object-decode-not-implemented",
                "folder-tree-message-flags-deleted-items-not-validated",
            ]
        )
    if attachment_count or native_container:
        blockers.append("attachment-content-and-nested-message-validation-required")
    return {
        "profile_version": "email-mailbox-strategy-v1",
        "source_format": source_format,
        "source_name": source_path.name,
        "format_family": profile["family"],
        "support_tier": profile["support_tier"],
        "selected_track": EMAIL_MAILBOX_STRATEGY_TRACKS.get(source_format, "generic-mailbox-inventory-validation"),
        "native_object_decode_available": bool(profile["native_decode"]),
        "bounded_inventory_only": native_container,
        "message_count": int(message_count),
        "attachment_count": int(attachment_count),
        "required_tools": EMAIL_REQUIRED_TOOLS_BY_FORMAT.get(source_format, ["format-specific trusted parser/export"]),
        "message_content_reportable": False,
        "deleted_item_recovery_complete": False,
        "folder_hierarchy_complete": not native_container and source_format not in {"emlx", "maildir"},
        "commercial_parser_validated": bool(validation_checks.get("commercial_parser_validated")),
        "blockers": blockers,
        "required_before_report": [
            "attach a trusted mailbox export/native parser diff for selected rows",
            "validate folder hierarchy, deleted items, duplicates, threading, timezone, and attachments",
            "record privilege/scope review before exporting or reporting mailbox content",
            "preserve source hash and parser/tool version for every cited message",
        ],
    }


def email_report_grade_assessment(source_format: str) -> dict[str, object]:
    return {
        "status": "validation-required",
        "commercial_gap_ids": ["#36"],
        "source_format": source_format,
        "blockers": [*EMAIL_REPORT_GRADE_BLOCKERS, EMAIL_TRUSTED_DIFF_BLOCKER],
        "ready_for_court_report": False,
        "recommended_validation": [
            "Validate PST/OST/MSG content with a dedicated mailbox parser before report-grade conclusions.",
            "Review privilege/scope, threading, duplicate handling, and attachment extraction against known-answer mailboxes.",
        ],
    }


def email_issue_matrix(source_format: str) -> list[dict[str, object]]:
    profile = EMAIL_FORMAT_PROFILES.get(source_format, {})
    native_decode = bool(profile.get("native_decode"))
    is_mapi = source_format in {"pst", "ost", "msg"}
    return [
        {
            "id": "mime-structure-and-trace",
            "label": "MIME structure, headers, trace fields, and hidden timestamps are reviewed",
            "passed": source_format in {"eml", "emlx", "mbox", "maildir"},
            "severity": "critical",
        },
        {
            "id": "mapi-native-object-decode",
            "label": "PST/OST/MSG MAPI objects are natively decoded",
            "passed": False if is_mapi else native_decode,
            "severity": "critical" if is_mapi else "medium",
        },
        {
            "id": "corrupt-store-recovery",
            "label": "Corrupt/orphaned mailbox data is recovered and compared against alternate tools",
            "passed": False,
            "severity": "critical" if source_format in {"pst", "ost"} else "high",
        },
        {
            "id": "thread-and-dedup",
            "label": "Message-ID/In-Reply-To conversation graph and duplicate handling are validated",
            "passed": False,
            "severity": "high",
        },
        {
            "id": "auth-signature-crypto",
            "label": "DKIM/ARC/SPF plus S/MIME/OpenPGP state are validated where present",
            "passed": False,
            "severity": "high",
        },
        {
            "id": "attachment-extraction",
            "label": "Attachment bytes, hashes, nested messages, and privilege scope are validated",
            "passed": False,
            "severity": "critical",
        },
    ]


def email_forensic_review(*, source_format: str, primary_evidence: list[str]) -> dict[str, object]:
    return build_forensic_review(
        gap_id="#36",
        artifact_goal="Email mailbox/message parsing, attachment metadata, threading, and report-grade mailbox validation",
        primary_evidence=primary_evidence,
        validation_required=True,
        report_grade_assessment=email_report_grade_assessment(source_format),
        blockers=EMAIL_REPORT_GRADE_BLOCKERS,
        caveats=[
            "EML/MBOX rows are parsed for triage and require broad corpus validation for testimony.",
            "PST/OST/MSG rows are bounded candidate inventory until native mailbox object decoding is implemented.",
        ],
    )


def email_analyst_review_profile(
    *,
    artifact_type: str,
    source_format: str,
    source_hashes: Mapping[str, str],
    source_path: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    parser_manifest = (
        details.get("email_mailbox_parser_manifest")
        if isinstance(details.get("email_mailbox_parser_manifest"), Mapping)
        else {}
    )
    citation_manifest = (
        details.get("email_expansion_citation_manifest")
        if isinstance(details.get("email_expansion_citation_manifest"), Mapping)
        else {}
    )
    row_citation = parser_manifest.get("row_citation") if isinstance(parser_manifest.get("row_citation"), Mapping) else {}
    viewer_locator = (
        row_citation.get("source_viewer_locator")
        if isinstance(row_citation.get("source_viewer_locator"), Mapping)
        else {}
    )
    validation_checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    risk_flags = details.get("risk_flags") if isinstance(details.get("risk_flags"), list) else []
    return {
        "profile_version": "email-analyst-review-profile-v1",
        "gap_ids": ["#36"],
        "artifact_type": artifact_type,
        "source_format": source_format,
        "severity": "high" if risk_flags or source_format in {"pst", "ost", "msg"} else "medium",
        "summary": f"{artifact_type} / {source_format} / {details.get('subject') or details.get('mailbox_name') or 'mailbox row'}",
        "evidence_interpretation": "Mailbox/message metadata, attachment inventory, and review citation pivot",
        "not_proof_of": [
            "complete mailbox object decoding",
            "deleted item recovery",
            "privilege/scope review completion",
            "DKIM/ARC/SPF/S-MIME/OpenPGP validation",
            "thread/dedup correctness",
        ],
        "analyst_questions": [
            "Does this row match a trusted mailbox parser or native mail client export?",
            "Are timezone, message threading, duplicate suppression, and attachment hashes verified?",
            "Is any privileged or personal content in scope for review/export?",
            "Should this row be correlated with cloud, browser, file, or entity evidence?",
        ],
        "primary_pivots": [
            value
            for value in (
                str(details.get("message_id") or ""),
                str(details.get("subject") or ""),
                str(details.get("from") or ""),
                str(details.get("to") or ""),
                str(details.get("mailbox_name") or ""),
            )
            if value
        ][:8],
        "source_field_values": {
            "source_path": source_path,
            "source_sha256": source_hashes.get("sha256", ""),
            "source_format": source_format,
            "source_index": int(details.get("source_index") or 0),
            "message_id": str(details.get("message_id") or ""),
            "subject": str(details.get("subject") or ""),
            "mailbox_name": str(details.get("mailbox_name") or ""),
            "message_count": int(details.get("message_count") or 0),
            "attachment_count": int(details.get("attachment_count") or 0),
            "citation_manifest_sha256": str(citation_manifest.get("manifest_sha256") or ""),
            "parser_manifest_sha256": str(parser_manifest.get("manifest_sha256") or ""),
            "viewer": str(viewer_locator.get("viewer") or ""),
        },
        "correlation_targets": [
            "libpff/readpst/Outlook/native mailbox diff",
            "cloud provider mail export",
            "attachment hash/file viewer",
            "timeline and entity view",
            "privilege/scope review",
        ],
        "risk_tags": sorted(set(map(str, risk_flags)) | {"email-validation-required"}),
        "validation_required": True,
        "report_grade_ready": False,
        "validation_snapshot": dict(validation_checks),
        "commercial_blockers": email_blockers(source_format),
        "report_guidance": "Use as a mailbox review pivot until native/trusted-parser diff, attachment validation, and privilege-scope review are attached.",
    }
