"""Artifact records of one message and of one mailbox."""

from __future__ import annotations

from collections.abc import Mapping
from email.message import EmailMessage
from pathlib import Path

from ...core.models import ArtifactRecord
from .citations import (
    attach_email_attachment_locators,
    build_email_expansion_citation_manifest,
    email_attachment_locator_profile,
)
from .constants import (
    ATTACHMENT_HASH_BASIS,
    EMAIL_NATIVE_CAPABILITIES,
    PARSER_VERSION,
    PROVIDER_NAME,
)
from .message_parts import (
    attachment_summaries,
    email_thread_profile,
    message_body_summary,
    sender_address_type,
)
from .parser_manifest import (
    build_email_mailbox_parser_manifest,
    build_email_report_grade_validation_plan,
)
from .reportability import email_commercial_uplift_evidence, email_core_accuracy_gates
from .review import (
    email_analyst_review_profile,
    email_forensic_review,
    email_issue_matrix,
    email_mailbox_strategy_profile,
    email_report_grade_assessment,
    email_risk_flags,
    email_validation_matrix,
)
from .values import email_blockers, email_format_profile, header_value


def build_message_record(
    path: Path,
    source_hashes: dict[str, str],
    source_index: int,
    message: EmailMessage,
    *,
    source_format: str,
    raw: bytes | None = None,
    raw_offset: int = 0,
    extra_details: Mapping[str, object] | None = None,
) -> ArtifactRecord:
    """``raw`` are the exact bytes ``message`` was parsed from, starting ``raw_offset`` bytes into the source
    file; with them an enclosed message attachment is hashed as stored in the source."""
    body_preview, body_hash, body_truncated = message_body_summary(message)
    attachments = attach_email_attachment_locators(
        path,
        source_hashes,
        source_format=source_format,
        message_index=source_index + 1,
        message_id=header_value(message, "Message-ID"),
        attachments=attachment_summaries(message, raw=raw, raw_offset=raw_offset),
    )
    attachment_locator_profile = email_attachment_locator_profile(
        source_path=path,
        source_hashes=source_hashes,
        source_format=source_format,
        message_index=source_index + 1,
        message_id=header_value(message, "Message-ID"),
        attachments=attachments,
    )
    thread_profile = email_thread_profile(message)
    validation_checks = {
        "headers_parsed": True,
        "body_present": bool(body_preview),
        "attachment_metadata_only": True,
        "thread_profile_emitted": True,
        "commercial_parser_validated": False,
    }
    strategy_profile = email_mailbox_strategy_profile(
        source_format,
        source_path=path,
        message_count=1,
        attachment_count=len(attachments),
        validation_checks=validation_checks,
    )
    citation_manifest = build_email_expansion_citation_manifest(
        source_format=source_format,
        source_path=path,
        source_hashes=source_hashes,
        details={
            "source_index": source_index,
            "message_id": header_value(message, "Message-ID"),
            "subject": header_value(message, "Subject"),
            "from": header_value(message, "From"),
            "to": header_value(message, "To"),
            "date": header_value(message, "Date"),
            "body_sha256": body_hash,
            "attachment_count": len(attachments),
            "attachments": attachments,
            "email_thread_profile": thread_profile,
        },
    )
    mailbox_manifest = build_email_mailbox_parser_manifest(
        source_format=source_format,
        source_path=path,
        source_hashes=source_hashes,
        details={
            "artifact_type": "email-message",
            "source_index": source_index,
            "message_id": header_value(message, "Message-ID"),
            "subject": header_value(message, "Subject"),
            "from": header_value(message, "From"),
            "to": header_value(message, "To"),
            "cc": header_value(message, "Cc"),
            "date": header_value(message, "Date"),
            "body_sha256": body_hash,
            "attachment_count": len(attachments),
            "attachments": attachments,
            "email_attachment_locator_profile": attachment_locator_profile,
            "email_thread_profile": thread_profile,
            "email_expansion_citation_manifest": citation_manifest,
            "validation_checks": validation_checks,
        },
    )
    report_plan = build_email_report_grade_validation_plan(
        source_format=source_format,
        source_path=path,
        source_hashes=source_hashes,
        details={
            "artifact_type": "email-message",
            "source_index": source_index,
            "message_id": header_value(message, "Message-ID"),
            "subject": header_value(message, "Subject"),
            "from": header_value(message, "From"),
            "to": header_value(message, "To"),
            "date": header_value(message, "Date"),
            "body_sha256": body_hash,
            "attachment_count": len(attachments),
            "attachments": attachments,
            "email_attachment_locator_profile": attachment_locator_profile,
            "email_thread_profile": thread_profile,
            "email_expansion_citation_manifest": citation_manifest,
            "email_mailbox_parser_manifest": mailbox_manifest,
            "validation_checks": validation_checks,
        },
    )
    details = {
        "parser": "email-artifacts",
        "parser_version": PARSER_VERSION,
        "source_path": str(path.resolve()),
        "source_format": source_format,
        "source_index": source_index,
        "source_hashes": source_hashes,
        "message_id": header_value(message, "Message-ID"),
        "thread_parent_id": header_value(message, "In-Reply-To"),
        "subject": header_value(message, "Subject"),
        "from": header_value(message, "From"),
        "address_type": sender_address_type(header_value(message, "From")),
        "to": header_value(message, "To"),
        "cc": header_value(message, "Cc"),
        "date": header_value(message, "Date"),
        "body_preview": body_preview,
        "body_sha256": body_hash,
        "body_truncated": body_truncated,
        "attachment_count": len(attachments),
        "attachments": attachments,
        "attachment_hash_basis_definitions": dict(ATTACHMENT_HASH_BASIS) if attachments else {},
        "email_attachment_locator_profile": attachment_locator_profile,
        "email_thread_profile": thread_profile,
        "validation_checks": validation_checks,
        "email_mailbox_strategy_profile": strategy_profile,
        "email_expansion_citation_manifest": citation_manifest,
        "email_expansion_citation_manifest_hash": citation_manifest["manifest_sha256"],
        "email_mailbox_parser_manifest": mailbox_manifest,
        "email_mailbox_parser_manifest_hash": mailbox_manifest["manifest_sha256"],
        "email_report_grade_validation_plan": report_plan,
        "email_report_grade_validation_plan_hash": report_plan["manifest_sha256"],
        "email_validation_matrix": email_validation_matrix(source_format, {"headers_parsed": True, "body_present": bool(body_preview)}),
        "email_report_grade_assessment": email_report_grade_assessment(source_format),
        "commercial_uplift_evidence": email_commercial_uplift_evidence(
            source_format=source_format,
            source_hashes=source_hashes,
            details={
                "source_path": str(path.resolve()),
                "source_index": source_index,
                "message_id": header_value(message, "Message-ID"),
                "subject": header_value(message, "Subject"),
                "attachment_count": len(attachments),
                "email_attachment_locator_profile": attachment_locator_profile,
                "email_expansion_citation_manifest": citation_manifest,
                "email_mailbox_parser_manifest": mailbox_manifest,
                "email_report_grade_validation_plan": report_plan,
                "email_thread_profile": thread_profile,
                "validation_checks": validation_checks,
                "email_mailbox_strategy_profile": strategy_profile,
            },
        ),
        "email_native_capabilities": dict(EMAIL_NATIVE_CAPABILITIES),
        "email_format_profile": email_format_profile(source_format),
        "email_issue_matrix": email_issue_matrix(source_format),
        "core_accuracy_gates": email_core_accuracy_gates(
            source_format=source_format,
            source_hashes=source_hashes,
            details={
                "source_path": str(path.resolve()),
                "source_index": source_index,
                "message_id": header_value(message, "Message-ID"),
                "subject": header_value(message, "Subject"),
                "body_sha256": body_hash,
                "attachments": attachments,
                "email_attachment_locator_profile": attachment_locator_profile,
                "email_expansion_citation_manifest": citation_manifest,
                "email_mailbox_parser_manifest": mailbox_manifest,
                "email_report_grade_validation_plan": report_plan,
                "email_thread_profile": thread_profile,
                "validation_checks": validation_checks,
                "email_mailbox_strategy_profile": strategy_profile,
            },
        ),
        "forensic_review": email_forensic_review(
            source_format=source_format,
            primary_evidence=[
                f"message_id={header_value(message, 'Message-ID')}",
                f"subject={header_value(message, 'Subject')}",
                f"from={header_value(message, 'From')}",
                f"attachments={len(attachments)}",
            ],
        ),
        "email_analyst_review_profile": email_analyst_review_profile(
            artifact_type="email-message",
            source_format=source_format,
            source_hashes=source_hashes,
            source_path=str(path.resolve()),
            details={
                "source_index": source_index,
                "message_id": header_value(message, "Message-ID"),
                "subject": header_value(message, "Subject"),
                "from": header_value(message, "From"),
                "to": header_value(message, "To"),
                "attachment_count": len(attachments),
                "email_attachment_locator_profile": attachment_locator_profile,
                "risk_flags": email_risk_flags(header_value(message, "Subject"), body_preview, attachments),
                "email_expansion_citation_manifest": citation_manifest,
                "email_mailbox_parser_manifest": mailbox_manifest,
                "validation_checks": validation_checks,
                "email_thread_profile": thread_profile,
            },
        ),
        "commercial_gap_ids": ["#36"],
        "commercial_grade_ready": False,
        "commercial_grade_blockers": email_blockers(source_format),
        "risk_flags": email_risk_flags(header_value(message, "Subject"), body_preview, attachments),
        **(extra_details or {}),
    }
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="email-message",
        path=str(path.resolve()),
        supported=True,
        details=details,
    )


def build_mailbox_record(
    path: Path,
    source_hashes: dict[str, str],
    *,
    source_format: str,
    message_count: int,
    validation_checks: dict[str, object],
    extra_details: dict[str, object] | None = None,
) -> ArtifactRecord:
    strategy_profile = email_mailbox_strategy_profile(
        source_format,
        source_path=path,
        message_count=message_count,
        attachment_count=int((extra_details or {}).get("attachment_count") or 0),
        validation_checks=validation_checks,
    )
    detail_seed = {
        "mailbox_name": path.name,
        "message_count": message_count,
        "validation_checks": validation_checks,
        **(extra_details or {}),
    }
    citation_manifest = build_email_expansion_citation_manifest(
        source_format=source_format,
        source_path=path,
        source_hashes=source_hashes,
        details=detail_seed,
    )
    mailbox_manifest = build_email_mailbox_parser_manifest(
        source_format=source_format,
        source_path=path,
        source_hashes=source_hashes,
        details={
            "artifact_type": "email-mailbox",
            "mailbox_name": path.name,
            "message_count": message_count,
            "email_expansion_citation_manifest": citation_manifest,
            "validation_checks": validation_checks,
            **(extra_details or {}),
        },
    )
    report_plan = build_email_report_grade_validation_plan(
        source_format=source_format,
        source_path=path,
        source_hashes=source_hashes,
        details={
            "artifact_type": "email-mailbox",
            "mailbox_name": path.name,
            "message_count": message_count,
            "email_expansion_citation_manifest": citation_manifest,
            "email_mailbox_parser_manifest": mailbox_manifest,
            "validation_checks": validation_checks,
            **(extra_details or {}),
        },
    )
    details = {
        "parser": "email-artifacts",
        "parser_version": PARSER_VERSION,
        "source_path": str(path.resolve()),
        "source_format": source_format,
        "source_hashes": source_hashes,
        "mailbox_name": path.name,
        "message_count": message_count,
        "validation_checks": validation_checks,
        "email_mailbox_strategy_profile": strategy_profile,
        "email_expansion_citation_manifest": citation_manifest,
        "email_expansion_citation_manifest_hash": citation_manifest["manifest_sha256"],
        "email_mailbox_parser_manifest": mailbox_manifest,
        "email_mailbox_parser_manifest_hash": mailbox_manifest["manifest_sha256"],
        "email_report_grade_validation_plan": report_plan,
        "email_report_grade_validation_plan_hash": report_plan["manifest_sha256"],
        "email_validation_matrix": email_validation_matrix(source_format, validation_checks),
        "email_report_grade_assessment": email_report_grade_assessment(source_format),
        "commercial_uplift_evidence": email_commercial_uplift_evidence(
            source_format=source_format,
            source_hashes=source_hashes,
            details={
                "source_path": str(path.resolve()),
                "mailbox_name": path.name,
                "message_count": message_count,
                "email_expansion_citation_manifest": citation_manifest,
                "email_mailbox_parser_manifest": mailbox_manifest,
                "email_report_grade_validation_plan": report_plan,
                "validation_checks": validation_checks,
                "email_mailbox_strategy_profile": strategy_profile,
                **(extra_details or {}),
            },
        ),
        "email_native_capabilities": dict(EMAIL_NATIVE_CAPABILITIES),
        "email_format_profile": email_format_profile(source_format),
        "email_issue_matrix": email_issue_matrix(source_format),
        "core_accuracy_gates": email_core_accuracy_gates(
            source_format=source_format,
            source_hashes=source_hashes,
            details={
                "source_path": str(path.resolve()),
                "mailbox_name": path.name,
                "message_count": message_count,
                "email_expansion_citation_manifest": citation_manifest,
                "email_mailbox_parser_manifest": mailbox_manifest,
                "email_report_grade_validation_plan": report_plan,
                "validation_checks": validation_checks,
                "email_mailbox_strategy_profile": strategy_profile,
                **(extra_details or {}),
            },
        ),
        "forensic_review": email_forensic_review(
            source_format=source_format,
            primary_evidence=[
                f"mailbox={path.name}",
                f"message_count={message_count}",
                f"source_format={source_format}",
            ],
        ),
        "email_analyst_review_profile": email_analyst_review_profile(
            artifact_type="email-mailbox",
            source_format=source_format,
            source_hashes=source_hashes,
            source_path=str(path.resolve()),
            details={
                "mailbox_name": path.name,
                "message_count": message_count,
                "email_expansion_citation_manifest": citation_manifest,
                "email_mailbox_parser_manifest": mailbox_manifest,
                "validation_checks": validation_checks,
                "email_mailbox_strategy_profile": strategy_profile,
                **(extra_details or {}),
            },
        ),
        "commercial_gap_ids": ["#36"],
        "commercial_grade_ready": False,
        "commercial_grade_blockers": email_blockers(source_format),
        "legal_warning": "Mailbox artifacts may contain privileged or personal communications. Review authorization and scope before analysis or export.",
        "reporting_guidance": "Use bounded container candidates as triage pivots; validate PST/OST/MSG content with a dedicated mailbox parser before testimony.",
    }
    if extra_details:
        details.update(extra_details)
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="email-mailbox",
        path=str(path.resolve()),
        supported=True,
        details=details,
    )
