"""Artifact records of one message and of one mailbox."""

from __future__ import annotations

from collections.abc import Mapping
from email.message import EmailMessage
from pathlib import Path

from ...core.models import ArtifactRecord
from .._shared import open_zone_labels
from .citations import (
    attach_email_attachment_locators,
    build_email_expansion_citation_manifest,
    email_attachment_locator_profile,
)
from .constants import (
    ATTACHMENT_HASH_BASIS,
    PARSER_VERSION,
    PROVIDER_NAME,
    SIGNATURE_LIMITATION,
)
from .message_parts import (
    attachment_limit_fields,
    attachment_summaries,
    email_thread_profile,
    message_body_summary,
    sender_address_type,
    unknown_body_charsets,
)
from .parser_manifest import build_email_mailbox_parser_manifest
from .values import email_risk_flags, header_value


def _citation_fields(
    facts: dict[str, object], *, path: Path, source_format: str, source_hashes: dict[str, str]
) -> dict[str, object]:
    """The citation manifests of a mail row, with their hashes."""
    source = {"source_format": source_format, "source_path": path, "source_hashes": source_hashes, "details": facts}
    citation_manifest = build_email_expansion_citation_manifest(**source)
    mailbox_manifest = build_email_mailbox_parser_manifest(**source)
    return {
        "email_expansion_citation_manifest": citation_manifest,
        "email_expansion_citation_manifest_hash": citation_manifest["manifest_sha256"],
        "email_mailbox_parser_manifest": mailbox_manifest,
        "email_mailbox_parser_manifest_hash": mailbox_manifest["manifest_sha256"],
    }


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
    path = path.resolve()
    source_path = str(path)
    body_preview, body_hash, body_truncated = message_body_summary(message)
    message_id = header_value(message, "Message-ID")
    attachments = attach_email_attachment_locators(
        path,
        source_hashes,
        source_format=source_format,
        message_index=source_index + 1,
        message_id=message_id,
        attachments=attachment_summaries(message, raw=raw, raw_offset=raw_offset),
    )
    attachment_locator_profile = email_attachment_locator_profile(
        source_path=path,
        source_hashes=source_hashes,
        source_format=source_format,
        message_index=source_index + 1,
        message_id=message_id,
        attachments=attachments,
    )
    thread_profile = email_thread_profile(message)
    subject = header_value(message, "Subject")
    sender = header_value(message, "From")
    recipients = header_value(message, "To")
    copied = header_value(message, "Cc")
    date = header_value(message, "Date")
    risk_flags = email_risk_flags(subject, body_preview, attachments)
    validation_checks = {
        "headers_parsed": True,
        "body_present": bool(body_preview),
        "attachment_metadata_only": True,
    }
    facts: dict[str, object] = {
        "artifact_type": "email-message",
        "source_path": source_path,
        "source_index": source_index,
        "message_id": message_id,
        "subject": subject,
        "from": sender,
        "to": recipients,
        "date": date,
        "body_sha256": body_hash,
        "attachment_count": len(attachments),
        "attachments": attachments,
    }
    details = {
        "parser": "email-artifacts",
        "parser_version": PARSER_VERSION,
        "source_path": source_path,
        "source_format": source_format,
        "source_index": source_index,
        "source_hashes": source_hashes,
        "message_id": message_id,
        "thread_parent_id": header_value(message, "In-Reply-To"),
        "subject": subject,
        "from": sender,
        "address_type": sender_address_type(sender),
        "to": recipients,
        "cc": copied,
        "bcc": header_value(message, "Bcc"),
        "date": date,
        "sent_at": thread_profile["date_utc"],
        **open_zone_labels({name: thread_profile["date_utc"] for name in ("sent_at", "date")}, ("sent_at", "date")),
        "body_preview": body_preview,
        "body_sha256": body_hash,
        "body_truncated": body_truncated,
        **unknown_body_charsets(message),
        "attachment_count": len(attachments),
        "attachments": attachments,
        **attachment_limit_fields(message, attachments),
        "attachment_hash_basis_definitions": dict(ATTACHMENT_HASH_BASIS) if attachments else {},
        "email_attachment_locator_profile": attachment_locator_profile,
        "email_thread_profile": thread_profile,
        "validation_checks": validation_checks,
        **_citation_fields(facts, path=path, source_format=source_format, source_hashes=source_hashes),
        "legal_limitations": [SIGNATURE_LIMITATION],
        "risk_flags": risk_flags,
        **(extra_details or {}),
    }
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="email-message",
        path=source_path,
        supported=True,
        details=details,
    )


def build_mailbox_record(
    path: Path,
    source_hashes: dict[str, str],
    *,
    source_format: str,
    message_count: int | None,
    validation_checks: dict[str, object],
    extra_details: dict[str, object] | None = None,
) -> ArtifactRecord:
    extra_details = extra_details or {}
    path = path.resolve()
    source_path = str(path)
    facts: dict[str, object] = {
        "artifact_type": "email-mailbox",
        "source_path": source_path,
        "mailbox_name": path.name,
        "message_count": message_count,
        **extra_details,
    }
    details = {
        "parser": "email-artifacts",
        "parser_version": PARSER_VERSION,
        "source_path": source_path,
        "source_format": source_format,
        "source_hashes": source_hashes,
        "mailbox_name": path.name,
        "message_count": message_count,
        "validation_checks": validation_checks,
        **_citation_fields(facts, path=path, source_format=source_format, source_hashes=source_hashes),
        "legal_warning": "Mailbox artifacts may contain privileged or personal communications. Review authorization and scope before analysis or export.",
        "reporting_guidance": "Use bounded container candidates as triage pivots; validate PST/OST/MSG content with a dedicated mailbox parser before testimony.",
        **extra_details,
    }
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="email-mailbox",
        path=source_path,
        supported=True,
        details=details,
    )
