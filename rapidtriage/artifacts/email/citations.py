"""Attachment and container citations with their viewer locators."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from .._shared import sha256_text
from .constants import (
    CONTAINER_SCAN_LIMIT,
    EMAIL_ATTACHMENT_PREVIEW_BYTES,
    FUNCTIONAL_SOURCE_BATCH_ID,
    MAX_CONTAINER_CANDIDATES,
    MAX_MBOX_MESSAGES,
)
from .values import stable_email_sha256


def attach_email_attachment_locators(
    source_path: Path,
    source_hashes: Mapping[str, str],
    *,
    source_format: str,
    message_index: int,
    message_id: str,
    attachments: list[dict[str, object]],
) -> list[dict[str, object]]:
    output: list[dict[str, object]] = []
    for fallback_index, attachment in enumerate(attachments, start=1):
        attachment_index = int(attachment.get("index") or fallback_index)
        locator = email_attachment_source_viewer_locator(
            source_path=source_path,
            source_hashes=source_hashes,
            source_format=source_format,
            message_index=message_index,
            message_id=message_id,
            attachment_index=attachment_index,
            attachment=attachment,
        )
        output.append(
            {
                **attachment,
                "index": attachment_index,
                "source_viewer_locator": locator,
                "email_attachment_locator": locator,
                "locator_sha256": locator["locator_sha256"],
            }
        )
    return output


def email_attachment_source_viewer_locator(
    *,
    source_path: Path,
    source_hashes: Mapping[str, str],
    source_format: str,
    message_index: int,
    message_id: str,
    attachment_index: int,
    attachment: Mapping[str, object],
) -> dict[str, object]:
    payload: dict[str, object] = {
        "profile_version": "email-attachment-source-viewer-locator-v1",
        "qc_prep_item": 10,
        "viewer": "source-email-attachment",
        "source_path": str(source_path.resolve()),
        "source_format": source_format,
        "source_sha256": source_hashes.get("sha256", ""),
        "message_index": message_index,
        "message_id": str(message_id or ""),
        "attachment_index": attachment_index,
        "filename": str(attachment.get("filename") or ""),
        "content_type": str(attachment.get("content_type") or ""),
        "size": int(attachment.get("size") or 0),
        "sha256": str(attachment.get("sha256") or ""),
        "hash_basis": str(attachment.get("hash_basis") or ""),
        "bounded_preview_bytes": int(attachment.get("bounded_preview_bytes") or 0),
        "bounded_preview_hex": str(attachment.get("bounded_preview_hex") or ""),
        "bounded_preview_sha256": str(attachment.get("bounded_preview_sha256") or ""),
        "bounded_preview_truncated": bool(attachment.get("bounded_preview_truncated")),
        "export_warning": str(
            attachment.get("export_warning")
            or "Attachment export must be validated against source mailbox before report-grade use."
        ),
        "endpoint": "/api/runs/{run_id}/source-email-attachment",
        "include_content_default": False,
        "bounded_content_export_only": True,
        "native_pst_ost_msg_supported": False,
        "required_before_report": [
            "verify source mailbox hash",
            "open attachment package endpoint and compare attachment hash",
            "validate thread/message identity with trusted mailbox parser",
            "review legal privilege/scope before exporting content",
        ],
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "trusted-mailbox-attachment-diff-required",
            "native-pst-ost-msg-attachment-extraction-not-implemented",
            "deleted-mailbox-attachment-recovery-not-implemented",
        ],
    }
    payload["locator_sha256"] = stable_email_sha256(payload)
    return payload


def email_attachment_locator_profile(
    *,
    source_path: Path,
    source_hashes: Mapping[str, str],
    source_format: str,
    message_index: int,
    message_id: str,
    attachments: list[Mapping[str, object]],
) -> dict[str, object]:
    locators = [
        dict(attachment.get("source_viewer_locator") or {})
        for attachment in attachments
        if isinstance(attachment.get("source_viewer_locator"), Mapping)
    ]
    payload: dict[str, object] = {
        "profile_version": "email-attachment-locator-profile-v1",
        "qc_prep_item": 10,
        "source_path": str(source_path.resolve()),
        "source_format": source_format,
        "source_sha256": source_hashes.get("sha256", ""),
        "message_index": message_index,
        "message_id": str(message_id or ""),
        "attachment_count": len(attachments),
        "locator_count": len(locators),
        "locators": locators[:100],
        "max_locator_count": 100,
        "preview_bytes_per_attachment": EMAIL_ATTACHMENT_PREVIEW_BYTES,
        "endpoint": "/api/runs/{run_id}/source-email-attachment",
        "export_warning": "Attachment content export is bounded and disabled by default; cite hashes and validate mailbox provenance before report-grade use.",
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "trusted-mailbox-attachment-diff-required",
            "native-pst-ost-msg-attachment-extraction-not-implemented",
            "deleted-mailbox-attachment-recovery-not-implemented",
        ],
    }
    payload["profile_sha256"] = stable_email_sha256(payload)
    return payload


def build_email_expansion_citation_manifest(
    *,
    source_format: str,
    source_path: Path,
    source_hashes: Mapping[str, str],
    details: Mapping[str, object],
) -> dict[str, object]:
    message_citations: list[dict[str, object]] = []
    if details.get("message_id") is not None or details.get("subject") is not None:
        message_payload = {
            "source_format": source_format,
            "source_path": str(source_path.resolve()),
            "source_sha256": source_hashes.get("sha256", ""),
            "source_index": details.get("source_index"),
            "message_id": str(details.get("message_id") or ""),
            "subject": str(details.get("subject") or ""),
            "subject_sha256": sha256_text(str(details.get("subject") or "")) if details.get("subject") else "",
            "from": str(details.get("from") or ""),
            "to": str(details.get("to") or ""),
            "date": str(details.get("date") or ""),
            "body_sha256": str(details.get("body_sha256") or ""),
            "attachment_count": int(details.get("attachment_count") or 0),
        }
        message_citations.append(
            {
                **message_payload,
                "row_hash": stable_email_sha256(message_payload),
                "source_viewer_locator": {
                    "viewer": "email-message",
                    "source_path": str(source_path.resolve()),
                    "source_index": details.get("source_index"),
                    "message_id": str(details.get("message_id") or ""),
                },
                "validation_status": "message-citation-candidate",
            }
        )
    attachment_citations = [
        email_attachment_citation(
            source_path=source_path,
            source_hashes=source_hashes,
            attachment=item,
            attachment_index=index,
            message_index=int(details.get("source_index") or 0) + 1,
            message_id=str(details.get("message_id") or ""),
        )
        for index, item in enumerate(details.get("attachments") or [], start=1)
        if isinstance(item, Mapping)
    ]
    candidate_citations = email_container_candidate_citations(
        source_path=source_path,
        source_hashes=source_hashes,
        details=details,
    )
    manifest: dict[str, object] = {
        "manifest_version": "email-expansion-citation-manifest-v1",
        "item_number": 49,
        "batch_id": FUNCTIONAL_SOURCE_BATCH_ID,
        "gap_id": "#49",
        "commercial_gap_ids": ["#36", "#49"],
        "source_format": source_format,
        "source_path": str(source_path.resolve()),
        "source_sha256": source_hashes.get("sha256", ""),
        "mailbox_name": str(details.get("mailbox_name") or source_path.name),
        "message_count": int(details.get("message_count") or len(message_citations)),
        "message_citation_count": len(message_citations),
        "attachment_citation_count": len(attachment_citations),
        "candidate_citation_count": len(candidate_citations),
        "message_citations": message_citations,
        "attachment_citations": attachment_citations,
        "candidate_citations": candidate_citations,
        "large_data_controls": {
            "max_mbox_messages": MAX_MBOX_MESSAGES,
            "container_scan_limit": CONTAINER_SCAN_LIMIT,
            "max_container_candidates": MAX_CONTAINER_CANDIDATES,
            "native_mapi_decode_claimed": False,
            "candidate_rows_bounded": len(candidate_citations) >= MAX_CONTAINER_CANDIDATES,
        },
        "review_workflow": {
            "default_view": "thread-or-candidate-list",
            "metadata_collapsed_by_default": True,
            "source_viewer": "email-or-bounded-container",
            "required_before_report": [
                "open the original message or trusted mailbox export row before final citation",
                "validate PST/OST/MSG rows with libpff/readpst/Outlook/Purview or equivalent trusted export",
                "validate threading, deduplication, attachments, and deleted item semantics with known-answer mailboxes",
                "review legal privilege and scope before exporting mailbox content",
            ],
        },
        "validation_status": "implemented-validation-required",
    }
    manifest["manifest_sha256"] = stable_email_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def email_attachment_citation(
    *,
    source_path: Path,
    source_hashes: Mapping[str, str],
    attachment: Mapping[str, object],
    attachment_index: int,
    message_index: int,
    message_id: str,
) -> dict[str, object]:
    locator = (
        dict(attachment.get("source_viewer_locator"))
        if isinstance(attachment.get("source_viewer_locator"), Mapping)
        else email_attachment_source_viewer_locator(
            source_path=source_path,
            source_hashes=source_hashes,
            source_format=source_path.suffix.lower().lstrip("."),
            message_index=message_index,
            message_id=message_id,
            attachment_index=attachment_index,
            attachment=attachment,
        )
    )
    payload = {
        "source_path": str(source_path.resolve()),
        "source_sha256": source_hashes.get("sha256", ""),
        "source_index": attachment_index - 1,
        "message_index": message_index,
        "message_id": str(message_id or ""),
        "attachment_index": attachment_index,
        "filename": str(attachment.get("filename") or ""),
        "content_type": str(attachment.get("content_type") or ""),
        "size": int(attachment.get("size") or 0),
        "sha256": str(attachment.get("sha256") or ""),
        "hash_basis": str(attachment.get("hash_basis") or ""),
        "bounded_preview_sha256": str(attachment.get("bounded_preview_sha256") or ""),
        "bounded_preview_bytes": int(attachment.get("bounded_preview_bytes") or 0),
        "export_warning": str(attachment.get("export_warning") or ""),
    }
    return {
        **payload,
        "row_hash": stable_email_sha256(payload),
        "source_viewer_locator": locator,
        "validation_status": "attachment-metadata-citation-candidate",
    }


def email_container_candidate_citations(
    *,
    source_path: Path,
    source_hashes: Mapping[str, str],
    details: Mapping[str, object],
) -> list[dict[str, object]]:
    citations: list[dict[str, object]] = []
    for candidate_type, key in (("email", "email_candidates"), ("subject", "subject_candidates"), ("string", "string_candidates")):
        for index, value in enumerate(details.get(key) or []):
            if len(citations) >= MAX_CONTAINER_CANDIDATES:
                return citations
            text = str(value or "")
            payload = {
                "candidate_type": candidate_type,
                "candidate_index": index,
                "preview": text[:240],
                "value_sha256": sha256_text(text) if text else "",
                "source_path": str(source_path.resolve()),
                "source_sha256": source_hashes.get("sha256", ""),
                "source_format": source_path.suffix.lower().lstrip("."),
            }
            citations.append(
                {
                    **payload,
                    "row_hash": stable_email_sha256(payload),
                    "source_viewer_locator": {
                        "viewer": "bounded-container-string",
                        "source_path": str(source_path.resolve()),
                        "candidate_type": candidate_type,
                        "candidate_index": index,
                        "offset_known": False,
                    },
                    "validation_status": "bounded-container-candidate",
                }
            )
    return citations
