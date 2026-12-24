"""Email attachment proof package and its manifest."""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Mapping, Sequence
from pathlib import Path

from fastapi import HTTPException

from ....artifacts.email import attachment_payloads
from ....core.evidence_text import quote_path as quote
from ....core.mail_decoding import header_text
from ..constants import (
    EMAIL_ATTACHMENT_EXPORT_MAX_BYTES,
    EMAIL_PREVIEW_MESSAGE_MAX_BYTES,
    VIEWER_WORKFLOW_GAP_IDS,
)
from ..helpers import (
    compute_hashes_for_bytes,
    optional_int_for_api,
    stable_payload_sha256,
)
from ..viewer_core import viewer_workflow_reportability_decision
from .messages import (
    is_cut_part,
    read_email_messages_with_diagnostics,
    read_mbox_message,
)
from .report_grade import (
    build_email_viewer_report_grade_validation_plan,
    email_viewer_core_accuracy_gates,
)


def email_attachment_package_profile(
    *,
    run_id: str | None,
    source_path: Path,
    messages: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    quoted_path = quote(str(source_path))
    links = []
    for message in messages:
        message_index = optional_int_for_api(message.get("index")) or 0
        attachments = message.get("attachments") if isinstance(message.get("attachments"), Sequence) else []
        for attachment in attachments:
            if not isinstance(attachment, Mapping):
                continue
            attachment_index = optional_int_for_api(attachment.get("index")) or 0
            links.append(
                {
                    "message_index": message_index,
                    "attachment_index": attachment_index,
                    "filename": str(attachment.get("filename") or ""),
                    "size": optional_int_for_api(attachment.get("size")) or 0,
                    "sha256": str(attachment.get("sha256") or ""),
                    "package_url": (
                        f"/api/runs/{run_id}/source-email-attachment?path={quoted_path}&message_index={message_index}&attachment_index={attachment_index}"
                        if run_id and message_index and attachment_index
                        else None
                    ),
                }
            )
    return {
        "profile_version": "email-attachment-package-profile-v1",
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["email"]],
        "endpoint": "/api/runs/{run_id}/source-email-attachment",
        "attachment_count": len(links),
        "links": links[:50],
        "max_inline_content_bytes": EMAIL_ATTACHMENT_EXPORT_MAX_BYTES,
        "supports_hash_inventory": True,
        "supports_bounded_content_export": True,
        "native_pst_ost_msg_supported": False,
        "report_use_warning": "Validate attachment hashes and mailbox/thread reconstruction with a trusted mailbox parser before report-grade use.",
    }


def build_email_attachment_package(
    *,
    run_id: str,
    source_path: Path,
    suffix: str,
    message_index: int,
    attachment_index: int,
    include_content: bool,
) -> dict[str, object]:
    try:
        sources, diagnostics = read_email_messages_with_diagnostics(source_path, suffix)
    except OSError as exc:
        raise HTTPException(status_code=400, detail=f"Email attachment package failed: {exc}") from exc
    source = sources[message_index - 1] if message_index <= len(sources) else None
    if source is None and suffix == ".mbox":
        source = read_mbox_message(source_path, message_index)
    if source is None:
        detail = (
            "message_index not found within bounded email parse"
            if diagnostics.get("source_truncated") or diagnostics.get("message_limit_reached")
            else "message_index not found"
        )
        raise HTTPException(status_code=404, detail=detail)
    message = source.message
    attachments = attachment_payloads(message, raw=source.raw, raw_offset=source.raw_offset)
    if attachment_index > len(attachments):
        raise HTTPException(status_code=404, detail="attachment_index not found")
    part, payload, provenance = attachments[attachment_index - 1]
    if is_cut_part(source, part):
        raise HTTPException(
            status_code=422,
            detail=(
                f"메일이 뷰어 해석 한도({EMAIL_PREVIEW_MESSAGE_MAX_BYTES:,}바이트)를 넘어 이 첨부가 중간에서 잘렸습니다. "
                "잘린 바이트의 해시는 내보내지 않습니다. 메일 원본을 여세요."
            ),
        )
    hashes = compute_hashes_for_bytes(payload)
    content_b64 = ""
    content_status = "not-requested"
    if include_content:
        if len(payload) > EMAIL_ATTACHMENT_EXPORT_MAX_BYTES:
            content_status = "too-large"
        else:
            content_b64 = base64.b64encode(payload).decode("ascii")
            content_status = "included-base64"
    citation_id = hashlib.sha256(
        f"{run_id}|{source_path}|{message_index}|{attachment_index}|{hashes['sha256']}".encode("utf-8", "surrogatepass")
    ).hexdigest()[:16]
    proof_manifest = build_email_attachment_proof_manifest(
        source_path=source_path,
        message_index=message_index,
        attachment_index=attachment_index,
        filename=part.get_filename() or "",
        content_type=part.get_content_type(),
        size=len(payload),
        hashes=hashes,
        content_status=content_status,
        citation_id=citation_id,
    )
    cited_messages = [
        {
            "index": message_index,
            "from": header_text(message, "from"),
            "subject": header_text(message, "subject"),
            "attachment_count": 1,
        }
    ]
    validation_plan = build_email_viewer_report_grade_validation_plan(
        context="email-attachment-package",
        source_path=source_path,
        messages=cited_messages,
        conversation={"threads": []},
        attachment_manifest=proof_manifest,
        content_status=content_status,
        copy_safe_citation_ready=True,
    )
    core_accuracy_gates = email_viewer_core_accuracy_gates(
        source_path=source_path,
        messages=cited_messages,
        conversation={"threads": []},
        attachment_manifest=proof_manifest,
        validation_plan=validation_plan,
    )
    return {
        "command": "source-email-attachment",
        "profile_version": "email-attachment-package-v1",
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["email"]],
        "citation_id": citation_id,
        "path": str(source_path),
        "name": source_path.name,
        "message_index": message_index,
        "attachment_index": attachment_index,
        "filename": part.get_filename() or "",
        "content_type": part.get_content_type(),
        "content_id": header_text(part, "content-id"),
        "size": len(payload),
        "hashes": hashes,
        **provenance,
        "content_status": content_status,
        "content_base64": content_b64,
        "max_inline_content_bytes": EMAIL_ATTACHMENT_EXPORT_MAX_BYTES,
        "email_parse_diagnostics": diagnostics,
        "email_attachment_proof_manifest": proof_manifest,
        "email_attachment_proof_manifest_hash": proof_manifest["manifest_hash"],
        "email_viewer_report_grade_validation_plan": validation_plan,
        "email_viewer_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
        "copy_safe_citation": {
            "text": (
                f"Source={source_path.name}; message_index={message_index}; attachment_index={attachment_index}; "
                f"filename={part.get_filename() or ''}; size={len(payload)}; sha256={hashes['sha256']}; citation_id={citation_id}"
            ),
            "redacts_full_path": True,
        },
        "reportability_decision": viewer_workflow_reportability_decision(
            item_number=55,
            component="email-attachment-package",
            blockers=[
                "trusted-mailbox-thread-export-required-before-court-use",
                "native-pst-ost-msg-attachment-extraction-not-implemented",
                "deleted-mailbox-item-recovery-not-implemented",
            ],
            controls={
                "hashes": True,
                "bounded_content_export": include_content and content_status == "included-base64",
                "max_inline_content_bytes": EMAIL_ATTACHMENT_EXPORT_MAX_BYTES,
                "native_pst_ost_msg": False,
                "email_parse_diagnostics": diagnostics,
                "email_viewer_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
                "email_viewer_report_grade_ready_slot_count": validation_plan["ready_slot_count"],
                "email_viewer_report_grade_blocking_slot_count": validation_plan["blocking_slot_count"],
            },
        ),
        "core_accuracy_gates": core_accuracy_gates,
    }


def build_email_attachment_proof_manifest(
    *,
    source_path: Path,
    message_index: int,
    attachment_index: int,
    filename: str,
    content_type: str,
    size: int,
    hashes: Mapping[str, str],
    content_status: str,
    citation_id: str,
) -> dict[str, object]:
    attachment_core = {
        "message_index": message_index,
        "attachment_index": attachment_index,
        "filename": filename,
        "content_type": content_type,
        "size": size,
        "sha256": str(hashes.get("sha256") or ""),
        "content_status": content_status,
    }
    manifest_core: dict[str, object] = {
        "manifest_version": "email-attachment-proof-manifest-v1",
        "item_number": 55,
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["email"]],
        "citation_id": citation_id,
        "path": str(source_path),
        "attachment": attachment_core,
        "attachment_hash": stable_payload_sha256(attachment_core),
        "source_viewer_locator": {
            "viewer": "source-email-attachment",
            "path": str(source_path),
            "message_index": message_index,
            "attachment_index": attachment_index,
            "open_action": "open-email-attachment-citation-package",
        },
        "blockers": [
            "trusted-mailbox-thread-export-required-before-court-use",
            "native-pst-ost-msg-attachment-extraction-not-implemented",
            "deleted-mailbox-item-recovery-not-implemented",
        ],
        "commercial_claim_allowed": False,
    }
    return {**manifest_core, "manifest_hash": stable_payload_sha256(manifest_core)}
