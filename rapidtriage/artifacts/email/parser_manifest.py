"""Parser manifest of a mailbox or message: its citation and viewer locator."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from .._shared import sha256_text, stable_json_sha256


def build_email_mailbox_parser_manifest(
    *,
    source_format: str,
    source_path: Path,
    source_hashes: Mapping[str, str],
    details: Mapping[str, object],
) -> dict[str, object]:
    """Where the mailbox or message stands in the evidence."""
    artifact_type = str(details.get("artifact_type") or "email-mailbox")
    message_payload = {
        "artifact_type": artifact_type,
        "source_format": source_format,
        "source_path": str(source_path),
        "source_sha256": source_hashes.get("sha256", ""),
        "source_index": details.get("source_index"),
        "message_id": str(details.get("message_id") or ""),
        "mailbox_name": str(details.get("mailbox_name") or source_path.name),
        "subject_sha256": sha256_text(str(details.get("subject") or "")) if details.get("subject") else "",
        "body_sha256": str(details.get("body_sha256") or ""),
        "attachment_count": int(details.get("attachment_count") or 0),
        "message_count": int(details.get("message_count") or (1 if details.get("message_id") else 0)),
    }
    manifest: dict[str, object] = {
        "manifest_version": "email-mailbox-parser-manifest-v1",
        "artifact_type": artifact_type,
        "source_format": source_format,
        "source_path": str(source_path),
        "source_sha256": source_hashes.get("sha256", ""),
        "row_citation": {
            **message_payload,
            "row_hash": stable_json_sha256(message_payload),
            "source_viewer_locator": {
                "viewer": "email-message-row" if artifact_type == "email-message" else "email-mailbox-inventory",
                "source_path": str(source_path),
                "source_index": details.get("source_index"),
                "message_id": str(details.get("message_id") or ""),
                "mailbox_name": str(details.get("mailbox_name") or source_path.name),
            },
        },
    }
    manifest["manifest_sha256"] = stable_json_sha256(manifest)
    return manifest
