"""Conversation threads, viewer payload and manifest of an email source."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path

from ..constants import (
    EMAIL_PREVIEW_MESSAGE_LIMIT,
    EMAIL_VIEWER_TRUSTED_DIFF_BLOCKER,
    VIEWER_WORKFLOW_GAP_IDS,
)
from ..helpers import stable_payload_sha256
from .messages import parsed_message_date


def _thread_root(key: str, parents: Mapping[str, str | None], roots: dict[str, str]) -> str:
    """Resolve each unambiguous parent once. Only cycle members can name the cycle."""
    path: dict[str, int] = {}
    while key not in roots and (parent := parents.get(key)) and parent != key:
        if key in path:
            key = min(node for node, index in path.items() if index >= path[key])
            break
        path[key] = len(path)
        key = parent
    root = roots.get(key, key)
    for node in path:
        roots[node] = root
    return root


def build_email_threads(messages: list[dict[str, object]]) -> list[dict[str, object]]:
    keys = [email_thread_key(message) for message in messages]
    parents: dict[str, str | None] = {}
    for message, key in zip(messages, keys):
        identifier = str(message.get("message_id") or "").strip()
        if identifier:
            parents[identifier] = key if identifier not in parents else None
    roots: dict[str, str] = {}
    buckets: dict[str, list[dict[str, object]]] = {}
    for message, key in zip(messages, keys):
        buckets.setdefault(_thread_root(key, parents, roots), []).append(message)
    threads = []
    # Mailbox order is storage order (a Sent folder exported first puts the reply before the
    # original); a conversation's first → last and its message order follow the parsed Date header.
    buckets = {key: sorted(rows, key=message_date_sort_key) for key, rows in buckets.items()}
    for key, rows in sorted(buckets.items(), key=lambda item: (thread_sort_date(item[1]), item[0])):
        root = next((row for row in rows if str(row.get("message_id") or "").strip() == key), rows[0])
        blind = sorted({str(row["bcc"]) for row in rows if row.get("bcc")})
        threads.append(
            {
                "thread_id": hashlib.sha256(key.encode("utf-8", "surrogatepass")).hexdigest()[:16],
                "subject": root.get("subject") or "(no subject)",
                "message_count": len(rows),
                "participants": sorted({str(row[k]) for row in rows for k in ("from", "to", "cc", "bcc") if row.get(k)}),
                **({"bcc_participants": blind} if blind else {}),
                "message_indices": [int(row["index"]) for row in rows if isinstance(row.get("index"), int)],
                "first_date": rows[0].get("date") or "",
                "last_date": rows[-1].get("date") or "",
                "attachment_count": sum(int(row.get("attachment_count") or 0) for row in rows),
            }
        )
    return threads


def build_email_conversation_viewer(
    messages: list[dict[str, object]],
    threads: list[dict[str, object]],
) -> dict[str, object]:
    message_by_index = {int(message["index"]): message for message in messages if isinstance(message.get("index"), int)}
    thread_rows = []
    for thread in threads:
        indices = [int(index) for index in thread.get("message_indices", []) if isinstance(index, int)]
        rows = [message_by_index[index] for index in indices if index in message_by_index]
        thread_rows.append(
            {
                "thread_id": thread.get("thread_id"),
                "subject": thread.get("subject"),
                "message_count": len(rows),
                "participants": thread.get("participants", []),
                **({"bcc_participants": thread["bcc_participants"]} if thread.get("bcc_participants") else {}),
                "first_date": thread.get("first_date", ""),
                "last_date": thread.get("last_date", ""),
                "attachment_count": thread.get("attachment_count", 0),
                "message_order": [
                    {
                        "index": row.get("index"),
                        "date": row.get("date", ""),
                        "from": row.get("from", ""),
                        "to": row.get("to", ""),
                        "subject": row.get("subject", ""),
                        "message_id": row.get("message_id", ""),
                        "reply_to": row.get("in_reply_to", ""),
                    }
                    for row in rows
                ],
                "validation_checks": {
                    "message_id_present": all(bool(row.get("message_id")) for row in rows) if rows else False,
                    "reply_headers_present": any(bool(row.get("in_reply_to") or row.get("references")) for row in rows),
                    "body_preview_present": any(bool(row.get("body_preview")) for row in rows),
                    "attachment_inventory_present": any(int(row.get("attachment_count") or 0) > 0 for row in rows),
                    "mailbox_known_answer_validated": False,
                },
            }
        )
    return {
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["email"]],
        "thread_count": len(thread_rows),
        "threads": thread_rows,
        "review_hint": "Review thread order, participants, attachments, and source message headers before reporting email conversation conclusions.",
    }


def build_email_conversation_manifest(
    *,
    source_path: Path,
    messages: Sequence[Mapping[str, object]],
    conversation: Mapping[str, object],
    attachment_profile: Mapping[str, object],
) -> dict[str, object]:
    message_entries: list[dict[str, object]] = []
    for message in messages[:EMAIL_PREVIEW_MESSAGE_LIMIT]:
        body_preview = str(message.get("body_preview") or "")
        attachments = message.get("attachments") if isinstance(message.get("attachments"), Sequence) else []
        attachment_rows = [
            {
                "index": attachment.get("index"),
                "filename": str(attachment.get("filename") or ""),
                "content_type": str(attachment.get("content_type") or ""),
                "size": attachment.get("size"),
                "sha256": str(attachment.get("sha256") or ""),
            }
            for attachment in attachments
            if isinstance(attachment, Mapping)
        ]
        message_core = {
            "index": message.get("index"),
            "subject": str(message.get("subject") or ""),
            "from": str(message.get("from") or ""),
            "to": str(message.get("to") or ""),
            "cc": str(message.get("cc") or ""),
            **({"bcc": str(message["bcc"])} if message.get("bcc") else {}),
            "date": str(message.get("date") or ""),
            "message_id": str(message.get("message_id") or ""),
            "in_reply_to": str(message.get("in_reply_to") or ""),
            "references_sha256": hashlib.sha256(str(message.get("references") or "").encode("utf-8", errors="replace")).hexdigest(),
            "body_preview_sha256": hashlib.sha256(body_preview.encode("utf-8", errors="replace")).hexdigest() if body_preview else "",
            "attachment_count": int(message.get("attachment_count") or 0),
            "attachments": attachment_rows,
        }
        message_entries.append({**message_core, "message_hash": stable_payload_sha256(message_core)})
    thread_entries: list[dict[str, object]] = []
    threads = conversation.get("threads") if isinstance(conversation.get("threads"), Sequence) else []
    for thread in threads:
        if not isinstance(thread, Mapping):
            continue
        thread_core = {
            "thread_id": str(thread.get("thread_id") or ""),
            "subject": str(thread.get("subject") or ""),
            "message_count": int(thread.get("message_count") or 0),
            "participants": list(thread.get("participants") or []),
            **({"bcc_participants": thread["bcc_participants"]} if thread.get("bcc_participants") else {}),
            "first_date": str(thread.get("first_date") or ""),
            "last_date": str(thread.get("last_date") or ""),
            "attachment_count": int(thread.get("attachment_count") or 0),
            "message_order": [
                {
                    "index": row.get("index"),
                    "date": str(row.get("date") or ""),
                    "message_id": str(row.get("message_id") or ""),
                    "reply_to": str(row.get("reply_to") or ""),
                }
                for row in thread.get("message_order", [])
                if isinstance(row, Mapping)
            ],
        }
        thread_entries.append({**thread_core, "thread_hash": stable_payload_sha256(thread_core)})
    manifest_core: dict[str, object] = {
        "manifest_version": "email-conversation-source-manifest-v1",
        "item_number": 55,
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["email"]],
        "path": str(source_path),
        "name": source_path.name,
        "message_count": len(messages),
        "bounded_message_count": len(message_entries),
        "thread_count": len(thread_entries),
        "message_hash_count": sum(1 for message in message_entries if message.get("message_hash")),
        "thread_hash_count": sum(1 for thread in thread_entries if thread.get("thread_hash")),
        "attachment_package_count": int(attachment_profile.get("attachment_count") or 0),
        "source_viewer_locator": {
            "viewer": "source-email-conversation",
            "path": str(source_path),
            "open_action": "open-email-conversation-thread-view",
        },
        "messages": message_entries,
        "threads": thread_entries,
        "blockers": [
            "native-pst-ost-msg-conversation-view-not-implemented",
            "deleted-mailbox-item-recovery-not-implemented",
            EMAIL_VIEWER_TRUSTED_DIFF_BLOCKER,
        ],
        "commercial_claim_allowed": False,
    }
    return {**manifest_core, "manifest_hash": stable_payload_sha256(manifest_core)}


def email_thread_key(message: Mapping[str, object]) -> str:
    """The conversation a message belongs to: the root message's own ``Message-ID``.

    A reply keys on the id it answers (``References`` head, else ``In-Reply-To``), so the root has
    to key on **its own** id for the two to land in one thread. Keying the root on
    subject+participants instead left every reply in a thread of its own, which is what the viewer
    showed. A message with no ``Message-ID`` still falls back to subject+participants.
    """
    references = str(message.get("references") or "").strip()
    in_reply_to = str(message.get("in_reply_to") or "").strip()
    if references:
        return references.split()[0]
    if in_reply_to:
        return in_reply_to
    message_id = str(message.get("message_id") or "").strip()
    if message_id:
        return message_id
    subject = re.sub(r"^(re|fw|fwd):\s*", "", str(message.get("subject") or ""), flags=re.IGNORECASE).strip().lower()
    participants = "|".join(
        sorted(
            value.lower()
            for value in (str(message.get("from") or ""), str(message.get("to") or ""))
            if value
        )
    )
    return f"{subject}|{participants}"


def message_date_sort_key(message: Mapping[str, object]) -> tuple[int, datetime]:
    """Dated messages by instant; undated ones after them, in mailbox order (the sort is stable)."""
    parsed = parsed_message_date(message)
    if parsed is None:
        return (1, datetime.min.replace(tzinfo=timezone.utc))
    return (0, parsed)


def thread_sort_date(messages: list[dict[str, object]]) -> tuple[int, datetime]:
    return message_date_sort_key(messages[0]) if messages else (1, datetime.min.replace(tzinfo=timezone.utc))
