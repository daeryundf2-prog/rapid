"""Rows nested inside tool exports: jump lists, browsers, mobile, chat, email, cloud and USN replay."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence

from .field_aliases import AI_TRANSCRIPT_FIELD_ALIASES, CHAT_APP_SERVICES
from .normalize import first_value, normalize_field_value, normalize_mobile_identifier
from .row_keys import row_family_hint


def nested_jumplist_destlist_rows(
    item: Mapping[str, object],
    flattened_parent: Mapping[str, object],
) -> Iterable[dict[str, object]]:
    """Expand JumpList DestList entry candidates and destinations into rows.

    RapidForensic's JumpList collector emits one container-level row per
    .automaticDestinations-ms file; the per-entry evidence lives in nested
    ``details.destinations`` and ``details.destlist_metadata.destlist_entry_candidates``.
    JLECmd emits one row per DestList entry, so entry-level trusted diff
    requires expanding those nested lists here and normalizing the parser's
    candidate field names onto the user_activity aliases (app_id, entry_id,
    target_path, timestamp, access_count) without touching the parser.
    """
    app_id = first_value(
        flattened_parent,
        (
            "app_id",
            "details.app_id",
            "application_id_hash",
            "details.application_id_hash",
            "jumplist_app_id",
            "details.jumplist_app_id",
        ),
    ) or ""
    source_path = first_value(
        flattened_parent,
        ("source_path", "details.source_path", "path", "details.path"),
    ) or ""
    emitted_offsets: set[str] = set()
    for candidate in first_nested_list(
        item,
        (
            ("details", "destlist_metadata", "destlist_entry_candidates"),
            ("destlist_metadata", "destlist_entry_candidates"),
            ("details", "destlist_entry_candidates"),
        ),
    ):
        if not isinstance(candidate, Mapping):
            continue
        row = flatten_mapping(candidate)
        row.setdefault("artifact_type", "jumplist-destlist-entry")
        if app_id:
            row.setdefault("app_id", app_id)
        if source_path:
            row.setdefault("source_path", source_path)
        entry_index = (
            row.get("index")
            or row.get("destlist_entry_index_candidate")
            or row.get("entry_id_candidate")
        )
        if entry_index not in (None, ""):
            row.setdefault("entry_id", entry_index)
        path_value = first_value(row, ("path_candidate", "path", "destlist_path_candidate"))
        if path_value:
            row.setdefault("target_path", path_value)
        offset_key = str(row.get("entry_offset") or "")
        if offset_key:
            if offset_key in emitted_offsets:
                continue
            emitted_offsets.add(offset_key)
        for parent_key in ("source_path", "source_sha256", "parser", "artifact_type"):
            if parent_key in flattened_parent and parent_key not in row:
                row[f"parent_{parent_key}"] = flattened_parent[parent_key]
        yield row
    for destination in first_nested_list(
        item,
        (
            ("details", "destinations"),
            ("destinations",),
        ),
    ):
        if not isinstance(destination, Mapping):
            continue
        row = flatten_mapping(destination)
        row.setdefault("artifact_type", "jumplist-destlist-entry")
        if app_id:
            row.setdefault("app_id", app_id)
        if source_path:
            row.setdefault("source_path", source_path)
        if row.get("destlist_entry_index_candidate") not in (None, ""):
            row.setdefault("entry_id", row.get("destlist_entry_index_candidate"))
        elif row.get("destlist_entry_offset_candidate") not in (None, ""):
            row.setdefault("entry_id", row.get("destlist_entry_offset_candidate"))
        offset_key = str(row.get("destlist_entry_offset_candidate") or row.get("entry_offset") or "")
        if offset_key:
            if offset_key in emitted_offsets:
                continue
            emitted_offsets.add(offset_key)
        for parent_key in ("source_path", "source_sha256", "parser", "artifact_type"):
            if parent_key in flattened_parent and parent_key not in row:
                row[f"parent_{parent_key}"] = flattened_parent[parent_key]
        yield row


def nested_browser_rows(
    item: Mapping[str, object],
    flattened_parent: Mapping[str, object],
) -> Iterable[dict[str, object]]:
    browser = first_value(flattened_parent, ("browser", "details.browser", "Browser")) or ""
    profile = first_value(flattened_parent, ("profile", "details.profile", "Profile")) or ""
    for storage_row in first_nested_list(item, (("details", "storage_inventory"), ("storage_inventory",))):
        if not isinstance(storage_row, Mapping):
            continue
        row = flatten_mapping(storage_row)
        row.setdefault("artifact_type", "browser-storage-inventory")
        row.setdefault("browser", browser)
        row.setdefault("profile", profile)
        yield row
    for timeline_row in first_nested_list(item, (("details", "unified_timeline"), ("unified_timeline",))):
        if not isinstance(timeline_row, Mapping):
            continue
        row = flatten_mapping(timeline_row)
        row.setdefault("artifact_type", "browser-unified-timeline")
        row.setdefault("browser", browser)
        row.setdefault("profile", profile)
        yield row


def nested_ai_transcript_rows(
    item: Mapping[str, object],
    flattened_parent: Mapping[str, object],
) -> Iterable[dict[str, object]]:
    parent_values = {
        "ai_service": first_value(flattened_parent, ("ai_service", "details.ai_service", "service", "details.service")),
        "conversation_id": first_value(
            flattened_parent,
            ("conversation_id", "details.conversation_id", "id", "details.id", "chat_id", "details.chat_id"),
        ),
        "conversation_title": first_value(
            flattened_parent,
            ("conversation_title", "details.conversation_title", "title", "details.title"),
        ),
        "timestamp": first_value(flattened_parent, ("timestamp", "details.timestamp", "created_at", "details.created_at")),
        "source_path": first_value(flattened_parent, ("source_path", "details.source_path", "path", "details.path")),
    }
    pair_paths = (
        ("details", "transcript_pairs"),
        ("transcript_pairs",),
        ("details", "transcript", "pairs"),
        ("transcript", "pairs"),
    )
    for pair in first_nested_list(item, pair_paths):
        if not isinstance(pair, Mapping):
            continue
        row = flatten_mapping(pair)
        row.setdefault("artifact_type", "ai-transcript-pair")
        for key, value in parent_values.items():
            if value not in (None, ""):
                row.setdefault(key, value)
        yield row

    conversation_paths = (
        ("details", "conversation_rows"),
        ("conversation_rows",),
        ("details", "conversation_candidates"),
        ("conversation_candidates",),
    )
    rows = [row for row in first_nested_list(item, conversation_paths) if isinstance(row, Mapping)]
    for pair in pair_ai_conversation_rows(rows):
        row = flatten_mapping(pair)
        row.setdefault("artifact_type", "ai-transcript-pair")
        for key, value in parent_values.items():
            if value not in (None, ""):
                row.setdefault(key, value)
        yield row


def pair_ai_conversation_rows(rows: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    pairs: list[dict[str, object]] = []
    pending_question: Mapping[str, object] | None = None
    for row in rows:
        direction = normalize_field_value(
            first_value(row, ("direction", "Direction", "role", "Role", "author_role", "AuthorRole")) or ""
        )
        text = first_value(row, ("text", "Text", "message_text", "MessageText", "content", "Content"))
        if direction in {"question", "prompt", "user"}:
            pending_question = row
            continue
        if direction not in {"answer", "response", "assistant"} or pending_question is None:
            continue
        pair_id = first_value(row, ("pair_id", "PairId", "message_id", "MessageId", "id", "Id"))
        question_id = first_value(pending_question, ("message_id", "MessageId", "id", "Id"))
        pairs.append(
            {
                "ai_service": first_value(row, AI_TRANSCRIPT_FIELD_ALIASES["ai_service"])
                or first_value(pending_question, AI_TRANSCRIPT_FIELD_ALIASES["ai_service"]),
                "pair_id": pair_id or question_id,
                "question": first_value(pending_question, ("question", "Question", "prompt", "Prompt")) or first_value(
                    pending_question, ("text", "Text", "message_text", "MessageText", "content", "Content")
                ),
                "answer": first_value(row, ("answer", "Answer", "response", "Response")) or text,
                "timestamp": first_value(row, AI_TRANSCRIPT_FIELD_ALIASES["timestamp"])
                or first_value(pending_question, AI_TRANSCRIPT_FIELD_ALIASES["timestamp"]),
                "source_path": first_value(row, AI_TRANSCRIPT_FIELD_ALIASES["source_path"])
                or first_value(pending_question, AI_TRANSCRIPT_FIELD_ALIASES["source_path"]),
                "source_sha256s": [
                    value
                    for value in (
                        first_value(pending_question, AI_TRANSCRIPT_FIELD_ALIASES["source_sha256s"]),
                        first_value(row, AI_TRANSCRIPT_FIELD_ALIASES["source_sha256s"]),
                    )
                    if value
                ],
                "question_source_path": first_value(pending_question, AI_TRANSCRIPT_FIELD_ALIASES["source_path"]),
                "answer_source_path": first_value(row, AI_TRANSCRIPT_FIELD_ALIASES["source_path"]),
                "question_source_offset": first_value(
                    pending_question,
                    ("source_offset", "SourceOffset", "question_source_offset", "QuestionSourceOffset"),
                ),
                "answer_source_offset": first_value(
                    row,
                    ("source_offset", "SourceOffset", "answer_source_offset", "AnswerSourceOffset"),
                ),
                "storage_area": first_value(row, AI_TRANSCRIPT_FIELD_ALIASES["storage_area"])
                or first_value(pending_question, AI_TRANSCRIPT_FIELD_ALIASES["storage_area"]),
            }
        )
        pending_question = None
    return pairs


def nested_mobile_export_rows(
    item: Mapping[str, object],
    flattened_parent: Mapping[str, object],
) -> Iterable[dict[str, object]]:
    artifact_hint = row_family_hint(flattened_parent)
    source_tool = first_value(
        flattened_parent,
        ("source_tool", "details.source_tool", "vendor_tool", "details.vendor_tool", "tool", "details.tool"),
    )
    mobile_source = normalize_mobile_identifier(source_tool)
    if not re.search(
        r"\b(mobile|cellebrite|xry|graykey|axiom|ufed|ios|android|phone|backup)\b",
        artifact_hint,
    ) and mobile_source not in {"cellebrite", "xry", "graykey", "axiom", "ufed", "magnet-axiom", "rapidtriage"}:
        return
    parent_values = {
        "source_tool": source_tool,
        "service": first_value(
            flattened_parent,
            ("service", "details.service", "app", "details.app", "platform", "details.platform"),
        ),
        "conversation_id": first_value(
            flattened_parent,
            ("conversation_id", "details.conversation_id", "chat_id", "details.chat_id", "thread_id", "details.thread_id"),
        ),
        "source_path": first_value(flattened_parent, ("source_path", "details.source_path", "path", "details.path")),
    }
    nested_groups: tuple[tuple[str, tuple[tuple[str, ...], ...]], ...] = (
        (
            "mobile-export-message",
            (
                ("details", "messages"),
                ("messages",),
                ("details", "message_rows"),
                ("message_rows",),
                ("details", "mobile_messages"),
                ("mobile_messages",),
            ),
        ),
        (
            "mobile-export-contact",
            (
                ("details", "contacts"),
                ("contacts",),
                ("details", "contact_rows"),
                ("contact_rows",),
            ),
        ),
        (
            "mobile-export-call",
            (
                ("details", "calls"),
                ("calls",),
                ("details", "call_logs"),
                ("call_logs",),
            ),
        ),
        (
            "mobile-export-media",
            (
                ("details", "media"),
                ("media",),
                ("details", "attachments"),
                ("attachments",),
            ),
        ),
        (
            "ios-backup-file",
            (
                ("details", "ios_backup_files"),
                ("ios_backup_files",),
                ("details", "manifest_files"),
                ("manifest_files",),
            ),
        ),
        (
            "ios-keychain-inventory",
            (
                ("details", "keychain_rows"),
                ("keychain_rows",),
                ("details", "keychain_inventory"),
                ("keychain_inventory",),
            ),
        ),
    )
    for artifact_type, paths in nested_groups:
        for nested in first_nested_list(item, paths):
            if not isinstance(nested, Mapping):
                continue
            row = flatten_mapping(nested)
            row.setdefault("artifact_type", artifact_type)
            for key, value in parent_values.items():
                if value not in (None, ""):
                    row.setdefault(key, value)
            yield row


def nested_mobile_app_rows(
    item: Mapping[str, object],
    flattened_parent: Mapping[str, object],
) -> Iterable[dict[str, object]]:
    parent_values = {
        "package_name": first_value(
            flattened_parent,
            ("package_name", "details.package_name", "bundle_id", "details.bundle_id", "application_id", "details.application_id"),
        ),
        "app_label": first_value(flattened_parent, ("app_label", "details.app_label", "name", "details.name")),
        "version_name": first_value(
            flattened_parent,
            ("version_name", "details.version_name", "version", "details.version"),
        ),
        "version_code": first_value(
            flattened_parent,
            ("version_code", "details.version_code", "build", "details.build"),
        ),
        "apk_sha256": first_value(flattened_parent, ("apk_sha256", "details.apk_sha256", "sha256", "details.sha256")),
        "cert_sha256": first_value(
            flattened_parent,
            ("cert_sha256", "details.cert_sha256", "certificate_sha256", "details.certificate_sha256"),
        ),
    }
    nested_groups: tuple[tuple[str, tuple[tuple[str, ...], ...]], ...] = (
        (
            "mobile-app",
            (
                ("details", "apps"),
                ("apps",),
                ("details", "app_rows"),
                ("app_rows",),
                ("details", "android_apps"),
                ("android_apps",),
            ),
        ),
        (
            "android-app-data",
            (
                ("details", "app_data_rows"),
                ("app_data_rows",),
                ("details", "databases"),
                ("databases",),
                ("details", "tables"),
                ("tables",),
            ),
        ),
    )
    for artifact_type, paths in nested_groups:
        for nested in first_nested_list(item, paths):
            if not isinstance(nested, Mapping):
                continue
            row = flatten_mapping(nested)
            row.setdefault("artifact_type", artifact_type)
            for key, value in parent_values.items():
                if value not in (None, ""):
                    row.setdefault(key, value)
            yield row


def nested_chat_app_rows(
    item: Mapping[str, object],
    flattened_parent: Mapping[str, object],
) -> Iterable[dict[str, object]]:
    artifact_hint = row_family_hint(flattened_parent)
    service = normalize_mobile_identifier(
        first_value(flattened_parent, ("service", "details.service", "app", "details.app", "platform", "details.platform"))
    )
    if re.search(r"\b(mobile-export|mobile-vendor|ios-backup|android-backup|vendor-export)\b", artifact_hint):
        return
    if not re.search(
        r"\b(kakaotalk|whatsapp|telegram|signal|wechat|line|discord|instagram|facebook|messenger|chat|slack|matrix|viber|skype)\b",
        artifact_hint,
    ) and service not in CHAT_APP_SERVICES:
        return
    parent_values = {
        "service": first_value(
            flattened_parent,
            ("service", "details.service", "app", "details.app", "platform", "details.platform"),
        ),
        "profile": first_value(flattened_parent, ("profile", "details.profile", "account", "details.account")),
        "conversation_id": first_value(
            flattened_parent,
            ("conversation_id", "details.conversation_id", "chat_id", "details.chat_id", "thread_id", "details.thread_id"),
        ),
        "conversation_title": first_value(
            flattened_parent,
            ("conversation_title", "details.conversation_title", "chat_name", "details.chat_name"),
        ),
    }
    for nested in first_nested_list(
        item,
        (
            ("details", "messages"),
            ("messages",),
            ("details", "message_rows"),
            ("message_rows",),
            ("details", "chat_messages"),
            ("chat_messages",),
        ),
    ):
        if not isinstance(nested, Mapping):
            continue
        row = flatten_mapping(nested)
        row.setdefault("artifact_type", "chat-message")
        for key, value in parent_values.items():
            if value not in (None, ""):
                row.setdefault(key, value)
        yield row


def nested_email_rows(
    item: Mapping[str, object],
    flattened_parent: Mapping[str, object],
) -> Iterable[dict[str, object]]:
    artifact_hint = row_family_hint(flattened_parent)
    has_mailbox_context = bool(
        first_value(flattened_parent, ("mailbox", "details.mailbox", "mailbox_name", "details.mailbox_name"))
        or first_value(flattened_parent, ("folder", "details.folder", "folder_path", "details.folder_path"))
    )
    if not re.search(r"\b(email|mail|mbox|eml|emlx|pst|ost|msg|gmail)\b", artifact_hint) and not has_mailbox_context:
        return
    parent_values = {
        "mailbox": first_value(flattened_parent, ("mailbox", "details.mailbox", "mailbox_name", "details.mailbox_name")),
        "folder": first_value(flattened_parent, ("folder", "details.folder", "folder_path", "details.folder_path")),
        "source_path": first_value(flattened_parent, ("source_path", "details.source_path", "path", "details.path")),
    }
    for nested in first_nested_list(
        item,
        (
            ("details", "messages"),
            ("messages",),
            ("details", "email_messages"),
            ("email_messages",),
            ("details", "mailbox_messages"),
            ("mailbox_messages",),
            ("details", "exported_messages"),
            ("exported_messages",),
        ),
    ):
        if not isinstance(nested, Mapping):
            continue
        row = flatten_mapping(nested)
        row.setdefault("artifact_type", "email-message")
        for key, value in parent_values.items():
            if value not in (None, ""):
                row.setdefault(key, value)
        yield row


def nested_cloud_export_rows(
    item: Mapping[str, object],
    flattened_parent: Mapping[str, object],
) -> Iterable[dict[str, object]]:
    artifact_hint = row_family_hint(flattened_parent)
    provider = first_value(
        flattened_parent,
        ("provider", "details.provider", "cloud_family", "details.cloud_family", "service", "details.service"),
    )
    product = first_value(
        flattened_parent,
        ("product", "details.product", "workload", "details.workload", "app", "details.app"),
    )
    if not re.search(
        r"\b(cloud|takeout|icloud|m365|onedrive|teams|sharepoint|purview|drive|google)\b",
        artifact_hint,
    ) and not (provider and product):
        return
    parent_values = {
        "provider": provider,
        "product": product,
    }
    for nested in first_nested_list(
        item,
        (
            ("details", "rows"),
            ("rows",),
            ("details", "files"),
            ("files",),
            ("details", "items"),
            ("items",),
            ("details", "events"),
            ("events",),
            ("details", "messages"),
            ("messages",),
            ("details", "audit_rows"),
            ("audit_rows",),
        ),
    ):
        if not isinstance(nested, Mapping):
            continue
        row = flatten_mapping(nested)
        row.setdefault("artifact_type", "cloud-export-row")
        for key, value in parent_values.items():
            if value not in (None, ""):
                row.setdefault(key, value)
        yield row


def nested_cloud_api_rows(
    item: Mapping[str, object],
    flattened_parent: Mapping[str, object],
) -> Iterable[dict[str, object]]:
    artifact_hint = row_family_hint(flattened_parent)
    endpoint = first_value(flattened_parent, ("endpoint", "details.endpoint", "url", "details.url"))
    provider = first_value(flattened_parent, ("provider", "details.provider", "service", "details.service"))
    if not re.search(r"\b(cloud-api|api-response|oauth|graph-api|provider-api|api|collection)\b", artifact_hint) and not (
        endpoint and provider
    ):
        return
    parent_values = {
        "provider": provider,
        "endpoint": endpoint,
        "method": first_value(flattened_parent, ("method", "details.method", "http_method", "details.http_method")),
    }
    for nested in first_nested_list(
        item,
        (
            ("details", "responses"),
            ("responses",),
            ("details", "pages"),
            ("pages",),
            ("details", "requests"),
            ("requests",),
            ("details", "api_rows"),
            ("api_rows",),
        ),
    ):
        if not isinstance(nested, Mapping):
            continue
        row = flatten_mapping(nested)
        row.setdefault("artifact_type", "cloud-api-response")
        for key, value in parent_values.items():
            if value not in (None, ""):
                row.setdefault(key, value)
        yield row


def nested_usn_state_replay_rows(
    item: Mapping[str, object],
    flattened_parent: Mapping[str, object],
) -> Iterable[dict[str, object]]:
    transitions = first_nested_list(
        item,
        (
            ("details", "usn_replay_inventory_profile", "bounded_state_replay_preview", "transitions"),
            ("usn_replay_inventory_profile", "bounded_state_replay_preview", "transitions"),
            ("bounded_state_replay_preview", "transitions"),
        ),
    )
    for transition in transitions:
        if not isinstance(transition, Mapping):
            continue
        row = flatten_mapping(transition)
        row.setdefault("artifact_type", "usn-state-replay-transition")
        for parent_key in ("source_path", "source_sha256", "parser", "artifact_type"):
            if parent_key in flattened_parent and parent_key not in row:
                row[f"parent_{parent_key}"] = flattened_parent[parent_key]
        yield row


def first_nested_list(
    item: Mapping[str, object],
    paths: Sequence[Sequence[str]],
) -> list[object]:
    for path in paths:
        value: object = item
        for part in path:
            if not isinstance(value, Mapping):
                value = None
                break
            value = value.get(part)
        if isinstance(value, list):
            return value
    return []


def flatten_mapping(value: Mapping[str, object], *, prefix: str = "") -> dict[str, object]:
    row: dict[str, object] = {}
    for key, item in value.items():
        full_key = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(item, Mapping):
            row.update(flatten_mapping(item, prefix=full_key))
        elif isinstance(item, (list, tuple, set)) and all(
            isinstance(part, (str, int, float, bool)) or part is None
            for part in item
        ):
            row[full_key] = list(item)
        elif isinstance(item, (str, int, float, bool)) or item is None:
            row[full_key] = item
    return row
