"""Chat, email, cloud and AI transcript field comparison."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from .field_aliases import (
    AI_TRANSCRIPT_FIELD_ALIASES,
    CHAT_APP_FIELD_ALIASES,
    CLOUD_API_FIELD_ALIASES,
    CLOUD_EXPORT_FIELD_ALIASES,
    EMAIL_FIELD_ALIASES,
)
from .field_diff import compare_ntfs_field_indexes
from .limits import MAX_MESSAGING_FIELD_DIFF_ROWS
from .normalize import (
    first_value,
    normalize_email_message_id,
    normalize_field_value,
    normalize_hash_value,
    normalize_key,
    normalize_mobile_actor,
    normalize_mobile_identifier,
    normalize_ntfs_list,
    normalized_fields_by_alias,
)


def chat_app_field_index(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    return messaging_field_index(
        rows,
        signal=has_chat_app_signal,
        key_builder=chat_app_key_variants,
        field_builder=chat_app_normalized_fields,
    )


def email_field_index(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    return messaging_field_index(
        rows,
        signal=has_email_signal,
        key_builder=email_key_variants,
        field_builder=email_normalized_fields,
    )


def cloud_export_field_index(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    return messaging_field_index(
        rows,
        signal=has_cloud_export_signal,
        key_builder=cloud_export_key_variants,
        field_builder=cloud_export_normalized_fields,
    )


def cloud_api_field_index(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    return messaging_field_index(
        rows,
        signal=has_cloud_api_signal,
        key_builder=cloud_api_key_variants,
        field_builder=cloud_api_normalized_fields,
    )


def ai_transcript_field_index(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    return messaging_field_index(
        rows,
        signal=has_ai_transcript_signal,
        key_builder=ai_transcript_key_variants,
        field_builder=ai_transcript_normalized_fields,
    )


def messaging_field_index(
    rows: Sequence[Mapping[str, object]],
    *,
    signal,
    key_builder,
    field_builder,
) -> dict[str, dict[str, str]]:
    index: dict[str, dict[str, str]] = {}
    for row in rows[:MAX_MESSAGING_FIELD_DIFF_ROWS]:
        if not signal(row):
            continue
        keys = key_builder(row)
        if not keys:
            continue
        fields = field_builder(row)
        if fields:
            for key in keys:
                index.setdefault(key, fields)
    return index


def has_chat_app_signal(row: Mapping[str, object]) -> bool:
    artifact_hint = normalize_mobile_identifier(
        first_value(row, ("artifact_type", "ArtifactType", "artifact_family", "ArtifactFamily", "source_type", "SourceType"))
    )
    if re.search(r"\b(kakaotalk|whatsapp|telegram|signal|wechat|line|discord|instagram|facebook|messenger|chat)\b", artifact_hint):
        return True
    service = normalize_mobile_identifier(first_value(row, CHAT_APP_FIELD_ALIASES["service"]))
    conversation_id = first_value(row, CHAT_APP_FIELD_ALIASES["conversation_id"])
    message_id = first_value(row, CHAT_APP_FIELD_ALIASES["message_id"])
    return bool(service and (conversation_id or message_id))


def has_email_signal(row: Mapping[str, object]) -> bool:
    artifact_hint = normalize_mobile_identifier(
        first_value(row, ("artifact_type", "ArtifactType", "artifact_family", "ArtifactFamily", "source_type", "SourceType"))
    )
    if re.search(r"\b(email|mail|mbox|eml|emlx|pst|ost|msg)\b", artifact_hint):
        return True
    email_specific_message_id = first_value(row, ("InternetMessageId", "internet_message_id", "Message-ID", "message-id"))
    subject = first_value(row, EMAIL_FIELD_ALIASES["subject"])
    folder = first_value(row, EMAIL_FIELD_ALIASES["folder"])
    mailbox = first_value(row, EMAIL_FIELD_ALIASES["mailbox"])
    sender = first_value(row, EMAIL_FIELD_ALIASES["sender"])
    return bool(sender and (email_specific_message_id or subject or folder or mailbox))


def has_cloud_export_signal(row: Mapping[str, object]) -> bool:
    artifact_hint = normalize_mobile_identifier(
        first_value(row, ("artifact_type", "ArtifactType", "artifact_family", "ArtifactFamily", "source_type", "SourceType"))
    )
    if re.search(r"\b(cloud|takeout|icloud|m365|onedrive|teams|sharepoint|purview|gmail|drive)\b", artifact_hint):
        return True
    provider = first_value(row, CLOUD_EXPORT_FIELD_ALIASES["provider"])
    product = first_value(row, CLOUD_EXPORT_FIELD_ALIASES["product"])
    return bool(
        provider
        and product
        and (
            first_value(row, CLOUD_EXPORT_FIELD_ALIASES["record_id"])
            or first_value(row, CLOUD_EXPORT_FIELD_ALIASES["item_id"])
        )
    )


def has_cloud_api_signal(row: Mapping[str, object]) -> bool:
    artifact_hint = normalize_mobile_identifier(
        first_value(row, ("artifact_type", "ArtifactType", "artifact_family", "ArtifactFamily", "source_type", "SourceType"))
    )
    if re.search(r"\b(cloud-api|api-response|oauth|graph-api|provider-api)\b", artifact_hint):
        return True
    request_id = first_value(row, CLOUD_API_FIELD_ALIASES["request_id"])
    endpoint = first_value(row, CLOUD_API_FIELD_ALIASES["endpoint"])
    response_hash = first_value(row, CLOUD_API_FIELD_ALIASES["response_hash"])
    return bool(request_id or (endpoint and response_hash))


def has_ai_transcript_signal(row: Mapping[str, object]) -> bool:
    artifact_hint = normalize_mobile_identifier(
        first_value(row, ("artifact_type", "ArtifactType", "artifact_family", "ArtifactFamily", "source_type", "SourceType"))
    )
    if re.search(r"\b(ai-service|ai-transcript|ai-conversation|chatgpt|claude|gemini|perplexity|copilot)\b", artifact_hint):
        return True
    service = normalize_mobile_identifier(first_value(row, AI_TRANSCRIPT_FIELD_ALIASES["ai_service"]))
    question = first_value(row, AI_TRANSCRIPT_FIELD_ALIASES["question"])
    answer = first_value(row, AI_TRANSCRIPT_FIELD_ALIASES["answer"])
    pair_id = first_value(row, AI_TRANSCRIPT_FIELD_ALIASES["pair_id"])
    known_ai_services = {"chatgpt", "openai", "claude", "anthropic", "gemini", "bard", "perplexity", "copilot"}
    return bool(service in known_ai_services and (pair_id or (question and answer)))


def chat_app_key_variants(row: Mapping[str, object]) -> list[str]:
    service = normalize_mobile_identifier(first_value(row, CHAT_APP_FIELD_ALIASES["service"]))
    conversation_id = normalize_mobile_identifier(first_value(row, CHAT_APP_FIELD_ALIASES["conversation_id"]))
    message_id = normalize_mobile_identifier(first_value(row, CHAT_APP_FIELD_ALIASES["message_id"]))
    timestamp = normalize_field_value(first_value(row, CHAT_APP_FIELD_ALIASES["timestamp"]) or "")
    sender = normalize_mobile_actor(first_value(row, CHAT_APP_FIELD_ALIASES["sender"]))
    text_hash = normalize_hash_value(first_value(row, CHAT_APP_FIELD_ALIASES["message_text_hash"]))
    source_record_id = normalize_mobile_identifier(first_value(row, CHAT_APP_FIELD_ALIASES["source_record_id"]))
    keys: list[str] = []
    if source_record_id:
        keys.append(normalize_key(f"chat-source:{source_record_id}"))
    if service and conversation_id and message_id:
        keys.append(normalize_key(f"chat-message:{service}:{conversation_id}:{message_id}"))
    if service and message_id:
        keys.append(normalize_key(f"chat-message:{service}:{message_id}"))
    if conversation_id and timestamp and (sender or text_hash):
        keys.append(normalize_key(f"chat-context:{conversation_id}:{timestamp}:{sender}:{text_hash}"))
    return list(dict.fromkeys(keys))


def email_key_variants(row: Mapping[str, object]) -> list[str]:
    message_id = normalize_email_message_id(first_value(row, EMAIL_FIELD_ALIASES["message_id"]))
    subject = normalize_mobile_identifier(first_value(row, EMAIL_FIELD_ALIASES["subject"]))
    sender = normalize_mobile_actor(first_value(row, EMAIL_FIELD_ALIASES["sender"]))
    sent_at = normalize_field_value(first_value(row, EMAIL_FIELD_ALIASES["sent_at"]) or "")
    source_record_id = normalize_mobile_identifier(first_value(row, EMAIL_FIELD_ALIASES["source_record_id"]))
    keys: list[str] = []
    if source_record_id:
        keys.append(normalize_key(f"email-source:{source_record_id}"))
    if message_id:
        keys.append(normalize_key(f"email-message:{message_id}"))
    if sender and sent_at and subject:
        keys.append(normalize_key(f"email-context:{sender}:{sent_at}:{subject}"))
    return list(dict.fromkeys(keys))


def cloud_export_key_variants(row: Mapping[str, object]) -> list[str]:
    provider = normalize_mobile_identifier(first_value(row, CLOUD_EXPORT_FIELD_ALIASES["provider"]))
    product = normalize_mobile_identifier(first_value(row, CLOUD_EXPORT_FIELD_ALIASES["product"]))
    record_id = normalize_mobile_identifier(first_value(row, CLOUD_EXPORT_FIELD_ALIASES["record_id"]))
    item_id = normalize_mobile_identifier(first_value(row, CLOUD_EXPORT_FIELD_ALIASES["item_id"]))
    timestamp = normalize_field_value(first_value(row, CLOUD_EXPORT_FIELD_ALIASES["timestamp"]) or "")
    actor = normalize_mobile_actor(first_value(row, CLOUD_EXPORT_FIELD_ALIASES["actor"]))
    action = normalize_mobile_identifier(first_value(row, CLOUD_EXPORT_FIELD_ALIASES["action"]))
    keys: list[str] = []
    if provider and product and record_id:
        keys.append(normalize_key(f"cloud-record:{provider}:{product}:{record_id}"))
    if provider and product and item_id:
        keys.append(normalize_key(f"cloud-item:{provider}:{product}:{item_id}"))
    if provider and timestamp and actor and action:
        keys.append(normalize_key(f"cloud-context:{provider}:{timestamp}:{actor}:{action}"))
    return list(dict.fromkeys(keys))


def cloud_api_key_variants(row: Mapping[str, object]) -> list[str]:
    request_id = normalize_mobile_identifier(first_value(row, CLOUD_API_FIELD_ALIASES["request_id"]))
    provider = normalize_mobile_identifier(first_value(row, CLOUD_API_FIELD_ALIASES["provider"]))
    endpoint = normalize_field_value(first_value(row, CLOUD_API_FIELD_ALIASES["endpoint"]) or "")
    response_hash = normalize_hash_value(first_value(row, CLOUD_API_FIELD_ALIASES["response_hash"]))
    keys: list[str] = []
    if request_id:
        keys.append(normalize_key(f"cloud-api-request:{request_id}"))
    if provider and endpoint and response_hash:
        keys.append(normalize_key(f"cloud-api-response:{provider}:{endpoint}:{response_hash}"))
    return list(dict.fromkeys(keys))


def ai_transcript_key_variants(row: Mapping[str, object]) -> list[str]:
    service = normalize_mobile_identifier(first_value(row, AI_TRANSCRIPT_FIELD_ALIASES["ai_service"]))
    conversation_id = normalize_mobile_identifier(first_value(row, AI_TRANSCRIPT_FIELD_ALIASES["conversation_id"]))
    pair_id = normalize_mobile_identifier(first_value(row, AI_TRANSCRIPT_FIELD_ALIASES["pair_id"]))
    timestamp = normalize_field_value(first_value(row, AI_TRANSCRIPT_FIELD_ALIASES["timestamp"]) or "")
    question = normalize_field_value(first_value(row, AI_TRANSCRIPT_FIELD_ALIASES["question"]) or "")
    answer = normalize_field_value(first_value(row, AI_TRANSCRIPT_FIELD_ALIASES["answer"]) or "")
    source_hashes = normalize_ntfs_list(first_value(row, AI_TRANSCRIPT_FIELD_ALIASES["source_sha256s"]))
    keys: list[str] = []
    if service and conversation_id and pair_id:
        keys.append(normalize_key(f"ai-transcript-pair:{service}:{conversation_id}:{pair_id}"))
    if service and pair_id:
        keys.append(normalize_key(f"ai-transcript-pair:{service}:{pair_id}"))
    if service and timestamp and question and answer:
        keys.append(normalize_key(f"ai-transcript-text:{service}:{timestamp}:{question[:160]}:{answer[:160]}"))
    if service and source_hashes and question and answer:
        keys.append(normalize_key(f"ai-transcript-source:{service}:{source_hashes}:{question[:160]}:{answer[:160]}"))
    return list(dict.fromkeys(keys))


def chat_app_normalized_fields(row: Mapping[str, object]) -> dict[str, str]:
    return normalized_fields_by_alias(
        row,
        CHAT_APP_FIELD_ALIASES,
        actor_fields={"sender", "recipient"},
        hash_fields={"message_text_hash", "media_hash"},
        path_fields={"media_path"},
    )


def email_normalized_fields(row: Mapping[str, object]) -> dict[str, str]:
    return normalized_fields_by_alias(
        row,
        EMAIL_FIELD_ALIASES,
        actor_fields={"sender", "recipient", "cc"},
        hash_fields={"attachment_hash", "body_hash"},
        path_fields={"source_path"},
        int_fields={"attachment_count"},
        email_message_id_fields={"message_id"},
    )


def cloud_export_normalized_fields(row: Mapping[str, object]) -> dict[str, str]:
    return normalized_fields_by_alias(
        row,
        CLOUD_EXPORT_FIELD_ALIASES,
        actor_fields={"actor", "target"},
        hash_fields={"hash"},
        int_fields={"size"},
    )


def cloud_api_normalized_fields(row: Mapping[str, object]) -> dict[str, str]:
    return normalized_fields_by_alias(
        row,
        CLOUD_API_FIELD_ALIASES,
        hash_fields={"response_hash"},
        int_fields={"status_code", "item_count"},
    )


def ai_transcript_normalized_fields(row: Mapping[str, object]) -> dict[str, str]:
    fields = normalized_fields_by_alias(
        row,
        AI_TRANSCRIPT_FIELD_ALIASES,
        path_fields={"source_path", "question_source_path", "answer_source_path"},
        int_fields={"question_source_offset", "answer_source_offset"},
    )
    source_hashes = normalize_ntfs_list(first_value(row, AI_TRANSCRIPT_FIELD_ALIASES["source_sha256s"]))
    if source_hashes:
        fields["source_sha256s"] = source_hashes
    return fields


def compare_chat_app_fields(
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
) -> dict[str, object]:
    return compare_ntfs_field_indexes(
        rapid_dataset,
        reference_dataset,
        index_key="chat_app_field_index",
        mode="messenger-chat-app-field-diff",
        key_name="chat_app_key",
        row_limit=MAX_MESSAGING_FIELD_DIFF_ROWS,
    )


def compare_email_fields(
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
) -> dict[str, object]:
    return compare_ntfs_field_indexes(
        rapid_dataset,
        reference_dataset,
        index_key="email_field_index",
        mode="email-mailbox-field-diff",
        key_name="email_key",
        row_limit=MAX_MESSAGING_FIELD_DIFF_ROWS,
    )


def compare_cloud_export_fields(
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
) -> dict[str, object]:
    return compare_ntfs_field_indexes(
        rapid_dataset,
        reference_dataset,
        index_key="cloud_export_field_index",
        mode="cloud-provider-export-field-diff",
        key_name="cloud_export_key",
        row_limit=MAX_MESSAGING_FIELD_DIFF_ROWS,
    )


def compare_cloud_api_fields(
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
) -> dict[str, object]:
    return compare_ntfs_field_indexes(
        rapid_dataset,
        reference_dataset,
        index_key="cloud_api_field_index",
        mode="cloud-api-response-field-diff",
        key_name="cloud_api_key",
        row_limit=MAX_MESSAGING_FIELD_DIFF_ROWS,
    )


def compare_ai_transcript_fields(
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
) -> dict[str, object]:
    return compare_ntfs_field_indexes(
        rapid_dataset,
        reference_dataset,
        index_key="ai_transcript_field_index",
        mode="ai-service-transcript-qa-field-diff",
        key_name="ai_transcript_key",
        row_limit=MAX_MESSAGING_FIELD_DIFF_ROWS,
    )
