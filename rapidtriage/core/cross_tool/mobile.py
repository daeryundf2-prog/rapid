"""Mobile export and mobile app field comparison."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from .field_aliases import MOBILE_APP_FIELD_ALIASES, MOBILE_EXPORT_FIELD_ALIASES
from .field_diff import compare_ntfs_field_indexes
from .limits import MAX_MOBILE_FIELD_DIFF_ROWS
from .normalize import (
    first_value,
    normalize_field_value,
    normalize_hash_value,
    normalize_key,
    normalize_mobile_actor,
    normalize_mobile_identifier,
    normalize_mobile_phone,
    normalize_ntfs_list,
    ntfs_int_value,
    ntfs_path_value,
)


def mobile_export_field_index(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    index: dict[str, dict[str, str]] = {}
    for row in rows[:MAX_MOBILE_FIELD_DIFF_ROWS]:
        if not has_mobile_export_signal(row):
            continue
        keys = mobile_export_key_variants(row)
        if not keys:
            continue
        fields = mobile_export_normalized_fields(row)
        if fields:
            for key in keys:
                index.setdefault(key, fields)
    return index


def mobile_app_field_index(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    index: dict[str, dict[str, str]] = {}
    for row in rows[:MAX_MOBILE_FIELD_DIFF_ROWS]:
        if not has_mobile_app_signal(row):
            continue
        keys = mobile_app_key_variants(row)
        if not keys:
            continue
        fields = mobile_app_normalized_fields(row)
        if fields:
            for key in keys:
                index.setdefault(key, fields)
    return index


def has_mobile_export_signal(row: Mapping[str, object]) -> bool:
    artifact_hint = normalize_mobile_identifier(
        first_value(row, ("artifact_type", "ArtifactType", "artifact_family", "ArtifactFamily", "source_type", "SourceType"))
    )
    if re.search(r"\b(mobile|ios|android|sms|mms|call|contact|message|chat|whatsapp|telegram|signal|kakao|line|wechat)\b", artifact_hint):
        return True
    signal_fields = (
        "conversation_id",
        "message_id",
        "sender",
        "recipient",
        "message_text_hash",
        "message_text",
        "media_hash",
        "phone",
        "email",
        "call_type",
        "duration",
        "file_id",
        "protection_class",
        "redaction_status",
    )
    return any(first_value(row, MOBILE_EXPORT_FIELD_ALIASES[field]) for field in signal_fields)


def has_mobile_app_signal(row: Mapping[str, object]) -> bool:
    artifact_hint = normalize_mobile_identifier(
        first_value(row, ("artifact_type", "ArtifactType", "artifact_family", "ArtifactFamily", "source_type", "SourceType"))
    )
    if re.search(r"\b(apk|android-app|mobile-app|app-data|ios-app|bundle)\b", artifact_hint):
        return True
    signal_fields = (
        "package_name",
        "permission",
        "dangerous_permission_count",
        "cert_sha256",
        "apk_sha256",
        "dex_count",
        "native_library_count",
        "risk_model",
    )
    return any(first_value(row, MOBILE_APP_FIELD_ALIASES[field]) for field in signal_fields)


def mobile_export_key_variants(row: Mapping[str, object]) -> list[str]:
    source_record_id = normalize_mobile_identifier(first_value(row, MOBILE_EXPORT_FIELD_ALIASES["source_record_id"]))
    service = normalize_mobile_identifier(first_value(row, MOBILE_EXPORT_FIELD_ALIASES["service"]))
    conversation_id = normalize_mobile_identifier(first_value(row, MOBILE_EXPORT_FIELD_ALIASES["conversation_id"]))
    message_id = normalize_mobile_identifier(first_value(row, MOBILE_EXPORT_FIELD_ALIASES["message_id"]))
    timestamp = normalize_field_value(first_value(row, MOBILE_EXPORT_FIELD_ALIASES["timestamp"]) or "")
    sender = normalize_mobile_actor(first_value(row, MOBILE_EXPORT_FIELD_ALIASES["sender"]))
    text_hash = normalize_hash_value(first_value(row, MOBILE_EXPORT_FIELD_ALIASES["message_text_hash"]))
    phone = normalize_mobile_phone(first_value(row, MOBILE_EXPORT_FIELD_ALIASES["phone"]))
    email = normalize_mobile_identifier(first_value(row, MOBILE_EXPORT_FIELD_ALIASES["email"]))
    file_id = normalize_mobile_identifier(first_value(row, MOBILE_EXPORT_FIELD_ALIASES["file_id"]))
    relative_path = ntfs_path_value(row, MOBILE_EXPORT_FIELD_ALIASES["relative_path"])
    keys: list[str] = []
    if source_record_id:
        keys.append(normalize_key(f"mobile-source:{source_record_id}"))
    if service and conversation_id and message_id:
        keys.append(normalize_key(f"mobile-message:{service}:{conversation_id}:{message_id}"))
    if service and message_id:
        keys.append(normalize_key(f"mobile-message:{service}:{message_id}"))
    if conversation_id and timestamp and (sender or text_hash):
        keys.append(normalize_key(f"mobile-message-context:{conversation_id}:{timestamp}:{sender}:{text_hash}"))
    if phone:
        keys.append(normalize_key(f"mobile-phone:{phone}"))
    if email:
        keys.append(normalize_key(f"mobile-email:{email}"))
    if file_id:
        keys.append(normalize_key(f"mobile-file-id:{file_id}"))
    if relative_path:
        keys.append(normalize_key(f"mobile-path:{relative_path}"))
    return list(dict.fromkeys(keys))


def mobile_app_key_variants(row: Mapping[str, object]) -> list[str]:
    package_name = normalize_mobile_identifier(first_value(row, MOBILE_APP_FIELD_ALIASES["package_name"]))
    apk_sha256 = normalize_hash_value(first_value(row, MOBILE_APP_FIELD_ALIASES["apk_sha256"]))
    cert_sha256 = normalize_hash_value(first_value(row, MOBILE_APP_FIELD_ALIASES["cert_sha256"]))
    app_data_path = ntfs_path_value(row, MOBILE_APP_FIELD_ALIASES["app_data_path"])
    database = ntfs_path_value(row, MOBILE_APP_FIELD_ALIASES["database"])
    table_name = normalize_mobile_identifier(first_value(row, MOBILE_APP_FIELD_ALIASES["table_name"]))
    keys: list[str] = []
    if database and table_name:
        return [normalize_key(f"mobile-app-db:{database}:{table_name}")]
    if app_data_path:
        return [normalize_key(f"mobile-app-data:{app_data_path}")]
    if package_name:
        keys.append(normalize_key(f"mobile-app:{package_name}"))
    if apk_sha256:
        keys.append(normalize_key(f"mobile-apk:{apk_sha256}"))
    if cert_sha256 and package_name:
        keys.append(normalize_key(f"mobile-app-cert:{package_name}:{cert_sha256}"))
    return list(dict.fromkeys(keys))


def mobile_export_normalized_fields(row: Mapping[str, object]) -> dict[str, str]:
    fields: dict[str, str] = {}
    for canonical, aliases in MOBILE_EXPORT_FIELD_ALIASES.items():
        if canonical in {"artifact_family", "source_tool"}:
            continue
        if canonical in {"service", "conversation_id", "message_id", "file_id"}:
            value = normalize_mobile_identifier(first_value(row, aliases))
        elif canonical in {"sender", "recipient"}:
            value = normalize_mobile_actor(first_value(row, aliases))
        elif canonical == "phone":
            value = normalize_mobile_phone(first_value(row, aliases))
        elif canonical == "email":
            value = normalize_mobile_identifier(first_value(row, aliases))
        elif canonical in {"message_text_hash", "media_hash"}:
            value = normalize_hash_value(first_value(row, aliases))
        elif canonical in {"media_path", "relative_path"}:
            value = ntfs_path_value(row, aliases)
        elif canonical == "duration":
            value = ntfs_int_value(row, aliases)
        else:
            raw = first_value(row, aliases)
            value = normalize_field_value(raw) if raw is not None and str(raw).strip() else ""
        if value:
            fields[canonical] = value
    return fields


def mobile_app_normalized_fields(row: Mapping[str, object]) -> dict[str, str]:
    fields: dict[str, str] = {}
    for canonical, aliases in MOBILE_APP_FIELD_ALIASES.items():
        if canonical in {"package_name", "version_name", "app_label", "table_name", "risk_model"}:
            value = normalize_mobile_identifier(first_value(row, aliases))
        elif canonical in {"version_code", "dangerous_permission_count", "dex_count", "native_library_count"}:
            value = ntfs_int_value(row, aliases)
        elif canonical in {"cert_sha256", "apk_sha256"}:
            value = normalize_hash_value(first_value(row, aliases))
        elif canonical in {"app_data_path", "database"}:
            value = ntfs_path_value(row, aliases)
        elif canonical == "permission":
            value = normalize_ntfs_list(first_value(row, aliases))
        else:
            raw = first_value(row, aliases)
            value = normalize_field_value(raw) if raw is not None and str(raw).strip() else ""
        if value:
            fields[canonical] = value
    return fields


def compare_mobile_export_fields(
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
) -> dict[str, object]:
    return compare_ntfs_field_indexes(
        rapid_dataset,
        reference_dataset,
        index_key="mobile_export_field_index",
        mode="mobile-vendor-ios-android-export-field-diff",
        key_name="mobile_export_key",
        row_limit=MAX_MOBILE_FIELD_DIFF_ROWS,
    )


def compare_mobile_app_fields(
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
) -> dict[str, object]:
    return compare_ntfs_field_indexes(
        rapid_dataset,
        reference_dataset,
        index_key="mobile_app_field_index",
        mode="mobile-apk-app-data-field-diff",
        key_name="mobile_app_key",
        row_limit=MAX_MOBILE_FIELD_DIFF_ROWS,
    )
