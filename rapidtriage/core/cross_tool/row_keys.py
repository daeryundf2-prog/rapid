"""Record identity keys of one tool row."""

from __future__ import annotations

from collections.abc import Mapping

from .browser import browser_storage_key_variants, browser_timeline_key_variants
from .ese import ese_key_variants
from .event_logs import evtx_timestamp_identity
from .field_aliases import (
    EVTX_FIELD_ALIASES,
    KEY_FIELDS,
    MFT_FIELD_ALIASES,
    USN_FIELD_ALIASES,
)
from .messaging import (
    ai_transcript_key_variants,
    chat_app_key_variants,
    cloud_api_key_variants,
    cloud_export_key_variants,
    email_key_variants,
    has_ai_transcript_signal,
    has_chat_app_signal,
    has_cloud_api_signal,
    has_cloud_export_signal,
    has_email_signal,
)
from .mobile import (
    has_mobile_app_signal,
    has_mobile_export_signal,
    mobile_app_key_variants,
    mobile_export_key_variants,
)
from .normalize import (
    first_value,
    mft_path_value,
    normalize_email_message_id,
    normalize_key,
    normalize_mobile_identifier,
    normalize_ntfs_file_name,
    normalize_registry_numeric_string,
    ntfs_int_value,
    registry_path_value,
    value_for_key,
)
from .ntfs import usn_state_replay_key_variants
from .windows_activity import (
    execution_artifact_key_variants,
    os_account_key_variants,
    system_artifact_key_variants,
    user_activity_key_variants,
)


def candidate_keys(row: Mapping[str, object]) -> list[str]:
    keys: list[str] = []
    keys.extend(composite_candidate_keys(row))
    for field in KEY_FIELDS:
        value = value_for_key(row, field)
        if value is not None and str(value).strip():
            if field.lower() in {"message_id", "messageid", "internetmessageid", "message-id"}:
                keys.append(normalize_key(normalize_email_message_id(value)))
            else:
                keys.append(normalize_key(value))
    if not keys:
        joined = "|".join(f"{key}={row[key]}" for key in sorted(row)[:8])
        if joined:
            keys.append(normalize_key(joined))
    return keys


def composite_candidate_keys(row: Mapping[str, object]) -> list[str]:
    composites: list[str] = []
    event_record_id = first_value(row, ("event_record_id", "EventRecordID", "record_id", "RecordNumber", "record_number"))
    event_id = first_value(row, ("event_id", "EventID"))
    provider = first_value(row, ("provider_name", "Provider"))
    channel = first_value(row, ("channel", "Channel"))
    # WHY: the first key is the row identity in key_quality_profile; a record number is unique in one channel only.
    if event_record_id is not None and channel is not None:
        composites.append(normalize_key(f"evtx-record:{channel}:{event_record_id}"))
    if event_record_id is not None:
        composites.append(normalize_key(f"evtx-record:{event_record_id}"))
    if event_id is not None and provider is not None:
        composites.append(normalize_key(f"evtx-event:{provider}:{event_id}"))
        event_timestamp = evtx_timestamp_identity(first_value(row, EVTX_FIELD_ALIASES["event_created_at"]))
        if event_timestamp:
            composites.append(normalize_key(f"evtx-event:{provider}:{event_id}:{event_timestamp}"))

    key_path = registry_path_value(row, ("key_path", "KeyPath", "registry_path", "RegistryPath", "path", "Path"))
    value_name = first_value(row, ("value_name", "ValueName"))
    cell_offset = first_value(row, ("cell_offset", "CellOffset", "source_offset", "SourceOffset"))
    if key_path and value_name is not None:
        composites.append(normalize_key(f"registry-value:{key_path}:{value_name}"))
    if key_path:
        composites.append(normalize_key(f"registry-key:{key_path}"))
    if cell_offset is not None:
        composites.append(normalize_key(f"registry-cell:{normalize_registry_numeric_string(str(cell_offset))}"))
    composites.extend(os_account_key_variants(row))
    composites.extend(execution_artifact_key_variants(row))
    composites.extend(user_activity_key_variants(row))
    composites.extend(system_artifact_key_variants(row))
    composites.extend(browser_storage_key_variants(row))
    composites.extend(browser_timeline_key_variants(row))
    if has_ai_transcript_signal(row):
        composites.extend(ai_transcript_key_variants(row))
    if has_mobile_export_signal(row):
        composites.extend(mobile_export_key_variants(row))
    if has_mobile_app_signal(row):
        composites.extend(mobile_app_key_variants(row))
    if has_chat_app_signal(row):
        composites.extend(chat_app_key_variants(row))
    if has_email_signal(row):
        composites.extend(email_key_variants(row))
    if has_cloud_export_signal(row):
        composites.extend(cloud_export_key_variants(row))
    if has_cloud_api_signal(row):
        composites.extend(cloud_api_key_variants(row))

    usn = ntfs_int_value(row, USN_FIELD_ALIASES["usn"])
    # WHY: Record format: a USN record names the $MFT record of its file; it is not that record.
    mft_record_number = "" if usn else ntfs_int_value(row, MFT_FIELD_ALIASES["record_number"])
    mft_path = mft_path_value(row, MFT_FIELD_ALIASES["file_path"])
    mft_offset = ntfs_int_value(row, MFT_FIELD_ALIASES["record_offset"])
    if mft_record_number and mft_path:
        composites.append(normalize_key(f"mft-record:{mft_record_number}:{mft_path}"))
    if mft_record_number:
        composites.append(normalize_key(f"mft-record:{mft_record_number}"))
    if mft_offset:
        composites.append(normalize_key(f"mft-offset:{mft_offset}"))

    frn = ntfs_int_value(row, USN_FIELD_ALIASES["file_reference_number"])
    file_name = normalize_ntfs_file_name(first_value(row, USN_FIELD_ALIASES["file_name"]))
    cursor = ntfs_int_value(row, USN_FIELD_ALIASES["record_cursor"])
    if usn and frn and file_name:
        composites.append(normalize_key(f"usn-record:{usn}:{frn}:{file_name}"))
    if usn and frn:
        composites.append(normalize_key(f"usn-record:{usn}:{frn}"))
    if usn:
        composites.append(normalize_key(f"usn-record:{usn}"))
    if cursor and frn:
        composites.append(normalize_key(f"usn-cursor:{cursor}:{frn}"))
    composites.extend(usn_state_replay_key_variants(row))
    composites.extend(ese_key_variants(row))
    return composites


def row_family_hint(row: Mapping[str, object]) -> str:
    return normalize_mobile_identifier(
        first_value(row, ("artifact_type", "ArtifactType", "artifact_family", "ArtifactFamily", "source_type", "SourceType"))
    )
