"""Field indexes and comparisons of the row families that differ only in keys, fields, limit and mode name."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import NamedTuple

from . import browser, ese, limits, messaging, mobile, ntfs, windows_activity
from .field_diff import (
    FieldIndex,
    build_field_index,
    common_record_pairs,
    diff_common_fields,
    field_indexes,
)

Row = Mapping[str, object]


class FieldFamily(NamedTuple):
    mode: str
    row_limit: int
    key_variants: Callable[[Row], list[str]]
    normalized_fields: Callable[[Row], dict[str, str]]
    signal: Callable[[Row], bool] | None = None
    missing_field_fails: bool = False


# WHY: the order is the key order of both the datasets and the comparisons in the written evidence report.
FIELD_FAMILIES = {
    "mft": FieldFamily(
        "mft-record-field-diff", limits.MAX_NTFS_FIELD_DIFF_ROWS,
        ntfs.mft_key_variants, ntfs.mft_normalized_fields,
    ),
    "usn": FieldFamily(
        "usn-journal-field-diff", limits.MAX_NTFS_FIELD_DIFF_ROWS,
        ntfs.usn_key_variants, ntfs.usn_normalized_fields,
    ),
    "usn_state_replay": FieldFamily(
        "usn-state-replay-field-diff", limits.MAX_USN_STATE_REPLAY_FIELD_DIFF_ROWS,
        ntfs.usn_state_replay_key_variants, ntfs.usn_state_replay_normalized_fields,
    ),
    "ese": FieldFamily(
        "ese-srum-windows-edb-field-diff", limits.MAX_ESE_FIELD_DIFF_ROWS,
        ese.ese_key_variants, ese.ese_normalized_fields,
    ),
    "os_account": FieldFamily(
        "os-account-sam-security-system-field-diff", limits.MAX_OS_ACCOUNT_FIELD_DIFF_ROWS,
        windows_activity.os_account_key_variants, windows_activity.os_account_normalized_fields,
    ),
    "execution_artifact": FieldFamily(
        "execution-artifact-amcache-shimcache-bam-dam-field-diff", limits.MAX_EXECUTION_ARTIFACT_FIELD_DIFF_ROWS,
        windows_activity.execution_artifact_key_variants, windows_activity.execution_artifact_normalized_fields,
    ),
    "user_activity": FieldFamily(
        "user-activity-jumplist-shellbags-prefetch-lnk-field-diff", limits.MAX_USER_ACTIVITY_FIELD_DIFF_ROWS,
        windows_activity.user_activity_key_variants, windows_activity.user_activity_normalized_fields,
    ),
    "system_artifact": FieldFamily(
        "system-artifact-task-defender-firewall-wer-wmi-field-diff", limits.MAX_SYSTEM_ARTIFACT_FIELD_DIFF_ROWS,
        windows_activity.system_artifact_key_variants, windows_activity.system_artifact_normalized_fields,
    ),
    "browser_storage": FieldFamily(
        "browser-cache-session-extension-sync-storage-field-diff", limits.MAX_BROWSER_FIELD_DIFF_ROWS,
        browser.browser_storage_key_variants, browser.browser_storage_normalized_fields,
    ),
    "browser_timeline": FieldFamily(
        "browser-unified-timeline-field-diff", limits.MAX_BROWSER_FIELD_DIFF_ROWS,
        browser.browser_timeline_key_variants, browser.browser_timeline_normalized_fields,
    ),
    "ai_transcript": FieldFamily(
        "ai-service-transcript-qa-field-diff", limits.MAX_MESSAGING_FIELD_DIFF_ROWS,
        messaging.ai_transcript_key_variants, messaging.ai_transcript_normalized_fields,
        messaging.has_ai_transcript_signal, missing_field_fails=True,
    ),
    "mobile_export": FieldFamily(
        "mobile-vendor-ios-android-export-field-diff", limits.MAX_MOBILE_FIELD_DIFF_ROWS,
        mobile.mobile_export_key_variants, mobile.mobile_export_normalized_fields,
        mobile.has_mobile_export_signal, missing_field_fails=True,
    ),
    "mobile_app": FieldFamily(
        "mobile-apk-app-data-field-diff", limits.MAX_MOBILE_FIELD_DIFF_ROWS,
        mobile.mobile_app_key_variants, mobile.mobile_app_normalized_fields,
        mobile.has_mobile_app_signal, missing_field_fails=True,
    ),
    "chat_app": FieldFamily(
        "messenger-chat-app-field-diff", limits.MAX_MESSAGING_FIELD_DIFF_ROWS,
        messaging.chat_app_key_variants, messaging.chat_app_normalized_fields,
        messaging.has_chat_app_signal, missing_field_fails=True,
    ),
    "email": FieldFamily(
        "email-mailbox-field-diff", limits.MAX_MESSAGING_FIELD_DIFF_ROWS,
        messaging.email_key_variants, messaging.email_normalized_fields,
        messaging.has_email_signal, missing_field_fails=True,
    ),
    "cloud_export": FieldFamily(
        "cloud-provider-export-field-diff", limits.MAX_MESSAGING_FIELD_DIFF_ROWS,
        messaging.cloud_export_key_variants, messaging.cloud_export_normalized_fields,
        messaging.has_cloud_export_signal, missing_field_fails=True,
    ),
    "cloud_api": FieldFamily(
        "cloud-api-response-field-diff", limits.MAX_MESSAGING_FIELD_DIFF_ROWS,
        messaging.cloud_api_key_variants, messaging.cloud_api_normalized_fields,
        messaging.has_cloud_api_signal, missing_field_fails=True,
    ),
}


def family_field_index(name: str, rows: Sequence[Row]) -> FieldIndex:
    family = FIELD_FAMILIES[name]
    return build_field_index(
        rows,
        limit=family.row_limit,
        signal=family.signal,
        key_variants=family.key_variants,
        normalized_fields=family.normalized_fields,
    )


def compare_family_fields(
    name: str,
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
) -> dict[str, object]:
    family = FIELD_FAMILIES[name]
    rapid_index, reference_index = field_indexes(rapid_dataset, reference_dataset, f"{name}_field_index")
    common_key_variants, pairs = common_record_pairs(
        rapid_index,
        reference_index,
        (
            "record_number", "usn", "record_cursor", "row_id", "source_offset", "source_record_id", "message_id",
            "file_id", "group_name", "privilege_name",
        ),
    )
    return {
        "mode": family.mode,
        "rapid_indexed_count": len(rapid_index),
        "reference_indexed_count": len(reference_index),
        "common_record_count": len(pairs),
        "common_key_variant_count": len(common_key_variants),
        **diff_common_fields(
            pairs,
            key_name=f"{name}_key",
            row_limit=family.row_limit,
            index_truncated=rapid_index.truncated or reference_index.truncated,
        ),
    }
