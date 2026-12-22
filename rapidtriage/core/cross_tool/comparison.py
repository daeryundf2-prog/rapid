"""Compares one RapidTriage dataset with one reference dataset."""

from __future__ import annotations

from collections.abc import Mapping

from .browser import compare_browser_storage_fields, compare_browser_timeline_fields
from .ese import compare_ese_fields
from .event_logs import compare_record_fields
from .limits import MAX_ROWS_PER_TOOL
from .messaging import (
    compare_ai_transcript_fields,
    compare_chat_app_fields,
    compare_cloud_api_fields,
    compare_cloud_export_fields,
    compare_email_fields,
)
from .mobile import compare_mobile_app_fields, compare_mobile_export_fields
from .ntfs import (
    compare_mft_fields,
    compare_usn_fields,
    compare_usn_state_replay_fields,
)
from .registry import compare_registry_fields
from .windows_activity import (
    compare_execution_artifact_fields,
    compare_os_account_fields,
    compare_system_artifact_fields,
    compare_user_activity_fields,
)


def compare_datasets(
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
    *,
    min_overlap: float,
) -> dict[str, object]:
    rapid_keys = set(str(item) for item in rapid_dataset.get("keys", []) if str(item))
    reference_keys = set(str(item) for item in reference_dataset.get("keys", []) if str(item))
    overlap = sorted(rapid_keys & reference_keys)
    missing_in_rapid = sorted(reference_keys - rapid_keys)
    only_in_rapid = sorted(rapid_keys - reference_keys)
    denominator = max(len(reference_keys), 1)
    overlap_ratio = round(len(overlap) / denominator, 4)
    row_count_delta = int(rapid_dataset.get("row_count", 0)) - int(reference_dataset.get("row_count", 0))
    rapid_quality = rapid_dataset.get("key_quality") if isinstance(rapid_dataset.get("key_quality"), Mapping) else {}
    reference_quality = reference_dataset.get("key_quality") if isinstance(reference_dataset.get("key_quality"), Mapping) else {}
    input_quality_blockers = input_quality_blockers_for_comparison(
        rapid_dataset=rapid_dataset,
        reference_dataset=reference_dataset,
        rapid_quality=rapid_quality,
        reference_quality=reference_quality,
    )
    status = "pass"
    if reference_keys and overlap_ratio < min_overlap:
        status = "failed"
    elif abs(row_count_delta) > max(int(reference_dataset.get("row_count", 0)) * 0.25, 10):
        status = "warning"
    field_comparison = compare_record_fields(rapid_dataset, reference_dataset)
    registry_field_comparison = compare_registry_fields(rapid_dataset, reference_dataset)
    mft_field_comparison = compare_mft_fields(rapid_dataset, reference_dataset)
    usn_field_comparison = compare_usn_fields(rapid_dataset, reference_dataset)
    usn_state_replay_field_comparison = compare_usn_state_replay_fields(rapid_dataset, reference_dataset)
    ese_field_comparison = compare_ese_fields(rapid_dataset, reference_dataset)
    os_account_field_comparison = compare_os_account_fields(rapid_dataset, reference_dataset)
    execution_artifact_field_comparison = compare_execution_artifact_fields(rapid_dataset, reference_dataset)
    user_activity_field_comparison = compare_user_activity_fields(rapid_dataset, reference_dataset)
    system_artifact_field_comparison = compare_system_artifact_fields(rapid_dataset, reference_dataset)
    browser_storage_field_comparison = compare_browser_storage_fields(rapid_dataset, reference_dataset)
    browser_timeline_field_comparison = compare_browser_timeline_fields(rapid_dataset, reference_dataset)
    ai_transcript_field_comparison = compare_ai_transcript_fields(rapid_dataset, reference_dataset)
    mobile_export_field_comparison = compare_mobile_export_fields(rapid_dataset, reference_dataset)
    mobile_app_field_comparison = compare_mobile_app_fields(rapid_dataset, reference_dataset)
    chat_app_field_comparison = compare_chat_app_fields(rapid_dataset, reference_dataset)
    email_field_comparison = compare_email_fields(rapid_dataset, reference_dataset)
    cloud_export_field_comparison = compare_cloud_export_fields(rapid_dataset, reference_dataset)
    cloud_api_field_comparison = compare_cloud_api_fields(rapid_dataset, reference_dataset)
    if field_comparison["mismatch_count"] or field_comparison["missing_common_field_count"]:
        status = "failed"
    if registry_field_comparison["mismatch_count"]:
        status = "failed"
    if mft_field_comparison["mismatch_count"]:
        status = "failed"
    if usn_field_comparison["mismatch_count"]:
        status = "failed"
    if usn_state_replay_field_comparison["mismatch_count"]:
        status = "failed"
    if ese_field_comparison["mismatch_count"]:
        status = "failed"
    if os_account_field_comparison["mismatch_count"]:
        status = "failed"
    if execution_artifact_field_comparison["mismatch_count"]:
        status = "failed"
    if user_activity_field_comparison["mismatch_count"]:
        status = "failed"
    if system_artifact_field_comparison["mismatch_count"]:
        status = "failed"
    if browser_storage_field_comparison["mismatch_count"]:
        status = "failed"
    if browser_timeline_field_comparison["mismatch_count"]:
        status = "failed"
    if (
        ai_transcript_field_comparison["mismatch_count"]
        or ai_transcript_field_comparison["missing_common_field_count"]
    ):
        status = "failed"
    if (
        mobile_export_field_comparison["mismatch_count"]
        or mobile_export_field_comparison["missing_common_field_count"]
    ):
        status = "failed"
    if mobile_app_field_comparison["mismatch_count"] or mobile_app_field_comparison["missing_common_field_count"]:
        status = "failed"
    if chat_app_field_comparison["mismatch_count"] or chat_app_field_comparison["missing_common_field_count"]:
        status = "failed"
    if email_field_comparison["mismatch_count"] or email_field_comparison["missing_common_field_count"]:
        status = "failed"
    if cloud_export_field_comparison["mismatch_count"] or cloud_export_field_comparison["missing_common_field_count"]:
        status = "failed"
    if cloud_api_field_comparison["mismatch_count"] or cloud_api_field_comparison["missing_common_field_count"]:
        status = "failed"
    if input_quality_blockers:
        status = "failed"
    return {
        "reference_name": reference_dataset.get("name", ""),
        "status": status,
        "rapid_row_count": rapid_dataset.get("row_count", 0),
        "reference_row_count": reference_dataset.get("row_count", 0),
        "row_count_delta": row_count_delta,
        "rapid_key_count": len(rapid_keys),
        "reference_key_count": len(reference_keys),
        "overlap_count": len(overlap),
        "overlap_ratio": overlap_ratio,
        "missing_in_rapid_sample": missing_in_rapid[:50],
        "only_in_rapid_sample": only_in_rapid[:50],
        "input_quality": {
            "rapid_truncated": bool(rapid_dataset.get("truncated")),
            "reference_truncated": bool(reference_dataset.get("truncated")),
            "rapid_row_cap": int(rapid_dataset.get("row_cap") or MAX_ROWS_PER_TOOL),
            "reference_row_cap": int(reference_dataset.get("row_cap") or MAX_ROWS_PER_TOOL),
            "rapid_duplicate_key_count": int(rapid_quality.get("duplicate_key_count") or 0),
            "reference_duplicate_key_count": int(reference_quality.get("duplicate_key_count") or 0),
            "rapid_unkeyed_row_count": int(rapid_quality.get("unkeyed_row_count") or 0),
            "reference_unkeyed_row_count": int(reference_quality.get("unkeyed_row_count") or 0),
            "rapid_duplicate_key_samples": rapid_quality.get("duplicate_key_samples", [])[:10]
            if isinstance(rapid_quality.get("duplicate_key_samples"), list)
            else [],
            "reference_duplicate_key_samples": reference_quality.get("duplicate_key_samples", [])[:10]
            if isinstance(reference_quality.get("duplicate_key_samples"), list)
            else [],
            "blockers": input_quality_blockers,
        },
        "record_field_comparison": field_comparison,
        "registry_field_comparison": registry_field_comparison,
        "mft_field_comparison": mft_field_comparison,
        "usn_field_comparison": usn_field_comparison,
        "usn_state_replay_field_comparison": usn_state_replay_field_comparison,
        "ese_field_comparison": ese_field_comparison,
        "os_account_field_comparison": os_account_field_comparison,
        "execution_artifact_field_comparison": execution_artifact_field_comparison,
        "user_activity_field_comparison": user_activity_field_comparison,
        "system_artifact_field_comparison": system_artifact_field_comparison,
        "browser_storage_field_comparison": browser_storage_field_comparison,
        "browser_timeline_field_comparison": browser_timeline_field_comparison,
        "ai_transcript_field_comparison": ai_transcript_field_comparison,
        "mobile_export_field_comparison": mobile_export_field_comparison,
        "mobile_app_field_comparison": mobile_app_field_comparison,
        "chat_app_field_comparison": chat_app_field_comparison,
        "email_field_comparison": email_field_comparison,
        "cloud_export_field_comparison": cloud_export_field_comparison,
        "cloud_api_field_comparison": cloud_api_field_comparison,
        "release_gate": "review-required" if status != "pass" else "comparison-passed",
    }


def input_quality_blockers_for_comparison(
    *,
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
    rapid_quality: Mapping[str, object],
    reference_quality: Mapping[str, object],
) -> list[str]:
    blockers: list[str] = []
    if bool(rapid_dataset.get("truncated")):
        blockers.append("rapid-output-row-cap-truncated")
    if bool(reference_dataset.get("truncated")):
        blockers.append("reference-output-row-cap-truncated")
    if int(rapid_quality.get("duplicate_key_count") or 0) > 0:
        blockers.append("rapid-output-duplicate-record-keys")
    if int(reference_quality.get("duplicate_key_count") or 0) > 0:
        blockers.append("reference-output-duplicate-record-keys")
    if int(rapid_quality.get("unkeyed_row_count") or 0) > 0:
        blockers.append("rapid-output-unkeyed-rows")
    if int(reference_quality.get("unkeyed_row_count") or 0) > 0:
        blockers.append("reference-output-unkeyed-rows")
    return blockers


def comparison_has_input_quality_blockers(comparison: Mapping[str, object]) -> bool:
    input_quality = comparison.get("input_quality") if isinstance(comparison.get("input_quality"), Mapping) else {}
    blockers = input_quality.get("blockers")
    return isinstance(blockers, list) and bool(blockers)
