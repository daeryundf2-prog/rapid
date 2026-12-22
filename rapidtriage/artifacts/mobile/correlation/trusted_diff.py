"""Diff of correlation rows against a trusted tool's output."""

from __future__ import annotations

from collections.abc import Mapping

from ..constants import (
    MOBILE_CORRELATION_TRUSTED_DIFF_BLOCKERS,
    MOBILE_CORRELATION_TRUSTED_TOOLS,
)
from ..detect import first_mobile_alias
from ..helpers import normalized_mobile_diff_value


def build_mobile_correlation_trusted_diff(
    rapid_rows: list[Mapping[str, object]],
    trusted_rows: list[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    rapid_index = index_mobile_correlation_rows(rapid_rows)
    trusted_index = index_mobile_correlation_rows(trusted_rows)
    recognized = trusted_tool.strip().lower().replace(" ", "") in {
        item.replace(" ", "").lower() for item in MOBILE_CORRELATION_TRUSTED_TOOLS
    }
    common = sorted(set(rapid_index) & set(trusted_index))
    missing = sorted(set(rapid_index) - set(trusted_index))
    extra = sorted(set(trusted_index) - set(rapid_index))
    mismatches: list[dict[str, object]] = []
    for key in common:
        for field, rapid_value in rapid_index[key].items():
            trusted_value = trusted_index[key].get(field, "")
            if rapid_value and trusted_value and rapid_value != trusted_value:
                mismatches.append(
                    {
                        "mobile_correlation_key": key,
                        "field": field,
                        "rapid_value": rapid_value,
                        "trusted_value": trusted_value,
                    }
                )
                break
    status = "pass" if recognized and common and not missing and not extra and not mismatches else "diffs-present"
    return {
        "mode": "mobile-correlation-trusted-diff-v1",
        "status": status,
        "trusted_tool": trusted_tool,
        "trusted_tool_recognized": recognized,
        "rapid_indexed_count": len(rapid_index),
        "trusted_indexed_count": len(trusted_index),
        "matched_count": len(common) - len(mismatches),
        "mismatch_count": len(mismatches),
        "missing_in_trusted_count": len(missing),
        "extra_in_trusted_count": len(extra),
        "mismatches": mismatches[:25],
        "missing_in_trusted_sample": missing[:25],
        "extra_in_trusted_sample": extra[:25],
        "commercial_grade_evidence": status == "pass",
        "reportability_decision": {
            "decision": "trusted-diff-passed" if status == "pass" else "do-not-use-mobile-correlation-output-as-final",
            "blockers": [] if status == "pass" else list(MOBILE_CORRELATION_TRUSTED_DIFF_BLOCKERS.values()),
        },
    }


def index_mobile_correlation_rows(rows: list[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        kind = normalized_mobile_diff_value(first_mobile_alias(row, "kind", "artifact_type", "event_type", "type"))
        service = normalized_mobile_diff_value(first_mobile_alias(row, "service", "app_identifier", "app"))
        message_id = normalized_mobile_diff_value(first_mobile_alias(row, "message_id", "msg_id", "id"))
        actor = normalized_mobile_diff_value(first_mobile_alias(row, "actor", "participant", "phone", "email"))
        media_sha256 = normalized_mobile_diff_value(first_mobile_alias(row, "media_sha256", "sha256", "attachment_sha256"))
        schema_version = normalized_mobile_diff_value(first_mobile_alias(row, "schema_or_app_version", "schema_version", "app_version", "version"))
        timestamp = normalized_mobile_diff_value(first_mobile_alias(row, "timestamp", "message_timestamp", "date"))
        key = "|".join(item for item in (kind, service, message_id, actor, media_sha256, schema_version, timestamp) if item)
        if not key:
            continue
        indexed[key] = {
            "kind": kind,
            "service": service,
            "message_id": message_id,
            "actor": actor,
            "media_sha256": media_sha256,
            "schema_or_app_version": schema_version,
            "timestamp": timestamp,
        }
    return indexed
