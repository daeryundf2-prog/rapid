"""Comparison of native EVTX rows with trusted tool output."""

from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence

from ..._shared import mapping_field
from .constants import (
    EVTX_TRUSTED_DIFF_COMPARE_FIELDS,
    EVTX_TRUSTED_DIFF_IDENTITY_FIELDS,
    TRUSTED_EVTX_TOOL_HINTS,
)


def evtx_commercial_blocker_analysis(blockers: Sequence[object]) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for raw in blockers:
        blocker = str(raw)
        if "independent" in blocker or "corpus" in blocker or "validation-required" in blocker:
            category = "external_validation"
            owner = "operator-or-independent-validator"
            next_step = "Attach real EVTX corpus, trusted-tool diff output, and reviewer signoff before commercial claims."
        elif "stream" in blocker or "large" in blocker or "chunk-crc" in blocker:
            category = "large_data_proof"
            owner = "engineering-plus-benchmark-lab"
            next_step = "Run large/corrupt EVTX benchmark corpus with chunk-level pass/fail evidence."
        elif "provider-message" in blocker or "binxml" in blocker:
            category = "internal_implementation"
            owner = "engineering"
            next_step = "Extend native BinXML/message rendering and add record-level expected-output tests."
        else:
            category = "internal_implementation"
            owner = "engineering"
            next_step = "Reduce parser-depth blocker with source-offset-preserving implementation and fixture coverage."
        rows.append(
            {
                "blocker": blocker,
                "category": category,
                "owner": owner,
                "next_step": next_step,
            }
        )
    return rows


def build_evtx_trusted_tool_record_diff(
    rapid_records: Sequence[Mapping[str, object]],
    trusted_records: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    """Compare normalized EVTX records against a trusted parser/export at record granularity.

    A record is identified by (source file name, channel, computer, EventRecordID); each
    identity field joins the key when both sides carry it, so one record id reused by two
    channels, hosts or logs stays two records. Both sides are multisets: duplicate rows are
    counted separately and every keyed row ends up matched, mismatched, missing or extra.
    Rows without a record id cannot be compared; they are counted and block a pass.
    """

    tool_name = str(trusted_tool or "").strip()
    rapid_rows = [row for key, row in map(_normalize_evtx_diff_record, rapid_records) if key]
    trusted_rows = [row for key, row in map(_normalize_evtx_diff_record, trusted_records) if key]
    rapid_unkeyed = len(rapid_records) - len(rapid_rows)
    trusted_unkeyed = len(trusted_records) - len(trusted_rows)
    key_fields = [
        field
        for field in EVTX_TRUSTED_DIFF_IDENTITY_FIELDS
        if any(row.get(field) for row in rapid_rows) and any(row.get(field) for row in trusted_rows)
    ]
    rapid_by_key = _group_evtx_diff_rows(rapid_rows, key_fields)
    trusted_by_key = _group_evtx_diff_rows(trusted_rows, key_fields)

    missing_in_trusted: list[dict[str, str]] = []
    extra_in_trusted: list[dict[str, str]] = []
    mismatches: list[dict[str, object]] = []
    matched_count = 0
    for key in sorted(set(rapid_by_key) | set(trusted_by_key)):
        unmatched_rapid, unmatched_trusted, matched = _pair_identical_evtx_diff_rows(
            rapid_by_key.get(key, []), trusted_by_key.get(key, [])
        )
        matched_count += matched
        for rapid, trusted in zip(unmatched_rapid, unmatched_trusted):
            field_diffs = [
                {"field": field, "rapid": rapid.get(field, ""), "trusted": trusted.get(field, "")}
                for field in EVTX_TRUSTED_DIFF_COMPARE_FIELDS
                if rapid.get(field, "") != trusted.get(field, "")
            ]
            mismatches.append(
                {
                    "record_key": rapid["record_id"],
                    "record_identity": _evtx_diff_identity(rapid, key_fields),
                    "field_diffs": field_diffs,
                }
            )
        paired = min(len(unmatched_rapid), len(unmatched_trusted))
        missing_in_trusted.extend(_evtx_diff_identity(row, key_fields) for row in unmatched_rapid[paired:])
        extra_in_trusted.extend(_evtx_diff_identity(row, key_fields) for row in unmatched_trusted[paired:])

    status = _diff_status(
        bool(tool_name and rapid_rows and trusted_rows),
        bool(missing_in_trusted or extra_in_trusted or mismatches or rapid_unkeyed or trusted_unkeyed),
    )
    trusted_tool_recognized = _is_trusted_evtx_tool(tool_name)
    return {
        "profile_version": "evtx-trusted-tool-record-diff-v2",
        "trusted_tool": tool_name,
        "trusted_tool_recognized": trusted_tool_recognized,
        "compare_fields": list(EVTX_TRUSTED_DIFF_COMPARE_FIELDS),
        "record_key_fields": [*key_fields, "record_id"],
        "rapid_input_row_count": len(rapid_records),
        "trusted_input_row_count": len(trusted_records),
        "rapid_record_count": len(rapid_rows),
        "trusted_record_count": len(trusted_rows),
        "rapid_unkeyed_row_count": rapid_unkeyed,
        "trusted_unkeyed_row_count": trusted_unkeyed,
        "rapid_duplicate_key_row_count": sum(len(rows) - 1 for rows in rapid_by_key.values()),
        "trusted_duplicate_key_row_count": sum(len(rows) - 1 for rows in trusted_by_key.values()),
        "matched_count": matched_count,
        "mismatch_count": len(mismatches),
        "missing_in_trusted_count": len(missing_in_trusted),
        "extra_in_trusted_count": len(extra_in_trusted),
        "status": status,
        "commercial_grade_evidence": status == "pass" and trusted_tool_recognized,
        "missing_in_trusted": [item["record_id"] for item in missing_in_trusted[:100]],
        "extra_in_trusted": [item["record_id"] for item in extra_in_trusted[:100]],
        "missing_in_trusted_records": missing_in_trusted[:100],
        "extra_in_trusted_records": extra_in_trusted[:100],
        "mismatches": mismatches[:100],
        "reportability_decision": {
            "decision": "record-diff-passed" if status == "pass" else "do-not-use-native-evtx-as-final",
            "allowed_use": (
                "support report-grade EVTX assertions with attached corpus/signoff"
                if status == "pass" and trusted_tool_recognized
                else "triage-only until trusted EVTX diff is clean"
            ),
            "blockers": [] if status == "pass" and trusted_tool_recognized else ["trusted-tool-record-diff-required"],
        },
    }


def _evtx_diff_key_value(field: str, value: str) -> str:
    text = str(value or "").strip()
    if field == "source_file":
        # Exports carry the acquiring machine's path; the log file name is the shared identity.
        text = re.split(r"[\\/]", text)[-1]
    return text.casefold()


def _group_evtx_diff_rows(
    rows: Sequence[dict[str, str]], key_fields: Sequence[str]
) -> dict[tuple[str, ...], list[dict[str, str]]]:
    grouped: dict[tuple[str, ...], list[dict[str, str]]] = defaultdict(list)
    for row in rows:
        key = (*(_evtx_diff_key_value(field, row.get(field, "")) for field in key_fields), row["record_id"])
        grouped[key].append(row)
    return grouped


def _evtx_diff_identity(row: Mapping[str, str], key_fields: Sequence[str]) -> dict[str, str]:
    return {"record_id": row["record_id"], **{field: row.get(field, "") for field in key_fields}}


def _pair_identical_evtx_diff_rows(
    rapid: Sequence[dict[str, str]], trusted: Sequence[dict[str, str]]
) -> tuple[list[dict[str, str]], list[dict[str, str]], int]:
    """Pair rows of one record key with identical compared fields first; return the leftovers."""

    def signature(row: Mapping[str, str]) -> tuple[str, ...]:
        return tuple(row.get(field, "") for field in EVTX_TRUSTED_DIFF_COMPARE_FIELDS)

    common = Counter(signature(row) for row in rapid) & Counter(signature(row) for row in trusted)

    def leftovers(rows: Sequence[dict[str, str]]) -> list[dict[str, str]]:
        budget = Counter(common)
        remaining: list[dict[str, str]] = []
        for row in sorted(rows, key=signature):
            if budget[signature(row)]:
                budget[signature(row)] -= 1
            else:
                remaining.append(row)
        return remaining

    return leftovers(rapid), leftovers(trusted), sum(common.values())


def _diff_status(has_evidence: bool, has_differences: bool) -> str:
    if not has_evidence:
        return "not-enough-evidence"
    return "diffs-present" if has_differences else "pass"


def _is_trusted_evtx_tool(tool_name: str) -> bool:
    normalized = re.sub(r"[^a-z0-9]+", "", tool_name.lower())
    return any(hint in normalized for hint in TRUSTED_EVTX_TOOL_HINTS)


def _normalize_evtx_diff_record(record: Mapping[str, object]) -> tuple[str, dict[str, str]]:
    record = _evtx_row_payload(record)
    key = _first_present_string(
        record,
        ("record_id", "event_record_id", "event_record_number", "record_number", "recordid"),
    )
    if not key:
        return "", {}
    normalized = {
        "record_id": key,
        "event_id": _first_present_string(record, ("event_id", "eventid", "id")),
        "provider_name": _first_present_string(record, ("provider_name", "provider", "providerName")),
        "channel": _first_present_string(record, ("channel", "log_name", "logname")),
        "computer": _first_present_string(record, ("computer", "computer_name", "hostname", "system_computer")),
        "source_file": _first_present_string(
            record,
            ("source_file", "SourceFile", "sourcefile", "source_path", "evtx_file", "EvtxFile", "evtxfile", "file_name"),
        ),
        "timestamp": _normalize_evtx_timestamp(
            _first_present_string(
                record,
                ("timestamp", "event_created_at", "time_created", "timeCreated", "time_created_system_time"),
            )
        ),
        "message_sha256": _first_present_string(
            record,
            ("message_sha256", "rendered_message_sha256", "event_message_sha256"),
        ),
        "template_sha256": _first_present_string(record, ("template_sha256", "binxml_template_sha256")),
    }
    message = _first_present_string(record, ("event_message", "message", "rendered_message"))
    if message and not normalized["message_sha256"]:
        normalized["message_sha256"] = hashlib.sha256(message.encode("utf-8", errors="replace")).hexdigest()
    template = _first_present_string(record, ("template", "template_preview", "normalized_template_preview"))
    if template and not normalized["template_sha256"]:
        normalized["template_sha256"] = hashlib.sha256(template.encode("utf-8", errors="replace")).hexdigest()
    return key, normalized


def _evtx_row_payload(record: Mapping[str, object]) -> Mapping[str, object]:
    """Accept flat exports and RapidTriage artifact rows with nested details."""

    details = mapping_field(record, "details")
    if not details:
        return record
    flattened = dict(details)
    for key, value in record.items():
        if key == "details":
            continue
        flattened.setdefault(key, value)
    return flattened


def _first_present_string(record: Mapping[str, object], keys: Sequence[str]) -> str:
    for key in keys:
        value = record.get(key)
        if value is not None and str(value) != "":
            return str(value)
    return ""


def _normalize_evtx_timestamp(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if text.endswith("Z"):
        return text[:-1] + "+00:00"
    return text
