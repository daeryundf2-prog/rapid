"""Comparison of native EVTX rows with trusted tool output."""

from __future__ import annotations

import hashlib
import html
import re
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence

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
    rapid_rows = [
        normalized for record in rapid_records for key, normalized in [_normalize_evtx_diff_record(record)] if key
    ]
    trusted_rows = [
        normalized for record in trusted_records for key, normalized in [_normalize_evtx_diff_record(record)] if key
    ]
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

    status = "pass"
    if not tool_name or not rapid_rows or not trusted_rows:
        status = "not-enough-evidence"
    elif missing_in_trusted or extra_in_trusted or mismatches or rapid_unkeyed or trusted_unkeyed:
        status = "diffs-present"

    normalized_tool = re.sub(r"[^a-z0-9]+", "", tool_name.lower())
    trusted_tool_recognized = any(hint in normalized_tool for hint in TRUSTED_EVTX_TOOL_HINTS)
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


def build_evtx_message_rendering_diff(
    rapid_records: Sequence[Mapping[str, object]],
    trusted_records: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    """Compare rendered EVTX messages against Event Viewer or trusted parser exports."""

    tool_name = str(trusted_tool or "").strip()
    rapid_by_key = {
        key: normalized
        for record in rapid_records
        for key, normalized in [_normalize_evtx_message_record(record)]
        if key
    }
    trusted_by_key = {
        key: normalized
        for record in trusted_records
        for key, normalized in [_normalize_evtx_message_record(record)]
        if key
    }

    missing_in_trusted = sorted(key for key in rapid_by_key if key not in trusted_by_key)
    extra_in_trusted = sorted(key for key in trusted_by_key if key not in rapid_by_key)
    mismatches: list[dict[str, object]] = []
    matched_count = 0
    for key in sorted(set(rapid_by_key) & set(trusted_by_key)):
        rapid = rapid_by_key[key]
        trusted = trusted_by_key[key]
        if rapid.get("message_normalized") == trusted.get("message_normalized"):
            matched_count += 1
            continue
        mismatches.append(
            {
                "record_key": key,
                "rapid_message_sha256": rapid.get("message_sha256", ""),
                "trusted_message_sha256": trusted.get("message_sha256", ""),
                "rapid_preview": rapid.get("message_preview", ""),
                "trusted_preview": trusted.get("message_preview", ""),
            }
        )

    status = "pass"
    if not tool_name or not rapid_by_key or not trusted_by_key:
        status = "not-enough-evidence"
    elif missing_in_trusted or extra_in_trusted or mismatches:
        status = "diffs-present"

    normalized_tool = re.sub(r"[^a-z0-9]+", "", tool_name.lower())
    trusted_tool_recognized = any(hint in normalized_tool for hint in TRUSTED_EVTX_TOOL_HINTS)
    return {
        "profile_version": "evtx-rendered-message-diff-v1",
        "trusted_tool": tool_name,
        "trusted_tool_recognized": trusted_tool_recognized,
        "rapid_record_count": len(rapid_by_key),
        "trusted_record_count": len(trusted_by_key),
        "matched_count": matched_count,
        "mismatch_count": len(mismatches),
        "missing_in_trusted_count": len(missing_in_trusted),
        "extra_in_trusted_count": len(extra_in_trusted),
        "status": status,
        "commercial_grade_evidence": status == "pass" and trusted_tool_recognized,
        "missing_in_trusted": missing_in_trusted[:100],
        "extra_in_trusted": extra_in_trusted[:100],
        "mismatches": mismatches[:100],
        "reportability_decision": {
            "decision": "rendered-message-diff-passed" if status == "pass" else "do-not-use-rendered-message-as-final",
            "allowed_use": (
                "support report-grade rendered-message wording with attached corpus/signoff"
                if status == "pass" and trusted_tool_recognized
                else "triage-only wording until Event Viewer/trusted parser message diff is clean"
            ),
            "blockers": [] if status == "pass" and trusted_tool_recognized else ["trusted-rendered-message-diff-required"],
        },
    }


def build_evtx_recovery_corpus_diff(
    rapid_candidates: Sequence[Mapping[str, object]],
    oracle_candidates: Sequence[Mapping[str, object]],
    *,
    oracle: str,
) -> dict[str, object]:
    """Compare recovered/corrupt EVTX candidates with hand-labeled or second-parser offsets."""

    oracle_name = str(oracle or "").strip()
    rapid_by_key = {
        key: normalized
        for candidate in rapid_candidates
        for key, normalized in [_normalize_evtx_recovery_candidate(candidate)]
        if key
    }
    oracle_by_key = {
        key: normalized
        for candidate in oracle_candidates
        for key, normalized in [_normalize_evtx_recovery_candidate(candidate)]
        if key
    }

    missing_in_oracle = sorted(key for key in rapid_by_key if key not in oracle_by_key)
    extra_in_oracle = sorted(key for key in oracle_by_key if key not in rapid_by_key)
    mismatches: list[dict[str, object]] = []
    matched_count = 0
    for key in sorted(set(rapid_by_key) & set(oracle_by_key)):
        rapid = rapid_by_key[key]
        oracle_row = oracle_by_key[key]
        field_diffs = []
        for field in (
            "record_sha256",
            "declared_size",
            "allocation_status",
            "recovery_status",
            "candidate_reason",
            "chunk_boundary_status",
        ):
            left = rapid.get(field, "")
            right = oracle_row.get(field, "")
            if left or right:
                if left != right:
                    field_diffs.append({"field": field, "rapid": left, "oracle": right})
        if field_diffs:
            mismatches.append({"candidate_key": key, "field_diffs": field_diffs})
        else:
            matched_count += 1

    status = "pass"
    if not oracle_name or not rapid_by_key or not oracle_by_key:
        status = "not-enough-evidence"
    elif missing_in_oracle or extra_in_oracle or mismatches:
        status = "diffs-present"

    recognized_oracle = bool(re.search(r"(hand|labeled|oracle|evtxecmd|hayabusa|chainsaw|velociraptor)", oracle_name, re.IGNORECASE))
    return {
        "profile_version": "evtx-recovery-corpus-diff-v1",
        "oracle": oracle_name,
        "oracle_recognized": recognized_oracle,
        "compare_fields": [
            "record_offset",
            "record_sha256",
            "declared_size",
            "allocation_status",
            "recovery_status",
            "candidate_reason",
            "chunk_boundary_status",
        ],
        "rapid_candidate_count": len(rapid_by_key),
        "oracle_candidate_count": len(oracle_by_key),
        "matched_count": matched_count,
        "mismatch_count": len(mismatches),
        "missing_in_oracle_count": len(missing_in_oracle),
        "extra_in_oracle_count": len(extra_in_oracle),
        "status": status,
        "commercial_grade_evidence": status == "pass" and recognized_oracle,
        "missing_in_oracle": missing_in_oracle[:100],
        "extra_in_oracle": extra_in_oracle[:100],
        "mismatches": mismatches[:100],
        "reportability_decision": {
            "decision": "recovery-corpus-diff-passed" if status == "pass" else "do-not-report-recovered-record-as-fact",
            "allowed_use": (
                "support report-grade recovered-record assertions with attached corpus/signoff"
                if status == "pass" and recognized_oracle
                else "triage-only recovered-record pivot until offset corpus diff is clean"
            ),
            "blockers": [] if status == "pass" and recognized_oracle else ["deleted-corrupt-recovery-corpus-diff-required"],
        },
    }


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


def _normalize_evtx_message_record(record: Mapping[str, object]) -> tuple[str, dict[str, str]]:
    record = _evtx_row_payload(record)
    key = _first_present_string(
        record,
        ("record_id", "event_record_id", "event_record_number", "record_number", "recordid"),
    )
    if not key:
        return "", {}
    message_rendering = record.get("message_rendering") if isinstance(record.get("message_rendering"), Mapping) else {}
    message = _first_present_string(record, ("event_message", "message", "rendered_message"))
    if not message and message_rendering:
        message = str(message_rendering.get("message") or message_rendering.get("event_message") or "")
    message_normalized = normalize_evtx_rendered_message(message)
    return key, {
        "record_id": key,
        "message_normalized": message_normalized,
        "message_sha256": hashlib.sha256(message_normalized.encode("utf-8", errors="replace")).hexdigest()
        if message_normalized
        else "",
        "message_preview": message_normalized[:240],
    }


def _normalize_evtx_recovery_candidate(candidate: Mapping[str, object]) -> tuple[str, dict[str, str]]:
    candidate = _evtx_row_payload(candidate)
    evidence = candidate.get("evtx_recovery_evidence") if isinstance(candidate.get("evtx_recovery_evidence"), Mapping) else {}
    context = candidate.get("evtx_recovery_context") if isinstance(candidate.get("evtx_recovery_context"), Mapping) else {}
    integrity = candidate.get("evtx_record_integrity") if isinstance(candidate.get("evtx_record_integrity"), Mapping) else {}
    chunk = candidate.get("evtx_chunk_context") if isinstance(candidate.get("evtx_chunk_context"), Mapping) else {}
    manifest = (
        candidate.get("evtx_recovery_report_citation_manifest")
        if isinstance(candidate.get("evtx_recovery_report_citation_manifest"), Mapping)
        else {}
    )
    manifest_identity = manifest.get("row_identity") if isinstance(manifest.get("row_identity"), Mapping) else {}
    manifest_refs = manifest.get("citation_refs") if isinstance(manifest.get("citation_refs"), list) else []
    manifest_record_ref = next(
        (
            item
            for item in manifest_refs
            if isinstance(item, Mapping) and item.get("ref_id") == "evtx-recovery-record-offset"
        ),
        {},
    )
    manifest_chunk_ref = next(
        (
            item
            for item in manifest_refs
            if isinstance(item, Mapping) and item.get("ref_id") == "evtx-recovery-chunk-boundary"
        ),
        {},
    )
    offset = _first_present_string(candidate, ("evtx_record_offset", "record_offset", "offset", "byte_offset"))
    if not offset:
        offset = _first_value_string(
            evidence.get("record_offset"),
            manifest_identity.get("record_offset"),
            manifest_record_ref.get("record_offset") if isinstance(manifest_record_ref, Mapping) else "",
        )
    if not offset:
        return "", {}
    key = _normalize_numeric_string(offset)
    return key, {
        "record_offset": key,
        "record_sha256": _first_value_string(
            _first_present_string(candidate, ("evtx_record_sha256", "record_sha256", "sha256")),
            manifest_identity.get("record_sha256"),
            manifest_record_ref.get("record_sha256") if isinstance(manifest_record_ref, Mapping) else "",
        ),
        "declared_size": _normalize_numeric_string(
            _first_value_string(
                _first_present_string(candidate, ("evtx_declared_size", "declared_size", "record_size")),
                evidence.get("declared_size"),
                integrity.get("declared_size"),
                manifest_record_ref.get("declared_size") if isinstance(manifest_record_ref, Mapping) else "",
            )
        ),
        "allocation_status": _first_value_string(
            _first_present_string(candidate, ("evtx_allocation_status", "allocation_status")),
            evidence.get("allocation_status"),
            context.get("allocation_status"),
            manifest_identity.get("allocation_status"),
        ),
        "recovery_status": _first_value_string(
            _first_present_string(candidate, ("evtx_recovery_status", "recovery_status", "status")),
            evidence.get("recovery_status"),
            context.get("status"),
            manifest_identity.get("recovery_status"),
        ),
        "candidate_reason": _first_value_string(
            _first_present_string(candidate, ("candidate_reason", "evtx_candidate_reason")),
            evidence.get("candidate_reason"),
            context.get("candidate_reason"),
            manifest_identity.get("candidate_reason"),
        ),
        "chunk_boundary_status": _first_value_string(
            _first_present_string(candidate, ("chunk_boundary_status", "evtx_chunk_boundary_status")),
            evidence.get("chunk_boundary_status"),
            chunk.get("chunk_boundary_status"),
            manifest_chunk_ref.get("chunk_boundary_status") if isinstance(manifest_chunk_ref, Mapping) else "",
        ),
    }


def _evtx_row_payload(record: Mapping[str, object]) -> Mapping[str, object]:
    """Accept flat exports and RapidTriage artifact rows with nested details."""

    details = record.get("details") if isinstance(record.get("details"), Mapping) else {}
    if not details:
        return record
    flattened = dict(details)
    for key, value in record.items():
        if key == "details":
            continue
        flattened.setdefault(key, value)
    return flattened


def _normalize_numeric_string(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        return str(int(text, 0))
    except ValueError:
        return text


def normalize_evtx_rendered_message(message: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(str(message or ""))).strip()


def _first_present_string(record: Mapping[str, object], keys: Sequence[str]) -> str:
    for key in keys:
        value = record.get(key)
        if value is not None and str(value) != "":
            return str(value)
    return ""


def _first_value_string(*values: object) -> str:
    for value in values:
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
