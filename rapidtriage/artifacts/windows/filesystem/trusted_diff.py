"""Compare NTFS rows with the export of a trusted parser."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence

from ..._shared import mapping_field, normalized_diff_value
from ..row_values import (
    diff_row_payload,
    first_present,
    first_value,
    normalized_diff_list,
    normalized_fields,
    normalized_int_text,
)
from .values import exported_file_path

MFT_TRUSTED_TOOLS = {"mftecmd", "tsk", "sleuthkit", "fls", "istat", "velociraptor"}
USN_TRUSTED_TOOLS = {"mftecmd", "usnjrnl2csv", "usnparser", "velociraptor", "tsk", "sleuthkit"}

# WHY: Schema: the fields that choose which two rows are compared: their being equal says nothing about the other values.
MFT_KEY_FIELDS = frozenset({"record_number", "file_path", "record_offset"})
USN_KEY_FIELDS = frozenset({"usn", "file_reference_number", "file_name", "record_cursor"})
REPLAY_KEY_FIELDS = USN_KEY_FIELDS | {"transition", "previous_path", "new_path"}


def build_mft_trusted_diff(
    rapid_rows: Sequence[Mapping[str, object]],
    trusted_rows: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    return build_ntfs_trusted_diff(
        index_mft_rows(rapid_rows),
        index_mft_rows(trusted_rows),
        trusted_tool=trusted_tool,
        recognized_tools=MFT_TRUSTED_TOOLS,
        mode="mft-trusted-record-diff-v1",
        blocker="mft-trusted-record-diff-required",
        key_label="file_reference",
        key_fields=MFT_KEY_FIELDS,
    )


def build_usn_trusted_diff(
    rapid_rows: Sequence[Mapping[str, object]],
    trusted_rows: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    return build_ntfs_trusted_diff(
        index_usn_rows(rapid_rows),
        index_usn_rows(trusted_rows),
        trusted_tool=trusted_tool,
        recognized_tools=USN_TRUSTED_TOOLS,
        mode="usn-trusted-timeline-diff-v1",
        blocker="usn-trusted-timeline-diff-required",
        key_label="usn_key",
        key_fields=USN_KEY_FIELDS,
    )


def build_usn_state_replay_trusted_diff(
    rapid_rows: Sequence[Mapping[str, object]],
    trusted_rows: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    return build_ntfs_trusted_diff(
        index_usn_state_replay_rows(rapid_rows),
        index_usn_state_replay_rows(trusted_rows),
        trusted_tool=trusted_tool,
        recognized_tools=USN_TRUSTED_TOOLS | {"state-replay-fixture", "known-answer-state-replay"},
        mode="usn-trusted-state-replay-diff-v1",
        blocker="usn-trusted-state-replay-diff-required",
        key_label="state_replay_key",
        key_fields=REPLAY_KEY_FIELDS,
    )


def index_mft_rows(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        payload = diff_row_payload(row)
        fields = normalized_fields(payload)
        evidence = mapping_field(payload, "mft_record_evidence")
        identity = normalized_fields(mapping_field(evidence, "record_identity"))
        path_evidence = normalized_fields(mapping_field(evidence, "path_evidence"))
        attribute_evidence = normalized_fields(mapping_field(evidence, "attribute_evidence"))
        data_attribute = normalized_fields(first_mapping(payload.get("data_attributes")))

        record_number = normalized_int_text(
            first_present(
                first_value(fields, "entry_number", "record_number", "file_record_number", "frn", "entrynumber"),
                first_value(identity, "record_number", "file_record_number"),
            )
        )
        sequence_number = normalized_int_text(
            first_present(
                first_value(fields, "sequence_number", "sequence", "seq"),
                first_value(identity, "sequence_number", "sequence"),
            )
        )
        parent_reference = normalized_int_text(
            first_present(
                first_value(fields, "parent_record_number", "parent_reference", "parent_frn", "parent_entry_number", "parent_file_reference"),
                first_value(path_evidence, "parent_record_number", "parent_reference", "parent_entry_number"),
            )
        )
        path = normalized_diff_value(
            first_present(
                first_value(fields, "file_path") or exported_file_path(fields),
                first_value(path_evidence, "primary_path", "file_path", "path"),
            )
        )
        # WHY: Export format: "." is the volume root in the paths of MFTECmd, which other parsers leave empty.
        path = path[1:] if path.startswith("./") else path
        attribute_types = normalized_diff_list(
            first_present(
                first_value(fields, "attribute_types", "attributes", "attribute_type_names", "attribute_list"),
                first_value(attribute_evidence, "attribute_types", "attributes", "attribute_type_names"),
            )
        )
        runlist_status = normalized_diff_value(
            first_present(
                first_value(fields, "runlist_decode_status", "data_run_status", "data_runs_status", "runlist_status"),
                first_value(data_attribute, "runlist_decode_status", "data_run_status", "runlist_status"),
            )
        )
        resident_sha256 = normalized_diff_value(
            first_present(
                first_value(fields, "resident_sha256", "resident_data_sha256", "resident_data_hash", "sha256"),
                first_value(data_attribute, "resident_sha256", "resident_data_sha256", "sha256"),
            )
        )
        record_offset = normalized_int_text(
            first_present(
                first_value(fields, "record_offset", "source_offset", "offset", "byte_offset"),
                first_value(identity, "record_offset", "source_offset", "offset"),
            )
        )
        key = mft_diff_key(record_number=record_number, path=path, record_offset=record_offset)
        if not key:
            continue
        indexed[key] = {
            "record_number": record_number,
            "sequence_number": sequence_number,
            "parent_reference": parent_reference,
            "file_path": path,
            "timestamp": normalized_diff_value(
                first_value(
                    fields,
                    "timestamp",
                    "modified_at",
                    "created_at",
                    "si_time_created",
                    "created0x10",
                    "fn_time_created",
                    "standard_information_modified",
                )
            ),
            "deleted": normalized_deleted_state(fields),
            "attribute_types": attribute_types,
            "record_offset": record_offset,
            "runlist_decode_status": runlist_status,
            "resident_data_sha256": resident_sha256,
        }
    return indexed


def mft_diff_key(*, record_number: str, path: str, record_offset: str) -> str:
    if record_number and path:
        return f"{record_number}|{path}"
    if record_number:
        return record_number
    if path and record_offset:
        return f"{path}|{record_offset}"
    return path or record_offset


def first_mapping(value: object) -> Mapping[str, object]:
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        for item in value:
            if isinstance(item, Mapping):
                return item
    if isinstance(value, Mapping):
        return value
    return {}


def normalized_deleted_state(fields: Mapping[str, object]) -> str:
    deleted_value = first_value(fields, "deleted_hint", "deleted", "is_deleted", "isdeleted")
    if deleted_value not in (None, ""):
        return normalize_bool_text(deleted_value)
    in_use_value = first_value(fields, "in_use", "inuse", "isinuse", "allocated", "isallocated")
    if in_use_value in (None, ""):
        return ""
    answer = str(in_use_value).strip().lower()
    if answer in {"true", "yes", "y", "1"}:
        return "false"
    if answer in {"false", "no", "n", "0"}:
        return "true"
    return normalize_bool_text(in_use_value)


def normalize_bool_text(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    text = normalized_diff_value(value)
    if text in {"1", "yes", "y", "deleted", "true"}:
        return "true"
    if text in {"0", "no", "n", "active", "present", "allocated", "inuse", "in use", "false"}:
        return "false"
    return text


def index_usn_rows(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        payload = diff_row_payload(row)
        fields = normalized_fields(payload)
        evidence = mapping_field(payload, "usn_record_evidence")
        identity = normalized_fields(mapping_field(evidence, "record_identity"))
        file_reference = normalized_fields(mapping_field(evidence, "file_reference_evidence"))
        change_evidence = mapping_field(evidence, "change_evidence")
        change = normalized_fields(change_evidence)
        v4_extent_evidence = normalized_fields(mapping_field(change_evidence, "v4_extent_evidence"))

        usn = normalized_int_text(first_present(first_value(fields, "usn", "usn_number"), first_value(identity, "usn", "usn_number")))
        frn = normalized_int_text(
            first_present(
                first_value(fields, "file_reference_number", "frn", "file_reference", "filereference"),
                first_value(file_reference, "file_reference_number", "frn", "file_reference"),
            )
        )
        parent_reference = normalized_int_text(
            first_present(
                first_value(fields, "parent_file_reference_number", "parent_frn", "parent_reference", "parentfilereference"),
                first_value(file_reference, "parent_file_reference_number", "parent_frn", "parent_reference"),
            )
        )
        name = normalized_diff_value(
            first_present(
                first_value(fields, "file_name", "filename", "name", "file_path", "path"),
                first_value(file_reference, "file_name", "filename", "name", "file_path", "path"),
            )
        )
        record_cursor = normalized_int_text(
            first_present(
                first_value(fields, "record_cursor", "record_offset", "offset", "byte_offset"),
                first_value(identity, "record_cursor", "record_offset", "offset"),
            )
        )
        key = usn_diff_key(usn=usn, frn=frn, name=name, record_cursor=record_cursor)
        if not key:
            continue
        indexed[key] = {
            "usn": usn,
            "file_reference_number": frn,
            "parent_reference": parent_reference,
            "file_name": name,
            "reason": normalized_diff_list(
                first_present(
                    first_value(fields, "reason", "reason_flags", "usn_reason", "reasonflags"),
                    first_value(change, "reason", "reason_flags", "usn_reason", "reasonflags"),
                )
            ),
            "timestamp": normalized_diff_value(first_value(fields, "timestamp", "event_time", "time_created")),
            "major_version": normalized_int_text(first_present(first_value(fields, "major_version", "major"), first_value(identity, "major_version", "major"))),
            "source_info": normalized_diff_list(
                first_present(
                    first_value(fields, "source_info_flags", "source_info", "sourceinfo"),
                    first_value(change, "source_info_flags", "source_info", "sourceinfo"),
                )
            ),
            "file_attributes": normalized_diff_list(
                first_present(
                    first_value(fields, "file_attribute_names", "file_attributes", "attributes"),
                    first_value(change, "file_attribute_names", "file_attributes", "attributes"),
                )
            ),
            "record_cursor": record_cursor,
            "v4_extent_count": normalized_int_text(
                first_present(
                    first_value(fields, "v4_extent_count", "extent_count", "extentcount"),
                    first_value(v4_extent_evidence, "extent_count", "v4_extent_count", "extentcount"),
                )
            ),
        }
    return indexed


def index_usn_state_replay_rows(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        for transition in iter_usn_state_replay_rows(row):
            fields = normalized_fields(transition)
            frn = normalized_int_text(first_value(fields, "file_reference_number", "frn", "file_reference"))
            cursor = normalized_int_text(first_value(fields, "record_cursor", "record_offset", "offset", "byte_offset"))
            usn = normalized_int_text(first_value(fields, "usn", "usn_number"))
            transition_name = normalized_diff_value(first_value(fields, "transition", "transition_type", "state_transition"))
            timestamp = normalized_diff_value(first_value(fields, "timestamp", "event_time", "time_created"))
            previous_path = normalized_diff_value(first_value(fields, "previous_path", "old_path", "source_path"))
            new_path = normalized_diff_value(first_value(fields, "new_path", "path_candidate", "target_path"))
            file_name = normalized_diff_value(first_value(fields, "file_name", "filename", "name"))
            key = usn_state_replay_diff_key(
                usn=usn,
                cursor=cursor,
                frn=frn,
                transition=transition_name,
                previous_path=previous_path,
                new_path=new_path,
                file_name=file_name,
            )
            if not key:
                continue
            indexed[key] = {
                "usn": usn,
                "record_cursor": cursor,
                "file_reference_number": frn,
                "transition": transition_name,
                "timestamp": timestamp,
                "previous_path": previous_path,
                "new_path": new_path,
                "file_name": file_name,
                "state_effect": normalized_diff_value(first_value(fields, "state_effect", "effect")),
            }
    return indexed


def iter_usn_state_replay_rows(row: Mapping[str, object]) -> Iterable[Mapping[str, object]]:
    payload = diff_row_payload(row)
    replay = mapping_field(payload, "usn_replay_inventory_profile")
    state_preview = (
        replay.get("bounded_state_replay_preview")
        if isinstance(replay.get("bounded_state_replay_preview"), Mapping)
        else mapping_field(payload, "bounded_state_replay_preview")
    )
    transitions = state_preview.get("transitions")
    if isinstance(transitions, Sequence) and not isinstance(transitions, (str, bytes, bytearray)):
        for transition in transitions:
            if isinstance(transition, Mapping):
                yield transition
        return
    if first_value(normalized_fields(payload), "transition", "transition_type", "state_transition"):
        yield payload


def usn_state_replay_diff_key(
    *,
    usn: str,
    cursor: str,
    frn: str,
    transition: str,
    previous_path: str,
    new_path: str,
    file_name: str,
) -> str:
    if usn and frn and transition:
        return f"{usn}|{frn}|{transition}"
    if cursor and frn and transition:
        return f"{cursor}|{frn}|{transition}"
    if transition and (previous_path or new_path):
        return "|".join(item for item in (transition, previous_path, new_path) if item)
    return "|".join(item for item in (frn, transition, file_name, cursor) if item)


def usn_diff_key(*, usn: str, frn: str, name: str, record_cursor: str) -> str:
    if usn and frn and name:
        return f"{usn}|{frn}|{name}"
    if usn and frn:
        return f"{usn}|{frn}"
    if record_cursor and frn:
        return f"{record_cursor}|{frn}"
    return "|".join(item for item in (usn, frn, name, record_cursor) if item)


def build_ntfs_trusted_diff(
    rapid_index: Mapping[str, Mapping[str, str]],
    trusted_index: Mapping[str, Mapping[str, str]],
    *,
    trusted_tool: str,
    recognized_tools: set[str],
    mode: str,
    blocker: str,
    key_label: str,
    key_fields: frozenset[str],
) -> dict[str, object]:
    recognized_names = {item.replace(" ", "").lower() for item in recognized_tools}
    recognized = trusted_tool.strip().lower().replace(" ", "") in recognized_names
    common = sorted(set(rapid_index) & set(trusted_index))
    missing = sorted(set(rapid_index) - set(trusted_index))
    extra = sorted(set(trusted_index) - set(rapid_index))
    mismatches: list[dict[str, object]] = []
    uncompared: list[str] = []
    coverage: dict[str, dict[str, int]] = {}
    for key in common:
        compared = different = False
        for field, rapid_value in rapid_index[key].items():
            trusted_value = trusted_index[key].get(field, "")
            if not rapid_value or not trusted_value:
                outcome = "blank-in-trusted" if rapid_value else "blank-in-rapid" if trusted_value else "blank-in-both"
            else:
                outcome = "equal" if rapid_value == trusted_value else "different"
                compared |= field not in key_fields
            counts = coverage.setdefault(field, {})
            counts[outcome] = counts.get(outcome, 0) + 1
            if outcome == "different" and not different:
                different = True
                mismatches.append(
                    {
                        key_label: key,
                        "field": field,
                        "rapid_value": rapid_value,
                        "trusted_value": trusted_value,
                    }
                )
        if not compared and not different:
            uncompared.append(key)
    complete = common and not (missing or extra or mismatches or uncompared)
    status = "pass" if recognized and complete else "diffs-present"
    return {
        "mode": mode,
        "status": status,
        "trusted_tool": trusted_tool,
        "trusted_tool_recognized": recognized,
        "rapid_indexed_count": len(rapid_index),
        "trusted_indexed_count": len(trusted_index),
        "matched_count": len(common) - len(mismatches) - len(uncompared),
        "mismatch_count": len(mismatches),
        "uncompared_count": len(uncompared),
        "uncompared_sample": uncompared[:25],
        "field_comparison_counts": coverage,
        "missing_in_trusted_count": len(missing),
        "extra_in_trusted_count": len(extra),
        "mismatches": mismatches[:25],
        "missing_in_trusted_sample": missing[:25],
        "extra_in_trusted_sample": extra[:25],
        "commercial_grade_evidence": status == "pass",
        "reportability_decision": {
            "decision": "trusted-diff-passed" if status == "pass" else "do-not-use-native-output-as-final",
            "blockers": [] if status == "pass" else [blocker],
        },
    }
