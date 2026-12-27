"""LOG1/LOG2 detection, header reading and replay disclosure; logs are never replayed."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from ....core.report_grade import as_mapping
from ..._shared import file_hashes, read_u32
from .constants import PARSER_VERSION


def registry_transaction_log_evidence(
    path: Path,
    *,
    hive_metadata: Mapping[str, object] | None = None,
) -> dict[str, object]:
    candidates = registry_transaction_log_candidates(path)
    present: list[dict[str, object]] = []
    missing: list[str] = []
    seen_present: set[tuple[int, int]] = set()
    for candidate in candidates:
        if candidate.is_file():
            stat = candidate.stat()
            identity = (stat.st_dev, stat.st_ino)
            if identity in seen_present:
                continue
            seen_present.add(identity)
            resolved = candidate.resolve()
            header = parse_registry_transaction_log_header(candidate)
            present.append(
                {
                    "path": str(resolved),
                    "name": candidate.name,
                    "size": stat.st_size,
                    "hashes": file_hashes(candidate),
                    "header": header,
                    "signature_status": header["signature_status"],
                    "replay_readiness": registry_transaction_log_replay_readiness(header, stat.st_size),
                }
            )
        elif candidate.name.upper().endswith((".LOG1", ".LOG2")) and candidate.name.upper() not in {
            name.upper() for name in missing
        }:
            missing.append(candidate.name)
    if present:
        status = "present-not-replayed"
    else:
        status = "absent"
    expected_names = [candidate.name for candidate in candidates]
    valid_log_count = sum(1 for item in present if item.get("signature_status") == "recognized-transaction-log")
    invalid_log_count = len(present) - valid_log_count
    replay_inputs = registry_transaction_replay_inputs(present)
    hive_secondary = int((hive_metadata or {}).get("sequence_secondary") or 0)
    hive_primary = int((hive_metadata or {}).get("sequence_primary") or 0)
    newer_sequences: list[int] = []
    if hive_metadata is not None:
        threshold = hive_secondary or hive_primary
        for item in present:
            header = as_mapping(item.get("header"))
            for sequence in header.get("log_entry_sequences") or []:
                if isinstance(sequence, int) and threshold and sequence >= threshold:
                    newer_sequences.append(sequence)
    newer_sequences = sorted(set(newer_sequences))
    return {
        "hive_sequence_primary": hive_primary,
        "hive_sequence_secondary": hive_secondary,
        "hive_dirty": bool((hive_metadata or {}).get("dirty")),
        "newer_sequence_not_replayed": bool(newer_sequences),
        "newer_log_entry_count": len(newer_sequences),
        "newer_sequence_range": [newer_sequences[0], newer_sequences[-1]] if newer_sequences else [],
        "profile_version": "registry-transaction-log-evidence-v1",
        "status": status,
        "transaction_log_replay_applied": False,
        "replay_policy": "detect-and-disclose-only",
        "replay_status": "not-applied",
        "present_count": len(present),
        "recognized_log_count": valid_log_count,
        "unrecognized_log_count": invalid_log_count,
        "missing_count": len(missing),
        "present_logs": present,
        "missing_log_names": missing,
        "expected_log_names": expected_names,
        "replay_inputs": replay_inputs,
        "transaction_context_quality": registry_transaction_context_quality(
            present_count=len(present),
            recognized_log_count=valid_log_count,
            expected_names=expected_names,
            missing_names=missing,
        ),
        "impact_statement": (
            "Transaction logs are present but not replayed; recent committed or rolled-back key/value changes may "
            "be absent from native rows until replay or second-parser comparison is attached."
            if present
            else "No adjacent transaction logs were found; native rows reflect the hive file as supplied, but absence should be confirmed against collection scope."
        ),
        "commercial_blocker": "transaction-log-replay-not-implemented",
        "validation_guidance": (
            "LOG1/LOG2 presence is recorded so analysts can distinguish absent transaction context from "
            "present-but-not-replayed transaction logs. Commercial-grade reconstruction still requires replay "
            "or second-parser diff evidence."
        ),
    }


def registry_transaction_log_candidates(path: Path) -> list[Path]:
    expected = [path.with_name(f"{path.name}.LOG1"), path.with_name(f"{path.name}.LOG2")]
    wanted = {f"{path.name}.log".casefold(), f"{path.name}.log1".casefold(), f"{path.name}.log2".casefold()}
    try:
        actual = sorted(
            (child for child in path.parent.iterdir() if child.name.casefold() in wanted),
            key=lambda item: item.name.casefold(),
        )
    except OSError:
        actual = []
    present_names = {child.name.casefold() for child in actual}
    return [*actual, *(item for item in expected if item.name.casefold() not in present_names)]


def parse_registry_transaction_log_header(path: Path) -> dict[str, object]:
    try:
        with path.open("rb") as handle:
            header = handle.read(512)
    except OSError as exc:
        return {
            "profile_version": "registry-transaction-log-header-v1",
            "signature": "",
            "signature_hex": "",
            "signature_status": "unreadable",
            "read_error": str(exc)[:200],
            "header_size_observed": 0,
            "likely_log_version": "unknown",
            "sequence_number": 0,
            "hive_sequence_hint": 0,
            "flags": 0,
        }
    signature = header[:4]
    signature_text = signature.decode("ascii", errors="replace")
    entries: dict[str, object] = {"log_entry_count": 0, "log_entry_sequences": []}
    log_format = "unknown"
    file_type = read_u32(header, 28) if signature == b"regf" else 0
    marker = b""
    if signature == b"regf":
        # Modern logs (Windows 8.1+) start with a base-block copy (file type 6) followed by
        # HvLE log entries at offset 512; legacy logs carry a DIRT dirty vector there.
        try:
            with path.open("rb") as handle:
                handle.seek(512)
                marker = handle.read(4)
        except OSError:
            marker = b""
        if marker == b"HvLE":
            log_format = "new-hvle"
            entries = parse_registry_transaction_log_entries(path)
        elif marker == b"DIRT":
            log_format = "legacy-dirt"
        else:
            log_format = "base-block-only"
    elif signature in {b"HvLE", b"HvLG"}:
        log_format = "hvle-at-offset-0"
    recognized = log_format in {"new-hvle", "legacy-dirt", "hvle-at-offset-0"}
    if recognized:
        signature_status = "recognized-transaction-log"
    elif signature == b"regf":
        signature_status = "hive-like-header"
    else:
        signature_status = "unrecognized"
    # WHY: a base block has its sequence numbers at 4 and 8 and its flags at 144, a log entry its size at 4, flags at 8
    # and one sequence number at 12 (regf specification).
    sequence_at, hint_at, flags_at = {b"regf": (4, 8, 144), b"HvLE": (12, 0, 8)}.get(signature, (4, 8, 12))
    return {
        "profile_version": "registry-transaction-log-header-v2",
        "signature": signature_text,
        "signature_hex": signature.hex(),
        "signature_status": signature_status,
        "read_error": "",
        "header_size_observed": len(header),
        "likely_log_version": "windows-registry-transaction-log" if recognized else "unknown",
        "log_format": log_format,
        "log_file_type": file_type,
        "sequence_number": read_u32(header, sequence_at),
        "hive_sequence_hint": read_u32(header, hint_at) if hint_at else 0,
        "flags": read_u32(header, flags_at),
        "replay_applied": False,
        **entries,
    }


def registry_transaction_log_replay_readiness(header: Mapping[str, object], size: int) -> dict[str, object]:
    recognized = header.get("signature_status") == "recognized-transaction-log"
    sufficient_size = size >= 512
    return {
        "profile_version": "registry-transaction-log-replay-readiness-v1",
        "header_recognized": recognized,
        "size_bytes": size,
        "minimum_header_present": sufficient_size,
        "candidate_for_future_replay": bool(recognized and sufficient_size),
        "blockers": []
        if recognized and sufficient_size
        else [
            blocker
            for blocker, failed in (
                ("transaction-log-header-not-recognized", not recognized),
                ("transaction-log-header-too-small", not sufficient_size),
            )
            if failed
        ],
    }


def registry_transaction_replay_inputs(present_logs: Sequence[Mapping[str, object]]) -> dict[str, object]:
    names = {str(item.get("name") or "").lower(): item for item in present_logs}
    log1 = next((item for name, item in names.items() if name.endswith(".log1")), None)
    log2 = next((item for name, item in names.items() if name.endswith(".log2")), None)
    valid_logs = [
        item
        for item in present_logs
        if as_mapping(item.get("replay_readiness")).get("candidate_for_future_replay")
    ]
    return {
        "profile_version": "registry-transaction-replay-inputs-v1",
        "log1_present": log1 is not None,
        "log2_present": log2 is not None,
        "recognized_replay_input_count": len(valid_logs),
        "complete_log_pair_present": log1 is not None and log2 is not None,
        "ready_for_future_internal_replay": bool(valid_logs),
        "replay_input_names": [str(item.get("name") or "") for item in valid_logs],
        "remaining_before_internal_replay": [
            "implement HvLE/HvLG log block replay",
            "verify sequence handling against dirty hive base block",
            "diff replayed hive tree against Registry Explorer/RECmd output",
        ],
    }


def registry_transaction_replay_validation_profile(
    hive_metadata: Mapping[str, object],
    transaction_log_evidence: Mapping[str, object],
) -> dict[str, object]:
    present_logs = [
        item for item in transaction_log_evidence.get("present_logs", []) if isinstance(item, Mapping)
    ]
    replay_inputs = (
        transaction_log_evidence.get("replay_inputs")
        if isinstance(transaction_log_evidence.get("replay_inputs"), Mapping)
        else registry_transaction_replay_inputs(present_logs)
    )
    primary_sequence = int(hive_metadata.get("sequence_primary") or 0)
    secondary_sequence = int(hive_metadata.get("sequence_secondary") or 0)
    dirty = bool(hive_metadata.get("dirty"))
    sequence_targets = {value for value in (primary_sequence, secondary_sequence) if value}
    log_sequence_rows: list[dict[str, object]] = []
    for item in present_logs:
        header = as_mapping(item.get("header"))
        sequence_number = int(header.get("sequence_number") or 0)
        hive_sequence_hint = int(header.get("hive_sequence_hint") or 0)
        if sequence_number in sequence_targets or hive_sequence_hint in sequence_targets:
            relation = "matches-hive-sequence"
        elif not primary_sequence:
            relation = "unknown"
        else:
            relation = "ahead-of-hive-primary" if sequence_number > primary_sequence else "behind-hive-primary"
        log_sequence_rows.append(
            {
                "name": str(item.get("name") or ""),
                "signature_status": str(item.get("signature_status") or ""),
                "sequence_number": sequence_number,
                "hive_sequence_hint": hive_sequence_hint,
                "flags": int(header.get("flags") or 0),
                "sequence_relation": relation,
                "hashes": dict(as_mapping(item.get("hashes"))),
                "candidate_for_replay": bool(
                    as_mapping(item.get("replay_readiness")).get("candidate_for_future_replay")
                ),
            }
        )
    recognized_count = int(transaction_log_evidence.get("recognized_log_count") or 0)
    present_count = int(transaction_log_evidence.get("present_count") or 0)
    complete_pair = bool(replay_inputs.get("complete_log_pair_present"))
    if present_count == 0 and not dirty:
        validation_status = "no-log-clean-hive-disclosed"
    elif present_count == 0 and dirty:
        validation_status = "dirty-hive-missing-transaction-logs"
    elif recognized_count and dirty:
        validation_status = "dirty-hive-replay-required"
    elif recognized_count:
        validation_status = "recognized-logs-replay-validation-required"
    else:
        validation_status = "present-unrecognized-log-review-required"
    blockers: list[str] = []
    if dirty:
        blockers.append("dirty-hive-sequence-requires-transaction-replay")
    if recognized_count:
        blockers.extend(
            [
                "transaction-log-replay-not-implemented",
                "transaction-log-sequence-diff-required",
                "recmd-or-registry-explorer-replay-diff-required",
            ]
        )
    elif present_count:
        blockers.append("transaction-log-header-recognition-required")
    if recognized_count and not complete_pair:
        blockers.append("complete-log-pair-or-explicit-missing-log-proof-required")
    if present_count == 0 and dirty:
        blockers.append("missing-log-files-for-dirty-hive")
    return {
        "profile_version": "registry-transaction-replay-validation-v1",
        "parser_version": PARSER_VERSION,
        "validation_status": validation_status,
        "commercial_grade_ready": False,
        "report_grade_ready": present_count == 0 and not dirty,
        "hive_sequence": {
            "primary": primary_sequence,
            "secondary": secondary_sequence,
            "dirty": dirty,
            "sequence_delta": primary_sequence - secondary_sequence,
        },
        "log_sequence_rows": log_sequence_rows,
        "recognized_replay_input_count": int(replay_inputs.get("recognized_replay_input_count") or 0),
        "complete_log_pair_present": complete_pair,
        "ready_for_internal_replay_preflight": bool(
            replay_inputs.get("ready_for_future_internal_replay")
        ),
        "sequence_relations": sorted({str(row["sequence_relation"]) for row in log_sequence_rows}),
        "blockers": sorted(set(blockers)),
        "trusted_diff_required_fields": [
            "hive_path",
            "hive_sha256",
            "log1_sha256",
            "log2_sha256",
            "sequence_primary",
            "sequence_secondary",
            "replayed_key_path",
            "replayed_value_name",
            "cell_offset",
            "last_written_at",
            "allocation_status",
        ],
        "analyst_warning": (
            "This is a transaction replay preflight, not LOG1/LOG2 replay. Treat affected registry rows as "
            "triage evidence until replay output or RECmd/Registry Explorer diff evidence is attached."
        ),
    }


def registry_transaction_context_quality(
    *,
    present_count: int,
    recognized_log_count: int,
    expected_names: Sequence[str],
    missing_names: Sequence[str],
) -> dict[str, object]:
    if present_count == 0:
        level = "absent"
    elif recognized_log_count == present_count:
        level = "recognized-logs-present"
    elif recognized_log_count:
        level = "mixed-recognized-and-unrecognized"
    else:
        level = "present-but-unrecognized"
    return {
        "profile_version": "registry-transaction-context-quality-v1",
        "level": level,
        "present_count": present_count,
        "recognized_log_count": recognized_log_count,
        "expected_count": len(expected_names),
        "missing_count": len(missing_names),
        "analyst_note": (
            "Recognized LOG files are available as replay inputs, but RapidTriage has not applied replay."
            if recognized_log_count
            else "No recognized LOG replay input is available from the supplied collection."
        ),
    }


def registry_transaction_replay_profile(transaction_log_evidence: Mapping[str, object], *, dirty: bool = False) -> dict[str, object]:
    status = str(transaction_log_evidence.get("status") or "unknown")
    replay_applied = bool(transaction_log_evidence.get("transaction_log_replay_applied"))
    required = status == "present-not-replayed" or dirty
    replay_inputs = as_mapping(transaction_log_evidence.get("replay_inputs"))
    quality = as_mapping(transaction_log_evidence.get("transaction_context_quality"))
    replay_validation_profile = as_mapping(transaction_log_evidence.get("replay_validation_profile"))
    blockers = []
    if required and not replay_applied:
        blockers.append("transaction-log-replay-or-second-parser-diff-required")
    if dirty:
        blockers.append("dirty-hive-sequence-requires-transaction-context")
    blockers.extend(str(item) for item in replay_validation_profile.get("blockers") or [])
    return {
        "profile_version": "registry-transaction-replay-profile-v1",
        "transaction_log_status": status,
        "transaction_log_replay_applied": replay_applied,
        "dirty_hive_sequence": dirty,
        "replay_required_for_report_grade": required,
        "replay_policy": "detect-and-disclose-only",
        "recognized_replay_input_count": int(replay_inputs.get("recognized_replay_input_count") or 0),
        "complete_log_pair_present": bool(replay_inputs.get("complete_log_pair_present")),
        "transaction_context_quality": str(quality.get("level") or ""),
        "replay_validation_status": str(replay_validation_profile.get("validation_status") or ""),
        "replay_validation_profile_hash": str(transaction_log_evidence.get("replay_validation_profile_hash") or ""),
        "ready_for_internal_replay_preflight": bool(
            replay_validation_profile.get("ready_for_internal_replay_preflight")
        ),
        "sequence_relations": list(replay_validation_profile.get("sequence_relations") or []),
        "blockers": sorted(set(blockers)),
        "impact_statement": str(transaction_log_evidence.get("impact_statement") or ""),
        "required_before_report": [
            "apply LOG1/LOG2 replay with verified parser",
            "or attach second-parser/export diff proving current hive rows",
        ] if required else ["document transaction log absence and collection scope"],
    }


# ---------------------------------------------------------------------------
# Transaction log disclosure (detect only; never replayed).
# ---------------------------------------------------------------------------


def parse_registry_transaction_log_entries(path: Path) -> dict[str, object]:
    """Read the HvLE entry headers (sequence numbers) of a new-format log."""
    sequences: list[int] = []
    try:
        with path.open("rb") as handle:
            handle.seek(512)
            offset = 512
            while True:
                head = handle.read(40)
                if len(head) < 40 or head[:4] != b"HvLE":
                    break
                size = int.from_bytes(head[4:8], "little")
                if size < 40 or size % 512:
                    break
                sequences.append(int.from_bytes(head[12:16], "little"))
                offset += size
                handle.seek(offset)
    except OSError:
        return {"log_entry_count": 0, "log_entry_sequences": []}
    return {
        "log_entry_count": len(sequences),
        "log_entry_sequence_min": min(sequences) if sequences else 0,
        "log_entry_sequence_max": max(sequences) if sequences else 0,
        "log_entry_sequences": sequences,
    }


def hive_with_log_entries(data: bytes, evidence: Mapping[str, object]) -> bytes | None:
    """A copy of the hive ``data`` with the newer entries of its LOG1/LOG2 applied; ``None`` when there are none.

    Only to tell a hive whose last changes are still in its logs from a damaged one: no record is made from the copy.
    WHY: format: an HvLE entry has at 16 the size of the hive data, at 20 the number of its pages, at 40 their places and sizes,
    and then the pages (regf specification)."""
    since = int(str(evidence.get("hive_sequence_secondary") or 0))
    entries: list[tuple[int, int, bytes]] = []
    for log in evidence.get("present_logs") or ():  # type: ignore[attr-defined]
        if log["header"].get("log_format") != "new-hvle":
            continue
        try:
            blob = Path(log["path"]).read_bytes()
        except OSError:
            continue
        offset = 512
        while blob[offset : offset + 4] == b"HvLE":
            size, sequence = read_u32(blob, offset + 4), read_u32(blob, offset + 12)
            if size < 40 or size % 512:
                break
            if sequence >= since > 0:
                entries.append((sequence, read_u32(blob, offset + 16), blob[offset : offset + size]))
            offset += size
    if not entries:
        return None
    hive = bytearray(data)
    for _sequence, data_size, entry in sorted(entries, key=lambda item: item[0]):
        hive[40:44] = data_size.to_bytes(4, "little")
        count = read_u32(entry, 20)
        position = 40 + 8 * count
        for index in range(min(count, len(entry) // 8)):
            place, length = read_u32(entry, 40 + 8 * index), read_u32(entry, 44 + 8 * index)
            if position + length > len(entry) or place + length > data_size:
                return None
            end = 4096 + place + length
            hive.extend(bytes(max(0, end - len(hive))))
            hive[4096 + place : end] = entry[position : position + length]
            position += length
    return bytes(hive)


def registry_transaction_disclosure(evidence: Mapping[str, object]) -> dict[str, str]:
    newer = int(evidence.get("newer_log_entry_count") or 0)
    status = str(evidence.get("status") or "unknown")
    if newer:
        low, high = evidence.get("newer_sequence_range") or (0, 0)  # type: ignore[misc]
        message = (
            f"트랜잭션 로그(LOG1/LOG2)에 하이브 기록보다 새로운 시퀀스 {newer}개({low}–{high})가 있으나 "
            "재생(replay)하지 않았습니다. 최근 키·값 변경이 결과에 반영되지 않았을 수 있습니다."
        )
        return {"status": "newer-sequence-not-replayed", "message_ko": message}
    logs = [as_mapping(item) for item in evidence.get("present_logs") or []]
    if evidence.get("hive_dirty") and any(as_mapping(log.get("header")).get("log_format") == "legacy-dirt" for log in logs):
        return {
            "status": "dirty-hive-log-not-replayed",
            "message_ko": (
                "하이브 쓰기가 끝나지 않은 상태(dirty)이고 이전 형식(DIRT) 트랜잭션 로그가 있으나 재생(replay)하지 않았습니다. "
                "최근 키·값 변경이 결과에 반영되지 않았을 수 있습니다."
            ),
        }
    if status == "present-not-replayed" and any(
        log.get("size") and log.get("signature_status") in {"unrecognized", "unreadable"} for log in logs
    ):
        return {
            "status": status,
            "message_ko": "트랜잭션 로그의 형식을 확인할 수 없어 하이브보다 새로운 변경이 있는지 판단하지 못했습니다(재생하지 않음).",
        }
    if status == "present-not-replayed":
        return {
            "status": status,
            "message_ko": "트랜잭션 로그가 있으나 하이브보다 새로운 시퀀스는 없습니다(재생하지 않음).",
        }
    return {"status": status, "message_ko": "인접 트랜잭션 로그 없음 — 하이브 파일 상태 그대로 해석했습니다."}
