"""Check $MFT timestamps and compare $STANDARD_INFORMATION with $FILE_NAME."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence

from ....core.filetime import (
    FILETIME_TICKS_PER_SECOND,
    filetime_to_iso_7,
    parse_iso_utc,
)
from ....core.ntfs_set_back import JournalHistory, SetBack
from ....core.ntfs_volume import previous_mft_sequence
from ..._shared import mapping_field
from .mft_attributes import MFT_TIMESTAMP_STOMPING_FIELDS
from .values import _FILETIME_TICKS_MAX


def mft_timestamp_validation(attributes: Mapping[str, object]) -> dict[str, object]:
    timestamp_sources: list[dict[str, str]] = []
    invalid_sources: list[str] = []
    standard_information = attributes.get("standard_information")
    if isinstance(standard_information, Mapping):
        collect_mft_timestamps(timestamp_sources, invalid_sources, "$STANDARD_INFORMATION", standard_information.get("timestamps"))
    for index, entry in enumerate(attributes.get("file_name_entries") or []):
        if isinstance(entry, Mapping):
            collect_mft_timestamps(timestamp_sources, invalid_sources, f"$FILE_NAME[{index}]", entry.get("timestamps"))
    status = "valid" if timestamp_sources and not invalid_sources else "valid-with-warnings" if timestamp_sources else "missing"
    values = sorted({item["value"] for item in timestamp_sources})
    return {
        "status": status,
        "timestamp_count": len(timestamp_sources),
        "sources": timestamp_sources[:32],
        "invalid_sources": invalid_sources[:32],
        "earliest": values[0] if values else "",
        "latest": values[-1] if values else "",
    }


def si_modified_before_created(record: Mapping[str, object]) -> bool:
    """$SI modified lies more than a second before $SI created, as in every copy of an older file."""
    times = mapping_field(mapping_field(record, "standard_information"), "timestamps")
    created, modified = parse_iso_utc(times.get("created_at")), parse_iso_utc(times.get("modified_at"))
    return created is not None and modified is not None and (created - modified).total_seconds() > 1


def unique_preserve_order_list(values: list[str]) -> list[str]:
    seen: set[str] = set()
    unique: list[str] = []
    for value in values:
        if value and value not in seen:
            seen.add(value)
            unique.append(value)
    return unique


def set_back_mft_records(
    mft_records: Iterable[Mapping[str, object]], usn_records: Iterable[Mapping[str, object]]
) -> dict[tuple[int, int], SetBack]:
    """The files of one volume whose $SI times were set back after the journal saw them created; keys: (record, sequence)."""
    history: JournalHistory[tuple[int, int]] = JournalHistory()
    for record in usn_records:
        reference, moment = mapping_field(record, "file_reference_number_decoded"), parse_iso_utc(record.get("timestamp"))
        number, sequence = reference.get("record_number"), reference.get("sequence_number")
        if moment is not None and isinstance(number, int) and isinstance(sequence, int):
            history.add((number, sequence), moment, "|".join(record.get("reason_flags") or []))
    return history.set_back(
        (
            mft_file_key(record),
            parse_iso_utc(mapping_field(names[0], "timestamps").get("created_at")),
            *(parse_iso_utc(times.get(name)) for name in ("created_at", "modified_at", "mft_modified_at")),
        )
        for record in mft_records
        if (names := record.get("file_name_entries")) and (times := mapping_field(mapping_field(record, "standard_information"), "timestamps"))
    )


def mft_file_key(record: Mapping[str, object]) -> tuple[int, int]:
    """Record number and sequence number of the file in ``record``."""
    # WHY: Record format: the sequence number is incremented when a record is freed, so a deleted file had the number before it.
    sequence = int(record.get("sequence_number") or 0)
    return int(record.get("record_number_candidate") or 0), sequence if record.get("in_use") else previous_mft_sequence(sequence)


def mft_timestamp_stomping_analysis(
    standard_information: Mapping[str, object],
    file_name_entries: Sequence[object],
    set_back: SetBack | None = None,
    *,
    journal_read: bool = False,
) -> dict[str, object]:
    """Compare NTFS $STANDARD_INFORMATION and $FILE_NAME times; ``set_back`` is what the journal says about the file.

    The differences are properties of the record: installing, extracting and synchronising leave the same ones. Only
    times that were set back after the creation of the file (rule ``ntfs.si_before_fn``, grade A or B) are suspected;
    without the journal of the volume (``journal_read``) that is not known and ``suspected`` is ``None``.
    """

    si_timestamps = mapping_field(standard_information, "timestamps")
    si_ticks = standard_information.get("timestamps_filetime") or {}
    compared_pairs = 0
    file_name_samples: list[dict[str, object]] = []
    mismatches: list[dict[str, object]] = []
    indicators: list[str] = []
    for index, entry in enumerate(file_name_entries[:10]):
        if not isinstance(entry, Mapping):
            continue
        fn_timestamps = mapping_field(entry, "timestamps")
        sample = {
            "index": index,
            "file_name": str(entry.get("file_name") or ""),
            "namespace": str(entry.get("namespace") or ""),
            "timestamps": dict(fn_timestamps),
        }
        file_name_samples.append(sample)
        fn_ticks = entry.get("timestamps_filetime") or {}
        paired_ticks: list[tuple[int, int]] = []
        for field in MFT_TIMESTAMP_STOMPING_FIELDS:
            si_tick = si_ticks.get(field)
            fn_tick = fn_ticks.get(field)
            if not (isinstance(si_tick, int) and 0 < si_tick <= _FILETIME_TICKS_MAX
                    and isinstance(fn_tick, int) and 0 < fn_tick <= _FILETIME_TICKS_MAX):
                continue
            paired_ticks.append((si_tick, fn_tick))
            if si_tick != fn_tick:
                direction = "sia-earlier-than-fna" if si_tick < fn_tick else "sia-later-than-fna"
                mismatch = {
                    "field": field,
                    "standard_information": filetime_to_iso_7(si_tick),
                    "file_name": filetime_to_iso_7(fn_tick),
                    "file_name_index": index,
                    "file_name_value": sample["file_name"],
                    "file_name_namespace": sample["namespace"],
                    "direction": direction,
                }
                mismatches.append(mismatch)
                # WHY: Record format: $FILE_NAME 시각은 이름을 만들거나 바꿀 때만 찍히므로 SI 가 나중인 것은 수정된 파일의 정상
                # 모습이고, SI 가 더 이르면 프로그램이 시각을 써 넣은 것이다(설치·압축 해제도 원본 시각을 넣는다).
                # WHY: NTFS: Windows keeps the modified time of a file that it copies and gives the copy a new
                # $FILE_NAME, so an earlier modified time alone is an ordinary copy.
                if direction == "sia-earlier-than-fna" and field != "modified_at":
                    indicators.append(f"{field}:sia-earlier-than-fna")
        # WHY: Timestamp format: timestomp 류 도구는 초 단위로만 쓴다(7자리 소수점이 전부 0). ZIP·MSI 에서 나온 파일도 그렇다.
        compared_pairs += len(paired_ticks)
        if (len(paired_ticks) == len(MFT_TIMESTAMP_STOMPING_FIELDS)
                and all(si % FILETIME_TICKS_PER_SECOND == 0 for si, _ in paired_ticks)
                and any(fn % FILETIME_TICKS_PER_SECOND for _, fn in paired_ticks)):
            indicators.append("sia-whole-second-precision")
    indicators = unique_preserve_order_list(indicators)
    suspected = (set_back is not None and set_back.grade in {"A", "B"}) if journal_read else None
    coverage_status = (
        "sia-fna-anomaly-detected"
        if indicators
        else "sia-fna-compared"
        if compared_pairs
        else "insufficient-sia-fna-timestamps"
    )
    risk_flags = ["mft-sia-fna-timestamp-anomaly", "time-stomping-suspected"] if suspected else []
    return {
        "profile_version": "mft-timestamp-stomping-analysis-v3",
        "coverage_status": coverage_status,
        "suspected": suspected,
        "journal_evidence": {
            "grade": set_back.grade,
            "created_at": set_back.created.isoformat(),
            "attributes_changed_at": set_back.changed.isoformat(),
            "entry_modified_set_back": set_back.entry_modified_set_back,
            "no_original_time": set_back.no_original_time,
            "files_changed_within_a_minute": set_back.batch_files,
        } if set_back is not None else None,
        "anomaly_indicators": indicators,
        # 차이 목록은 의심 여부와 무관하게 그대로 남긴다 — 수정된 파일에서 SI 가 FN 보다
        # 나중인 것은 정상이지만, 분석관이 값 자체를 봐야 할 때가 있다.
        "mismatch_count": len(mismatches),
        "mismatches": mismatches[:50],
        "standard_information_timestamps": dict(si_timestamps),
        "file_name_timestamp_samples": file_name_samples,
        "risk_flags": risk_flags,
        "validation_required": bool(suspected),
        "reportability": "triage",
        "not_proof_of": [
            "intentional timestamp manipulation without corroborating timeline evidence",
            "file content creation time",
        ],
        "correlation_targets": ["$UsnJrnl", "$LogFile", "Prefetch", "LNK", "JumpList"],
        "validation_guidance": "Treat $STANDARD_INFORMATION/$FILE_NAME timestamp divergence as an anti-forensics lead. Corroborate with USN, $LogFile, execution artifacts, and trusted tools before final reporting.",
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "usn-logfile-execution-artifact-correlation-required",
            "trusted-mft-parser-diff-required",
        ],
    }


def collect_mft_timestamps(
    timestamp_sources: list[dict[str, str]],
    invalid_sources: list[str],
    prefix: str,
    timestamps: object,
) -> None:
    if not isinstance(timestamps, Mapping):
        return
    for name, value in timestamps.items():
        text = str(value or "")
        source = f"{prefix}.{name}"
        if text:
            timestamp_sources.append({"source": source, "value": text})
        else:
            invalid_sources.append(source)
