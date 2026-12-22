"""Check $MFT timestamps and compare $STANDARD_INFORMATION with $FILE_NAME."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ....core.filetime import FILETIME_TICKS_PER_SECOND, filetime_to_iso_7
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


def unique_preserve_order_list(values: list[str]) -> list[str]:
    seen: set[str] = set()
    unique: list[str] = []
    for value in values:
        if value and value not in seen:
            seen.add(value)
            unique.append(value)
    return unique


def mft_timestamp_stomping_analysis(
    standard_information: Mapping[str, object],
    file_name_entries: Sequence[object],
) -> dict[str, object]:
    """Compare NTFS $STANDARD_INFORMATION and $FILE_NAME times as a triage anti-forensics signal."""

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
                # $FILE_NAME 시각은 이름이 만들어질 때 찍히고 이름을 바꾸거나 옮길 때만
                # 갱신된다. $STANDARD_INFORMATION 은 파일을 쓸 때마다 갱신된다. 그래서
                # SI 가 FN 보다 "나중" 인 것은 수정된 파일의 정상 모습이다. 거꾸로 SI 가
                # 더 이르면 누군가 시각을 과거로 돌렸다는 뜻이다.
                # WHY: NTFS: Windows keeps the modified time of a file that it copies and gives the copy a new
                # $FILE_NAME, so an earlier modified time alone is an ordinary copy.
                if direction == "sia-earlier-than-fna" and field != "modified_at":
                    indicators.append(f"{field}:sia-earlier-than-fna")
        # timestomp 류 도구는 초 단위로만 시각을 쓴다: 7자리 소수점이 전부 0 이 된다.
        # 네 시각이 모두 그러면서 FN 쪽에는 소수부가 있으면 사람이 손댄 자국이다.
        compared_pairs += len(paired_ticks)
        if (len(paired_ticks) == len(MFT_TIMESTAMP_STOMPING_FIELDS)
                and all(si % FILETIME_TICKS_PER_SECOND == 0 for si, _ in paired_ticks)
                and any(fn % FILETIME_TICKS_PER_SECOND for _, fn in paired_ticks)):
            indicators.append("sia-whole-second-precision")
    indicators = unique_preserve_order_list(indicators)
    suspected = bool(indicators)
    coverage_status = (
        "sia-fna-anomaly-detected"
        if suspected
        else "sia-fna-compared"
        if compared_pairs
        else "insufficient-sia-fna-timestamps"
    )
    risk_flags = ["mft-sia-fna-timestamp-anomaly", "time-stomping-suspected"] if suspected else []
    return {
        "profile_version": "mft-timestamp-stomping-analysis-v2",
        "coverage_status": coverage_status,
        "suspected": suspected,
        # 무엇을 보고 의심했는지. 비어 있으면 의심하지 않았다는 뜻이다.
        "anomaly_indicators": indicators,
        # 차이 목록은 의심 여부와 무관하게 그대로 남긴다 — 수정된 파일에서 SI 가 FN 보다
        # 나중인 것은 정상이지만, 분석관이 값 자체를 봐야 할 때가 있다.
        "mismatch_count": len(mismatches),
        "mismatches": mismatches[:50],
        "standard_information_timestamps": dict(si_timestamps),
        "file_name_timestamp_samples": file_name_samples,
        "risk_flags": risk_flags,
        "validation_required": suspected,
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
