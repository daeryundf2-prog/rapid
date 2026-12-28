"""The partitions of an image that a run did not process although they can hold evidence, and what is said about them.

The status of the run, 처리 문제, the limits of the report and 분석 못 한 데이터 all follow the rows made here."""

from __future__ import annotations

import logging
from collections.abc import Mapping, Sequence
from pathlib import Path

from .disk_image import DiskImageExtractionResult
from .e01 import E01ExtractionResult
from .e01_native import (
    identify_partition_filesystems,
    native_partition_table,
    open_image_media,
)
from .e01_native.partitions import (
    RECOGNIZED_KEY,
    holds_data,
    is_large,
)
from .report_evidence import FILESYSTEM_NAMES, size_text
from .report_run_record import mapping, rows

LOGGER = logging.getLogger(__name__)
_UNKNOWN = "unknown"
_READABLE = frozenset({_UNKNOWN, "ntfs", "exfat", "fat12", "fat16", "fat32", "udf", "iso9660"})
_ENCRYPTED = frozenset({"bitlocker", "luks"})


def unread_partitions(image_result: object, requested_sector: int | None, *, whole: bool = True) -> dict[str, object]:
    """What a run records about the partitions it left out: ``rows``, and ``examiner_chose`` the one it processed.

    ``whole``: nothing is known to be missing or damaged in the image."""
    extraction = getattr(image_result, "raw_result", image_result)
    if not isinstance(extraction, (E01ExtractionResult, DiskImageExtractionResult)) or extraction.partition_start_sector is None:
        return {"rows": [], "examiner_chose": False}
    return {"rows": _left_out(extraction, whole), "examiner_chose": requested_sector == extraction.partition_start_sector}


def _left_out(extraction: E01ExtractionResult | DiskImageExtractionResult, whole: bool) -> list[dict[str, object]]:
    """``number``, ``start_sector``, ``size_bytes`` and ``filesystem`` of each partition with a file system that was left out."""
    left_out = [
        {**row, "partition_number": number}
        for number, row in enumerate(extraction.partition_table, start=1)
        if row.get("start_sector") != extraction.partition_start_sector and is_large(row)
    ]
    if any(RECOGNIZED_KEY not in row for row in left_out):
        whole = _look_again(extraction.source_path, left_out) and whole
    if not whole:
        # WHY: evidence: damaged or missing sectors read as zeros, so a partition without a file system there may hold one.
        for row in left_out:
            if not row[RECOGNIZED_KEY]:
                row.update({RECOGNIZED_KEY: True, "filesystem_guess": _UNKNOWN})
    return [
        {
            "number": row["partition_number"],
            "start_sector": row.get("start_sector"),
            "size_bytes": row.get("size_bytes"),
            "filesystem": row.get("filesystem_guess"),
        }
        for row in left_out
        if holds_data(row)
    ]


def _look_again(image: Path, left_out: list[dict[str, object]]) -> bool:
    """Fill in what is in each partition; ``False`` when damage was met. Sleuth Kit prints its name instead of its type, and
    earlier versions kept no more."""
    try:
        with open_image_media(image) as (handle, _kind):
            described = {row["start_sector"]: row["description"] for row in native_partition_table(handle)[0]}
            for row in left_out:
                row["description"] = described.get(row.get("start_sector"), row.get("description"))
            identify_partition_filesystems(handle, left_out)
            damage = getattr(handle, "damage", None)
            return not handle.parts_problem and not (damage and damage.damaged_sectors())
    except Exception:
        # WHY: evidence: a partition that cannot be looked at is told as one that was left out, not passed over.
        LOGGER.warning("the partitions of %s could not be looked at again", image, exc_info=True)
        for row in left_out:
            row.update({RECOGNIZED_KEY: True, "filesystem_guess": _UNKNOWN, "description": ""})
        return False


def partition_label(row: Mapping[str, object]) -> str:
    filesystem = str(row.get("filesystem"))
    size = size_text(row.get("size_bytes")).partition(" (")[0]
    name = "파일 시스템 확인 못 함" if filesystem == _UNKNOWN else FILESYSTEM_NAMES.get(filesystem, filesystem)
    return f"파티션 {row.get('number')} ({name}, {size}, 시작 섹터 {row.get('start_sector')})"


def recorded_unread_partitions(run_summary: Mapping[str, object]) -> list[Mapping[str, object]]:
    """The rows in the summary of a run; none for a run of an earlier version, whose status stays as it was."""
    recorded = mapping(mapping(run_summary.get("disclosures")).get("unread_partitions"))
    return rows(recorded.get("rows"))


def chosen_by_examiner(run_summary: Mapping[str, object]) -> bool:
    return bool(mapping(mapping(run_summary.get("disclosures")).get("unread_partitions")).get("examiner_chose"))


def unread_partitions_sentence(found: Sequence[Mapping[str, object]]) -> str:
    """What is missing and what to do, in Korean."""
    if not found:
        return ""
    advice = []
    if any(row.get("filesystem") in _READABLE for row in found):
        advice.append(
            "같은 이미지로 처리를 한 번 더 추가하면서 [고급 옵션]의 ‘E01 파티션 시작 섹터’에 위의 시작 섹터를 적으세요"
            "(명령줄은 --e01-partition-start-sector)."
        )
    if any(row.get("filesystem") in _ENCRYPTED for row in found):
        advice.append("암호화된 파티션은 잠금을 풀어 다른 도구로 내보낸 폴더를 처리하세요.")
    if any(row.get("filesystem") not in _READABLE | _ENCRYPTED for row in found):
        advice.append("이 프로그램이 읽지 못하는 형식은 다른 도구로 내보낸 폴더를 처리하세요.")
    return (
        f"처리하지 않은 파티션 {len(found):,}개의 파일과 기록은 이 결과에 없습니다: {', '.join(map(partition_label, found))}. "
        f"{' '.join(advice)}"
    )
