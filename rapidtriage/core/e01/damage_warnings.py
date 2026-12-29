"""Sentences about zeros in an EWF image that the disk did not hold: English ones for the manifest, Korean ones for the examiner."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

_SHOWN = 5
_FOLDER_LISTS = ("directory", "$INDEX_ALLOCATION:$I30")

UNCHECKED_CHUNKS_WARNING = (
    "libewf returns zeros for an E01 chunk with a bad checksum without an error, and this extraction path does not "
    "check for that. Run the E01 hash check to see whether and where the container is damaged."
)


def _ranges(rows: Sequence[Mapping[str, object]]) -> str:
    shown = ", ".join(f"{row['start_sector']}+{row['sector_count']}" for row in rows[:_SHOWN])
    return shown + (", ..." if len(rows) > _SHOWN else "")


def _streams(report: Mapping[str, object], cause: str) -> str:
    rows = [row for row in report.get("affected_streams") or () if row["cause"] == cause]
    if not rows:
        return ""
    names = [
        f"{row['path'] or 'MFT record ' + str(row['mft_segment'])}"
        + ("" if row["stream"] == "$DATA" else f" ({row['stream']})")
        + (" (deleted)" if row["deleted"] else "")
        for row in rows
    ]
    return " Files with data there: " + ", ".join(names[:_SHOWN]) + (f" and {len(names) - _SHOWN:,} more" if len(names) > _SHOWN else "") + "."


def container_damage_warnings(report: Mapping[str, object]) -> list[str]:
    warnings: list[str] = []
    if report.get("damaged_sector_count"):
        warnings.append(
            f"{report['damaged_sector_count']:,} sectors of the E01 container are damaged (chunk checksum mismatch; "
            f"sector+count: {_ranges(report['damaged_sector_ranges'])}). Copies hold zeros there, so their hashes are "  # type: ignore[arg-type]
            "not those of the original files." + _streams(report, "chunk-checksum")
            + " Only chunks this extraction read were checked; container_damage in the manifest has the full list."
        )
    if report.get("unverified_zero_chunk_count"):
        warnings.append(
            f"{report['unverified_zero_chunk_count']:,} E01 chunks that read as zeros could not be checked against the "
            "container; they can be damaged chunks."
        )
    warnings.extend(acquisition_error_warnings(report))
    return warnings


def acquisition_error_warnings(report: Mapping[str, object]) -> list[str]:
    if report.get("acquisition_error_sector_count"):
        return [
            f"The acquisition could not read {report['acquisition_error_sector_count']:,} sectors of the original disk "
            f"(sector+count: {_ranges(report['acquisition_error_ranges'])}); the image holds zeros there."  # type: ignore[arg-type]
            + _streams(report, "acquisition-error")
        ]
    if report.get("acquisition_error_problem"):
        return [f"The list of acquisition read errors could not be read from the E01 container ({report['acquisition_error_problem']})."]
    return []


def container_damage_notes(report: Mapping[str, object]) -> list[str]:
    """What the examiner is told: how much of the image is damaged or was never read, and which files hold zeros for it."""
    notes = []
    if damaged := report.get("damaged_sector_count"):
        notes.append(
            f"증거 이미지에서 {damaged:,}개 섹터가 손상되어 읽지 못했습니다. 추출하면서 읽은 부분만 확인한 수입니다. 사본의 그 자리는 0으로 "
            f"채워져 있어 원본의 내용이 아니고, 그 파일의 사본 해시도 원본의 해시가 아닙니다.{_affected(report, 'chunk-checksum')}"
        )
    if missed := report.get("acquisition_error_sector_count"):
        notes.append(
            f"이미지를 만들 때 원본 매체의 {missed:,}개 섹터를 읽지 못해 이미지의 그 자리는 0으로 채워져 있습니다. "
            f"이미지의 해시가 일치해도 그 자리의 원래 내용은 알 수 없습니다.{_affected(report, 'acquisition-error')}"
        )
    return notes


def read_error_notes(report: Mapping[str, object]) -> list[str]:
    """What the examiner is told of a raw image file that could not be read in some places."""
    if not report:
        return []
    files, lists = report.get("lost_file_count"), report.get("lost_list_count")
    lost = []
    if files is None or lists is None:
        lost.append("그 자리에 어떤 파일이 있었는지는 확인하지 못했습니다.")
    else:
        if files:
            lost.append(f"그 자리에 걸친 파일 {files:,}개는 결과에 없거나 일부만 있습니다.")
        if lists:
            lost.append("그 자리에 폴더의 파일 목록이나 파일 표도 있어, 거기에 적힌 파일이 결과에 더 빠졌습니다. 그 수는 알 수 없습니다.")
        if not files and not lists:
            lost.append("추출한 파일 가운데 그 자리에 걸친 것은 찾지 못했습니다.")
    most = "최대 " if report.get("byte_count_is_at_most") else ""
    return [
        f"이미지 파일의 {report['count']:,}곳({most}{report['byte_count']:,}바이트)을 읽지 못했습니다. {' '.join(lost)} "
        "이미지가 있는 드라이브를 점검하고, 다른 사본이 있으면 그것으로 다시 처리하세요."
    ]


def unchecked_damage_notes(report: Mapping[str, object]) -> list[str]:
    """What of the image was not checked for damage; no sign that a part of the evidence is missing."""
    notes = []
    if report.get("acquisition_error_problem") and not report.get("acquisition_error_sector_count"):
        notes.append("이미지에 적힌 읽기 오류 목록을 읽지 못해, 이미지를 만들 때 읽지 못한 섹터가 있는지 확인하지 못했습니다.")
    if unchecked := report.get("unverified_zero_chunk_count"):
        notes.append(f"0으로 읽히는 이미지 조각 {unchecked:,}개는 손상된 것인지 원래 비어 있는 것인지 확인하지 못했습니다.")
    if report.get("chunk_check") == "chunks-read":
        notes.append(
            "이미지의 손상은 추출하면서 읽은 부분만 확인했습니다. 빈 공간처럼 읽지 않은 부분이 손상되었는지는 이미지의 해시를 계산해 확인해야 합니다."
        )
    if report.get("chunk_check") == "not-checked":
        notes.append("이 추출 방식은 이미지 조각의 체크섬을 확인하지 않습니다. 이미지에 손상된 부분이 있는지는 이미지의 해시를 계산해 확인해야 합니다.")
    return notes


_TABLE_NOTES = {
    "allocation-table": " 그 자리에 파일 할당표(파일이 저장된 자리를 적은 표)가 있습니다. 파일이 결과에서 빠졌거나 지금 있는 파일이 삭제된 것으로 나올 수 있습니다.",
    "allocation-table-copy": " 그 자리에 파일 할당표가 있으나, 이미지에 온전한 사본이 있어 그것으로 읽었습니다.",
}


def _list_name(row: Mapping[str, object]) -> str:
    """The list of files that ``row`` is a part of, ``""`` for the content of a file."""
    if row["stream"] == "$DATA":
        return "$MFT(NTFS의 파일 목록)" if str(row["path"]).strip("/") == "$MFT" else ""
    if row["stream"] not in _FOLDER_LISTS:
        return ""
    return f"폴더 {row['path']}" if row["path"] else "최상위 폴더" if row["path"] == "" else f"폴더(MFT 레코드 {row['mft_segment']})"


def _count_of(counts: object, key: str) -> int:
    value = counts.get(key) if isinstance(counts, Mapping) else None
    return value if isinstance(value, int) else 0


def _named(names: Sequence[str]) -> str:
    return ", ".join(names[:_SHOWN]) + (f" 외 {len(names) - _SHOWN:,}개" if len(names) > _SHOWN else "")


def _affected(report: Mapping[str, object], cause: str) -> str:
    counted = "damaged_sector_count" if cause == "chunk-checksum" else "acquisition_error_sector_count"
    outside = _count_of(report.get("sectors_outside_partition"), cause)
    inside = report[counted] - outside  # type: ignore[operator]
    if outside and not inside:
        return " 모두 이번에 추출한 파티션 밖에 있습니다. 그 부분은 읽지 않아 어떤 파일이 있었는지 알 수 없습니다."
    elsewhere = f" 그중 {outside:,}개는 이번에 추출한 파티션 밖에 있습니다. 그 부분은 읽지 않아 어떤 파일이 있었는지 알 수 없습니다." if outside else ""
    rows = [row for row in report.get("affected_streams") or () if row["cause"] == cause]  # type: ignore[attr-defined]
    tables = "".join(text for stream, text in _TABLE_NOTES.items() if any(row["stream"] == stream for row in rows))
    lists = list(dict.fromkeys(name for row in rows if (name := _list_name(row))))
    names = list(
        dict.fromkeys(
            f"{row['path'] or 'MFT 레코드 ' + str(row['mft_segment'])}{' (삭제된 파일)' if row['deleted'] else ''}"
            for row in rows
            if not _list_name(row) and row["stream"] not in _TABLE_NOTES
        )
    )
    if not rows:
        if report.get("affected_stream_count") is None:
            return f"{elsewhere} 어느 파일이 그 자리에 있는지는 확인하지 못했습니다."
        return f"{elsewhere} {'나머지' if outside else '그'} 자리에 내용이 있는 파일은 찾지 못했습니다. 빈 공간이거나 파일 목록이 저장된 자리일 수 있어, 목록에 빠진 파일이 없다고 단정할 수 없습니다."
    rest = ""
    if size := report.get("sector_size_bytes"):
        known = sum(row["damaged_bytes"] for row in rows)
        if known < inside * size:
            rest = " 나머지 자리는 빈 공간이거나 파일 목록이 저장된 자리일 수 있습니다."
    listed = (
        f" 그 자리에 파일 목록이 있습니다: {_named(lists)}. 이미지에 있던 파일이 결과에서 빠졌을 수 있으며, 빠진 파일의 이름은 알 수 없습니다."
        if lists
        else ""
    )
    held = (
        f" 그 자리에 내용이 있는 파일 {len(names):,}개: {_named(names)}. 이 파일에서 나온 흔적이 없거나 일부만 있을 수 있습니다."
        if names
        else ""
    )
    return f"{elsewhere}{listed}{tables}{held}{rest}"
