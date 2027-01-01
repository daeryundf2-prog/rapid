"""What an output says about the original file behind a row: one function for the report, the exports and the bundle.

Every value is a text that reads the same in every format, or an exact size. A missing value says why it is missing:
the evidence or the result has no record of it, it does not apply to this row, or it could not be read.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import PureWindowsPath

from .case_db.database.run_rows import recorded_candidate_hashes
from .docs.archive_members import ZIP_ENTRY_TIME_ORIGIN
from .docs.mailbox_members import MAILBOX_ITEM_TIME_ORIGIN
from .evidence_display import EvidenceDisplay
from .extraction_failures.fat_listing import FAT_ENTRY_SOURCE_ID
from .files.candidates import (
    MFT_DELETED_SOURCE_ID,
    NAME_TIMES_NOTE,
    TIME_ORIGIN_FILESYSTEM,
)
from .filetime import UNDECLARED_WALL_CLOCK_TIMEZONE
from .report_evidence import (
    FILESYSTEM_NAMES,
    evidence_name,
    image_output,
    partition_rows,
)
from .report_run_record import mapping, rows
from .report_times import time_lines
from .zip_members import ARCHIVED_SOURCE_SEPARATOR

NOT_RECORDED = "기록 없음"
NOT_APPLICABLE = "해당 없음"
UNREADABLE = "읽지 못함"
ACCESS_MAY_HAVE_CHANGED = "처리 중에 바뀌었을 수 있음"
HASH_DIFFERS = "경고: 다름. 처리한 뒤 파일 내용이 바뀌었습니다."
HASH_NAMES = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}
COMPUTED_FIELDS = (*(f"computed_{name}" for name in HASH_NAMES), "hash_check")
SOURCE_FILE_FIELDS: Mapping[str, str] = {
    "evidence_number": "증거 번호",
    "evidence_name": "증거 이름",
    "original_path": "원본 전체 경로",
    "original_name": "원본 파일 이름",
    "size": "원본 크기(byte)",
    "created_at": "만든 시각",
    "modified_at": "수정한 시각",
    "accessed_at": "접근한 시각",
    "changed_at": "파일 정보가 바뀐 시각",
    "time_basis": "위 시각들의 출처",
    "name_times": "$FN에 적힌 시각",
    "copy_modified_at": "분석한 사본의 수정 시각(원본의 시각 아님)",
    **{f"recorded_{name}": f"처리할 때 기록한 {label}" for name, label in HASH_NAMES.items()},
    **{f"computed_{name}": f"내보낼 때 계산한 {label}" for name, label in HASH_NAMES.items()},
    "hash_check": "두 해시 비교",
    "hash_note": "해시 설명",
    "state": "삭제·복구 상태",
    "partition": "파티션",
    "record_number": "MFT 레코드·inode 번호",
    "row_source": "이 행의 출처",
}
_TIMES = {"created_at": "만든 시각", "modified_at": "수정한 시각", "accessed_at": "접근한 시각", "changed_at": "파일 정보가 바뀐 시각"}
# WHY: the merged NTFS record names the fourth timestamp after the MFT record.
_NTFS_NAMES = {"changed_at": "mft_modified_at"}
_SI = "$SI(NTFS의 $STANDARD_INFORMATION)"
_FN = "$FN(NTFS의 $FILE_NAME)"
_FAT = "FAT·exFAT의 폴더 항목"
_IN_ARCHIVE = "압축 파일 안에 적힌 시각"
_IN_MAILBOX = "메일함의 항목에 적힌 시각"
_FRACTION = re.compile(r"\d{2}:\d{2}:\d{2}([.,]\d+)")
_SECONDS = re.compile(r"(\d{2}:\d{2}:\d{2})(?![.,\d])")


@dataclass(frozen=True)
class EvidenceFacts:
    """What is the same for every file of one run."""

    number: str
    name: str
    display: EvidenceDisplay
    kind: str
    filesystem: str
    partition: str
    zeroed: frozenset[str]

    @classmethod
    def for_run(cls, summary: Mapping[str, object], case: Mapping[str, object]) -> EvidenceFacts:
        """``case``: the numbers and names the examiner registered (``submission.case_identity``)."""
        kind = str(mapping(summary.get("source")).get("type") or "")
        table = partition_rows(image_output(summary))
        chosen = [(number, row) for number, row in enumerate(table, start=1) if row.get("selected_for_recovery")]
        filesystem = partition = ""
        if len(chosen) == 1:
            number, row = chosen[0]
            guess = str(row.get("filesystem_guess") or "").lower()
            filesystem = FILESYSTEM_NAMES.get(guess, "")
            partition = f"파티션 {number}({filesystem or '파일 시스템 확인 안 됨'}, 시작 섹터 {row.get('start_sector', '-')})"
        return cls(
            number=str(case.get("evidence_number") or ""),
            name=str(case.get("evidence_name") or evidence_name(summary)),
            display=EvidenceDisplay.for_run(summary),
            kind=kind,
            filesystem=filesystem,
            partition=partition or (NOT_APPLICABLE if kind in ("", "folder", "directory", "live", "mounted-image") else NOT_RECORDED),
            zeroed=zeroed_files(summary),
        )


@dataclass(frozen=True)
class ComputedHashes:
    """The digests of the bytes read at export; ``problem`` says why there are none."""

    digests: Mapping[str, str]
    problem: str = ""


def source_file_info(
    run: EvidenceFacts,
    path: str,
    file_row: Mapping[str, object] | None,
    *,
    row_source: str,
    holder_row: Mapping[str, object] | None = None,
    recorded_hashes: Mapping[str, str] | None = None,
    computed: ComputedHashes | None = None,
    is_record: bool = False,
    missing: str = NOT_RECORDED,
) -> dict[str, object]:
    """Every field of :data:`SOURCE_FILE_FIELDS` for the original file at the stored ``path``.

    ``file_row``: what the run recorded about the file (a row of the file list, or of the documents for a member of an
    archive); ``None`` when it recorded nothing. ``holder_row``: the file list row of the archive that holds such a
    member. ``is_record``: the row is a record inside the file. ``missing``: what an absent file record means."""
    if not path:
        return {**dict.fromkeys(SOURCE_FILE_FIELDS, missing), **dict.fromkeys(COMPUTED_FIELDS, NOT_APPLICABLE), "evidence_number": run.number or NOT_RECORDED,
                "evidence_name": run.name or NOT_RECORDED, "row_source": row_source}
    row = file_row or {}
    folder = row.get("entry_type") == "folder"
    located = run.display.locate(path)
    hash_row = holder_row if holder_row is not None else row
    recorded = {**(recorded_hashes or {}), **_recorded(hash_row)}
    digests = computed.digests if computed else {}
    absent = NOT_APPLICABLE if folder else missing
    times = _times(run, row, missing)
    info: dict[str, object] = {
        "evidence_number": run.number or NOT_RECORDED,
        "evidence_name": run.name or NOT_RECORDED,
        "original_path": located.text if located else path,
        "original_name": located.name if located else run.display.name(path),
        "size": _original_size(row, absent),
        **times,
        **{f"recorded_{name}": recorded.get(name) or absent for name in HASH_NAMES},
        **{f"computed_{name}": digests.get(name) or _not_computed(computed) for name in HASH_NAMES},
        "hash_check": _hash_check(recorded, computed),
        "hash_note": _hash_note(run, path, hash_row, bool(recorded or digests), member=holder_row is not None, is_record=is_record)
        if not folder else NOT_APPLICABLE,
        "state": _state(row, path, missing),
        "partition": run.partition,
        "record_number": _record_number(row, missing),
        "row_source": row_source,
    }
    return {name: info[name] for name in SOURCE_FILE_FIELDS}


def zeroed_files(run_summary: Mapping[str, object]) -> frozenset[str]:
    """The files of the evidence that hold zeros where the image is damaged or was never read."""
    manifest = mapping(mapping(run_summary.get("source")).get("recovered_root_manifest"))
    streams = rows(mapping(manifest.get("container_damage")).get("affected_streams"))
    return frozenset(str(row.get("path") or "").strip("/").casefold() for row in streams if row.get("stream") == "$DATA")


def exact_time(value: object, zone: object = None) -> str:
    """The time as a report writes it, with every digit of the second the evidence records."""
    found = _FRACTION.search(str(value or ""))
    lines = time_lines(value, zone)
    if found:
        lines = [_SECONDS.sub(lambda match: match[1] + found[1], line, count=1) for line in lines]
    return " / ".join(lines)


def _recorded(row: Mapping[str, object]) -> dict[str, str]:
    """The digests the run recorded; that of content kept beside the extracted files is in the recovery record."""
    recovery = mapping(row.get("recovery"))
    return {name: value.lower() for name, value in {**recorded_candidate_hashes(recovery), **recorded_candidate_hashes(row)}.items()}


def _original_size(row: Mapping[str, object], absent: str) -> object:
    recovery = mapping(row.get("recovery"))
    if recovery.get("content_status") and recovery.get("listing_size") is None:
        return NOT_RECORDED
    sizes = (recovery.get("listing_size"), recovery.get("original_size"), row.get("size"))
    return absent if absent == NOT_APPLICABLE else next((size for size in sizes if isinstance(size, int)), absent)


def _times(run: EvidenceFacts, row: Mapping[str, object], missing: str) -> dict[str, object]:
    ntfs = mapping(row.get("ntfs"))
    names = {name: ntfs.get(f"fn_{_NTFS_NAMES.get(name, name)}") for name in _TIMES}
    written = [f"{_TIMES[name]} {exact_time(value)}" for name, value in names.items() if value]
    origin = str(row.get("modified_at_origin") or row.get("time_origin") or "")
    zone = row.get("fs_timezone")
    copied = ""
    if origin in (ZIP_ENTRY_TIME_ORIGIN, MAILBOX_ITEM_TIME_ORIGIN):
        found = {"modified_at": row.get("modified_at")}
        basis = _IN_ARCHIVE if origin == ZIP_ENTRY_TIME_ORIGIN else _IN_MAILBOX
        zone = zone or UNDECLARED_WALL_CLOCK_TIMEZONE
    else:
        found = {name: row.get(f"fs_{name}") for name in _TIMES}
        basis = _basis(run, row, origin)
        if not any(found.values()):
            found = {name: ntfs.get(f"si_{_NTFS_NAMES.get(name, name)}") for name in _TIMES}
            basis, zone = _SI, None
        if not any(found.values()):
            copied = exact_time(row.get("source_file_mtime") or (row.get("modified_at") if origin == "acquisition-copy" else ""))
    known = any(found.values())
    times: dict[str, object] = {name: exact_time(found.get(name), zone) or missing for name in _TIMES}
    if origin == TIME_ORIGIN_FILESYSTEM and found.get("accessed_at"):
        times["accessed_at"] = f"{times['accessed_at']} ({ACCESS_MAY_HAVE_CHANGED})"
    return {
        **times,
        "time_basis": basis if known else missing,
        "name_times": ", ".join(written) or missing,
        "copy_modified_at": copied or (NOT_APPLICABLE if known else missing),
    }


def _basis(run: EvidenceFacts, row: Mapping[str, object], origin: str) -> str:
    recovery = mapping(row.get("recovery"))
    if row.get("fs_timezone") == UNDECLARED_WALL_CLOCK_TIMEZONE or recovery.get("source_id") == FAT_ENTRY_SOURCE_ID:
        return _FAT
    if NAME_TIMES_NOTE in (recovery.get("limitations") or ()):  # type: ignore[operator]
        return _FN
    if origin == TIME_ORIGIN_FILESYSTEM:
        return "증거의 파일 시스템을 운영체제로 읽은 값(NTFS이면 $SI)"
    if recovery.get("source_id") == MFT_DELETED_SOURCE_ID or run.filesystem == "NTFS":
        return _SI
    return f"증거 이미지의 {run.filesystem or '파일 시스템'} 파일 목록"


def _not_computed(computed: ComputedHashes | None) -> str:
    return UNREADABLE if computed and computed.problem else NOT_APPLICABLE


def _hash_check(recorded: Mapping[str, str], computed: ComputedHashes | None) -> str:
    if computed is None:
        return NOT_APPLICABLE
    if computed.problem:
        return f"{UNREADABLE}: {computed.problem}"
    shared = [name for name in HASH_NAMES if recorded.get(name) and computed.digests.get(name)]
    if not shared:
        return "비교할 기록 없음"
    return "같음" if all(recorded[name] == computed.digests[name] for name in shared) else HASH_DIFFERS


def _hash_note(run: EvidenceFacts, path: str, row: Mapping[str, object], known: bool, *, member: bool, is_record: bool) -> str:
    if not known:
        return NOT_APPLICABLE
    container = path.partition(ARCHIVED_SOURCE_SEPARATOR)[0]
    whose = f"이 항목이 들어 있는 파일 {run.display.name(container)}의 해시" if member or container != path else ""
    if is_record and not whose:
        whose = "이 기록이 들어 있는 파일의 해시"
    recovery, limits = mapping(row.get("recovery")), []
    if row.get("is_deleted") is True:
        limits.append("삭제된 파일에서 복구한 내용의 해시이며 원본 전체의 해시가 아님")
    listed = recovery.get("listing_size")
    if recovery.get("content_status") or isinstance(listed, int) and listed != row.get("size"):
        limits.append("일부만 읽은 내용의 해시이며 원본 전체의 해시가 아님")
    located = run.display.locate(container)
    if located and located.path.replace("\\", "/").strip("/").casefold() in run.zeroed:
        limits.append("이미지에서 읽지 못한 부분을 0으로 채운 내용의 해시이며 원본 전체의 해시와 다를 수 있음")
    return ". ".join(part for part in (whose, *limits) if part) or "파일 전체의 해시"


def _state(row: Mapping[str, object], path: str, missing: str) -> str:
    recovery = mapping(row.get("recovery"))
    limits = " ".join(str(limit).removeprefix("삭제된 파일입니다. ") for limit in recovery.get("limitations") or ())  # type: ignore[union-attr]
    if row.get("is_deleted") is True:
        lost = recovery.get("recovered_size") == 0 and recovery.get("original_size") != 0
        found = "삭제된 파일이며 복구한 내용이 없음" if lost else "삭제된 파일이며 복구한 내용을 분석함"
        return f"{found}. {limits}".strip() if limits else found
    parts = [part.lower() for part in PureWindowsPath(path).parts]
    if "$recycle.bin" in parts and parts[-1].startswith("$r"):
        return "삭제하여 휴지통에 있던 파일"
    if recovery.get("content_status"):
        return "삭제되지 않은 파일이며 일부만 읽음" if row.get("is_deleted") is False else "일부만 읽음"
    return "삭제되지 않은 파일" if row.get("is_deleted") is False else missing


def _record_number(row: Mapping[str, object], missing: str) -> str:
    numbers = (mapping(row.get("recovery")).get("mft_ref"), row.get("mft_ref"), mapping(row.get("ntfs")).get("entry_number"))
    return next((str(number) for number in numbers if number is not None), missing)
