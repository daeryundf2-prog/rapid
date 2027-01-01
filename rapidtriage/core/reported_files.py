"""The list of the original files behind the items of a report: one row per item, in the order of the report."""

from __future__ import annotations

import tempfile
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path

from .artifact_export import evidence_side_text
from .json_stream import JsonStreamError
from .report_document import plain_text
from .report_items import ReportItem, record_item
from .report_run_record import mapping
from .report_sections import lacking_evidence
from .row_source_files import (
    FILE_COLLECTIONS,
    FileRow,
    artifact_kind,
    file_keys,
    hashes_in_record,
    holders,
    listed_files,
    only_one_meant,
    path_key,
    row_file_info,
    row_label,
    row_path,
)
from .selection_export import (
    EMPTY_VALUES_NOTE,
    LEADING_FIELDS,
    REVIEW_FIELDS,
    SelectionTable,
    write_selection,
)
from .source_file_info import (
    NOT_APPLICABLE,
    NOT_RECORDED,
    SOURCE_FILE_FIELDS,
    UNREADABLE,
    ComputedHashes,
    EvidenceFacts,
    exact_time,
)
from .submission import (
    UNHASHED_LOCKED,
    UNHASHED_NOT_RECOVERED,
    UNHASHED_READ_ERROR,
)

FileLookup = Callable[[Sequence[tuple[str, FileRow | None]]], tuple[Sequence[FileRow | None], str]]
"""``(path, its own row of the file list if the item is one)`` of each item -> the file rows, and what a missing one means."""
REPORTED_FILES_TEXT = "보고한 항목의 원본 파일 정보"
_PAIRS = [*{**LEADING_FIELDS, "citation": "인용 번호", **SOURCE_FILE_FIELDS, **REVIEW_FIELDS}.items()]
_UNREAD = {
    UNHASHED_NOT_RECOVERED: "삭제된 파일이며 복구한 내용이 없음",
    UNHASHED_LOCKED: "다른 프로그램이 쓰는 중이거나 권한이 없음",
    UNHASHED_READ_ERROR: "파일을 끝까지 읽지 못함",
}


def files_beside(files_output: Path | None) -> FileLookup:
    """The lookup in the file list at ``files_output``, as the run wrote it."""

    def look_up(wanted: Sequence[tuple[str, FileRow | None]]) -> tuple[Sequence[FileRow | None], str]:
        keys = {key for path, own in wanted if own is None for key in file_keys(path)}
        found: dict[str, dict[str, FileRow]] = {}
        missing = NOT_RECORDED
        if keys and files_output is not None:
            try:
                for key, row in listed_files(files_output, keys.__contains__):
                    found.setdefault(key, {}).setdefault(str(row["path"]), row)
            except (JsonStreamError, UnicodeDecodeError, OSError):
                missing = UNREADABLE

        def row_of(path: str) -> FileRow | None:
            return next(filter(None, (only_one_meant(name, found.get(path_key(name), {})) for name in holders(path))), None)

        return [own or row_of(path) for path, own in wanted], missing

    return look_up


def reported_files(items: Sequence[ReportItem], manifest: Mapping[str, object], run_summary: Mapping[str, object], look_up: FileLookup) -> SelectionTable:
    """The list of ``items`` (:func:`~rapidtriage.core.report_items.included_items` of ``manifest``).

    Each item gets the information as ``file_info``, from which the report writes what both of them say."""
    case = {key: str(value) for key, value in mapping(manifest.get("case")).items()}
    evidence = EvidenceFacts.for_run(run_summary, case)
    paths = [_path_of(item) for item in items]
    file_rows, missing = look_up([(path, item.row if item.command == "files" and item.row else None) for path, item in zip(paths, items, strict=True)])
    for item, path, file_row in zip(items, paths, file_rows, strict=True):
        item.file_info = _info(item, path, file_row, evidence, missing)
        item.file_listed = file_row is not None

    shown = evidence_side_text(evidence.display)

    def title_of(item: ReportItem) -> str:
        title = "" if item.command in FILE_COLLECTIONS else record_item(item.row, item.step, item.command, shown=shown).title
        return title or shown(item.title)

    def rows() -> Iterator[Mapping[str, object]]:
        for number, item in enumerate(items, start=1):
            time = exact_time(item.time, item.time_zone)
            yield {
                "number": number,
                "kind": plain_text(item.kind),
                "title": title_of(item),
                "time": time or NOT_RECORDED,
                "time_label": item.time_label if time else NOT_APPLICABLE,
                "citation": item.citation,
                **item.file_info,
                "review_status": item.status,
                "review_tags": ", ".join(item.tags) or NOT_RECORDED,
                "review_note": str(item.entry.get("note") or "") or NOT_RECORDED,
            }

    cover = {
        "사건번호": case.get("case_number") or NOT_RECORDED,
        "사건명": case.get("case_name") or NOT_RECORDED,
        "증거": " ".join(filter(None, (evidence.number, evidence.name))) or NOT_RECORDED,
        "범위": f"보고서에 넣은 항목 {len(items):,}건. 보고서와 같은 순서이며 인용 번호로 찾을 수 있습니다.",
        "시간 기준": "한국 표준시와 UTC로 적었고, 시간대가 확정되지 않은 현지 시각은 환산하지 않았습니다.",
        "해시": "‘내보낼 때 계산한’ 값은 보고서를 만들 때 분석한 파일을 다시 읽어 계산한 값입니다.",
        "빈 값의 뜻": EMPTY_VALUES_NOTE,
        "증거에서 읽지 못한 자료": " / ".join(lacking_evidence(run_summary)) or "기록된 것 없음",
    }
    return SelectionTable(cover, _PAIRS, len(items), rows, title=REPORTED_FILES_TEXT, name="보고한 항목")


def list_bytes(table: SelectionTable, format_name: str, folder: Path) -> bytes:
    """``table`` as a file; it is written in ``folder`` first and removed."""
    folder.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=folder, prefix=".list-") as staging:
        path = Path(staging) / f"list.{format_name}"
        write_selection(path, format_name, table, lambda _rows: None)
        return path.read_bytes()


def _path_of(item: ReportItem) -> str:
    evidence = mapping(item.entry.get("evidence"))
    return row_path(item.row) or str(evidence.get("recorded_path") or evidence.get("item_path") or evidence.get("path") or "")


def _info(item: ReportItem, path: str, file_row: FileRow | None, facts: EvidenceFacts, missing: str) -> dict[str, object]:
    evidence, reference = mapping(item.entry.get("evidence")), mapping(item.entry.get("reference"))
    if evidence.get("entry_type") == "folder":
        file_row, computed = {"entry_type": "folder"}, None
    else:
        hashes = {name: str(value) for name, value in item.hashes.items() if value}
        computed = ComputedHashes(hashes, "" if hashes else _UNREAD.get(str(evidence.get("unhashed_reason") or ""), "파일을 읽지 못함"))
    _root, member, index, *_rest = [*str(reference.get("pointer") or "").split("/"), "", "", ""]
    listed = row_label(item.command, artifact_kind(reference.get("file")), member, int(index)) if index.isdecimal() else NOT_RECORDED
    is_record = item.command not in FILE_COLLECTIONS
    return row_file_info(
        facts, item.command, item.row, path, listed, file_row, computed=computed,
        recorded_hashes=hashes_in_record(item.row) if is_record else None, missing=missing,
    )
