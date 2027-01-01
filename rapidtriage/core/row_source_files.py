"""Which original file a result row is about, and its information (:func:`~rapidtriage.core.source_file_info.source_file_info`).

The selected-rows export, the whole export and the list of the reported files all ask here, so one row
says the same about its file in each of them.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import TypeVar

from .case_db.helpers import normalize_path_for_db as path_key
from .case_db.run_locator import parse_ordinal
from .json_stream import iter_array_items
from .report_run_record import mapping
from .source_file_info import (
    HASH_NAMES,
    NOT_RECORDED,
    ComputedHashes,
    EvidenceFacts,
    source_file_info,
)
from .task_labels import TASK_LABELS
from .zip_members import ARCHIVED_SOURCE_SEPARATOR

FileRow = Mapping[str, object]
_Record = TypeVar("_Record")
FILE_COLLECTIONS = frozenset({"files", "docs"})
LIST_LABELS = {
    ("files", "candidates"): "파일 목록(분석 후보)",
    ("files", "inventory"): "파일 목록(후보 외)",
    ("docs", "candidates"): "문서 목록",
    ("docs", "results"): "문서 목록(검색어 일치)",
    ("timeline", "events"): "타임라인",
    ("indicators", "indicators"): "지표 목록",
    ("indicators", "ioc_scanner_hits"): "지표 규칙 일치 목록",
}
_ARTIFACT_OUTPUT = "rapidtriage-artifacts-"


def row_label(collection: str, kind: str, member: str, index: int) -> str:
    """The result list and the number of a row in it."""
    listed = f"아티팩트 목록({TASK_LABELS.get(kind, kind)})" if collection == "artifacts" else LIST_LABELS.get((collection, member), "처리 결과")
    return f"{listed} {index + 1:,}번째 행"


def artifact_kind(output: object) -> str:
    """The kind of the artifacts output file ``output``; empty for another output."""
    name = str(output or "").replace("\\", "/").rpartition("/")[2]
    return name.removeprefix(_ARTIFACT_OUTPUT).removesuffix(".json") if name.startswith(_ARTIFACT_OUTPUT) else ""


def row_path(row: Mapping[str, object]) -> str:
    return str(row.get("path") or mapping(row.get("details")).get("source_path") or "")


def indicator_source(row: Mapping[str, object]) -> tuple[str, str, int]:
    """``(path, "", 0)`` of the first file an indicator was found in, or the kind and index of the artifact row that names it."""
    sources = row.get("sources")
    for source in sources if isinstance(sources, list) else ():
        if not isinstance(source, Mapping):
            continue
        if path := source.get("source_path") or source.get("path"):
            return str(path), "", 0
        kind = artifact_kind(source.get("output_path"))
        parts = str(source.get("pointer") or "").split("/")
        index = parse_ordinal(parts[2]) if len(parts) > 2 and parts[1] == "artifacts" else None
        if kind and index is not None:
            return "", kind, index
    return "", "", 0


def hashes_in_record(row: Mapping[str, object]) -> dict[str, str]:
    """The digests of the file a record was read from, as its reader recorded them."""
    details = mapping(row.get("details"))
    named = {name: details.get(f"source_{name}") or mapping(details.get("source_hashes")).get(name) for name in HASH_NAMES}
    return {name: str(value).lower() for name, value in named.items() if isinstance(value, str) and value}


def file_keys(path: str) -> tuple[str, ...]:
    """The lookup keys of the file at ``path`` and of the file that holds it."""
    return tuple(dict.fromkeys(map(path_key, holders(path))))


def only_one_meant(path: str, alike: Mapping[str, _Record]) -> _Record | None:
    """The record of ``path`` among the records by path that have its key. A path written in another case counts only when it can mean one file."""
    # WHY: evidence: on ext4 and APFS "a.txt" and "A.txt" can be two files, and one must not get the size and hash of the other.
    return alike.get(path) or (next(iter(alike.values())) if len(alike) == 1 else None)


def holders(path: str) -> tuple[str, ...]:
    """``path`` and the path of the file that holds it."""
    return tuple(dict.fromkeys((path, path.partition(ARCHIVED_SOURCE_SEPARATOR)[0])))


def listed_files(files_output: Path, is_wanted: Callable[[str], bool]) -> Iterator[tuple[str, dict[str, object]]]:
    """``(key, row)`` of the wanted files in the file list, the candidates before the others; a key and a path can come twice."""
    for member in ("candidates", "inventory"):
        for row in iter_array_items(files_output, member):
            key = path_key(str(row.get("path") or "")) if isinstance(row, dict) else ""
            if key and is_wanted(key):
                yield key, row


def row_file_info(
    evidence: EvidenceFacts,
    collection: str,
    row: Mapping[str, object],
    path: str,
    listed: str,
    file_row: Mapping[str, object] | None,
    *,
    computed: ComputedHashes | None = None,
    recorded_hashes: Mapping[str, str] | None = None,
    missing: str = NOT_RECORDED,
) -> dict[str, object]:
    """The information of the file at ``path`` that ``row`` of ``collection`` is about.

    ``file_row``: its row in the file list, or that of the file that holds it; ``None`` when neither is listed."""
    container, archived, _member = path.partition(ARCHIVED_SOURCE_SEPARATOR)
    is_record = collection not in FILE_COLLECTIONS
    member = bool(archived) and collection == "docs"
    return source_file_info(
        evidence,
        container if is_record else path,
        row if member or (file_row is None and collection == "docs") else file_row,
        row_source=listed,
        holder_row=(file_row or {}) if member else None,
        recorded_hashes=recorded_hashes,
        computed=computed,
        is_record=is_record,
        missing=missing,
    )
