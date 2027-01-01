"""Selected rows with the information of their original files, as one list in XLSX, CSV, HTML or JSON, and copies of the files.

The four writers read the same rows, so one selection says the same in each format.
"""

from __future__ import annotations

import csv
import hashlib
import html
import json
import math
import re
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import TextIO

from .artifact_export import (
    ArtifactTypeSource,
    build_artifact_export_workbook,
    with_shortened_marks,
)
from .evidence_text import JSON_ERRORS, PLAIN_ERRORS, plain_text, visible_direction
from .extraction_failures.stage_files import windows_path_length
from .hash_cache import HASH_ALGORITHMS
from .report_html import page_head
from .source_file_info import HASH_DIFFERS, NOT_APPLICABLE, NOT_RECORDED, UNREADABLE
from .spreadsheet_cells import spreadsheet_csv_cell

SELECTION_COMMAND = "selection-export"
SELECTION_FORMATS = ("xlsx", "csv", "html", "json")
LIST_NAME = "선택 목록"
FILES_FOLDER = "원본 파일"
LEADING_FIELDS = {"number": "번호", "kind": "종류", "title": "이름·내용", "time": "기록의 시각", "time_label": "기록의 시각이 뜻하는 것"}
REVIEW_FIELDS = {"review_status": "판정", "review_tags": "태그", "review_note": "메모"}
EMPTY_VALUES_NOTE = (
    f"‘{NOT_RECORDED}’은 증거나 처리 결과에 기록이 없음, ‘{NOT_APPLICABLE}’은 이 항목에 없는 정보, ‘{UNREADABLE}’은 읽으려 했으나 읽지 못했음을 뜻합니다."
)
_CHUNK = 1024 * 1024
_NAME_MAX = 100
SHORTEST_ROOM = 30
_NAME_MAX_BYTES = 240
"""Linux takes 255 bytes for a name, and a Korean letter is three of them; the rest is for the number."""
_NOT_IN_A_NAME = re.compile(r'[<>:"/\\|?*\x00-\x1f\x7f]')
_WARNING_STYLE = ".warn th,.warn td{color:#b00020;font-weight:700}"

Row = Mapping[str, object]


@dataclass(frozen=True)
class SelectionTable:
    """``pairs``: field and header of each column; ``rows`` gives the rows from the start each time."""

    cover: Mapping[str, object]
    pairs: Sequence[tuple[str, str]]
    row_count: int
    rows: Callable[[], Iterator[Row]]
    title: str = "선택 항목 내보내기"
    name: str = "선택한 항목"


class SourceUnreadableError(OSError):
    """The original could not be read to its end; an error of the copy is another one."""


def write_selection(path: Path, format_name: str, table: SelectionTable, progress: Callable[[int], None]) -> None:
    """Write ``table`` to ``path``; ``progress`` gets the number of rows written and may raise to stop."""
    if format_name == "xlsx":
        source = ArtifactTypeSource(table.name, table.rows(), table.row_count, table.pairs, warned={"hash_check": HASH_DIFFERS})
        build_artifact_export_workbook(path, cover=table.cover, type_sources=[source], progress=progress, title=table.title)
        return
    writer = {"csv": _write_csv, "html": _write_html, "json": _write_json}[format_name]
    writer(path, table, _shown_rows(table, progress))


def _shown_rows(table: SelectionTable, progress: Callable[[int], None]) -> Iterator[Row]:
    for number, row in enumerate(table.rows(), start=1):
        yield with_shortened_marks(row) or row
        progress(number)


def _text(value: object) -> str:
    """A value as the spreadsheet shows it."""
    return "" if value is None else str(value).upper() if isinstance(value, bool) else str(value)


def csv_table(handle: TextIO, headers: Iterable[object], keys: Sequence[str], rows: Iterable[Row]) -> None:
    writer = csv.writer(handle)
    writer.writerow([spreadsheet_csv_cell(header) for header in headers])
    for row in rows:
        writer.writerow([spreadsheet_csv_cell(_text(row.get(key))) for key in keys])


def json_line(value: object) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, allow_nan=False)
    except ValueError:
        # WHY: format: JSON has no number for NaN or infinity, which a record can hold; it is written as text.
        return json.dumps(_finite(value), ensure_ascii=False, allow_nan=False)


def _finite(value: object) -> object:
    if isinstance(value, Mapping):
        return {key: _finite(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_finite(item) for item in value]
    return str(value) if isinstance(value, float) and not math.isfinite(value) else value


def json_table(handle: TextIO, columns: Iterable[tuple[str, str]], keys: Sequence[str], rows: Iterable[Row]) -> None:
    """The members ``columns`` and ``rows`` of a JSON object, one row per line."""
    handle.write(f'"columns": {json_line([{"key": key, "label": label} for key, label in columns])},\n"rows": [')
    handle.writelines((",\n" if number else "\n") + json_line({key: row.get(key) for key in keys}) for number, row in enumerate(rows))
    handle.write("\n]")


def _write_csv(path: Path, table: SelectionTable, rows: Iterator[Row]) -> None:
    with path.open("w", encoding="utf-8-sig", errors=PLAIN_ERRORS, newline="") as handle:
        csv_table(handle, [header for _key, header in table.pairs], [key for key, _header in table.pairs], rows)


def _write_json(path: Path, table: SelectionTable, rows: Iterator[Row]) -> None:
    with path.open("w", encoding="utf-8", errors=JSON_ERRORS, newline="\n") as handle:
        handle.write(f'{{"title": {json_line(table.title)},\n"cover": {json_line(dict(table.cover))},\n')
        json_table(handle, table.pairs, [key for key, _header in table.pairs], rows)
        handle.write("}\n")


def _write_html(path: Path, table: SelectionTable, rows: Iterator[Row]) -> None:
    with path.open("w", encoding="utf-8", errors=PLAIN_ERRORS, newline="\n") as handle:
        handle.write("\n".join(page_head(table.title, _WARNING_STYLE)))
        handle.write(f"\n<h1>{table.title}</h1>\n")
        _write_facts(handle.write, table.cover.items())
        for row in rows:
            handle.write(f"<h2>{_html(row.get('number'))}. {_html(row.get('title'))}</h2>\n")
            facts = ((header, row[key], key) for key, header in table.pairs if row.get(key) is not None)
            _write_facts(handle.write, ((header, value) for header, value, _key in facts), warned=HASH_DIFFERS if row.get("hash_check") == HASH_DIFFERS else "")
        handle.write("</main></body></html>\n")


def _write_facts(write: Callable[[str], object], facts: Iterator[tuple[str, object]], warned: str = "") -> None:
    write('<table class="facts"><tbody>\n')
    for header, value in facts:
        mark = ' class="warn"' if warned and value == warned else ""
        write(f'<tr{mark}><th scope="row">{_html(header)}</th><td>{_html(value)}</td></tr>\n')
    write("</tbody></table>\n")


def _html(value: object) -> str:
    return "<br />".join(html.escape(visible_direction(plain_text(_text(value)))).splitlines())


def _first_characters(text: str, count: int) -> str:
    """The start of ``text`` that Windows counts as at most ``count`` characters: an emoji is two of them."""
    return text.encode("utf-16-le")[: 2 * count].decode("utf-16-le", "ignore")


def copy_name(number: int, original_name: str, *, room: int = 255) -> str:
    """The name of a copy inside the ZIP: numbered, because files of several folders can have one name.

    ``room``: the characters that the folder leaves for a name, as Windows counts them; at least :data:`SHORTEST_ROOM`."""
    name = _NOT_IN_A_NAME.sub("_", visible_direction(plain_text(original_name))).rstrip(". ") or "파일"
    longest = min(_NAME_MAX, room - len("00001_"))
    if windows_path_length(name) > longest or len(name.encode("utf-8")) > _NAME_MAX_BYTES:
        suffix = _first_characters(PurePosixPath(name).suffix, 20)
        stem = _first_characters(name, longest - windows_path_length(suffix)).encode("utf-8")[: _NAME_MAX_BYTES - len(suffix.encode("utf-8"))]
        name = (stem.decode("utf-8", "ignore") + suffix).rstrip(". ")
    return f"{number:05d}_{name}"


def read_original(source: Path, copy: Path | None, tick: Callable[[], None]) -> tuple[int, dict[str, str]]:
    """``(size, digests)`` of the bytes of ``source``, which are written to ``copy`` in the same pass; ``tick`` may raise to stop."""
    hashers = {name: hashlib.new(name, usedforsecurity=name == "sha256") for name in HASH_ALGORITHMS}
    size = 0
    try:
        stream = source.open("rb")
    except OSError as exc:
        raise SourceUnreadableError(str(exc)) from exc
    with stream, copy.open("xb") if copy else nullcontext() as target:
        while True:
            tick()
            try:
                chunk = stream.read(_CHUNK)
            except OSError as exc:
                raise SourceUnreadableError(str(exc)) from exc
            if not chunk:
                return size, {name: hasher.hexdigest() for name, hasher in hashers.items()}
            size += len(chunk)
            for hasher in hashers.values():
                hasher.update(chunk)
            if target is not None:
                target.write(chunk)
