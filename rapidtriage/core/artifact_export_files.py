"""The whole export as CSV and as JSON: the cover, the kinds and the columns of the workbook, written row by row."""

from __future__ import annotations

import csv
import io
import zipfile
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path

from .artifact_export import (
    COVER_SHEET_NAME,
    ArtifactTypeSource,
    artifact_type_label,
    distinct_headers,
    unique_sheet_title,
    with_shortened_marks,
)
from .evidence_text import JSON_ERRORS, PLAIN_ERRORS
from .selection_export import Row, csv_table, json_line, json_table
from .spreadsheet_cells import spreadsheet_csv_cell

EXPORT_FORMATS = ("xlsx", "csv", "json")
_TITLE = "전체 아티팩트 내보내기"
Progress = Callable[[int], None]


def export_suffix(format_name: str, type_sources: Sequence[ArtifactTypeSource], unread: Sequence[str]) -> str:
    """One kind of record is one CSV file. More kinds, or a cover that names something unread, need a ZIP."""
    return ".zip" if format_name == "csv" and (len(type_sources) != 1 or unread) else f".{format_name}"


def write_artifact_export(path: Path, cover: Mapping[str, object], type_sources: Sequence[ArtifactTypeSource], progress: Progress | None) -> dict[str, object]:
    """Write ``path`` in the format its suffix names; the result counts the rows of each kind."""
    count = _Count(progress)
    {".csv": _write_csv, ".zip": _write_zip, ".json": _write_json}[path.suffix](path, cover, type_sources, count)
    if progress is not None:
        progress(count.total)
    return {"sheets": [{"type": source.type_id, "rows": source.row_count} for source in type_sources], "total_rows": count.total}


class _Count:
    def __init__(self, progress: Progress | None) -> None:
        self.total, self.progress = 0, progress

    def rows_of(self, source: ArtifactTypeSource) -> Iterator[Row]:
        """The counted rows of ``source``: what follows the last row that could be read raises its error, so it is not asked for."""
        rows = iter(source.rows)
        for _number in range(source.row_count):
            row = next(rows)
            self.total += 1
            if self.progress is not None and self.total % 5000 == 0:
                self.progress(self.total)
            yield with_shortened_marks(row) or row
        rows.close()  # type: ignore[attr-defined]


def _write_csv(path: Path, _cover: Mapping[str, object], type_sources: Sequence[ArtifactTypeSource], count: _Count) -> None:
    (source,) = type_sources
    with path.open("w", encoding="utf-8-sig", errors=PLAIN_ERRORS, newline="") as handle:
        _csv_rows(handle, source, count)


def _write_zip(path: Path, cover: Mapping[str, object], type_sources: Sequence[ArtifactTypeSource], count: _Count) -> None:
    used: set[str] = set()
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        with _csv_member(archive, COVER_SHEET_NAME, used) as handle:
            csv.writer(handle).writerows([key, spreadsheet_csv_cell(str(value))] for key, value in cover.items())
        for source in type_sources:
            with _csv_member(archive, artifact_type_label(source.type_id), used) as handle:
                _csv_rows(handle, source, count)


def _csv_member(archive: zipfile.ZipFile, label: str, used: set[str]) -> io.TextIOWrapper:
    member = archive.open(f"{unique_sheet_title(label, used)}.csv", "w", force_zip64=True)
    return io.TextIOWrapper(member, encoding="utf-8-sig", errors=PLAIN_ERRORS, newline="")


def _csv_rows(handle: io.TextIOBase, source: ArtifactTypeSource, count: _Count) -> None:
    csv_table(handle, distinct_headers(source.header_pairs), [key for key, _header in source.header_pairs], count.rows_of(source))  # type: ignore[arg-type]


def _write_json(path: Path, cover: Mapping[str, object], type_sources: Sequence[ArtifactTypeSource], count: _Count) -> None:
    with path.open("w", encoding="utf-8", errors=JSON_ERRORS, newline="\n") as handle:
        handle.write(f'{{"title": {json_line(_TITLE)},\n"cover": {json_line(dict(cover))},\n"kinds": [')
        for number, source in enumerate(type_sources):
            keys = [key for key, _header in source.header_pairs]
            head = f'"type": {json_line(source.type_id)}, "label": {json_line(artifact_type_label(source.type_id))}, "row_count": {source.row_count}'
            handle.write(f"{',' if number else ''}\n{{{head},\n")
            json_table(handle, zip(keys, distinct_headers(source.header_pairs), strict=True), keys, count.rows_of(source))
            handle.write("}")
        handle.write("\n]}\n")
