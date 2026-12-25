"""The ``deleted-db-rows`` collector: rows deleted from browser histories and the databases of Google Drive.

They are a kind of their own: a deleted row is no present record and must not count as one. Only databases and tables whose
present rows are shown in full are read here; every other database has the same search in the SQLite view, on request.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from pathlib import Path

from ..core import collection_index
from ..core.models import ArtifactRecord
from ._coverage import isolated_files, truncated_source_record
from ._walk import sorted_evidence_files
from .secret_values import shown_row_values

KIND = "deleted-db-rows"
RECORD_TYPE = "sqlite-deleted-record"
_CHROMIUM = frozenset({"urls", "visits", "downloads", "downloads_url_chains", "keyword_search_terms"})
_FIREFOX = frozenset({"moz_places", "moz_historyvisits"})
_DRIVE = frozenset({"cloud_entry", "cloud_relations", "local_entry", "local_relations", "mapping", "overlay_status"})
TABLES = {"history": _CHROMIUM, "archived history": _CHROMIUM, "places.sqlite": _FIREFOX, "snapshot.db": _DRIVE}
"""The tables read, by the case-folded name of the database."""
MAX_ROWS = 20_000
_HEADER = b"SQLite format 3\x00"
_STATE_KO = {
    "deleted": "지금 DB에는 이 행이 없습니다",
    "deleted-or-changed": "이 내용의 행은 지금 DB에 없습니다. 행 번호가 덮어써져, 지워진 행인지 값이 바뀐 행의 이전 값인지는 알 수 없습니다",
    "older-version": "같은 번호의 행이 지금 DB에 다른 값으로 있습니다. 이 행은 바뀌기 전 값이거나, 지워진 뒤 번호가 다시 쓰인 것입니다",
    "unknown-origin": "어느 표의 행이었는지 확인할 수 없어 열 이름 없이 값의 순서대로 적었습니다. 사용자가 지운 행이 아니라, 앱이 없앤 표나 표를 다시 만들 때 "
    "남은 사본일 수 있습니다. 값의 뜻을 단정하지 마세요",
}


class DeletedDatabaseRowsProvider:
    name = "deleted-db-rows"
    collector_kind = KIND
    description = "Rows deleted from browser histories and Google Drive databases, still in the free space of the file"
    target_platform = "any"

    def __init__(self) -> None:
        self.collection_notes: list[str] = []

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        self.collection_notes = []
        self._left = MAX_ROWS
        paths = [path for path in sorted_evidence_files(root) if path.name.casefold() in TABLES and "kakao" not in str(path).casefold()]
        yield from isolated_files(self.name, paths, self._rows, subject_ko="DB의 지워진 행을")

    def _rows(self, path: Path) -> Iterator[ArtifactRecord]:
        # WHY: a module-level import of the reader of deleted evidence rows would cycle back through core.docs into this package.
        from ..core.sqlite_wal import read_deleted_rows

        if collection_index.read_head(path, len(_HEADER)) != _HEADER:
            return
        tables = TABLES[path.name.casefold()]
        found = read_deleted_rows(path)
        rows = [row for row in found.rows if tables.issuperset(row.fitting_tables)]
        if left_out := len(found.rows) - len(rows):
            self.collection_notes.append(f"{path}: 여기서 다루지 않는 표의 흔적 {left_out:,}개는 넣지 않았습니다. 원본 보기의 '지워진 행 찾기'로 볼 수 있습니다.")
        limits = list(found.limits_ko)
        if len(rows) > self._left:
            limits.append(f"이 분석의 상한({MAX_ROWS:,}개)에 닿아 {len(rows) - self._left:,}개를 넣지 않았습니다")
            rows = rows[: self._left]
        self._left -= len(rows)
        if limits:
            yield truncated_source_record(self.name, path, f"지워진 행을 모두 찾지는 못했습니다: {'; '.join(limits)}.", rows_read=len(rows))
        for row in rows:
            yield self._record(path, row)

    def _record(self, path: Path, row: object) -> ArtifactRecord:
        from ..core.sqlite_wal.deleted_rows import (
            DELETED_ROWS_PARSER_VERSION,
            DeletedRow,
            shown_value,
        )

        assert isinstance(row, DeletedRow)
        source = str(path.absolute())
        shown = shown_row_values(row.values, named=bool(row.table), tables=row.fitting_tables, columns=row.fitting_columns)
        values = {name: shown_value(value) for name, value in shown.items()}  # type: ignore[arg-type]
        known = [f"{name}={value}" for name, value in values.items() if name not in row.lost and value not in (None, "")]
        table = row.table or f"모름(모양이 맞는 표: {', '.join(row.fitting_tables)})"
        note = f"{_STATE_KO[row.state]}."
        if row.lost:
            note += f" 일부만 남은 행입니다. 덮어써졌거나 확인할 수 없는 값: {', '.join(row.lost)}."
        if row.same_content_rowid is not None:
            note += f" 내용이 같은 행이 지금 DB에 다른 번호({row.same_content_rowid})로 있습니다."
        return ArtifactRecord(
            provider=self.name,
            artifact_type=RECORD_TYPE,
            path=source,
            supported=True,
            details={
                "parser": "sqlite-deleted-rows",
                "parser_version": DELETED_ROWS_PARSER_VERSION,
                "source_path": source,
                "source_format": "sqlite",
                "source_file_name": path.name,
                **row.facts(),
                "table_label": table,
                "recovered_values": values,
                "recovered_text": ", ".join(known)[:1_000],
                "evidence_note": f"{note} 빈 자리에서 되살린 값이라 다른 행의 조각이 섞였을 수 있습니다. 중요한 행은 파일 위치에서 헥스로 확인하세요.",
                "raw_preview": f"{table}: {', '.join(known)}"[:400],
                "validation_required": True,
            },
        )
