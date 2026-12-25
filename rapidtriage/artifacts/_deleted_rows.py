"""``sqlite-deleted-record`` rows: what was deleted from the databases a collector has read.

They are a type of their own, apart from the rows of the collector: a deleted row is not a present record, and an earlier
version of a changed row would otherwise count twice.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from pathlib import Path

from ..core.models import ArtifactRecord
from ._coverage import truncated_source_record
from .url_redaction import REDACTED_VALUE, is_sensitive_query_key, redact_url

DELETED_ROW_TYPE = "sqlite-deleted-record"
DELETED_ROW_KINDS = frozenset(
    {"browser", "cloud-sync", "windows-messenger", "mobile-native", "windows-phone-link", "email-clients", "macos-system", "macos-knowledgec"}
)
MAX_DATABASE_BYTES = 256 << 20
MAX_ROWS_PER_DATABASE = 5_000
MAX_ROWS = 50_000
# WHY: provenance: rows never carry a stored password, cookie, token or card number, so neither do the deleted ones.
_SECRET_TABLE = re.compile(r"cookie|login|passw|credential|token|secret|credit|card|iban|cvc|session|encrypt", re.IGNORECASE)
_STATE_KO = {
    "deleted": "지금 DB에는 이 행이 없습니다",
    "deleted-or-changed": "이 내용의 행은 지금 DB에 없습니다. 행 번호가 덮어써져, 지워진 행인지 값이 바뀐 행의 이전 값인지는 알 수 없습니다",
    "older-version": "같은 번호의 행이 지금 DB에 다른 값으로 있습니다. 이 행은 바뀌기 전 값이거나, 지워진 뒤 번호가 다시 쓰인 것입니다",
}


def deleted_row_records(provider: str, root: Path, databases: Iterable[Path]) -> Iterator[ArtifactRecord]:
    # WHY: a module-level import of the reader of deleted evidence rows would cycle back through core.docs into this package.
    from ..core.sqlite_wal import read_deleted_rows

    given = 0
    for path in databases:
        if not path.is_file():
            # WHY: provenance: a database put together from the parts of a backup is gone with the temporary folder.
            yield truncated_source_record(
                provider, root, f"백업 안의 DB {path.name}은 WAL과 함께 임시로 합쳐 읽은 것이라 지워진 행은 찾지 않았습니다.", rows_read=0
            )
            continue
        size = path.stat().st_size
        if size > MAX_DATABASE_BYTES or given >= MAX_ROWS:
            why = f"{MAX_DATABASE_BYTES >> 20} MiB를 넘는 DB라" if size > MAX_DATABASE_BYTES else f"이 수집기의 상한({MAX_ROWS:,}개)에 닿아"
            yield truncated_source_record(
                provider, path, f"{why} 지워진 행은 찾지 않았습니다. 원본 보기의 SQLite 화면에서 '지워진 행 찾기'로 볼 수 있습니다.", rows_read=0
            )
            continue
        found = read_deleted_rows(path, max_rows=min(MAX_ROWS_PER_DATABASE, MAX_ROWS - given))
        if found.limits_ko:
            yield truncated_source_record(provider, path, f"지워진 행을 모두 찾지는 못했습니다: {'; '.join(found.limits_ko)}.", rows_read=len(found.rows))
        given += len(found.rows)
        for row in found.rows:
            if not any(map(_SECRET_TABLE.search, row.tables)):
                yield _record(provider, path, row)


def _record(provider: str, path: Path, row: object) -> ArtifactRecord:
    from ..core.sqlite_wal.deleted_rows import (
        DELETED_ROWS_PARSER_VERSION,
        DeletedRow,
        shown_value,
    )

    assert isinstance(row, DeletedRow)
    source = str(path.resolve())
    values = {
        name: REDACTED_VALUE if value is not None and is_sensitive_query_key(name) else redact_url(shown_value(value))
        for name, value in row.values.items()
    }
    known = [f"{name}={value}" for name, value in values.items() if name not in row.lost and value not in (None, "")]
    table = " 또는 ".join(row.tables)
    note = f"{_STATE_KO[row.state]}."
    if row.lost:
        note += f" 일부만 남은 행입니다. 덮어써졌거나 확인할 수 없는 값: {', '.join(row.lost)}."
    if not row.by_page:
        note += " 표 이름은 열 구성이 맞는 표를 찾은 것입니다."
    if row.same_content_rowid is not None:
        note += f" 내용이 같은 행이 지금 DB에 다른 번호({row.same_content_rowid})로 있습니다."
    return ArtifactRecord(
        provider=provider,
        artifact_type=DELETED_ROW_TYPE,
        path=source,
        supported=True,
        details={
            "parser": "sqlite-deleted-rows",
            "parser_version": DELETED_ROWS_PARSER_VERSION,
            "source_path": source,
            "source_format": "sqlite",
            "source_file_name": path.name,
            **row.facts(),
            "recovered_values": values,
            "recovered_text": ", ".join(known)[:1_000],
            "evidence_note": note,
            "raw_preview": f"{table}: {', '.join(known)}"[:400],
            "validation_required": True,
        },
    )
