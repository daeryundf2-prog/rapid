"""What the acquisition records of a case say about the handling of the evidence source, for the case report."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path

from .case_db.reading import reading_table
from .case_db.review.records import acquisition_metadata_to_dict
from .report_markdown import LINE_BREAK, markdown_code, markdown_text
from .report_times import time_cell


def acquisition_records(database: Path, case_id: str) -> list[dict[str, object]]:
    """Acquisition records of ``case_id`` in a case DB, oldest first; empty when there is none.

    A case DB that cannot be read raises ``CaseDatabaseUnreadableError``."""
    with reading_table(database, "acquisition_metadata") as connection:
        if connection is None:
            return []
        rows = connection.execute("SELECT * FROM acquisition_metadata WHERE case_id = ? ORDER BY id", (case_id,)).fetchall()
        return [acquisition_metadata_to_dict(row) for row in rows]


def acquisition_facts(acquisitions: Iterable[Mapping[str, object]]) -> list[tuple[str, str]]:
    """Label and encoded value of what the acquisition records say about write protection and the original's hash."""
    facts = []
    for item in acquisitions:
        if item.get("write_blocker"):
            context = [
                f"{label} {value}"
                for label, value in (
                    ("기록자", markdown_text(item.get("operator") or "")),
                    ("수집 도구", markdown_text(item.get("acquisition_tool") or "")),
                    ("수집 완료", time_cell(item.get("acquisition_completed_at"))),
                )
                if value
            ]
            facts.append(("쓰기방지 장치", LINE_BREAK.join([markdown_text(item["write_blocker"]), *context])))
        if item.get("whole_source_sha256"):
            facts.append(("수집 기록의 원본 SHA-256", markdown_code(item["whole_source_sha256"])))
    return facts
