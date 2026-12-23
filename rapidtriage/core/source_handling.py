"""What is recorded about the handling of the evidence source, as report lines.

The expert report states these values instead of asserting how the original was
treated: a value that no record holds is printed as not recorded.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from pathlib import Path

from .case_db.review.records import acquisition_metadata_to_dict
from .report_markdown import markdown_code, markdown_line
from .sqlite_files import sqlite_file_uri

NOT_RECORDED = "기록 없음"


def acquisition_records(database: Path, case_id: str) -> list[dict[str, object]]:
    """Acquisition records of ``case_id`` in a case DB, oldest first; empty when there is none."""
    if not database.is_file():
        return []
    try:
        connection = sqlite3.connect(sqlite_file_uri(database), uri=True)
    except sqlite3.Error:
        return []
    try:
        connection.row_factory = sqlite3.Row
        rows = connection.execute("SELECT * FROM acquisition_metadata WHERE case_id = ? ORDER BY id", (case_id,)).fetchall()
    except sqlite3.Error:
        return []
    finally:
        connection.close()
    return [acquisition_metadata_to_dict(row) for row in rows]


def source_handling_lines(case_payload: Mapping[str, object]) -> list[str]:
    """Bullets on write protection, acquisition hashes and the evidence hash check, from ``case_payload["source_handling"]``."""
    handling = _mapping(case_payload.get("source_handling"))
    acquisitions = [item for item in handling.get("acquisitions") or [] if isinstance(item, Mapping)]  # type: ignore[union-attr]
    return [
        *_write_protection_lines(acquisitions),
        *(
            f"- 수집 기록의 원본 전체 SHA-256({markdown_code(item.get('citation_id') or '-')}): {markdown_code(item['whole_source_sha256'])}"
            for item in acquisitions
            if item.get("whole_source_sha256")
        ),
        _verification_line(_mapping(handling.get("verification"))),
        "- 처리 전후의 원본 해시 비교: 기록 없음. 처리 작업은 원본을 처리한 뒤 해시를 다시 계산하지 않음.",
    ]


def _mapping(value: object) -> Mapping[str, object]:
    return value if isinstance(value, Mapping) else {}


def _write_protection_lines(acquisitions: list[Mapping[str, object]]) -> list[str]:
    lines = []
    for item in acquisitions:
        if not item.get("write_blocker"):
            continue
        context = [
            f"{label} {markdown_line(item[key])}"
            for key, label in (
                ("operator", "기록자"),
                ("acquisition_tool", "수집 도구"),
                ("acquisition_completed_at", "수집 완료"),
            )
            if item.get(key)
        ]
        lines.append(
            f"- 쓰기 방지(수집 기록 {markdown_code(item.get('citation_id') or '-')}): {markdown_line(item['write_blocker'])}"
            + (f" ({', '.join(context)})" if context else "")
        )
    return lines or ["- 쓰기 방지: 기록 없음. 원본을 읽기 전용으로 다루었는지는 이 보고서로 확인할 수 없음."]


def _verification_line(verification: Mapping[str, object]) -> str:
    label = str(verification.get("hash_status_label") or "")
    if not label:
        return f"- 케이스에 등록한 증거의 해시 검증: {NOT_RECORDED}"
    details = [markdown_line(verification["hash_message"])] if verification.get("hash_message") else []
    if verification.get("hash_checked_at"):
        details.append(f"확인 시각 {markdown_line(verification['hash_checked_at'])}")
    return f"- 케이스에 등록한 증거의 해시 검증: {markdown_line(label)}" + (f" ({', '.join(details)})" if details else "")
