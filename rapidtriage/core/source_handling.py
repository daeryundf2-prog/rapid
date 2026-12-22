"""What is recorded about the handling of the evidence source, as report lines.

The expert report states these values instead of asserting how the original was
treated: a value that no record holds is printed as not recorded.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from pathlib import Path

from .case_db.review.records import acquisition_metadata_to_dict
from .report_markdown import markdown_code, markdown_text

NOT_RECORDED = "기록 없음"
SOURCE_KIND_LABELS = {
    "folder": "폴더",
    "mounted-image": "마운트한 이미지",
    "live": "실행 중인 시스템",
    "e01": "E01/Ex01 이미지",
    "e01-derived": "E01/Ex01 이미지에서 추출한 폴더",
    "raw-image": "RAW 이미지",
    "disk-image-derived": "디스크 이미지에서 추출한 폴더",
    "virtual-disk": "가상 디스크",
    "archive-image": "아카이브 이미지",
    "archive-image-derived": "아카이브 이미지에서 추출한 폴더",
}
HASH_STATUS_TEXT = {
    "deferred-large-source": "계산하지 않음(파일이 커서 처리 작업이 미룸)",
    "unavailable": "계산하지 못함",
}


def acquisition_records(database: Path, case_id: str) -> list[dict[str, object]]:
    """Acquisition records of ``case_id`` in a case DB, oldest first; empty when there is none."""
    if not database.is_file():
        return []
    try:
        connection = sqlite3.connect(f"{database.expanduser().resolve().as_uri()}?mode=ro", uri=True)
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


def source_handling_lines(run_summary: Mapping[str, object], case_payload: Mapping[str, object]) -> list[str]:
    """Bullets on source kind, write protection and source hashes, from the run summary and ``case_payload["source_handling"]``."""
    source = _mapping(run_summary.get("source"))
    handling = _mapping(case_payload.get("source_handling"))
    acquisitions = [item for item in handling.get("acquisitions") or [] if isinstance(item, Mapping)]  # type: ignore[union-attr]
    kind = str(source.get("type") or "")
    read_only = _mapping(run_summary.get("safety")).get("read_only")
    setting = {True: "켬", False: "끔"}.get(read_only, NOT_RECORDED) if isinstance(read_only, bool) else NOT_RECORDED
    return [
        f"- 원본 종류: {SOURCE_KIND_LABELS.get(kind) or markdown_text(kind) or NOT_RECORDED}",
        f"- 원본 경로: {markdown_code(source['source_path']) if source.get('source_path') else NOT_RECORDED}",
        f"- 분석한 위치: {markdown_code(source['analysis_root']) if source.get('analysis_root') else NOT_RECORDED}",
        *_write_protection_lines(acquisitions),
        *_source_hash_lines(source.get("source_integrity"), acquisitions),
        _verification_line(_mapping(handling.get("verification"))),
        "- 처리 전후의 원본 해시 비교: 기록 없음. 처리 작업은 원본을 처리한 뒤 해시를 다시 계산하지 않는다.",
        f"- 처리 작업의 읽기 전용 설정: {setting} (추출 사본을 저장하지 않는 설정이며, 원본 매체의 쓰기 방지를 뜻하지 않는다)",
    ]


def _mapping(value: object) -> Mapping[str, object]:
    return value if isinstance(value, Mapping) else {}


def _write_protection_lines(acquisitions: list[Mapping[str, object]]) -> list[str]:
    lines = []
    for item in acquisitions:
        if not item.get("write_blocker"):
            continue
        context = [
            f"{label} {markdown_text(item[key])}"
            for key, label in (
                ("operator", "기록자"),
                ("acquisition_tool", "수집 도구"),
                ("acquisition_completed_at", "수집 완료"),
            )
            if item.get(key)
        ]
        lines.append(
            f"- 쓰기 방지(수집 기록 {markdown_code(item.get('citation_id') or '-')}): {markdown_text(item['write_blocker'])}"
            + (f" ({', '.join(context)})" if context else "")
        )
    return lines or ["- 쓰기 방지: 기록 없음. 원본을 읽기 전용으로 다루었는지는 이 보고서로 확인할 수 없다."]


def _source_hash_lines(integrity: object, acquisitions: list[Mapping[str, object]]) -> list[str]:
    rows = integrity if isinstance(integrity, list) else [integrity]
    lines = []
    for row in rows:
        if not isinstance(row, Mapping) or not row:
            continue
        name = markdown_code(str(row.get("path") or "").replace("\\", "/").rsplit("/", 1)[-1] or "-")
        if row.get("sha256"):
            lines.append(f"- 처리 작업이 계산한 원본 파일 SHA-256: {name} {markdown_code(row['sha256'])}")
        else:
            status = str(row.get("hash_status") or "")
            lines.append(f"- 처리 작업이 계산한 원본 파일 SHA-256: {name} {HASH_STATUS_TEXT.get(status) or markdown_text(status) or NOT_RECORDED}")
    if not lines:
        lines.append(f"- 처리 작업이 계산한 원본 파일 SHA-256: {NOT_RECORDED}")
    lines += [
        f"- 수집 기록의 원본 전체 SHA-256({markdown_code(item.get('citation_id') or '-')}): {markdown_code(item['whole_source_sha256'])}"
        for item in acquisitions
        if item.get("whole_source_sha256")
    ]
    return lines


def _verification_line(verification: Mapping[str, object]) -> str:
    label = str(verification.get("hash_status_label") or "")
    if not label:
        return f"- 케이스에 등록한 증거의 해시 검증: {NOT_RECORDED}"
    details = [markdown_text(verification["hash_message"])] if verification.get("hash_message") else []
    if verification.get("hash_checked_at"):
        details.append(f"확인 시각 {markdown_text(verification['hash_checked_at'])}")
    return f"- 케이스에 등록한 증거의 해시 검증: {markdown_text(label)}" + (f" ({', '.join(details)})" if details else "")
