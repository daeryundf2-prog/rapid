"""Limit notes and parser metadata of a source viewer."""

from __future__ import annotations

from pathlib import Path

from ....core.docs import SUPPORTED_DOC_EXTS
from ..constants import (
    DOCUMENT_PREVIEW_MAX_BYTES,
    EMAIL_PREVIEW_MAX_BYTES,
    SOURCE_VIEWER_VERSION,
    STRUCTURED_PREVIEW_MAX_BYTES,
)
from ..helpers import is_sqlite_candidate


def structured_viewer_metadata(source_format: str, strategy: str, status: str) -> dict[str, object]:
    return {
        "source_format": source_format,
        "strategy": strategy,
        "preview_status": status,
        "parser": f"rapidtriage.source-viewer.{source_format}",
        "parser_version": SOURCE_VIEWER_VERSION,
    }


def source_viewer_limitations(source_path: Path, *, suffix: str, mime_type: str, max_chars: int) -> list[str]:
    limitations = [
        "미리보기는 읽기 전용이며 큰 파일은 일부만 보여 줍니다.",
        "보고서에 쓰기 전에 해시와 원본 파일로 내용을 확인하세요.",
    ]
    if mime_type.startswith("image/"):
        limitations.append("사진 속 글자는 글자 인식(OCR)을 실행해야 읽을 수 있습니다.")
    if is_sqlite_candidate(source_path, suffix):
        limitations.append("SQLite 미리보기는 표와 행의 일부만 보여 줍니다. 전체는 파일 안 검색이나 데이터베이스 도구로 확인하세요.")
    if suffix in {".json", ".jsonl", ".ndjson", ".xml"} and source_path.stat().st_size > STRUCTURED_PREVIEW_MAX_BYTES:
        limitations.append("아주 큰 JSON·XML 파일은 구조로 보여 주지 않습니다. 파일 안 검색이나 다른 도구로 확인하세요.")
    if suffix in SUPPORTED_DOC_EXTS and source_path.stat().st_size > DOCUMENT_PREVIEW_MAX_BYTES:
        limitations.append("미리보기는 문서 본문의 일부만 읽습니다. 전체는 파일 안 검색이나 원본 프로그램으로 확인하세요.")
    if suffix in {".eml", ".mbox"} and source_path.stat().st_size > EMAIL_PREVIEW_MAX_BYTES:
        limitations.append("메일 파일이 커서 앞부분만 보여 줍니다.")
    if source_path.stat().st_size > max_chars:
        limitations.append(f"본문은 앞에서부터 약 {max_chars:,}자까지만 보여 줍니다.")
    return limitations
