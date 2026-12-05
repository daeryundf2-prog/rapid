"""Resolve a literal document file against the build and row requested by the viewer."""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Final
from urllib.parse import urlencode

from fastapi import HTTPException

from ...core.document_snapshot import candidate_file_revision
from ...core.jobs import RunJobStore
from ...core.json_stream import JsonStreamError
from ...core.search_index.document_sources import (
    expected_document_source,
    verified_candidate_path,
)
from ...core.search_index.schema import INDEX_FILE_NAME
from .helpers import allowed_source_roots, get_output_path
from .search_index_service import completed_run

_DOCUMENT_LOCATOR: Final = re.compile(r"/candidates/([0-9]{1,16})")
_BUILD_ID: Final = re.compile(r"[0-9a-f]{16}")
_STALE_SOURCE: Final = "색인과 원본 문서가 일치하지 않습니다. 다시 검색하거나 색인을 다시 만드세요."


@dataclass(frozen=True, slots=True)
class IndexedDocument:
    path: Path
    revision: str
    row_hash: str


def indexed_document_query(build_id: str, locator: str | None) -> str:
    return urlencode({"search_build": build_id, "locator": locator or ""})


def indexed_document(store: RunJobStore, run_id: str, build_id: str, locator: str | None) -> IndexedDocument:
    matched = _DOCUMENT_LOCATOR.fullmatch(locator or "")
    if matched is None or not _BUILD_ID.fullmatch(build_id):
        raise HTTPException(status_code=422, detail="색인 버전 또는 문서 위치가 올바르지 않습니다.")
    job, output_dir = completed_run(store, run_id)
    position = int(matched[1])
    try:
        index = output_dir / INDEX_FILE_NAME
        if index.is_symlink():
            raise HTTPException(status_code=403, detail="런의 원본 문서를 검증할 수 없습니다.")
        proof = expected_document_source(index, build_id, position)
        if proof is None:
            raise HTTPException(status_code=409, detail=_STALE_SOURCE)
        row_hash, revision = proof
        path = verified_candidate_path(get_output_path(store, run_id, "docs"), position, row_hash)
        if not path or not Path(path).is_absolute():
            raise HTTPException(status_code=409, detail=_STALE_SOURCE)
        resolved = Path(path).resolve(strict=True)
        if not any(resolved.is_relative_to(root) for root in allowed_source_roots(job.summary or {})):
            raise HTTPException(status_code=403, detail="런의 원본 문서를 검증할 수 없습니다.")
        if resolved.suffix.casefold() != Path(path).suffix.casefold():
            raise HTTPException(status_code=409, detail=_STALE_SOURCE)
        if candidate_file_revision(resolved) != revision:
            raise HTTPException(status_code=409, detail=_STALE_SOURCE)
    except HTTPException as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail=_STALE_SOURCE if exc.status_code in {404, 409} else "런의 원본 문서를 검증할 수 없습니다.",
        ) from exc
    except (OSError, RuntimeError, sqlite3.DatabaseError, JsonStreamError, UnicodeError) as exc:
        raise HTTPException(status_code=409, detail=_STALE_SOURCE) from exc
    return IndexedDocument(resolved, revision, row_hash)


def indexed_document_path(store: RunJobStore, run_id: str, build_id: str, locator: str | None) -> Path:
    return indexed_document(store, run_id, build_id, locator).path
