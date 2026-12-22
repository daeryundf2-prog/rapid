"""Resume tokens of a truncated source search, bound to the file and keywords."""

from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Mapping, Sequence
from pathlib import Path

from fastapi import HTTPException

from ..helpers import optional_int_for_api
from ..search import source_search_keywords_digest, source_search_source_digest


def encode_source_search_resume_token(*, source_path: Path, keywords: Sequence[str], state: Mapping[str, object]) -> str:
    safe_state = {
        key: state[key]
        for key in ("table", "next_row_number", "reason", "scanned_row_count", "match_count", "rowid")
        if key in state
    }
    payload = {
        "profile_version": "source-search-sqlite-resume-v1",
        "source_path_sha256": source_search_source_digest(source_path),
        "keywords_sha256": source_search_keywords_digest(keywords),
        "state": safe_state,
    }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_source_search_resume_token(
    token: str,
    *,
    source_path: Path,
    keywords: Sequence[str],
) -> dict[str, object]:
    try:
        padded = token + ("=" * (-len(token) % 4))
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except (binascii.Error, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail="invalid sqlite_resume_token") from exc
    if not isinstance(payload, Mapping) or payload.get("profile_version") != "source-search-sqlite-resume-v1":
        raise HTTPException(status_code=400, detail="invalid sqlite_resume_token profile")
    if payload.get("source_path_sha256") != source_search_source_digest(source_path):
        raise HTTPException(status_code=400, detail="sqlite_resume_token does not match source file")
    if payload.get("keywords_sha256") != source_search_keywords_digest(keywords):
        raise HTTPException(status_code=400, detail="sqlite_resume_token does not match keywords")
    state = payload.get("state")
    if not isinstance(state, Mapping) or not state.get("table") or "next_row_number" not in state:
        raise HTTPException(status_code=400, detail="sqlite_resume_token is missing resume state")
    return {
        "table": str(state.get("table") or ""),
        "next_row_number": max(1, optional_int_for_api(state.get("next_row_number")) or 1),
        "reason": str(state.get("reason") or "resume-token"),
        "scanned_row_count": optional_int_for_api(state.get("scanned_row_count")) or 0,
        "match_count": optional_int_for_api(state.get("match_count")) or 0,
        "rowid": state.get("rowid", ""),
    }


def encode_source_search_file_resume_token(*, source_path: Path, keywords: Sequence[str], state: Mapping[str, object]) -> str:
    safe_state = {
        key: state[key]
        for key in ("next_offset", "reason", "scanned_bytes", "match_count", "last_match_offset")
        if key in state
    }
    payload = {
        "profile_version": "source-search-file-resume-v1",
        "source_path_sha256": source_search_source_digest(source_path),
        "keywords_sha256": source_search_keywords_digest(keywords),
        "state": safe_state,
    }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_source_search_file_resume_token(
    token: str,
    *,
    source_path: Path,
    keywords: Sequence[str],
) -> dict[str, object]:
    try:
        padded = token + ("=" * (-len(token) % 4))
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except (binascii.Error, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail="invalid file_resume_token") from exc
    if not isinstance(payload, Mapping) or payload.get("profile_version") != "source-search-file-resume-v1":
        raise HTTPException(status_code=400, detail="invalid file_resume_token profile")
    if payload.get("source_path_sha256") != source_search_source_digest(source_path):
        raise HTTPException(status_code=400, detail="file_resume_token does not match source file")
    if payload.get("keywords_sha256") != source_search_keywords_digest(keywords):
        raise HTTPException(status_code=400, detail="file_resume_token does not match keywords")
    state = payload.get("state")
    if not isinstance(state, Mapping) or "next_offset" not in state:
        raise HTTPException(status_code=400, detail="file_resume_token is missing resume state")
    return {
        "next_offset": max(0, optional_int_for_api(state.get("next_offset")) or 0),
        "reason": str(state.get("reason") or "resume-token"),
        "scanned_bytes": optional_int_for_api(state.get("scanned_bytes")) or 0,
        "match_count": optional_int_for_api(state.get("match_count")) or 0,
        "last_match_offset": optional_int_for_api(state.get("last_match_offset")),
    }
