"""Resume tokens of a truncated source search, signed by this server and bound to the file and keywords."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import secrets
from collections.abc import Mapping, Sequence
from pathlib import Path

from fastapi import HTTPException

from ..helpers import optional_int_for_api
from ..search import source_search_keywords_digest, source_search_source_digest

SQLITE_TOKEN_PROFILE = "source-search-sqlite-resume-v1"
FILE_TOKEN_PROFILE = "source-search-file-resume-v1"
# WHY: the token states which bytes of the evidence were already searched; an unsigned one let any caller name an
# offset past a hit and get "no more matches". The key lives as long as the server, like the search it continues.
_SIGNING_KEY = secrets.token_bytes(32)


def _signature(body: str) -> str:
    digest = hmac.new(_SIGNING_KEY, body.encode("ascii"), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def _encode_token(
    profile_version: str,
    state_keys: Sequence[str],
    *,
    source_path: Path,
    keywords: Sequence[str],
    state: Mapping[str, object],
) -> str:
    payload = {
        "profile_version": profile_version,
        "source_path_sha256": source_search_source_digest(source_path),
        "keywords_sha256": source_search_keywords_digest(keywords),
        "state": {key: state[key] for key in state_keys if key in state},
    }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8", "backslashreplace")
    body = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    return f"{body}.{_signature(body)}"


def _decode_token_state(
    token: str, name: str, profile_version: str, *, source_path: Path, keywords: Sequence[str]
) -> object:
    """The ``state`` of a token this server made for this file and these keywords; 400 naming the ``name`` parameter otherwise."""
    body, _, signature = token.partition(".")
    if not token.isascii() or not hmac.compare_digest(signature, _signature(body)):
        raise HTTPException(
            status_code=400,
            detail=f"이 서버가 만든 이어찾기 값({name})이 아니거나 그 뒤 서버를 다시 시작했습니다. 검색을 처음부터 다시 실행하세요.",
        )
    try:
        payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)).decode("utf-8"))
    except (binascii.Error, ValueError) as exc:
        raise HTTPException(status_code=400, detail=f"invalid {name}") from exc
    if not isinstance(payload, Mapping) or payload.get("profile_version") != profile_version:
        raise HTTPException(status_code=400, detail=f"invalid {name} profile")
    if payload.get("source_path_sha256") != source_search_source_digest(source_path):
        raise HTTPException(status_code=400, detail=f"{name} does not match source file")
    if payload.get("keywords_sha256") != source_search_keywords_digest(keywords):
        raise HTTPException(status_code=400, detail=f"{name} does not match keywords")
    return payload.get("state")


def encode_source_search_resume_token(*, source_path: Path, keywords: Sequence[str], state: Mapping[str, object]) -> str:
    return _encode_token(
        SQLITE_TOKEN_PROFILE,
        (
            "table", "next_row_number", "after_column", "pending_tables", "next_table",
            "reason", "scanned_row_count", "match_count", "rowid",
        ),
        source_path=source_path,
        keywords=keywords,
        state=state,
    )


def _table_state(state: Mapping[str, object]) -> dict[str, object]:
    return {
        "table": str(state["table"]),
        "next_row_number": max(1, optional_int_for_api(state.get("next_row_number")) or 1),
        "after_column": str(state.get("after_column") or ""),
    }


def decode_source_search_resume_token(
    token: str,
    *,
    source_path: Path,
    keywords: Sequence[str],
) -> dict[str, object]:
    state = _decode_token_state(
        token, "sqlite_resume_token", SQLITE_TOKEN_PROFILE, source_path=source_path, keywords=keywords
    )
    if not isinstance(state, Mapping) or not state.get("table") or "next_row_number" not in state:
        raise HTTPException(status_code=400, detail="sqlite_resume_token is missing resume state")
    pending = state.get("pending_tables")
    # WHY: a token without these keys names one SQLite table only; the search that issued it could drop rows of the
    # others and skip text columns, so continuing it would present an incomplete evidence search as a full one.
    if "next_table" not in state or not isinstance(pending, list):
        raise HTTPException(
            status_code=400,
            detail="이전 버전에서 만든 이어찾기 값(sqlite_resume_token)입니다. 그 검색은 일부 행을 빠뜨렸을 수 있으므로 이어 가지 않습니다. 검색을 처음부터 다시 실행하세요.",
        )
    return {
        **_table_state(state),
        "pending_tables": [_table_state(item) for item in pending if isinstance(item, Mapping) and item.get("table")],
        "next_table": str(state["next_table"]) if state["next_table"] else None,
        "reason": str(state.get("reason") or "resume-token"),
        "scanned_row_count": optional_int_for_api(state.get("scanned_row_count")) or 0,
        "match_count": optional_int_for_api(state.get("match_count")) or 0,
        "rowid": state.get("rowid", ""),
    }


def encode_source_search_file_resume_token(*, source_path: Path, keywords: Sequence[str], state: Mapping[str, object]) -> str:
    return _encode_token(
        FILE_TOKEN_PROFILE,
        ("next_offset", "reason", "scanned_bytes", "match_count", "last_match_offset", "keyword_next_offsets"),
        source_path=source_path,
        keywords=keywords,
        state=state,
    )


def decode_source_search_file_resume_token(
    token: str,
    *,
    source_path: Path,
    keywords: Sequence[str],
) -> dict[str, object]:
    state = _decode_token_state(token, "file_resume_token", FILE_TOKEN_PROFILE, source_path=source_path, keywords=keywords)
    if not isinstance(state, Mapping) or "next_offset" not in state:
        raise HTTPException(status_code=400, detail="file_resume_token is missing resume state")
    keyword_offsets = state.get("keyword_next_offsets")
    if isinstance(keyword_offsets, list) and len(keyword_offsets) > len(keywords):
        raise HTTPException(status_code=400, detail="file_resume_token names more keywords than the search")
    return {
        "next_offset": max(0, optional_int_for_api(state.get("next_offset")) or 0),
        "reason": str(state.get("reason") or "resume-token"),
        "scanned_bytes": optional_int_for_api(state.get("scanned_bytes")) or 0,
        "match_count": optional_int_for_api(state.get("match_count")) or 0,
        "last_match_offset": optional_int_for_api(state.get("last_match_offset")),
        "keyword_next_offsets": [max(0, optional_int_for_api(item) or 0) for item in keyword_offsets]
        if isinstance(keyword_offsets, list)
        else None,
    }
