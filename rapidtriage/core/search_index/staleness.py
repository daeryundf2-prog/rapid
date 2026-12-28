"""Index metadata, staleness and skipped-field accounting."""

from __future__ import annotations

import json
import sqlite3
import time
from collections import Counter
from collections.abc import Callable, Mapping
from pathlib import Path

from ..run_summary_file import recorded_outputs, recorded_path_here
from .build_inputs import (
    LEGACY_OFFICE_BODY_SKIP,
    LEGACY_OFFICE_BODY_UNEXTRACTED_SKIP,
    OUTSIDE_ROOTS_DOC_SKIP,
    OUTSIDE_ROOTS_OUTPUT_SKIP,
    _requires_office_text_rebuild,
    _skipped_count,
    indexable_analyses,
    source_signature,
    summary_sha256,
)
from .row_values import ROWS_NOT_READ
from .schema import FLATTEN_VERSION, INDEX_VERSION, open_read_only

SKIPPED_FIELDS_MAX = 200


def skipped_fields_payload(fields: Mapping[str, Counter[str]]) -> dict[str, dict[str, int]]:
    """``{reason: {field: count}}`` (top ``SKIPPED_FIELDS_MAX`` fields per reason)."""
    return {reason: dict(counter.most_common(SKIPPED_FIELDS_MAX)) for reason, counter in sorted(fields.items())}


def merge_skipped_fields(previous: object, current: Mapping[str, Counter[str]]) -> dict[str, dict[str, int]]:
    merged: dict[str, Counter[str]] = {}
    if isinstance(previous, Mapping):
        for reason, fields in previous.items():
            if isinstance(fields, Mapping):
                merged[str(reason)] = Counter({str(name): int(count) for name, count in fields.items() if isinstance(count, int)})
    for reason, counter in current.items():
        merged.setdefault(reason, Counter()).update(counter)
    return skipped_fields_payload(merged)


def rows_not_read(meta: Mapping[str, object]) -> dict[str, int]:
    """``{output or analysis: rows}`` that were recorded but could not be read when the index was built."""
    summary = meta.get("summary") if isinstance(meta.get("summary"), Mapping) else {}
    fields = summary.get("skipped_fields") if isinstance(summary.get("skipped_fields"), Mapping) else {}
    names = fields.get(ROWS_NOT_READ)
    return {str(name): count for name, count in names.items() if isinstance(count, int)} if isinstance(names, Mapping) else {}


def drop_skipped_fields(total: Mapping[str, Mapping[str, int]], replaced: Mapping[str, Mapping[str, int]]) -> dict[str, dict[str, int]]:
    """``total`` without the counts of rows that were replaced."""
    remaining = {reason: Counter(fields) - Counter(replaced.get(reason) or {}) for reason, fields in total.items()}
    return skipped_fields_payload({reason: counter for reason, counter in remaining.items() if counter})


CUT_ROW_NAMES = 5


def truncated_names(connection: sqlite3.Connection) -> dict[str, list[str]]:
    """The first few rows cut at a cap, per domain, by the path or title a reader knows them by."""
    names: dict[str, list[str]] = {}
    for domain, name in connection.execute(
        "SELECT domain, COALESCE(NULLIF(path, ''), title) FROM search_doc WHERE truncated = 1 AND doc_id = group_id"
    ):
        listed = names.setdefault(str(domain), [])
        if name and len(listed) < CUT_ROW_NAMES and str(name) not in listed:
            listed.append(str(name))
    return names


def truncated_by_domain(connection: sqlite3.Connection) -> dict[str, int]:
    """Primary rows cut at a cap, per domain (the query warns when matched domains have some)."""
    return {
        str(domain): int(count)
        for domain, count in connection.execute(
            "SELECT domain, COUNT(*) FROM search_doc WHERE truncated = 1 AND doc_id = group_id GROUP BY domain ORDER BY domain"
        )
    }


# ---------------------------------------------------------------------------
# status / staleness
# ---------------------------------------------------------------------------


META_READ_ATTEMPTS = 3
META_RETRY_SECONDS = 0.2


def read_index_meta(index_path: Path, *, attempts: int = META_READ_ATTEMPTS) -> tuple[dict[str, object] | None, str | None]:
    """``(meta, None)``, ``(None, None)`` without an index, ``(None, reason)`` for an unreadable (corrupt) one.

    A short lock (an incremental commit, a swap in progress) is retried ``attempts`` times
    so readers never report "no index" for a moment.
    """
    reason: str | None = None
    for attempt in range(max(1, attempts)):
        if not index_path.is_file():
            if attempt == 0:
                return None, None
            reason = "색인 파일이 교체되는 중입니다"
        else:
            try:
                connection = open_read_only(index_path)
                try:
                    raw = {str(row[0]): str(row[1]) for row in connection.execute("SELECT key, value FROM search_meta")}
                finally:
                    connection.close()
            except sqlite3.OperationalError as exc:
                reason = _meta_error(exc)
            except sqlite3.DatabaseError as exc:
                return None, _meta_error(exc)
            else:
                if raw.get("build_id"):
                    return _decode_meta(raw), None
                reason = "색인 메타데이터가 없습니다(빌드가 끝나지 않은 파일)"
        if attempt + 1 < attempts:
            time.sleep(META_RETRY_SECONDS * (attempt + 1))
    return None, reason


def _meta_error(exc: sqlite3.Error) -> str:
    text = str(exc).lower()
    if "locked" in text or "busy" in text:
        return "색인이 잠겨 있습니다(다른 작업이 쓰는 중)"
    if "no such table" in text:
        return "검색 색인 파일이 아닙니다(search_meta 없음)"
    return f"색인 파일을 읽을 수 없습니다(손상): {exc}"


def index_meta(index_path: Path, *, attempts: int = META_READ_ATTEMPTS) -> dict[str, object] | None:
    """Decoded ``search_meta`` of an index, or ``None`` when there is none (or it is unreadable)."""
    meta, _reason = read_index_meta(index_path, attempts=attempts)
    return meta


def _decode_meta(raw: Mapping[str, str]) -> dict[str, object]:
    meta: dict[str, object] = {}
    for key, value in raw.items():
        if key in {"sources", "analyses_indexed", "summary"}:
            try:
                meta[key] = json.loads(value)
            except ValueError:
                meta[key] = None
        else:
            meta[key] = value
    return meta


def coverage_warnings(meta: Mapping[str, object], *, include_bodies: bool = True) -> list[str]:
    reasons: list[str] = []
    if unread := rows_not_read(meta):
        named = ", ".join(f"{name} {count:,}행 이상" for name, count in sorted(unread.items()))
        reasons.append(f"색인할 때 읽지 못한 결과 행이 있어 그 안에 검색어가 있는지 확인할 수 없습니다({named}). 결과 파일을 되돌린 뒤 색인을 다시 만드세요")
    if include_bodies and (missing := _skipped_count(meta, "doc-body-unavailable")):
        reasons.append(f"문서 {missing:,}개의 본문을 읽지 못했습니다. 원본을 다시 연결한 뒤 색인을 다시 만드세요")
    return reasons


def stale_reasons(meta: Mapping[str, object], summary: Mapping[str, object], output_dir: Path, load_state: Callable[[Path, str], Mapping[str, object] | None] | None = None) -> list[str]:
    """Korean reasons the index no longer matches the run outputs (empty: fresh)."""
    reasons: list[str] = []
    if meta.get("index_version") != INDEX_VERSION or meta.get("flatten_version") != FLATTEN_VERSION:
        reasons.append("예전 형식의 색인이라 긴 문서의 뒷부분 같은 일부 내용이 검색되지 않습니다. 색인을 다시 만드세요")
    if _requires_office_text_rebuild(meta, summary):
        reasons.append("Office 문서 검색 텍스트 형식이 바뀌었습니다. 색인을 다시 만드세요")
    missing_bodies = _skipped_count(meta, LEGACY_OFFICE_BODY_SKIP)
    if missing_bodies:
        reasons.append(
            f"원본을 찾지 못한 Office 문서 {missing_bodies:,}개는 이전 형식 본문(추적 삭제·공유 문자열 구분 없음)으로 색인했습니다. 원본을 다시 연결한 뒤 색인을 다시 만드세요"
        )
    unextracted_bodies = _skipped_count(meta, LEGACY_OFFICE_BODY_UNEXTRACTED_SKIP)
    if unextracted_bodies:
        reasons.append(
            f"원본에서 다시 추출하지 못한 Office 문서 {unextracted_bodies:,}개는 이전 형식 본문(추적 삭제·공유 문자열 구분 없음)으로 색인했습니다(원본이 손상되었거나 처리 작업 뒤에 바뀌었을 수 있음)"
        )
    outside_documents = _skipped_count(meta, OUTSIDE_ROOTS_DOC_SKIP)
    if outside_documents:
        reasons.append(
            f"허용된 증거 루트 밖에 있는 문서 {outside_documents:,}개는 원본을 열지 않아 본문을 새로 추출하지 않았습니다. 서버의 RAPIDTRIAGE_ANALYSIS_ROOTS 설정을 확인한 뒤 색인을 다시 만드세요"
        )
    outside_outputs = _skipped_count(meta, OUTSIDE_ROOTS_OUTPUT_SKIP)
    if outside_outputs:
        reasons.append(
            f"허용된 출력 루트 밖에 있는 처리 작업 출력 {outside_outputs:,}개는 색인하지 않았습니다. 서버의 RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS 설정을 확인한 뒤 색인을 다시 만드세요"
        )
    reasons.extend(coverage_warnings(meta))
    if meta.get("source_summary_sha256") not in (summary_sha256(summary), summary_sha256({"outputs": recorded_outputs(summary)})):
        reasons.append("처리 작업 출력 목록이 바뀌었습니다")
    sources = meta.get("sources") if isinstance(meta.get("sources"), Mapping) else {}
    changed = [name for name, signature in sources.items() if source_signature(Path(recorded_path_here(summary, name))) != signature]
    if changed:
        reasons.append(f"색인한 뒤 바뀐 출력 파일이 있습니다({len(changed)}개)")
    indexed = {
        str(item.get("analysis_id")): int(item.get("row_count") or 0)
        for item in (meta.get("analyses_indexed") or [])
        if isinstance(item, Mapping)
    }
    missing = [item for item in indexable_analyses(output_dir, load_state) if indexed.get(str(item["analysis_id"])) != int(item["row_count"])]
    if missing:
        reasons.append(f"색인에 없는 분석 결과가 있습니다({len(missing)}개)")
    return reasons
