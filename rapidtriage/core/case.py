from __future__ import annotations

import datetime as dt
import hashlib
import itertools
import json
import os
import re
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .artifact_profiles import read_payload_record, resolve_records_path
from .audit import try_lock_file, write_text_atomic
from .evidence_zone import field_time_zone
from .filetime import event_timestamp_utc_ticks
from .json_safe import json_default
from .schema_validation import SchemaValidationError, load_schema, validate

CASE_JSON_LOCK_TIMEOUT_SECONDS = 30.0
CASE_JSON_LOCK_POLL_SECONDS = 0.05


class CaseBookmarkError(ValueError):
    """Raised when case/bookmark input is invalid."""


class CaseJsonBusyError(CaseBookmarkError):
    """Another writer kept the case JSON for the whole wait; nothing was changed."""


PATH_KEYS = (
    "path",
    "original_path",
    "source_path",
    "evidence_path",
    "artifact_path",
    "target_path",
)
TIMESTAMP_KEYS = (
    "timestamp",
    "event_at",
    "observed_at",
    "occurred_at",
    "modified_at",
    "last_visited_at",
    "started_at",
    "ended_at",
    "visited_at",
    "created_at",
    "accessed_at",
)
HASH_KEYS = (
    "sha256",
    "sha1",
    "md5",
    "hash",
)
RECORD_STATE_KEYS = (
    "evtx_record_state",
    "record_state",
)
ARTIFACT_KEYS = (
    "artifact_key",
    "artifact_id",
    "artifact_type",
    "event_type",
    "value",
    "url",
    "source_url",
    "target_path",
    "tab_url",
    "status",
)
REVIEW_STATUSES = ("unreviewed", "relevant", "needs-review", "not-relevant", "excluded")

CASE_SOURCE_ROWS = {
    "files": "candidates",
    "docs": "results",
    "artifacts": "artifacts",
    "timeline": "events",
    "indicators": "indicators",
    "compare": "results",
}
# Row arrays a bookmark may also cite besides the primary one: the files
# inventory, the docs listing (every document, not only keyword hits) and the
# IOC scanner hits -- the rows the console grid and the case-DB review marks
# address (core/case_db/run_locator.py).
CASE_SOURCE_EXTRA_ROWS = {
    "files": ("inventory",),
    "docs": ("candidates",),
    "indicators": ("ioc_scanner_hits",),
}

CASE_SOURCE_SCHEMAS = {
    "files": "files.schema.json",
    "docs": "docs.schema.json",
    "artifacts": "artifacts.schema.json",
    "timeline": "timeline.schema.json",
    "indicators": "indicators.schema.json",
    "compare": "compare.schema.json",
}


def load_case_payload(path: Path) -> dict[str, object]:
    resolved = path.expanduser().resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"case JSON does not exist: {resolved}")
    try:
        payload = json.loads(resolved.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise CaseBookmarkError(f"case JSON is not valid JSON: {resolved}") from exc
    if not isinstance(payload, dict):
        raise CaseBookmarkError(f"case JSON must be a JSON object: {resolved}")
    if payload.get("command") != "case":
        raise CaseBookmarkError(f"case JSON must have command='case': {resolved}")
    bookmarks = payload.get("bookmarks")
    if not isinstance(bookmarks, list):
        raise CaseBookmarkError(f"case JSON must include a bookmarks array: {resolved}")
    return payload


@contextmanager
def case_json_lock(path: Path, *, timeout: float = CASE_JSON_LOCK_TIMEOUT_SECONDS) -> Iterator[None]:
    """Hold ``path`` for one load-change-save, across threads and processes (web server, CLI).

    Without it the later of two writers saves the payload it loaded before the other's save and
    drops that decision. The lock is an OS lock on ``.<name>.lock`` beside the case JSON, so a
    killed writer releases it.
    """
    resolved = path.expanduser().resolve()
    deadline = time.monotonic() + timeout
    while True:
        try:
            descriptor = try_lock_file(resolved.with_name(f".{resolved.name}.lock"), mode=0o666)
        except OSError as exc:
            raise CaseBookmarkError(f"케이스 JSON을 잠글 수 없어 저장하지 않았습니다: {resolved} ({exc})") from exc
        if descriptor is not None:
            break
        if time.monotonic() >= deadline:
            raise CaseJsonBusyError(
                f"다른 프로세스가 케이스 JSON을 저장하는 중이라 아무것도 바꾸지 않았습니다. 잠시 뒤 다시 저장하세요: {resolved}"
            )
        time.sleep(CASE_JSON_LOCK_POLL_SECONDS)
    try:
        yield
    finally:
        os.close(descriptor)


def save_case_payload(path: Path, payload: Mapping[str, object]) -> None:
    """Replace the case JSON whole: an interrupted save leaves the decisions of the last one."""
    resolved = path.expanduser().resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    write_text_atomic(resolved, json.dumps(dict(payload), ensure_ascii=False, indent=2, default=json_default) + "\n")


def create_or_update_case_payload(
    case_path: Path,
    *,
    case_id: str | None = None,
    title: str | None = None,
    source_path: Path | None = None,
    source_pointer: str | None = None,
    bookmark_id: str | None = None,
    tags: list[str] | None = None,
    remove_tags: list[str] | None = None,
    note: str | None = None,
    review_status: str | None = None,
    include_in_report: bool | None = None,
    actor: str | None = None,
    review_hash: Callable[[str], str | None] | None = None,
) -> dict[str, object]:
    resolved_case_path = case_path.expanduser().resolve()
    payload = (
        load_case_payload(resolved_case_path)
        if resolved_case_path.exists()
        else build_empty_case_payload(resolved_case_path, case_id=case_id, title=title)
    )

    if case_id:
        payload["case_id"] = case_id.strip()
    if title:
        payload["title"] = title.strip()

    if source_path is not None:
        if not source_pointer:
            raise CaseBookmarkError("case bookmark updates require --pointer when --source is provided")
        source_payload = load_source_payload(source_path)
        upsert_bookmark(
            payload,
            source_path=source_path.expanduser().resolve(),
            source_payload=source_payload,
            source_pointer=source_pointer,
            bookmark_id=bookmark_id,
            tags=tags or [],
            remove_tags=remove_tags or [],
            note=note,
            review_status=review_status,
            include_in_report=include_in_report,
            actor=actor,
            review_hash=review_hash,
        )
    elif source_pointer or bookmark_id or tags or remove_tags or note or review_status or include_in_report is not None:
        raise CaseBookmarkError("--source is required when using bookmark-specific options")

    payload["summary"] = build_case_summary(payload.get("bookmarks", []))
    payload["updated_at"] = now_iso()
    return payload


def build_empty_case_payload(case_path: Path, *, case_id: str | None, title: str | None) -> dict[str, object]:
    now = now_iso()
    normalized_case_id = (case_id or case_path.stem or "rapidtriage-case").strip()
    normalized_title = (title or normalized_case_id).strip()
    payload = {
        "command": "case",
        "generated_at": now,
        "updated_at": now,
        "case_id": normalized_case_id,
        "title": normalized_title,
        "summary": build_case_summary([]),
        "bookmarks": [],
    }
    return payload


def load_source_payload(path: Path) -> dict[str, object]:
    resolved = path.expanduser().resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"bookmark source JSON does not exist: {resolved}")
    try:
        payload = json.loads(resolved.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise CaseBookmarkError(f"bookmark source is not valid JSON: {resolved}") from exc
    if not isinstance(payload, dict):
        raise CaseBookmarkError(f"bookmark source must be a JSON object: {resolved}")
    command = str(payload.get("command") or "").strip()
    if command not in CASE_SOURCE_ROWS:
        supported = ", ".join(sorted(CASE_SOURCE_ROWS))
        raise CaseBookmarkError(f"unsupported bookmark source command {command!r}; expected one of: {supported}")
    schema_name = CASE_SOURCE_SCHEMAS[command]
    try:
        validate(payload, load_schema(schema_name))
    except SchemaValidationError as exc:
        raise CaseBookmarkError(schema_failure_message(command, resolved, str(exc))) from exc
    if payload.get("records_path"):
        try:
            payload["records_path"] = str(resolve_records_path(payload, resolved))
        except PermissionError as exc:
            raise CaseBookmarkError(str(exc)) from exc
    return payload


SCHEMA_REASON_LABELS = (
    ("unexpected property", "스키마에 정의되지 않은 필드"),
    ("missing required property", "필수 필드 없음"),
    ("expected type", "값 형식이 다름"),
    ("expected const", "허용되지 않는 값"),
    ("expected one of", "허용되지 않는 값"),
    ("expected at least", "항목 수 부족"),
    ("invalid date-time string", "날짜·시각 형식 오류"),
)


def schema_failure_message(command: str, path: Path, detail: str) -> str:
    """Korean refusal of a bookmark source that fails its output schema: where
    (JSON path, and the row of the row array when the failure is inside one) and why."""
    location, _, reason = detail.partition(": ")
    label = next((korean for english, korean in SCHEMA_REASON_LABELS if reason.startswith(english)), "스키마 위반")
    rows = (CASE_SOURCE_ROWS.get(command), *CASE_SOURCE_EXTRA_ROWS.get(command, ()))
    row = re.match(r"^\$\.(\w+)\[(\d+)\]", location)
    where = f"{row.group(1)} 행 {row.group(2)}번 ({location})" if row and row.group(1) in rows else location
    return (
        f"북마크 원본 {command} JSON이 출력 스키마 검증에 실패해 저장하지 않았습니다. "
        f"위치: {where}, 이유: {label} — {reason} (파일 {path})"
    )


def indicator_source_path(source: Mapping[str, object]) -> str | None:
    return find_first_string(source, ("path", "source_path"))


def incomplete_indicator_sources(row: Mapping[str, object], payload: Mapping[str, object]) -> bool:
    if "sources_truncated" in row:
        return bool(row["sources_truncated"])
    summary = payload.get("summary")
    sources = row.get("sources")
    count = row.get("count")
    return bool(
        isinstance(summary, Mapping) and summary.get("sources_truncated_indicator_count")
        and isinstance(sources, list) and isinstance(count, int) and count > len(sources)
        and len(sources) == summary.get("max_sources_per_indicator")
    )


def upsert_bookmark(
    payload: dict[str, object],
    *,
    source_path: Path,
    source_payload: Mapping[str, object],
    source_pointer: str,
    bookmark_id: str | None,
    tags: list[str],
    remove_tags: list[str],
    note: str | None,
    review_status: str | None,
    include_in_report: bool | None,
    actor: str | None = None,
    review_hash: Callable[[str], str | None] | None = None,
) -> None:
    """Add the row's bookmark or update it, appending to its ``review_history``.

    ``actor`` (the server's actor for web writes) is recorded as the bookmark's ``created_by``
    / ``updated_by`` and on each history entry; ``None`` (CLI) records no name.
    """
    # WHY: evidence: the case DB package imports the collectors, which import this module, so this import is function-local.
    from .bookmark_state import bookmark_waits

    source_command = str(source_payload.get("command") or "").strip()
    item = resolve_case_source_row(source_payload, source_command=source_command, source_pointer=source_pointer)

    bookmarks = payload.setdefault("bookmarks", [])
    if not isinstance(bookmarks, list):
        raise CaseBookmarkError("case payload bookmarks must be a list")

    source_command = str(source_payload.get("command") or "unknown")
    now = now_iso()
    extracted_path = find_first_string(item, PATH_KEYS)
    if source_command == "indicators" and isinstance(item.get("sources"), list):
        paths = {indicator_source_path(source) for source in item["sources"] if isinstance(source, Mapping)}
        if len(paths) == 1 and not incomplete_indicator_sources(item, source_payload):
            extracted_path = paths.pop()
    source_hash = find_first_string(item, HASH_KEYS)
    source_timestamp = find_first_string(item, TIMESTAMP_KEYS)
    artifact_key = find_artifact_key(item)
    summary = build_bookmark_summary(item, extracted_path, source_pointer)
    # Two rows that share path, instant and type (two logons of one EVTX in the
    # same 100 ns) differ in content: the row digest keeps their bookmarks apart.
    row_sha256 = source_row_sha256(item)
    stable_key = build_stable_bookmark_key(
        source_command=source_command,
        source_file=str(source_path),
        source_path=extracted_path,
        source_hash=source_hash,
        source_timestamp=source_timestamp,
        artifact_key=artifact_key,
        summary=summary,
        row_sha256=row_sha256,
    )
    snapshot = build_bookmark_snapshot(
        source_path=extracted_path,
        source_hash=source_hash,
        source_timestamp=source_row_time(item),
        artifact_key=artifact_key,
        summary=summary,
        record_state=find_first_string(item, RECORD_STATE_KEYS),
        time_zone=source_row_zone(item),
    )
    # WHY: evidence: a bookmark of earlier results keeps its verdict and note for itself; the present row gets a new one.
    waiting = [item for item in bookmarks if isinstance(item, dict) and bookmark_waits(item)]
    existing = find_existing_bookmark(
        [item for item in bookmarks if item not in waiting],
        stable_key=stable_key,
        source_path=source_path,
        source_pointer=source_pointer,
        snapshot=snapshot,
    )
    _free_bookmark_id(bookmarks, waiting, (bookmark_id or "").strip() or stable_key)
    existing, bookmark_id, reassigned = _bookmark_target(
        bookmarks,
        existing,
        requested_id=(bookmark_id or "").strip(),
        stable_key=stable_key,
        review_status=review_status,
    )
    # WHY: evidence: the digest is that of the first review; a later change of note or tag must not take over the digest of a changed file.
    if source_command in ("docs", "files") and extracted_path:
        previous = existing.get("snapshot") if existing and not reassigned else None
        hashes = item.get("hashes")
        if isinstance(previous, Mapping) and previous.get("hash"):
            snapshot["hash"] = previous["hash"]
        elif isinstance(hashes, Mapping) and hashes.get("sha256"):
            snapshot["hash"] = hashes["sha256"]
        elif not source_hash and review_hash and (existing is None or reassigned):
            snapshot["hash"] = review_hash(extracted_path)
    merged_tags = normalize_tags(tags)
    reference = build_bookmark_reference(
        source_command=source_command,
        source_file=str(source_path),
        source_pointer=source_pointer,
        source_root=str(source_payload.get("root")) if source_payload.get("root") else None,
        stable_key=stable_key,
        row_sha256=row_sha256,
    )

    if existing is None:
        bookmarks.append(
            _new_bookmark(
                bookmark_id=bookmark_id,
                now=now,
                summary=summary,
                reference=reference,
                snapshot=snapshot,
                tags=merged_tags,
                note=note or "",
                review_status=normalize_review_status(review_status),
                include_in_report=include_in_report,
                actor=actor,
            )
        )
        return
    _update_bookmark(
        existing,
        bookmark_id=bookmark_id,
        now=now,
        summary=summary,
        reference=reference,
        snapshot=snapshot,
        tags=merged_tags,
        remove_tags=remove_tags,
        note=note,
        review_status=review_status,
        include_in_report=include_in_report,
        reassigned=reassigned,
        actor=actor,
    )


def _free_bookmark_id(bookmarks: list[object], waiting: list[dict[str, object]], bookmark_id: str) -> None:
    """Give a waiting bookmark with this ID another one, so that it stays beside the new bookmark."""
    used = {str(item.get("bookmark_id") or "") for item in bookmarks if isinstance(item, dict)}
    for item in waiting:
        if item.get("bookmark_id") == bookmark_id:
            item["bookmark_id"] = next(name for count in itertools.count(2) if (name := f"{bookmark_id}-{count}") not in used)


def _bookmark_target(
    bookmarks: list[object],
    existing: dict[str, object] | None,
    *,
    requested_id: str,
    stable_key: str,
    review_status: str | None,
) -> tuple[dict[str, object] | None, str, bool]:
    """``(bookmark to update or None, its ID, reassigned)``; an ID another row holds is refused or reassigned."""
    # WHY: a fresh verdict can reassign a named bookmark. A tag edit must never move a
    # decision to another row, and two bookmarked rows cannot share the same ID.
    prior_id = str(existing.get("bookmark_id") or "").strip() if existing is not None else ""
    bookmark_id = requested_id or prior_id or stable_key
    reassigned = False
    for other in bookmarks:
        if not isinstance(other, dict) or other is existing or other.get("bookmark_id") != bookmark_id:
            continue
        if existing is not None or not requested_id or review_status is None:
            raise CaseBookmarkError("이 북마크 ID는 다른 행에 사용 중입니다. 다른 ID를 지정하세요.")
        existing = other
        reassigned = True
    return existing, bookmark_id, reassigned


def _new_bookmark(
    *,
    bookmark_id: str,
    now: str,
    summary: str,
    reference: dict[str, object],
    snapshot: dict[str, object],
    tags: list[str],
    note: str,
    review_status: str,
    include_in_report: bool | None,
    actor: str | None,
) -> dict[str, object]:
    return {
        "bookmark_id": bookmark_id,
        "created_at": now,
        "updated_at": now,
        **({"created_by": actor, "updated_by": actor} if actor else {}),
        "summary": summary,
        "tags": tags,
        "note": note,
        "review": build_review_state(
            status=review_status,
            include_in_report=bool(include_in_report),
            reviewed_at=now if review_status != "unreviewed" else None,
        ),
        "review_history": [
            build_review_history_entry(
                action="created",
                at=now,
                status=review_status,
                include_in_report=bool(include_in_report),
                tags=tags,
                note=note,
                changed_fields=["bookmark", "review", "tags", "note"] + (["review.include_in_report"] if include_in_report is False else []),
                actor=actor,
            )
        ],
        "reference": reference,
        "snapshot": snapshot,
    }


def _update_bookmark(
    existing: dict[str, object],
    *,
    bookmark_id: str,
    now: str,
    summary: str,
    reference: dict[str, object],
    snapshot: dict[str, object],
    tags: list[str],
    remove_tags: list[str],
    note: str | None,
    review_status: str | None,
    include_in_report: bool | None,
    reassigned: bool,
    actor: str | None,
) -> None:
    """Rewrite ``existing`` in place; a reassigned bookmark drops the other row's tags, note and review."""
    prior_tags = normalize_tags(existing.get("tags", []))
    created_at_value = existing.get("created_at")
    created_at = str(created_at_value) if isinstance(created_at_value, str) and created_at_value else now
    created_by = existing.get("created_by")
    updated_by = existing.get("updated_by")
    prior_note = str(existing.get("note") or "")
    prior_history = existing.get("review_history")
    review_history = [item for item in prior_history if isinstance(item, dict)] if isinstance(prior_history, list) else []
    prior_review = existing.get("review")
    prior_review_mapping = prior_review if isinstance(prior_review, Mapping) else {}
    review = merge_review_state(
        {} if reassigned else prior_review_mapping,
        review_status=review_status,
        include_in_report=include_in_report,
        reviewed_at=now,
    )
    removed = set(normalize_tags(remove_tags))
    next_tags = tags if reassigned else normalize_tags([*prior_tags, *tags])
    if removed:
        next_tags = [tag for tag in next_tags if tag not in removed]
    next_note = note if note is not None else ("" if reassigned else prior_note)
    changed_fields = changed_review_fields(
        prior_tags=prior_tags,
        next_tags=next_tags,
        prior_note=prior_note,
        next_note=next_note,
        prior_review=prior_review_mapping,
        next_review=review,
    )
    if reassigned:
        changed_fields.append("reference")
    if changed_fields:
        updated_by = actor
        review_history.append(
            build_review_history_entry(
                action="updated",
                at=now,
                status=str(review["status"]),
                include_in_report=bool(review["include_in_report"]),
                tags=next_tags,
                note=next_note,
                changed_fields=changed_fields,
                actor=actor,
            )
        )
        if removed:
            review_history[-1]["removed_tags"] = sorted(removed)
    existing.clear()
    existing["bookmark_id"] = bookmark_id
    existing["created_at"] = created_at
    existing["updated_at"] = now
    if isinstance(created_by, str) and created_by:
        existing["created_by"] = created_by
    if isinstance(updated_by, str) and updated_by:
        existing["updated_by"] = updated_by
    existing["summary"] = summary
    existing["reference"] = reference
    existing["snapshot"] = snapshot
    existing["review"] = review
    existing["review_history"] = review_history
    existing["tags"] = next_tags
    existing["note"] = next_note


def find_existing_bookmark(
    bookmarks: list[object],
    *,
    stable_key: str,
    source_path: Path,
    source_pointer: str,
    snapshot: Mapping[str, object],
) -> dict[str, object] | None:
    """The bookmark of this row: same stable key (row content
    included), or a bookmark saved before row digests existed that points at the
    same output row and recorded the same snapshot. A different row at the same
    pointer or instant never matches."""
    normalized_source_path = str(source_path)
    for item in bookmarks:
        if not isinstance(item, dict):
            continue
        reference = item.get("reference")
        if not isinstance(reference, Mapping):
            continue
        if reference.get("stable_key") == stable_key:
            return item
        if (
            not reference.get("row_sha256")
            and reference.get("file") == normalized_source_path
            and reference.get("pointer") == source_pointer
            # WHY: format: snapshots saved before record_state and time_zone existed lack those keys.
            and _without_record_state(item.get("snapshot")) == _without_record_state(snapshot)
        ):
            return item
    return None


def _without_record_state(snapshot: object) -> object:
    if not isinstance(snapshot, Mapping):
        return snapshot
    return {key: value for key, value in snapshot.items() if key not in ("record_state", "time_zone")}


def resolve_case_source_row(
    payload: Mapping[str, object],
    *,
    source_command: str,
    source_pointer: str,
) -> dict[str, object]:
    collection_name = CASE_SOURCE_ROWS.get(source_command)
    if collection_name is None:
        supported = ", ".join(sorted(CASE_SOURCE_ROWS))
        raise CaseBookmarkError(f"unsupported bookmark source command {source_command!r}; expected one of: {supported}")

    tokens = split_json_pointer(source_pointer)
    allowed = (collection_name, *CASE_SOURCE_EXTRA_ROWS.get(source_command, ()))
    if len(tokens) < 2 or tokens[0] not in allowed:
        roots = " or ".join(f"'/{name}/<index>'" for name in allowed)
        raise CaseBookmarkError(f"{source_command} bookmarks require a row pointer rooted at {roots}")
    collection_name = tokens[0]

    collection = payload.get(collection_name)
    if not isinstance(collection, list):
        raise CaseBookmarkError(f"{source_command} source JSON must include a {collection_name} array")

    index = _list_index(tokens[1])
    if source_command == "artifacts" and payload.get("records_path"):
        # JSONL-backed run output: the inline array is only a preview.
        record = read_payload_record(payload, index)
        collection = [record] if record is not None else []
        index = 0
    try:
        item = collection[index]
    except IndexError as exc:
        raise CaseBookmarkError(f"bookmark pointer index out of range: {index}") from exc

    if not isinstance(item, dict):
        raise CaseBookmarkError("bookmark pointer must resolve to a JSON object row")

    if len(tokens) == 2:
        return item

    if source_command != "artifacts":
        raise CaseBookmarkError(
            f"{source_command} bookmarks require a row pointer in the form '/{collection_name}/<index>'"
        )

    nested_item = resolve_pointer_tokens(item, tokens[2:])
    if not isinstance(nested_item, dict):
        raise CaseBookmarkError("artifact bookmark pointer must resolve to a JSON object row")
    return nested_item


def split_json_pointer(pointer: str) -> list[str]:
    if pointer == "":
        return []
    if not pointer.startswith("/"):
        raise CaseBookmarkError("bookmark pointer must start with '/'")
    return [raw_token.replace("~1", "/").replace("~0", "~") for raw_token in pointer[1:].split("/")]


def _list_index(token: str) -> int:
    """An array index as RFC 6901 writes it: ASCII digits without a leading zero."""
    if not re.fullmatch(r"0|[1-9][0-9]*", token):
        raise CaseBookmarkError(f"bookmark pointer segment is not a list index: {token!r}")
    return int(token)


def resolve_json_pointer(payload: Mapping[str, object], pointer: str) -> Any:
    return resolve_pointer_tokens(payload, split_json_pointer(pointer))


def resolve_pointer_tokens(payload: object, tokens: list[str]) -> Any:

    current: Any = payload
    for token in tokens:
        if isinstance(current, list):
            index = _list_index(token)
            try:
                current = current[index]
            except IndexError as exc:
                raise CaseBookmarkError(f"bookmark pointer index out of range: {index}") from exc
            continue
        if isinstance(current, dict):
            if token not in current:
                raise CaseBookmarkError(f"bookmark pointer key not found: {token!r}")
            current = current[token]
            continue
        raise CaseBookmarkError(f"bookmark pointer cannot descend through {type(current).__name__}")
    return current


def build_case_summary(bookmarks: object) -> dict[str, object]:
    rows = [item for item in bookmarks if isinstance(item, dict)]
    tag_counts: dict[str, int] = {}
    review_status_counts: dict[str, int] = {status: 0 for status in REVIEW_STATUSES}
    source_command_counts: dict[str, int] = {}
    tagged_bookmark_count = 0
    report_item_count = 0
    review_revision_count = 0
    for bookmark in rows:
        reference = bookmark.get("reference")
        source_command = (
            str(reference.get("command") or "unknown")
            if isinstance(reference, dict)
            else str(bookmark.get("source_command") or "unknown")
        )
        source_command_counts[source_command] = source_command_counts.get(source_command, 0) + 1
        raw_tags = bookmark.get("tags")
        tags = normalize_tags(raw_tags if isinstance(raw_tags, list) else [])
        if tags:
            tagged_bookmark_count += 1
        for tag in tags:
            tag_counts[tag] = tag_counts.get(tag, 0) + 1
        review = bookmark.get("review")
        review_status = "unreviewed"
        if isinstance(review, Mapping):
            review_status = normalize_review_status(review.get("status"))
            if bool(review.get("include_in_report")):
                report_item_count += 1
        review_status_counts[review_status] = review_status_counts.get(review_status, 0) + 1
        history = bookmark.get("review_history")
        if isinstance(history, list):
            review_revision_count += len([item for item in history if isinstance(item, Mapping)])
    return {
        "bookmark_count": len(rows),
        "tagged_bookmark_count": tagged_bookmark_count,
        "report_item_count": report_item_count,
        "review_revision_count": review_revision_count,
        "tag_counts": dict(sorted(tag_counts.items())),
        "review_status_counts": dict(sorted(review_status_counts.items())),
        "source_command_counts": dict(sorted(source_command_counts.items())),
    }


def normalize_review_status(value: object) -> str:
    status = str(value or "unreviewed").strip().lower()
    if status not in REVIEW_STATUSES:
        raise CaseBookmarkError(
            f"unsupported review status {status!r}; expected one of: {', '.join(REVIEW_STATUSES)}"
        )
    return status


def build_review_state(*, status: str, include_in_report: bool, reviewed_at: str | None) -> dict[str, object]:
    return {
        "status": status,
        "include_in_report": bool(include_in_report),
        "reviewed_at": reviewed_at,
    }


def build_review_history_entry(
    *,
    action: str,
    at: str,
    status: str,
    include_in_report: bool,
    tags: list[str],
    note: str,
    changed_fields: list[str],
    actor: str | None = None,
) -> dict[str, object]:
    entry: dict[str, object] = {
        "action": action,
        "at": at,
        "status": status,
        "include_in_report": bool(include_in_report),
        "tags": list(tags),
        "note": note,
        "changed_fields": changed_fields,
    }
    if actor:
        entry["actor"] = actor
    return entry


def changed_review_fields(
    *,
    prior_tags: list[str],
    next_tags: list[str],
    prior_note: str,
    next_note: str,
    prior_review: Mapping[str, object],
    next_review: Mapping[str, object],
) -> list[str]:
    changed: list[str] = []
    if normalize_review_status(prior_review.get("status")) != normalize_review_status(next_review.get("status")):
        changed.append("review.status")
    if bool(prior_review.get("include_in_report")) != bool(next_review.get("include_in_report")):
        changed.append("review.include_in_report")
    if prior_tags != next_tags:
        changed.append("tags")
    if prior_note != next_note:
        changed.append("note")
    return changed


def merge_review_state(
    prior: Mapping[str, object],
    *,
    review_status: str | None,
    include_in_report: bool | None,
    reviewed_at: str,
) -> dict[str, object]:
    prior_status = normalize_review_status(prior.get("status"))
    next_status = normalize_review_status(review_status) if review_status is not None else prior_status
    prior_reviewed_at = prior.get("reviewed_at")
    next_reviewed_at = (
        reviewed_at
        if review_status is not None and next_status != "unreviewed"
        else str(prior_reviewed_at) if isinstance(prior_reviewed_at, str) and prior_reviewed_at else None
    )
    return build_review_state(
        status=next_status,
        include_in_report=bool(prior.get("include_in_report")) if include_in_report is None else include_in_report,
        reviewed_at=next_reviewed_at,
    )


def normalize_tags(tags: object) -> list[str]:
    normalized: list[str] = []
    seen: set[str] = set()
    for item in tags if isinstance(tags, list) else []:
        text = str(item).strip()
        if not text or text in seen:
            continue
        seen.add(text)
        normalized.append(text)
    return normalized


def build_bookmark_reference(
    *,
    source_command: str,
    source_file: str,
    source_pointer: str,
    source_root: str | None,
    stable_key: str,
    row_sha256: str | None = None,
) -> dict[str, str | None]:
    # WHY: evidence: the case DB package imports the collectors, which import this module, so this import is function-local.
    from .case_db.output_contents import output_mark

    reference: dict[str, str | None] = {
        "command": source_command,
        "file": source_file,
        "pointer": source_pointer,
        "root": source_root,
        "stable_key": stable_key,
    }
    if row_sha256:
        # Content digest of the bookmarked row: the reviewed row can be verified later.
        reference["row_sha256"] = row_sha256
        # WHY: provenance: names the run result the row was read from, whatever later results stand at the same path.
        reference["output_content"] = output_mark(source_file)
    return reference


def build_bookmark_snapshot(
    *,
    source_path: str | None,
    source_hash: str | None,
    source_timestamp: str | None,
    artifact_key: str | None,
    summary: str,
    record_state: str | None = None,
    time_zone: str | None = None,
) -> dict[str, str | None]:
    snapshot = {
        "path": source_path,
        "hash": source_hash,
        "timestamp": source_timestamp,
        "artifact_key": artifact_key,
        "summary": summary,
    }
    if record_state:
        # Live record vs recovered candidate (EVTX slack, ...): the report states it beside the time.
        snapshot["record_state"] = record_state
    if time_zone:
        snapshot["time_zone"] = time_zone
    return snapshot


def find_first_string(item: object, keys: tuple[str, ...]) -> str | None:
    if isinstance(item, dict):
        for key in keys:
            value = item.get(key)
            if isinstance(value, str) and value:
                return value
        nested_details = item.get("details")
        if isinstance(nested_details, dict):
            for key in keys:
                value = nested_details.get(key)
                if isinstance(value, str) and value:
                    return value
    return None


def source_row_time(item: Mapping[str, object]) -> str | None:
    """The row's evidence time, as :data:`TIMESTAMP_KEYS` orders them.

    A file row's ``modified_at`` is the host's extraction time when its origin is
    ``acquisition-copy`` (core/files/candidates.py); the original's own time is ``fs_modified_at``.
    """
    details = item.get("details")
    if isinstance(details, Mapping) and details.get("time_precision") == "date":
        return str(item.get("timestamp") or "")[:10] or None
    original = item.get("fs_modified_at")
    if isinstance(original, str) and original:
        return find_first_string({**item, "modified_at": original}, TIMESTAMP_KEYS)
    if item.get("modified_at_origin") == "acquisition-copy":
        return find_first_string({**item, "modified_at": None}, TIMESTAMP_KEYS)
    return find_first_string(item, TIMESTAMP_KEYS)


def source_row_zone(item: Mapping[str, object]) -> str | None:
    """What the row says about the zone of :func:`source_row_time`; ``None`` for text with an offset or without a statement."""
    time = source_row_time(item)
    if time is None or event_timestamp_utc_ticks(time)[1] != "iso-no-offset-assumed-utc":
        return None
    if time == item.get("fs_modified_at"):
        return str(item.get("fs_timezone") or "UTC")
    details = item.get("details") if isinstance(item.get("details"), Mapping) else {}
    if not any(item.get(key) == time for key in TIMESTAMP_KEYS):
        key = next((key for key in TIMESTAMP_KEYS if details.get(key) == time), "")
        return field_time_zone(str(item.get("artifact_type") or ""), details, key)
    zone = item.get("timezone")
    return zone if isinstance(zone, str) and zone else None


def find_artifact_key(item: object) -> str | None:
    return find_first_string(item, ARTIFACT_KEYS)


def build_stable_bookmark_key(
    *,
    source_command: str,
    source_file: str,
    source_path: str | None,
    source_hash: str | None,
    source_timestamp: str | None,
    artifact_key: str | None,
    summary: str,
    row_sha256: str | None = None,
) -> str:
    identity: dict[str, str | None] = {
        "source_command": source_command,
        "source_file": source_file,
        "path": source_path,
        "hash": source_hash,
        "timestamp": source_timestamp,
        "artifact_key": artifact_key,
    }
    if not any(identity[key] for key in ("path", "hash", "timestamp", "artifact_key")):
        identity["summary"] = summary
    if row_sha256:
        identity["row_sha256"] = row_sha256
    serialized = json.dumps(identity, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(serialized.encode("utf-8", "backslashreplace")).hexdigest()[:16]
    return f"bookmark-{digest}"


def source_row_sha256(item: object) -> str:
    """SHA-256 of the bookmarked row's canonical JSON (sorted keys, compact): the
    row's own content, so rows equal in path, instant and type stay distinct."""
    serialized = json.dumps(item, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(serialized.encode("utf-8", "backslashreplace")).hexdigest()


def build_bookmark_summary(item: Mapping[str, object], source_path: str | None, source_pointer: str) -> str:
    summary = item.get("summary")
    if isinstance(summary, str) and summary:
        return summary
    preview = item.get("preview")
    if isinstance(preview, str) and preview:
        return preview
    name = item.get("name")
    if isinstance(name, str) and name:
        return name
    indicator_value = item.get("value")
    if isinstance(indicator_value, str) and indicator_value:
        indicator_type = item.get("type")
        return f"{indicator_type}: {indicator_value}" if isinstance(indicator_type, str) and indicator_type else indicator_value
    if source_path:
        return Path(source_path).name or source_path
    return f"Bookmark from {source_pointer}"


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()
