from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .artifact_profiles import iter_payload_records
from .atomic_files import atomic_write_bytes
from .case_json_store import (
    case_json_path,
    dump_case_json,
    read_committed_case_json,
    refuse_linked_case_json,
)
from .schema_validation import SchemaValidationError, load_schema, validate
from .submission import bookmark_in_report, relevant_left_out


class CaseBookmarkError(ValueError):
    """Raised when case/bookmark input is invalid."""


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
    resolved = case_json_path(path)
    # WHY: a bulk report write that died between saving this file and committing the case DB left a
    # pending record; the read answers what the SQLite DB committed, without waiting for a writer's lock.
    text = read_committed_case_json(resolved)
    if text is None:
        raise FileNotFoundError(f"case JSON does not exist: {resolved}")
    try:
        payload = json.loads(text)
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


def save_case_payload(path: Path, payload: Mapping[str, object]) -> None:
    """Replace the case JSON atomically and durably; a crash mid-save leaves the previous file whole.

    A case JSON that is a symbolic link is refused (``CaseJsonLinkError``), never written through.
    """
    target = case_json_path(path)
    refuse_linked_case_json(target)
    atomic_write_bytes(target, dump_case_json(payload).encode("utf-8"))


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
) -> None:
    """Add the row's bookmark or update it, appending to its ``review_history``.

    ``actor`` (the server's actor for web writes) is recorded as the bookmark's ``created_by``
    / ``updated_by`` and on each history entry; ``None`` (CLI) records no name.
    """
    source_command = str(source_payload.get("command") or "").strip()
    item = resolve_case_source_row(source_payload, source_command=source_command, source_pointer=source_pointer)

    bookmarks = payload.setdefault("bookmarks", [])
    if not isinstance(bookmarks, list):
        raise CaseBookmarkError("case payload bookmarks must be a list")

    source_command = str(source_payload.get("command") or "unknown")
    now = now_iso()
    extracted_path = find_first_string(item, PATH_KEYS)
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
        source_timestamp=source_timestamp,
        artifact_key=artifact_key,
        summary=summary,
        record_state=find_first_string(item, RECORD_STATE_KEYS),
    )
    existing = find_existing_bookmark(
        bookmarks,
        stable_key=stable_key,
        source_path=source_path,
        source_pointer=source_pointer,
        snapshot=snapshot,
    )
    # WHY: a fresh verdict can reassign a named bookmark. A tag edit must never move a
    # decision to another row, and two bookmarked rows cannot share the same ID.
    prior_id = str(existing.get("bookmark_id") or "").strip() if existing is not None else ""
    requested_id = (bookmark_id or "").strip()
    bookmark_id = requested_id or prior_id or stable_key
    reassigned = False
    for other in bookmarks:
        if not isinstance(other, dict) or other is existing or other.get("bookmark_id") != bookmark_id:
            continue
        if existing is not None or not requested_id or review_status is None:
            raise CaseBookmarkError("이 북마크 ID는 다른 행에 사용 중입니다. 다른 ID를 지정하세요.")
        existing = other
        reassigned = True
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
        normalized_review_status = normalize_review_status(review_status)
        record = {
            "bookmark_id": bookmark_id,
            "created_at": now,
            "updated_at": now,
            **({"created_by": actor, "updated_by": actor} if actor else {}),
            "summary": summary,
            "tags": merged_tags,
            "note": note or "",
            "review": build_review_state(
                status=normalized_review_status,
                include_in_report=include_in_report if include_in_report is not None else False,
                reviewed_at=now if normalized_review_status != "unreviewed" else None,
            ),
            "review_history": [
                build_review_history_entry(
                    action="created",
                    at=now,
                    status=normalized_review_status,
                    include_in_report=include_in_report if include_in_report is not None else False,
                    tags=merged_tags,
                    note=note or "",
                    changed_fields=["bookmark", "review", "tags", "note"],
                    actor=actor,
                )
            ],
            "reference": reference,
            "snapshot": snapshot,
        }
        bookmarks.append(record)
        return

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
    next_tags = merged_tags if reassigned else normalize_tags([*prior_tags, *merged_tags])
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


def relevant_bookmark_left_out(bookmark: Mapping[str, object]) -> bool:
    """A bookmark whose verdict is 관련 있음 but that is not in the report (the 보고 checklist row)."""
    review = bookmark.get("review")
    status = review.get("status") if isinstance(review, Mapping) else None
    return relevant_left_out(status, bookmark_in_report(bookmark))


def _set_bookmark_in_report(
    bookmark: dict[str, object], *, include: bool, at: str, actor: str | None, bulk_action: dict[str, str]
) -> None:
    """Only ``review.include_in_report`` changes (verdict, tags and note stay), with one history entry."""
    prior = bookmark.get("review")
    review = merge_review_state(
        prior if isinstance(prior, Mapping) else {}, review_status=None, include_in_report=include, reviewed_at=at
    )
    history = bookmark.get("review_history")
    entry = build_review_history_entry(
        action="updated",
        at=at,
        status=str(review["status"]),
        include_in_report=include,
        tags=normalize_tags(bookmark.get("tags", [])),
        note=str(bookmark.get("note") or ""),
        changed_fields=["review.include_in_report"],
        actor=actor,
    )
    entry.update(bulk_action)
    bookmark["review_history"] = [
        *(item for item in (history if isinstance(history, list) else []) if isinstance(item, dict)),
        entry,
    ]
    bookmark["review"] = review
    bookmark["updated_at"] = at
    if actor:
        bookmark["updated_by"] = actor


def _bookmark_dicts(payload: Mapping[str, object]) -> list[dict[str, object]]:
    bookmarks = payload.get("bookmarks")
    return [item for item in bookmarks if isinstance(item, dict)] if isinstance(bookmarks, list) else []


def include_relevant_bookmarks(payload: dict[str, object], *, actor: str | None, action_id: str) -> int:
    """Put every :func:`relevant_bookmark_left_out` bookmark into the report, one history entry each.

    Each entry names the bulk action (``bulk_action``) so :func:`bulk_included_bookmarks` finds
    exactly these. Returns how many changed.
    """
    now = now_iso()
    changed = 0
    for bookmark in _bookmark_dicts(payload):
        if relevant_bookmark_left_out(bookmark):
            _set_bookmark_in_report(bookmark, include=True, at=now, actor=actor, bulk_action={"bulk_action": action_id})
            changed += 1
    if changed:
        payload["summary"] = build_case_summary(payload.get("bookmarks"))
        payload["updated_at"] = now
    return changed


def bulk_included_bookmarks(payload: Mapping[str, object], action_id: str) -> tuple[list[dict[str, object]], int]:
    """The bookmarks bulk action ``action_id`` put into the report and still unchanged, and how many changed since.

    Unchanged: the bookmark's newest history entry is that action's and it is still in the report.
    """
    unchanged: list[dict[str, object]] = []
    changed_since = 0
    for bookmark in _bookmark_dicts(payload):
        history = bookmark.get("review_history")
        entries = [item for item in history if isinstance(item, Mapping)] if isinstance(history, list) else []
        if not any(entry.get("bulk_action") == action_id for entry in entries):
            continue
        if entries[-1].get("bulk_action") == action_id and bookmark_in_report(bookmark):
            unchanged.append(bookmark)
        else:
            changed_since += 1
    return unchanged, changed_since


def last_bulk_report_action(payload: Mapping[str, object]) -> str | None:
    """The newest bulk report write the bookmarks' history names, unless the newest such entry is its undo."""
    newest: tuple[str, str, str] | None = None
    for bookmark in _bookmark_dicts(payload):
        history = bookmark.get("review_history")
        for entry in history if isinstance(history, list) else []:
            if not isinstance(entry, Mapping):
                continue
            for key in ("bulk_action", "undo_of_bulk_action"):
                value = entry.get(key)
                at = str(entry.get("at") or "")
                if isinstance(value, str) and value and (newest is None or at >= newest[0]):
                    newest = (at, key, value)
    return newest[2] if newest is not None and newest[1] == "bulk_action" else None


def undo_bulk_included_bookmarks(
    payload: dict[str, object], bookmarks: list[dict[str, object]], *, actor: str | None, action_id: str
) -> int:
    """Take ``bookmarks`` (:func:`bulk_included_bookmarks`) back out of the report; returns how many."""
    now = now_iso()
    for bookmark in bookmarks:
        _set_bookmark_in_report(
            bookmark, include=False, at=now, actor=actor, bulk_action={"undo_of_bulk_action": action_id}
        )
    if bookmarks:
        payload["summary"] = build_case_summary(payload.get("bookmarks"))
        payload["updated_at"] = now
    return len(bookmarks)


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
            # Snapshots saved before record_state existed lack that key.
            and _without_record_state(item.get("snapshot")) == _without_record_state(snapshot)
        ):
            return item
    return None


def _without_record_state(snapshot: object) -> object:
    if not isinstance(snapshot, Mapping):
        return snapshot
    return {key: value for key, value in snapshot.items() if key != "record_state"}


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

    try:
        index = int(tokens[1])
    except ValueError as exc:
        raise CaseBookmarkError(f"bookmark pointer segment is not a list index: {tokens[1]!r}") from exc

    if source_command == "artifacts" and payload.get("records_path") and index >= 0:
        # JSONL-backed run output: the inline array is only a preview.
        collection = list(iter_payload_records(payload, offset=index, limit=1))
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


def resolve_json_pointer(payload: Mapping[str, object], pointer: str) -> Any:
    return resolve_pointer_tokens(payload, split_json_pointer(pointer))


def resolve_pointer_tokens(payload: object, tokens: list[str]) -> Any:

    current: Any = payload
    for token in tokens:
        if isinstance(current, list):
            try:
                index = int(token)
            except ValueError as exc:
                raise CaseBookmarkError(f"bookmark pointer segment is not a list index: {token!r}") from exc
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
    return reference


def build_bookmark_snapshot(
    *,
    source_path: str | None,
    source_hash: str | None,
    source_timestamp: str | None,
    artifact_key: str | None,
    summary: str,
    record_state: str | None = None,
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
    digest = hashlib.sha256(serialized.encode("utf-8")).hexdigest()[:16]
    return f"bookmark-{digest}"


def source_row_sha256(item: object) -> str:
    """SHA-256 of the bookmarked row's canonical JSON (sorted keys, compact): the
    row's own content, so rows equal in path, instant and type stay distinct."""
    serialized = json.dumps(item, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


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
