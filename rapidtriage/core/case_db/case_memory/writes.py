"""Case-memory writes: entries, closing, relinking and the review batch's mark note."""

from __future__ import annotations

import contextlib
import contextvars
import hashlib
import sqlite3
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass

from ...evidence_text import plain_text
from ...textnorm import normalize_nfc
from ..base import now_iso
from ..citations import next_citation_id_for_connection
from .drafts import (
    CLOSED_STATES,
    SOURCES_MAX,
    CaseMemoryError,
    MemoryDraft,
    MemorySource,
    _json,
    author_kind_of,
    validate_draft,
)
from .reads import (
    _entry_payload,
    _entry_row,
    _with_row_factory,
    current_verdict,
    get_entry,
)
from .schema import AUDIT_TARGET_TYPE, apply_case_memory_schema, memory_tables_present


def _audit(
    connection: sqlite3.Connection,
    case_id: str,
    *,
    actor: str,
    action: str,
    citation_id: str,
    params: Mapping[str, object],
    timestamp: str,
) -> None:
    """``audit_event`` row of a memory write (the review mark's snapshot style, database/review_marks.py)."""
    connection.execute(
        """
        INSERT INTO audit_event (
            citation_id, case_id, actor, action, target_type, target_id,
            timestamp, tool_name, tool_version, params_json, result, error
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, 'rapidtriage', '', ?, 'ok', '')
        """,
        (
            next_citation_id_for_connection(connection, case_id, "audit"),
            case_id,
            actor,
            action,
            AUDIT_TARGET_TYPE,
            citation_id,
            timestamp,
            _json(dict(params)),
        ),
    )
    connection.execute("UPDATE case_record SET updated_at = ? WHERE case_id = ?", (timestamp, case_id))


def _event(
    connection: sqlite3.Connection,
    case_id: str,
    entry_id: int,
    *,
    action: str,
    actor: str,
    at: str,
    reason: str = "",
    payload: Mapping[str, object] | None = None,
) -> None:
    connection.execute(
        "INSERT INTO case_memory_event (entry_id, case_id, action, actor, at, reason, payload_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (entry_id, case_id, action, actor, at, reason, _json(dict(payload or {}))),
    )


def _source_payload(source: MemorySource, verdict: Mapping[str, object]) -> dict[str, object]:
    return {
        "collection": source.collection,
        "kind": source.kind,
        "locator": source.locator,
        "target_type": source.target_type,
        "target_id": source.target_id,
        "row_sha256": source.row_sha256,
        "event_type": source.event_type,
        "row_time": source.row_time,
        "verdict_status": verdict["status"],
        "verdict_version": verdict["version"],
    }


def _insert_sources(
    connection: sqlite3.Connection, case_id: str, entry_id: int, cited: Sequence[MemorySource]
) -> list[dict[str, object]]:
    """Store the cited rows with their verdict at this moment (a carried source keeps its original one)."""
    sources: list[dict[str, object]] = []
    for ordinal, source in enumerate(cited):
        if source.original_verdict is None:
            verdict = current_verdict(connection, case_id, source.target_type, source.target_id)
        else:
            status, version = source.original_verdict
            verdict = {"status": status, "version": version}
        payload = _source_payload(source, verdict)
        connection.execute(
            """
            INSERT INTO case_memory_source (
                entry_id, ordinal, collection, kind, locator, target_type, target_id, row_sha256,
                event_type, row_time, verdict_status, verdict_version
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry_id,
                ordinal,
                source.collection,
                source.kind,
                source.locator,
                source.target_type,
                source.target_id,
                source.row_sha256,
                source.event_type,
                source.row_time,
                str(verdict["status"]),
                int(verdict["version"]),  # type: ignore[call-overload]
            ),
        )
        sources.append(payload)
    return sources


def _supersede_entry(
    connection: sqlite3.Connection, case_id: str, superseded: sqlite3.Row, citation_id: str, *, actor: str, timestamp: str
) -> None:
    reason = f"{citation_id}(으)로 대체"
    connection.execute(
        "UPDATE case_memory_entry SET state = 'superseded', closed_at = ?, closed_by = ?, close_reason = ? WHERE id = ?",
        (timestamp, actor, reason, int(superseded["id"])),
    )
    _event(
        connection, case_id, int(superseded["id"]), action="superseded", actor=actor, at=timestamp,
        reason=reason, payload={"superseded_by": citation_id},
    )
    _audit(
        connection, case_id, actor=actor, action="memory.superseded", citation_id=str(superseded["citation_id"]),
        timestamp=timestamp, params={"superseded_by": citation_id, "reason": reason},
    )


def write_entries(
    connection: sqlite3.Connection,
    case_id: str,
    drafts: Sequence[MemoryDraft],
    *,
    author: str,
    session_ref: str = "",
    created_at: str | None = None,
    payloads: Sequence[Mapping[str, object]] | None = None,
) -> list[dict[str, object]]:
    """Insert ``drafts`` in the caller's write transaction; all or nothing.

    A draft that ``supersedes`` an entry closes it as ``superseded`` in the same transaction
    (409 when it is not active). Each entry gets a ``created`` event and a ``memory.created``
    audit row (``memory.superseded`` for the entry it replaces). ``payloads`` (one per draft)
    go into the ``created`` event and audit parameters (mark selection, tag ids, carry origin).
    """
    if connection.execute("SELECT 1 FROM case_record WHERE case_id = ?", (case_id,)).fetchone() is None:
        raise CaseMemoryError(f"케이스를 찾을 수 없습니다: {case_id}", status=404)
    apply_case_memory_schema(connection)
    # WHY: the API and the replay carry validate first, but this is the one writer: a draft that skipped
    # validation (a fact without cited rows, a fact as analyst judgement) is refused here too, and the
    # audit row records the same normalised text and SHA-256 the table stores.
    checked = [
        validate_draft(
            kind=draft.kind, text=draft.text, claim_level=draft.claim_level, source_count=len(draft.sources),
            valid_from=draft.valid_from, valid_to=draft.valid_to,
        )
        for draft in drafts
    ]
    _with_row_factory(connection)
    author_kind = author_kind_of(author)
    written: list[dict[str, object]] = []
    for index, draft in enumerate(drafts):
        kind, text, claim_level, valid_from, valid_to = checked[index]
        timestamp = created_at or now_iso()
        superseded: sqlite3.Row | None = None
        if draft.supersedes:
            superseded = _entry_row(connection, case_id, draft.supersedes)
            if str(superseded["state"]) != "active":
                raise CaseMemoryError(
                    f"이미 닫힌 메모 항목입니다(상태 {superseded['state']}): {draft.supersedes}", status=409
                )
        citation_id = next_citation_id_for_connection(connection, case_id, "memory")
        cursor = connection.execute(
            """
            INSERT INTO case_memory_entry (
                case_id, citation_id, kind, claim_level, text, state, supersedes_id, valid_from, valid_to,
                author, author_kind, session_ref, created_at
            )
            VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                case_id,
                citation_id,
                kind,
                claim_level,
                text,
                int(superseded["id"]) if superseded is not None else None,
                valid_from,
                valid_to,
                author,
                author_kind,
                session_ref,
                timestamp,
            ),
        )
        entry_id = int(cursor.lastrowid or 0)
        sources = _insert_sources(connection, case_id, entry_id, draft.sources)
        extra = dict(payloads[index]) if payloads is not None and index < len(payloads) else {}
        created_payload = {"source_count": len(sources), **extra}
        if draft.supersedes:
            created_payload["supersedes"] = draft.supersedes
        _event(connection, case_id, entry_id, action="created", actor=author, at=timestamp, payload=created_payload)
        _audit(
            connection,
            case_id,
            actor=author,
            action="memory.created",
            citation_id=citation_id,
            timestamp=timestamp,
            # WHY: the payload goes first so it can never overwrite what integrity_warnings compares
            # the stored note with (text digest, sources, provenance of the write).
            params={
                **extra,
                "kind": kind,
                "claim_level": claim_level,
                "text": text,
                "text_sha256": hashlib.sha256(plain_text(text).encode("utf-8")).hexdigest(),
                "valid_from": valid_from,
                "valid_to": valid_to,
                "author_kind": author_kind,
                "session_ref": session_ref,
                "supersedes": draft.supersedes,
                "sources": sources,
            },
        )
        if superseded is not None:
            _supersede_entry(connection, case_id, superseded, citation_id, actor=author, timestamp=timestamp)
        written.append(_entry_payload(_entry_row(connection, case_id, citation_id), sources))
    return written


_CLOSE_ACTIONS = {"withdraw": ("withdrawn", "memory.withdrawn"), "done": ("done", "memory.done"), "reopen": ("reopened", "memory.reopened")}


def close_entry(
    connection: sqlite3.Connection,
    case_id: str,
    citation_id: str,
    *,
    action: str,
    actor: str,
    reason: str = "",
) -> dict[str, object]:
    """Withdraw (reason required), mark an open item done, or reopen a done item; never delete."""
    if not memory_tables_present(connection):
        raise CaseMemoryError(f"메모 항목을 찾을 수 없습니다: {citation_id}", status=404)
    _with_row_factory(connection)
    event_action, audit_action = _CLOSE_ACTIONS[action]
    row = _entry_row(connection, case_id, citation_id)
    state = str(row["state"])
    timestamp = now_iso()
    if action == "withdraw":
        if not reason:
            raise CaseMemoryError("철회 사유(reason)를 입력하세요.")
        if state in CLOSED_STATES:
            raise CaseMemoryError(f"이미 닫힌 메모 항목입니다(상태 {state}): {citation_id}", status=409)
        update = ("withdrawn", timestamp, actor, reason)
    elif action == "done":
        if str(row["kind"]) != "open_item":
            raise CaseMemoryError("완료(done)는 남은 일(open_item)에만 쓸 수 있습니다.")
        if state != "active":
            raise CaseMemoryError(f"이미 닫힌 메모 항목입니다(상태 {state}): {citation_id}", status=409)
        update = ("done", timestamp, actor, reason)
    else:
        if state != "done":
            raise CaseMemoryError(f"완료(done) 상태인 항목만 다시 열 수 있습니다(상태 {state}): {citation_id}", status=409)
        update = ("active", "", "", "")
    connection.execute(
        "UPDATE case_memory_entry SET state = ?, closed_at = ?, closed_by = ?, close_reason = ? WHERE id = ?",
        (*update, int(row["id"])),
    )
    _event(connection, case_id, int(row["id"]), action=event_action, actor=actor, at=timestamp, reason=reason)
    _audit(
        connection, case_id, actor=actor, action=audit_action, citation_id=citation_id, timestamp=timestamp,
        params={"reason": reason, "previous_state": state, "state": update[0]},
    )
    return get_entry(connection, case_id, citation_id)


def relink_event(
    connection: sqlite3.Connection, case_id: str, citation_id: str, *, actor: str, relinked: Sequence[Mapping[str, object]]
) -> None:
    """``source-relinked`` of a carried entry whose cited rows moved (or could not be found) in a replay."""
    row = _entry_row(connection, case_id, citation_id)
    timestamp = now_iso()
    payload = {"sources": [dict(item) for item in relinked]}
    _event(connection, case_id, int(row["id"]), action="source-relinked", actor=actor, at=timestamp, payload=payload)
    _audit(connection, case_id, actor=actor, action="memory.source-relinked", citation_id=citation_id, timestamp=timestamp, params=payload)


@dataclass
class MarkMemory:
    """A ``decision`` the action API's ``mark`` writes with its marks (one transaction).

    ``sources`` are keyed by ``(collection, kind, locator)``; ``payload`` (selection, totals, tag
    ids) goes into the created event and audit row. ``written`` holds the entry once written.
    """

    text: str
    claim_level: str
    author: str
    sources: dict[tuple[str, str, str], MemorySource]
    payload: dict[str, object]
    session_ref: str = ""
    written: dict[str, object] | None = None


_PENDING_MARK_MEMORY: contextvars.ContextVar[MarkMemory | None] = contextvars.ContextVar(
    "rapidtriage_pending_mark_memory", default=None
)


@contextlib.contextmanager
def mark_memory_scope(memory: MarkMemory) -> Iterator[MarkMemory]:
    """Within the block the review batch writes ``memory`` in its own write transaction."""
    reset = _PENDING_MARK_MEMORY.set(memory)
    try:
        yield memory
    finally:
        _PENDING_MARK_MEMORY.reset(reset)


def write_pending_mark_memory(connection: sqlite3.Connection, case_id: str, targets: Sequence[Mapping[str, object]]) -> None:
    """Write the pending mark decision (if any) citing the marked ``targets``; called inside the batch.

    The cited rows are the batch's targets, in order, up to ``SOURCES_MAX``; each source records
    the verdict version the batch just wrote, so the history shows which mark it explains.
    """
    memory = _PENDING_MARK_MEMORY.get()
    if memory is None or memory.written is not None:
        return
    sources: list[MemorySource] = []
    for target in targets:
        key = (str(target.get("collection") or ""), str(target.get("kind") or ""), str(target.get("locator") or ""))
        known = memory.sources.get(key)
        if known is None:
            continue
        sources.append(
            MemorySource(
                collection=known.collection,
                kind=known.kind,
                locator=known.locator,
                target_type=str(target["target_type"]),
                target_id=str(target["target_id"]),
                row_sha256=known.row_sha256,
                event_type=known.event_type,
                row_time=known.row_time,
            )
        )
        if len(sources) >= SOURCES_MAX:
            break
    draft = MemoryDraft(kind="decision", text=memory.text, claim_level=memory.claim_level, sources=sources)
    # WHY: tags by id keep row identity across a rename: the mark's tag_ids, or the ids its add_tags names got.
    mark = memory.payload.get("mark")
    mark = mark if isinstance(mark, Mapping) else {}
    tag_ids = [int(item) for item in mark.get("tag_ids") or []]
    for name in mark.get("add_tags") or []:
        row = connection.execute(
            "SELECT id FROM case_tag WHERE case_id = ? AND deleted_at = '' AND name = ? COLLATE NOCASE",
            (case_id, normalize_nfc(" ".join(str(name).split()))),
        ).fetchone()
        if row is not None and int(row[0]) not in tag_ids:
            tag_ids.append(int(row[0]))
    payload = {**memory.payload, "tag_ids": tag_ids}
    memory.written = write_entries(
        connection, case_id, [draft], author=memory.author, session_ref=memory.session_ref, payloads=[payload]
    )[0]
