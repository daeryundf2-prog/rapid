"""Session-start brief of the active notes and what changed since an earlier one."""

from __future__ import annotations

import hashlib
import math
import re
import sqlite3
from collections.abc import Mapping, Sequence

from ..earlier_decisions import ANSWER_TABLE, CONFIRMED
from ..review_conflict import HISTORY_VERSION_SQL
from ..review_verdict import verdict_select_sql
from ..schema import has_table
from .drafts import (
    CLAIM_LABELS,
    KIND_LABELS,
    MEMORY_KINDS,
    MEMORY_STATES,
    UNRESOLVED_TARGET,
    CaseMemoryError,
    _json,
)
from .reads import _entries, _Verdicts, _with_row_factory, stale_sources
from .schema import memory_tables_present

# WHY: brief size (rapid-case-memory-study §3.3, §5.5): default 2,000 tokens, at most 4,000 (below the
# ~6k break-even where re-reading the evidence brief every turn eats what it saves); 0.85 tokens per
# character is the measured 0.73-0.80 (Korean + locators) rounded up.
BRIEF_DEFAULT_TOKENS = 2000
BRIEF_MIN_TOKENS = 500
BRIEF_MAX_TOKENS = 4000
TOKENS_PER_CHAR = 0.85
ONE_LINE_CHARS = 60
BRIEF_STALE_LINES = 5
BRIEF_SOURCE_LINES = 3
BRIEF_ORDER = ("open_item", "decision", "fact", "hypothesis")


def _cited_rows_sql(connection: sqlite3.Connection) -> str:
    """The immutable citation and the row whose verdict the examiner confirmed it for."""
    columns, join = "s.target_id AS current_id, '' AS confirmed_at", ""
    if has_table(connection, ANSWER_TABLE):
        columns = "COALESCE(a.row_id, s.target_id) AS current_id, a.answered_at AS confirmed_at"
        join = (
            f" LEFT JOIN {ANSWER_TABLE} a ON a.case_id = e.case_id AND a.answer = '{CONFIRMED}' "
            "AND a.target_type = s.target_type AND a.target_id = s.target_id"
        )
    return (
        "SELECT s.entry_id, s.ordinal, s.target_type, s.target_id, s.verdict_status, s.verdict_version, "
        f"s.collection, s.kind, s.locator, e.case_id, e.state, {columns} FROM case_memory_source s "
        f"JOIN case_memory_entry e ON e.id = s.entry_id{join} WHERE e.case_id = ?"
    )


def _brief_verdicts(connection: sqlite3.Connection, case_id: str) -> _Verdicts:
    """Read the current verdict of each distinct active citation once for the whole snapshot."""
    rows = connection.execute(
        "SELECT cited.target_type, cited.target_id, review_mark.status, "
        f"{verdict_select_sql(connection)}, {HISTORY_VERSION_SQL} AS version "
        "FROM (SELECT DISTINCT target_type, target_id, current_id "
        f"FROM ({_cited_rows_sql(connection)}) WHERE state = 'active') cited "
        "LEFT JOIN review_mark ON review_mark.case_id = ? AND review_mark.target_type = cited.target_type "
        "AND review_mark.target_id = cited.current_id",
        (case_id, case_id),
    )
    return {
        (row["target_type"], row["target_id"]): {
            "status": str(row["status"] or "unreviewed"), "version": int(row["version"] or 0),
            "by": str(row["status_by"] or ""), "at": str(row["status_at"] or ""),
        } if row["target_type"] != UNRESOLVED_TARGET and row["target_id"] else {
            "status": "", "version": 0, "by": "", "at": "",
        }
        for row in rows
    }


def estimate_tokens(text: str) -> int:
    """Conservative token estimate of brief text (0.85 tokens per character, §5.5)."""
    return math.ceil(len(text) * TOKENS_PER_CHAR)


def _one_line(entry: Mapping[str, object]) -> str:
    text = " ".join(str(entry["text"]).split())
    head = text[:ONE_LINE_CHARS] + ("…" if len(text) > ONE_LINE_CHARS else "")
    return f"- {entry['citation_id']} · {KIND_LABELS[str(entry['kind'])]} · {head}"


def _source_text(source: Mapping[str, object]) -> str:
    label = f"{source['collection']}{':' + str(source['kind']) if source['kind'] else ''} {source['locator']}"
    details = ", ".join(str(value) for value in (source.get("event_type"), source.get("row_time")) if value)
    return f"{label} ({details})" if details else label


def _full_line(entry: Mapping[str, object]) -> str:
    text = " ".join(str(entry["text"]).split())
    sources = list(entry.get("sources") or [])  # type: ignore[call-overload]
    claim = CLAIM_LABELS[str(entry["claim_level"])]
    line = f"- [{entry['citation_id']}] ({claim}) {text}"
    if sources:
        cited = "; ".join(_source_text(source) for source in sources[:BRIEF_SOURCE_LINES])
        more = f" 외 {len(sources) - BRIEF_SOURCE_LINES}건" if len(sources) > BRIEF_SOURCE_LINES else ""
        line += f"\n  근거 행 {len(sources)}건: {cited}{more}"
    line += f"\n  작성 {entry['author']} {str(entry['created_at'])[:19]}Z"
    return line


_GROUP_TITLES = {
    "open_item": "## 남은 일",
    "decision": "## 결정",
    "fact": "## 메모상 사실(근거 행은 memory-get?verify=true로 서버가 다시 확인)",
    "hypothesis": "## 가설(확인 안 됨)",
}


def _brief_digest(
    connection: sqlite3.Connection, case_id: str, entries: Sequence[Mapping[str, object]], budget: int, verdicts: _Verdicts
) -> tuple[str, int, int]:
    """``(digest, event watermark, verdict-history watermark)`` the brief is a pure function of."""
    digest = hashlib.sha256(_json({"case_id": case_id, "budget": budget}).encode("utf-8", "backslashreplace"))
    for entry in entries:
        # WHY: citation IDs and version counters start over in another DB with the same case ID.
        # Bind the cursor to the note contents, its sources and the verdicts being displayed.
        cited_verdicts = [
            verdicts[str(source["target_type"]), str(source["target_id"])]
            for source in entry["sources"]
        ] if entry["state"] == "active" else []
        digest.update(_json([entry, cited_verdicts]).encode("utf-8", "backslashreplace"))
    event_mark = connection.execute("SELECT COALESCE(MAX(id), 0) FROM case_memory_event WHERE case_id = ?", (case_id,)).fetchone()[0]
    # WHY: only re-marks of cited rows move the id: a verdict elsewhere in the case leaves the brief as it is.
    history_mark = connection.execute(
        f"SELECT COALESCE(MAX(h.id), 0) FROM ({_cited_rows_sql(connection)}) s JOIN review_mark_history h "
        "ON h.case_id = s.case_id AND h.target_type = s.target_type AND h.target_id = s.current_id",
        (case_id,),
    ).fetchone()[0]
    return digest.hexdigest(), int(event_mark or 0), int(history_mark or 0)


def _brief_id(digest: str, event_mark: int, history_mark: int) -> str:
    return f"mb-{event_mark}-{history_mark}-{digest[:24]}"


# WHY: ASCII digits only, at most 18 (below SQLite's 64-bit integers): str.isdigit() also passes
# superscripts and other scripts' digits, which int() refuses or reads as a different number.
_BRIEF_ID = re.compile(r"mb-([0-9]{1,18})-([0-9]{1,18})-([^-]+)")


def _parse_brief_id(value: str) -> tuple[int, int, str] | None:
    match = _BRIEF_ID.fullmatch(value)
    if match is None:
        return None
    return int(match[1]), int(match[2]), match[3]


def _changes_since(
    connection: sqlite3.Connection, case_id: str, event_mark: int, history_mark: int
) -> list[dict[str, object]]:
    """What changed after a brief: memory events past its watermark, then cited rows re-marked."""
    changes: list[dict[str, object]] = []
    for row in connection.execute(
        "SELECT ev.action, ev.actor, ev.at, ev.reason, en.citation_id, en.kind, en.text FROM case_memory_event ev "
        "JOIN case_memory_entry en ON en.id = ev.entry_id WHERE ev.case_id = ? AND ev.id > ? ORDER BY ev.id",
        (case_id, event_mark),
    ):
        changes.append(
            {
                "type": "memory",
                "citation_id": str(row["citation_id"]),
                "action": str(row["action"]),
                "by": str(row["actor"]),
                "at": str(row["at"]),
                "reason": str(row["reason"] or ""),
                "line": _one_line({"citation_id": row["citation_id"], "kind": row["kind"], "text": row["text"]}),
            }
        )
    # WHY: the first write after both the reader's watermark and the note's creation
    # records the verdict at that boundary. Later writes may edit just a tag or note.
    for row in connection.execute(
        f"""
        WITH cited AS ({_cited_rows_sql(connection)}), first_edit AS (
            SELECT s.entry_id, s.ordinal, MIN(h.id) AS history_id
            FROM cited s JOIN review_mark_history h
              ON h.case_id = s.case_id AND h.target_type = s.target_type AND h.target_id = s.current_id
            JOIN case_memory_event ev ON ev.entry_id = s.entry_id AND ev.action = 'created'
            WHERE h.id > ? AND s.state = 'active'
              AND (s.current_id <> s.target_id OR h.version > COALESCE(
                  json_extract(ev.payload_json, '$.carried_from.replay_verdict_versions[' || s.ordinal || ']'),
                  s.verdict_version))
            GROUP BY s.entry_id, s.ordinal
        )
        SELECT e.citation_id, s.collection, s.kind, s.locator,
               CASE WHEN h.changed_at <= s.confirmed_at THEN COALESCE((
                        SELECT json_extract(old.current_json, '$.status') FROM review_mark_history old
                        WHERE old.case_id = s.case_id AND old.target_type = s.target_type
                          AND old.target_id = s.target_id AND old.id <= ?
                        ORDER BY old.id DESC LIMIT 1), s.verdict_status)
                    ELSE COALESCE(json_extract(h.previous_json, '$.status'), 'unreviewed') END AS was,
               COALESCE(m.status, 'unreviewed') AS now, {verdict_select_sql(connection, "m")}
        FROM first_edit f
        JOIN review_mark_history h ON h.id = f.history_id
        JOIN case_memory_entry e ON e.id = f.entry_id
        JOIN cited s ON s.entry_id = f.entry_id AND s.ordinal = f.ordinal
        LEFT JOIN review_mark m ON m.case_id = e.case_id AND m.target_type = s.target_type AND m.target_id = s.current_id
        ORDER BY e.id, s.ordinal
        """,
        (case_id, history_mark, history_mark),
    ):
        if row["was"] == row["now"]:
            continue
        changes.append(
            {
                "type": "verdict",
                "citation_id": str(row["citation_id"]),
                "collection": str(row["collection"]),
                "kind": str(row["kind"] or ""),
                "locator": str(row["locator"]),
                "was": str(row["was"]),
                "now": str(row["now"]),
                "by": str(row["status_by"] or ""),
                "at": str(row["status_at"] or ""),
            }
        )
    return changes


def _change_text(changes: Sequence[Mapping[str, object]], budget: int) -> tuple[str, int]:
    if not changes:
        return "", 0
    total = len(changes)
    lines = [f"# 케이스 메모 변경 알림({total}건)"]
    used_chars = len(lines[0])
    for index, change in enumerate(changes):
        if change["type"] == "memory":
            reason = f" 사유: {change['reason']}" if change.get("reason") else ""
            detail = f"{change['line']} → {change['action']} ({change['by']}, {str(change['at'])[:19]}Z){reason}"
        else:
            detail = (
                f"- {change['citation_id']} 근거 {change['collection']} {change['locator']} 판정 변경: "
                f"이전 {change['was']} → 지금 {change['now']} ({change['by']}, {str(change['at'])[:19]}Z)"
            )
        remaining = total - index - 1
        footer = f"\n생략 {remaining}건: memory-brief로 새 브리프를 확인한다." if remaining else ""
        next_chars = used_chars + 1 + len(detail)
        if math.ceil((next_chars + len(footer)) * TOKENS_PER_CHAR) > budget:
            omitted = total - index
            lines.append(f"생략 {omitted}건: memory-brief로 새 브리프를 확인한다.")
            return "\n".join(lines), omitted
        lines.append(detail)
        used_chars = next_chars
    return "\n".join(lines), 0


def build_brief(
    connection: sqlite3.Connection, case_id: str, *, budget: int = BRIEF_DEFAULT_TOKENS, since: str = ""
) -> dict[str, object]:
    """Session-start brief: deterministic text within ``budget`` estimated tokens.

    Order: active open items, decisions, facts, hypotheses; newest first in each group. An entry
    that does not fit in full is cut to one line (``ID · 종류 · 앞 60자``); when not even that
    fits it is only counted (``omitted_count``; read it with ``memory-search``). Superseded,
    withdrawn and done entries are only counted. ``brief_id`` hashes the entries and their
    cited rows' current verdicts: the same id means the same text, byte for byte, so a session's
    prompt cache holds. With ``since`` (an earlier ``brief_id``) only what changed after it is
    returned (``changes_since``; empty when nothing did).
    """
    # WHY: a SQLite savepoint also works in a caller's write transaction without committing it.
    connection.execute("SAVEPOINT case_memory_brief")
    try:
        return _build_brief_snapshot(connection, case_id, budget, since)
    finally:
        connection.execute("RELEASE SAVEPOINT case_memory_brief")


def _brief_header(
    case_id: str,
    counts: Mapping[str, int],
    by_kind: Mapping[str, int],
    stale: Sequence[Mapping[str, object]],
    *,
    budget: int,
    reserve: int,
) -> list[str]:
    """Title, counts and the changed-verdict warnings that fit ``budget`` beside ``reserve`` tokens."""
    header = [
        "# 케이스 메모 브리프(분석 메모·작업 기록이며 증거가 아님. 행의 판정은 검토 표시가 정본)",
        f"케이스 {case_id} · 활성 {counts['active']}건(남은 일 {by_kind['open_item']} · 결정 {by_kind['decision']} · "
        f"사실 {by_kind['fact']} · 가설 {by_kind['hypothesis']}) · 대체 {counts['superseded']} · 철회 {counts['withdrawn']} · "
        f"완료 {counts['done']}",
        "보고서에 쓸 사실은 memory-get?verify=true로 근거 행(해시·현재 판정)을 다시 확인한다.",
    ]
    if stale:
        header.append(f"⚠ 근거 행 판정 변경 {len(stale)}건:")
    warning_reserve = estimate_tokens(f"\n- 외 {len(stale)}건(memory-get으로 확인)") if stale else 0
    header_chars = len("\n".join(header))
    over = header_chars - int((budget - reserve - warning_reserve) / TOKENS_PER_CHAR)
    if over > 0:
        # WHY: imported case identifiers (source record names) may be longer than the entire brief.
        short_id = case_id[:max(0, len(case_id) - over - 1)] + "…"
        header[1] = f"케이스 {short_id}" + header[1].removeprefix(f"케이스 {case_id}")

    shown = 0
    for item in stale[:BRIEF_STALE_LINES]:
        detail = (
            f"- {item['citation_id']} {item['collection']} {item['locator']}: 작성 당시 {item['was']} → 지금 {item['now']}"
            f" ({item['by']}, {str(item['at'])[:19]}Z)"
        )
        remaining_reserve = warning_reserve if shown + 1 < len(stale) else 0
        if estimate_tokens("\n".join([*header, detail])) + reserve + remaining_reserve > budget:
            break
        header.append(detail)
        shown += 1
    if shown < len(stale):
        header.append(f"- 외 {len(stale) - shown}건(memory-get으로 확인)")
    return header


def _add_brief_entries(
    lines: list[str], active: Sequence[Mapping[str, object]], *, budget: int, reserve: int
) -> tuple[list[str], list[str], int]:
    """Append each entry in full, else as one line; ``(full ids, one-line ids, entries left out)``."""
    used = estimate_tokens("\n".join(lines))
    included: list[str] = []
    one_line: list[str] = []
    omitted = 0
    for kind in BRIEF_ORDER:
        group = [entry for entry in active if entry["kind"] == kind]
        if not group:
            continue
        title = _GROUP_TITLES[kind]
        title_cost = estimate_tokens("\n" + title)
        titled = False
        for entry in group:
            for render, bucket in ((_full_line, included), (_one_line, one_line)):
                rendered = render(entry)
                cost = estimate_tokens("\n" + rendered) + (0 if titled else title_cost)
                if used + cost + reserve <= budget:
                    if not titled:
                        lines.append(title)
                        titled = True
                    lines.append(rendered)
                    used += cost
                    bucket.append(str(entry["citation_id"]))
                    break
            else:
                omitted += 1
    if omitted:
        lines.append(f"생략 {omitted}건: memory-search(q·kind)로 찾는다.")
    return included, one_line, omitted


def _build_brief_snapshot(
    connection: sqlite3.Connection, case_id: str, budget: int, since: str
) -> dict[str, object]:
    _with_row_factory(connection)
    budget = max(BRIEF_MIN_TOKENS, min(int(budget), BRIEF_MAX_TOKENS))
    present = memory_tables_present(connection)
    entries = _entries(connection, case_id) if present else []
    active = [entry for entry in entries if entry["state"] == "active"]
    counts = {state: sum(1 for entry in entries if entry["state"] == state) for state in MEMORY_STATES}
    by_kind = {kind: sum(1 for entry in active if entry["kind"] == kind) for kind in MEMORY_KINDS}
    verdicts = _brief_verdicts(connection, case_id) if any(entry["sources"] for entry in active) else {}
    if present:
        digest, event_mark, history_mark = _brief_digest(connection, case_id, entries, budget, verdicts)
    else:
        digest, event_mark, history_mark = hashlib.sha256(_json({"case_id": case_id, "budget": budget}).encode("utf-8", "backslashreplace")).hexdigest(), 0, 0
    brief_id = _brief_id(digest, event_mark, history_mark)
    base: dict[str, object] = {
        "brief_id": brief_id,
        "budget_tokens": budget,
        "counts": {"active": counts["active"], "by_kind": by_kind, "superseded": counts["superseded"],
                   "withdrawn": counts["withdrawn"], "done": counts["done"]},
    }
    if since:
        parsed = _parse_brief_id(since.strip())
        if parsed is None:
            raise CaseMemoryError("since에는 이전 브리프의 brief_id를 보내세요.")
        unchanged = since.strip() == brief_id
        changes = [] if unchanged or not present else _changes_since(connection, case_id, parsed[0], parsed[1])
        text, omitted = _change_text(changes, budget)
        return {**base, "since": since.strip(), "unchanged": unchanged, "changes_since": changes, "text": text,
                "estimated_tokens": estimate_tokens(text), "omitted_count": omitted}
    stale = stale_sources(active, verdicts)
    reserve = estimate_tokens(f"\n생략 {len(active)}건: memory-search(q·kind)로 찾는다.") if active else 0
    lines = _brief_header(case_id, counts, by_kind, stale, budget=budget, reserve=reserve)
    included, one_line, omitted = _add_brief_entries(lines, active, budget=budget, reserve=reserve)
    text = "\n".join(lines)
    return {
        **base,
        "text": text,
        "estimated_tokens": estimate_tokens(text),
        "entries": included + one_line,
        "full_entries": included,
        "one_line_entries": one_line,
        "omitted_count": omitted,
        "stale": stale,
    }
