"""Result row payloads and their snippets."""

from __future__ import annotations

import datetime as dt
import functools
import json
import re
import sqlite3
from collections.abc import Sequence

from ...docs.mail_text import attachment_at, indexed_attachments
from ...evidence_text import INVALID_UNICODE_FIELD, flagged
from ...textnorm import FoldedText
from ..regex_guard import GuardedRegex
from ..row_values import ORIGINAL_PATH_FIELD
from ..textutil import fold, ms_to_iso, nfc
from .sql_functions import near_positions

SNIPPET_BEFORE = 80
SNIPPET_AFTER = 200
MAX_MARKS = 20
# WHY: a snippet is one line: a line feed and a record separator of the evidence text show as spaces.
_LINE_ENDS = str.maketrans("\n\x1e", "  ")


# ---------------------------------------------------------------------------
# snippets
# ---------------------------------------------------------------------------


@functools.lru_cache(maxsize=256)
def _snippet_regex(field_name: str, literal: str, cased: bool) -> re.Pattern[str]:
    """Occurrences of ``literal`` the SQL predicate accepts: exact when ``cased``, else folding A-Z only.

    WHY: SQL matches case-sensitive search with ``instr`` and otherwise folds only ASCII letters
    (``LIKE``, ``lower``), so a Unicode ``IGNORECASE`` match can sit on text the row did not match on.
    """
    pieces = [f"[{char}{char.swapcase()}]" if not cased and char.isascii() and char.isalpha() else re.escape(char) for char in literal]
    if field_name != "word":
        return re.compile("".join(pieces))
    # WHY: the sx_word SQLite function checks this boundary; ``sql_functions._word_regex`` seeks the first character, then looks behind it.
    return re.compile("".join(pieces[:1]) + r"(?<!\w.)" + "".join(pieces[1:]) + r"(?!\w)", re.DOTALL)


def build_snippet(
    text: str,
    terms: list[tuple[str, str]],
    regexes: list[tuple[GuardedRegex, tuple[int, int] | None]],
    *,
    highlight: bool,
    case_sensitive: bool,
    near_terms: Sequence[tuple[str, str, int]] = (),
) -> tuple[dict[str, object], list[dict[str, str]], int | None]:
    """``{text, marks:[[start,end]…]}`` around the first match, the terms that matched and where the first match starts.

    Regex spans come from the pre-pass (the same guarded matcher); highlighting inside the
    window re-runs the guarded matcher on that short window only.
    """
    matched: list[dict[str, str]] = []
    spans: list[tuple[int, int]] = []
    if near_terms:
        form = nfc if case_sensitive else fold
        compared = form(text)
        offsets = FoldedText(text) if len(compared) != len(text) else None
        for left, right, distance in near_terms:
            positions = near_positions(compared, form(left), form(right), distance)
            if positions is None:
                continue
            for at in positions:
                span = (at, at + 1)
                spans.append(offsets.span(*span) if offsets else span)
            matched.extend({"term": literal, "field": "near"} for literal in (left, right))
    for field_name, literal in terms:
        if field_name == "near" and near_terms:
            continue
        pattern = _snippet_regex(field_name, literal, case_sensitive)
        found = pattern.search(text)
        if found is not None:
            matched.append({"term": literal, "field": field_name})
            spans.append((found.start(), found.end()))
    for matcher, span in regexes:
        if span is not None and span[1] > span[0]:
            matched.append({"term": matcher.pattern, "field": "re"})
            spans.append(span)
    if not spans:
        body = text.split("\n", 1)
        excerpt = (body[1] if len(body) > 1 else body[0])[: SNIPPET_AFTER + SNIPPET_BEFORE]
        return {"text": " ".join(excerpt.split()), "marks": []}, matched, None
    first = min(spans)[0]
    start = max(0, first - SNIPPET_BEFORE)
    end = min(len(text), first + SNIPPET_AFTER)
    window = text[start:end]
    marks: list[list[int]] = []
    if highlight:
        for field_name, literal in terms:
            pattern = _snippet_regex(field_name, literal, case_sensitive)
            for found in pattern.finditer(window):
                if found.end() > found.start():
                    marks.append([found.start(), found.end()])
                if len(marks) >= MAX_MARKS:
                    break
        for matcher, _span in regexes:
            if len(marks) >= MAX_MARKS:
                break
            marks.extend([a, b] for a, b in matcher.spans(text, start, end, MAX_MARKS - len(marks)))
        marks.sort()
    prefix = "…" if start > 0 else ""
    suffix = "…" if end < len(text) else ""
    shift = len(prefix)
    shown = window.translate(_LINE_ENDS)
    return {"text": prefix + shown + suffix, "marks": [[a + shift, b + shift] for a, b in marks]}, matched, first


def _row_payload(
    row: sqlite3.Row,
    *,
    tz: dt.tzinfo,
    terms: list[tuple[str, str]],
    regexes: list[tuple[GuardedRegex, tuple[int, int] | None]],
    highlight: bool,
    ts_kinds: list[str] | None,
    case_sensitive: bool,
    near_terms: Sequence[tuple[str, str, int]] = (),
) -> dict[str, object]:
    text = str(row["ptext"] or "")
    snippet, matched, first = build_snippet(text, terms, regexes, highlight=highlight, case_sensitive=case_sensitive, near_terms=near_terms)
    try:
        fields = json.loads(row["pfields"] or "{}")
    except ValueError:
        fields = {}
    fields = dict(list(fields.items())[:20]) if isinstance(fields, dict) else {}
    # WHY: the database column holds plain text; the JSON field keeps the evidence path itself.
    path = str(fields.pop(ORIGINAL_PATH_FIELD, row["path"]))
    fields.pop(INVALID_UNICODE_FIELD, None)
    names = indexed_attachments(fields) if first is not None else []
    ts = row["ts"]
    labels = row["ts_labels"].split(",") if "ts_labels" in row.keys() else []
    payload: dict[str, object] = {
        "doc_id": int(row["doc_id"]),
        "group_id": int(row["group_id"]),
        "collection": row["collection"],
        "kind": row["kind"],
        "locator": row["locator"],
        "analysis_id": row["analysis_id"],
        "domain": row["domain"],
        "artifact_type": row["artifact_type"],
        "title": row["title"],
        "path": path,
        "target_path": row["path2"] or None,
        "size": row["size"],
        "ts": ms_to_iso(ts, dt.timedelta(0)) if ts is not None else None,
        "ts_local": ms_to_iso(ts, tz) if ts is not None else None,
        "ts_wall": row["ts_wall"] or None,
        "ts_kind": row["ts_kind"] or None,
        "ts_kinds": ts_kinds if ts_kinds is not None else list(dict.fromkeys(filter(None, (row["ts_kind"], *labels)))),
        "actor": row["actor"],
        "computer": row["computer"],
        "hashes": {"md5": row["md5"] or None, "sha1": row["sha1"] or None, "sha256": row["sha256"] or None},
        "flags": {"deleted": bool(row["deleted"]), "sig_mismatch": bool(row["sig_mismatch"]), "in_archive": bool(row["in_archive"])},
        "truncated": bool(row["truncated"]),
        "snippet": snippet,
        "matched": matched,
        "matched_attachment": attachment_at(text, first, names) or None if names else None,
        "fields": fields,
        "review": None,
        "pii": None,
        "masked_preview": [],
    }
    if "candidates" in row.keys() and row["candidates"]:
        candidates: dict[str, list[str]] = {}
        for pair in row["candidates"].split(","):
            algorithm, _, digest = pair.partition(":")
            candidates.setdefault(algorithm, []).append(digest)
        for algorithm, values in candidates.items():
            if len(values) > 1:
                payload["hashes"][algorithm] = None
                payload.setdefault("hash_candidates", {})[algorithm] = values
    return flagged(payload, path)


def fetch_rows(connection: sqlite3.Connection, doc_ids: list[int]) -> dict[int, sqlite3.Row]:
    if not doc_ids:
        return {}
    marks = ", ".join("?" for _ in doc_ids)
    rows = connection.execute(
        "SELECT d.*, p.text AS ptext, p.fields_json AS pfields, "
        "(SELECT group_concat(algorithm || ':' || value) FROM search_hash h WHERE h.doc_id = p.doc_id) AS candidates "
        "FROM search_doc d JOIN search_doc p ON p.doc_id = d.group_id "
        f"WHERE d.doc_id IN ({marks})",
        doc_ids,
    ).fetchall()
    return {int(row["doc_id"]): row for row in rows}
