"""Result row payloads and their snippets."""

from __future__ import annotations

import datetime as dt
import json
import sqlite3
from itertools import islice
from pathlib import Path

from ...docs.mail_text import attachment_at, indexed_attachments
from ...docs.redaction import MASKED_ROW_SNIPPET, MaskedText, mask_shown_value
from ...evidence_text import INVALID_UNICODE_FIELD, flagged
from ..regex_guard import GuardedRegex
from ..row_values import ORIGINAL_PATH_FIELD
from ..textutil import ms_to_iso
from .sql_functions import _literal_regex, _word_regex

SNIPPET_BEFORE = 80
SNIPPET_AFTER = 200
MAX_MARKS = 20


# ---------------------------------------------------------------------------
# snippets
# ---------------------------------------------------------------------------


def build_snippet(
    text: str,
    terms: list[tuple[str, str]],
    regexes: list[tuple[GuardedRegex, tuple[int, int] | None]],
    *,
    highlight: bool,
) -> tuple[dict[str, object], list[dict[str, str]], int | None]:
    """``{text, marks:[[start,end]…]}`` around the first match, the terms that matched and where the first match starts.

    Regex spans come from the pre-pass (the same guarded matcher); highlighting inside the
    window re-runs the guarded matcher on that short window only.
    """
    matched: list[dict[str, str]] = []
    spans: list[tuple[int, int]] = []
    for field_name, literal in terms:
        pattern = _word_regex(literal) if field_name == "word" else _literal_regex(literal)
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
            pattern = _word_regex(literal) if field_name == "word" else _literal_regex(literal)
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
    return {"text": prefix + window.replace("\n", " ") + suffix, "marks": [[a + shift, b + shift] for a, b in marks]}, matched, first


def _masked_row_snippet(masked: MaskedText, terms: list[tuple[str, str]], first: int | None, *, highlight: bool) -> dict[str, object]:
    """The snippet of :func:`build_snippet` for a row that holds a secret; marks are those of the words searched for."""
    if first is None:
        return build_snippet(masked.shown, [], [], highlight=False)[0]
    length = len(masked.text)
    before, after = min(first, SNIPPET_BEFORE), min(length - first - 1, SNIPPET_AFTER - 1)
    window = masked.snippet(first, first + 1, before=before, after=after, hidden=MASKED_ROW_SNIPPET)
    if window is MASKED_ROW_SNIPPET:
        return {"text": window, "marks": []}
    prefix = "…" if before < first else ""
    found = (
        [found.start() + len(prefix), found.end() + len(prefix)]
        for field_name, literal in (terms if highlight else ())
        for found in (_word_regex(literal) if field_name == "word" else _literal_regex(literal)).finditer(window)
        if found.end() > found.start()
    )
    marks = sorted(islice(found, MAX_MARKS))
    return {"text": prefix + window.replace("\n", " ") + ("…" if first + 1 + after < length else ""), "marks": marks}


def _row_payload(
    row: sqlite3.Row,
    *,
    tz: dt.tzinfo,
    terms: list[tuple[str, str]],
    regexes: list[tuple[GuardedRegex, tuple[int, int] | None]],
    highlight: bool,
    ts_kinds: list[str] | None,
    exclusion_unverified: bool = False,
) -> dict[str, object]:
    text = str(row["ptext"] or "")
    snippet, matched, first = build_snippet(text, terms, regexes, highlight=highlight)
    title = row["title"]
    masked = MaskedText(Path(), text)
    # WHY: evidence: the text of a document is masked before it is indexed; a row of another kind is indexed as it was collected.
    unmasked = row["collection"] != "docs"
    if unmasked and masked.changed:
        snippet = _masked_row_snippet(masked, terms, first, highlight=highlight)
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
        "title": mask_shown_value(title) if unmasked else title,
        "path": path,
        "target_path": row["path2"] or None,
        "size": row["size"],
        "ts": ms_to_iso(ts, dt.timedelta(0)) if ts is not None else None,
        "ts_local": ms_to_iso(ts, tz) if ts is not None else None,
        "ts_wall": (row["ts_wall"] or "").partition("@")[0] or None,
        "ts_kind": row["ts_kind"] or None,
        "ts_kinds": ts_kinds if ts_kinds is not None else list(dict.fromkeys(filter(None, (row["ts_kind"], *labels)))),
        "actor": row["actor"],
        "computer": row["computer"],
        "hashes": {"md5": row["md5"] or None, "sha1": row["sha1"] or None, "sha256": row["sha256"] or None},
        "flags": {
            "deleted": bool(row["deleted"]),
            "sig_mismatch": bool(row["sig_mismatch"]),
            "in_archive": bool(row["in_archive"]),
            "exclusion_unverified": exclusion_unverified,
        },
        "truncated": bool(row["truncated"]),
        "snippet": snippet,
        "matched": matched,
        "matched_attachment": attachment_at(text, first, names) or None if names else None,
        "fields": mask_shown_value(fields) if unmasked else fields,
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
