"""Batched index writer and the per-output write loops."""

from __future__ import annotations

import datetime as dt
import os
import sqlite3
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from ..artifact_profiles import (
    PROFILES_PAYLOAD_KEY,
    payload_record_count,
    read_artifact_output_head,
    resolve_records_path,
)
from ..evidence_text import (
    INVALID_UNICODE_FIELD,
    is_invalid_unicode,
    json_text,
    plain_text,
)
from ..json_stream import JsonStreamError
from .build_inputs import (
    CANCEL_EVERY_ROWS,
    iter_jsonl_rows,
    iter_kind_output,
    large_types,
    source_signature,
)
from .flatteners import document_meta, flatten_analysis_row, flatten_artifact_row
from .row_values import (
    ARTIFACT_TEXT_MAX_CHARS,
    FIELDS_MAX_CHARS,
    FILE_HASH_FIELD,
    LIST_MAX_ITEMS,
    ORIGINAL_PATH_FIELD,
    VALUE_MAX_CHARS,
    BuildContext,
    DataPair,
    Doc,
    DocTime,
    _usable_text,
    is_noise_key,
    ts_family,
)
from .textutil import fold, format_offset, nfc, parse_offset, path_key, target_path_key
from .zone import daylight_zone_name

BATCH_ROWS = 4000
BATCH_TEXT_BYTES = 64 * 1024 * 1024
# Small artifact types (aggregates such as browser-history-downloads, jumplist
# automatic destinations) keep up to the plan's 64 KB / 1,000 list items.
SMALL_TYPE_TEXT_MAX_CHARS = 64 * 1024
SMALL_TYPE_LIST_MAX_ITEMS = 1000


# ---------------------------------------------------------------------------
# writer
# ---------------------------------------------------------------------------

DOC_COLUMNS = (
    "doc_id, group_id, collection, kind, locator, analysis_id, domain, artifact_type, title, path, path_fold, path2, path2_fold, "
    "ext, size, ts, ts_wall, ts_kind, ts_family, ts_labels, actor, actor_sid, computer, md5, sha1, sha256, text, data_lines, fields_json, deleted, "
    "sig_mismatch, in_archive, pii_count, truncated"
)
DOC_INSERT = f"INSERT INTO search_doc ({DOC_COLUMNS}) VALUES ({', '.join('?' for _ in DOC_COLUMNS.split(','))})"


def capped_fields_json(fields: Mapping[str, object]) -> str:
    """``fields`` as JSON of at most ``FIELDS_MAX_CHARS`` characters; an entry that does not fit is left out whole."""
    text = json_text(fields, default=str)
    if len(text) <= FIELDS_MAX_CHARS:
        return text
    # WHY: JSON cut at a character offset does not parse, and the reader (engine/rows.py) then drops every field of the row.
    kept: dict[str, object] = {}
    size = 2
    for key, value in fields.items():
        # WHY: json.dumps formats each entry as in ``{key: value}`` without the braces and joins entries with ``, ``.
        entry = len(json_text({key: value}, default=str)) - 2 + (2 if kept else 0)
        if size + entry <= FIELDS_MAX_CHARS:
            kept[key] = value
            size += entry
    return json_text(kept, default=str)


class IndexWriter:
    """Assigns doc ids, expands per-time rows and batches inserts."""

    def __init__(self, connection: sqlite3.Connection, ctx: BuildContext, *, next_id: int = 1, fts_inline: bool = False) -> None:
        self.connection = connection
        self.ctx = ctx
        self.next_id = next_id
        self.fts_inline = fts_inline
        self.docs: list[tuple[object, ...]] = []
        self.fields: list[tuple[object, ...]] = []
        self.hashes: list[tuple[object, ...]] = []
        self.fts: list[tuple[int, str]] = []
        self._hashed_file: tuple[str, set[str]] = ("", set())
        self.doc_count = 0
        self.row_count = 0
        self.text_bytes = 0
        self.pending_bytes = 0
        self.by_domain: Counter[str] = Counter()

    def _indexed_integer(self, name: str, value: int | None) -> int | None:
        # WHY: the evidence can hold unsigned 64-bit values. Their original representation stays in the row, but they are
        # never bound as rounded numbers.
        if value is None or -(2**63) <= value < 2**63:
            return value
        reason = "integer-out-of-range"
        self.ctx.skipped[reason] += 1
        self.ctx.skipped_fields.setdefault(reason, Counter())[name] += 1
        return None

    def add(self, doc: Doc) -> None:
        display_path = self.ctx.evidence_path(doc.path)
        parts = [part for part in doc.body if part]
        body = "\n".join(parts)
        if len(body) > doc.text_cap:
            body = body[: doc.text_cap]
            doc.cuts["text-truncated:body"] += 1
        # WHY: SQLite text functions, LIKE and the trigram tokenizer end at U+0000; record values can hold one.
        head = "\n".join(part for part in (doc.title, display_path if doc.text_path else "") if part)
        text = nfc("\n".join(part for part in (head, body) if part)).replace("\0", " ")
        if len(text) > doc.text_cap + 1024:
            text = text[: doc.text_cap + 1024]
            doc.cuts["text-truncated:title"] += 1
        # WHY: the lines are named beside the evidence text; a mark inside it hid the pairs from a regex over line starts and ends.
        line = head.count("\n") + 1 if head else 0
        data_lines = []
        for part in parts:
            if isinstance(part, DataPair):
                # WHY: One EVTX EventData value can span several lines.
                data_lines.append(f"{line}:{part.count(chr(10)) + 1}" if "\n" in part else str(line))
            line += part.count("\n") + 1
        truncated = 1 if doc.cuts else 0
        for key, count in doc.cuts.items():
            reason, _sep, name = key.partition(":")
            self.ctx.skipped[reason] += count
            self.ctx.skipped_fields.setdefault(reason, Counter())[name] += count
        path2 = doc.path2.strip()
        path2_fold = target_path_key(path2) if path2 else ""
        fold_path = path_key(display_path)
        name = fold_path.rsplit("/", 1)[-1]
        ext = name.rsplit(".", 1)[-1] if "." in name and not name.startswith("!") else ""
        hashes = {alg: value for alg, value in doc.hashes}
        # WHY: a time that names no UTC instant sorts after the instants, by the digits the evidence holds.
        times = sorted(set(doc.times), key=lambda item: (item.millis is None, item.millis or 0, item.wall, item.label)) or [DocTime(None, "")]
        primary = self.next_id
        size = self._indexed_integer("size", doc.size)
        fields = doc.fields
        if size is None and doc.size is not None:
            fields = {**fields, "size_raw": str(doc.size), "size_status": "outside-integer-range"}
        if is_invalid_unicode(display_path):
            fields = {INVALID_UNICODE_FIELD: True, ORIGINAL_PATH_FIELD: display_path, **fields}
        fields_json = capped_fields_json(fields) if fields else "{}"
        for position, (millis, label, labels, wall) in enumerate(times):
            doc_id = self.next_id
            self.next_id += 1
            extra = [item for item in labels if item != label]
            self.docs.append(
                (
                    doc_id,
                    primary,
                    doc.collection,
                    doc.kind,
                    doc.locator,
                    doc.analysis_id,
                    doc.domain,
                    doc.artifact_type,
                    nfc(doc.title)[:512],
                    display_path,
                    fold_path,
                    path2[:2048],
                    path2_fold[:2048],
                    ext[:16],
                    size,
                    millis,
                    wall[:64],
                    label,
                    ts_family(label) if label else "",
                    ",".join(extra),
                    nfc(doc.actor)[:256],
                    doc.actor_sid[:128],
                    nfc(doc.computer)[:256],
                    hashes.get("md5", ""),
                    hashes.get("sha1", ""),
                    hashes.get("sha256", ""),
                    text if position == 0 else None,
                    ",".join(data_lines) if position == 0 else "",
                    fields_json if position == 0 else "{}",
                    doc.deleted,
                    doc.sig_mismatch,
                    doc.in_archive,
                    0,
                    truncated,
                )
            )
            self.row_count += 1
        if self.fts_inline:
            self.fts.append((primary, text))
        self.fields.extend((primary, name, value, self._indexed_integer(name, value_int)) for name, value, value_int in doc.search_fields)
        self.hashes.extend((alg, value, primary) for alg, value in doc.hashes)
        if doc.file_hashes:
            # WHY: provenance: every mail of a mailbox names the hash of that one file, and its rows follow each other.
            if self._hashed_file[0] != display_path:
                self._hashed_file = (display_path, set())
            new = [value for value in doc.file_hashes if value not in self._hashed_file[1]]
            self._hashed_file[1].update(new)
            self.fields.extend((primary, FILE_HASH_FIELD, f"{display_path}\n{value}", None) for value in new)
        self.doc_count += 1
        size_bytes = len(text.encode("utf-8", "surrogatepass"))
        self.text_bytes += size_bytes
        self.pending_bytes += size_bytes
        self.by_domain[doc.domain] += 1
        if len(self.docs) >= BATCH_ROWS or self.pending_bytes >= BATCH_TEXT_BYTES:
            self.flush()

    def flush(self) -> None:
        self.pending_bytes = 0
        if self.docs:
            self.connection.executemany(DOC_INSERT, self.docs)
            self.docs.clear()
        if self.fields:
            self.connection.executemany("INSERT INTO search_field(doc_id, name, value_fold, value_int) VALUES (?, ?, ?, ?)", self.fields)
            self.fields.clear()
        if self.hashes:
            self.connection.executemany("INSERT INTO search_hash(algorithm, value, doc_id) VALUES (?, ?, ?)", self.hashes)
            self.hashes.clear()
        if self.fts:
            self.connection.executemany("INSERT INTO search_text(rowid, text) VALUES (?, ?)", self.fts)
            self.fts.clear()


# ---------------------------------------------------------------------------
# build
# ---------------------------------------------------------------------------


@dataclass
class BuildHooks:
    """Progress/cancel callbacks of a build (the analysis runner adapts its context)."""

    set_total: Callable[[int], None] = lambda total: None
    advance: Callable[[str], None] = lambda message: None
    check_cancel: Callable[[], None] = lambda: None


def _registry_offset(row: Mapping[str, object]) -> dt.timedelta | None:
    details = row.get("details") if isinstance(row.get("details"), Mapping) else {}
    minutes = details.get("utc_offset_minutes")
    if isinstance(minutes, int) and not isinstance(minutes, bool) and abs(minutes) <= 14 * 60:
        return dt.timedelta(minutes=minutes)
    return parse_offset(details.get("utc_offset"))


def _zone_meta(ctx_zone: Mapping[str, object] | None, timeline_zone: Mapping[str, object] | None, offset: dt.timedelta | None) -> dict[str, str]:
    """``tz_name`` of an evidence zone with daylight saving, else the note that its change is not applied."""
    fields = ctx_zone or timeline_zone or {}
    if offset is None or fields.get("dynamic_daylight_time_disabled") == 1:
        return {"tz_name": "", "tz_note": ""}
    name = daylight_zone_name(fields.get("time_zone_key_name") or fields.get("name"))
    unapplied = not name and isinstance(fields.get("daylight_start"), Mapping)
    note = f"증거 시간대의 서머타임 전환을 반영하지 못해 UTC{format_offset(offset)} 고정으로 계산했습니다" if unapplied else ""
    return {"tz_name": name, "tz_note": note}


def _timeline_zone(path: Path | None) -> Mapping[str, object] | None:
    if path is None or not path.is_file():
        return None
    try:
        from ..json_stream import read_member

        summary = read_member(path, "summary")
    except (JsonStreamError, OSError, ValueError, KeyError):
        return None
    zone = summary.get("timezone") if isinstance(summary, Mapping) else None
    evidence = zone.get("evidence_timezone") if isinstance(zone, Mapping) else None
    return evidence if isinstance(evidence, Mapping) else None


def _timeline_offset(path: Path | None) -> dt.timedelta | None:
    evidence = _timeline_zone(path)
    if evidence is None:
        return None
    # WHY: utc_offset comes from ActiveTimeBias; Bias alone leaves out daylight saving and moves a wall-clock timestamp by an hour.
    active = parse_offset(evidence.get("utc_offset"))
    if active is None and isinstance(evidence.get("bias_minutes"), int):
        return dt.timedelta(minutes=-int(evidence["bias_minutes"]))
    return active


def _shared_values(head: Mapping[str, object], large: set[str]) -> dict[str, dict[str, str]]:
    """Per large artifact type, the values its profile holds for all rows (no parser boilerplate)."""
    profiles = head.get(PROFILES_PAYLOAD_KEY) if isinstance(head.get(PROFILES_PAYLOAD_KEY), Mapping) else {}
    found: dict[str, dict[str, str]] = {}
    for name in large:
        profile = profiles.get(name)
        details = profile.get("details") if isinstance(profile, Mapping) else None
        for key, value in details.items() if isinstance(details, Mapping) else ():
            text = _usable_text(value) if isinstance(value, str) and not is_noise_key(str(key)) else None
            if text is not None:
                found.setdefault(name, {})[str(key)] = plain_text(text[:VALUE_MAX_CHARS])
    return found


def _write_kind(writer: IndexWriter, ctx: BuildContext, kind: str, path: Path, hooks: BuildHooks, sources: dict[str, object]) -> None:
    head_signature = source_signature(path)
    if head_signature is None:
        ctx.skipped["missing-output"] += 1
        ctx.rows_not_read(kind, 1)
        return
    sources[str(path)] = head_signature
    shared: dict[str, dict[str, str]] = {}
    recorded = 0
    try:
        kind_head = read_artifact_output_head(path)
        large = large_types(kind_head)
        shared = _shared_values(kind_head, large)
        if kind_head.get("records_path") or kind_head.get("records_file"):
            recorded = payload_record_count(kind_head)
    except (JsonStreamError, OSError, ValueError):
        large = set()
    count = invalid = 0
    for record_index, row, text in iter_kind_output(path):
        count += 1
        if count % CANCEL_EVERY_ROWS == 0:
            hooks.check_cancel()
        if row is None:
            ctx.skipped["invalid-record"] += 1
            invalid += 1
            continue
        if kind == "windows-registry" and ctx.tz_offset is None and row.get("artifact_type") == "windows-timezone":
            ctx.tz_offset = _registry_offset(row)
            ctx.zone_fields = row["details"] if ctx.tz_offset is not None else None
        if str(row.get("artifact_type") or "") in large:
            ctx.row_text_cap, ctx.row_list_cap = ARTIFACT_TEXT_MAX_CHARS, LIST_MAX_ITEMS
        else:
            ctx.row_text_cap, ctx.row_list_cap = SMALL_TYPE_TEXT_MAX_CHARS, SMALL_TYPE_LIST_MAX_ITEMS
        docs = flatten_artifact_row(ctx, kind, record_index, row, text)
        if values := shared.pop(str(row.get("artifact_type") or ""), None):
            shown = fold(plain_text("\n".join(part for doc in docs for part in (doc.title, doc.path, *doc.body))))
            if left_out := {name: value for name, value in values.items() if fold(value) not in shown}:
                ctx.shared_values[str(row["artifact_type"])] = left_out
        for doc in docs:
            writer.add(doc)
    ctx.rows_not_read(kind, max(recorded, count) - (count - invalid))
    try:
        head = read_artifact_output_head(path)
        records = resolve_records_path(head, path)
        if records is not None:
            signature = source_signature(records)
            if signature is not None:
                sources[str(records)] = signature
    except (JsonStreamError, OSError, ValueError):
        pass


def _write_analysis(writer: IndexWriter, ctx: BuildContext, analysis: Mapping[str, object], hooks: BuildHooks) -> int:
    analysis_id = str(analysis["analysis_id"])
    rows_path = ctx.output_dir / "analyses" / analysis_id / "rows.jsonl"
    recorded = int(analysis.get("row_count") or 0)
    if not rows_path.is_file():
        ctx.rows_not_read(f"분석 {analysis_id}", recorded)
        return 0
    written = 0
    for index, row in iter_jsonl_rows(rows_path, limit=recorded):
        if index % CANCEL_EVERY_ROWS == 0:
            hooks.check_cancel()
        if row is None:
            ctx.skipped["invalid-record"] += 1
            continue
        writer.add(flatten_analysis_row(ctx, analysis_id, str(analysis.get("kind") or ""), index, row))
        written += 1
    ctx.rows_not_read(f"분석 {analysis_id}", recorded - written)
    return written


def _collect_doc_meta(ctx: BuildContext, path: Path | None, hooks: BuildHooks) -> None:
    if path is None or not path.is_file():
        return
    for position, (_index, row, _text) in enumerate(iter_kind_output(path)):
        if position % CANCEL_EVERY_ROWS == 0:
            hooks.check_cancel()
        if row is None or row.get("artifact_type") != "document-metadata-risk":
            continue
        details = row.get("details") if isinstance(row.get("details"), Mapping) else {}
        meta = document_meta(details)
        source = str(details.get("source_path") or row.get("path") or "")
        if meta and source:
            ctx.doc_meta.setdefault(os.path.normcase(source), meta)
