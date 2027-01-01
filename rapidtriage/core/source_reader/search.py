"""Bounded text and SQLite search inside one source."""

from __future__ import annotations

import codecs
import contextlib
import datetime as dt
import hashlib
import re
import sqlite3
from bisect import bisect_right
from collections.abc import Generator, Mapping, Sequence
from itertools import accumulate, islice
from pathlib import Path
from typing import BinaryIO, NamedTuple

from ..doc_text import detect_and_decode_text
from ..docs.redaction import MASKED_CELL_SNIPPET, MASKED_HIT_SNIPPET, MaskedText
from ..sqlite_snapshot import open_sqlite_snapshot
from ..textnorm import FoldedText, first_hits, normalize_nfc
from ..zip_members import SourceReadError
from .constants import (
    DEFAULT_MAX_HEX_BYTES,
    DEFAULT_SOURCE_SEARCH_BYTES,
    MAX_SOURCE_READ_TEXT_CHARS,
    MAX_SOURCE_SEARCH_BYTES,
)
from .locate import parse_archived_source_request
from .previews import build_archived_source_preview
from .read import run_source_read
from .sqlite_tables import (
    decode_sqlite_text,
    is_sqlite_text_type,
    quote_sqlite_identifier,
    sqlite_holds_text,
    sqlite_table_rowid_name,
    sqlite_text_only_sql,
)
from .values import (
    int_or_default,
    is_probably_binary,
    is_probably_binary_bytes,
    normalize_limit,
)

_CHARACTER_LOOKBACK_BYTES = 4096
_ESCAPED_BYTE = re.compile("[\udc80-\udcff]")
_MAX_CHARACTER_BYTES = 12  # WHY: evidence from macOS holds a Hangul syllable as up to three characters of three bytes; UTF-32 needs 3 x 4.
# WHY: evidence: a secret the window cuts (a key block without its first line, half a recovery password) is only recognised
# with the bytes around it, so this much is read on both sides, as the console does.
_REDACTION_MARGIN_BYTES = 64 * 1024


def run_source_search(
    run_summary: Mapping[str, object] | Path,
    raw_path: str,
    keywords: Sequence[str],
    *,
    limit: int = 100,
    context: int = 120,
    max_chars: int = MAX_SOURCE_READ_TEXT_CHARS,
    byte_offset: int = 0,
    max_search_bytes: int = DEFAULT_SOURCE_SEARCH_BYTES,
    sqlite_row_scan_limit: int = 5_000,
) -> dict[str, object]:
    normalized = [normalize_nfc(item.strip()).lower() for item in keywords if item.strip()]
    if not normalized:
        raise SourceReadError("at least one keyword is required")
    source_payload = run_source_read(
        run_summary,
        raw_path,
        include_hashes=False,
        max_chars=max_chars,
        hex_bytes=DEFAULT_MAX_HEX_BYTES,
    )
    preview = source_payload.get("preview")
    if not isinstance(preview, Mapping):
        raise SourceReadError("source-read preview is missing")
    source_path = Path(str(source_payload.get("path") or ""))
    is_archive_entry = bool(source_payload.get("archive_entry"))
    is_sqlite_candidate = (
        not is_archive_entry
        and source_path.suffix.lower() in {".db", ".sqlite", ".sqlite3"}
        and source_path.is_file()
    )
    if is_sqlite_candidate:
        matches, sqlite_summary = search_sqlite_source(
            source_path,
            normalized,
            relative_path=str(source_payload.get("relative_path") or raw_path),
            limit=limit,
            context=context,
            row_scan_limit=sqlite_row_scan_limit,
        )
        searchable = True
        search_mode = "bounded-sqlite-table-scan"
    elif can_stream_search_source(source_path, preview):
        matches, stream_summary = search_plain_text_source_stream(
            source_path,
            normalized,
            relative_path=str(source_payload.get("relative_path") or raw_path),
            limit=limit,
            context=context,
            byte_offset=byte_offset,
            max_search_bytes=max_search_bytes or max_chars,
        )
        searchable = stream_summary["stream_status"] == "searched"
        sqlite_summary = stream_summary
        search_mode = "bounded-plain-text-stream"
    else:
        searchable = preview.get("preview_type") == "text"
        text = str(preview.get("text") or "") if searchable else ""
        masked = None
        archive_request = parse_archived_source_request(raw_path) if preview.get("redacted") else None
        if archive_request:
            # WHY: evidence: hits and their offsets are those of the member's own text; only the snippets are masked.
            own, entry = build_archived_source_preview(
                source_path,
                entry_name=archive_request["entry_name"],
                max_chars=int(source_payload["size"]),
                hex_bytes=DEFAULT_MAX_HEX_BYTES,
            )
            text = str(own["text"])
            masked = MaskedText(Path(str(entry["archive_entry_name"])), text)
        matches = search_preview_text(
            text,
            normalized,
            relative_path=str(source_payload.get("relative_path") or raw_path),
            limit=limit,
            context=context,
            masked=masked,
        ) if searchable else []
        sqlite_summary = {}
        search_mode = "bounded-source-read-preview"
    normalized_limit = normalize_limit(limit, default=100, maximum=10_000)
    return {
        "command": "source-search",
        "profile_version": "source-search-cli-v1",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "run_summary": source_payload.get("run_summary", ""),
        "path": source_payload.get("path", ""),
        "relative_path": source_payload.get("relative_path", raw_path),
        "container_relative_path": source_payload.get("container_relative_path", ""),
        "name": source_payload.get("name", ""),
        "extension": source_payload.get("extension", ""),
        "size": source_payload.get("size", 0),
        "archive_entry": source_payload.get("archive_entry", {}),
        "keywords": normalized,
        "searchable": searchable,
        "truncated": bool(preview.get("truncated"))
        or len(matches) >= normalized_limit
        or bool(sqlite_summary.get("sqlite_scan_truncated")),
        "summary": {
            "match_count": len(matches),
            "limit": normalized_limit,
            "context": normalize_limit(context, default=120, maximum=2_000),
            "search_mode": search_mode,
            "zip_entry_search": is_archive_entry,
            **sqlite_summary,
        },
        "matches": matches,
        "source_locator": source_payload.get("source_locator", {}),
        "source_citation_package": source_payload.get("source_citation_package", {}),
        "reportability_decision": {
            "decision": "source-search-hit-is-review-lead-not-standalone-proof",
            "allowed_use": "current-file-keyword-hit-context",
            "required_before_report": [
                "open source-read/source viewer for the same locator",
                "record review status and analyst note",
                "cite path plus line/offset and preserve container provenance",
            ],
        },
    }


def can_stream_search_source(source_path: Path, preview: object) -> bool:
    if source_path.suffix.lower() in {".db", ".sqlite", ".sqlite3"}:
        return False
    if not source_path.is_file():
        return False
    if isinstance(preview, Mapping) and preview.get("container_type") == "zip":
        return False
    return not is_probably_binary(source_path)


def _read_text_window(handle: BinaryIO, head: bytes, offset: int, size: int, margin: int) -> tuple[int, bytes, bytes, str, bool]:
    """``(offset, window, up to margin following bytes, codec, damaged)`` of the text file that starts with ``head``.

    ``damaged``: the window is neither whole UTF-8 nor whole CP949.

    The codec is the one the document reader chooses for ``head``. ``offset`` moves back to the start of the
    character it falls into. CP949 names no character starts, so they are counted from the last byte before
    ``offset`` that is never half of a character (below 0x41).
    """
    codec = detect_and_decode_text(head, final=False)[1]
    if codec in {"utf-16", "utf-32"}:
        codec += "-be" if head[:2] in {b"\xfe\xff", b"\x00\x00"} else "-le"
    elif codec == "utf-8-sig":
        codec = "utf-8"
    size = max(4, size)
    left = max(0, offset - _CHARACTER_LOOKBACK_BYTES)
    handle.seek(left)
    data = handle.read(offset - left + size + margin)
    before, window = data[: offset - left], data[offset - left :]
    damage = 0
    if codec in {"utf-8", "cp949"}:
        # WHY: logs mix encodings; evidence that starts as ASCII or UTF-8 can go on in CP949.
        damage = _damage(before, window, codec)
        other = "cp949" if codec == "utf-8" else "utf-8"
        if damage and (other_damage := _damage(before, window, other)) < damage:
            codec, damage = other, other_damage
        back = _cut_character_bytes(before, codec)
    else:
        back = offset % (4 if codec.startswith("utf-32") else 2)
    window = before[len(before) - back :] + window
    return offset - back, window[: back + size], window[back + size :], codec, damage > 0


def _cut_character_bytes(before: bytes, codec: str) -> int:
    """How many last bytes of ``before`` begin a character that goes on behind it."""
    if codec == "cp949":
        start = next((index + 1 for index in range(len(before) - 1, -1, -1) if before[index] < 0x41), 0)
        before = before[start:]
    else:
        before = before[-3:]
    decoder = codecs.getincrementaldecoder(codec)(errors="replace")
    decoder.decode(before)
    return len(decoder.getstate()[0])


def _damage(before: bytes, window: bytes, codec: str) -> int:
    back = _cut_character_bytes(before, codec)
    data = before[len(before) - back :] + window
    return codecs.getincrementaldecoder(codec)(errors="replace").decode(data).count("\ufffd")


class _MixedLine(NamedTuple):
    """A line read in the encoding that damages it less, and as the ``other`` one reads it (the same for UTF-8)."""

    raw: bytes
    text: str
    codec: str
    other: str
    other_codec: str

    def offsets_in_text(self) -> Generator[int, int, None]:
        """Sent offsets of ``other`` in rising order, yields where in ``text`` their bytes are.

        The line is read once for all of them: a file without line ends is one line of the whole window.
        """
        escaped = self.raw.decode(self.other_codec, "surrogateescape")
        decoder = codecs.getincrementaldecoder(self.codec)(errors="replace")
        position = size = length = 0
        cut = b""
        while True:
            other_offset = yield length + len(cut.decode(self.codec, "replace"))
            step = len(escaped[position:other_offset].encode(self.other_codec, "surrogateescape"))
            length += len(decoder.decode(self.raw[size : size + step]))
            position, size, cut = other_offset, size + step, decoder.getstate()[0]


def _read_mixed_line(raw: bytes) -> _MixedLine:
    text, codec, other_codec = raw.decode("utf-8", "replace"), "utf-8", "cp949"
    if "\ufffd" not in text:
        return _MixedLine(raw, text, codec, text, codec)
    korean = raw.decode("cp949", "replace")
    if korean.count("\ufffd") < text.count("\ufffd"):
        text, codec, other_codec = korean, "cp949", "utf-8"
    # WHY: this handler keeps each undecodable byte of the evidence as one character, so a match is traced to its bytes.
    other = _ESCAPED_BYTE.sub("\ufffd", raw.decode(other_codec, "surrogateescape"))
    return _MixedLine(raw, text, codec, other, other_codec)


class _Surroundings(NamedTuple):
    """The file a window is read from, and its text on both sides of the window."""

    path: Path
    before: str
    after: str


def _search_mixed_text(
    blob: bytes, following: bytes, keywords: Sequence[str], *, around: _Surroundings, relative_path: str, limit: int, context: int
) -> tuple[list[dict[str, object]], int, str]:
    """``(matches that start in blob, bytes of blob read, encodings)`` of a window no single encoding reads.

    Each line is read on its own and searched in both encodings: the single bytes of another code page (a cp1252
    quote) take the letter behind them along in CP949. Offsets are those of the reading with less damage.
    """
    lines = [_read_mixed_line(raw) for raw in (blob + following).split(b"\n")]
    last = blob.count(b"\n")
    decoder = codecs.getincrementaldecoder(lines[last].codec)(errors="replace")
    inside = decoder.decode(blob[blob.rfind(b"\n") + 1 :], not following)
    starts = list(accumulate((len(line.text) + 1 for line in lines), initial=0))
    other_starts = list(accumulate((len(line.other) + 1 for line in lines), initial=0))
    stop = starts[last] + len(inside)

    def search(text: str, *, stop: int) -> list[dict[str, object]]:
        masked = MaskedText(around.path, around.before + text + around.after)
        return search_preview_text(
            text, keywords, relative_path=relative_path, limit=limit, context=context, stop=stop, masked=masked, shift=len(around.before)
        )

    matches = search("\n".join(line.text for line in lines), stop=stop)
    found = {(match["keyword"], match["offset"]) for match in matches}
    current = -1
    for match in search("\n".join(line.other for line in lines), stop=other_starts[last + 1]):
        number = bisect_right(other_starts, int(match["offset"])) - 1
        line_offset = int(match["offset"]) - other_starts[number]
        if lines[number].other is not lines[number].text:
            if number != current:
                current, offsets = number, lines[number].offsets_in_text()
                next(offsets)
            line_offset = offsets.send(line_offset)
        offset = starts[number] + line_offset
        if offset < stop and (match["keyword"], offset) not in found:
            matches.append({**match, "match_id": _match_id(relative_path, str(match["keyword"]), offset), "offset": offset, "line_offset": line_offset})
    matches.sort(key=lambda match: int(match["offset"]))
    used = sorted({line.codec for line in lines if not line.raw.isascii()})
    return matches[: normalize_limit(limit, default=100, maximum=10_000)], len(blob) - len(decoder.getstate()[0]), "+".join(used)


def search_plain_text_source_stream(
    source_path: Path,
    keywords: Sequence[str],
    *,
    relative_path: str,
    limit: int,
    context: int,
    byte_offset: int,
    max_search_bytes: int,
) -> tuple[list[dict[str, object]], dict[str, object]]:
    """Matches in one byte window of a text file; secrets are masked in their snippets as in the file's text."""
    normalized_offset = max(0, int_or_default(byte_offset, 0))
    normalized_bytes = normalize_limit(
        max_search_bytes,
        default=DEFAULT_SOURCE_SEARCH_BYTES,
        maximum=MAX_SOURCE_SEARCH_BYTES,
    )
    try:
        total_size = source_path.stat().st_size
        with source_path.open("rb") as handle:
            head = handle.read(DEFAULT_SOURCE_SEARCH_BYTES)
            normalized_offset, blob, following, codec, damaged = _read_text_window(
                handle, head, min(normalized_offset, total_size), normalized_bytes, _MAX_CHARACTER_BYTES * max(map(len, keywords), default=0)
            )
            left = max(0, normalized_offset - _REDACTION_MARGIN_BYTES)
            handle.seek(left)
            before = handle.read(normalized_offset - left).decode(codec, "replace")
            handle.seek(normalized_offset + len(blob) + len(following))
            after = handle.read(_REDACTION_MARGIN_BYTES)
    except OSError as exc:
        return [], {
            "plain_text_stream_search": True,
            "stream_status": f"read-failed: {exc}",
            "byte_offset": normalized_offset,
            "bytes_read": 0,
            "max_search_bytes": normalized_bytes,
            "next_byte_offset": normalized_offset,
            "stream_truncated": False,
        }

    if codec[:6] not in {"utf-16", "utf-32"} and is_probably_binary_bytes(blob):
        return [], {
            "plain_text_stream_search": True,
            "stream_status": "binary-window-skipped",
            "byte_offset": normalized_offset,
            "bytes_read": len(blob),
            "max_search_bytes": normalized_bytes,
            "next_byte_offset": min(total_size, normalized_offset + len(blob)),
            "stream_truncated": normalized_offset + len(blob) < total_size,
        }

    # WHY: a character or keyword of the evidence that the window's end cuts is read to its end; one that starts
    # behind the end is found by the next window.
    if damaged:
        if following and b"\n" in blob:
            cut = blob.rindex(b"\n") + 1
            blob, following = blob[:cut], blob[cut:] + following
        around = _Surroundings(source_path, before, after.decode(codec, "replace"))
        matches, length, codec = _search_mixed_text(
            blob, following, keywords, around=around, relative_path=relative_path, limit=limit, context=context
        )
        blob = blob[:length]
    else:
        decoder = codecs.getincrementaldecoder(codec)(errors="replace")
        inside = decoder.decode(blob, not following)
        masked = MaskedText(source_path, before + (blob + following + after).decode(codec, "replace"))
        blob = blob[: len(blob) - len(decoder.getstate()[0])]
        matches = search_preview_text(
            inside + decoder.decode(following, final=True),
            keywords,
            relative_path=relative_path,
            limit=limit,
            context=context,
            stop=len(inside),
            masked=masked,
            shift=len(before),
        )
    for match in matches:
        local_offset = int_or_default(match.get("offset"), 0)
        match["offset"] = normalized_offset + local_offset
        match["window_offset"] = local_offset
        match["byte_offset"] = normalized_offset
        match["citation"] = (
            f"{relative_path} byte-window {normalized_offset} offset {match['offset']} "
            f"keyword {match['keyword']}"
        )
        match["source_path"] = relative_path

    next_offset = min(total_size, normalized_offset + len(blob))
    return matches, {
        "plain_text_stream_search": True,
        "stream_status": "searched",
        "byte_offset": normalized_offset,
        "bytes_read": len(blob),
        "max_search_bytes": normalized_bytes,
        "next_byte_offset": next_offset,
        "text_encoding": codec,
        "stream_truncated": next_offset < total_size,
        "offset_semantics": "decoded-character-offset-from-byte-window",
    }


def _match_id(relative_path: str, keyword: str, offset: int) -> str:
    return hashlib.sha256(f"{relative_path}:{keyword}:{offset}".encode("utf-8", "surrogatepass")).hexdigest()[:16]


def search_preview_text(
    text: str,
    keywords: Sequence[str],
    *,
    relative_path: str,
    limit: int,
    context: int,
    stop: int | None = None,
    masked: MaskedText | None = None,
    shift: int = 0,
    masked_hit: str = MASKED_HIT_SNIPPET,
) -> list[dict[str, object]]:
    """Matches of ``keywords`` in ``text`` that start before ``stop`` (``None``: anywhere).

    ``masked`` holds ``text`` from its place ``shift`` on, with what the file has around it: the snippets are taken
    from its masked form, and ``masked_hit`` stands for one that a secret covers or crosses. Everything else of a
    match is that of ``text``."""
    normalized_limit = normalize_limit(limit, default=100, maximum=10_000)
    normalized_context = normalize_limit(context, default=120, maximum=2_000)
    folded = FoldedText(text)
    matches: list[dict[str, object]] = []
    for offset, end, keyword in islice(first_hits(folded, keywords), normalized_limit):
        if stop is not None and offset >= stop:
            break
        line = text.count("\n", 0, offset) + 1
        line_start = text.rfind("\n", 0, offset) + 1
        before, after = min(offset, normalized_context), min(len(text) - end, normalized_context)
        source, place = text, offset
        if masked is not None and masked.shown is not masked.text:
            source, place = masked.shown, masked.place(offset + shift, end + shift)
        matches.append(
            {
                "match_id": _match_id(relative_path, keyword, offset),
                "keyword": keyword,
                "line": line,
                "offset": offset,
                "line_offset": offset - line_start,
                "snippet": masked_hit
                if place is None
                else source[max(0, place - before) : place + end - offset + after].replace("\n", "\\n"),
                "citation": f"{relative_path} line {line} offset {offset} keyword {keyword}",
                "source_path": relative_path,
            }
        )
    return matches


def search_sqlite_source(
    source_path: Path,
    keywords: Sequence[str],
    *,
    relative_path: str,
    limit: int,
    context: int,
    row_scan_limit: int = 5_000,
) -> tuple[list[dict[str, object]], dict[str, object]]:
    normalized_limit = normalize_limit(limit, default=100, maximum=10_000)
    normalized_context = normalize_limit(context, default=120, maximum=2_000)
    max_rows = normalize_limit(row_scan_limit, default=5_000, maximum=100_000)
    matches: list[dict[str, object]] = []
    scanned_tables = 0
    scanned_rows = 0
    searchable_columns = 0
    scan_truncated = False
    provenance: dict[str, object] = {}
    with contextlib.ExitStack() as stack:
        try:
            connection = stack.enter_context(open_sqlite_snapshot(source_path, provenance=provenance))
        except sqlite3.Error as exc:
            return [], {
                "sqlite_search": True,
                "sqlite_status": f"open-failed: {exc}",
                "sqlite_scanned_tables": 0,
                "sqlite_scanned_rows": 0,
                "sqlite_searchable_columns": 0,
            }
        connection.text_factory = decode_sqlite_text
        try:
            table_rows = connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite!_%' ESCAPE '!' ORDER BY name"
            ).fetchall()
        except sqlite3.Error as exc:
            return [], {
                "sqlite_search": True,
                "sqlite_status": f"schema-read-failed: {exc}",
                "sqlite_scanned_tables": 0,
                "sqlite_scanned_rows": 0,
                "sqlite_searchable_columns": 0,
            }
        for table_row in table_rows:
            if len(matches) >= normalized_limit or scanned_rows >= max_rows:
                scan_truncated = True
                break
            table = str(table_row["name"])
            row_budget = max_rows - scanned_rows
            columns = sqlite_searchable_columns(connection, table, max_rows=row_budget)
            if not columns:
                scan_truncated = scan_truncated or _sqlite_has_more_rows(connection, table, row_budget)
                continue
            scanned_tables += 1
            searchable_columns += len(columns)
            select_columns = ", ".join(
                quote_sqlite_identifier(column) if is_text else sqlite_text_only_sql(column) for column, is_text in columns.items()
            )
            rowid_name = sqlite_table_rowid_name(connection, table)
            rowid_select = f"{rowid_name} AS __rapid_rowid, " if rowid_name else ""
            try:
                rows = connection.execute(
                    f"SELECT {rowid_select}{select_columns} "
                    f"FROM {quote_sqlite_identifier(table)} LIMIT ?",
                    (row_budget + 1,),
                )
            except sqlite3.Error:
                continue
            try:
                for row in rows:
                    if scanned_rows >= max_rows:
                        scan_truncated = True
                        break
                    scanned_rows += 1
                    rowid = row["__rapid_rowid"] if rowid_name else ""
                    for column in columns:
                        value = row[column]
                        if value is None:
                            continue
                        text = str(value)
                        for match in search_preview_text(
                            text,
                            keywords,
                            relative_path=relative_path,
                            limit=normalized_limit - len(matches),
                            context=normalized_context,
                            # WHY: evidence: the value is masked by what it holds, not by the name of the database file.
                            masked=MaskedText(Path(), text),
                            masked_hit=MASKED_CELL_SNIPPET,
                        ):
                            match.update(
                                {
                                    "table": table,
                                    "column": column,
                                    "rowid": rowid,
                                    "citation": (
                                        f"{relative_path} table {table} rowid {rowid} "
                                        f"column {column} offset {match['offset']} keyword {match['keyword']}"
                                    ),
                                    "source_path": relative_path,
                                }
                            )
                            matches.append(match)
                            if len(matches) >= normalized_limit:
                                break
                        if len(matches) >= normalized_limit:
                            break
                    if len(matches) >= normalized_limit:
                        scan_truncated = True
                        break
            finally:
                # A mid-iteration cursor keeps the snapshot file locked on
                # Windows and breaks tempdir cleanup; always finalize it.
                rows.close()
    return matches[:normalized_limit], {
        "sqlite_search": True,
        "sqlite_status": "searched",
        "sqlite_scanned_tables": scanned_tables,
        "sqlite_scanned_rows": scanned_rows,
        "sqlite_searchable_columns": searchable_columns,
        "sqlite_row_scan_limit": max_rows,
        "sqlite_scan_truncated": scan_truncated,
        "sqlite_snapshot": provenance,
    }


def _sqlite_has_more_rows(connection: sqlite3.Connection, table: str, rows: int) -> bool:
    try:
        return connection.execute(f"SELECT 1 FROM {quote_sqlite_identifier(table)} LIMIT 1 OFFSET ?", (rows,)).fetchone() is not None
    except sqlite3.Error:
        return True


def sqlite_searchable_columns(connection: sqlite3.Connection, table: str, *, max_rows: int) -> dict[str, bool]:
    """Column -> whether its declared type is a text type; empty when the table has no text to search.

    A table without a text type is searched only when one of its first ``max_rows`` rows holds text,
    so tables of numbers do not use up the row limit.
    """
    try:
        rows = connection.execute(f"PRAGMA table_info({quote_sqlite_identifier(table)})").fetchall()
        columns = {str(row[1]): is_sqlite_text_type(str(row[2] or "")) for row in rows}
        if columns and not any(columns.values()) and not sqlite_holds_text(connection, table, list(columns), max_rows=max_rows):
            return {}
    except sqlite3.Error:
        return {}
    return columns
