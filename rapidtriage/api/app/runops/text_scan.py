"""Keyword scans over text, plain-text files, binary files and byte windows."""

from __future__ import annotations

import codecs
import heapq
import io
import re
import unicodedata
from collections.abc import Iterator, Mapping, Sequence
from itertools import islice
from pathlib import Path
from typing import BinaryIO, NamedTuple

from ....core.doc_text import decode_text_bytes, detect_and_decode_text
from ....core.docs import redact_document_text
from ....core.docs.redaction import MASKED_HIT_SNIPPET, MaskedText, secret_spans
from ....core.textnorm import (
    FoldedText,
    first_hits,
    normalize_nfc,
    normalize_search_term,
)
from ..constants import SOURCE_TEXT_MAX_BYTES, SOURCE_TEXT_REDACTION_MARGIN_BYTES
from ..helpers import optional_int_for_api
from ..search import masked_snippet_around, snippet_around

# WHY: evidence logs can be many GB; one step (plus margins) of source bytes is in memory at a time.
TEXT_SCAN_STEP_BYTES = 1024 * 1024
# WHY: a digit, space or line end (any byte below 0x41) is never half of a CP949 or UTF-8 character.
_CHARACTER_BREAK = re.compile(rb"[\x00-\x40]")
_REPLACED = re.compile("\ufffd")
_LONE_SURROGATE = re.compile("[\ud800-\udfff]")
# WHY: evidence bytes around a binary hit, in which a whole private key block (3 KB for RSA-4096) is recognised.
_BINARY_SECRET_MARGIN_BYTES = 16 * 1024


def source_terms(keywords: Sequence[str]) -> list[str]:
    """One resume position per distinct normalized term, in input order."""
    terms: dict[str, str] = {}
    for item in keywords:
        term = normalize_nfc(item.strip()).lower()
        if term:
            terms.setdefault(normalize_search_term(term), term)
    return list(terms.values())


def search_text_content(
    text: str, keywords: Sequence[str], *, limit: int, context: int, redaction_path: Path | None = None
) -> list[dict[str, object]]:
    """Matches in ``text``; with ``redaction_path`` their snippets are masked as the text of that file is."""
    matches: list[dict[str, object]] = []
    masked = None if redaction_path is None else MaskedText(redaction_path, text)
    folded = FoldedText(text)
    for begin, end, keyword in islice(first_hits(folded, keywords), limit):
        matches.append(
            {
                "keyword": keyword,
                "line": text.count("\n", 0, begin) + 1,
                "offset": begin,
                "snippet": snippet_around(text, begin, end - begin, context=context)
                if masked is None
                else masked_snippet_around(masked, begin, end, context=context, hidden=MASKED_HIT_SNIPPET),
            }
        )
    return matches


def search_plain_text_file(
    source_path: Path,
    keywords: Sequence[str],
    *,
    limit: int,
    context: int,
) -> tuple[list[dict[str, object]], bool]:
    matches: list[dict[str, object]] = []
    truncated = False
    text = redact_document_text(source_path, decode_text_bytes(source_path.read_bytes()))
    with io.StringIO(text, newline=None) as handle:
        for line_number, line in enumerate(handle, start=1):
            for begin, end, keyword in first_hits(FoldedText(line), keywords):
                matches.append(
                    {
                        "keyword": keyword,
                        "line": line_number,
                        "offset": begin,
                        "snippet": snippet_around(line.rstrip("\n"), begin, end - begin, context=context),
                    }
                )
                if len(matches) >= limit:
                    truncated = True
                    return matches, truncated
    return matches, truncated


def _secret_bytes(data: bytes, start: int, stop: int) -> set[int]:
    """Places in ``data[start:stop]`` that belong to a secret, in one-byte or UTF-16 text."""
    left = max(0, start - _BINARY_SECRET_MARGIN_BYTES)
    window = data[left : stop + _BINARY_SECRET_MARGIN_BYTES]
    found: set[int] = set()
    for step, first in ((1, 0), (2, 0), (2, 1)):
        for begin, end in secret_spans(window[first::step].decode("latin-1")):
            found.update(range(max(start, left + first + begin * step), min(stop, left + first + end * step)))
    return found


def _byte_match(data: bytes, offset: int, keyword: str, needle: bytes, *, context: int) -> dict[str, object]:
    """The match of ``needle`` at ``data[offset]``; bytes of a secret are ``X`` in its text and ``**`` in its hex."""
    start = max(0, offset - context)
    snippet = data[start : min(len(data), offset + len(needle) + context)]
    secret = _secret_bytes(data, start, start + len(snippet))
    return {
        "keyword": keyword,
        "line": f"byte:{offset}",
        "offset": offset,
        "offset_hex": f"0x{offset:08x}",
        "byte_length": len(needle),
        "snippet": "".join(
            "X" if place in secret else chr(byte) if 32 <= byte < 127 else "." for place, byte in enumerate(snippet, start)
        ),
        "hex_snippet": " ".join("**" if place in secret else f"{byte:02x}" for place, byte in enumerate(snippet[:256], start)),
    }


def search_binary_file(
    source_path: Path,
    keywords: Sequence[str],
    *,
    limit: int,
    context: int,
) -> tuple[list[dict[str, object]], bool]:
    data = source_path.read_bytes()
    lowered = data.lower()
    # WHY: evidence bytes hold a Korean name composed (Windows) or decomposed (macOS); both forms are the keyword.
    needles = dict.fromkeys(
        (keyword, unicodedata.normalize(form, keyword).encode("utf-8", errors="ignore").lower())
        for keyword in keywords
        for form in ("NFC", "NFD")
    )

    def hits(keyword: str, needle: bytes) -> Iterator[tuple[int, str, bytes]]:
        index = lowered.find(needle) if needle else -1
        while index >= 0:
            yield index, keyword, needle
            index = lowered.find(needle, index + len(needle))

    found = heapq.merge(*(hits(keyword, needle) for keyword, needle in needles), key=lambda hit: hit[0])
    matches = [_byte_match(data, index, keyword, needle, context=context) for index, keyword, needle in islice(found, limit)]
    return matches, len(matches) >= limit


class _Encoding(NamedTuple):
    """How the source text is read: ``codec`` has a fixed byte order, ``start`` is past the BOM."""

    codec: str
    start: int
    certain: bool

    @property
    def unit(self) -> int:
        return {"utf-16": 2, "utf-32": 4}.get(self.codec[:6], 1)


class _Window(NamedTuple):
    """Decoded text around the source bytes ``[start, end)``, which are ``text[first:last]``."""

    codec: str
    text: str
    first: int
    last: int
    start: int
    end: int


def _source_encoding(source_path: Path) -> _Encoding:
    """The codec the console's text view reads the file with (chosen on the same bytes)."""
    with source_path.open("rb") as handle:
        head = handle.read(SOURCE_TEXT_MAX_BYTES + 1)
    complete = len(head) <= SOURCE_TEXT_MAX_BYTES
    text, codec = detect_and_decode_text(head[:SOURCE_TEXT_MAX_BYTES], final=complete)
    if codec == "utf-8-sig":
        return _Encoding("utf-8", 3, True)
    if codec in {"utf-16", "utf-32"}:
        big_endian = head[:2] in {b"\xfe\xff", b"\x00\x00"}
        return _Encoding(f"{codec}-{'be' if big_endian else 'le'}", 2 if codec == "utf-16" else 4, True)
    # WHY: CP949 and BOM-less UTF-16 are inferred from the bytes; the file format does not name them.
    return _Encoding(codec, 0, codec == "utf-8" and "\ufffd" not in text)


def _codec_errors(codec: str) -> str:
    """The handler that keeps every undecodable byte or unit as one character, so that encoding decoded
    text again gives its length in the source."""
    if codec.startswith("utf-32"):
        return "replace"
    return "surrogatepass" if codec.startswith("utf-16") else "surrogateescape"


def _source_length(text: str, codec: str) -> int:
    return len(text.encode(codec, _codec_errors(codec)))


def _undecodable(text: str, codec: str) -> list[int]:
    """Places in ``text`` of the bytes or units that :func:`_codec_errors` kept."""
    pattern = _REPLACED if codec.startswith("utf-32") else _LONE_SURROGATE
    return [] if text.isascii() else [found.start() for found in pattern.finditer(text)]


def _decode_window(data: bytes, first: int, last: int, codec: str, *, final: bool) -> tuple[str, str, str]:
    """``data`` as the text before ``first``, from there to ``last``, and after it. A character that
    ``last`` cuts belongs to the text after it."""
    errors = _codec_errors(codec)
    decoder = codecs.getincrementaldecoder(codec)(errors)
    inside = decoder.decode(data[first:last], final and last >= len(data))
    return data[:first].decode(codec, errors), inside, decoder.decode(data[last:], final)


def _text_window(handle: BinaryIO, encoding: _Encoding, start: int, stop: int, *, size: int, margin: int) -> _Window:
    """The next step of ``[start, stop)``, with up to ``margin`` bytes of text on both sides."""
    left = max(encoding.start, start - margin)
    cut = min(stop, start + TEXT_SCAN_STEP_BYTES)
    handle.seek(left)
    data = handle.read(cut + margin - left)
    final = left + len(data) >= size
    if encoding.unit == 1 and left > encoding.start:
        boundary = _CHARACTER_BREAK.search(data, 0, start - left)
        skipped = boundary.end() if boundary else start - left
        left, data = left + skipped, data[skipped:]
    if final:
        data = data[: len(data) - len(data) % encoding.unit]
    codec = encoding.codec
    parts = _decode_window(data, start - left, cut - left, codec, final=final)
    damage = len(_undecodable("".join(parts), codec))
    if damage and encoding.unit == 1 and encoding.start == 0:
        # WHY: logs mix encodings; a file that starts as ASCII or UTF-8 can go on in CP949.
        other = "cp949" if codec == "utf-8" else "utf-8"
        retry = _decode_window(data, start - left, cut - left, other, final=final)
        if len(_undecodable("".join(retry), other)) < damage:
            codec, parts = other, retry
    before, inside, after = parts
    end = size if final and cut >= size else start + _source_length(inside, codec)
    return _Window(codec, before + inside + after, len(before), len(before) + len(inside), start, end)


def _encoding_diagnostics(encoding: _Encoding, codecs_used: set[str], damaged: int, first_damaged: int | None) -> dict[str, object]:
    return {
        "file_text_encodings": sorted(codecs_used),
        "file_text_encoding_guessed": not encoding.certain or codecs_used != {encoding.codec},
        "file_undecodable_byte_count": damaged,
        "file_first_undecodable_offset": first_damaged,
    }


def text_encoding_diagnostics(source_path: Path) -> dict[str, object]:
    """Encoding facts of a text file small enough to be read whole."""
    encoding = _source_encoding(source_path)
    data = source_path.read_bytes()[encoding.start :]
    whole = data[: len(data) - len(data) % encoding.unit]
    text = whole.decode(encoding.codec, _codec_errors(encoding.codec))
    places = _undecodable(text, encoding.codec)
    first = _source_length(text[: places[0]], encoding.codec) if places else len(whole)
    damaged = len(places) * encoding.unit + len(data) - len(whole)
    return _encoding_diagnostics(encoding, {encoding.codec}, damaged, encoding.start + first if damaged else None)


def _window_hits(window: _Window, shown: str, terms: list[str], ends: list[int]) -> Iterator[tuple[int, int, int]]:
    """Merge independent searches in source order, breaking ties by keyword order."""
    folded = FoldedText(shown[window.first:])

    def hits(index: int, term: str) -> Iterator[tuple[int, int, int]]:
        start = window.first
        remaining = ends[index] - window.start
        while remaining > 0 and start < window.last:
            remaining -= _source_length(window.text[start], window.codec)
            start += 1
        if start >= window.last:
            return
        text = folded if start == window.first else FoldedText(shown[start:])
        for begin, end, _ in first_hits(text, [term]):
            yield start + begin, start + end, index

    return heapq.merge(*(hits(i, term) for i, term in enumerate(terms)), key=lambda hit: (hit[0], hit[2]))


def search_large_byte_window_file(
    source_path: Path,
    keywords: Sequence[str],
    *,
    limit: int,
    context: int,
    max_scan_bytes: int,
    resume_state: Mapping[str, object] | None = None,
) -> tuple[list[dict[str, object]], bool, dict[str, object]]:
    """Search of at most ``max_scan_bytes`` of a text file from the resume offset, without case or Unicode form.

    The text is decoded in steps of ``TEXT_SCAN_STEP_BYTES`` with the codec of the console's text view;
    ``offset`` and ``byte_length`` are those of the original bytes. A match is found once whichever
    step or request it starts in. The diagnostics say which codecs were used, whether they were only
    inferred, and how many bytes did not decode (a match there can be missed)."""
    file_size = source_path.stat().st_size
    encoding = _source_encoding(source_path)
    resume_offset = optional_int_for_api((resume_state or {}).get("next_offset")) or 0
    start_offset = min(max(encoding.start, resume_offset), file_size)
    start_offset -= (start_offset - encoding.start) % encoding.unit
    scan_stop = min(file_size, start_offset + max(4, int(max_scan_bytes)))
    terms = source_terms(keywords)
    # WHY: A search can stop inside overlapping hits. Each term resumes at its first unread byte.
    resume_ends = (resume_state or {}).get("term_ends")
    ends = [start_offset] * len(terms)
    if isinstance(resume_ends, list) and len(resume_ends) == len(terms):
        ends = [max(start_offset, optional_int_for_api(value) or 0) for value in resume_ends]
    longest = max((len(unicodedata.normalize("NFD", term)) for term in terms), default=0)
    margin = max(SOURCE_TEXT_REDACTION_MARGIN_BYTES, 4 * longest)
    margin += -margin % 4
    matches: list[dict[str, object]] = []
    codecs_used: set[str] = set()
    damaged = 0
    first_damaged: int | None = None
    position = start_offset
    with source_path.open("rb") as handle:
        while position < scan_stop and len(matches) < limit:
            window = _text_window(handle, encoding, position, scan_stop, size=file_size, margin=margin)
            if window.end == window.start:
                break
            shown = _LONE_SURROGATE.sub("\ufffd", window.text)
            masked = MaskedText(source_path, shown)
            measured, offset, last, position = window.first, window.start, window.last, window.end
            for begin, end, term_index in _window_hits(window, shown, terms, ends):
                if begin >= window.last:
                    break
                offset += _source_length(window.text[measured:begin], window.codec)
                measured = begin
                byte_length = _source_length(window.text[begin:end], window.codec)
                matches.append(
                    {
                        "keyword": terms[term_index],
                        "line": f"byte:{offset}",
                        "offset": offset,
                        "offset_hex": f"0x{offset:08x}",
                        "byte_length": byte_length,
                        "snippet": masked_snippet_around(masked, begin, end, context=context, hidden=MASKED_HIT_SNIPPET),
                    }
                )
                ends[term_index] = offset + byte_length
                if len(matches) >= limit:
                    last, position = (end, offset + byte_length) if len(terms) == 1 else (begin, offset)
                    break
            read = window.text[window.first : last]
            if not read.isascii():
                codecs_used.add(window.codec)
            places = _undecodable(read, window.codec)
            read_length = _source_length(read, window.codec)
            # WHY: an odd last byte of a UTF-16 file is in no decoded character.
            leftover = window.end - window.start - read_length if last == window.last and window.end == file_size else 0
            if places or leftover:
                damaged += len(places) * encoding.unit + leftover
                if first_damaged is None:
                    readable = _source_length(read[: places[0]], window.codec) if places else read_length
                    first_damaged = window.start + readable
    limit_reached = len(matches) >= limit
    next_resume_state: dict[str, object] | None = None
    if position < file_size:
        next_resume_state = {
            "next_offset": position,
            "reason": "result-limit" if limit_reached else "byte-scan-limit",
            "scanned_bytes": position - start_offset,
            "match_count": len(matches),
        }
        if any(end > position for end in ends):
            next_resume_state["term_ends"] = ends
        if limit_reached:
            next_resume_state["last_match_offset"] = matches[-1]["offset"]
    truncated = next_resume_state is not None
    return matches, truncated, {
        "file_search_mode": "bounded-byte-window",
        "file_scan_start_offset": start_offset,
        "file_scan_end_offset": position,
        "file_scanned_bytes": position - start_offset,
        "file_size": file_size,
        "file_scan_truncated": truncated,
        "file_result_limit_reached": limit_reached,
        "file_resume_state": next_resume_state,
        "file_resume_requested": bool(resume_state),
        **_encoding_diagnostics(encoding, codecs_used or {encoding.codec}, damaged, first_damaged),
    }
