"""Keyword scans over text, plain-text files, binary files and byte windows."""

from __future__ import annotations

import codecs
import io
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import BinaryIO, NamedTuple

from ....core.doc_text import decode_text_bytes, detect_and_decode_text
from ....core.docs import redact_document_text
from ....core.textnorm import lowered_offset_map
from ..constants import SOURCE_TEXT_MAX_BYTES, SOURCE_TEXT_REDACTION_MARGIN_BYTES
from ..helpers import optional_int_for_api
from ..search import snippet_around

# WHY: evidence logs can be many GB; one step (plus margins) of source bytes is in memory at a time.
TEXT_SCAN_STEP_BYTES = 1024 * 1024
# WHY: a digit, space or line end (any byte below 0x41) is never half of a CP949 or UTF-8 character.
_CHARACTER_BREAK = re.compile(rb"[\x00-\x40]")
_REPLACED = re.compile("\ufffd")
_LONE_SURROGATE = re.compile("[\ud800-\udfff]")
MASKED_HIT_SNIPPET = "(가린 비밀 값과 겹치는 일치입니다. 내용은 이 위치의 헥스에서 확인하세요)"


def search_text_content(text: str, keywords: Sequence[str], *, limit: int, context: int) -> list[dict[str, object]]:
    matches: list[dict[str, object]] = []
    lowered = text.lower()
    original_offset = lowered_offset_map(text, lowered)
    for keyword in keywords:
        start = 0
        while len(matches) < limit:
            index = lowered.find(keyword, start)
            if index < 0:
                break
            offset = original_offset(index)
            line_number = text.count("\n", 0, offset) + 1
            matches.append(
                {
                    "keyword": keyword,
                    "line": line_number,
                    "offset": offset,
                    "snippet": snippet_around(text, offset, len(keyword), context=context),
                }
            )
            start = index + max(len(keyword), 1)
        if len(matches) >= limit:
            break
    matches.sort(key=lambda item: int(item["offset"]))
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
            lowered = line.lower()
            original_offset = lowered_offset_map(line, lowered)
            for keyword in keywords:
                for match in re.finditer(re.escape(keyword), lowered):
                    offset = original_offset(match.start())
                    matches.append(
                        {
                            "keyword": keyword,
                            "line": line_number,
                            "offset": offset,
                            "snippet": snippet_around(line.rstrip("\n"), offset, len(keyword), context=context),
                        }
                    )
                    if len(matches) >= limit:
                        truncated = True
                        return matches, truncated
    return matches, truncated


# WHY: Windows binaries, registry exports and logs hold evidence text as UTF-16LE or in the Korean ANSI code page (CP949).
BYTE_SEARCH_ENCODINGS = ("utf-8", "utf-16-le", "cp949")
# WHY: a two-byte needle (one Hangul syllable) occurs by chance about every 64 KiB of binary evidence.
BYTE_SEARCH_MIN_ALTERNATE_BYTES = 4


class _ByteNeedle(NamedTuple):
    keyword: str
    encoding: str
    raw: bytes

    def find(self, data: bytes, lowered: bytes, start: int) -> int:
        index = lowered.find(self.raw, start)
        # WHY: ``bytes.lower`` also folds the A-Z range inside two-byte Hangul codes of the evidence, so such a hit is checked as text.
        while index >= 0 and self.encoding != "utf-8":
            if data[index : index + len(self.raw)].decode(self.encoding, "replace").lower() == self.keyword:
                break
            index = lowered.find(self.raw, index + 1)
        return index


def _byte_needles(keywords: Sequence[str]) -> list[_ByteNeedle]:
    needles: list[_ByteNeedle] = []
    for keyword in keywords:
        seen: set[bytes] = set()
        for encoding in BYTE_SEARCH_ENCODINGS:
            raw = keyword.encode(encoding, errors="ignore").lower()
            if not raw or raw in seen or (encoding != "utf-8" and len(raw) < BYTE_SEARCH_MIN_ALTERNATE_BYTES):
                continue
            seen.add(raw)
            needles.append(_ByteNeedle(keyword, encoding, raw))
    return needles


def _byte_match(data: bytes, offset: int, needle: _ByteNeedle, *, context: int) -> dict[str, object]:
    """The match of ``needle`` at ``data[offset]``."""
    snippet = data[max(0, offset - context) : min(len(data), offset + len(needle.raw) + context)]
    return {
        "keyword": needle.keyword,
        "encoding": needle.encoding,
        "line": f"byte:{offset}",
        "offset": offset,
        "offset_hex": f"0x{offset:08x}",
        "byte_length": len(needle.raw),
        "snippet": "".join(chr(byte) if 32 <= byte < 127 else "." for byte in snippet),
        "hex_snippet": " ".join(f"{byte:02x}" for byte in snippet[:256]),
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
    matches: list[dict[str, object]] = []
    for needle in _byte_needles(keywords):
        start = 0
        while len(matches) < limit:
            index = needle.find(data, lowered, start)
            if index < 0:
                break
            matches.append(_byte_match(data, index, needle, context=context))
            start = index + len(needle.raw)
    matches.sort(key=lambda item: int(item["offset"]))
    return matches[:limit], len(matches) >= limit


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


def _masked_snippet(source_path: Path, text: str, masked: str, begin: int, end: int, *, context: int) -> str:
    """The context of ``text[begin:end]`` as :func:`redact_document_text` leaves it in ``masked``.

    Text up to the match is masked on its own: when the result is how ``masked`` starts, the match
    sits at its end; when the two part, a secret covers or crosses the match."""
    if masked == text:
        return snippet_around(text, begin, end - begin, context=context)
    shown = redact_document_text(source_path, text[:end])
    place = len(shown) - (end - begin)
    if place < 0 or shown[place:] != text[begin:end] or not masked.startswith(shown):
        return MASKED_HIT_SNIPPET
    return snippet_around(masked, place, end - begin, context=context)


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


def _term_hits(patterns: Sequence[re.Pattern[str]], floors: Sequence[int], shown: str, window: _Window) -> list[tuple[int, int, int]]:
    """``(begin, term index, end)`` in ``shown`` of every term's hits that start in the window, in text order.

    WHY: a keyword can sit inside another one ("비밀" in "비밀번호"), so each evidence text is searched for each term.
    A term's own hits do not overlap: it goes on at ``floors`` (source offsets), past its last hit.
    """
    hits: list[tuple[int, int, int]] = []
    for index, pattern in enumerate(patterns):
        begin = window.first
        while begin < window.last and window.start + _source_length(window.text[window.first : begin], window.codec) < floors[index]:
            begin += 1
        for found in pattern.finditer(shown, begin):
            if found.start() >= window.last:
                break
            hits.append((found.start(), index, found.end()))
    return sorted(hits)


def search_large_byte_window_file(
    source_path: Path,
    keywords: Sequence[str],
    *,
    limit: int,
    context: int,
    max_scan_bytes: int,
    resume_state: Mapping[str, object] | None = None,
) -> tuple[list[dict[str, object]], bool, dict[str, object]]:
    """Case-insensitive search of at most ``max_scan_bytes`` of a text file from the resume offset.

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
    terms = list(dict.fromkeys(keyword for keyword in keywords if keyword))
    patterns = [re.compile(re.escape(term), re.IGNORECASE) for term in terms]
    saved = (resume_state or {}).get("keyword_next_offsets")
    floors = [int(item) for item in saved] if isinstance(saved, list) and len(saved) == len(terms) else [0] * len(terms)
    margin = max(SOURCE_TEXT_REDACTION_MARGIN_BYTES, 4 * max(map(len, terms), default=0))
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
            masked: str | None = None
            measured, offset, last, position = window.first, window.start, window.last, window.end
            hits = _term_hits(patterns, floors, shown, window)
            for number, (begin, index, end) in enumerate(hits):
                offset += _source_length(window.text[measured:begin], window.codec)
                measured = begin
                byte_length = _source_length(window.text[begin:end], window.codec)
                if masked is None:
                    masked = redact_document_text(source_path, shown)
                matches.append(
                    {
                        "keyword": terms[index],
                        "line": f"byte:{offset}",
                        "offset": offset,
                        "offset_hex": f"0x{offset:08x}",
                        "byte_length": byte_length,
                        "snippet": _masked_snippet(source_path, shown, masked, begin, end, context=context),
                    }
                )
                floors[index] = offset + byte_length
                if len(matches) >= limit:
                    last, position = end, offset + byte_length
                    if number + 1 < len(hits) and hits[number + 1][0] < end:
                        last = hits[number + 1][0]
                        position = offset + _source_length(window.text[begin:last], window.codec)
                        floors[: index + 1] = [max(floor, offset + 1) for floor in floors[: index + 1]]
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
        if limit_reached:
            next_resume_state["last_match_offset"] = matches[-1]["offset"]
        if max(floors, default=0) > position:
            next_resume_state["keyword_next_offsets"] = floors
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
