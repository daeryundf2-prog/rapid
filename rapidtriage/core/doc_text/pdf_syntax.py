"""PDF dictionary values, references, numbers and strings."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

# --- PDF --------------------------------------------------------------------------------

# WHY: PDF format: a number starts where its first digit is; trying every digit of a long run made hexadecimal data slow.
_PDF_OBJ_START_RE = re.compile(rb"(?<!\d)(\d+)\s+(\d+)\s+obj\b")
# WHY: Some PDF writers place the next object number or xref immediately after the token.
_PDF_OBJ_END_RE = re.compile(rb"\bendobj")
_PDF_STREAM_AND_OBJ_END_RE = re.compile(rb"\bendstream\s+endobj")
_PDF_REF_RE = re.compile(rb"(?<!\d)(\d+)\s+(\d+)\s+R\b")
_PDF_STREAM_SPLIT_RE = re.compile(rb"\bstream\r?\n", re.DOTALL)
_PDF_ENDSTREAM_RE = re.compile(rb"\r?\n?endstream\s*$", re.DOTALL)


def _pdf_name(name: bytes) -> bytes:
    """PDF name bytes after a single pass over hexadecimal escapes (ISO 32000-1, 7.3.5)."""
    return re.sub(rb"#([0-9A-Fa-f]{2})", lambda match: bytes([int(match[1], 16)]), name) if b"#" in name else name


def pdf_objects(data: bytes) -> Iterator[tuple[int, int, bytes, int]]:
    """``(number, generation, body, offset)`` of every ``n g obj … endobj``, each object up to the next ``endobj``."""
    position = 0
    while (start := _PDF_OBJ_START_RE.search(data, position)) and (end := _PDF_OBJ_END_RE.search(data, start.end())):
        stream = _PDF_STREAM_SPLIT_RE.search(data, start.end(), end.start())
        if stream:
            length = _pdf_dict_value(data[start.end() : stream.start()], b"Length") or b""
            # WHY: The PDF stream terminator confirms the declared byte length.
            stop = stream.end() + int(length) if length.isdigit() and len(length) < 16 else -1
            if stop >= 0 and data[stop : stop + 12].lstrip().startswith(b"endstream"):
                end = _PDF_OBJ_END_RE.search(data, stop) or end
            elif b"endstream" not in data[stream.end() : end.start()]:
                following = _PDF_OBJ_START_RE.search(data, end.start())
                terminator = _PDF_STREAM_AND_OBJ_END_RE.search(data, end.start(), following.start() if following else len(data))
                if terminator:
                    end = _PDF_OBJ_END_RE.search(data, terminator.start()) or end
        yield int(start[1]), int(start[2]), data[start.end() : end.start()], start.start()
        position = end.end()


@dataclass
class _PdfObject:
    dictionary: bytes
    stream: bytes | None
    number: int = 0
    generation: int = 0


def _pdf_dict_value(dictionary: bytes, key: bytes) -> bytes | None:
    match = re.search(rb"/" + re.escape(key) + rb"(?![A-Za-z0-9])\s*", dictionary)
    if not match:
        return None
    rest = dictionary[match.end() :]
    if rest.startswith(b"<<"):
        depth = 0
        index = 0
        while index < len(rest) - 1:
            pair = rest[index : index + 2]
            if pair == b"<<":
                depth += 1
                index += 2
                continue
            if pair == b">>":
                depth -= 1
                index += 2
                if depth == 0:
                    return rest[:index]
                continue
            index += 1
        return rest
    if rest.startswith(b"["):
        end = rest.find(b"]")
        return rest[: end + 1] if end >= 0 else rest
    ref = re.match(rb"(\d+)\s+(\d+)\s+R", rest)
    if ref:
        return ref.group(0)
    token = re.match(rb"(/[^\s/<>\[\]()]+|[^\s/<>\[\]()]+)", rest)
    return token.group(0) if token else None


def _pdf_ref(value: bytes | None) -> int | None:
    if not value:
        return None
    match = re.fullmatch(rb"\s*(\d+)\s+\d+\s+R\s*", value)
    return int(match.group(1)) if match else None


# WHY: bounds the bytes and open parentheses looked at per string where the scanned bytes are no PDF syntax.
_PDF_LOOSE_REACH_BYTES = 1 << 17
_PDF_LOOSE_DEPTH = 8
_PDF_LITERAL_MARK_RE = re.compile(rb"\\.|[()]", re.DOTALL)


def _pdf_literal_end(data: bytes, start: int, stop: int) -> int:
    """Offset behind the parenthesis that closes the literal string opened at ``start``, -1 when none does before ``stop``."""
    depth = 0
    for match in _PDF_LITERAL_MARK_RE.finditer(data, start, stop):
        mark = match.group(0)
        if mark == b"(":
            depth += 1
        elif mark == b")":
            depth -= 1
            if depth == 0:
                return match.end()
    return -1


def _pdf_loose_literals(blob: bytes) -> Iterator[bytes]:
    """Literal strings of bytes that need not be PDF syntax (compressed data, damaged files).

    A string ends at its balancing parenthesis or, when there is none within reach, at the first unescaped one."""
    start = blob.find(b"(")
    while start >= 0:
        depth = first = end = 0
        for match in _PDF_LITERAL_MARK_RE.finditer(blob, start, start + _PDF_LOOSE_REACH_BYTES):
            mark = match.group(0)
            if mark == b"(":
                depth += 1
                if depth > _PDF_LOOSE_DEPTH:
                    break
            elif mark == b")":
                depth -= 1
                first = first or match.end()
                if depth == 0:
                    end = match.end()
                    break
        end = end or first
        if end:
            yield blob[start:end]
        start = blob.find(b"(", end or start + 1)


def _pdf_string_at(dictionary: bytes, key: bytes) -> bytes | None:
    """Raw bytes of a literal ``(...)`` or hex ``<...>`` string value of ``key``."""
    match = re.search(rb"/" + re.escape(key) + rb"(?![A-Za-z0-9])\s*", dictionary)
    if not match:
        return None
    start = match.end()
    if dictionary[start : start + 1] == b"<" and dictionary[start : start + 2] != b"<<":
        end = dictionary.find(b">", start)
        return _pdf_string_bytes(dictionary[start : end + 1]) if end > start else None
    if dictionary[start : start + 1] != b"(":
        return None
    end = _pdf_literal_end(dictionary, start, len(dictionary))
    return _pdf_literal_bytes(dictionary[start:end]) if end > start else None


def _pdf_int(dictionary: bytes, key: bytes, default: int = 0) -> int:
    value = _pdf_dict_value(dictionary, key)
    try:
        return int((value or b"").strip()) if value else default
    except ValueError:
        return default


_PDF_ESCAPES = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f", b"(": b"(", b")": b")", b"\\": b"\\"}


_PDF_ESCAPE_RE = re.compile(rb"\\(?:([0-7]{1,3})|\r\n|(.)?)", re.DOTALL)


def _pdf_unescape(match: re.Match[bytes]) -> bytes:
    if match.group(1):
        return bytes([int(match.group(1), 8) & 0xFF])
    char = match.group(2) or b""
    return _PDF_ESCAPES.get(char, b"" if char in (b"\r", b"\n") else char)


def _pdf_literal_bytes(token: bytes) -> bytes:
    return _PDF_ESCAPE_RE.sub(_pdf_unescape, token[1:-1])


def _pdf_string_bytes(token: bytes) -> bytes:
    if token.startswith(b"("):
        return _pdf_literal_bytes(token)
    hex_text = re.sub(rb"\s+", b"", token[1:-1])
    if len(hex_text) % 2:
        hex_text += b"0"
    try:
        return bytes.fromhex(hex_text.decode("ascii"))
    except ValueError:
        return b""


def _pdf_number(token: bytes) -> float | None:
    try:
        return float(token)
    except ValueError:
        return None
