"""PDF dictionary values, references, numbers and strings."""

from __future__ import annotations

import re
from dataclasses import dataclass

# --- PDF --------------------------------------------------------------------------------

_PDF_OBJ_RE = re.compile(rb"(\d+)\s+(\d+)\s+obj\b(.*?)\bendobj", re.DOTALL)
_PDF_REF_RE = re.compile(rb"(\d+)\s+(\d+)\s+R\b")
_PDF_STREAM_SPLIT_RE = re.compile(rb"\bstream\r?\n", re.DOTALL)
_PDF_ENDSTREAM_RE = re.compile(rb"\r?\n?endstream\s*$", re.DOTALL)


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


def _pdf_literal_bytes(token: bytes) -> bytes:
    body = token[1:-1]
    out = bytearray()
    index = 0
    while index < len(body):
        char = body[index : index + 1]
        if char != b"\\":
            out += char
            index += 1
            continue
        nxt = body[index + 1 : index + 2]
        if nxt in _PDF_ESCAPES:
            out += _PDF_ESCAPES[nxt]
            index += 2
        elif nxt.isdigit():
            octal = re.match(rb"[0-7]{1,3}", body[index + 1 : index + 4])
            if octal:
                out.append(int(octal.group(0), 8) & 0xFF)
                index += 1 + len(octal.group(0))
            else:
                index += 2
        elif nxt in (b"\r", b"\n"):
            index += 2
        else:
            out += nxt
            index += 2
    return bytes(out)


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
