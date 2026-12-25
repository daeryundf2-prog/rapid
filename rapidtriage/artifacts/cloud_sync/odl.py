"""OneDrive ODL log decoding."""

from __future__ import annotations

import datetime as dt
import re
import struct
import zlib
from collections.abc import Iterator, Mapping

from .constants import (
    ASCII_RUN_RE,
    CACHE_TOKENS,
    ENDED_SHARING_RE,
    FILE_NAME_RE,
    GZIP_MAGIC,
    LOG_KEYWORDS,
    MAX_LOG_INFLATED_BYTES,
    MAX_LOG_STRINGS_PER_RECORD,
    ODL_FILE_MAGIC,
    ODL_HEADER_SIZE,
    ODL_MAX_MS,
    ODL_MIN_MS,
    ODL_RECORD_SIGNATURE,
    OPERATION_COMPOUNDS,
    OPERATION_PATTERNS,
    OPERATION_TOKEN_RE,
    SOURCE_CODE_SUFFIXES,
    UTF16_RUN_RE,
    WINDOWS_PATH_RE,
)
from .values import CloudSyncParseError

# --- format helpers ---------------------------------------------------------------------


def bounded_gunzip(data: bytes, limit: int | None = None) -> tuple[bytes, bool]:
    """Inflate every member of a (multi-member) gzip stream to at most ``limit`` bytes in total; ``(data, truncated)``.

    ``truncated`` is set when the cap stopped inflation while compressed input remained. Bytes after
    the last member that do not start another gzip member (padding) are ignored.
    """
    cap = MAX_LOG_INFLATED_BYTES if limit is None else limit
    chunks: list[bytes] = []
    produced = 0
    pending = data
    while pending[:2] == GZIP_MAGIC:
        if produced >= cap:
            return b"".join(chunks), True  # another member waits beyond the cap
        inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            out = inflater.decompress(pending, cap - produced)
        except zlib.error as exc:
            raise CloudSyncParseError(f"gzip 해제 실패: {exc}") from exc
        chunks.append(out)
        produced += len(out)
        if not inflater.eof:
            # Stopped by the cap with input left, or a member cut short (keep what inflated).
            return b"".join(chunks), bool(inflater.unconsumed_tail)
        pending = inflater.unused_data
    return b"".join(chunks), False


def load_odl_body(data: bytes, limit: int | None = None) -> tuple[int | None, bytes, int, bool, bool]:
    """``(format version, record body, body offset in the (inflated) stream, inflated?, cap hit?)`` of an ODL file.

    ``limit`` (default ``MAX_LOG_INFLATED_BYTES``) bounds the returned body whether it was inflated or stored plain.
    """
    cap = MAX_LOG_INFLATED_BYTES if limit is None else limit
    inflated = truncated = False
    if data[:2] == GZIP_MAGIC:
        data, truncated = bounded_gunzip(data, cap + ODL_HEADER_SIZE)
        inflated = True
    if data[:8] == ODL_FILE_MAGIC:
        version = struct.unpack_from("<I", data, 8)[0] if len(data) >= 12 else None
        body = data[ODL_HEADER_SIZE:]
        if body[:2] == GZIP_MAGIC:
            body, body_truncated = bounded_gunzip(body, cap)
            return version, body, 0, True, truncated or body_truncated
        if len(body) > cap:
            body, truncated = body[:cap], True
        return version, body, ODL_HEADER_SIZE, inflated, truncated
    if ODL_RECORD_SIGNATURE in data[:4096]:
        if len(data) > cap:
            data, truncated = data[:cap], True
        return None, data, 0, inflated, truncated
    raise CloudSyncParseError("ODL 헤더(EBFGONED)·레코드 서명 없음")


def odl_record_spans(body: bytes) -> Iterator[tuple[int, int]]:
    """``(start, end)`` of each signature-delimited record, found lazily (no offset list of the whole body)."""
    start = body.find(ODL_RECORD_SIGNATURE)
    while start >= 0:
        following = body.find(ODL_RECORD_SIGNATURE, start + 1)
        yield start, following if following >= 0 else len(body)
        start = following


class LogKeywordScan:
    """Whether ``body[start:limit]`` contains a ``LOG_KEYWORDS`` entry, ASCII case-insensitively, for non-decreasing ``start``.

    The body is lowercased once (``bytes.lower`` folds A-Z only, as a bytes ``(?i)`` regex does) and each keyword's first
    occurrence at or after ``start`` is kept, re-found with ``bytes.find`` only once ``start`` passes it: the body is scanned
    about once per keyword instead of a regex run over every record.
    """

    __slots__ = ("ends", "first_end", "found", "lowered", "nearest")

    def __init__(self, body: bytes) -> None:
        self.lowered = body.lower()
        self.found = [-1] * len(LOG_KEYWORDS)
        self.ends = [0] * len(LOG_KEYWORDS)
        self.nearest = -1
        self.first_end = 0

    def hit(self, start: int, limit: int) -> bool:
        if start > self.nearest:
            lowered = self.lowered
            found = self.found
            ends = self.ends
            for index, keyword in enumerate(LOG_KEYWORDS):
                if found[index] < start:
                    position = lowered.find(keyword, start)
                    if position < 0:
                        position = len(lowered) + 1
                    found[index] = position
                    ends[index] = position + len(keyword)
            self.nearest = min(found)
            self.first_end = min(ends)
        # WHY: A keyword counts only when all its bytes fit inside this ODL record.
        return self.first_end <= limit


def parsed_time(record: bytes) -> str | None:
    """First plausible Unix-millisecond u64 in the record header (v2 at +8, v3 at +16/+12)."""
    for offset in (8, 16, 12, 24):
        if len(record) < offset + 8:
            continue
        value = struct.unpack_from("<Q", record, offset)[0]
        if ODL_MIN_MS <= value <= ODL_MAX_MS:
            return dt.datetime.fromtimestamp(value / 1000, dt.timezone.utc).isoformat()
    return None


def prefixed_strings(record: bytes) -> list[str]:
    """Length-prefixed (u32 LE) printable ASCII strings of a record, in order."""
    found: list[str] = []
    for match in ASCII_RUN_RE.finditer(record, 8):
        start = match.start()
        run = match.group(0)
        for back in range(min(4, len(run))):
            # The prefix may sit before the run, or the run may begin with prefix bytes that are printable.
            head = start + back
            if head < 4:
                continue
            length = struct.unpack_from("<I", record, head - 4)[0]
            if 3 <= length <= len(run) - back:
                found.append(run[back : back + length].decode("ascii"))
                break
        if len(found) >= MAX_LOG_STRINGS_PER_RECORD:
            break
    return found


def utf16_strings(record: bytes) -> list[str]:
    values: list[str] = []
    for match in UTF16_RUN_RE.finditer(record):
        values.append(match.group(0).decode("utf-16-le", errors="replace"))
        if len(values) >= MAX_LOG_STRINGS_PER_RECORD:
            break
    return values


def deobfuscate(value: str, mapping: Mapping[str, str]) -> str:
    if not mapping:
        return value
    if value in mapping:
        return mapping[value]
    pieces = re.split(r"([\\/.\s])", value)
    return "".join(mapping.get(piece, piece) for piece in pieces)


def operation_tokens(text: str) -> list[str]:
    """Lower-cased word tokens of a function name / log string (CamelCase and punctuation split)."""
    flattened = OPERATION_COMPOUNDS.sub(lambda match: " " + match.group(0).lower() + " ", text)
    return [token.lower() for token in OPERATION_TOKEN_RE.findall(flattened)]


def ends_sharing(tokens: list[str]) -> bool:
    return ENDED_SHARING_RE.search(" ".join(tokens)) is not None


def classify_operation(text: str) -> str | None:
    tokens = operation_tokens(text)
    cache_context = any(token in CACHE_TOKENS for token in tokens)
    if ends_sharing(tokens):
        return None if cache_context else "unshare"
    for operation, pattern in OPERATION_PATTERNS:
        if operation == "delete" and cache_context:
            continue  # RemoveFromCache / dehydration frees local space; the cloud item stays
        if any(pattern.fullmatch(token) for token in tokens):
            return operation
    return None


def parse_odl_record(record: bytes, mapping: Mapping[str, str]) -> tuple[str, str, str, str, list[str], str | None] | None:
    """``(operation, basis, function, code file, strings, item path)`` of a log record that names an operation."""
    strings = prefixed_strings(record)
    code_file = ""
    function = ""
    for index, value in enumerate(strings):
        if value.lower().endswith(SOURCE_CODE_SUFFIXES):
            code_file = value
            function = strings[index + 1] if index + 1 < len(strings) else ""
            params = strings[index + 2 :]
            break
    else:
        params = strings
    operation = classify_operation(f"{code_file} {function}") if (code_file or function) else None
    basis = "log-function-name"
    if operation is None:
        if code_file or function:
            return None  # a structured record whose function names no operation (keyword only in a parameter)
        operation = classify_operation(" ".join(params[:8]))
        basis = "log-string-keyword"
    if operation is None:
        return None
    candidates = [deobfuscate(value, mapping) for value in params] + utf16_strings(record)
    item: str | None = None
    for value in candidates:
        path_match = WINDOWS_PATH_RE.search(value)
        if path_match and not path_match.group(0).lower().endswith(SOURCE_CODE_SUFFIXES):
            item = path_match.group(0).strip()
            break
    if item is None:
        item = next((value for value in candidates if FILE_NAME_RE.match(value.strip()) and not value.lower().endswith(SOURCE_CODE_SUFFIXES)), None)
    shown = [deobfuscate(value, mapping) for value in strings][:MAX_LOG_STRINGS_PER_RECORD]
    return operation, basis, function, code_file, shown, item
