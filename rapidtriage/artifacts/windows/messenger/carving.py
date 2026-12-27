"""Recover V8 key/value runs and JSON fragments from raw store bytes."""

from __future__ import annotations

import math
import re
import struct
from collections import deque
from collections.abc import Callable, Iterator

from ....core.evidence_json import evidence_json, evidence_json_value
from .vocabulary import V8_KEY_SPELLINGS

_JSON_START_RE = re.compile(r"\[\s*\{\s*\"|[\[{]\s*\"")  # arrays of objects first, then objects/string arrays


def _varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


_V8_NEEDLES = tuple((key, b'"' + _varint(len(key)) + key.encode("latin-1")) for key in V8_KEY_SPELLINGS)
_MISSING = object()


# --- carving: V8 key/value runs and JSON fragments --------------------------------------------


def decode_v8_value(blob: bytes, position: int) -> tuple[object, int]:
    """One V8-serialized scalar at ``position`` (padding skipped): string/int/double/bool/null, else ``_MISSING``."""
    size = len(blob)
    padding = 0
    while position < size and blob[position] == 0 and padding < 4:
        position += 1
        padding += 1
    if position >= size:
        return _MISSING, position
    tag = blob[position]
    position += 1
    try:
        if tag in (0x22, 0x63, 0x53):  # '"' one-byte, 'c' two-byte, 'S' UTF-8 string
            length, _shift, cursor = 0, 0, position
            while cursor < size:
                byte = blob[cursor]
                cursor += 1
                length |= (byte & 0x7F) << _shift
                if not byte & 0x80:
                    break
                _shift += 7
                if _shift > 35:
                    return _MISSING, position
            else:
                return _MISSING, position
            if length > 1_048_576 or cursor + length > size:
                return _MISSING, position
            raw = blob[cursor : cursor + length]
            if tag == 0x22:
                text = raw.decode("latin-1")
            elif tag == 0x63:
                if length % 2:
                    return _MISSING, position
                text = raw.decode("utf-16-le")
            else:
                text = raw.decode("utf-8")
            if text and sum(1 for char in text[:256] if char.isprintable() or char in "\r\n\t") < min(len(text), 256) * 0.85:
                return _MISSING, position
            return text, cursor + length
        if tag in (0x49, 0x55):  # 'I' zigzag int32, 'U' uint32
            value, shift, cursor = 0, 0, position
            while cursor < size:
                byte = blob[cursor]
                cursor += 1
                value |= (byte & 0x7F) << shift
                if not byte & 0x80:
                    break
                shift += 7
                if shift > 35:
                    return _MISSING, position
            else:
                return _MISSING, position
            if tag == 0x49:
                value = (value >> 1) ^ -(value & 1)
            return value, cursor
        if tag in (0x4E, 0x44):  # 'N' double, 'D' date (ms)
            if position + 8 > size:
                return _MISSING, position
            number = struct.unpack("<d", blob[position : position + 8])[0]
            if not math.isfinite(number):
                return _MISSING, position
            return number, position + 8
        if tag == 0x54:
            return True, position
        if tag == 0x46:
            return False, position
    except (UnicodeDecodeError, struct.error):
        return _MISSING, position
    return _MISSING, position


def _v8_varint(blob: bytes, position: int, end: int) -> tuple[int, int] | None:
    value = shift = 0
    while position < end and shift <= 63:
        byte = blob[position]
        position += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, position
        shift += 7
    return None


def _v8_gap_marks(blob: bytes, start: int, end: int) -> list[int] | None:
    """Object begin (``o`` → +1) / end (``{`` → -1) tags in ``blob[start:end]``; ``None`` when it is not plain V8 tokens.

    The bytes between two known key/value runs are other keys and scalar
    values plus object/array framing; any other tag (host object, typed
    array, Map, ...) makes the gap unknown.
    """
    marks: list[int] = []
    position = start
    while position < end:
        tag = blob[position]
        position += 1
        if tag == 0x00:  # padding
            continue
        if tag == 0x6F:
            marks.append(1)
            continue
        skips = 0
        if tag in (0x7B, 0x49, 0x55, 0x41, 0x61, 0x5E, 0xFF):  # '{' end, ints, array begins, back-reference, version
            skips = 1
        elif tag in (0x24, 0x40):  # dense / sparse array end: two varints
            skips = 2
        elif tag in (0x22, 0x63, 0x53):  # strings
            read = _v8_varint(blob, position, end)
            if read is None:
                return None
            length, position = read
            position += length
        elif tag in (0x4E, 0x44):
            position += 8
        elif tag not in (0x54, 0x46, 0x30, 0x5F, 0x2D):  # true, false, null, undefined, hole
            return None
        for _ in range(skips):
            read = _v8_varint(blob, position, end)
            if read is None:
                return None
            position = read[1]
        if position > end:
            return None
        if tag == 0x7B:
            marks.append(-1)
    return marks


def v8_key_objects(blob: bytes, *, max_pairs: int = 20_000) -> list[tuple[int, dict[str, object]]]:
    """``(position, object)`` of :func:`v8_key_groups`."""
    return [(position, group) for position, group, _spans in v8_key_groups(blob, max_pairs=max_pairs)]


def v8_key_groups(
    blob: bytes, *, max_pairs: int = 20_000
) -> list[tuple[int, dict[str, object], dict[str, tuple[int, int]]]]:
    """Objects rebuilt from V8 ``"key" value`` runs: known keys found by needle, grouped by object framing.

    The bytes between two runs are scanned for V8 object begin (``o``) and end
    (``{``) tags: a group ends when the object of its first key closes, keys
    of nested objects join the group (a key of the group's own object wins
    over a nested one). A key repeated at the group's own level, a 4 KiB gap,
    or (after an unparsable gap) any repeated key also starts a new object, so
    the sender of one message never leaks into its neighbour. ``max_pairs``
    bounds needle hits tried (decoded or not). Positions are offsets of the
    first key in ``blob``. The third item holds, per key of the object, where its value lies in ``blob``.
    """
    hits: list[tuple[int, int, str, object, int]] = []
    attempts = 0
    for key, needle in _V8_NEEDLES:
        start = 0
        while attempts < max_pairs:
            position = blob.find(needle, start)
            if position < 0:
                break
            attempts += 1
            value, value_end = decode_v8_value(blob, position + len(needle))
            if value is not _MISSING:
                hits.append((position, value_end, key, value, position + len(needle)))
            start = position + 1
    hits.sort(key=lambda item: item[0])
    groups: list[tuple[int, dict[str, object], dict[str, tuple[int, int]]]] = []
    current: dict[str, object] = {}
    spans: dict[str, tuple[int, int]] = {}
    spelling: dict[str, str] = {}  # lowercase key -> key stored in ``current``
    level_keys: set[str] = set()  # lowercase keys of the group's own object
    group_start = -1
    previous_end = 0
    depth = group_depth = 0
    tracked = True
    for position, value_end, key, value, value_start in hits:
        if position < previous_end:
            continue  # needle inside the previous value
        lower = key.lower()
        marks = _v8_gap_marks(blob, previous_end, position)
        closed = False
        if marks is None:
            tracked = False
        else:
            for mark in marks:
                depth += mark
                if current and tracked and depth < group_depth:
                    closed = True
        own_level = not tracked or depth <= group_depth
        if current and (closed or position - previous_end > 4096 or (own_level and lower in level_keys)):
            groups.append((group_start, current, spans))
            current, spans, spelling, level_keys = {}, {}, {}, set()
        if not current:
            group_start = position
            group_depth = depth
            tracked = True
            own_level = True
        if own_level:
            stored = spelling.pop(lower, None)
            if stored is not None:
                current.pop(stored, None)  # a nested value of the same key loses to the object's own
            current[key] = value
            spans[key] = (value_start, value_end)
            spelling[lower] = key
            level_keys.add(lower)
        elif lower not in spelling:
            current[key] = value
            spans[key] = (value_start, value_end)
            spelling[lower] = key
        previous_end = value_end
    if current:
        groups.append((group_start, current, spans))
    return groups


def json_fragments(text: str, *, max_attempts: int, max_window: int) -> list[tuple[int, object]]:
    """``(offset, value)`` of JSON objects/arrays embedded in ``text`` (bounded decode attempts)."""
    found: list[tuple[int, object]] = []
    consumed = 0
    attempts = 0
    for match in _JSON_START_RE.finditer(text):
        position = match.start()
        if position < consumed:
            continue
        attempts += 1
        if attempts > max_attempts:
            break
        window = text[position : position + max_window]
        try:
            value, end = evidence_json_value(window)
        except (ValueError, RecursionError):
            continue
        found.append((position, value))
        consumed = position + end
    return found


def walk_dicts(
    value: object, *, max_nodes: int = 20_000, content_key: Callable[[dict[str, object]], str] = lambda _record: ""
) -> Iterator[dict[str, object]]:
    """Every mapping inside a JSON value (breadth-first, bounded); JSON-in-string values are expanded once.

    ``content_key`` names, in lower case, the field of a mapping whose text is content and is not opened."""
    queue: deque[tuple[object, int]] = deque([(value, 0)])
    seen = 0
    while queue and seen < max_nodes:
        item, depth = queue.popleft()
        seen += 1
        if isinstance(item, dict):
            yield item
            if depth < 12:
                content = None
                for key, child in item.items():
                    if isinstance(child, (dict, list)):
                        queue.append((child, depth + 1))
                    elif isinstance(child, str) and len(child) <= 1_048_576 and child[:1] in ("[", "{"):
                        if content is None:
                            content = content_key(item)
                        if content and str(key).lower() == content:
                            continue
                        parsed = _maybe_json(child)
                        if parsed is not None:
                            queue.append((parsed, depth + 1))
        elif isinstance(item, list) and depth < 12:
            queue.extend((child, depth + 1) for child in item[:5000] if isinstance(child, (dict, list)))


def _maybe_json(text: str) -> object | None:
    try:
        return evidence_json(text)
    except (ValueError, RecursionError):
        return None


def localstorage_text(value: bytes) -> str:
    """Chromium Local Storage value text: ``0x00`` + UTF-16LE or ``0x01`` + Latin-1 (else Latin-1 of the bytes)."""
    if value[:1] == b"\x00" and len(value) > 1 and (len(value) - 1) % 2 == 0:
        try:
            return value[1:].decode("utf-16-le")
        except UnicodeDecodeError:
            pass
    if value[:1] == b"\x01":
        return value[1:].decode("latin-1")
    return value.decode("latin-1")
