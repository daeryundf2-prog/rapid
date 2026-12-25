r"""How a name or text that is not valid Unicode is kept, from the disk to the last output.

NTFS names are arbitrary UTF-16 units and Linux names arbitrary bytes, so ``str`` values of a run
can hold lone surrogates (``"doc\ud800.txt"``; Python's ``surrogateescape`` gives ``\udc80`` to
``\udcff`` for undecodable bytes). UTF-8 cannot hold them. The rule, everywhere:

* **In memory** the string stays as the OS gave it, so the file opens and hashes as any other.
* **JSON** (files, API bodies, JSON text in a database) holds the JSON escape ``\ud800`` (RFC 8259,
  section 7), so every JSON reader gets the same string back. Writers use ``errors=JSON_ERRORS``,
  or :func:`json_text` for a value that goes into a database. This is the value to open or hash by.
* **Digests of a raw value** (a path, a name) encode with ``"surrogatepass"``: two names that
  differ only there keep different digests.
* **Plain text** (database columns, FTS, CSV, XLSX, Markdown, console, ZIP member names) shows
  ``doc%ud800.txt`` (:func:`plain_text`, ``errors=PLAIN_ERRORS``). ``%`` because a backslash would
  read as a folder separator. A file can really be named ``doc%ud800.txt``, so plain text does not
  tell the two apart: the row carries ``"name_invalid_unicode": true`` and the JSON value decides.
* **Reports** also show a direction control as ``[U+202E]`` (:func:`visible_direction`): left in, it
  reorders what is read after it, such as the extension of the name or the hash on the same line.
"""

from __future__ import annotations

import codecs
import hashlib
import json
import re
import sqlite3
from collections.abc import Iterable, Mapping
from urllib.parse import quote

JSON_ERRORS = "backslashreplace"
PLAIN_ERRORS = "rapidtriage.plain"
INVALID_UNICODE_FIELD = "name_invalid_unicode"
BIDI_CONTROLS = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
_BIDI_MARKS = {ord(char): f"[U+{ord(char):04X}]" for char in BIDI_CONTROLS}

_LONE_SURROGATE = re.compile("[\ud800-\udfff]")
_KEY_SURROGATE = re.compile(r"([\\%])u(d[89a-f][0-9a-f]{2})")


def _percent_escape(match: re.Match[str]) -> str:
    return f"%u{ord(match[0]):x}"


def _plain_errors(error: UnicodeError) -> tuple[str, int]:
    if not isinstance(error, UnicodeEncodeError):
        raise error
    return _LONE_SURROGATE.sub(_percent_escape, error.object[error.start : error.end]), error.end


codecs.register_error(PLAIN_ERRORS, _plain_errors)


def is_invalid_unicode(text: str) -> bool:
    return not text.isascii() and _LONE_SURROGATE.search(text) is not None


def plain_text(text: str) -> str:
    """``text`` for an output that is not JSON: a lone surrogate becomes ``%ud800``."""
    return text if text.isascii() else _LONE_SURROGATE.sub(_percent_escape, text)


def visible_direction(text: str) -> str:
    """``text`` with each direction control shown as ``[U+202E]`` instead of acting on the line."""
    return text if text.isascii() else text.translate(_BIDI_MARKS)


def json_text(value: object, **options: object) -> str:
    r"""``json.dumps(value, ensure_ascii=False)`` with a lone surrogate as its ``\ud800`` escape."""
    text = json.dumps(value, ensure_ascii=False, **options)
    return text.encode("utf-8", JSON_ERRORS).decode("utf-8") if is_invalid_unicode(text) else text


def json_sha256(value: object) -> str:
    """SHA-256 of ``value`` as UTF-8 JSON with sorted keys, a lone surrogate as its escape."""
    return hashlib.sha256(json_text(value, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def path_key(path: str) -> str:
    r"""``path`` as a case-insensitive lookup key with ``/`` separators.

    No other backslash is left, so ``\ud800`` in a key is always a lone surrogate and never the
    six characters of a real name (:func:`stored_path` relies on this).
    """
    key = path.replace("\\", "/").lower()
    return key.encode("utf-8", JSON_ERRORS).decode("utf-8") if is_invalid_unicode(key) else key


def flagged(payload: dict[str, object], path: str) -> dict[str, object]:
    """``payload``, with ``name_invalid_unicode`` set when ``path`` is not valid Unicode."""
    if is_invalid_unicode(path):
        payload[INVALID_UNICODE_FIELD] = True
    return payload


def stored_path(path: str, key: str) -> str:
    """The path as the OS gave it, from its plain text and its :func:`path_key`."""
    if "\\" not in key:
        return path
    marks = _KEY_SURROGATE.finditer(key)

    def restore(match: re.Match[str]) -> str:
        mark = next(marks, None)
        return chr(int(match[2], 16)) if mark is not None and mark[1] == "\\" else match[0]

    return _KEY_SURROGATE.sub(restore, path)


def path_argument(path: str) -> str:
    """``path`` as a request parameter: a URL cannot hold a lone surrogate, so such a path is sent as its JSON string."""
    return json_text(path) if is_invalid_unicode(path) else path


def path_from_argument(text: str) -> str:
    """The path :func:`path_argument` sent (a path never starts with a quotation mark otherwise)."""
    if text.startswith('"') and "\\ud" in text:
        try:
            value = json.loads(text)
        except ValueError:
            return text
        if isinstance(value, str):
            return value
    return text


def quote_path(path: str) -> str:
    return quote(path_argument(path))


def _bindable(parameters: object) -> object:
    if isinstance(parameters, Mapping):
        return {key: plain_text(value) if isinstance(value, str) else value for key, value in parameters.items()}
    return tuple(plain_text(value) if isinstance(value, str) else value for value in parameters)


def _bindable_row(row: object) -> object:
    values = row.values() if isinstance(row, Mapping) else row
    try:
        "".join([value for value in values if type(value) is str]).encode("utf-8")
    except UnicodeEncodeError:
        return _bindable(row)
    return row


class EvidenceConnection(sqlite3.Connection):
    """A SQLite connection that stores and looks up a lone surrogate as plain text (:func:`plain_text`)."""

    def execute(self, sql: str, parameters: object = (), /) -> sqlite3.Cursor:
        try:
            return super().execute(sql, parameters)
        except UnicodeEncodeError:
            return super().execute(sql, _bindable(parameters))

    def executemany(self, sql: str, parameters: Iterable[object], /) -> sqlite3.Cursor:
        return super().executemany(sql, map(_bindable_row, parameters))
