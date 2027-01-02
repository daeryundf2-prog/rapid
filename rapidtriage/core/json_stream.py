"""Incremental JSON reader for run outputs that exceed comfortable RAM.

Run stage payloads (manifest/docs/files/artifacts) can reach tens of GB on
large evidence sets. ``json.loads(path.read_text())`` on those files raises
``MemoryError`` regardless of installed RAM.  This module exposes a small
lazy API so downstream stages can consume a top-level member at a time:

- ``open_json(path)`` returns a context manager whose ``root()`` is a
  ``LazyObject`` for the top-level JSON object.
- ``LazyObject.members()`` yields ``(key, node)`` pairs in document order.
- ``LazyArray.items(lazy=False)`` yields parsed items; with ``lazy=True``
  container items are yielded as ``LazyObject``/``LazyArray`` nodes.
- ``node.materialize()`` parses the entire node value into memory — callers
  decide which members are small enough to materialize.
- ``Scalar`` nodes wrap leaf values (``str``, ``int``, ``float``, ``bool``,
  ``None``); ``Scalar.value``/``materialize()`` return the value.

Lazy children must be consumed before the parent advances; when the caller
abandons a lazy child early the reader fast-skips the remainder of that
value without materializing it, so ``for key, node in obj.members(): if key
== "summary": node.materialize(); break`` skips a preceding multi-GB array
member at near I/O speed.
"""

from __future__ import annotations

import io
import itertools
import json
import os
import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any, BinaryIO

__all__ = [
    "ARRAY_TYPES",
    "JsonStreamError",
    "LazyArray",
    "LazyObject",
    "RowSpool",
    "Scalar",
    "StoredArray",
    "file_mentions",
    "iter_array_items",
    "iter_jsonl_bytes",
    "iter_jsonl_items",
    "iter_jsonl_lines",
    "iter_jsonl_rows",
    "open_json",
    "parse_jsonl_line",
    "read_member",
    "update_rows",
]

_WS = " \t\r\n"
_FLAT = re.compile(r'''[^"{}\[\]]*(?:"[^"\\]*(?:\\.[^"\\]*)*"[^"{}\[\]]*)*''', re.DOTALL)
"""Everything up to the next bracket outside a string; a string cut off by the end of the buffer is left out."""
_NUMBER_TAIL = re.compile(r"[.eE][+-]?")
_SPOOL_BUFFER_BYTES = 1 << 20
_encode_row = json.JSONEncoder(separators=(",", ":")).encode


class JsonStreamError(ValueError):
    """Raised when a streamed JSON document is malformed or truncated."""


class Scalar:
    """Materialized leaf value inside a lazy stream."""

    __slots__ = ("value",)

    def __init__(self, value: Any) -> None:
        self.value = value

    def materialize(self) -> Any:
        return self.value


class _Reader:
    """Chunked reader over a JSON document with parse and skip primitives."""

    __slots__ = ("_buf", "_chunk", "_dec", "_eof", "_f", "_pos", "_stack")

    def __init__(self, path: Path, chunk_size: int = 1 << 22) -> None:
        self._f = open(path, "r", encoding="utf-8", buffering=chunk_size)
        self._chunk = chunk_size
        self._buf = ""
        self._pos = 0
        self._eof = False
        self._dec = json.JSONDecoder()
        self._stack: list[str] = []

    def close(self) -> None:
        self._f.close()

    # -- buffer -----------------------------------------------------------
    def _more(self) -> bool:
        if self._pos:
            self._buf = self._buf[self._pos :]
            self._pos = 0
        data = self._f.read(self._chunk)
        if not data:
            self._eof = True
            return False
        self._buf += data
        return True

    def _fail(self, message: str) -> JsonStreamError:
        return JsonStreamError(f"{message} (offset ~{self._pos})")

    # -- cursor -----------------------------------------------------------
    def peek(self) -> str:
        while True:
            buf = self._buf
            i = self._pos
            n = len(buf)
            while i < n and buf[i] in _WS:
                i += 1
            self._pos = i
            if i < n:
                return buf[i]
            if not self._more():
                return ""

    def get(self) -> str:
        ch = self.peek()
        if not ch:
            raise self._fail("unexpected end of JSON input")
        self._pos += 1
        return ch

    def expect(self, ch: str) -> None:
        got = self.get()
        if got != ch:
            raise self._fail(f"expected {ch!r}, got {got!r}")

    # -- values -----------------------------------------------------------
    def value(self) -> Any:
        """Parse a complete value starting at the cursor."""
        while True:
            self.peek()
            try:
                result, end = self._dec.raw_decode(self._buf, self._pos)
            except json.JSONDecodeError as exc:
                if self._eof or not self._more():
                    raise self._fail(f"invalid JSON value: {exc}") from exc
                continue
            if not self._eof and (
                end == len(self._buf)
                # A number whose parse stopped on a '.'/'e'/'e+'/... at the
                # buffer edge may be truncated mid-token ("-1." could really
                # be "-1.973" continuing into the next chunk).
                or (
                    isinstance(result, (int, float))
                    and not isinstance(result, bool)
                    and _NUMBER_TAIL.fullmatch(self._buf, end) is not None
                )
            ) and self._more():
                continue  # the token may extend into the next chunk
            self._pos = end
            return result

    def node(self, *, lazy: bool) -> Any:
        """Return the value at the cursor, lazily wrapping containers.

        Lazy containers consume their opening bracket immediately so every
        marker on ``_stack`` denotes a container whose contents (but not
        opener) remain unread — the invariant ``drain_to`` relies on.
        """
        if not lazy:
            return self.value()
        ch = self.peek()
        if ch == "{":
            self.get()
            self._stack.append("{")
            return LazyObject(self, len(self._stack))
        if ch == "[":
            self.get()
            self._stack.append("[")
            return LazyArray(self, len(self._stack))
        return Scalar(self.value())

    def _skip_container(self) -> None:
        """Skip a container whose opening bracket was already consumed."""
        depth = 1
        while True:
            buf = self._buf
            pos = _FLAT.match(buf, self._pos).end()  # type: ignore[union-attr]
            while pos < len(buf) and buf[pos] != '"':
                depth += 1 if buf[pos] in "{[" else -1
                pos += 1
                if depth == 0:
                    self._pos = pos
                    return
                pos = _FLAT.match(buf, pos).end()  # type: ignore[union-attr]
            self._pos = pos
            if not self._more():
                raise self._fail("truncated JSON container")

    # -- structural iteration --------------------------------------------
    def drain_to(self, level: int) -> None:
        """Discard open containers deeper than ``level`` (lazy abandonment).

        Each stacked marker denotes a container whose opener was already
        consumed, so scanning to the matching close consumes exactly that
        container's remainder — including any further member syntax.
        """
        while len(self._stack) > level:
            self._skip_container()
            self._stack.pop()

    def read_key(self) -> str | None:
        """Inside an object: return the next member key or ``None`` at ``}``."""
        ch = self.peek()
        if ch == "}":
            self.get()
            return None
        if ch != '"':
            raise self._fail(f"expected object key, got {ch!r}")
        key = self.value()
        self.expect(":")
        return key


class LazyValue:
    """Base handle for a container value inside a JSON stream."""

    __slots__ = ("_level", "_reader")

    def __init__(self, reader: _Reader, level: int) -> None:
        self._reader = reader
        self._level = level

    def materialize(self) -> Any:
        """Parse the entire node value. Bounded by the node's own size.

        Container openers are consumed eagerly, so materialization walks
        the node's own members rather than re-parsing the raw text.
        """
        if isinstance(self, LazyObject):
            return {key: node.materialize() for key, node in self.members()}
        return [item.materialize() for item in self.items(lazy=True)]

    def _pop_self(self) -> None:
        stack = self._reader._stack
        if stack and len(stack) >= self._level:
            del stack[self._level - 1 :]


class LazyObject(LazyValue):
    """A ``{...}`` value whose members are consumed lazily."""

    __slots__ = ()

    def members(self) -> Iterator[tuple[str, Any]]:
        """Yield ``(key, node)`` pairs in document order.

        ``node`` is a ``Scalar`` for leaf values and ``LazyObject``/
        ``LazyArray`` for containers. A lazy child must be consumed (or
        abandoned, which fast-skips it) before the next member is read.
        """
        reader = self._reader
        while True:
            reader.drain_to(self._level)
            ch = reader.peek()
            if ch == "}":
                reader.get()
                self._pop_self()
                return
            if ch == ",":
                reader.get()
            key = reader.read_key()
            if key is None:
                self._pop_self()
                return
            yield key, reader.node(lazy=True)


class LazyArray(LazyValue):
    """A ``[...]`` value whose items are consumed lazily."""

    __slots__ = ()

    def items(self, *, lazy: bool = False) -> Iterator[Any]:
        """Yield array items in order.

        With ``lazy=False`` each item is fully parsed (bounded by the item's
        own size). With ``lazy=True`` container items are yielded as
        ``LazyObject``/``LazyArray`` nodes.
        """
        reader = self._reader
        while True:
            reader.drain_to(self._level)
            ch = reader.peek()
            if ch == "]":
                reader.get()
                self._pop_self()
                return
            if ch == ",":
                reader.get()
            yield reader.node(lazy=lazy)


@contextmanager
def open_json(path: Path, *, chunk_size: int = 1 << 22) -> Iterator[LazyObject]:
    """Open ``path`` as a lazy JSON stream over the top-level object."""
    reader = _Reader(Path(path), chunk_size)
    try:
        if reader.peek() != "{":
            raise JsonStreamError("streamed JSON root must be an object")
        reader.get()
        reader._stack.append("{")
        yield LazyObject(reader, 1)
    finally:
        reader.close()


def iter_array_items(
    path: Path,
    member: str,
    *,
    lazy: bool = False,
    chunk_size: int = 1 << 22,
) -> Iterator[Any]:
    """Yield items of the top-level ``member`` array of a JSON object file."""
    with open_json(path, chunk_size=chunk_size) as root:
        for key, node in root.members():
            if key != member:
                continue
            if not isinstance(node, LazyArray):
                raise JsonStreamError(f"member {member!r} is not an array")
            yield from node.items(lazy=lazy)
            return


def read_member(path: Path, member: str, *, chunk_size: int = 1 << 22) -> Any:
    """Return the parsed value of one top-level object member."""
    with open_json(path, chunk_size=chunk_size) as root:
        for key, node in root.members():
            if key == member:
                return node.materialize()
    raise JsonStreamError(f"member {member!r} not found")


def file_mentions(path: Path, key: str) -> bool:
    """Whether the quoted ASCII ``key`` occurs in a JSON or JSON Lines file written by this package."""
    needle = f'"{key}"'.encode("ascii")
    tail = b""
    with path.open("rb") as stream:
        while chunk := stream.read(1 << 22):
            if needle in tail + chunk:
                return True
            tail = chunk[-len(needle):]
    return False


class StoredArray(Sequence):
    """The ``member`` array of a JSON object file, read from the file on every use.

    ``count`` is its length, known to the writer. An index or slice reads from
    the start of the array: use it for the first rows.
    """

    def __init__(self, path: Path, member: str, count: int) -> None:
        self.path = path
        self.member = member
        self._count = count

    def __len__(self) -> int:
        return self._count

    def __iter__(self) -> Iterator[Any]:
        return iter_array_items(self.path, self.member)

    def mentions(self, key: str) -> bool:
        """Whether the file holds ``key`` (plain ASCII) as a JSON string; ``False`` rules it out of every row."""
        return file_mentions(self.path, key)

    def __getitem__(self, index: int | slice) -> Any:
        if isinstance(index, slice):
            return list(itertools.islice(self, *index.indices(self._count)))
        return next(itertools.islice(self, range(self._count)[index], None))


class RowSpool:
    """JSON object rows in a JSON Lines file, read in the order they were added."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._rewritten = path.with_name(path.name + ".new")
        self._count = 0
        self._writer = path.open("w", encoding="ascii", newline="\n", buffering=_SPOOL_BUFFER_BYTES)

    def __enter__(self) -> RowSpool:
        return self

    def __exit__(self, *_exc: object) -> None:
        self._writer.close()
        self.path.unlink(missing_ok=True)
        self._rewritten.unlink(missing_ok=True)

    def append(self, row: dict[str, Any]) -> None:
        self._writer.write(_encode_row(row) + "\n")
        self._count += 1

    def __len__(self) -> int:
        return self._count

    def __iter__(self) -> Iterator[dict[str, Any]]:
        self._writer.flush()
        with self.path.open("r", encoding="ascii", buffering=_SPOOL_BUFFER_BYTES) as lines:
            yield from map(json.loads, lines)

    def rewrite(self, rows: Iterable[dict[str, Any]]) -> None:
        """Keep ``rows``, made from the present ones, instead of them."""
        with self._rewritten.open("w", encoding="ascii", newline="\n", buffering=_SPOOL_BUFFER_BYTES) as output:
            for row in rows:
                output.write(_encode_row(row) + "\n")
        self._writer.close()
        os.replace(self._rewritten, self.path)
        self._writer = self.path.open("a", encoding="ascii", newline="\n", buffering=_SPOOL_BUFFER_BYTES)


ARRAY_TYPES = (list, StoredArray, RowSpool)
"""What an array of a run payload can be: a list, or rows left in a file."""


def update_rows(
    rows: list[dict[str, Any]] | RowSpool,
    changed: Callable[[Iterable[dict[str, Any]]], Iterator[dict[str, Any]]],
) -> None:
    """Run every row through ``changed``, which edits and yields the rows it is given, in order."""
    if isinstance(rows, RowSpool):
        rows.rewrite(changed(rows))
        return
    for _row in changed(rows):
        pass


def iter_jsonl_items(
    path: Path,
    *,
    offset: int = 0,
    limit: int | None = None,
) -> Iterator[Any]:
    """Yield parsed records of a JSON Lines file, one line at a time.

    ``offset`` skips that many non-blank records without parsing them and
    ``limit`` stops after that many records, so paging a multi-GB JSONL
    stream costs one line scan up to ``offset + limit``. A malformed line
    raises ``JsonStreamError`` naming the line number.
    """
    if limit is not None and limit <= 0:
        return
    yielded = 0
    index = 0
    for line_number, line in iter_jsonl_lines(path):
        if not line.strip():
            continue
        index += 1
        if index <= offset:
            continue
        yield parse_jsonl_line(line, line_number, path)
        yielded += 1
        if limit is not None and yielded >= limit:
            return


def iter_jsonl_bytes(handle: BinaryIO) -> Iterator[bytes]:
    """Keep byte offsets and undecodable rows intact across LF, CRLF and CR."""
    pending = bytearray()
    while block := handle.readline(8192):
        if not pending and block.endswith(b"\n") and block.find(b"\r", 0, -2) == -1:
            yield block
            continue
        # WHY: a block ending in CR may still have the LF of the same line in the next block.
        if pending.endswith(b"\r") and not block.startswith(b"\n"):
            yield bytes(pending)
            pending.clear()
        lines = block.splitlines(keepends=True)
        tail = lines.pop() if not block.endswith(b"\n") else b""
        if pending and lines:
            pending.extend(lines[0])
            lines[0] = bytes(pending)
            pending.clear()
        yield from lines
        pending.extend(tail)
    if pending:
        yield bytes(pending)


def iter_jsonl_rows(
    path: Path, *, limit: int | None = None, unreadable: Callable[[], None] | None = None,
) -> Iterator[tuple[int, dict[str, object] | None]]:
    """``(record_index, row)``: every ``{``-line takes one index (invalid JSON -> ``None``), like the API readers."""
    index = 0
    with open(path, "rb") as handle:
        for line in iter_jsonl_bytes(handle):
            stripped = line.strip()
            if not stripped.startswith(b"{"):
                if stripped and unreadable is not None:
                    unreadable()
                continue
            if limit is not None and index >= limit:
                return
            try:
                row = json.loads(stripped.decode("utf-8"))
            except ValueError:
                row = None
            yield index, row if isinstance(row, dict) else None
            index += 1


def iter_jsonl_lines(path: Path, *, start: int = 0, first_line_number: int = 1) -> Iterator[tuple[int, str]]:
    """Yield numbered lines of a UTF-8 text file in universal-newline mode.

    ``start`` is a byte offset on a line boundary, so a reader can resume
    after the lines another reader has already consumed.
    """
    with open(Path(path), "rb") as raw:
        raw.seek(start)
        with io.TextIOWrapper(raw, encoding="utf-8") as handle:
            yield from enumerate(handle, start=first_line_number)


def parse_jsonl_line(line: str, line_number: int, path: Path) -> Any:
    """Decode one JSON Lines record; a malformed line names its line number."""
    try:
        return json.loads(line)
    except json.JSONDecodeError as exc:
        raise JsonStreamError(f"invalid JSON on line {line_number} of {path}: {exc}") from exc
