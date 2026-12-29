"""Finds the rows of a log of extracted files by path without holding the log in memory."""

from __future__ import annotations

import json
from array import array
from bisect import bisect_left
from collections.abc import Iterator
from contextlib import nullcontext
from pathlib import Path
from typing import BinaryIO

from .stage_files import normalize_relative_key

_HASH_MASK = (1 << 64) - 1
_POSITION_BITS = 48


class LogIndex:
    """The rows of a JSONL log by ``normalize_relative_key`` of their ``output_path``; the first line is a header.

    WHY: a volume can hold a million files; this keeps a hash and a byte offset (16 bytes) per file
    and reads the row from the log."""

    def __init__(self, log: BinaryIO | None) -> None:
        self._log = log
        self._path = Path(log.name) if log is not None else None
        packed = [
            (hash(key) & _HASH_MASK) << _POSITION_BITS | position for position, key in self._keys(log)
        ] if log is not None else []
        packed.sort()
        self._hashes = array("Q", (item >> _POSITION_BITS for item in packed))
        self._positions = array("Q", (item & ((1 << _POSITION_BITS) - 1) for item in packed))

    def _keys(self, log: BinaryIO) -> Iterator[tuple[int, str]]:
        """The offset and the key of each row that can be looked up."""
        position = len(log.readline())
        for line in log:
            yield position, _key_of(line)
            position += len(line)

    def lines(self, key: str) -> list[bytes]:
        """The log lines of ``key``, in the order of the log."""
        return [line for _position, line in self._found(key)]

    def _found(self, key: str) -> list[tuple[int, bytes]]:
        wanted = hash(key) & _HASH_MASK
        index = bisect_left(self._hashes, wanted)
        if self._path is None or index == len(self._hashes) or self._hashes[index] != wanted:
            return []
        found = []
        with nullcontext(self._log) if self._log is not None else self._path.open("rb") as log:
            while index < len(self._hashes) and self._hashes[index] == wanted:
                log.seek(self._positions[index])
                line = log.readline()
                if _key_of(line) == key:
                    found.append((self._positions[index], line))
                index += 1
        return found

    def close(self) -> None:
        """Let go of the log file, which Windows cannot replace while it is open; a later look-up opens it for itself."""
        if self._log is not None:
            self._log.close()
            self._log = None


def _key_of(line: bytes) -> str:
    return normalize_relative_key(json.loads(line)["output_path"])
