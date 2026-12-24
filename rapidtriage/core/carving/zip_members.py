"""Which ZIP local headers of a source belong to an archive whose start was already seen.

Every member of a ZIP has the same signature as the start of an archive. Judging each one on its own read the
rest of the archive again per member and reported an ordinary archive as one candidate per member.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator

from ..carving_formats import OOXML_APP_PREFIX, _local_sizes

ReadAt = Callable[[int, int], bytes]

MAX_MEMBERS = 1_000_000
# WHY: ZIP format: a size can stand behind the data of its member; this many bytes of one source are searched for them.
MAX_DESCRIPTOR_SEARCH_BYTES = 2 * 1024 * 1024 * 1024
UNKNOWN_END = 1 << 63
_HEADER_BYTES = 30
_MAX_NAME_AND_EXTRA = 2 * 0xFFFF
_CHUNK = 1024 * 1024
_OVERLAP = 32
_SIGNATURE = re.compile(rb"PK(?:\x07\x08|\x03\x04|\x01\x02)")
# WHY: ZIP-based formats: an Office or HWPX file starts with one of these, so such a header may begin a new file
# where an earlier archive was cut.
_DOCUMENT_STARTS = (b"[Content_Types].xml", b"mimetype", b"_rels/", *(prefix.encode() for prefix in OOXML_APP_PREFIX.values()))


class ZipMembers:
    """Members of the archives met so far, in one pass over each archive."""

    def __init__(self, read: ReadAt, source_size: int) -> None:
        self._read = read
        self._source_size = source_size
        self._ends: dict[int, int] = {}
        self._judged = -1
        self._covered_until = 0
        self._search_left = MAX_DESCRIPTOR_SEARCH_BYTES

    def belongs_to_seen_archive(self, offset: int, *, generic: bool) -> bool:
        """Whether the local header at ``offset`` is a later member of an archive; else its members are noted.

        With ``generic`` (the plain ZIP signature) only when an accepted candidate holds the whole member: a candidate
        ends at the carving limit, and what lies behind that needs a candidate of its own."""
        end = self._ends.get(offset)
        if end is None:
            if offset != self._judged and len(self._ends) < MAX_MEMBERS:
                self._judged = offset
                self._ends.update(self._later_members(offset))
            return False
        return not generic or end <= self._covered_until

    def cover(self, end: int) -> None:
        """An accepted ZIP candidate reaches up to ``end``."""
        # WHY: ZIP format: a member cut by the end of the evidence file says it ends behind it; no candidate can.
        self._covered_until = max(self._covered_until, UNKNOWN_END if end >= self._source_size else end)

    def _later_members(self, offset: int) -> Iterator[tuple[int, int]]:
        """``(offset, end)`` of each member after the one at ``offset``; UNKNOWN_END when it cannot be told."""
        first = True
        for _ in range(MAX_MEMBERS):
            end = self._member_end(offset)
            if not first:
                yield offset, UNKNOWN_END if end is None else end
            if end is None:
                return
            first, offset = False, end
            start = self._read(offset, _HEADER_BYTES + 20)
            if not start.startswith(b"PK\x03\x04") or start[_HEADER_BYTES:].startswith(_DOCUMENT_STARTS):
                return

    def _member_end(self, offset: int) -> int | None:
        header = self._read(offset, _HEADER_BYTES)
        if len(header) < _HEADER_BYTES or not header.startswith(b"PK\x03\x04"):
            return None
        name_length, extra_length = int.from_bytes(header[26:28], "little"), int.from_bytes(header[28:30], "little")
        header += self._read(offset + _HEADER_BYTES, min(name_length + extra_length, _MAX_NAME_AND_EXTRA))
        data = offset + _HEADER_BYTES + name_length + extra_length
        compressed = _local_sizes(header, 0)[0]
        return self._after_descriptor(data) if header[6] & 0x08 and not compressed else data + compressed

    def _after_descriptor(self, data: int) -> int | None:
        """End of a member whose size stands behind its data (APPNOTE 4.3.9), proven by that size."""
        position = data
        while self._search_left > 0 and len(chunk := self._read(position, _CHUNK)) > _OVERLAP:
            self._search_left -= len(chunk)
            for match in _SIGNATURE.finditer(chunk, 0, len(chunk) - _OVERLAP + 4):
                found = position + match.start()
                if match[0] == b"PK\x07\x08":
                    sizes = chunk[match.start() + 8 : match.start() + 24]
                    if int.from_bytes(sizes[:4], "little") == found - data and chunk[match.start() + 16 :][:2] == b"PK":
                        return found + 16
                    if int.from_bytes(sizes[:8], "little") == found - data:
                        return found + 24
                elif found - 12 >= data:
                    size = self._read(found - 8, 4)
                    if int.from_bytes(size, "little") == found - 12 - data:
                        return found
            if len(chunk) < _CHUNK:
                return None
            position += len(chunk) - _OVERLAP
        return None
