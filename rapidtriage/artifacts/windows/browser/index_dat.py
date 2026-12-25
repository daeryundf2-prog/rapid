"""``index.dat``: the history, cookie and cache list of Internet Explorer 4 to 9 (MSIE Cache File, "Client UrlCache MMF").

Format (libmsiecf, "MSIE Cache File (index.dat) format specification"): a header, a bitmap of the 128-byte blocks in use, and
records from offset 0x4000. A ``URL`` record holds an address, two FILETIMEs and the response headers or the page title;
``REDR`` is a redirected address without a time, ``LEAK`` a cache file that Windows could not delete.

What the two times mean depends on the file:

==================  =============================================  ==================================
file                first ("primary") time                         second time
==================  =============================================  ==================================
history (main)      last visit, UTC                                last visit, UTC
history (a day)     last visit, UTC                                last visit, local time of the computer
history (a week)    creation of the index, UTC                     last visit, local time of the computer
cache               last access, UTC                               change on the server, UTC
cookies             last access, UTC                               last change, UTC
==================  =============================================  ==================================

These are the times of the containers of ``WebCacheV01.dat``, so its row builder makes the rows. The FAT date and times of
a record (expiry, last check) are UTC.
"""

from __future__ import annotations

import datetime as dt
import io
import re
import struct
from collections import Counter
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import NamedTuple

from ....core.hash_cache import hash_stream
from ....core.models import ArtifactRecord
from ..._coverage import (
    failed_source_record,
    isolated_files,
    truncated_source_record,
)
from ..._text_encoding import decode_ansi_text
from ..._walk import sorted_evidence_files
from ..browser_webcache import (
    FILETIME_EPOCH,
    MAX_WEBCACHE_BYTES,
    MAX_WEBCACHE_ROWS,
    MappedRow,
    container_mapping,
    map_container_row,
)
from .constants import PARSER_VERSION, PROVIDER_NAME
from .row_records import BrowserRowContext
from .values import windows_browser_user_profile
from .webcache import history_row_records

INDEX_DAT_PARSER = "windows-msiecf-index-dat"
INDEX_DAT_SIGNATURE = b"Client UrlCache MMF Ver "
BLOCK = 128
BITMAP_OFFSET = 0x250
RECORDS_OFFSET = 0x4000
MAX_DIRECTORIES = 32
MAX_LISTED_ADDRESSES = 500
HISTORY_PERIOD = re.compile(r":(\d{16}): ")
# WHY: format: Records of these files are no visits, cookies or cached pages; they are counted.
OTHER_LOCATIONS = re.compile(r"(userdata|iecompat|ietld|privacie|feedplat|domstore):", re.IGNORECASE)
TITLE_ENTRY = (0x10, 0x1F)
RECORD_KINDS = frozenset({b"URL ", b"REDR", b"LEAK", b"HASH"})
REDIRECT_HASH_FLAGS = 5
UNINITIALIZED = bytes.fromhex("efbeadde")
HASH_TABLE_BLOCKS = 32
# WHY: format: WinINet accepts addresses up to 2,083 characters; the rest is room for the user name and for file addresses.
MAX_ADDRESS_BYTES = 8192
MAX_DATA_BYTES = 64 * 1024
MAX_TITLE_CHARS = 1024


class _Layout(NamedTuple):
    """Offsets of the fields of a ``URL`` record that moved between the format versions."""

    location: int
    directory: int
    file_name: int
    data: int
    checked: int
    hits: int
    expiry_is_filetime: bool


LAYOUTS = {
    b"4.7": _Layout(location=56, directory=60, file_name=64, data=72, checked=84, hits=88, expiry_is_filetime=True),
    b"5.2": _Layout(location=52, directory=56, file_name=60, data=68, checked=80, hits=84, expiry_is_filetime=False),
}
MIN_RECORD_BYTES = 104


def collect_index_dat_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    yield from isolated_files(
        PROVIDER_NAME,
        (path for path in sorted_evidence_files(root) if path.name.lower() == "index.dat"),
        lambda path: _file_rows(path, root),
        subject_ko="Internet Explorer 기록(index.dat)을",
    )


def _file_rows(path: Path, root: Path) -> Iterator[ArtifactRecord]:
    with path.open("rb") as handle:
        # WHY: format: other programs, Office among them, have an index.dat of their own.
        if handle.read(len(INDEX_DAT_SIGNATURE)) != INDEX_DAT_SIGNATURE:
            return
        version = handle.read(3)
        size = path.stat().st_size
        layout = LAYOUTS.get(version)
        if layout is None or size > MAX_WEBCACHE_BYTES:
            why = f"크기 {size:,}바이트가 상한을 넘음" if layout else f"모르는 형식 버전 {version.decode('latin-1')}"
            yield failed_source_record(PROVIDER_NAME, path, f"Internet Explorer 기록(index.dat)을 읽지 못했습니다: {why}")
            return
        handle.seek(0)
        blob = handle.read()
    index = _IndexDat(path, blob, layout)
    rows = list(index.rows())
    problems = index.problems()
    user = str(windows_browser_user_profile(path, root=root)["profile_name"])
    context = BrowserRowContext(provider=PROVIDER_NAME, user=user, browser="ie-edge-legacy", profile="index.dat")
    yield ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="msiecf-file",
        path=str(path.resolve()),
        supported=True,
        details={
            "parser": INDEX_DAT_PARSER,
            "parser_version": PARSER_VERSION,
            "coverage_status": "partial" if problems or index.truncated else "parsed",
            "reportability": "triage",
            "user": user,
            "browser": context.browser,
            "source_path": str(path.resolve()),
            "source_format": "msiecf",
            "source_hashes": hash_stream(io.BytesIO(blob)),
            "size": size,
            "format_version": version.decode("ascii"),
            "record_counts": {name: count for name, count in sorted(index.counts.items()) if count},
            "url_list": index.redirected,
            "url_list_total": index.counts["redirected"],
            "url_list_truncated": index.counts["redirected"] > len(index.redirected),
            "url_list_note": "리디렉션(REDR) 기록의 주소입니다. 이 기록에는 시각이 없습니다."
            + (f" {index.counts['redirected']:,}개 가운데 처음 {len(index.redirected):,}개만 실었습니다." if index.counts["redirected"] > len(index.redirected) else ""),
            "timestamp": "",
        },
    )
    yield from history_row_records(context, path, rows)
    if problems:
        yield failed_source_record(
            PROVIDER_NAME, path, f"Internet Explorer 기록(index.dat)을 모두 읽지 못해 빠진 기록이 있을 수 있습니다: {', '.join(problems)}."
        )
    if index.truncated:
        yield truncated_source_record(
            PROVIDER_NAME, path, f"Internet Explorer 기록(index.dat)에서 처음 {len(rows):,}개까지만 읽었습니다.", rows_read=len(rows)
        )


class _Record(NamedTuple):
    kind: bytes
    offset: int
    end: int
    live: bool


class _IndexDat:
    def __init__(self, path: Path, blob: bytes, layout: _Layout) -> None:
        self.path = path
        self.blob = blob
        self.layout = layout
        self.counts: Counter[str] = Counter()
        self.redirected: list[str] = []
        self.truncated = False
        folders = min(_dword(blob, 72), MAX_DIRECTORIES)
        self.directories = b"".join(blob[80 + 12 * item : 88 + 12 * item] for item in range(folders)).decode("latin-1")
        self.listed = self._listed_records()

    def problems(self) -> list[str]:
        """What the file holds, or should hold, and no row shows."""
        found = []
        stated = _dword(self.blob, 28)
        if stated > len(self.blob):
            found.append(f"머리글의 크기는 {stated:,}바이트인데 {len(self.blob):,}바이트만 있음")
        if damaged := self.counts["damaged"]:
            found.append(f"손상된 기록 {damaged:,}개")
        if unread := self.counts["unread-blocks"]:
            found.append(f"사용 중이지만 기록으로 읽을 수 없는 128바이트 블록 {unread:,}개")
        return found

    def _in_use(self, offset: int) -> bool:
        block = (offset - RECORDS_OFFSET) // BLOCK
        at = BITMAP_OFFSET + block // 8
        if at >= RECORDS_OFFSET:
            # WHY: format: the bitmap ends where the records start, so of a block past its range only the hash table tells.
            return offset in (self.listed or ())
        return at < len(self.blob) and bool(self.blob[at] >> (block % 8) & 1)

    def _listed_records(self) -> set[int] | None:
        """Offsets of the records in the hash table, which has every live address; None when the file has no table."""
        listed: set[int] = set()
        seen: set[int] = set()
        read_blocks: set[int] = set()
        offset = _dword(self.blob, 32)
        while offset // BLOCK not in read_blocks and self.blob[offset : offset + 4] == b"HASH":
            seen.add(offset)
            # WHY: format: a table is 32 blocks long and no two overlap; a damaged file must not have its blocks read again and again.
            blocks = min(_dword(self.blob, offset + 4), HASH_TABLE_BLOCKS)
            read_blocks.update(range(offset // BLOCK, offset // BLOCK + max(blocks, 1)))
            end = min(offset + blocks * BLOCK, len(self.blob) - 7)
            for entry in range(offset + 16, end, 8):
                value, record = struct.unpack_from("<II", self.blob, entry)
                # WHY: format: bit 0 marks an entry that is not used, and so does an offset equal to the hash.
                if value != record and (not value & 1 or value & 0x1F == REDIRECT_HASH_FLAGS):
                    listed.add(record)
            offset = _dword(self.blob, offset + 8)
        return listed | seen if seen else None

    def _records(self) -> list[_Record]:
        """Every record with where it ends: at the length it states, or before a record that starts inside that.

        A record inside a live one is only live itself when the hash table lists it. Else it is what an earlier record left
        in the unused end of the blocks.
        """
        starts = [offset for offset in range(RECORDS_OFFSET, len(self.blob) - 7, BLOCK) if self.blob[offset : offset + 4] in RECORD_KINDS]
        certain = [self._in_use(offset) and (self.listed is None or offset in self.listed) for offset in starts]
        following = len(self.blob)
        next_certain = [0] * len(starts)
        for index in range(len(starts) - 1, -1, -1):
            next_certain[index] = following
            if certain[index]:
                following = starts[index]
        records: list[_Record] = []
        live_end = 0
        for index, offset in enumerate(starts):
            live = self._in_use(offset) and (offset >= live_end or certain[index])
            stated = offset + _dword(self.blob, offset + 4) * BLOCK
            limit = next_certain[index] if live else starts[index + 1] if index + 1 < len(starts) else len(self.blob)
            if not live and offset < live_end:
                limit = min(limit, live_end)
            end = min(stated, limit)
            if live:
                self.counts["damaged"] += stated > limit or stated == offset
                live_end = end
            if end > offset:
                records.append(_Record(self.blob[offset : offset + 4], offset, end, live))
        return records

    def _count_unread_blocks(self, records: list[_Record]) -> None:
        """Count the blocks in use that belong to no live record."""
        offset = RECORDS_OFFSET
        for start, end in [(record.offset, record.end) for record in records if record.live] + [(len(self.blob), 0)]:
            while offset < start:
                if self.blob[offset : offset + 4] == UNINITIALIZED and self._in_use(offset):
                    # WHY: format: the blocks taken for a hash table that was not written yet.
                    offset += HASH_TABLE_BLOCKS * BLOCK
                    continue
                self.counts["unread-blocks"] += self._in_use(offset)
                offset += BLOCK
            offset = max(offset, end)

    def rows(self) -> Iterator[MappedRow]:
        """Rows of every record, also of those in blocks that are free again (deleted entries)."""
        records = self._records()
        self._count_unread_blocks(records)
        count = 0
        for kind, offset, end, live in records:
            if kind == b"URL ":
                row = self._url_row(self.blob[offset:end], offset, in_use=live)
                if row is not None:
                    if count >= MAX_WEBCACHE_ROWS:
                        self.truncated = True
                        return
                    count += 1
                    yield row
            elif kind == b"REDR":
                self.counts["redirected"] += 1
                if len(self.redirected) < MAX_LISTED_ADDRESSES:
                    self.redirected.append(_text(self.blob[offset:end], 16).text)
            elif kind == b"LEAK":
                self.counts["leak"] += 1

    def _url_row(self, record: bytes, offset: int, *, in_use: bool) -> MappedRow | None:
        layout = self.layout
        address = _text(record, _dword(record, layout.location)) if len(record) >= MIN_RECORD_BYTES else _Text()
        location = address.text
        if not location:
            self.counts["damaged"] += in_use
            return None
        self.counts["url" if in_use else "url-deleted"] += 1
        if other := OTHER_LOCATIONS.match(location):
            self.counts[f"other-{other[1].lower()}"] += 1
            return None
        container = _container(location)
        modified, accessed = struct.unpack_from("<QQ", record, 8)
        start, size = struct.unpack_from("<II", record, layout.data)
        data = record[start : start + min(size, MAX_DATA_BYTES)] if start else b""
        values = {
            "EntryId": offset,
            "Url": location,
            "AccessedTime": accessed,
            "ModifiedTime": modified,
            "ExpiryTime": int.from_bytes(record[24:32], "little") if layout.expiry_is_filetime else _fat_filetime(record, 24),
            "SyncTime": _fat_filetime(record, layout.checked),
            "AccessCount": _dword(record, layout.hits),
            "FileSize": _dword(record, 32),
            "SecureDirectory": record[layout.directory],
            "Filename": _text(record, _dword(record, layout.file_name)).text,
            "ResponseHeaders": data,
        }
        artifact_type, timestamp, timestamp_kind, fields = map_container_row(
            self.path, container_mapping(container), container, values, secure_dirs=self.directories, base_dirs=(self.path.parent,)
        )
        fields.update(
            {
                "parser": INDEX_DAT_PARSER,
                "parser_version": PARSER_VERSION,
                "recovery_method": "parsed" if in_use else "unallocated-block",
                "webcache_container": container,
                "source_offset": offset,
                "record_deleted_flag": not in_use,
                "url_truncated": not address.complete,
                # WHY: encoding: the file does not name its code page, so letters outside ASCII are a guess.
                "url_encoding": address.encoding,
                "url_encoding_guessed": address.encoding != "ascii",
            }
        )
        if fields.get("cache_format"):
            fields.update(cache_format="msiecf-content", method_basis="msiecf-content")
        if artifact_type == "browser-history":
            title = _page_title(data)
            fields.update(title=title[:MAX_TITLE_CHARS], title_truncated=len(title) > MAX_TITLE_CHARS)
        return artifact_type, timestamp, timestamp_kind, fields, "URL", offset


def _dword(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 4], "little")


class _Text(NamedTuple):
    text: str = ""
    encoding: str = "ascii"
    complete: bool = True


def _text(record: bytes, offset: int) -> _Text:
    """The string at ``offset``; not complete when it is over the limit or its end is not in the record."""
    if not 0 < offset < len(record):
        return _Text()
    raw, end, _ = record[offset : offset + MAX_ADDRESS_BYTES].partition(b"\0")
    return _Text(*decode_ansi_text(raw), complete=bool(end))


def _container(location: str) -> str:
    """The WebCache name of the container that has this kind of address."""
    if period := HISTORY_PERIOD.match(location):
        return f"MSHist01{period[1]}"
    head = location.partition(":")[0].lower()
    return {"visited": "History", "cookie": "Cookies", "iedownload": "iedownload"}.get(head, "Content")


def _fat_filetime(record: bytes, offset: int) -> int:
    """FILETIME of a FAT date (first word) and time; 0 when it is not set or no date."""
    date, time = struct.unpack_from("<HH", record, offset)
    try:
        moment = dt.datetime(
            1980 + (date >> 9), date >> 5 & 15, date & 31, time >> 11, time >> 5 & 63, (time & 31) * 2, tzinfo=dt.timezone.utc
        )
    except ValueError:
        return 0
    return int((moment - FILETIME_EPOCH).total_seconds()) * 10_000_000


def _page_title(data: bytes) -> str:
    """Title entry of a visited page: entries of (size, entry type, value type, value), ended by one of size 0."""
    offset = 0
    while offset + 4 <= len(data):
        size = int.from_bytes(data[offset : offset + 2], "little")
        if size < 4:
            break
        if (data[offset + 2], data[offset + 3]) == TITLE_ENTRY:
            text = data[offset + 4 : offset + size]
            return text[: len(text) // 2 * 2].decode("utf-16-le", errors="replace").partition("\0")[0]
        offset += size
    return ""
