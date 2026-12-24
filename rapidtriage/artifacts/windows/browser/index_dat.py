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
import re
import struct
from collections import Counter
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import NamedTuple

from ....core.models import ArtifactRecord
from ..._coverage import (
    failed_source_record,
    isolated_rows,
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
from .values import safe_browser_file_hashes, windows_browser_user_profile
from .webcache import history_row_records

INDEX_DAT_PARSER = "windows-msiecf-index-dat"
INDEX_DAT_SIGNATURE = b"Client UrlCache MMF Ver "
BLOCK = 128
BITMAP_OFFSET = 0x250
RECORDS_OFFSET = 0x4000
MAX_DIRECTORIES = 32
MAX_LISTED_ADDRESSES = 500
HISTORY_PERIOD = re.compile(r":(\d{16}): ")
# Records of these files are no visits, cookies or cached pages; they are counted.
OTHER_LOCATIONS = re.compile(r"(userdata|iecompat|ietld|privacie|feedplat|domstore):", re.IGNORECASE)
TITLE_ENTRY = (0x10, 0x1F)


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
    for path in sorted_evidence_files(root):
        if path.name.lower() == "index.dat":
            yield from isolated_rows(
                PROVIDER_NAME, path, lambda path=path: _file_rows(path, root), subject_ko="Internet Explorer 기록(index.dat)을"
            )


def _file_rows(path: Path, root: Path) -> Iterator[ArtifactRecord]:
    with path.open("rb") as handle:
        # WHY: other programs have an index.dat of their own.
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
            "coverage_status": "parsed",
            "reportability": "triage",
            "user": user,
            "browser": context.browser,
            "source_path": str(path.resolve()),
            "source_format": "msiecf",
            "source_hashes": safe_browser_file_hashes(path),
            "size": size,
            "format_version": version.decode("ascii"),
            "record_counts": dict(sorted(index.counts.items())),
            "url_list": index.redirected,
            "url_list_note": "리디렉션(REDR) 기록의 주소입니다. 이 기록에는 시각이 없습니다.",
            "timestamp": "",
        },
    )
    yield from history_row_records(context, path, rows)
    if index.counts["damaged"]:
        yield failed_source_record(
            PROVIDER_NAME, path, f"Internet Explorer 기록(index.dat)의 손상된 기록 {index.counts['damaged']:,}개를 읽지 못했습니다."
        )
    if index.truncated:
        yield truncated_source_record(
            PROVIDER_NAME, path, f"Internet Explorer 기록(index.dat)에서 처음 {len(rows):,}개까지만 읽었습니다.", rows_read=len(rows)
        )


class _IndexDat:
    def __init__(self, path: Path, blob: bytes, layout: _Layout) -> None:
        self.path = path
        self.blob = blob
        self.layout = layout
        self.counts: Counter[str] = Counter()
        self.redirected: list[str] = []
        self.truncated = False
        folders = min(int.from_bytes(blob[72:76], "little"), MAX_DIRECTORIES)
        self.directories = b"".join(blob[80 + 12 * item : 88 + 12 * item] for item in range(folders)).decode("latin-1")

    def _in_use(self, block: int) -> bool:
        at = BITMAP_OFFSET + block // 8
        return at < RECORDS_OFFSET and bool(self.blob[at] >> (block % 8) & 1)

    def rows(self) -> Iterator[MappedRow]:
        """Rows of every record, also of those in blocks that are free again (deleted entries)."""
        count = 0
        offset = RECORDS_OFFSET
        while offset + 8 <= len(self.blob):
            kind = self.blob[offset : offset + 4]
            in_use = self._in_use((offset - RECORDS_OFFSET) // BLOCK)
            length = int.from_bytes(self.blob[offset + 4 : offset + 8], "little") * BLOCK
            if kind not in (b"URL ", b"REDR", b"LEAK", b"HASH"):
                offset += BLOCK
                continue
            if not length or offset + length > len(self.blob):
                self.counts["damaged"] += in_use
                offset += BLOCK
                continue
            record = self.blob[offset : offset + length]
            if kind == b"URL ":
                row = self._url_row(record, offset, in_use=in_use)
                if row is not None:
                    if count >= MAX_WEBCACHE_ROWS:
                        self.truncated = True
                        return
                    count += 1
                    yield row
            elif kind == b"REDR":
                self.counts["redirected"] += 1
                if len(self.redirected) < MAX_LISTED_ADDRESSES:
                    self.redirected.append(_string(record, 16))
            elif kind == b"LEAK":
                self.counts["leak"] += 1
            offset += length

    def _url_row(self, record: bytes, offset: int, *, in_use: bool) -> MappedRow | None:
        layout = self.layout
        location = _string(record, _dword(record, layout.location)) if len(record) >= MIN_RECORD_BYTES else ""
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
        data = record[start : start + size] if start else b""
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
            "Filename": _string(record, _dword(record, layout.file_name)),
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
            }
        )
        if fields.get("cache_format"):
            fields.update(cache_format="msiecf-content", method_basis="msiecf-content")
        if artifact_type == "browser-history":
            fields["title"] = _page_title(data)
        return artifact_type, timestamp, timestamp_kind, fields, "URL", offset


def _dword(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 4], "little")


def _string(record: bytes, offset: int) -> str:
    return decode_ansi_text(record[offset:].partition(b"\0")[0])[0] if offset else ""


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
