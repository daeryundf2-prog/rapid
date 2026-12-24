"""``archive.zip::entry`` sources for the file routes: resolution under the run's allowlist and
the entry's bytes as a (ranged) streaming download."""

from __future__ import annotations

import functools
import mimetypes
import re
import zipfile
import zlib
from collections.abc import Iterator
from pathlib import Path

from fastapi import HTTPException
from fastapi.responses import Response, StreamingResponse

from ...core.archive_entry import (
    DAMAGED_ENTRY_MESSAGE,
    ArchiveEntry,
    ArchiveEntryError,
    SourceFile,
    open_source,
    resolve_archive_entry,
)
from ...core.evidence_text import plain_text
from ...core.evidence_text import quote_path as quote
from ...core.jobs import RunJobStore
from ...core.memory_file import MemoryFile
from .constants import EMAIL_PREVIEW_MAX_BYTES
from .helpers import parse_source_preview_archive_request, resolve_allowed_source_file

ENTRY_STREAM_CHUNK_BYTES = 256 * 1024
# WHY: ZIP states a member's CRC-32 once, for the whole member; up to this size it is checked on the bytes held for
# the answer, above it a separate pass over the evidence keeps the member out of memory.
ENTRY_BUFFER_MAX_BYTES = 8 * 1024 * 1024
_RANGE_PATTERN = re.compile(r"bytes=([0-9]{0,18})-([0-9]{0,18})")


def resolve_allowed_source_target(
    store: RunJobStore,
    run_id: str,
    raw_path: str,
    *,
    analysis_id: str | None = None,
    locator: str | None = None,
) -> SourceFile:
    """A run source file, or one member of a ZIP that is itself a run source file.

    The container goes through the same allowlist as every file route; the member is then
    looked up by its exact name inside it and refused (Korean reason) when a guard trips.
    """
    archive_request = parse_source_preview_archive_request(raw_path)
    if archive_request is None:
        return resolve_allowed_source_file(store, run_id, raw_path, analysis_id=analysis_id, locator=locator)
    archive_path = resolve_allowed_source_file(
        store, run_id, archive_request["archive_path"], analysis_id=analysis_id, locator=locator
    )
    return resolve_entry_or_raise(archive_path, archive_request["entry_name"])


def resolve_entry_or_raise(archive_path: Path, entry_name: str) -> ArchiveEntry:
    try:
        return resolve_archive_entry(archive_path, entry_name)
    except ArchiveEntryError as exc:
        raise HTTPException(status_code=exc.status, detail=str(exc)) from exc


def entry_in_memory(entry: ArchiveEntry) -> MemoryFile:
    """The member as a file-like path for the mail viewer; refused when it is larger than the viewer reads."""
    if entry.size > EMAIL_PREVIEW_MAX_BYTES:
        raise HTTPException(status_code=413, detail=f"메일 크기({entry.size:,}바이트)가 미리보기 한도를 넘습니다. 원본을 내려받아 여세요")
    try:
        with open_source(entry) as handle:
            return MemoryFile.holding(str(entry), handle.read())
    except (ArchiveEntryError, zipfile.BadZipFile, zlib.error, EOFError, RuntimeError, OSError) as exc:
        raise HTTPException(status_code=422, detail=f"압축 파일 안의 메일을 읽지 못했습니다: {exc}") from exc


def parse_byte_range(header: str | None, size: int) -> tuple[int, int] | None:
    """The inclusive ``(start, end)`` of a single ``bytes=`` range, ``None`` for a whole-body answer."""
    if not header:
        return None
    match = _RANGE_PATTERN.fullmatch(header.strip())
    if match is None or match.groups() == ("", ""):
        return None
    first, last = match.groups()
    if first:
        start = int(first)
        end = min(int(last), size - 1) if last else size - 1
    else:
        start, end = max(size - int(last), 0), size - 1
    if start >= size or start > end:
        raise HTTPException(
            status_code=416, detail="요청한 바이트 범위가 항목 밖입니다", headers={"Content-Range": f"bytes */{size}"}
        )
    return start, end


def _iter_entry_bytes(entry: ArchiveEntry, start: int, length: int) -> Iterator[bytes]:
    with open_source(entry) as handle:
        if start:
            handle.seek(start)
        remaining = length
        while remaining > 0:
            chunk = handle.read(min(ENTRY_STREAM_CHUNK_BYTES, remaining))
            if not chunk:
                raise ArchiveEntryError(DAMAGED_ENTRY_MESSAGE, status=422)
            remaining -= len(chunk)
            yield chunk


@functools.lru_cache(maxsize=64)
def _check_entry(entry: ArchiveEntry, _archive_state: tuple[int, int, int]) -> None:
    """Read ``entry`` once to its end, where its size and CRC-32 are known to hold; refuses a damaged one.

    WHY: a media player asks for one evidence member in many ranges; the state of the archive file keys the result.
    """
    for _chunk in _iter_entry_bytes(entry, 0, entry.size):
        pass


def archive_entry_response(entry: ArchiveEntry, range_header: str | None) -> Response:
    """The entry's bytes, their CRC-32 checked before the headers go out; one ``Range`` is honoured (206).

    WHY: a member damaged past its first bytes used to end a 200 download early, which leaves a cut file that
    looks like the evidence; the examiner gets a stated refusal instead.
    """
    byte_range = parse_byte_range(range_header, entry.size)
    start, end = byte_range if byte_range else (0, entry.size - 1)
    length = max(end - start + 1, 0)
    headers = {
        "Accept-Ranges": "bytes",
        "Content-Length": str(length),
        "Content-Disposition": f"attachment; filename*=utf-8''{quote(plain_text(entry.name))}",
    }
    if byte_range:
        headers["Content-Range"] = f"bytes {start}-{end}/{entry.size}"
    status_code = 206 if byte_range else 200
    media_type = mimetypes.guess_type(entry.name)[0] or "application/octet-stream"
    if entry.size <= ENTRY_BUFFER_MAX_BYTES:
        content = b"".join(_iter_entry_bytes(entry, 0, entry.size))
        return Response(content[start : end + 1], status_code=status_code, media_type=media_type, headers=headers)
    archive_stat = entry.archive_path.stat()
    _check_entry(entry, (archive_stat.st_size, archive_stat.st_mtime_ns, archive_stat.st_ino))
    return StreamingResponse(
        _iter_entry_bytes(entry, start, length), status_code=status_code, media_type=media_type, headers=headers
    )
