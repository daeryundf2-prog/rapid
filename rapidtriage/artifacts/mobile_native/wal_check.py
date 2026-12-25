"""Whether SQLite could use the whole write-ahead log of a copied database. SQLite skips a broken log without an error."""

from __future__ import annotations

import struct
import sys
from pathlib import Path


def wal_problem(database: Path) -> str:
    """Why recent changes in the log were left out, in Korean; empty when nothing was.

    Ask after the first query: SQLite then has noted in the ``-shm`` beside the copy how many frames it took. Frames after
    those are leftovers of an older log (other salts) or an unfinished write; one with the log's own salts and a wrong
    checksum is damage. https://www.sqlite.org/walformat.html
    """
    # WHY: importing the package at module load loops back into rapidtriage.artifacts.
    from ...core.sqlite_wal.constants import (
        SQLITE_WAL_FRAME_HEADER_SIZE,
        SQLITE_WAL_HEADER_SIZE,
        SQLITE_WAL_MAGIC_VALUES,
    )
    from ...core.sqlite_wal.wal_frames import wal_checksum

    wal = database.with_name(database.name + "-wal")
    try:
        size = wal.stat().st_size
    except FileNotFoundError:
        return ""
    if not size:
        return ""
    with wal.open("rb") as handle:
        header = handle.read(SQLITE_WAL_HEADER_SIZE)
        if len(header) < SQLITE_WAL_HEADER_SIZE:
            return "로그의 머리 부분이 잘려 로그 전체를 읽지 못했습니다"
        magic, _version, page_size, _sequence, _salt1, _salt2, *checksum = struct.unpack(">8I", header)
        order = {"little-endian": "<", "big-endian": ">"}.get(SQLITE_WAL_MAGIC_VALUES.get(magic, ""), "")
        if not order or wal_checksum(header[:24], order) != tuple(checksum):
            if not any(header) and not any(handle.read(page_size or 65536)):
                return ""  # WHY: format: a log that was emptied with zeros
            return "로그의 머리 부분이 깨져 로그 전체를 읽지 못했습니다"
        used, running = _frames_used(database, header[16:24]) or (0, (checksum[0], checksum[1]))
        frame_size = SQLITE_WAL_FRAME_HEADER_SIZE + page_size
        handle.seek(SQLITE_WAL_HEADER_SIZE + used * frame_size)
        whole, lost = True, 0
        while frame := handle.read(frame_size):
            if len(frame) < SQLITE_WAL_FRAME_HEADER_SIZE:
                break
            own = frame[8:16] == header[16:24]
            if whole:
                whole = own and len(frame) == frame_size
                if whole:
                    page = frame[SQLITE_WAL_FRAME_HEADER_SIZE:]
                    running = wal_checksum(page, order, wal_checksum(frame[:8], order, running))
                    whole = running == struct.unpack(">2I", frame[16:24])
            lost += own and not whole
    return f"로그의 {lost:,}쪽이 깨져 그 뒤의 변경을 읽지 못했습니다" if lost else ""


def _frames_used(database: Path, salts: bytes) -> tuple[int, tuple[int, int]] | None:
    """Frames SQLite took and their running checksum, from the wal-index header it wrote; None when there is none."""
    try:
        with database.with_name(database.name + "-shm").open("rb") as handle:
            index = handle.read(48)
    except OSError:
        return None
    if len(index) < 48 or not index[12] or index[32:40] != salts:
        return None
    frames, _pages, first, second = struct.unpack_from("<4I" if sys.byteorder == "little" else ">4I", index, 16)
    return frames, (first, second)
