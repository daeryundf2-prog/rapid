"""Committed pages of the write-ahead log beside a legacy KakaoTalk PC chat database.

The log is an ordinary SQLite WAL (https://www.sqlite.org/fileformat2.html#the_write_ahead_log)
whose page images are encrypted like the pages of the database, with plain frame headers and with
checksums over the encrypted bytes (Park, Kim, Kim 2025, doi:10.13089/JKIISC.2025.35.5.1061,
section 2.1). SQLite reads the last committed frame of every page instead of the page in the
database, so messages can be in the log only.
"""

from __future__ import annotations

import struct
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

WAL_HEADER_SIZE = 32
FRAME_HEADER_SIZE = 24
# WHY: SQLite file format 4.1: the last bit of the magic says whether the checksums read words big-endian.
CHECKSUM_FORMATS = {0x377F0682: "<", 0x377F0683: ">"}
PAGE_SIZES = frozenset(1 << power for power in range(9, 17))
WAL_SIZE_LIMIT = 512 * 1024 * 1024

STATUS_NOTES = {
    "absent": "",
    "empty": "",
    "applied": "WAL의 확정된 쪽을 반영함",
    "nothing-committed": "WAL에 확정된 쪽이 없음",
    "partial": "WAL 일부만 반영함 — 손상된 곳 뒤의 최근 메시지는 확인 못 함",
    "not-applied": "WAL 미반영 — 최근 메시지가 빠졌을 수 있음",
}


@dataclass
class WalResult:
    status: str = "absent"
    reason: str = ""
    size: int = 0
    committed_frames: int = 0
    unread_bytes: int = 0
    database_pages: int = 0
    pages: dict[int, int] = field(default_factory=dict)

    @property
    def incomplete(self) -> bool:
        return self.status in {"partial", "not-applied"}

    def row_fields(self) -> dict[str, object]:
        note = STATUS_NOTES[self.status]
        return {
            "wal_status": self.status,
            "wal_note_ko": f"{note}({self.reason})" if note and self.reason else note,
            "wal_size": self.size,
            "wal_committed_frames": self.committed_frames,
            "wal_applied_pages": len(self.pages) if self.status in {"applied", "partial"} else 0,
            "wal_unread_bytes": self.unread_bytes,
        }


def not_applied(result: WalResult, reason: str) -> WalResult:
    result.status = "not-applied"
    result.reason = reason
    result.unread_bytes = result.size
    result.pages = {}
    return result


def _checksum(words: tuple[int, ...], first: int, second: int) -> tuple[int, int]:
    for index in range(0, len(words), 2):
        first = (first + words[index] + second) & 0xFFFFFFFF
        second = (second + words[index + 1] + first) & 0xFFFFFFFF
    return first, second


def scan_wal(database: Path, *, page_size: int | None) -> WalResult:
    """Where the last committed image of each page is in ``<database>-wal``; nothing is decrypted.

    ``page_size`` is the one of the database, or ``None`` when only the log can tell it."""
    path = database.with_name(database.name + "-wal")
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return WalResult()
    except OSError:
        return not_applied(WalResult(), "WAL 크기 확인 실패")
    result = WalResult(status="empty", size=size)
    if not size:
        return result
    if size > WAL_SIZE_LIMIT:
        return not_applied(result, f"WAL이 상한({WAL_SIZE_LIMIT // (1024 * 1024)} MB)보다 큼")
    try:
        with path.open("rb") as handle:
            header = handle.read(WAL_HEADER_SIZE)
            if len(header) < WAL_HEADER_SIZE:
                return not_applied(result, "WAL 머리글이 잘림")
            magic, _version, wal_page_size, _sequence, salt1, salt2, *stored = struct.unpack(">8I", header)
            order = CHECKSUM_FORMATS.get(magic)
            if order is None:
                return not_applied(result, "SQLite WAL 머리글이 아님")
            running = _checksum(struct.unpack(f"{order}6I", header[:24]), 0, 0)
            if running != tuple(stored):
                return not_applied(result, "WAL 머리글 체크섬 불일치")
            if page_size is not None and wal_page_size != page_size:
                return not_applied(result, f"WAL의 쪽 크기 {wal_page_size}가 DB의 {page_size}와 다름")
            if wal_page_size not in PAGE_SIZES:
                return not_applied(result, "WAL의 쪽 크기 값이 올바르지 않음")
            page_size = wal_page_size
            words = struct.Struct(f"{order}{page_size // 4}I")
            pending: dict[int, int] = {}
            frames = 0
            end = WAL_HEADER_SIZE
            damaged = False
            while True:
                offset = handle.tell()
                frame = handle.read(FRAME_HEADER_SIZE)
                image = handle.read(page_size)
                if len(frame) < FRAME_HEADER_SIZE or len(image) < page_size:
                    damaged = bool(frame)
                    break
                number, pages_after_commit, frame_salt1, frame_salt2, first, second = struct.unpack(">6I", frame)
                if (frame_salt1, frame_salt2) != (salt1, salt2):
                    break
                running = _checksum(struct.unpack(f"{order}2I", frame[:8]), *running)
                running = _checksum(words.unpack(image), *running)
                if running != (first, second) or not number:
                    damaged = True
                    break
                frames += 1
                pending[number] = offset + FRAME_HEADER_SIZE
                if pages_after_commit:
                    result.pages.update(pending)
                    pending = {}
                    result.committed_frames = frames
                    result.database_pages = pages_after_commit
                    end = handle.tell()
    except OSError:
        return not_applied(result, "WAL 읽기 실패")
    if damaged:
        result.unread_bytes = size - end
        result.reason = "체크섬이 맞지 않거나 잘린 곳에서 멈춤"
        result.status = "partial" if result.pages else "not-applied"
    else:
        result.status = "applied" if result.pages else "nothing-committed"
    return result


def apply_wal(
    database: Path,
    plaintext: Path,
    result: WalResult,
    *,
    page_size: int,
    decrypt_page: Callable[[bytes], bytes],
) -> None:
    """Write the pages ``result`` found into the decrypted copy ``plaintext``."""
    if not result.pages:
        return
    with database.with_name(database.name + "-wal").open("rb") as source, plaintext.open("r+b") as target:
        for number, offset in sorted(result.pages.items()):
            if number > result.database_pages:
                continue
            source.seek(offset)
            target.seek((number - 1) * page_size)
            target.write(decrypt_page(source.read(page_size)))
        target.truncate(result.database_pages * page_size)
