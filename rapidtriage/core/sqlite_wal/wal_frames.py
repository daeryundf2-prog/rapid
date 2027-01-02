"""WAL frame parsing and schema annotation of frame records."""

from __future__ import annotations

import hashlib
import struct
from collections.abc import Iterator
from pathlib import Path

from .btree import sqlite_page_profile
from .constants import (
    SQLITE_DATABASE_HEADER_SIZE,
    SQLITE_WAL_FRAME_HEADER_SIZE,
    SQLITE_WAL_HEADER_SIZE,
    SQLITE_WAL_MAGIC_VALUES,
)
from .files import file_row
from .schema import (
    sqlite_cell_schema_mapping,
    sqlite_header_fields,
    sqlite_header_text_encoding,
    sqlite_schema_rootpage_map,
)


def wal_checksum(data: bytes, word_order: str, seed: tuple[int, int] = (0, 0)) -> tuple[int, int]:
    """Running WAL checksum over pairs of 32-bit words (file format 4.2); ``word_order`` is ``<`` or ``>``."""
    s0, s1 = seed
    words = struct.unpack(f"{word_order}{len(data) // 4}I", data)
    for index in range(0, len(words), 2):
        s0 = (s0 + words[index] + s1) & 0xFFFFFFFF
        s1 = (s1 + words[index + 1] + s0) & 0xFFFFFFFF
    return s0, s1


def parse_sqlite_wal_file(
    wal_path: Path, *, max_frames: int, header_profile: dict[str, object] | None = None
) -> dict[str, object]:
    """Frames of a WAL file; ``header_profile`` is the header of its database, replaced by a page 1 found in the WAL.

    ``checksum_valid`` is SQLite's own test for a frame: the salts match the header and the running checksum
    holds from the header up to this frame. SQLite ignores the first frame that fails it and all later ones.
    ``committed`` says whether SQLite applies the frame: only valid frames up to the last valid commit frame are
    part of a transaction (file format 4.4); a valid frame after it belongs to a write that never committed.
    ``None`` when the preview stops before the end of the WAL, where a later commit frame may still come.
    """
    database_header = header_profile or {}
    schema_cookie = database_header.get("schema_cookie")
    schema_changed = False
    size = wal_path.stat().st_size
    with wal_path.open("rb") as handle:
        header = handle.read(SQLITE_WAL_HEADER_SIZE)
        if len(header) < SQLITE_WAL_HEADER_SIZE:
            return {**file_row(wal_path), "status": "invalid-short-header", "frames": []}
        magic, version, page_size, checkpoint_sequence, salt1, salt2, checksum1, checksum2 = struct.unpack(">IIIIIIII", header)
        endian = SQLITE_WAL_MAGIC_VALUES.get(magic, "unknown")
        valid_page_size = 512 <= page_size <= 65536 and not page_size & (page_size - 1)
        word_order = "<" if endian == "little-endian" else ">"
        running = wal_checksum(header[:24], word_order)
        checksum_valid = header_checksum_valid = endian != "unknown" and running == (checksum1, checksum2)
        frames = []
        frame_index = 0
        while valid_page_size and frame_index < max_frames:
            frame_header = handle.read(SQLITE_WAL_FRAME_HEADER_SIZE)
            if len(frame_header) < SQLITE_WAL_FRAME_HEADER_SIZE:
                break
            page = handle.read(page_size)
            if len(page) < page_size:
                break
            page_number, commit_db_size, frame_salt1, frame_salt2, frame_checksum1, frame_checksum2 = struct.unpack(
                ">IIIIII",
                frame_header,
            )
            frame_index += 1
            salt_matches = (frame_salt1, frame_salt2) == (salt1, salt2)
            if checksum_valid:
                running = wal_checksum(page, word_order, wal_checksum(frame_header[:8], word_order, running))
                checksum_valid = salt_matches and running == (frame_checksum1, frame_checksum2)
            page_one_header = sqlite_header_fields(page[:SQLITE_DATABASE_HEADER_SIZE]) if page_number == 1 else {}
            if page_one_header.get("status") == "parsed":
                database_header = page_one_header
            if page_number == 1 and schema_cookie is not None and page_one_header.get("schema_cookie") != schema_cookie:
                schema_changed = True
            frames.append(
                {
                    "frame_index": frame_index,
                    "page_number": page_number,
                    "commit_db_size_pages": commit_db_size,
                    **({"schema_changed": True} if schema_changed else {}),
                    "is_commit_frame": commit_db_size > 0,
                    "salt_matches_header": salt_matches,
                    "checksum_valid": checksum_valid,
                    "checksum1": frame_checksum1,
                    "checksum2": frame_checksum2,
                    "page_sha256": hashlib.sha256(page).hexdigest(),
                    "page_profile": sqlite_page_profile(
                        page_number=page_number,
                        page=page,
                        page_size=page_size,
                        reserved_bytes=int(database_header.get("reserved_space_bytes") or 0),
                        text_encoding=sqlite_header_text_encoding(database_header),
                    ),
                }
            )
    frame_size = SQLITE_WAL_FRAME_HEADER_SIZE + page_size
    estimated_frame_count = max(0, (size - SQLITE_WAL_HEADER_SIZE) // frame_size) if valid_page_size else 0
    last_commit = max((frame["frame_index"] for frame in frames if frame["is_commit_frame"] and frame["checksum_valid"]), default=0)
    read_to_end = estimated_frame_count <= len(frames) or any(not frame["checksum_valid"] for frame in frames)
    for frame in frames:
        if frame["checksum_valid"] and frame["frame_index"] > last_commit and not read_to_end:
            frame["committed"] = None
        else:
            frame["committed"] = bool(frame["checksum_valid"]) and frame["frame_index"] <= last_commit
    return {
        **file_row(wal_path),
        "status": "unknown-magic" if endian == "unknown" else "parsed" if valid_page_size else "invalid-page-size",
        "header": {
            "magic": f"0x{magic:08x}",
            "endianness": endian,
            "version": version,
            "page_size": page_size,
            "checkpoint_sequence": checkpoint_sequence,
            "salt1": salt1,
            "salt2": salt2,
            "checksum1": checksum1,
            "checksum2": checksum2,
            "checksum_valid": header_checksum_valid,
        },
        "estimated_frame_count": estimated_frame_count,
        "preview_frame_count": len(frames),
        "last_commit_frame_index": last_commit or None,
        "frames": frames,
    }


def missing_wal_info(wal_path: Path) -> dict[str, object]:
    return {"path": str(wal_path), "exists": False, "status": "missing", "frames": []}


def iter_wal_page_profiles(
    wal_info: dict[str, object], name: str
) -> Iterator[tuple[dict[str, object], dict[str, object]]]:
    """Each frame whose page profile has the named sub-profile, with that sub-profile."""
    frames = wal_info.get("frames")
    if not isinstance(frames, list):
        return
    for frame in frames:
        page_profile = frame.get("page_profile") if isinstance(frame, dict) else None
        profile = page_profile.get(name) if isinstance(page_profile, dict) else None
        if isinstance(profile, dict):
            yield frame, profile


def sqlite_wal_freeblock_preview_count(wal_info: dict[str, object]) -> int:
    return sum(
        int(profile.get("freeblock_count") or 0)
        for _frame, profile in iter_wal_page_profiles(wal_info, "freeblock_profile")
    )


def sqlite_wal_schema_mapped_record_count(wal_info: dict[str, object]) -> int:
    total = 0
    for _frame, cell_profile in iter_wal_page_profiles(wal_info, "cell_profile"):
        cells = cell_profile.get("cells")
        if not isinstance(cells, list):
            continue
        total += sum(1 for cell in cells if isinstance(cell, dict) and cell.get("schema_mapping", {}).get("status") == "mapped")
    return total


def sqlite_wal_deleted_record_candidate_count(wal_info: dict[str, object]) -> int:
    return sum(
        int(profile.get("candidate_count") or 0)
        for _frame, profile in iter_wal_page_profiles(wal_info, "deleted_record_candidate_profile")
    )


def _unchanged_roots(frame: dict, tables: dict[int, dict[str, object]]) -> set[int]:
    """Only a committed sqlite_schema row with the same root, name and full CREATE statement confirms a table."""
    if not frame.get("committed"):
        return set()
    cells = frame.get("page_profile", {}).get("cell_profile") or {}
    confirmed = set()
    for cell in cells.get("cells", []):
        values = cell.get("record_profile", {}).get("values_preview", [])
        if len(values) != 5 or values[0].get("text_preview") != "table":
            continue
        root = values[3].get("value")
        table = tables.get(root)
        if not table or values[1].get("text_preview") != table["name"] or values[1].get("truncated"):
            continue
        # Text previews may be cut short. The digest covers the complete SQL bytes.
        sql = values[4]
        if sql.get("type") != "text":
            continue
        digest = sql["sha256"]
        if not sql["truncated"]:
            # The main schema hashes UTF-8 even when the database stores UTF-16.
            digest = hashlib.sha256(sql["text_preview"].encode("utf-8")).hexdigest()
        if digest == table["sql_sha256"]:
            confirmed.add(root)
    return confirmed


def annotate_wal_records_with_schema(wal_info: dict[str, object], schema_profile: dict[str, object]) -> dict[str, object]:
    rootpage_map = sqlite_schema_rootpage_map(schema_profile)
    if not rootpage_map:
        return wal_info
    frames = wal_info.get("frames")
    if not isinstance(frames, list):
        return wal_info
    # A later page one can also invalidate the earlier frames of its own transaction.
    changes = {}
    start = 0
    for index, frame in enumerate(frames):
        if not isinstance(frame, dict):
            continue
        if frame.get("schema_changed") and frame.get("page_number") == 1:
            changes[start] = _unchanged_roots(frame, rootpage_map)
        if frame.get("is_commit_frame"):
            start = index + 1

    confirmed = None
    for index, frame in enumerate(frames):
        if not isinstance(frame, dict):
            continue
        confirmed = changes.get(index, confirmed)
        page_profile = frame.get("page_profile")
        if not isinstance(page_profile, dict):
            continue
        page_number = int(frame.get("page_number") or 0)
        if confirmed is not None:
            frame["schema_changed"] = True
            if page_number not in confirmed or not frame.get("committed"):
                page_profile["schema_mapping"] = {"status": "database-schema-changed"}
                continue
        table = rootpage_map.get(page_number)
        if not table:
            continue
        cell_profile = page_profile.get("cell_profile")
        if not isinstance(cell_profile, dict):
            continue
        cells = cell_profile.get("cells")
        if not isinstance(cells, list):
            continue
        page_profile["schema_mapping"] = {
            "status": "mapped-rootpage",
            "table_name": table.get("name"),
            "rootpage": table.get("rootpage"),
            "column_count": len(table.get("columns", [])) if isinstance(table.get("columns"), list) else 0,
        }
        for cell in cells:
            if isinstance(cell, dict):
                cell["schema_mapping"] = sqlite_cell_schema_mapping(cell, table)
        candidate_profile = page_profile.get("deleted_record_candidate_profile")
        if isinstance(candidate_profile, dict):
            candidates = candidate_profile.get("candidates")
            if isinstance(candidates, list):
                for candidate in candidates:
                    if isinstance(candidate, dict):
                        candidate["schema_mapping"] = sqlite_cell_schema_mapping(candidate, table)
    return wal_info
