"""Freelist trunk/leaf profiling and deleted table rows."""

from __future__ import annotations

import contextlib
import hashlib
import os
import sqlite3
from collections.abc import Sequence
from pathlib import Path
from typing import BinaryIO

from .btree import read_sqlite_varint, sqlite_page_profile, sqlite_signed_rowid
from .constants import (
    SQLITE_DATABASE_HEADER_SIZE,
    SQLITE_DELETED_RECORD_ROW_CAP,
    SQLITE_MAX_FREELIST_LEAF_PREVIEW,
    SQLITE_MAX_FREELIST_TRUNK_PREVIEW,
)
from .schema import (
    sqlite_database_header_profile,
    sqlite_header_text_encoding,
)


def sqlite_freelist_profile(database_path: Path, header_profile: dict[str, object]) -> dict[str, object]:
    profile: dict[str, object] = {
        "profile_version": "sqlite-freelist-profile-v1",
        "database_path": str(database_path),
        "status": "unavailable",
        "trunk_pages": [],
        "anomalies": [],
    }
    if header_profile.get("status") != "parsed":
        return {**profile, "status": "header-unavailable"}
    page_size = int(header_profile.get("page_size") or 0)
    first_trunk_page = int(header_profile.get("first_freelist_trunk_page") or 0)
    total_freelist_pages = int(header_profile.get("total_freelist_pages") or 0)
    if first_trunk_page == 0 or total_freelist_pages == 0:
        return {
            **profile,
            "status": "empty",
            "page_size": page_size,
            "first_trunk_page": first_trunk_page,
            "total_freelist_pages": total_freelist_pages,
        }
    if page_size <= 0:
        return {**profile, "status": "invalid-page-size", "page_size": page_size}
    try:
        with database_path.open("rb") as handle:
            walk = _walk_trunk_pages(handle, first_trunk_page, page_size)
    except OSError as exc:
        return {**profile, "status": "io-error", "error": str(exc)}
    trunk_pages, anomalies = walk
    return {
        **profile,
        "status": "parsed" if not anomalies else "parsed-with-anomalies",
        "page_size": page_size,
        "first_trunk_page": first_trunk_page,
        "total_freelist_pages": total_freelist_pages,
        "preview_trunk_page_count": len(trunk_pages),
        "trunk_pages": trunk_pages,
        "anomalies": anomalies,
    }


def _walk_trunk_pages(
    handle: BinaryIO, first_trunk_page: int, page_size: int
) -> tuple[list[dict[str, object]], list[str]]:
    """The previewed trunk pages of the freelist chain and its anomalies, reading only those pages."""
    file_size = handle.seek(0, os.SEEK_END)
    trunk_pages = []
    anomalies = []
    seen_pages = set()
    current_page = first_trunk_page
    while current_page:
        if len(trunk_pages) >= SQLITE_MAX_FREELIST_TRUNK_PREVIEW:
            anomalies.append("freelist-trunk-preview-limit-reached")
            break
        if current_page in seen_pages:
            anomalies.append("freelist-trunk-loop-detected")
            break
        page_offset = (current_page - 1) * page_size
        if current_page <= 0 or page_offset < 0 or page_offset + 8 > file_size:
            anomalies.append("freelist-trunk-page-out-of-range")
            break
        seen_pages.add(current_page)
        handle.seek(page_offset)
        page = handle.read(page_size)
        next_trunk_page = int.from_bytes(page[0:4], "big")
        leaf_pointer_count = int.from_bytes(page[4:8], "big")
        max_leaf_slots = max(0, (len(page) - 8) // 4)
        preview_count = min(leaf_pointer_count, max_leaf_slots, SQLITE_MAX_FREELIST_LEAF_PREVIEW)
        leaf_pages = [int.from_bytes(page[8 + index * 4 : 12 + index * 4], "big") for index in range(preview_count)]
        trunk_anomalies = []
        if leaf_pointer_count > max_leaf_slots:
            trunk_anomalies.append("freelist-leaf-count-exceeds-page")
            anomalies.append("freelist-leaf-count-exceeds-page")
        if leaf_pointer_count > SQLITE_MAX_FREELIST_LEAF_PREVIEW:
            trunk_anomalies.append("freelist-leaf-preview-truncated")
        trunk_pages.append(
            {
                "page_number": current_page,
                "next_trunk_page": next_trunk_page,
                "leaf_pointer_count": leaf_pointer_count,
                "leaf_pages_preview": leaf_pages,
                "page_sha256": hashlib.sha256(page).hexdigest(),
                "anomalies": trunk_anomalies,
            }
        )
        if "freelist-leaf-count-exceeds-page" in trunk_anomalies:
            break
        current_page = next_trunk_page
    return trunk_pages, anomalies


def sqlite_freelist_deleted_table_rows(
    database_path: Path,
    *,
    max_rows: int = SQLITE_DELETED_RECORD_ROW_CAP,
    limits: dict[str, int] | None = None,
    damage: dict[str, object] | None = None,
) -> list[dict[str, object]]:
    """Recover readable table-leaf cells still sitting in this database's freelist pages.

    WHY: freeing a page only unlinks it from the freelist/btree as evidence of allocator
    bookkeeping; SQLite never zeroes the bytes, so a table-leaf page freed by a DELETE
    without a VACUUM keeps its old cells readable until the page is reused.
    A long or damaged trunk chain still gives the rows of the trunks read before it stopped.

    ``limits`` (optional) receives what the reading limits left out: ``max_rows`` when the row limit
    stopped the scan, ``freelist_pages_not_examined`` (freed pages beyond the trunk and leaf limits
    or after the row limit) and ``cells_not_read`` (cells of examined pages past the per-page limit
    or after the row limit). It stays empty when nothing was left out.
    ``damage`` (optional) receives what a damaged freelist kept from being read, not a limit:
    ``freelist_pages_unreachable`` (freed pages the header counts that the trunk chain does not reach) and
    ``freelist_anomalies`` (loop, page out of range, a leaf count larger than its page, a header count larger
    than the chain). It stays empty when the freelist is whole.
    """
    header_profile = sqlite_database_header_profile(database_path)
    freelist_profile = sqlite_freelist_profile(database_path, header_profile)
    if freelist_profile.get("status") not in {"parsed", "parsed-with-anomalies"}:
        return []
    page_size = int(header_profile.get("page_size") or 0)
    if page_size <= 0:
        return []
    trunk_pages = freelist_profile["trunk_pages"]
    roots = {1}
    # The user-facing schema profile excludes internal tables such as sqlite_sequence.
    # Read just the root numbers, including internal tables and automatic indexes.
    with contextlib.suppress(sqlite3.Error, OSError):
        with contextlib.closing(sqlite3.connect(f"{database_path.absolute().as_uri()}?mode=ro&immutable=1", uri=True)) as db:
            roots.update(
                number for (number,) in db.execute("SELECT rootpage FROM sqlite_schema")
                if isinstance(number, int) and 0 < number < 1 << 32
            )
    reserved = roots.union(trunk["page_number"] for trunk in trunk_pages)
    anomalies = [item for item in freelist_profile["anomalies"] if item != "freelist-trunk-preview-limit-reached"]
    leaf_pages: dict[int, None] = {}
    leaf_cut = 0
    invalid = 0
    cut: dict[str, int] = {}
    try:
        with database_path.open("rb") as handle:
            last_page = handle.seek(0, os.SEEK_END) // page_size
            for trunk in trunk_pages:
                if "freelist-leaf-count-exceeds-page" in trunk["anomalies"]:
                    continue
                leaves = trunk["leaf_pages_preview"]
                leaf_cut += trunk["leaf_pointer_count"] - len(leaves)
                for page in leaves:
                    if not 1 <= page <= last_page:
                        issue = "freelist-leaf-page-out-of-range"
                    elif page in reserved:
                        issue = "freelist-leaf-page-in-use"
                    elif page in leaf_pages:
                        issue = "freelist-leaf-page-duplicate"
                    else:
                        leaf_pages[page] = None
                        continue
                    invalid += 1
                    if issue not in anomalies:
                        anomalies.append(issue)
            rows, live = _deleted_rows_of_pages(handle, list(leaf_pages), header_profile, roots=roots, max_rows=max_rows, cut=cut)
    except OSError:
        return []
    remaining = freelist_profile["total_freelist_pages"] - len(trunk_pages) - len(leaf_pages) - invalid - leaf_cut
    # WHY: only the trunk limit stops the SQLite chain early on purpose; else the pages the header counts beyond the chain are
    # lost to damage (a wrong header count, a loop, a page out of range), which is no reading limit.
    stopped_by_limit = "freelist-trunk-preview-limit-reached" in freelist_profile.get("anomalies", [])
    if live and "freelist-leaf-page-in-use" not in anomalies:
        anomalies.append("freelist-leaf-page-in-use")
    unreachable = invalid + live + (0 if stopped_by_limit else max(0, remaining))
    if unreachable and not anomalies:
        anomalies.append("freelist-page-count-exceeds-chain")
    if damage is not None and (unreachable or anomalies):
        damage["freelist_pages_unreachable"] = unreachable
        damage["freelist_anomalies"] = anomalies
    if limits is not None:
        not_examined = cut.get("pages_after_row_limit", 0) + leaf_cut + (max(0, remaining) if stopped_by_limit else 0)
        if cut.get("row_limit_reached"):
            limits["max_rows"] = max_rows
        if not_examined:
            limits["freelist_pages_not_examined"] = not_examined
        if cut.get("cells_not_read"):
            limits["cells_not_read"] = cut["cells_not_read"]
    return rows


def _table_child(page: bytes, number: int, rowid: int) -> int:
    """SQLite 1.6: each interior table key is the upper bound of its left child."""
    start = SQLITE_DATABASE_HEADER_SIZE if number == 1 else 0
    if len(page) < start + 12 or page[start] != 0x05:
        return 0
    lo, hi = 0, int.from_bytes(page[start + 3 : start + 5], "big")
    pointers = start + 12
    end = pointers + hi * 2
    if end > len(page):
        return 0
    child = int.from_bytes(page[start + 8 : pointers], "big")
    while lo < hi:
        mid = (lo + hi) // 2
        pointer = pointers + mid * 2
        offset = int.from_bytes(page[pointer : pointer + 2], "big")
        if offset < end:
            return 0
        try:
            key = read_sqlite_varint(page, offset + 4)
        except ValueError:
            return 0
        if rowid <= sqlite_signed_rowid(key.value):
            hi = mid
            child = int.from_bytes(page[offset : offset + 4], "big")
        else:
            lo = mid + 1
    return child


def _interior_table_roots(handle: BinaryIO, roots: set[int], page_size: int) -> list[int]:
    """Only an interior table page can lead to a live rowid leaf. Check each root once per scan."""
    interior = []
    for number in roots:
        offset = SQLITE_DATABASE_HEADER_SIZE if number == 1 else (number - 1) * page_size
        handle.seek(offset)
        if handle.read(1) == b"\x05":
            interior.append(number)
    return interior


def _live_leaf(handle: BinaryIO, roots: Sequence[int], page_size: int, target: int, rowid: int) -> bool:
    """Follow one key per candidate, without scanning the live tables or matching on rowid alone."""
    for number in roots:
        # A balanced tree with 32-bit page numbers cannot be deeper. Damaged pointers can loop.
        for _ in range(32):
            handle.seek((number - 1) * page_size)
            number = _table_child(handle.read(page_size), number, rowid)
            if not number:
                break
            if number == target:
                return True
    return False


def _deleted_rows_of_pages(
    handle: BinaryIO,
    leaf_pages: Sequence[int],
    header_profile: dict[str, object],
    *,
    roots: set[int],
    max_rows: int,
    cut: dict[str, int],
) -> tuple[list[dict[str, object]], int]:
    """Rows of the freed table-leaf pages and the number of pages still reachable in a table."""
    page_size = int(header_profile["page_size"])
    rows: list[dict[str, object]] = []
    live = 0
    interior = None
    for index, page_number in enumerate(leaf_pages):
        if len(rows) >= max_rows:
            cut["row_limit_reached"] = 1
            cut["pages_after_row_limit"] = len(leaf_pages) - index
            break
        page_offset = (page_number - 1) * page_size
        handle.seek(page_offset)
        page_bytes = handle.read(page_size)
        page_profile = sqlite_page_profile(
            page_number=page_number,
            page=page_bytes,
            page_size=page_size,
            reserved_bytes=int(header_profile.get("reserved_space_bytes") or 0),
            text_encoding=sqlite_header_text_encoding(header_profile),
        )
        cell_profile = page_profile.get("cell_profile")
        if page_profile.get("page_type") != "leaf-table-btree-page" or not isinstance(cell_profile, dict):
            continue
        cells = cell_profile.get("cells", [])
        rowid = next((cell["rowid"] for cell in cells if "rowid" in cell), None)
        if rowid is not None:
            if interior is None:
                interior = _interior_table_roots(handle, roots, page_size)
            if _live_leaf(handle, interior, page_size, page_number, rowid):
                live += 1
                continue
        cut["cells_not_read"] = cut.get("cells_not_read", 0) + max(0, int(cell_profile.get("cell_count") or 0) - len(cells))
        for cell_index, cell in enumerate(cells):
            if len(rows) >= max_rows:
                cut["row_limit_reached"] = 1
                cut["cells_not_read"] += len(cells) - cell_index
                break
            # WHY: a row that continues on overflow pages is still evidence of its leading values; the cut one is marked truncated.
            if not isinstance(cell, dict) or (cell.get("status") != "parsed" and not cell.get("overflow_page")):
                continue
            record_profile = cell.get("record_profile")
            values_preview = (
                record_profile.get("values_preview", [])
                if isinstance(record_profile, dict)
                else []
            )
            rows.append(
                {
                    "page_number": page_number,
                    "byte_offset": page_offset + int(cell.get("cell_offset") or 0),
                    "rowid": cell.get("rowid"),
                    "table_guess": "unknown",
                    "table_guess_reason": "freed-page-no-longer-matches-any-table-rootpage",
                    "schema_mapping": {"status": "unavailable"},
                    "values_preview": values_preview,
                    "payload_sha256": cell.get("payload_sha256"),
                }
            )
    return rows, live
