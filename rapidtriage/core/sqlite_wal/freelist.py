"""Freelist trunk/leaf profiling and deleted table rows."""

from __future__ import annotations

import hashlib
import os
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import BinaryIO

from .btree import sqlite_page_profile
from .constants import (
    SQLITE_DELETED_RECORD_ROW_CAP,
    SQLITE_MAX_FREELIST_LEAF_PREVIEW,
    SQLITE_MAX_FREELIST_TRUNK_PREVIEW,
)
from .schema import (
    sqlite_cell_schema_mapping,
    sqlite_database_header_profile,
    sqlite_header_text_encoding,
    sqlite_schema_profile,
    sqlite_schema_rootpage_map,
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
    rootpage_map = sqlite_schema_rootpage_map(sqlite_schema_profile(database_path))
    leaf_pages: list[int] = []
    trunk_pages = freelist_profile.get("trunk_pages", [])
    for trunk in trunk_pages:
        # WHY: by the SQLite format a leaf count larger than the page is no trunk page; its numbers may name live pages.
        if isinstance(trunk, dict) and "freelist-leaf-count-exceeds-page" not in trunk.get("anomalies", []):
            leaf_pages.extend(int(leaf) for leaf in trunk.get("leaf_pages_preview", []) or [])
    cut: dict[str, int] = {}
    try:
        with database_path.open("rb") as handle:
            rows = _deleted_rows_of_pages(handle, leaf_pages, header_profile, rootpage_map, max_rows=max_rows, cut=cut)
    except OSError:
        return []
    anomalies = [str(item) for item in freelist_profile.get("anomalies", []) if item != "freelist-trunk-preview-limit-reached"]
    # WHY: in the SQLite freelist a trunk itself is a freed page that was read, so only leaves beyond the limit are cut.
    leaf_cut = 0
    for trunk in trunk_pages:
        if isinstance(trunk, dict) and "freelist-leaf-count-exceeds-page" not in trunk.get("anomalies", []):
            leaf_cut += int(trunk.get("leaf_pointer_count") or 0) - len(trunk.get("leaf_pages_preview", []) or [])
    remaining = int(freelist_profile.get("total_freelist_pages") or 0) - len(trunk_pages) - len(leaf_pages) - leaf_cut
    # WHY: only the trunk limit stops the SQLite chain early on purpose; else the pages the header counts beyond the chain are
    # lost to damage (a wrong header count, a loop, a page out of range), which is no reading limit.
    stopped_by_limit = "freelist-trunk-preview-limit-reached" in freelist_profile.get("anomalies", [])
    unreachable = 0 if stopped_by_limit else max(0, remaining)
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


def _deleted_rows_of_pages(
    handle: BinaryIO,
    leaf_pages: Sequence[int],
    header_profile: dict[str, object],
    rootpage_map: Mapping[int, dict[str, object]],
    *,
    max_rows: int,
    cut: dict[str, int],
) -> list[dict[str, object]]:
    """Rows of the freed table-leaf pages; ``cut`` counts the pages and cells the limits left unread."""
    page_size = int(header_profile["page_size"])
    file_size = handle.seek(0, os.SEEK_END)
    rows: list[dict[str, object]] = []
    for index, page_number in enumerate(leaf_pages):
        if len(rows) >= max_rows:
            cut["row_limit_reached"] = 1
            cut["pages_after_row_limit"] = len(leaf_pages) - index
            break
        page_offset = (page_number - 1) * page_size
        if page_offset < 0 or page_offset + page_size > file_size:
            continue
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
        table = rootpage_map.get(page_number)
        cells = cell_profile.get("cells", [])
        cut["cells_not_read"] = cut.get("cells_not_read", 0) + max(0, int(cell_profile.get("cell_count") or 0) - len(cells))
        for cell_index, cell in enumerate(cells):
            if len(rows) >= max_rows:
                cut["row_limit_reached"] = 1
                cut["cells_not_read"] += len(cells) - cell_index
                break
            # WHY: a row that continues on overflow pages is still evidence of its leading values; the cut one is marked truncated.
            if not isinstance(cell, dict) or (cell.get("status") != "parsed" and not cell.get("overflow_page")):
                continue
            schema_mapping = sqlite_cell_schema_mapping(cell, table) if isinstance(table, dict) else {"status": "unavailable"}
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
                    "table_guess": table.get("name") if isinstance(table, dict) else "unknown",
                    "table_guess_reason": (
                        "schema-rootpage-still-matches-this-freed-page"
                        if isinstance(table, dict)
                        else "freed-page-no-longer-matches-any-table-rootpage"
                    ),
                    "schema_mapping": schema_mapping,
                    "values_preview": values_preview,
                    "payload_sha256": cell.get("payload_sha256"),
                }
            )
    return rows
