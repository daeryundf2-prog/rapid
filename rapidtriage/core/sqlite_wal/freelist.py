"""Freelist trunk/leaf profiling."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import BinaryIO

from .constants import (
    SQLITE_MAX_FREELIST_LEAF_PREVIEW,
    SQLITE_MAX_FREELIST_TRUNK_PREVIEW,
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
