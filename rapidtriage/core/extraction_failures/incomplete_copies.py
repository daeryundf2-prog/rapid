"""Copies ``tsk_recover`` cut short: their size and hash are not those of the file in the evidence."""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence

from .fls_listing import FlsEntry
from .listing_match import ExtractedFile
from .stage_files import SIZE_MISMATCH_STATUS, _json_text, normalize_relative_key

INCOMPLETE_COPY_REASONS = frozenset({"write-failed", "extract-failed", SIZE_MISMATCH_STATUS})
_EXAMPLES = 5


def is_incomplete_copy(row: Mapping[str, object]) -> bool:
    complete = row.get("path_reused_by_complete_file") or row.get("read_again_whole")
    return row.get("reason") in INCOMPLETE_COPY_REASONS and not complete


def add_incomplete_copies(
    failures: list[dict[str, object]],
    extracted: Sequence[ExtractedFile],
    matches: Mapping[str, tuple[FlsEntry, str]],
    entries: Sequence[FlsEntry],
    *,
    read_whole: Collection[tuple[str, int]],
) -> None:
    """Complete the logged write failures from the listing and add the copies of another size than listed.

    ``read_whole``: path key and record of the files :func:`separate_deleted_versions` read again whole."""
    logged = [row for row in failures if row.get("reason") in INCOMPLETE_COPY_REASONS]
    wanted = {row["inode"] for row in logged}
    listed = {
        (entry.inode, entry.deleted): entry
        for entry in entries
        if entry.inode in wanted and entry.is_regular and not entry.is_ads
    }
    by_key: dict[str, dict[str, object]] = {}
    for row in logged:
        entry = listed.get((row["inode"], bool(row.get("deleted"))))  # type: ignore[arg-type]
        if entry is not None:
            row["listing_size"] = entry.size
            row["relative_path"] = row.get("relative_path") or _json_text(entry.name_hint)
        if row.get("relative_path"):
            key = normalize_relative_key(str(row["relative_path"]))
            if (key, row["inode"]) in read_whole:
                row["read_again_whole"] = True
            else:
                by_key[key] = row
    for item in extracted:
        row = by_key.get(normalize_relative_key(item.relative_path)) if by_key else None
        match = matches.get(item.relative_path)
        listing_size = match[0].size if match is not None and not match[0].is_system_metafile else None
        if row is not None:
            row["size"] = item.size
            # WHY: tsk_recover -e writes deleted and allocated files of one path to the same evidence copy; the last one stays.
            if row.get("deleted") and match is not None and item.size == listing_size:
                row["path_reused_by_complete_file"] = True
        elif match is not None and listing_size and item.size is not None and item.size != listing_size:
            failures.append(
                {
                    "path": None,
                    "relative_path": _json_text(item.relative_path),
                    "reason": SIZE_MISMATCH_STATUS,
                    "inode": match[0].inode,
                    "size": item.size,
                    "listing_size": listing_size,
                    "deleted": False,
                }
            )


def incomplete_copy_summary(failures: Sequence[Mapping[str, object]]) -> dict[str, object]:
    rows = [row for row in failures if is_incomplete_copy(row)]
    allocated = [row for row in rows if not row.get("deleted")]
    names = [str(row.get("relative_path") or row.get("path") or f"MFT/inode {row.get('inode')}") for row in allocated[:_EXAMPLES]]
    return {"count": len(allocated), "deleted_count": len(rows) - len(allocated), "examples": names}
