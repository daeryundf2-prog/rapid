"""Which rows of a files output are the deleted files of the evidence, each file once."""

from __future__ import annotations

from array import array
from collections.abc import Callable, Iterable, Mapping

from ..extraction_failures.stage_files import DELETED_SWEEP_DIR


def _recovery(row: Mapping[str, object]) -> Mapping[str, object]:
    recovery = row.get("recovery")
    return recovery if isinstance(recovery, Mapping) else {}


def _entry_number(record: object) -> str | None:
    """MFT entry of a record number (``20``) or of a Sleuth Kit address (``20-128-1``)."""
    return None if record is None else str(record).partition("-")[0]


def deleted_positions(
    lists: Mapping[str, Iterable[object]], deleted_entry: Callable[[Mapping[str, object]], object] | None = None
) -> dict[str, array]:
    """The places of the deleted files in each of ``lists`` (the output's ``candidates`` and ``inventory``).

    ``deleted_entry``: the MFT entry of a row that states no deletion of its own but whose record is not in use.

    WHY: a deleted file its folder still lists is extracted twice, at its old path and into the folder of
    deleted files (``still_indexed`` in deleted_files.jsonl); only the second copy counts."""
    found: dict[str, list[tuple[int, str | None]]] = {}
    recovered: set[str | None] = set()
    for name, rows in lists.items():
        found[name] = []
        for at, row in enumerate(rows):
            if not isinstance(row, Mapping):
                continue
            recovery = _recovery(row)
            record = recovery.get("mft_ref", row.get("mft_ref"))
            if row.get("is_deleted") is not True and (row.get("deletion_state") or recovery.get("deletion_state")) != "deleted":
                entry = deleted_entry(row) if deleted_entry is not None and row.get("is_deleted") is None else None
                if entry is None:
                    continue
                record = entry if record is None else record
            if record is None and (candidates := recovery.get("mft_ref_candidates")):
                record = candidates[0]  # type: ignore[index]
            record = _entry_number(record)
            if str(row.get("relative_path") or "").startswith(f"{DELETED_SWEEP_DIR}/"):
                recovered.add(record)
                record = None
            found[name].append((at, record))
    return {
        name: array("q", (at for at, record in rows if record is None or record not in recovered))
        for name, rows in found.items()
    }
