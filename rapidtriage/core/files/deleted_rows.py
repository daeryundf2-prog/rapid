"""Which rows of a files output are the deleted files of the evidence, each file once."""

from __future__ import annotations

from array import array
from collections.abc import Iterable, Mapping

from ..extraction_failures.stage_files import DELETED_SWEEP_DIR


def _recovery(row: Mapping[str, object]) -> Mapping[str, object]:
    recovery = row.get("recovery")
    return recovery if isinstance(recovery, Mapping) else {}


def deleted_positions(lists: Mapping[str, Iterable[object]]) -> dict[str, array]:
    """The places of the deleted files in each of ``lists`` (the output's ``candidates`` and ``inventory``).

    WHY: a deleted file its folder still lists is extracted twice, at its old path and into the folder of
    deleted files (``still_indexed`` in deleted_files.jsonl); only the second copy counts."""
    found: dict[str, list[tuple[int, object]]] = {}
    recovered: set[object] = set()
    for name, rows in lists.items():
        found[name] = []
        for at, row in enumerate(rows):
            if not isinstance(row, Mapping):
                continue
            recovery = _recovery(row)
            if row.get("is_deleted") is not True and (row.get("deletion_state") or recovery.get("deletion_state")) != "deleted":
                continue
            record = recovery.get("mft_ref", row.get("mft_ref"))
            if str(row.get("relative_path") or "").startswith(f"{DELETED_SWEEP_DIR}/"):
                recovered.add(record)
                record = None
            found[name].append((at, record))
    return {
        name: array("q", (at for at, record in rows if record is None or record not in recovered))
        for name, rows in found.items()
    }
