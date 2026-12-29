"""JSON writer for docs and other run results."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TextIO

from ..audit import replaced_atomically
from ..json_safe import json_default
from ..json_stream import ARRAY_TYPES, RowSpool, StoredArray


def write_result(payload: dict[str, object], output: Path) -> None:
    """Write ``payload`` as JSON; its top-level arrays can be rows left in a file (``RowSpool``, ``StoredArray``).

    A failed write (full disk, killed process) leaves the earlier ``output`` of a re-run as it was."""
    output.parent.mkdir(parents=True, exist_ok=True)
    # WHY: a lone surrogate of an evidence name has no UTF-8 bytes; backslashreplace (replaced_atomically) writes the JSON escape that reads back as the same name.
    with replaced_atomically(output, buffering=4 * 1024 * 1024) as handle:
        if any(isinstance(value, (RowSpool, StoredArray)) for value in payload.values()):
            _write_member_by_member(payload, handle)
        else:
            json.dump(payload, handle, ensure_ascii=False, indent=2, default=json_default)
        handle.write("\n")


def _write_member_by_member(payload: dict[str, object], handle: TextIO) -> None:
    """The text of the indented ``json.dump``, one array row in memory at a time."""
    encode = json.JSONEncoder(ensure_ascii=False, indent=2, default=json_default).encode
    member_break = "\n  "
    row_break = member_break + "  "
    separator = "{"
    for key, value in payload.items():
        handle.write(f"{separator}{member_break}{encode(key)}: ")
        separator = ","
        if not isinstance(value, ARRAY_TYPES) or not len(value):
            handle.write("[]" if isinstance(value, ARRAY_TYPES) else encode(value).replace("\n", member_break))
            continue
        row_separator = "["
        for row in value:
            handle.write(row_separator + row_break + encode(row).replace("\n", row_break))
            row_separator = ","
        handle.write(f"{member_break}]")
    handle.write("\n}")
