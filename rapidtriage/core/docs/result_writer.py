"""JSON writer for docs results and the compact docs index."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TextIO

from ..json_safe import json_default
from ..json_stream import ARRAY_TYPES, RowSpool, StoredArray
from ..provider_progress import raise_if_stage_cancelled
from .inverted_index import Postings


def _write_compact_docs_index(payload: dict[str, object], handle: TextIO) -> None:
    """Encode bounded batches with the same separators and order as json.dump."""
    encode = json.JSONEncoder(ensure_ascii=False, default=json_default).encode

    def write_rows(rows: object) -> None:
        batch_size = 1024
        if isinstance(rows, Postings):
            rows = list(rows)
        if not isinstance(rows, list) or len(rows) <= batch_size:
            handle.write(encode(rows))
            return
        handle.write("[")
        for start in range(0, len(rows), batch_size):
            if start:
                handle.write(", ")
            handle.write(encode(rows[start : start + batch_size])[1:-1])
        handle.write("]")

    def write_object(fields: dict, *, root: bool) -> None:
        if any(not isinstance(key, str) for key in fields):
            json.dump(fields, handle, ensure_ascii=False, default=json_default)
            return
        handle.write("{")
        for index, (key, value) in enumerate(fields.items()):
            if index % 1024 == 0:
                raise_if_stage_cancelled()
            if index:
                handle.write(", ")
            handle.write(encode(key) + ": ")
            if root and key == "terms" and isinstance(value, dict):
                write_object(value, root=False)
            else:
                write_rows(value)
        handle.write("}")

    write_object(payload, root=True)


def write_result(payload: dict[str, object], output: Path, *, indent: int | None = 2) -> None:
    """Write ``payload`` as JSON; its top-level arrays can be rows left in a file (``RowSpool``, ``StoredArray``)."""
    output.parent.mkdir(parents=True, exist_ok=True)
    # WHY: a lone surrogate of an evidence name has no UTF-8 bytes; backslashreplace writes the JSON escape that reads back as the same name.
    with output.open("w", encoding="utf-8", errors="backslashreplace", buffering=4 * 1024 * 1024) as handle:
        if indent is None and payload.get("command") == "docs-index":
            _write_compact_docs_index(payload, handle)
        elif any(isinstance(value, (RowSpool, StoredArray)) for value in payload.values()):
            _write_member_by_member(payload, handle, indent)
        else:
            json.dump(payload, handle, ensure_ascii=False, indent=indent, default=json_default)
        handle.write("\n")


def _write_member_by_member(payload: dict[str, object], handle: TextIO, indent: int) -> None:
    """The text of the indented ``json.dump``, one array row in memory at a time."""
    encode = json.JSONEncoder(ensure_ascii=False, indent=indent, default=json_default).encode
    member_break = "\n" + " " * indent
    row_break = member_break + " " * indent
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
