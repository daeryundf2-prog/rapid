"""JSON writer for docs results and the compact docs index."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TextIO

from ..json_safe import json_default
from ..provider_progress import raise_if_stage_cancelled


def _write_compact_docs_index(payload: dict[str, object], handle: TextIO) -> None:
    """Encode bounded batches with the same separators and order as json.dump."""
    encode = json.JSONEncoder(ensure_ascii=False, default=json_default).encode

    def write_rows(rows: object) -> None:
        batch_size = 1024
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
    output.parent.mkdir(parents=True, exist_ok=True)
    # WHY: a lone surrogate of an evidence name has no UTF-8 bytes; backslashreplace writes the JSON escape that reads back as the same name.
    with output.open("w", encoding="utf-8", errors="backslashreplace", buffering=4 * 1024 * 1024) as handle:
        if indent is None and payload.get("command") == "docs-index":
            _write_compact_docs_index(payload, handle)
        else:
            json.dump(payload, handle, ensure_ascii=False, indent=indent, default=json_default)
        handle.write("\n")
