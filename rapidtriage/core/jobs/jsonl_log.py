"""Append-only JSONL logs beside ``runs.json``: removed runs, replaced imports, downloads."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..private_files import ensure_owner_only


def append_jsonl(log_path: Path, records: Sequence[Mapping[str, object]]) -> None:
    """Append ``records`` as whole lines, flushed to disk. The caller serializes the writers."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    ensure_owner_only(log_path)
    payload = "".join(json.dumps(record, ensure_ascii=False) + "\n" for record in records).encode("utf-8", "backslashreplace")
    with log_path.open("a+b") as handle:
        if handle.seek(0, os.SEEK_END) > 0:
            handle.seek(-1, os.SEEK_END)
            if handle.read(1) != b"\n":
                payload = b"\n" + payload  # end a torn line so the new record stays whole
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())


def read_jsonl(log_path: Path) -> list[dict[str, object]]:
    """The log's records, oldest first; empty when there is no log yet."""
    try:
        # LF-framed bytes: a record keeps U+2028 / U+2029 inside its strings
        # (ensure_ascii=False), and a torn record cannot hide the others.
        lines = log_path.read_bytes().split(b"\n")
    except FileNotFoundError:
        return []
    records: list[dict[str, object]] = []
    for line in lines:
        try:
            record = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue  # a torn line (crash mid-append) is skipped, the rest stays readable
        if isinstance(record, dict):
            records.append(record)
    return records
