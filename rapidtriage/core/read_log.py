"""How large and of which type the evidence file is that each collector reads now, beside an on-demand tree while a run goes on.

WHY: evidence: a collector that reads one file for an hour writes no row meanwhile, and a run that was cut off then does not say what it was
doing. The name and the place of a file are never written, so the log can be shown to someone who may not see the evidence."""

from __future__ import annotations

import json
import os
import re
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple

READ_LOG_NAME = "rapidtriage-reads-now.jsonl"
EVERY_SECONDS, LONG_SECONDS = 300.0, 600.0
_EXTENSION = re.compile(r"\.[A-Za-z0-9]{1,8}")


class _Read(NamedTuple):
    kind: str
    extension: str
    size: int
    since: float
    log: Path


_reading: dict[int, _Read] = {}
_lock = threading.Lock()
_writer: list[threading.Thread] = []


def note_reading(kind: str, path: str, tree: str) -> None:
    """This thread opens ``path`` of the on-demand ``tree`` for the collector ``kind``, and is done with the file before."""
    end_reading()
    if not kind:
        return
    try:
        size = os.lstat(path).st_size
    except OSError:
        return
    suffix = os.path.splitext(path)[1]
    extension = suffix.lower() if _EXTENSION.fullmatch(suffix) else "other" if suffix else "none"
    with _lock:
        _reading[threading.get_ident()] = _Read(kind, extension, size, time.monotonic(), Path(tree).parent / READ_LOG_NAME)
        if not _writer:
            _writer.append(threading.Thread(target=_write_now_and_then, name="rapidtriage-read-log", daemon=True))
            _writer[0].start()


def end_reading() -> None:
    """This thread reads no evidence file any more; one that took long is written down."""
    with _lock:
        read = _reading.pop(threading.get_ident(), None)
    if read is not None and time.monotonic() - read.since >= LONG_SECONDS:
        _write([read], "ended")


def _write_now_and_then() -> None:
    wait = threading.Event()
    while not wait.wait(EVERY_SECONDS):
        write_reading()


def write_reading() -> None:
    with _lock:
        reads = list(_reading.values())
    _write(reads, "reading")


def _write(reads: list[_Read], state: str) -> None:
    now, at = time.monotonic(), datetime.now(timezone.utc).isoformat(timespec="seconds")
    lines: dict[Path, str] = {}
    for read in reads:
        row = {"at": at, "kind": read.kind, "state": state, "extension": read.extension, "size": read.size, "seconds": round(now - read.since)}
        lines[read.log] = lines.get(read.log, "") + json.dumps(row) + "\n"
    for log, text in lines.items():
        try:
            with log.open("a", encoding="utf-8") as stream:
                stream.write(text)
        except OSError:
            # WHY: evidence: the log is a help for the operator; a full drive must not end the collector that reads the evidence.
            continue
