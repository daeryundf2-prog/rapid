"""Durable output files and verified extract publication."""

from __future__ import annotations

import os
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path

from .sources import _hash_window


def _sync_directory(path: Path) -> None:
    # WHY: Windows supports flushing the artifact file handle, but os.open cannot open its parent directory for fsync.
    if os.name != "nt":
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


@contextmanager
def _atomic_output(path: Path):
    tmp = path.with_suffix(path.suffix + ".tmp")
    try:
        yield tmp
        with tmp.open("r+b") as handle:
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        _sync_directory(path.parent)
    finally:
        tmp.unlink(missing_ok=True)


def _verify_extract(path: Path, entry: dict[str, object], *, sync: bool = False) -> None:
    if path.is_symlink() or not path.is_file():
        raise OSError(f"missing or invalid carved extract: {path}")
    with path.open("r+b" if sync else "rb") as handle:
        if sync:
            os.fsync(handle.fileno())
        size = os.fstat(handle.fileno()).st_size
        if size != entry.get("size") or _hash_window(handle, size) != entry.get("sha256"):
            raise OSError(f"carved extract failed verification: {path}")


@contextmanager
def _stage_extracts(output_dir: Path, entries: list[dict[str, object]], enabled: bool):
    if not enabled:
        yield output_dir
        return

    # WHY: Extracted bytes stay private until _open_source checks the source identity on exit.
    with tempfile.TemporaryDirectory(prefix=".stage-", dir=output_dir) as tmp:
        yield Path(tmp)
        pending = {}
        for entry in entries:
            if entry["extracted_path"]:
                staged = Path(str(entry["extracted_path"]))
                target = output_dir / staged.name
                if staged not in pending:
                    _verify_extract(staged, entry, sync=True)
                    pending[staged] = (target, entry)
                entry["extracted_path"] = str(target)

        with ExitStack() as rollback:
            for staged, (target, entry) in pending.items():
                if target.exists() or target.is_symlink():
                    # WHY: An earlier scan may have published this name before saving its checkpoint.
                    # Its size and digest must match before the extract can be reused.
                    _verify_extract(target, entry)
                    continue
                os.replace(staged, target)
                rollback.callback(target.unlink)
            if pending:
                _sync_directory(output_dir)
            rollback.pop_all()
