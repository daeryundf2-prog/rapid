"""One private, reusable copy path for an export, including retries after a killed writer."""

from __future__ import annotations

import errno
import os
import stat
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .audit import try_lock_file
from .extraction_failures.stage_files import extended_length_path
from .link_safe_walk import info_is_link


def _owner(folder: Path) -> Path:
    info = folder.lstat()
    if not stat.S_ISDIR(info.st_mode) or info_is_link(info):
        raise NotADirectoryError(folder)
    return folder / f".rapidtriage-extract-{info.st_dev}-{info.st_ino}.lock"


def remove_copy(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except PermissionError:
        info = path.lstat()
        if os.name != "nt" or info_is_link(info) or info.st_nlink != 1:
            raise
        path.chmod(stat.S_IWRITE)
        path.unlink()


def _clean_interrupted(parent: Path) -> None:
    for folder in parent.glob(".????????"):
        try:
            owner = _owner(folder)
            info = owner.lstat()
            if not stat.S_ISREG(info.st_mode) or info_is_link(info) or info.st_nlink != 1:
                continue
            lock = try_lock_file(owner, create=False)
            if lock is None:
                continue
            try:
                if not os.path.samestat(info, os.fstat(lock)) or owner != _owner(folder):
                    continue
                remove_copy(folder / "p")
            finally:
                os.close(lock)
            owner.unlink()
            folder.rmdir()
        except OSError:
            continue


@contextmanager
def copy_stage(output_dir: Path) -> Iterator[Path]:
    # WHY: At the Windows directory limit only eleven UTF-16 encoding units remain for the temporary path suffix.
    parent = Path(extended_length_path(output_dir))
    _clean_interrupted(parent)
    with tempfile.TemporaryDirectory(dir=parent, prefix=".") as directory:
        folder = Path(directory)
        owner = _owner(folder)
        staged = output_dir / folder.name / "p"
        try:
            lock = try_lock_file(owner)
        except OSError as exc:
            if exc.errno not in {errno.ENOTSUP, errno.ENOSYS} and getattr(exc, "winerror", None) != 50:
                raise
            # WHY: Without a lock, cleanup cannot distinguish a live evidence copy from an interrupted one.
            owner.unlink(missing_ok=True)
            yield staged
            return
        if lock is None:
            raise PermissionError("추출 임시 폴더를 잠글 수 없습니다.")
        try:
            yield staged
        finally:
            os.close(lock)
