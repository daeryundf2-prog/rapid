"""Files of the evidence that hold nothing to read: files of 0 bytes, and the ``._name`` companions macOS writes."""

from __future__ import annotations

import os
import stat
import zipfile
from pathlib import Path

from . import collection_index

EMPTY_FILE_STATUS = "empty-file"
EMPTY_FILE_REASON = "파일 크기가 0바이트"
COMPANION_REASON = "macOS가 만든 보조 파일(AppleDouble)이며 문서가 아님"
# WHY: RFC 1740, AppleSingle and AppleDouble formats: the 4 magic bytes at offset 0 of an AppleDouble header file.
APPLEDOUBLE_MAGIC = b"\x00\x05\x16\x07"


def is_companion_name(name: str) -> bool:
    return name.replace("\\", "/").rpartition("/")[2].startswith("._")


def is_companion_file(path: Path) -> bool:
    """Whether ``path`` is the AppleDouble companion macOS writes beside a file on a volume without its attributes."""
    if not is_companion_name(path.name):
        return False
    try:
        with collection_index.open_content(path) as handle:
            return handle.read(len(APPLEDOUBLE_MAGIC)) == APPLEDOUBLE_MAGIC
    except OSError:
        return False


def is_companion_entry(archive: zipfile.ZipFile, info: zipfile.ZipInfo, name: str) -> bool:
    """:func:`is_companion_file` for a member of a ZIP file; a member that does not open is none."""
    if not is_companion_name(name) or info.flag_bits & 0x1:
        return False
    try:
        with archive.open(info) as handle:
            return handle.read(len(APPLEDOUBLE_MAGIC)) == APPLEDOUBLE_MAGIC
    except Exception:
        # WHY: ZIP evidence can carry damage of any kind here; the reader of the member meets it again and reports it.
        return False


def is_empty_file(path: Path) -> bool:
    """Whether ``path`` is a regular file of 0 bytes."""
    try:
        info = os.stat(path)
    except (OSError, ValueError):
        return False
    return stat.S_ISREG(info.st_mode) and info.st_size == 0
