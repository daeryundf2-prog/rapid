"""Member names of ZIP archives."""

from __future__ import annotations

import zipfile

# WHY: zipfile answers a central directory it cannot read (APPNOTE 4.3.12) with these, not only with BadZipFile:
# a version-needed above 6.3, or a name that is not UTF-8 although flag bit 11 says so.
ZIP_DIRECTORY_ERRORS = (zipfile.BadZipFile, NotImplementedError, UnicodeDecodeError)


def zip_entry_name(info: zipfile.ZipInfo) -> tuple[str, str]:
    """Entry name and its encoding: UTF-8 flag (0x800) honoured, otherwise the raw bytes are
    re-read as cp949 (Korean Windows zips) instead of Python's cp437 default."""
    if info.flag_bits & 0x800:
        return info.filename, "utf-8"
    try:
        raw = info.filename.encode("cp437")
    except UnicodeEncodeError:
        return info.filename, "unknown"
    if raw.isascii():
        return info.filename, "ascii"
    for encoding in ("utf-8", "cp949"):
        try:
            return raw.decode(encoding), encoding
        except UnicodeDecodeError:
            continue
    return info.filename, "cp437"
