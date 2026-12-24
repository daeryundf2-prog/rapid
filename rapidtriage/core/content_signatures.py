"""Content signatures shared by Windows filesystem collectors and triage rules."""

import re

WINDOWS_PE_KIND = "windows-pe"
RECYCLE_BIN_NAME = re.compile(r"\$[IR]")
# WHY: emptying the bin deletes this evidence, and image extraction recovers a $I file as "<record>-$IXXXXXX.ext" in one
# folder for the whole volume; six characters keep an ordinary file such as "$Info.txt" out.
SWEPT_RECYCLE_INDEX_NAME = re.compile(r"\d+-(\$I[0-9A-Z]{6}(?:\..*)?)", re.IGNORECASE)
_RECYCLE_INDEX_VERSIONS = ((1).to_bytes(8, "little"), (2).to_bytes(8, "little"))
# WHY: these files hold memory pages or the hibernation image, a format of their own; .sys promises a driver only elsewhere.
WINDOWS_MEMORY_FILE_NAMES = frozenset({"pagefile.sys", "swapfile.sys", "hiberfil.sys"})


def is_swept_recycle_index(name: str, header: bytes) -> bool:
    """Whether a file is a recovered ``$I`` file, whose extension is that of the recycled file and never its own.

    WHY: format: the name alone would hide a disguised file; a $I file starts with its version, 1 or 2."""
    return SWEPT_RECYCLE_INDEX_NAME.fullmatch(name) is not None and header[:8] in _RECYCLE_INDEX_VERSIONS


ARCHIVE_MAGIC_RULES = (
    ("zip-ooxml", 0, (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")),
    ("rar", 0, (b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")),
    ("7zip", 0, (b"7z\xbc\xaf\x27\x1c",)),
    ("gzip", 0, (b"\x1f\x8b\x08",)),
)
ARCHIVE_CONTENT_KINDS = frozenset(kind for kind, _, _ in ARCHIVE_MAGIC_RULES)
