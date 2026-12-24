"""Content signatures shared by Windows filesystem collectors and triage rules."""

import re

WINDOWS_PE_KIND = "windows-pe"
# WHY: format: the extension of a $I name is that of the recycled file, its content never is; an image's deleted-record folder puts
# "<record>-" before it. A $R recovered there holds the file itself, so a disguise in it still counts.
RECYCLE_BIN_NAME = re.compile(r"\$[IR]|\d+-\$I")
# WHY: these files hold memory pages or the hibernation image, a format of their own; .sys promises a driver only elsewhere.
WINDOWS_MEMORY_FILE_NAMES = frozenset({"pagefile.sys", "swapfile.sys", "hiberfil.sys"})

ARCHIVE_MAGIC_RULES = (
    ("zip-ooxml", 0, (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")),
    ("rar", 0, (b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")),
    ("7zip", 0, (b"7z\xbc\xaf\x27\x1c",)),
    ("gzip", 0, (b"\x1f\x8b\x08",)),
)
ARCHIVE_CONTENT_KINDS = frozenset(kind for kind, _, _ in ARCHIVE_MAGIC_RULES)
