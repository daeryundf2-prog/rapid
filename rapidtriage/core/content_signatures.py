"""Content signatures shared by Windows filesystem collectors and triage rules."""

WINDOWS_PE_KIND = "windows-pe"

ARCHIVE_MAGIC_RULES = (
    ("zip-ooxml", 0, (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")),
    ("rar", 0, (b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")),
    ("7zip", 0, (b"7z\xbc\xaf\x27\x1c",)),
    ("gzip", 0, (b"\x1f\x8b\x08",)),
)
ARCHIVE_CONTENT_KINDS = frozenset(kind for kind, _, _ in ARCHIVE_MAGIC_RULES)
