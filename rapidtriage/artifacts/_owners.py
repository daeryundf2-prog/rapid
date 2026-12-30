"""Which collector makes its records from an evidence file that several collectors open."""

from __future__ import annotations

import re
from pathlib import Path

from .email.constants import EMAIL_SUFFIXES
from .generic.constants import ARCHIVE_SUFFIXES, DOCUMENT_METADATA_SUFFIXES
from .media.constants import MEDIA_EXTENSIONS

_BY_PLACE = (
    (re.compile(r"(?:^|/)(?:ntuser\.dat|usrclass\.dat|config/(?:sam|security|software|system|default|components))$"), "windows-registry"),
    (re.compile(r"(?:^|/)(?:srudb\.dat|amcache\.hve)$"), "windows-execution"),
    (re.compile(r"(?:^|/)windows\.(?:edb|db)$"), "windows-search-index"),
    (re.compile(r"\.evtx?$"), "eventlog"),
    (re.compile(r"(?:^|/)(?:stickynotes\.snt|plum\.sqlite)$"), "generic-documents"),
    (re.compile(r"\.pf$"), "windows-prefetch"),
    (re.compile(r"/emule/(?:[^/]+/)*(?:ac_searchstrings\.dat|preferences\.ini)$"), "p2p"),
    (re.compile(r"(?:^|/)\$(?:mft(?:mirr)?|boot|logfile|j)$"), "windows-filesystem"),
)
# WHY: provenance: these collectors open every file of the evidence, or every file of a broad kind, to see what it is.
_LOOK_AT_EVERY_FILE = frozenset(
    {"windows-filesystem", "generic-documents", "synthetic-media", "media-image", "email", "cloud-export", "mobile-export", "p2p"}
)


def system_file_owner(path: Path) -> str:
    """The collector of a system file that others look something up in; empty for every other file."""
    place = path.as_posix().lower()
    return next((owner for pattern, owner in _BY_PLACE if pattern.search(place)), "")


def owners(path: Path) -> tuple[str, ...]:
    """The collectors that make their records from a file with this name; none when the name does not tell."""
    if owner := system_file_owner(path):
        return (owner,)
    suffix = path.suffix.lower()
    if suffix in EMAIL_SUFFIXES:
        return ("email", "email-clients")
    if suffix in MEDIA_EXTENSIONS:
        return ("media-image",)
    if suffix in ARCHIVE_SUFFIXES or suffix in DOCUMENT_METADATA_SUFFIXES:
        return ("generic-documents",)
    return ()


def needs_file(kind: str, path: Path) -> bool:
    """Whether records of the ``kind`` collector are missing when ``path`` cannot be read; the others open it in passing."""
    known = owners(path)
    return kind in known if known else kind not in _LOOK_AT_EVERY_FILE
