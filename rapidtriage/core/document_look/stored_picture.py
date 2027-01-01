"""The small picture of its first page that a program stored in a document. It can be older than the document's text."""

from __future__ import annotations

import zipfile
from pathlib import Path

from .. import collection_index
from ..doc_text.inflate import ZIP_MEMBER_ERRORS
from ..doc_text.ole import OleError, open_ole

MAX_PICTURE_BYTES = 10_000_000
_PLACES = {
    "docx": ("docProps/thumbnail.",),
    "pptx": ("docProps/thumbnail.",),
    "hwpx": ("Preview/PrvImage.",),
    "odt": ("Thumbnails/thumbnail.",),
    "odp": ("Thumbnails/thumbnail.",),
    "ods": ("Thumbnails/thumbnail.",),
}
_SIGNATURES = (b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF8", b"BM")


def stored_picture(path: Path, kind: str) -> bytes | None:
    """Its bytes; None when there is none, or one of a format (WMF, EMF) that is not drawn here."""
    try:
        data = _hwp(path) if kind == "hwp" else _zipped(path, _PLACES[kind]) if kind in _PLACES else b""
    except (*ZIP_MEMBER_ERRORS, OleError):
        return None
    return data if data.startswith(_SIGNATURES) else None


def _hwp(path: Path) -> bytes:
    ole = open_ole(path)
    return ole.read("PrvImage")[: MAX_PICTURE_BYTES + 1] if ole.exists("PrvImage") else b""


def _zipped(path: Path, places: tuple[str, ...]) -> bytes:
    with collection_index.open_content(path) as stream, zipfile.ZipFile(stream) as archive:
        for info in archive.infolist():
            if info.filename.startswith(places) and info.file_size <= MAX_PICTURE_BYTES:
                return archive.read(info)
    return b""
