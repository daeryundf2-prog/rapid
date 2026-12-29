"""The document format that a file holds, whatever its name says."""

from __future__ import annotations

import zipfile
from pathlib import Path

from .. import collection_index
from ..doc_text.ole import OLE_SIGNATURE, OleError, open_ole
from .formats import (
    HANCOM_OOXML_KINDS,
    OFFICE_OPEN_XML_EXTS,
    OPEN_DOCUMENT_EXTS,
    SAME_FORMAT_KINDS,
)

_OFFICE_FOLDERS = (("word/", "docx"), ("xl/", "xlsx"), ("ppt/", "pptx"))
_MIMETYPES = {
    b"application/hwp+zip": "hwpx",
    b"application/vnd.oasis.opendocument.text": "odt",
    b"application/vnd.oasis.opendocument.spreadsheet": "ods",
    b"application/vnd.oasis.opendocument.presentation": "odp",
}
_OLE_STREAMS = (("fileheader", "hwp"), ("worddocument", "doc"), ("workbook", "xls"), ("book", "xls"), ("powerpoint document", "ppt"))
_OLE_KINDS = frozenset({"doc", "hwp", "msg", "ppt", "xls"})
_ZIP_KINDS = frozenset(OFFICE_OPEN_XML_EXTS | OPEN_DOCUMENT_EXTS | {"hwpx", "xlsb"})
MAX_LOOKED_AT_BYTES = 64 * 1024**2


def content_kind(path: Path, kind: str) -> str:
    """``kind``, or the kind that the content proves when it is another document format.

    WHY: evidence: a document renamed to a picture or a text file is what a search for its words must still find."""
    known = SAME_FORMAT_KINDS.get(kind, kind)
    try:
        head = collection_index.read_head(path, 8)
        if head.startswith(b"%PDF"):
            return "pdf"
        if head.startswith(b"PK\x03\x04") and known not in _ZIP_KINDS and known not in HANCOM_OOXML_KINDS:
            return _zip_kind(path) or kind
        if known in _OLE_KINDS and head.startswith(b"{\\rtf"):
            return "rtf"
        # WHY: format: web pages and business systems hand out tables as HTML under the extension of Excel or Word.
        if known in ("xls", "doc") and head.lstrip(b"\xef\xbb\xbf \t\r\n").startswith(b"<"):
            return "html"
        # WHY: format: an encrypted Office document and an older Hancom one are compound files under the usual extension.
        if head == OLE_SIGNATURE and known not in _OLE_KINDS | OFFICE_OPEN_XML_EXTS | HANCOM_OOXML_KINDS.keys():
            return _ole_kind(path) or kind
    except (OSError, OleError, zipfile.BadZipFile, NotImplementedError, ValueError, EOFError):
        pass
    return kind


def _zip_kind(path: Path) -> str:
    with collection_index.open_content(path) as stream, zipfile.ZipFile(stream) as archive:
        names = archive.namelist()
        if "[Content_Types].xml" in names:
            return next((kind for folder, kind in _OFFICE_FOLDERS if any(name.startswith(folder) for name in names)), "")
        if "mimetype" in names and archive.getinfo("mimetype").file_size < 200:
            return _MIMETYPES.get(archive.read("mimetype").strip(), "")
    return ""


def _ole_kind(path: Path) -> str:
    if path.stat().st_size > MAX_LOOKED_AT_BYTES:
        return ""
    streams = {name.lower() for name in open_ole(path).list_streams()}
    if any(name.startswith("__substg1.0_") for name in streams):
        return "msg"
    return next((kind for stream, kind in _OLE_STREAMS if stream in streams), "")
