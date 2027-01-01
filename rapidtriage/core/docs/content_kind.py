"""The document format that a file holds, whatever its name says."""

from __future__ import annotations

import re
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
_OFFICE_KINDS = _OLE_KINDS | OFFICE_OPEN_XML_EXTS | OPEN_DOCUMENT_EXTS | {"hwpx"}
_PDF_OBJECT = re.compile(rb"\d+ \d+ obj")
MAX_LOOKED_AT_BYTES = 64 * 1024**2


def content_kind(path: Path, kind: str) -> str:
    """``kind``, or the kind that the content proves when it is another document format.

    WHY: evidence: a document renamed to a picture or a text file is what a search for its words must still find."""
    known = SAME_FORMAT_KINDS.get(kind, kind)
    # WHY: format: Hancom Office keeps its own spreadsheets and slides in either container, and an Outlook template is a message.
    if known in HANCOM_OOXML_KINDS or known == "oft":
        return kind
    if not collection_index.is_regular_file(path):
        return kind
    try:
        head = collection_index.read_head(path, 512)
        found = _kind_of(path, head, known)
    except (OSError, OleError, zipfile.BadZipFile, NotImplementedError, RuntimeError, ValueError, EOFError):
        return kind
    return kind if found in ("", known) else found


def _kind_of(path: Path, head: bytes, known: str) -> str:
    if re.match(rb"%PDF-\d", head):
        # WHY: evidence: a note that begins with these letters is a note.
        with collection_index.open_content(path) as stream:
            return "pdf" if _PDF_OBJECT.search(stream.read(65_536)) else ""
    if head.startswith(b"PK\x03\x04"):
        return _zip_kind(path)
    if head.startswith(OLE_SIGNATURE):
        return _ole_kind(path)
    for signature, archive in ((b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "rar")):
        if head.startswith(signature):
            return archive
    if known not in _OFFICE_KINDS or known == "msg":
        return ""
    if head.startswith(b"{\\rtf"):
        return "rtf"
    if head.startswith(b"MIME-Version:"):
        return "eml"
    # WHY: format: web pages and business systems hand out tables as HTML under the extension of Excel or Word.
    text = head[2:].replace(b"\0", b"") if head[:2] in (b"\xff\xfe", b"\xfe\xff") else head
    if text.lstrip(b"\xef\xbb\xbf \t\r\n").startswith(b"<"):
        return "html"
    return "txt" if text and not re.search(rb"[\x00-\x08\x0e-\x1a\x1c-\x1f]", text) else ""


def _zip_kind(path: Path) -> str:
    with collection_index.open_content(path) as stream, zipfile.ZipFile(stream) as archive:
        names = archive.namelist()
        if "xl/workbook.bin" in names:
            return "xlsb"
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
