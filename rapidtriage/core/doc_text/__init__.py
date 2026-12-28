"""Native (stdlib) text extraction for binary office formats and PDF.

Parser-quality r1 (findings Major 5/6). Every extractor returns a
:class:`DocumentText` with the text plus an honest status:

* ``ok`` - text extracted;
* ``encrypted`` - the document is password/DRM protected (``encrypted=True``,
  any unencrypted preview text such as HWP ``PrvText`` is kept);
* ``no-text`` - parsed, but the document holds no extractable text
  (scanned PDF, empty document) - ``reason`` says why;
* ``binary-rejected`` - the decoded text was mostly non-printable and was
  dropped rather than indexed as noise;
* ``unsupported`` / ``error`` - format variant not handled / parse failure.

Formats: HWP 5.0 (OLE: FileHeader flags, BodyText/Section* raw-deflate,
record headers, HWPTAG_PARA_TEXT UTF-16LE with control characters
stripped; PrvText fallback), HWPX (zip ``Contents/section*.xml``), OLE2
Word ``.doc`` (FIB + piece table in 0Table/1Table; text-run fallback),
Excel ``.xls`` (BIFF8 SST/LABEL/BOUNDSHEET with CONTINUE handling),
PowerPoint ``.ppt`` (TextCharsAtom/TextBytesAtom) and PDF (indirect
objects + object streams, FlateDecode, page content streams
Tj/TJ/'/" with ToUnicode CMaps bfchar/bfrange and simple encodings; image
and font streams skipped). Composite (Type0) fonts without a ToUnicode map
go through :mod:`core.pdf_cid` (predefined CJK CMaps, Adobe character
collections, embedded TrueType/CFF programs); glyphs none of them maps are
left out and disclosed as ``glyph-only`` in the reason/warnings.
"""

from __future__ import annotations

from .decoding import (
    CUT_SHORT_NOTE,
    DAMAGED_START_NOTE,
    UNREAD_PART_NOTE,
    DocumentText,
    clean_extracted_text,
    decode_text_bytes,
    decode_text_with,
    detect_and_decode_text,
    finalize,
    printable_ratio,
)
from .hwp import (
    HWPTAG_PARA_TEXT,
    extract_hwp_text,
    extract_hwpx_text,
    hwp_para_text,
    iter_hwp_records,
)
from .inflate import TextTooLarge
from .msoffice import extract_doc_text, extract_ppt_text, extract_xls_text
from .ole import (
    OLE_SIGNATURE,
    OleError,
    OleFile,
    is_blank,
    ole_damage,
    open_ole,
    read_document_bytes,
)
from .pdf_document import _aes_cbc_decrypt, _rc4
from .pdf_text import extract_pdf_document_text

__all__ = [
    "CUT_SHORT_NOTE",
    "DAMAGED_START_NOTE",
    "HWPTAG_PARA_TEXT",
    "OLE_SIGNATURE",
    "UNREAD_PART_NOTE",
    "DocumentText",
    "OleError",
    "OleFile",
    "TextTooLarge",
    "_aes_cbc_decrypt",
    "_rc4",
    "clean_extracted_text",
    "decode_text_bytes",
    "decode_text_with",
    "detect_and_decode_text",
    "extract_doc_text",
    "extract_hwp_text",
    "extract_hwpx_text",
    "extract_pdf_document_text",
    "extract_ppt_text",
    "extract_xls_text",
    "finalize",
    "hwp_para_text",
    "is_blank",
    "iter_hwp_records",
    "ole_damage",
    "open_ole",
    "printable_ratio",
    "read_document_bytes",
]
