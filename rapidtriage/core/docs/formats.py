"""Supported document formats and text-extraction size limits."""

from __future__ import annotations

from ..doc_text import (
    TextTooLarge,
    extract_doc_text,
    extract_hwp_text,
    extract_hwpx_text,
    extract_ppt_text,
    extract_xls_text,
)

SAME_FORMAT_KINDS = {
    "docm": "docx",
    "dot": "doc",
    "dotx": "docx",
    "hwt": "hwp",
    "pps": "ppt",
    "ppsx": "pptx",
    "pptm": "pptx",
    "xlsm": "xlsx",
    "xlt": "xls",
}
"""Templates, slide shows and macro-enabled files: other names of formats that are read."""
SUPPORTED_DOC_EXTS = {
    *(f".{kind}" for kind in SAME_FORMAT_KINDS),
    ".cell",
    ".cfg",
    ".conf",
    ".csv",
    ".doc",
    ".docx",
    ".hwp",
    ".hwpx",
    ".show",
    ".xls",
    ".ppt",
    ".eml",
    ".htm",
    ".html",
    ".ini",
    ".json",
    ".jsonl",
    ".log",
    ".md",
    ".mbox",
    ".msg",
    ".oft",
    ".odp",
    ".ods",
    ".odt",
    ".pdf",
    ".pptx",
    ".pst",
    ".rtf",
    ".ost",
    ".tsv",
    ".txt",
    ".xlsx",
    ".xml",
    ".yaml",
    ".yml",
}
LISTED_ONLY_KINDS = {"nxl", "xlsb"}
"""Documents of the evidence whose text is not read: they stay in the document list and say so."""
LISTED_DOC_EXTS = SUPPORTED_DOC_EXTS | {f".{kind}" for kind in LISTED_ONLY_KINDS}
TEXT_EXTS = {
    "cfg",
    "conf",
    "csv",
    "ini",
    "json",
    "jsonl",
    "log",
    "md",
    "tsv",
    "txt",
    "xml",
    "yaml",
    "yml",
}
HTML_EXTS = {"htm", "html"}
OFFICE_OPEN_XML_EXTS = {"docx", "pptx", "xlsx"}
OFFICE_SEARCH_TEXT_VERSION = "shared-values-and-revision-fields-v6"
OFFICE_SEARCH_TEXT_KINDS = (
    "cell", "docx", "docm", "dotx", "xlsx", "xlsm", "hwp", "hwt", "hwpx", "msg", "pdf", "pptx", "pptm", "ppsx", "show",
    "odp", "ods", "odt", "rtf",
)
# Hancom Office 2014+ .cell/.show are OOXML containers (older ones are OLE).
HANCOM_OOXML_KINDS = {"cell": "xlsx", "show": "pptx"}
NATIVE_BINARY_EXTRACTORS = {
    "hwp": extract_hwp_text,
    "hwpx": extract_hwpx_text,
    "doc": extract_doc_text,
    "xls": extract_xls_text,
    "ppt": extract_ppt_text,
}
OPEN_DOCUMENT_EXTS = {"odp", "ods", "odt"}
DOCUMENT_TEXT_MAX_CHARS = 20_000_000
MAX_EXTRACT_TEXT_BYTES = 50_000_000
MAX_ZIP_TEXT_MEMBER_BYTES = 10_000_000
MAX_ZIP_TEXT_TOTAL_BYTES = 50_000_000
MAX_ZIP_TEXT_MEMBER_COUNT = 2_000
MAX_PDF_STREAM_DECOMPRESSED_BYTES = 10_000_000


# One exception type for docs.py and the native extractors (doc_text).
TextExtractionTooLarge = TextTooLarge
