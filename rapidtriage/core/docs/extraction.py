"""Text extraction by document kind."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from .. import collection_index
from ..doc_text import (
    OLE_SIGNATURE,
    DocumentText,
    decode_text_bytes,
    extract_pdf_document_text,
    extract_ppt_text,
    extract_xls_text,
    read_document_bytes,
)
from ..doc_text import finalize as finalize_document_text
from .formats import (
    HANCOM_OOXML_KINDS,
    HTML_EXTS,
    MAX_EXTRACT_TEXT_BYTES,
    MAX_PDF_STREAM_DECOMPRESSED_BYTES,
    MAX_ZIP_TEXT_MEMBER_BYTES,
    MAX_ZIP_TEXT_MEMBER_COUNT,
    MAX_ZIP_TEXT_TOTAL_BYTES,
    NATIVE_BINARY_EXTRACTORS,
    OFFICE_OPEN_XML_EXTS,
    OPEN_DOCUMENT_EXTS,
    TEXT_EXTS,
    TextExtractionTooLarge,
)
from .mail_text import (
    MBOX_TEXT_MESSAGE_LIMIT,
    _extract_bounded_container_text,
    _extract_eml_text,
    _extract_mbox_text,
    _strip_markup,
)
from .office_text import _extract_office_open_xml_text, _extract_open_document_text
from .pdf_rtf_text import _extract_pdf_text, _extract_rtf_text
from .redaction import redact_document_text


def extract_document_text(
    path: Path,
    kind: str,
    *,
    max_input_bytes: int = MAX_EXTRACT_TEXT_BYTES,
) -> DocumentText:
    """Text plus status (ok/encrypted/no-text/binary-rejected/unsupported).

    Native binary formats (HWP/HWPX/DOC/XLS/PPT, PDF) go through
    ``core.doc_text``; the other kinds wrap :func:`extract_text`. An OOXML
    file that is an OLE container is an encrypted Office document.
    """
    collection_index.validate_content(path)
    try:
        result = _extract_document_text(path, kind, max_input_bytes=max_input_bytes)
    finally:
        # A parse failure can also be the first symptom of a concurrent edit.
        collection_index.validate_content(path)
    redacted = redact_document_text(path, result.text)
    return result if redacted == result.text else replace(result, text=redacted)


def _extract_document_text(path: Path, kind: str, *, max_input_bytes: int) -> DocumentText:
    kind = kind.lower()
    if max_input_bytes > 0 and path.stat().st_size > max_input_bytes:
        raise TextExtractionTooLarge(f"{kind} file exceeds text extraction size limit")
    if kind in NATIVE_BINARY_EXTRACTORS:
        return NATIVE_BINARY_EXTRACTORS[kind](path)
    if kind == "pdf":
        return extract_pdf_document_text(path)
    if kind in OFFICE_OPEN_XML_EXTS or kind in HANCOM_OOXML_KINDS or kind in OPEN_DOCUMENT_EXTS:
        with collection_index.open_content(path) as handle:
            head = handle.read(8)
        if head == OLE_SIGNATURE:
            if kind in HANCOM_OOXML_KINDS:
                legacy = extract_xls_text if kind == "cell" else extract_ppt_text
                return legacy(path)
            return finalize_document_text("", method="ooxml", encrypted=True, empty_reason="암호화된 Office 문서(OLE EncryptionInfo 컨테이너)")
        if not head.startswith(b"PK"):
            return DocumentText("", status="unsupported", method="ooxml", reason="ZIP/OLE 헤더 없음")
        effective = HANCOM_OOXML_KINDS.get(kind, kind)
        text = extract_text(path, effective, max_input_bytes=max_input_bytes)
        return finalize_document_text(text, method=f"{effective}-xml")
    if kind == "mbox":
        text, unread = _extract_mbox_text(path)
        result = finalize_document_text(text, method="mbox-text")
        if not unread:
            return result
        notice = f"메일함의 처음 {MBOX_TEXT_MESSAGE_LIMIT}통만 본문을 추출함: 나머지 {unread:,}통은 문서 검색에 없음"
        return replace(result, reason=f"{result.reason}; {notice}" if result.reason else notice, warnings=[*result.warnings, notice])
    text = extract_text(path, kind, max_input_bytes=max_input_bytes)
    return finalize_document_text(text, method=f"{kind}-text")


def extract_text(
    path: Path,
    kind: str,
    *,
    max_input_bytes: int = MAX_EXTRACT_TEXT_BYTES,
    max_archive_member_bytes: int = MAX_ZIP_TEXT_MEMBER_BYTES,
    max_archive_total_bytes: int = MAX_ZIP_TEXT_TOTAL_BYTES,
    max_archive_member_count: int = MAX_ZIP_TEXT_MEMBER_COUNT,
    max_pdf_stream_decompressed_bytes: int = MAX_PDF_STREAM_DECOMPRESSED_BYTES,
) -> str:
    """Plain text of a document; checksum-valid BitLocker recovery passwords are masked
    whatever the file name (:func:`~rapidtriage.artifacts.windows.antiforensics.redact_recovery_key_text`)."""
    return extract_redacted_text(
        path,
        kind,
        max_input_bytes=max_input_bytes,
        max_archive_member_bytes=max_archive_member_bytes,
        max_archive_total_bytes=max_archive_total_bytes,
        max_archive_member_count=max_archive_member_count,
        max_pdf_stream_decompressed_bytes=max_pdf_stream_decompressed_bytes,
    )[0]


def extract_redacted_text(
    path: Path,
    kind: str,
    *,
    max_input_bytes: int = MAX_EXTRACT_TEXT_BYTES,
    max_archive_member_bytes: int = MAX_ZIP_TEXT_MEMBER_BYTES,
    max_archive_total_bytes: int = MAX_ZIP_TEXT_TOTAL_BYTES,
    max_archive_member_count: int = MAX_ZIP_TEXT_MEMBER_COUNT,
    max_pdf_stream_decompressed_bytes: int = MAX_PDF_STREAM_DECOMPRESSED_BYTES,
    include_layout: bool = False,
) -> tuple[str, bool]:
    """``(text, redacted)``: :func:`extract_text`, and whether masking changed it (the console says so)."""
    text, masked = _extract_text(
        path,
        kind,
        max_input_bytes=max_input_bytes,
        max_archive_member_bytes=max_archive_member_bytes,
        max_archive_total_bytes=max_archive_total_bytes,
        max_archive_member_count=max_archive_member_count,
        max_pdf_stream_decompressed_bytes=max_pdf_stream_decompressed_bytes,
        include_layout=include_layout,
    )
    if masked:
        return text, True
    redacted = redact_document_text(path, text)
    return redacted, redacted != text


def _extract_text(
    path: Path,
    kind: str,
    *,
    max_input_bytes: int,
    max_archive_member_bytes: int,
    max_archive_total_bytes: int,
    max_archive_member_count: int,
    max_pdf_stream_decompressed_bytes: int,
    include_layout: bool,
) -> tuple[str, bool]:
    """``(text, masked)``: ``masked`` when the extractor returned text it already redacted."""
    if max_input_bytes > 0 and path.stat().st_size > max_input_bytes:
        raise TextExtractionTooLarge(f"{kind} file exceeds text extraction size limit")
    if kind in NATIVE_BINARY_EXTRACTORS:
        return NATIVE_BINARY_EXTRACTORS[kind](path).text, False
    if kind in HANCOM_OOXML_KINDS:
        kind = HANCOM_OOXML_KINDS[kind]
    if kind in TEXT_EXTS:
        return decode_text_bytes(read_document_bytes(path)), False
    if kind == "eml":
        return _extract_eml_text(path), False
    if kind == "mbox":
        return _extract_mbox_text(path)[0], False
    if kind in {"msg", "ost", "pst"}:
        return _extract_bounded_container_text(path), False
    if kind in HTML_EXTS:
        return _strip_markup(decode_text_bytes(read_document_bytes(path))), False
    if kind in OFFICE_OPEN_XML_EXTS:
        return _extract_office_open_xml_text(
            path,
            kind,
            max_member_bytes=max_archive_member_bytes,
            max_total_bytes=max_archive_total_bytes,
            max_member_count=max_archive_member_count,
            include_layout=include_layout,
        )
    if kind in OPEN_DOCUMENT_EXTS:
        text = _extract_open_document_text(
            path,
            max_member_bytes=max_archive_member_bytes,
            max_total_bytes=max_archive_total_bytes,
            max_member_count=max_archive_member_count,
        )
        return text, False
    if kind == "pdf":
        native = extract_pdf_document_text(path, max_stream_bytes=max_pdf_stream_decompressed_bytes)
        if native.status in {"ok", "encrypted", "no-text", "binary-rejected"}:
            return native.text, False
        return _extract_pdf_text(path, max_stream_decompressed_bytes=max_pdf_stream_decompressed_bytes), False
    if kind == "rtf":
        return _extract_rtf_text(path), False
    return "", False
