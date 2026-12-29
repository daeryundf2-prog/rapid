"""Text extraction by document kind."""

from __future__ import annotations

import lzma
import mimetypes
import struct
import zipfile
import zlib
from contextlib import suppress
from dataclasses import replace
from email.message import EmailMessage
from pathlib import Path
from xml.etree import ElementTree as ET

from .. import collection_index
from ..archive_entry import (
    ENCRYPTED_ENTRY_MESSAGE,
    entry_kind,
    open_zip_archive,
    refusal_reason,
)
from ..collector_errors import is_empty_file
from ..doc_text import (
    DAMAGED_START_NOTE,
    OLE_SIGNATURE,
    DocumentText,
    OleError,
    decode_text_bytes,
    extract_pdf_document_text,
    extract_ppt_text,
    extract_xls_text,
    is_blank,
    ole_damage,
    open_ole,
    read_document_bytes,
)
from ..doc_text import finalize as finalize_document_text
from ..doc_text.pdf_text import PDF_HEADER_MISSING
from ..mail_decoding import (
    enclosed_mail_bytes,
    is_enclosed_message,
    iter_attachment_parts,
    part_bytes,
)
from ..memory_file import MemoryFile
from ..no_content import (
    APPLEDOUBLE_MAGIC,
    COMPANION_REASON,
    EMPTY_FILE_REASON,
    is_companion_file,
    is_companion_name,
)
from ..pst.errors import PROBLEM_LABELS, OtherMsgError, PstError
from ..pst.mailbox import split_item_path
from ..pst.msg import MsgFile
from ..zip_members import ARCHIVED_SOURCE_SEPARATOR
from ..zip_names import zip_entry_name
from .archive_members import ARCHIVED_DOC_EXTS, ContainerDocuments, EncryptedMemberError
from .formats import (
    HANCOM_OOXML_KINDS,
    HTML_EXTS,
    LISTED_ONLY_KINDS,
    MAX_EXTRACT_TEXT_BYTES,
    MAX_PDF_STREAM_DECOMPRESSED_BYTES,
    MAX_ZIP_TEXT_MEMBER_BYTES,
    MAX_ZIP_TEXT_MEMBER_COUNT,
    MAX_ZIP_TEXT_TOTAL_BYTES,
    NATIVE_BINARY_EXTRACTORS,
    OFFICE_OPEN_XML_EXTS,
    OPEN_DOCUMENT_EXTS,
    SAME_FORMAT_KINDS,
    SUPPORTED_DOC_EXTS,
    TEXT_EXTS,
    TextExtractionTooLarge,
)
from .mail_text import (
    _email_part_to_text,
    _extract_bounded_container_text,
    _strip_markup,
    attachment_heading,
    email_message_to_text,
    iter_mail_messages,
    message_parts,
)
from .mailbox_members import extract_item_text
from .office_text import _extract_office_open_xml_text, _extract_open_document_text
from .pdf_rtf_text import _extract_pdf_text, _extract_rtf_text
from .redaction import redact_document_text

MAIL_KINDS = {"eml", "mbox"}
OUTLOOK_FILE_KINDS = {"msg", "oft"}
UNREAD_OUTLOOK_FILE = "outlook-file-strings"
"""``extraction_method`` of a .msg file whose item could not be read: its text is the strings found in it."""
MAX_ATTACHED_MAIL_DEPTH = 4
_ZIP_CONTAINER_KINDS = frozenset({*OFFICE_OPEN_XML_EXTS, *HANCOM_OOXML_KINDS, *OPEN_DOCUMENT_EXTS, "hwpx"})
"""Kinds whose files are ZIP containers; an OLE file under such a name is read by :func:`_ole_document`."""
_ZIP_KINDS_OF_OLE_NAMES = {"doc": "docx", "xls": "xlsx", "ppt": "pptx", "hwp": "hwpx"}
"""The ZIP format read for a ZIP file under the name of an OLE format."""
_OLE_DOCUMENT_STREAMS = (("WordDocument", "doc"), ("Workbook", "xls"), ("Book", "xls"), ("PowerPoint Document", "ppt"), ("FileHeader", "hwp"))
"""The legacy kind an OLE file is by the main stream it holds."""
_PDF_READER_ANSWERS = frozenset({"ok", "encrypted", "no-text", "binary-rejected", "error"})
"""Statuses of the PDF reader that stand; on the others the string scan reads a file that has a PDF header."""
DOCUMENT_READ_ERRORS = (
    OSError, ValueError, ET.ParseError, struct.error, LookupError,
    # WHY: an unreadable ZIP member can raise its codec's error directly. Unsupported
    # compression and encrypted members raise RuntimeError or a subclass instead.
    zipfile.BadZipFile, EOFError, zlib.error, lzma.LZMAError, RuntimeError,
)


def extract_document_text(
    path: Path | str,
    kind: str,
    *,
    max_input_bytes: int = MAX_EXTRACT_TEXT_BYTES,
    archives: ContainerDocuments | None = None,
    zip_index: int | None = None,
) -> DocumentText:
    """Text plus status (ok/encrypted/no-text/binary-rejected/unsupported; ``error`` for a damaged file).

    Native binary formats (HWP/HWPX/DOC/XLS/PPT, PDF) go through
    ``core.doc_text``; the other kinds wrap :func:`extract_text`. A file whose container differs from the one its
    name gives is read by its signature (:func:`_read_by_signature`). ``path`` may name a
    ZIP member (``archive.zip::member``) or a mailbox item (``mail.pst::folder/0x200024``); ``archives`` keeps its
    container open between calls.
    """
    if split_item_path(path) is not None:
        return _extract_mailbox_item(path, max_input_bytes, archives)
    try:
        path = _document_source(path, max_input_bytes, archives, zip_index)
    except EncryptedMemberError as exc:
        return DocumentText("", status="encrypted", method="zip-member", encrypted=True, reason=str(exc))
    collection_index.validate_content(path)
    if path.stat().st_size == 0:
        return DocumentText("", status="no-text", reason=EMPTY_FILE_REASON)
    if is_companion_file(path):
        return DocumentText("", status="unsupported", reason=COMPANION_REASON)
    try:
        result = _extract_document_text(path, kind, max_input_bytes=max_input_bytes)
    finally:
        # A parse failure can also be the first symptom of a concurrent edit.
        collection_index.validate_content(path)
    return _redacted(Path(path) if isinstance(path, str) else path, result)


def _redacted(path: Path, result: DocumentText) -> DocumentText:
    text, title = redact_document_text(path, result.text), redact_document_text(path, result.title)
    return result if (text, title) == (result.text, result.title) else replace(result, text=text, title=title)


def _extract_mailbox_item(path: Path | str, max_input_bytes: int, archives: ContainerDocuments | None = None) -> DocumentText:
    if archives is None:
        with ContainerDocuments() as opened:
            return _extract_mailbox_item(path, max_input_bytes, opened)
    limit = max_input_bytes if max_input_bytes > 0 else MAX_EXTRACT_TEXT_BYTES

    def read_file(name: str, suffix: str, data: bytes) -> tuple[DocumentText, str, int, list[dict[str, object]]]:
        return _extract_file_bytes(Path(path), name, suffix, data, max_input_bytes=limit, depth=1)

    result = extract_item_text(archives.mailboxes.item(path), read_file, max_bytes=limit, max_depth=MAX_ATTACHED_MAIL_DEPTH)
    return _redacted(Path(path) if isinstance(path, str) else path, result)


def _document_source(path: Path | str, max_input_bytes: int, archives: ContainerDocuments | None = None, zip_index: int | None = None) -> Path:
    if archives is not None:
        return archives.document(path, max_bytes=max_input_bytes, zip_index=zip_index)
    with ContainerDocuments() as opened:
        return opened.document(path, max_bytes=max_input_bytes, zip_index=zip_index)


def _extract_document_text(path: Path, kind: str, *, max_input_bytes: int, depth: int = 0) -> DocumentText:
    kind = SAME_FORMAT_KINDS.get(kind.lower(), kind.lower())
    if kind in LISTED_ONLY_KINDS:
        return DocumentText("", status="unsupported", reason=f"{kind} 형식의 본문은 읽지 않습니다")
    if kind in OUTLOOK_FILE_KINDS:
        return _extract_msg_text(path, max_input_bytes=max_input_bytes, depth=depth)
    if is_empty_file(path):
        return DocumentText("", method="empty-file", reason="빈 파일")
    if max_input_bytes > 0 and path.stat().st_size > max_input_bytes:
        raise TextExtractionTooLarge(f"{kind} file exceeds text extraction size limit")
    if kind in MAIL_KINDS:
        return _extract_mail_text(path, kind, max_input_bytes=max_input_bytes, depth=depth)
    kind, head, read = _read_by_signature(path, kind)
    if read is not None:
        return read
    if kind in NATIVE_BINARY_EXTRACTORS:
        return _with_damage(path, NATIVE_BINARY_EXTRACTORS[kind](path))
    if kind == "pdf":
        return _with_pdf_string_scan(path, extract_pdf_document_text(path), max_stream_bytes=MAX_PDF_STREAM_DECOMPRESSED_BYTES)
    if kind in OFFICE_OPEN_XML_EXTS or kind in HANCOM_OOXML_KINDS or kind in OPEN_DOCUMENT_EXTS:
        if head and not any(head):
            return DocumentText("", status="error", method="ooxml", reason=DAMAGED_START_NOTE)
        if not head.startswith(b"PK"):
            return DocumentText("", status="error" if is_blank(head) else "unsupported", method="ooxml", reason="ZIP/OLE 헤더 없음")
        effective = HANCOM_OOXML_KINDS.get(kind, kind)
        if effective in OFFICE_OPEN_XML_EXTS:
            warnings: list[str] = []
            text, _ = _extract_office_open_xml_text(path, effective, warnings=warnings)
            result = finalize_document_text(text, method=f"{effective}-xml", warnings=warnings)
            if warnings and result.text:
                return replace(result, reason=" · ".join(warnings))
            if warnings and effective == "xlsx" and result.status == "no-text":
                # WHY: a workbook whose parts cannot be read is damaged evidence, not one without text.
                return replace(result, status="error", reason=" · ".join(warnings))
            return result
        text = extract_text(path, effective, max_input_bytes=max_input_bytes)
        return finalize_document_text(text, method=f"{effective}-xml")
    text = extract_text(path, kind, max_input_bytes=max_input_bytes)
    return finalize_document_text(text, method=f"{kind}-text")


def _read_by_signature(path: Path, kind: str) -> tuple[str, bytes, DocumentText | None]:
    """``(kind, first 8 bytes, text)`` of a file whose container differs from the one its name gives.

    An OLE file under a ZIP format's name is read here (``text``); a ZIP file under an OLE format's name gets the
    ZIP format's kind. Files of other kinds are not opened (``b""``)."""
    if kind not in _ZIP_CONTAINER_KINDS and kind not in _ZIP_KINDS_OF_OLE_NAMES:
        return kind, b"", None
    with collection_index.open_content(path) as handle:
        head = handle.read(8)
    if head.startswith(b"PK"):
        return _ZIP_KINDS_OF_OLE_NAMES.get(kind, kind), head, None
    if head != OLE_SIGNATURE or kind in _ZIP_KINDS_OF_OLE_NAMES:
        return kind, head, None
    if kind in HANCOM_OOXML_KINDS:
        # WHY: evidence of Hancom Office before 2014: Cell/Show files are OLE with the Excel/PowerPoint binary streams.
        return kind, head, (extract_xls_text if kind == "cell" else extract_ppt_text)(path)
    return kind, head, _ole_document(path)


def _ole_document(path: Path) -> DocumentText:
    """An OLE file under a ZIP format's name: an encrypted Office document, or the legacy document it holds."""
    try:
        ole = open_ole(path)
    except OleError as exc:
        return DocumentText("", status=exc.text_status, method="ole", reason=f"OLE 컨테이너를 읽지 못함: {exc}")
    # WHY: MS-OFFCRYPTO specification: an encrypted OOXML file is an OLE file with EncryptionInfo and EncryptedPackage.
    if ole.exists("EncryptionInfo") or ole.exists("EncryptedPackage"):
        return finalize_document_text("", method="ooxml", encrypted=True, empty_reason="암호화된 Office 문서(OLE EncryptionInfo 컨테이너)")
    for stream, legacy in _OLE_DOCUMENT_STREAMS:
        if ole.exists(stream):
            return NATIVE_BINARY_EXTRACTORS[legacy](path)
    return DocumentText("", status="unsupported", method="ole", reason="OLE 컨테이너에 문서 스트림 없음")


def _with_pdf_string_scan(path: Path, native: DocumentText, *, max_stream_bytes: int) -> DocumentText:
    """``native``, or the string scan of :func:`_extract_pdf_text` for a PDF the reader refuses (bytes before the
    header and no page object). The docs stage, the case DB and :func:`extract_text` all read a file this way."""
    # WHY: Adobe PDF Reference, Appendix H: a file without the header in its first 1,024 bytes is no PDF.
    if native.status in _PDF_READER_ANSWERS or native.reason == PDF_HEADER_MISSING:
        return native
    text = _extract_pdf_text(path, max_stream_decompressed_bytes=max_stream_bytes)
    return finalize_document_text(text, method="pdf-strings", warnings=[native.reason]) if text.strip() else native


def _with_damage(path: Path, result: DocumentText) -> DocumentText:
    """``result`` of a compound file with what its damage may have cost; an encrypted one says that no text was read."""
    damage = "" if result.encrypted else ole_damage(path)
    if not damage:
        return result
    return replace(result, reason=damage) if result.status == "ok" else replace(result, status="error", reason=damage)


def _extract_msg_text(path: Path, *, max_input_bytes: int, depth: int = 0) -> DocumentText:
    """The item of a .msg file with its attached documents. The size limit holds for each attachment, not for the file."""
    limit = max_input_bytes if max_input_bytes > 0 else MAX_EXTRACT_TEXT_BYTES

    def read_file(name: str, suffix: str, data: bytes) -> tuple[DocumentText, str, int, list[dict[str, object]]]:
        return _extract_file_bytes(Path(path), name, suffix, data, max_input_bytes=limit, depth=depth + 1)

    try:
        with collection_index.open_content(path) as stream:
            opened = MsgFile(stream)
            max_depth = max(0, MAX_ATTACHED_MAIL_DEPTH - depth)
            result = extract_item_text(opened.item, read_file, max_bytes=limit, max_depth=max_depth)
    except OtherMsgError as exc:
        return finalize_document_text(_extract_bounded_container_text(path), method="other-msg-strings", empty_reason=str(exc))
    except PstError as exc:
        text = _extract_bounded_container_text(path)
        reason = f"{exc}. 파일에서 찾은 문자열만 색인함"
        return replace(finalize_document_text(text, method=UNREAD_OUTLOOK_FILE), reason=reason)
    damage = ", ".join(f"{PROBLEM_LABELS[kind]} {count:,}" for kind, count in sorted(opened.problems.counts.items()))
    return replace(result, method="outlook-file", reason=f"손상 확인: {damage}") if damage else replace(result, method="outlook-file")


def _extract_mail_text(path: Path, kind: str, *, max_input_bytes: int, depth: int = 0) -> DocumentText:
    """Headers and body of every message, followed by the text of its attached documents."""
    texts: list[str] = []
    attachments: list[dict[str, object]] = []
    title = ""
    for message in iter_mail_messages(path, kind):
        attached_parts = dict.fromkeys(iter_attachment_parts(message, message_parts(message)))
        texts.append(email_message_to_text(message, attached_parts))
        if kind == "eml":
            title = " ".join(str(message.get("Subject") or "").split())
        for part in attached_parts:
            name = part.get_filename() or ""
            result, attached_kind, size, nested = _extract_attachment(
                path, name, part, max_input_bytes=max_input_bytes, depth=depth
            )
            entry: dict[str, object] = {"name": name, "kind": attached_kind, "size": size, "status": result.status, "reason": result.reason}
            attachments.extend((entry, *nested))
            if result.text:
                entry["has_text"] = True
                texts.append(f"{attachment_heading(name)}\n{result.text}")
    text = "\n\n".join(item for item in texts if item)
    item_kind = "message" if kind == "eml" else "mailbox"
    return replace(finalize_document_text(text, method=f"{kind}-text"), attachments=attachments, title=title, item_kind=item_kind)


def _extract_attachment(
    mail: Path, name: str, part: EmailMessage, *, max_input_bytes: int, depth: int
) -> tuple[DocumentText, str, int, list[dict[str, object]]]:
    """``(text and status, kind, size, attachments of an attached mail)`` of one attachment.

    Enclosed messages pass through the same bounded attachment reader as .eml files.
    """
    content_type = part.get_content_type()
    suffix = Path(name).suffix.lower() or (mimetypes.guess_extension(content_type) or "")
    kind = suffix.lstrip(".")
    if is_enclosed_message(part):
        if depth >= MAX_ATTACHED_MAIL_DEPTH:
            return DocumentText("", status="unsupported", reason="첨부 메일 중첩 한도 초과"), "eml", 0, []
        data = part.get_payload(0).as_bytes()
        with suppress(ValueError):
            data = enclosed_mail_bytes(part, data)
        return _extract_file_bytes(mail, name or "message.eml", ".eml", data, max_input_bytes=max_input_bytes, depth=depth)
    if part.is_multipart():
        return DocumentText("", status="no-text", reason="다중 부분 첨부"), kind, 0, []
    data, _ended_early = part_bytes(part)
    if data and content_type in {"text/plain", "text/html"}:
        text = _email_part_to_text(part)
        result = DocumentText(text) if text else DocumentText("", status="no-text", reason="첨부에서 본문을 찾지 못함")
        return result, kind or "txt", len(data), []
    return _extract_file_bytes(mail, name, suffix, data, max_input_bytes=max_input_bytes, depth=depth)


def _extract_file_bytes(
    mail: Path, name: str, suffix: str, data: bytes, *, max_input_bytes: int, depth: int
) -> tuple[DocumentText, str, int, list[dict[str, object]]]:
    """:func:`_extract_attachment` for bytes: an attached file or a member of an attached ZIP."""
    kind = suffix.lstrip(".")
    if not data:
        return DocumentText("", status="empty", reason="첨부 내용이 비어 있음"), kind, 0, []
    if data.startswith(APPLEDOUBLE_MAGIC) and is_companion_name(name.rpartition(ARCHIVED_SOURCE_SEPARATOR)[2]):
        return DocumentText("", status="unsupported", reason=COMPANION_REASON), kind, len(data), []
    if suffix == ".zip" and depth < MAX_ATTACHED_MAIL_DEPTH:
        result, members = _extract_attached_zip(mail, name, data, max_input_bytes=max_input_bytes, depth=depth + 1)
        return result, kind, len(data), members
    if suffix not in SUPPORTED_DOC_EXTS:
        shown = entry_kind(f"file{suffix}", is_directory=False)
        status = shown if shown in {"archive", "image", "video", "audio"} else "unsupported"
        return DocumentText("", status=status, reason="텍스트를 추출하는 문서 형식이 아님"), kind, len(data), []
    if kind in MAIL_KINDS | OUTLOOK_FILE_KINDS and depth >= MAX_ATTACHED_MAIL_DEPTH:
        return DocumentText("", status="unsupported", reason="첨부 메일 중첩 한도 초과"), kind, len(data), []
    member = MemoryFile.holding(mail.parent / name.replace("/", "_").replace("\\", "_"), data)
    try:
        result = _extract_document_text(member, kind, max_input_bytes=max_input_bytes, depth=depth + 1)
    except TextExtractionTooLarge as exc:
        return DocumentText("", status="too-large", reason=str(exc)), kind, len(data), []
    except DOCUMENT_READ_ERRORS as exc:
        return DocumentText("", status="error", reason=f"{type(exc).__name__}: {exc}"), kind, len(data), []
    masked = replace(result, text=redact_document_text(member, result.text), attachments=[], title="", item_kind="")
    return masked, kind, len(data), result.attachments


def _extract_attached_zip(
    mail: Path, name: str, data: bytes, *, max_input_bytes: int, depth: int
) -> tuple[DocumentText, list[dict[str, object]]]:
    """The text of the files in an attached ZIP and one entry per file; member count and total size are limited."""
    texts: list[str] = []
    entries: list[dict[str, object]] = []
    budget = MAX_ZIP_TEXT_TOTAL_BYTES
    try:
        with open_zip_archive(MemoryFile.holding(mail.parent / "attachment.zip", data)) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                member = zip_entry_name(info)[0]
                suffix = Path(member).suffix.lower()
                label = f"{name}{ARCHIVED_SOURCE_SEPARATOR}{member}"
                kind, nested = suffix.lstrip("."), []
                reason = refusal_reason(info)
                if suffix in SUPPORTED_DOC_EXTS - ARCHIVED_DOC_EXTS:
                    result = DocumentText("", status="document", reason="압축 파일 안의 설정·로그·마크업 파일은 색인하지 않음")
                elif info.flag_bits & 0x1:
                    result = DocumentText("", status="encrypted", encrypted=True, reason=ENCRYPTED_ENTRY_MESSAGE)
                elif reason is not None or info.file_size > budget or len(entries) >= MAX_ZIP_TEXT_MEMBER_COUNT:
                    result = DocumentText("", status="too-large", reason=reason or "첨부 압축 파일의 읽기 한도 초과")
                else:
                    budget -= info.file_size
                    try:
                        result, kind, _, nested = _extract_file_bytes(
                            mail, label, suffix, archive.read(info), max_input_bytes=max_input_bytes, depth=depth
                        )
                    except DOCUMENT_READ_ERRORS as exc:
                        result = DocumentText("", status="error", reason=f"{type(exc).__name__}: {exc}")
                entry: dict[str, object] = {"name": label, "kind": kind, "size": info.file_size, "status": result.status, "reason": result.reason}
                entries.extend((entry, *nested))
                if result.text:
                    entry["has_text"] = True
                    texts.append(f"{attachment_heading(label)}\n{result.text}")
    except DOCUMENT_READ_ERRORS as exc:
        return DocumentText("", status="error", reason=f"{type(exc).__name__}: {exc}"), entries
    if not texts:
        return DocumentText("", status="no-text", reason="압축 파일 안에 텍스트를 읽은 문서가 없음"), entries
    return DocumentText("\n\n".join(texts), method="zip-members"), entries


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
    resolved: bool = False,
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
        resolved=resolved,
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
    resolved: bool,
) -> tuple[str, bool]:
    """``(text, masked)``: ``masked`` when the extractor returned text it already redacted."""
    kind = SAME_FORMAT_KINDS.get(kind, kind)
    # WHY: The viewer has selected the bytes already. A literal filename can contain "::".
    if not resolved:
        if split_item_path(path) is not None:
            return _extract_mailbox_item(path, max_input_bytes).text, False
        path = _document_source(path, max_input_bytes)
    if kind in OUTLOOK_FILE_KINDS:
        return _extract_msg_text(path, max_input_bytes=max_input_bytes).text, False
    if max_input_bytes > 0 and path.stat().st_size > max_input_bytes:
        raise TextExtractionTooLarge(f"{kind} file exceeds text extraction size limit")
    kind, _head, read = _read_by_signature(path, kind)
    if read is not None:
        return read.text, False
    if kind in NATIVE_BINARY_EXTRACTORS:
        return NATIVE_BINARY_EXTRACTORS[kind](path).text, False
    if kind in HANCOM_OOXML_KINDS:
        kind = HANCOM_OOXML_KINDS[kind]
    if kind in TEXT_EXTS:
        return decode_text_bytes(read_document_bytes(path)), False
    if kind in MAIL_KINDS:
        return _extract_mail_text(path, kind, max_input_bytes=max_input_bytes).text, False
    if kind in {"ost", "pst"}:
        return _extract_bounded_container_text(path), False
    if kind in HTML_EXTS:
        return _strip_markup(decode_text_bytes(read_document_bytes(path)), html_inline=True), False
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
        return _with_pdf_string_scan(path, native, max_stream_bytes=max_pdf_stream_decompressed_bytes).text, False
    if kind == "rtf":
        return _extract_rtf_text(path), False
    return "", False
