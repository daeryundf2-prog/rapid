"""Text extraction by document kind."""

from __future__ import annotations

import lzma
import mimetypes
import struct
import zipfile
import zlib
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
    decode_text_bytes,
    extract_pdf_document_text,
    extract_ppt_text,
    extract_xls_text,
    ole_damage,
    read_document_bytes,
)
from ..doc_text import finalize as finalize_document_text
from ..doc_text.ole import OleError, open_ole
from ..mail_decoding import iter_attachment_parts, part_bytes
from ..memory_file import MemoryFile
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
    _extract_bounded_container_text,
    _strip_markup,
    attachment_heading,
    email_message_to_text,
    iter_mail_messages,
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
DOCUMENT_READ_ERRORS = (
    OSError, ValueError, ET.ParseError, struct.error, LookupError,
    # WHY: an unreadable ZIP member can raise its codec's error directly. Unsupported
    # compression and encrypted members raise RuntimeError or a subclass instead.
    zipfile.BadZipFile, EOFError, zlib.error, lzma.LZMAError, RuntimeError,
)


def extract_document_text(
    path: Path,
    kind: str,
    *,
    max_input_bytes: int = MAX_EXTRACT_TEXT_BYTES,
    archives: ContainerDocuments | None = None,
) -> DocumentText:
    """Text plus status (ok/encrypted/no-text/binary-rejected/unsupported).

    Native binary formats (HWP/HWPX/DOC/XLS/PPT, PDF) go through
    ``core.doc_text``; the other kinds wrap :func:`extract_text`. An OOXML
    file that is an OLE container is an encrypted Office document. ``path`` may name a
    ZIP member (``archive.zip::member``) or a mailbox item (``mail.pst::folder/0x200024``); ``archives`` keeps its
    container open between calls.
    """
    if split_item_path(path) is not None:
        return _extract_mailbox_item(path, max_input_bytes, archives)
    try:
        path = _document_source(path, max_input_bytes, archives)
    except EncryptedMemberError as exc:
        return DocumentText("", status="encrypted", method="zip-member", encrypted=True, reason=str(exc))
    collection_index.validate_content(path)
    try:
        result = _extract_document_text(path, kind, max_input_bytes=max_input_bytes)
    finally:
        # A parse failure can also be the first symptom of a concurrent edit.
        collection_index.validate_content(path)
    return _redacted(path, result)


def _redacted(path: Path, result: DocumentText) -> DocumentText:
    text, title = redact_document_text(path, result.text), redact_document_text(path, result.title)
    return result if (text, title) == (result.text, result.title) else replace(result, text=text, title=title)


def _extract_mailbox_item(path: Path, max_input_bytes: int, archives: ContainerDocuments | None = None) -> DocumentText:
    if archives is None:
        with ContainerDocuments() as opened:
            return _extract_mailbox_item(path, max_input_bytes, opened)
    limit = max_input_bytes if max_input_bytes > 0 else MAX_EXTRACT_TEXT_BYTES

    def read_file(name: str, suffix: str, data: bytes) -> tuple[DocumentText, str, int, list[dict[str, object]]]:
        return _extract_file_bytes(path, name, suffix, data, max_input_bytes=limit, depth=1)

    result = extract_item_text(archives.mailboxes.item(path), read_file, max_bytes=limit, max_depth=MAX_ATTACHED_MAIL_DEPTH)
    return _redacted(path, result)


def _document_source(path: Path, max_input_bytes: int, archives: ContainerDocuments | None = None) -> Path:
    if archives is not None:
        return archives.document(path, max_bytes=max_input_bytes)
    with ContainerDocuments() as opened:
        return opened.document(path, max_bytes=max_input_bytes)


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
    if kind in NATIVE_BINARY_EXTRACTORS:
        return _with_damage(path, NATIVE_BINARY_EXTRACTORS[kind](path))
    if kind == "pdf":
        return extract_pdf_document_text(path)
    if kind in OFFICE_OPEN_XML_EXTS or kind in HANCOM_OOXML_KINDS or kind in OPEN_DOCUMENT_EXTS:
        with collection_index.open_content(path) as handle:
            head = handle.read(8)
        if head == OLE_SIGNATURE:
            if kind in HANCOM_OOXML_KINDS:
                legacy = extract_xls_text if kind == "cell" else extract_ppt_text
                return _with_damage(path, legacy(path))
            if not _names_encryption(path):
                return DocumentText("", status="unsupported", method="ooxml", reason="확장자와 내용이 다른 파일")
            return finalize_document_text("", method="ooxml", encrypted=True, empty_reason="암호화된 Office 문서(OLE EncryptionInfo 컨테이너)")
        if head and not any(head):
            return DocumentText("", status="error", method="ooxml", reason=DAMAGED_START_NOTE)
        if not head.startswith(b"PK"):
            return DocumentText("", status="unsupported", method="ooxml", reason="ZIP/OLE 헤더 없음")
        effective = HANCOM_OOXML_KINDS.get(kind, kind)
        warnings: list[str] = []
        if effective in OFFICE_OPEN_XML_EXTS:
            text, _ = _extract_office_open_xml_text(path, effective, preserve_cells=True, warnings=warnings)
        else:
            text = extract_text(path, effective, max_input_bytes=max_input_bytes)
        result = finalize_document_text(text, method=f"{effective}-xml", warnings=warnings)
        return replace(result, reason=" · ".join(warnings)) if warnings else result
    text = extract_text(path, kind, max_input_bytes=max_input_bytes)
    return finalize_document_text(text, method=f"{kind}-text")


def _names_encryption(path: Path) -> bool:
    """Whether the compound file is an Office document with a password; a damaged one is taken for one, which is the usual case."""
    try:
        streams = open_ole(path).list_streams()
    except OleError:
        return True
    return not streams or any("encrypt" in name.lower() or "dataspaces" in name.lower() for name in streams)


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
        return _extract_file_bytes(path, name, suffix, data, max_input_bytes=limit, depth=depth + 1)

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
        texts.append(email_message_to_text(message))
        if kind == "eml":
            title = " ".join(str(message.get("Subject") or "").split())
        for part in iter_attachment_parts(message, message.walk()):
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

    Text parts and enclosed messages give no text here: the caller's message walk already reads them.
    """
    content_type = part.get_content_type()
    suffix = Path(name).suffix.lower() or (mimetypes.guess_extension(content_type) or "")
    kind = suffix.lstrip(".")
    if part.is_multipart():
        return DocumentText(""), "eml", 0, []
    data, _ended_early = part_bytes(part)
    if content_type in {"text/plain", "text/html"}:
        return DocumentText(""), kind or "txt", len(data), []
    return _extract_file_bytes(mail, name, suffix, data, max_input_bytes=max_input_bytes, depth=depth)


def _extract_file_bytes(
    mail: Path, name: str, suffix: str, data: bytes, *, max_input_bytes: int, depth: int
) -> tuple[DocumentText, str, int, list[dict[str, object]]]:
    """:func:`_extract_attachment` for bytes: an attached file or a member of an attached ZIP."""
    kind = suffix.lstrip(".")
    if not data:
        return DocumentText("", status="empty", reason="첨부 내용이 비어 있음"), kind, 0, []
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
    preserve_cells: bool = False,
) -> str:
    """Plain text of a document; checksum-valid BitLocker recovery passwords are masked
    whatever the file name (:func:`~rapidtriage.artifacts.windows.antiforensics.redact_recovery_key_text`).

    Set ``preserve_cells`` for phrase searches so repeated values keep their place within each row."""
    return extract_redacted_text(
        path,
        kind,
        max_input_bytes=max_input_bytes,
        max_archive_member_bytes=max_archive_member_bytes,
        max_archive_total_bytes=max_archive_total_bytes,
        max_archive_member_count=max_archive_member_count,
        max_pdf_stream_decompressed_bytes=max_pdf_stream_decompressed_bytes,
        preserve_cells=preserve_cells,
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
    preserve_cells: bool = False,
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
        preserve_cells=preserve_cells,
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
    preserve_cells: bool,
    include_layout: bool,
) -> tuple[str, bool]:
    """``(text, masked)``: ``masked`` when the extractor returned text it already redacted."""
    kind = SAME_FORMAT_KINDS.get(kind, kind)
    if split_item_path(path) is not None:
        return _extract_mailbox_item(path, max_input_bytes).text, False
    path = _document_source(path, max_input_bytes)
    if kind in OUTLOOK_FILE_KINDS:
        return _extract_msg_text(path, max_input_bytes=max_input_bytes).text, False
    if max_input_bytes > 0 and path.stat().st_size > max_input_bytes:
        raise TextExtractionTooLarge(f"{kind} file exceeds text extraction size limit")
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
        return _strip_markup(decode_text_bytes(read_document_bytes(path))), False
    if kind in OFFICE_OPEN_XML_EXTS:
        return _extract_office_open_xml_text(
            path,
            kind,
            max_member_bytes=max_archive_member_bytes,
            max_total_bytes=max_archive_total_bytes,
            max_member_count=max_archive_member_count,
            include_layout=include_layout,
            preserve_cells=preserve_cells,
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
        return _extract_rtf_text(path, include_layout=include_layout), False
    return "", False
