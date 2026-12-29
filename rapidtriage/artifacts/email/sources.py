"""Readers of EML, EMLX, Maildir, mbox and Outlook container files."""

from __future__ import annotations

import hashlib
import plistlib
import re
from array import array
from collections.abc import Iterable, Mapping
from datetime import datetime
from pathlib import Path
from typing import Any, BinaryIO
from xml.parsers.expat import ExpatError

from ...core.collection_index import ChangedDuringCollectionError
from ...core.evidence_json import decimal_number
from ...core.mail_decoding import headers_end, is_text, parse_mail
from ...core.models import ArtifactRecord
from ...core.pst.errors import OtherMsgError, PstError
from ...core.pst.msg import MSG_SUFFIXES
from .._coverage import (
    DAMAGED,
    cut_source_rows,
    failed_source_record,
    truncated_source_record,
)
from .._mbox import MESSAGE_PARSE_ERRORS, MboxReader
from .._shared import (
    SNAPSHOT_MEMORY_LIMIT,
    hashed_source_or_refusal,
    plist_date_text,
    read_prefix,
)
from ..email_pst import collect_outlook_container, msg_records
from .constants import (
    CACHE_LIKE_DIRS,
    CONTAINER_SCAN_LIMIT,
    EMAIL_ATTACHMENT_PREVIEW_BYTES,
    EMAIL_RE,
    EMAIL_REQUIRED_TOOLS_BY_FORMAT,
    EMLX_METADATA_ITEM_LIMIT,
    EMLX_METADATA_TOTAL_ITEM_LIMIT,
    EMLX_TRAILER_PARSE_LIMIT,
    HEX_ENTRY_NAME,
    MAILDIR_HEADER_PROBE_BYTES,
    MAILDIR_REQUIRED_HEADERS,
    MAX_CONTAINER_CANDIDATES,
    MAX_MBOX_MESSAGES,
    PROVIDER_NAME,
    SUBJECT_RE,
)
from .message_parts import INCOMPLETE_MESSAGE
from .records import build_mailbox_record, build_message_record
from .values import bounded_strings, decode_bytes


def plausible_mbox_name(path: Path, root: Path | None = None) -> bool:
    """Cheap pre-check before the ``<name>.msf`` stat: browser cache entries (hex names) and cache /
    temp / WinSxS folders (below the evidence ``root``) hold many extensionless files and never
    Thunderbird folders."""
    if HEX_ENTRY_NAME.match(path.name):
        return False
    parts = path.parts[:-1]
    if root is not None:
        try:
            parts = path.relative_to(root).parts[:-1]
        except ValueError:
            pass
    return not any(part.lower() in CACHE_LIKE_DIRS for part in parts)


def collect_outlook_rows(path: Path, *, source_hashes: Mapping[str, str] | None = None) -> Iterable[ArtifactRecord]:
    """PST/OST rows with the ``email-container-inventory`` row last; a failure keeps the rows read before it."""
    read = 0
    try:
        for record in collect_outlook_container(path, source_hashes=source_hashes):
            yield record
            read += 1
    except ChangedDuringCollectionError:
        raise
    except (OSError, ValueError, UnicodeError, LookupError) as exc:
        yield failed_source_record(
            PROVIDER_NAME,
            path,
            f"{path.name}을(를) 읽다가 멈춰 메일·일정 행 {read:,}개까지만 만들었습니다({type(exc).__name__}: {exc}). "
            "Outlook이나 전용 도구로 메일을 내보낸 뒤 그 폴더를 다시 분석하세요.",
            error_type=type(exc).__name__,
            rows_read=read,
        )


def collect_email_path(path: Path) -> Iterable[ArtifactRecord]:
    suffix = path.suffix.lower()
    if suffix == ".eml":
        yield from collect_eml(path)
    elif suffix == ".emlx":
        yield from collect_emlx(path)
    elif suffix == ".mbox":
        yield from collect_mbox(path)
    elif suffix in MSG_SUFFIXES:
        yield from collect_msg(path)
    else:
        yield collect_mail_container(path)


def message_rows(
    path: Path, source_hashes: dict[str, str], source_index: int, raw: bytes, **fields: Any
) -> Iterable[ArtifactRecord]:
    """The row of one message, or the row that says why it could not be parsed: the next message still follows."""
    try:
        message, start = parse_mail(raw)
        if not message.keys() and fields.get("source_format") != "mbox" and not is_text(raw):
            # WHY: the parser takes any bytes as the body of a mail without headers; damaged bytes are no mail of the evidence.
            yield failed_source_record(
                PROVIDER_NAME,
                path,
                f"{path.name}에 메일 머리글(보낸 사람·제목·날짜 등)이 하나도 없고 글자도 아니어서 메일로 읽지 못했습니다. 파일이 손상됐을 수 있습니다.",
                collection_status=DAMAGED,
                source_index=source_index,
                source_hashes=source_hashes,
            )
            return
        if start:
            raw, fields["raw_offset"] = raw[start:], fields.get("raw_offset", 0) + start
        record = build_message_record(path, source_hashes, source_index, message, raw=raw, **fields)
    except MESSAGE_PARSE_ERRORS as exc:
        record = failed_source_record(
            PROVIDER_NAME,
            path,
            f"{path.name}의 {source_index + 1:,}번째 메일을 해석하지 못해 건너뛰었습니다({type(exc).__name__}). "
            "메일 프로그램에서 원본을 열어 확인하세요.",
            error_type=type(exc).__name__,
            source_index=source_index,
            source_offset=fields.get("raw_offset", 0),
            source_hashes=source_hashes,
        )
    yield record


def file_message_rows(path: Path, source_hashes: dict[str, str], raw: bytes, **fields: Any) -> Iterable[ArtifactRecord]:
    """:func:`message_rows` of a file that holds one message: one that stops early means that the file does."""
    for record in message_rows(path, source_hashes, 0, raw, **fields):
        yield record
        yield from _cut_mail_rows(path, record)


def _cut_mail_rows(path: Path, last: ArtifactRecord | None, *, whole_headers: bool = True) -> Iterable[ArtifactRecord]:
    if last is not None and (last.details.get("message_incomplete") or not whole_headers):
        yield from cut_source_rows(
            PROVIDER_NAME,
            path,
            f"{path.name}의 마지막 메일이 중간에서 끝납니다. 파일이 잘린 것으로 보이며, 그 뒤에 있던 본문, 첨부, 메일은 결과에 없습니다. "
            "마지막 메일의 첨부 크기와 해시는 남아 있는 부분의 값입니다.",
            source_index=last.details.get("source_index"),
            names_incomplete_mail=bool(last.details.get("message_incomplete")),
        )


def collect_eml(path: Path) -> Iterable[ArtifactRecord]:
    source = hashed_source_or_refusal(PROVIDER_NAME, path)
    if isinstance(source, ArtifactRecord):
        yield source
        return
    yield from file_message_rows(path, source.hashes, source.read(), source_format="eml")


def collect_emlx(path: Path) -> Iterable[ArtifactRecord]:
    source = hashed_source_or_refusal(PROVIDER_NAME, path)
    if isinstance(source, ArtifactRecord):
        yield source
        return
    yield from emlx_message_rows(path, source.hashes, source.read())


def emlx_message_rows(
    path: Path, source_hashes: dict[str, str], blob: bytes, *, extra_details: Mapping[str, object] | None = None
) -> Iterable[ArtifactRecord]:
    data, container = split_emlx(blob)
    cut = {} if container.get("declared_length_within_file", True) else INCOMPLETE_MESSAGE
    yield from file_message_rows(
        path,
        source_hashes,
        data,
        source_format="emlx",
        raw_offset=int(container["message_offset"]),
        extra_details={"emlx_container": container, **cut, **(extra_details or {})},
    )


def collect_maildir_message(path: Path) -> Iterable[ArtifactRecord]:
    source = hashed_source_or_refusal(PROVIDER_NAME, path)
    if isinstance(source, ArtifactRecord):
        yield source
        return
    yield from file_message_rows(path, source.hashes, source.read(), source_format="maildir")


def collect_mbox(path: Path) -> Iterable[ArtifactRecord]:
    source = hashed_source_or_refusal(PROVIDER_NAME, path, memory_limit=SNAPSHOT_MEMORY_LIMIT)
    if isinstance(source, ArtifactRecord):
        yield source
        return
    with source, source.open() as handle:
        yield from mbox_rows(path.resolve(), source.hashes, handle)


def collect_msg(path: Path) -> Iterable[ArtifactRecord]:
    """The item of a .msg or .oft file with its attachments; the string inventory, with the reason, when it cannot be read."""
    source = hashed_source_or_refusal(PROVIDER_NAME, path, memory_limit=SNAPSHOT_MEMORY_LIMIT)
    if isinstance(source, ArtifactRecord):
        yield source
        return
    with source, source.open() as handle:
        try:
            records = msg_records(path.resolve(), source.hashes["sha256"], handle)
        except PstError as exc:
            handle.seek(0)
            record = collect_mail_container(path, source_hashes=source.hashes, blob=handle.read(CONTAINER_SCAN_LIMIT))
            if not isinstance(exc, OtherMsgError):
                record.details["native_read_error"] = str(exc)
            records = [record]
    yield from records


def mbox_rows(
    path: Path, source_hashes: dict[str, str], handle: BinaryIO, *, extra_details: Mapping[str, object] | None = None, ends: array | None = None
) -> Iterable[ArtifactRecord]:
    """The rows of every message of an mbox stream, then the row of the mailbox itself."""
    extra_details = dict(extra_details or {})
    reader = MboxReader(handle, message_limit=MAX_MBOX_MESSAGES, ends=ends)
    last: ArtifactRecord | None = None
    whole_headers = True
    for index, message in enumerate(reader):
        cut = {"message_bytes_truncated": True, "message_size": message.size} if message.truncated else {}
        for record in message_rows(
            path,
            source_hashes,
            index,
            message.raw,
            source_format="mbox",
            raw_offset=message.offset,
            extra_details={**extra_details, **cut},
        ):
            last = None if message.truncated else record
            whole_headers = headers_end(message.raw)
            yield record
    yield build_mailbox_record(
        path,
        source_hashes,
        source_format="mbox",
        message_count=reader.read,
        validation_checks={
            "parsed_message_count": reader.read,
            "message_limit": MAX_MBOX_MESSAGES,
            "container_decoder": "python-email-bounded-mbox",
            "commercial_parser_validated": False,
        },
        extra_details={"message_total": reader.total, **extra_details},
    )
    if reader.total == reader.read:
        yield from _cut_mail_rows(path, last, whole_headers=whole_headers)
    else:
        yield truncated_source_record(
            PROVIDER_NAME,
            path,
            f"{path.name}의 메일 {reader.total:,}통 중 상한인 {reader.read:,}통까지만 읽었습니다. "
            "mbox를 나누어 다시 분석하세요.",
            rows_read=reader.read,
            rows_total=reader.total,
        )


def collect_mail_container(
    path: Path, *, source_hashes: Mapping[str, str] | None = None, blob: bytes | None = None
) -> ArtifactRecord:
    """``blob`` is the container prefix read together with ``source_hashes``; without them the read
    happens here and an unreadable or changed file yields its refusal row instead."""
    if source_hashes is None or blob is None:
        source = hashed_source_or_refusal(PROVIDER_NAME, path, retain=CONTAINER_SCAN_LIMIT)
        if isinstance(source, ArtifactRecord):
            return source
        blob, source_hashes = source.read(), source.hashes
    source_hashes = dict(source_hashes)
    emails = sorted({item.decode("ascii", errors="ignore") for item in EMAIL_RE.findall(blob)})[:MAX_CONTAINER_CANDIDATES]
    subjects = sorted({decode_bytes(item) for item in SUBJECT_RE.findall(blob) if decode_bytes(item)})[:MAX_CONTAINER_CANDIDATES]
    strings = bounded_strings(blob)[:MAX_CONTAINER_CANDIDATES]
    suffix = path.suffix.lower()
    source_format = "msg" if suffix in MSG_SUFFIXES else suffix.lstrip(".")
    mapi_profile = mapi_container_review_profile(
        source_format=source_format,
        scan_bytes=len(blob),
        emails=emails,
        subjects=subjects,
        strings=strings,
    )
    return build_mailbox_record(
        path,
        source_hashes,
        source_format=source_format,
        # WHY: evidence: the messages of a PST, OST or MSG container are not decoded here; 0 would call it empty.
        message_count=None,
        validation_checks={
            "bounded_scan_bytes": min(len(blob), CONTAINER_SCAN_LIMIT),
            "email_candidate_count": len(emails),
            "subject_candidate_count": len(subjects),
            "bounded_candidate_inventory_present": bool(emails or subjects or strings),
            "mapi_container_review_profile_emitted": bool(mapi_profile),
            "native_mailbox_decoding_available": False,
            "commercial_parser_validated": False,
        },
        extra_details={
            "email_candidates": emails,
            "subject_candidates": subjects,
            "string_candidates": strings,
            **({"mapi_container_review_profile": mapi_profile} if mapi_profile else {}),
            "risk_flags": ["mailbox-container-candidate"] + (["email-address-candidates"] if emails else []),
        },
    )


def split_emlx(data: bytes) -> tuple[bytes, dict[str, object]]:
    """Apple Mail ``.emlx``: a decimal byte-count line, exactly that many bytes of RFC 5322 message, then an
    XML property list of Mail metadata (flags, dates, ids). Returns (message bytes, container profile); the
    trailer never reaches the parsed message, so it cannot change the body or body hash."""
    first_line, separator, rest = data.partition(b"\n")
    length_text = first_line.strip()
    if not (separator and length_text.isdigit()):
        return data, {
            "length_prefix_present": False,
            "message_offset": 0,
            "message_length": len(data),
            "message_sha256": hashlib.sha256(data).hexdigest(),
            "trailer_length": 0,
        }
    # WHY: file format: a length that is too long to convert is past the end of any evidence file; the message goes to it.
    declared = decimal_number(length_text.decode("ascii"))
    message_offset = len(first_line) + 1
    message = rest[:declared]
    trailer = rest[len(message) :]
    container: dict[str, object] = {
        "length_prefix_present": True,
        "declared_message_length": length_text.decode("ascii") if declared is None else declared,
        "declared_length_within_file": declared is not None and declared <= len(rest),
        "message_offset": message_offset,
        "message_length": len(message),
        "message_sha256": hashlib.sha256(message).hexdigest(),
        "trailer_offset": message_offset + len(message),
        "trailer_length": len(trailer),
        "trailer_sha256": hashlib.sha256(trailer).hexdigest() if trailer else "",
    }
    if trailer:
        container.update(emlx_trailer_metadata(trailer))
    return message, container


def emlx_trailer_metadata(trailer: bytes) -> dict[str, object]:
    """``trailer_format`` and, for a property list, its keys/values as JSON-safe data (bounded)."""
    if len(trailer) > EMLX_TRAILER_PARSE_LIMIT:
        return {"trailer_format": "not-parsed-size-limit"}
    try:
        metadata = json_safe_plist(plistlib.loads(trailer), [EMLX_METADATA_TOTAL_ITEM_LIMIT])
    except (ValueError, LookupError, AttributeError, RecursionError, ExpatError, OverflowError, TypeError):
        return {"trailer_format": "unparsed"}
    return {"trailer_format": "apple-property-list", "trailer_metadata": metadata}


def json_safe_plist(value: object, left: list[int]) -> object:
    """``value`` as JSON-safe data; raises ``ValueError`` once more than ``left[0]`` values were converted."""
    left[0] -= 1
    if left[0] < 0:
        raise ValueError("property list holds too many values")
    if isinstance(value, dict):
        return {str(key): json_safe_plist(item, left) for key, item in list(value.items())[:EMLX_METADATA_ITEM_LIMIT]}
    if isinstance(value, list):
        return [json_safe_plist(item, left) for item in value[:EMLX_METADATA_ITEM_LIMIT]]
    if isinstance(value, bytes):
        return {"bytes_hex": value[:EMAIL_ATTACHMENT_PREVIEW_BYTES].hex(), "length": len(value)}
    if isinstance(value, (str, int, float, bool)):
        return value
    return plist_date_text(value) if isinstance(value, datetime) else str(value)


def is_maildir_message(path: Path) -> bool:
    """Maildir 메시지 파일인가.

    부모 폴더 이름이 ``cur``/``new`` 라는 것만으로는 부족하다. 실제 사건 수집에서
    ``.cargo/registry/.../libc-0.2.191/src/new/mod.rs`` 가 메일 한 통으로 잡혔다 —
    제목·발신·수신·시각이 전부 빈 행이 나온다. 소스 트리에 ``new`` 나 ``cur`` 라는
    디렉터리는 흔하다.

    Maildir 메시지는 RFC 5322 이다: 머리글이 먼저 오고 빈 줄로 본문과 나뉜다. 앞부분을
    읽어 메일 머리글이 있는지 본다. 이벤트 로그 내보내기에 쓰는 것과 같은 방식이다.
    """
    if path.parent.name not in {"cur", "new"}:
        return False
    if not path.parent.parent.name:
        return False
    return has_rfc5322_headers(read_prefix(path, MAILDIR_HEADER_PROBE_BYTES))


def has_rfc5322_headers(blob: bytes) -> bool:
    """앞부분에 메일 머리글이 있는가.

    ``Received`` 는 전달 경로라 한 통에 여러 개 붙고, 나머지는 거의 모든 메일에 있다.
    ``From`` 하나만으로는 소스 코드의 ``from`` 과 섞이므로 **줄 처음에 오는 머리글**
    형태(``이름: 값``)로만 세고, 두 개 이상일 때 메일로 본다.
    """
    if not blob:
        return False
    head = blob.split(b"\r\n\r\n", 1)[0].split(b"\n\n", 1)[0]
    found = {
        name
        for name in MAILDIR_REQUIRED_HEADERS
        if re.search(rb"(?im)^" + re.escape(name) + rb"[ \t]*:", head)
    }
    return len(found) >= 2


def mapi_container_review_profile(
    *,
    source_format: str,
    scan_bytes: int,
    emails: list[str],
    subjects: list[str],
    strings: list[str],
) -> dict[str, object]:
    if source_format not in {"pst", "ost", "msg"}:
        return {}
    folder_candidates = [
        item
        for item in strings
        if any(token in item.lower() for token in ("inbox", "sent items", "deleted items", "drafts", "outbox", "archive"))
    ][:50]
    message_class_candidates = [
        item
        for item in strings
        if any(token in item.lower() for token in ("ipm.note", "ipm.appointment", "ipm.contact", "message class"))
    ][:50]
    attachment_candidates = [
        item
        for item in strings
        if any(token in item.lower() for token in (".pdf", ".doc", ".xls", ".ppt", ".zip", ".jpg", ".png", "attachment"))
    ][:50]
    deleted_candidates = [
        item
        for item in strings
        if any(token in item.lower() for token in ("deleted items", "recoverable items", "dumpster", "purges", "deletions"))
    ][:50]
    return {
        "profile_version": "mapi-container-review-v1",
        "source_format": source_format,
        "scan_window_bytes": int(scan_bytes),
        "scan_window_limit": CONTAINER_SCAN_LIMIT,
        "bounded_inventory_only": True,
        "email_candidate_count": len(emails),
        "subject_candidate_count": len(subjects),
        "string_candidate_count": len(strings),
        "folder_path_candidate_count": len(folder_candidates),
        "message_class_candidate_count": len(message_class_candidates),
        "attachment_name_candidate_count": len(attachment_candidates),
        "deleted_item_hint_count": len(deleted_candidates),
        "candidate_samples": {
            "folder_paths": folder_candidates[:10],
            "message_classes": message_class_candidates[:10],
            "attachments": attachment_candidates[:10],
            "deleted_item_hints": deleted_candidates[:10],
        },
        "native_object_decode_status": "not-implemented",
        "folder_hierarchy_status": "candidate-strings-only",
        "deleted_item_recovery_status": "not-performed",
        "attachment_extraction_status": "candidate-strings-only",
        "threading_status": "not-reconstructed",
        "recommended_external_validation_tools": EMAIL_REQUIRED_TOOLS_BY_FORMAT.get(source_format, []),
        "required_before_report": [
            "repair or re-acquire the PST/OST/MSG, or decode it with libpff/readpst/Outlook/Purview",
            "diff folder tree, message count, subjects, recipients, timestamps, flags, and attachments against RapidTriage candidates",
            "validate deleted/recoverable item handling and OST sync-state limitations with known-answer fixtures",
            "treat these candidate strings as triage hints only until native object decoding and trusted diff pass",
        ],
    }
