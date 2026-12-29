"""Mails inside ZIP files, Outlook items and mailboxes included, read in memory and reported under ``archive.zip::member``."""

from __future__ import annotations

import hashlib
import zipfile
from collections.abc import Callable, Iterator
from pathlib import Path

from ...core import collection_index
from ...core.archive_entry import (
    ArchiveEntryError,
    entry_kind,
    open_zip_archive,
    refusal_reason,
)
from ...core.doc_text.inflate import ZIP_MEMBER_ERRORS
from ...core.memory_file import MemoryFile
from ...core.models import ArtifactRecord
from ...core.no_content import is_companion_entry, is_empty_file
from ...core.pst.mailbox import MAILBOX_SUFFIXES
from ...core.pst.msg import MSG_SUFFIXES
from ...core.zip_members import ARCHIVED_SOURCE_SEPARATOR
from ...core.zip_names import zip_entry_name
from .._coverage import empty_source_record, failed_source_record
from .._mbox import mbox_body_ends
from ..email_pst import collect_outlook_container, msg_records
from .constants import PROVIDER_NAME
from .sources import emlx_message_rows, file_message_rows, mbox_rows

ZIP_MAIL_SUFFIXES = {".eml", ".emlx", ".mbox"} | MSG_SUFFIXES | MAILBOX_SUFFIXES
_READ_CHUNK = 1024 * 1024


def collect_zip_mail(path: Path, *, in_cloud_export: Callable[[Path], bool] = lambda _path: False) -> Iterator[ArtifactRecord]:
    """The rows of every EML, EMLX, mbox, .msg, PST and OST member; what stays unread gets a row that says why.

    ``in_cloud_export`` tells whether the ZIP lies in a cloud export folder: the cloud provider reads its mailboxes.
    """
    if is_empty_file(path):
        return
    try:
        with open_zip_archive(path) as archive:
            yield from _archive_rows(path, archive, in_cloud_export)
    except ArchiveEntryError as exc:
        yield _unread_row(
            path,
            f"{path.name}을(를) ZIP으로 열지 못해 안에 메일이 있는지 확인하지 못했습니다({exc}). "
            "원본이 손상됐거나 분할 압축인지 확인하고 다시 확보하세요.",
            error_type=type(exc.__cause__ or exc).__name__,
        )


def _unread_row(path: Path, reason_ko: str, **details: object) -> ArtifactRecord:
    """Mail the ZIP keeps unread. The stage still completes: collecting it again reads the same bytes."""
    return failed_source_record(PROVIDER_NAME, path, reason_ko, collection_status="source-unreadable", **details)


def _archive_rows(path: Path, archive: zipfile.ZipFile, in_cloud_export: Callable[[Path], bool]) -> Iterator[ArtifactRecord]:
    members: list[tuple[zipfile.ZipInfo, str, str]] = []
    encrypted = nested = 0
    for info in archive.infolist():
        name = zip_entry_name(info)[0]
        suffix = Path(name).suffix.lower()
        if info.is_dir() or is_companion_entry(archive, info, name):
            continue
        if not info.file_size:
            if suffix in ZIP_MAIL_SUFFIXES:
                yield empty_source_record(PROVIDER_NAME, Path(f"{path.resolve()}{ARCHIVED_SOURCE_SEPARATOR}{name}"))
            continue
        if suffix not in ZIP_MAIL_SUFFIXES:
            nested += entry_kind(name, is_directory=False) == "archive"
        elif info.flag_bits & 0x1:
            encrypted += 1
        else:
            members.append((info, name, suffix))
    if any(suffix == ".mbox" for _, _, suffix in members) and (
        _read_by_cloud_provider(path, archive) or in_cloud_export(path)
    ):
        members = [member for member in members if member[2] != ".mbox"]
    if members:
        archive_sha256 = _sha256(path)
        for info, name, suffix in members:
            yield from _member_rows(path, archive, info, name, suffix, archive_sha256)
    if encrypted:
        yield _unread_row(
            path,
            f"{path.name} 안의 메일 {encrypted:,}개가 암호로 잠겨 있어 읽지 못했습니다. "
            "암호를 받아 압축을 푼 폴더를 다시 분석하세요.",
            encrypted_entry_count=encrypted,
        )
    if nested:
        yield _unread_row(
            path,
            f"{path.name} 안의 압축 파일 {nested:,}개는 열지 않아 그 안의 메일을 확인하지 못했습니다. "
            "압축을 푼 폴더를 다시 분석하세요.",
            nested_archive_count=nested,
        )


def _read_by_cloud_provider(path: Path, archive: zipfile.ZipFile) -> bool:
    """Whether ``path`` is a Takeout or Purview export, whose mailboxes the cloud provider reads."""
    from ..cloud.scope import cloud_archive_signature

    names = [info.filename for info in archive.infolist() if not info.is_dir()]
    return cloud_archive_signature(path, archive, names) is not None


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with collection_index.open_content(path) as handle:
        while chunk := handle.read(_READ_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def _member_rows(
    path: Path, archive: zipfile.ZipFile, info: zipfile.ZipInfo, name: str, suffix: str, archive_sha256: str
) -> Iterator[ArtifactRecord]:
    location = f"{path.resolve()}{ARCHIVED_SOURCE_SEPARATOR}{name}"
    member = {
        "archive_path": str(path.resolve()),
        "archive_sha256": archive_sha256,
        "archive_entry_name": name,
        "archive_entry_crc32": f"{info.CRC:08x}",
        "archive_entry_size": info.file_size,
    }
    reason = refusal_reason(info)
    try:
        if reason is None and suffix == ".mbox":
            digest = hashlib.sha256()
            with archive.open(info) as handle:
                ends = mbox_body_ends(handle, digest.update)
            with archive.open(info) as handle:
                yield from mbox_rows(
                    MemoryFile.holding(location, b""), {"sha256": digest.hexdigest()}, handle, extra_details=member, ends=ends
                )
            return
        if reason is None:
            data = archive.read(info)
            held = MemoryFile.holding(location, data)
            hashes = {"sha256": hashlib.sha256(data).hexdigest()}
            if suffix in MAILBOX_SUFFIXES:
                for record in collect_outlook_container(held, environ={}, source_hashes=hashes):
                    record.details.update(member)
                    yield record
            elif suffix in MSG_SUFFIXES:
                yield from msg_records(held, hashes["sha256"], data, extra_details=member)
            elif suffix == ".emlx":
                yield from emlx_message_rows(held, hashes, data, extra_details=member)
            else:
                yield from file_message_rows(held, hashes, data, source_format="eml", extra_details=member)
            return
    except ZIP_MEMBER_ERRORS as exc:
        reason = f"{type(exc).__name__}: {exc}"
    yield _unread_row(
        path,
        f"{path.name} 안의 메일 하나를 읽지 못했습니다({reason}). 원본 ZIP이 손상됐는지 확인하고 이 항목만 따로 풀어 다시 분석하세요.",
        archive_entry_name=name,
        archive_entry_size=info.file_size,
    )
