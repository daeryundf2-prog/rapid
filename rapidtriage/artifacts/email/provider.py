"""Collector of mail files below an evidence root."""

from __future__ import annotations

import os
from collections import Counter
from collections.abc import Callable, Iterable
from functools import lru_cache
from pathlib import Path

from ...core.collector_errors import is_recycle_record
from ...core.models import ArtifactRecord
from ...core.no_content import is_companion_file, is_empty_file
from .._coverage import (
    cut_source_rows,
    empty_source_record,
    incomplete_mail_note,
    isolated_rows,
)
from .._shared import hashed_source_or_refusal
from .._walk import iter_evidence_paths
from ..cloud.constants import (
    CLOUD_CSV_SUFFIXES,
    CLOUD_DIRECTORY_SIGNATURE_NAMES,
    CLOUD_JSON_SUFFIXES,
)
from ..cloud.scope import (
    CloudExportScope,
    cloud_path_excluded,
    cloud_scope_for_path,
    detect_cloud_export_roots,
)
from ..email_clients import (
    THUNDERBIRD,
    WINDOWS_LIVE_MAIL,
    WINDOWS_MAIL,
    client_consumed_eml_paths,
    client_mail_path_filter,
    is_extensionless_mbox,
)
from ..email_pst import collect_ics_file, damage_text, real_damage
from .archives import collect_zip_mail
from .constants import CONTAINER_SCAN_LIMIT, EMAIL_SUFFIXES, PROVIDER_NAME
from .sources import (
    collect_email_path,
    collect_mail_container,
    collect_maildir_message,
    collect_mbox,
    collect_outlook_rows,
    is_maildir_message,
    plausible_mbox_name,
)

_ONE_FILE_SUFFIXES = (EMAIL_SUFFIXES | {".pst", ".ost", ".ics"}) - {".mbox"}


class EmailArtifactsProvider:
    collector_kind = "email"
    name = PROVIDER_NAME
    description = "Email EML/MBOX parsing (also inside ZIP files) and Outlook items from PST, OST and MSG files: messages, attachments, calendar and contacts"
    target_platform = "any"

    def __init__(self) -> None:
        self.collection_notes: list[str] = []

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        # R5 L1: files under a desktop mail client root are read (and attributed) by the email-clients
        # provider; skipping them here keeps one row per message. Only the files that provider actually
        # reads are skipped (its per-root message cap / bounded walk leave the rest to this provider).
        client_owner = client_mail_path_filter(root)
        in_cloud_export = _cloud_export_filter(root)
        consumed: set[str] | None = None
        undecoded: list[str] = []
        damaged: list[str] = []
        undecoded_msg: list[str] = []
        damaged_msg: list[str] = []
        incomplete: Counter[str] = Counter()
        for path in sorted(iter_evidence_paths(root, "*"), key=lambda item: str(item).lower()):
            if is_recycle_record(path):
                continue
            if path.suffix.lower() == ".eml" and client_owner(path) in (WINDOWS_MAIL, WINDOWS_LIVE_MAIL):
                if consumed is None:
                    consumed = client_consumed_eml_paths(root)
                if os.path.normcase(os.path.normpath(str(path))) in consumed:
                    continue
            for record in isolated_rows(
                self.name, path, lambda path=path: self._file_rows(root, path, client_owner, in_cloud_export), subject_ko="메일 파일을"
            ):
                lost = ""
                if record.details.get("message_incomplete") and record.artifact_type == "email-message":
                    incomplete[record.path] += 1
                elif record.artifact_type == "collection-error" and record.details.get("names_incomplete_mail"):
                    # WHY: provenance: the row that names a cut mailbox stands for its last message.
                    incomplete[record.path] -= 1
                if record.artifact_type == "email-container-inventory":
                    if record.details["status"] != "normalized":
                        if is_empty_file(path):
                            yield record
                            continue
                        undecoded.append(f"{path.name}: {record.details['reason']}")
                        # WHY: provenance: a mailbox inside a ZIP is only listed, so that it was not opened is no sign of damage.
                        if path.stat().st_size and not record.details.get("archive_entry_name"):
                            lost = "메일함으로 열리지 않아 메일이 결과에 없습니다"
                    elif record.details.get("damage_counts"):
                        damaged.append(f"{path.name}: {damage_text(record.details['damage_counts'])}")
                        lost = damage_text(real_damage(record.details["damage_counts"]))
                        lost = lost and f"잘렸거나 손상되어 메일이나 첨부가 결과에 없거나 일부만 있습니다({lost})"
                elif record.details.get("native_read_error"):
                    undecoded_msg.append(f"{path.name}: {record.details['native_read_error']}")
                elif record.details.get("recovery_method") == "native-msg-reader" and record.details.get("damage_counts"):
                    damaged_msg.append(f"{Path(record.path).name}: {damage_text(record.details['damage_counts'])}")
                    lost = damage_text(real_damage(record.details["damage_counts"]))
                    lost = lost and f"잘렸거나 손상되어 메일이나 첨부가 결과에 없거나 일부만 있습니다({lost})"
                yield record
                if lost:
                    yield from cut_source_rows(self.name, path, f"{Path(record.path).name} 파일이 {lost}.")
        self.collection_notes = [
            *_container_notes(undecoded, damaged, undecoded_msg, damaged_msg),
            *(incomplete_mail_note(Path(path), count) for path, count in incomplete.items() if count > 0),
        ]

    def _file_rows(
        self, root: Path, path: Path, client_owner: Callable[[Path], str], in_cloud_export: Callable[[Path], bool]
    ) -> Iterable[ArtifactRecord]:
        if is_companion_file(path):
            return
        if path.suffix.lower() in _ONE_FILE_SUFFIXES and is_empty_file(path):
            yield empty_source_record(self.name, path)
        elif path.is_file() and path.suffix.lower() in {".pst", ".ost"}:
            # WHY: The container digest and its string-inventory prefix come from one read of the PST bytes.
            source = hashed_source_or_refusal(self.name, path, retain=CONTAINER_SCAN_LIMIT)
            if isinstance(source, ArtifactRecord):
                yield source
                return
            read = False
            for record in collect_outlook_rows(path, source_hashes=source.hashes):
                read = read or record.details.get("status") == "normalized"
                yield record
            if not read:
                yield collect_mail_container(path, source_hashes=source.hashes, blob=source.read())
        elif path.suffix.lower() == ".mbox" and client_owner(path) == THUNDERBIRD and path.is_file() and is_extensionless_mbox(path):
            # WHY: Thunderbird keeps a folder named "x.mbox" under that name; the email-clients provider collects it as evidence.
            return
        elif path.is_file() and path.suffix.lower() in EMAIL_SUFFIXES:
            yield from collect_email_path(path)
        elif path.is_file() and path.suffix.lower() == ".zip":
            yield from collect_zip_mail(path, in_cloud_export=in_cloud_export)
        elif path.is_file() and path.suffix.lower() == ".ics":
            yield from collect_ics_file(path)
        elif path.is_file() and is_maildir_message(path):
            yield from collect_maildir_message(path)
        elif (
            not path.suffix
            and plausible_mbox_name(path, root)
            and path.with_name(path.name + ".msf").is_file()
            and path.is_file()
            and is_extensionless_mbox(path)
        ):
            # Thunderbird folder (extensionless mbox + .msf summary) outside a client profile.
            if client_owner(path) == THUNDERBIRD:
                return
            yield from collect_mbox(path)


def _cloud_export_filter(root: Path) -> Callable[[Path], bool]:
    """Whether a file lies in a cloud export folder; the folders are searched when the first file is asked about."""

    @lru_cache(maxsize=1)
    def scopes() -> list[CloudExportScope]:
        wanted = CLOUD_JSON_SUFFIXES | CLOUD_CSV_SUFFIXES
        files = [
            path
            for path in iter_evidence_paths(root, "*")
            if (path.suffix.lower() in wanted or path.name.lower() in CLOUD_DIRECTORY_SIGNATURE_NAMES)
            and not cloud_path_excluded(root, path)
        ]
        return detect_cloud_export_roots(root, files)

    return lambda path: not cloud_path_excluded(root, path) and cloud_scope_for_path(path, scopes()) is not None


def _container_notes(undecoded: list[str], damaged: list[str], undecoded_msg: list[str], damaged_msg: list[str]) -> list[str]:
    """Say in the run summary which Outlook files were not read, or were read with damaged parts."""
    notes = []
    for found, text in (
        (undecoded, "PST/OST {:,}개의 메일을 읽지 못해 목록 행만 남겼습니다"),
        (damaged, "PST/OST {:,}개에 손상된 부분이 있어 일부 메일이 빠졌을 수 있습니다"),
        (undecoded_msg, "MSG 파일 {:,}개의 메일을 읽지 못해 찾은 문자열만 남겼습니다"),
        (damaged_msg, "MSG 파일 {:,}개에 손상된 부분이 있어 본문이나 첨부가 일부 빠졌을 수 있습니다"),
    ):
        if found:
            more = f" 외 {len(found) - 5}개" if len(found) > 5 else ""
            notes.append(f"{text.format(len(found))}: {'; '.join(found[:5])}{more}")
    return notes
