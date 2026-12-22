"""Collector of mail files below an evidence root."""

from __future__ import annotations

import os
from collections.abc import Iterable
from pathlib import Path

from ...core.models import ArtifactRecord
from .._shared import hashed_source_or_refusal
from .._walk import iter_evidence_paths
from ..email_clients import (
    THUNDERBIRD,
    WINDOWS_LIVE_MAIL,
    WINDOWS_MAIL,
    client_consumed_eml_paths,
    client_mail_path_filter,
    is_extensionless_mbox,
)
from .constants import CONTAINER_SCAN_LIMIT, EMAIL_SUFFIXES, PROVIDER_NAME
from .sources import (
    collect_calendar_file,
    collect_email_path,
    collect_extensionless_mbox,
    collect_mail_container,
    collect_maildir_message,
    collect_outlook_rows,
    is_maildir_message,
    plausible_mbox_name,
)


class EmailArtifactsProvider:
    collector_kind = "email"
    name = PROVIDER_NAME
    description = "Email EML/MBOX parsing and PST/OST/MSG bounded mailbox inventory"
    target_platform = "any"

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        # R5 L1: files under a desktop mail client root are read (and attributed) by the email-clients
        # provider; skipping them here keeps one row per message. Only the files that provider actually
        # reads are skipped (its per-root message cap / bounded walk leave the rest to this provider).
        client_owner = client_mail_path_filter(root)
        consumed: set[str] | None = None
        for path in sorted(iter_evidence_paths(root, "*"), key=lambda item: str(item).lower()):
            if path.suffix.lower() == ".eml" and client_owner(path) in (WINDOWS_MAIL, WINDOWS_LIVE_MAIL):
                if consumed is None:
                    consumed = client_consumed_eml_paths(root)
                if os.path.normcase(os.path.normpath(str(path))) in consumed:
                    continue
            if path.is_file() and path.suffix.lower() in {".pst", ".ost"}:
                # WHY: The container digest and its string-inventory prefix come from one read of the PST bytes.
                source = hashed_source_or_refusal(self.name, path, retain=CONTAINER_SCAN_LIMIT)
                if isinstance(source, ArtifactRecord):
                    yield source
                    continue
                yield collect_mail_container(path, source_hashes=source.hashes, blob=source.read())
                yield from collect_outlook_rows(path, source_hashes=source.hashes)
            elif path.is_file() and path.suffix.lower() in EMAIL_SUFFIXES:
                yield from collect_email_path(path)
            elif path.is_file() and path.suffix.lower() == ".ics":
                yield from collect_calendar_file(path)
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
                    continue
                yield from collect_extensionless_mbox(path)
