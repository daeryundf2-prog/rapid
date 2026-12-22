"""Cloud sync client artifact provider."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from ...core.models import ArtifactRecord
from .collector import CloudSyncCollector
from .constants import PARSER


class CloudSyncClientsProvider:
    collector_kind = "cloud-sync"
    name = PARSER
    description = "Desktop cloud sync clients (OneDrive, Dropbox, Google Drive, Naver MYBOX, iCloud): accounts, synced items, upload/delete events"
    target_platform = "windows"

    def __init__(self) -> None:
        self.collection_notes: list[str] = []

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        collector = CloudSyncCollector(root)
        records = list(collector.run())
        self.collection_notes = collector.notes()
        return records
