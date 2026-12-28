"""Collector of document, archive, sticky-note and local-AI artifacts below an evidence root."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from ...core.models import ArtifactRecord
from .archive import collect_archive_inventory
from .constants import PROVIDER_NAME
from .desktop_ai import collect_desktop_ai_app_inventory
from .documents import collect_document_metadata_risk
from .local_llm import collect_local_llm_inventory
from .sticky_notes import collect_sticky_notes


class GenericDocumentArtifactProvider:
    collector_kind = "generic-documents"
    name = PROVIDER_NAME
    description = "Cross-platform document candidates discovered from the filesystem"
    target_platform = "any"

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        self.collection_notes: list[str] = []
        yield from collect_archive_inventory(root)
        yield from collect_document_metadata_risk(root)
        yield from collect_sticky_notes(root)
        yield from collect_local_llm_inventory(root, self.collection_notes)
        yield from collect_desktop_ai_app_inventory(root, self.collection_notes)
