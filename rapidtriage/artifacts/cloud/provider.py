"""Cloud export artifact provider."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from ...core.models import ArtifactRecord
from .._walk import iter_evidence_paths
from ..windows.browser import collect_ai_service_export_artifacts
from .collection import collect_cloud_archive, collect_cloud_csv, collect_cloud_json
from .constants import (
    CLOUD_ARCHIVE_SUFFIXES,
    CLOUD_CSV_SUFFIXES,
    CLOUD_DIRECTORY_SIGNATURE_NAMES,
    CLOUD_JSON_SUFFIXES,
    CLOUD_NO_EXPORT_ROOT_NOTICE,
    PARSER_VERSION,
    PROVIDER_NAME,
)
from .scope import cloud_path_excluded, cloud_scope_for_path, detect_cloud_export_roots


class CloudExportProvider:
    collector_kind = "cloud-export"
    name = PROVIDER_NAME
    description = "Cloud account export normalization for Google Takeout-style activity/location and account JSON"
    target_platform = "cloud"

    def __init__(self) -> None:
        self.collection_notes: list[str] = []
        self.export_roots: list[dict[str, object]] = []

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        wanted_suffixes = CLOUD_JSON_SUFFIXES | CLOUD_CSV_SUFFIXES | CLOUD_ARCHIVE_SUFFIXES
        files = sorted(
            (
                path
                for path in iter_evidence_paths(root, "*")
                if (path.suffix.lower() in wanted_suffixes or path.name.lower() in CLOUD_DIRECTORY_SIGNATURE_NAMES)
                and path.is_file()
                and not cloud_path_excluded(root, path)
            ),
            key=lambda item: str(item).lower(),
        )
        roots = detect_cloud_export_roots(root, files)
        self.export_roots = [scope.to_details(root) for scope in roots]
        self.collection_notes = [] if roots else [CLOUD_NO_EXPORT_ROOT_NOTICE]
        for path in files:
            suffix = path.suffix.lower()
            scope = cloud_scope_for_path(path, roots)
            if suffix in CLOUD_JSON_SUFFIXES:
                yield from collect_cloud_json(path, scope=scope, walk_root=root)
            elif suffix in CLOUD_CSV_SUFFIXES:
                yield from collect_cloud_csv(path, scope=scope, walk_root=root)
            elif suffix in CLOUD_ARCHIVE_SUFFIXES:
                yield from collect_cloud_archive(path, scope=scope, walk_root=root)
        yield from collect_ai_service_export_artifacts(
            root,
            provider=self.name,
            parser_version=PARSER_VERSION,
        )
