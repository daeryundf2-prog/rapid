"""Cloud export artifact provider."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from pathlib import Path

from ...core.models import ArtifactRecord
from .._coverage import (
    COLLECTION_ERROR_TYPE,
    isolated_rows,
    unreadable_path_record,
)
from .._walk import iter_evidence_paths
from ..windows.browser import collect_ai_service_export_artifacts
from .collection import (
    CloudSkips,
    collect_cloud_archive,
    collect_cloud_csv,
    collect_cloud_json,
)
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

    @staticmethod
    def _collector_for(path: Path) -> Callable[..., Iterable[ArtifactRecord]] | None:
        suffix = path.suffix.lower()
        if suffix in CLOUD_JSON_SUFFIXES:
            return collect_cloud_json
        if suffix in CLOUD_CSV_SUFFIXES:
            return collect_cloud_csv
        return collect_cloud_archive if suffix in CLOUD_ARCHIVE_SUFFIXES else None

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        wanted_suffixes = CLOUD_JSON_SUFFIXES | CLOUD_CSV_SUFFIXES | CLOUD_ARCHIVE_SUFFIXES
        files: list[Path] = []
        for path in iter_evidence_paths(root, "*"):
            if path.suffix.lower() not in wanted_suffixes and path.name.lower() not in CLOUD_DIRECTORY_SIGNATURE_NAMES:
                continue
            try:
                if path.is_file() and not cloud_path_excluded(root, path):
                    files.append(path)
            except OSError as exc:
                yield unreadable_path_record(self.name, path, exc)
        files.sort(key=lambda item: str(item).lower())
        roots = detect_cloud_export_roots(root, files)
        self.export_roots = [scope.to_details(root) for scope in roots]
        self.collection_notes = [] if roots else [CLOUD_NO_EXPORT_ROOT_NOTICE]
        skips = CloudSkips()
        reported: set[str] = set()
        for path in files:
            collector = self._collector_for(path)
            if collector is not None:
                scope = cloud_scope_for_path(path, roots)
                for record in isolated_rows(
                    self.name,
                    path,
                    lambda path=path, scope=scope, collector=collector: collector(
                        path, skips=skips, scope=scope, walk_root=root
                    ),
                    subject_ko="클라우드 내보내기 파일을",
                ):
                    if record.artifact_type == COLLECTION_ERROR_TYPE:
                        reported.add(record.path)
                    yield record
        self.collection_notes.extend(skips.notes())
        # WHY: the same evidence archive is read once more here; what the cloud reader reported about it is not repeated.
        for record in collect_ai_service_export_artifacts(root, provider=self.name, parser_version=PARSER_VERSION):
            if record.artifact_type != COLLECTION_ERROR_TYPE or record.path not in reported:
                yield record
