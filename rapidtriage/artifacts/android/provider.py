"""Android provider: finds APK files and exported app data."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from ...core.models import ArtifactRecord
from .._walk import iter_evidence_paths, sorted_evidence_files
from .app_data_profile import package_from_android_data_path
from .constants import MAX_APP_DATA_FILES, PROVIDER_NAME
from .records import build_android_app_data_record, build_apk_record


class AndroidApkProvider:
    collector_kind = "android-apk"
    name = PROVIDER_NAME
    description = "Android APK inventory, hashes, manifest metadata, permissions, and triage risk flags"
    target_platform = "android"

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        for path in sorted(iter_evidence_paths(root, "*.apk"), key=lambda item: str(item).lower()):
            if path.is_file():
                yield build_apk_record(path)
        yield from collect_android_app_data_exports(root)


def collect_android_app_data_exports(root: Path) -> Iterable[ArtifactRecord]:
    emitted = 0
    for path in sorted_evidence_files(root):
        if emitted >= MAX_APP_DATA_FILES:
            break
        if path.suffix.lower() == ".apk":
            continue
        package = package_from_android_data_path(path)
        if not package:
            continue
        emitted += 1
        yield build_android_app_data_record(path, package)
