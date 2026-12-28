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

    def __init__(self) -> None:
        self.collection_notes: list[str] = []

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        self.collection_notes = []
        for path in sorted(iter_evidence_paths(root, "*.apk"), key=lambda item: str(item).lower()):
            if path.is_file():
                yield build_apk_record(path)
        yield from collect_android_app_data_exports(root, self.collection_notes)


def collect_android_app_data_exports(root: Path, notes: list[str] | None = None) -> Iterable[ArtifactRecord]:
    emitted = 0
    left_out = 0
    for path in sorted_evidence_files(root):
        if path.suffix.lower() == ".apk":
            continue
        relative = path.relative_to(root)
        package = package_from_android_data_path(relative)
        if not package:
            # A root can split the storage marker or be the package itself. Only
            # borrow the shortest matching suffix, never a host's outer package.
            for length in range(1, min(4, len(root.parts)) + 1):
                prefix = root.parts[-length:]
                candidate = Path(*prefix) / relative
                found = package_from_android_data_path(candidate)
                if found and (found not in prefix or found == root.name):
                    package, relative = found, candidate
                    break
        if not package:
            continue
        if emitted >= MAX_APP_DATA_FILES:
            left_out += 1
            continue
        emitted += 1
        yield build_android_app_data_record(path, package, relative=relative)
    if left_out and notes is not None:
        notes.append(f"안드로이드 앱 데이터 파일이 상한({MAX_APP_DATA_FILES:,}개)을 넘어 경로순으로 뒤의 {left_out:,}개는 행으로 만들지 않음")
