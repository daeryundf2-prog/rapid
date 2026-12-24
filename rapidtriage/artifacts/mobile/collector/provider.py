"""Mobile export provider: finds acquisition roots and routes their files."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from ....core import collection_index
from ....core.files import inner_dir_pruned_below, path_is_within
from ....core.models import ArtifactRecord
from ....core.provider_progress import StageCancelled
from ..._coverage import failed_source_record
from ..._walk import sorted_evidence_files
from ..adb_backup import (
    InnerBudget,
    adb_backup_error_record,
    collect_adb_backup,
    write_inner_index,
)
from ..constants import MOBILE_EXPORT_SUFFIXES, VENDOR_HINTS
from ..detect import is_chat_app_database_candidate
from ..ios import is_ios_backup_metadata_file, is_ios_keychain_candidate
from ..roots import (
    NO_MOBILE_ACQUISITION_NOTICE,
    MobileAcquisitionRoot,
    detect_mobile_acquisition_roots,
    root_for_path,
)
from .chat_database import collect_chat_app_database_inventory
from .exports import collect_mobile_export
from .ios_sources import collect_ios_backup_metadata, collect_ios_keychain_inventory
from .records import PROVIDER_NAME


class MobileExportProvider:
    collector_kind = "mobile-export"
    name = PROVIDER_NAME
    description = "Cellebrite/XRY/GrayKey/AXIOM-style mobile export CSV/JSON normalization"
    target_platform = "mobile"

    def supported(self) -> bool:
        return True

    def __init__(self, *, inner_dir: Path | str | None = None) -> None:
        self.collection_notes: list[str] = []
        self.acquisition_roots: list[dict[str, object]] = []
        # R6 S2: where adb backup inner databases are copied (run output ``mobile-inner/``);
        # ``None`` keeps the in-memory member inventory only (nothing is written).
        self.inner_dir = Path(inner_dir) if inner_dir else None
        if self.inner_dir is not None:
            self.options_key = "inner:" + str(self.inner_dir)

    def with_options(self, *, inner_dir: Path | str | None = None, **_ignored: object) -> MobileExportProvider:
        """Collector options from the run / CLI (``inner_dir``)."""
        return MobileExportProvider(inner_dir=inner_dir)

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        files = sorted_evidence_files(root)
        roots = detect_mobile_acquisition_roots(root, files)
        self.acquisition_roots = [item.to_details(root) for item in roots]
        if not roots:
            # No acquisition signature: no rows at all (never a placeholder row).
            self.collection_notes = [NO_MOBILE_ACQUISITION_NOTICE]
            return
        self.collection_notes = []
        inner_copies: list[dict[str, object]] = []
        inner_dir = self.inner_dir
        if inner_dir is not None and root.is_dir() and path_is_within(inner_dir, root) and not inner_dir_pruned_below(root, inner_dir):
            # R6 S2 review: never write copies into the evidence tree being scanned.
            self.collection_notes.append(
                f"adb 해제 사본 폴더({inner_dir})가 증거 폴더 안이라 내부 DB 해제를 건너뜀(구성원 목록만 기록)"
            )
            inner_dir = None
        inner_budget = InnerBudget()
        for path in files:
            acquisition_root = root_for_path(path, roots)
            if acquisition_root is not None and acquisition_root.kind == "android-adb-backup" and acquisition_root.single_file:
                # R5 L3: the backup's tar members (android-backup / android-backup-member rows);
                # R6 S2: plus its inner databases handed to the app parsers (inner_dir set).
                root_details = acquisition_root.to_details(root)
                try:
                    if inner_dir is not None:
                        backup_records = list(
                            collect_adb_backup(path, inner_root=inner_dir, inner_copies=inner_copies, inner_budget=inner_budget)
                        )
                    else:
                        backup_records = list(collect_adb_backup(path))
                except Exception as exc:  # one broken backup never stops the mobile provider
                    self.collection_notes.append(f"adb 백업 해제 실패({path.name}): {type(exc).__name__}")
                    backup_records = [adb_backup_error_record(path, exc)]
                for record in backup_records:
                    record.details.update(root_details)
                    yield record
                continue
            if acquisition_root is None or acquisition_root.single_file:
                continue
            hint = acquisition_root.relative_hint(path)
            root_details = acquisition_root.to_details(root)
            try:
                for record in self._collect_file(path, hint, acquisition_root):
                    record.details.update(root_details)
                    yield record
            except OSError as exc:
                name = str(path.absolute())
                reason = exc.strerror or str(exc)
                if isinstance(exc, collection_index.ChangedDuringCollectionError):
                    reason = "changed during collection"
                yield ArtifactRecord(
                    provider=self.name,
                    artifact_type="collection-error",
                    path=name,
                    supported=True,
                    details={
                        **root_details,
                        "source_path": name,
                        "parser_error": True,
                        "reason": reason,
                        "errno": exc.errno,
                        "collection_status": "unreadable-partial",
                    },
                )
            except StageCancelled:
                raise
            except Exception as exc:
                # WHY: evidence completeness: one export the parser stops on is reported and the other files are still read.
                yield failed_source_record(
                    self.name,
                    path,
                    f"모바일 내보내기를 읽는 중 오류가 나 남은 항목이 빠졌습니다({type(exc).__name__}: {str(exc)[:200]}). "
                    "해당 항목은 원본에서 직접 확인하세요.",
                    reason="collector-stopped",
                    error_type=type(exc).__name__,
                    **root_details,
                )
        if inner_dir is not None and inner_copies:
            try:
                write_inner_index(inner_dir, inner_copies)
            except OSError as exc:
                self.collection_notes.append(f"adb 해제 사본 목록 기록 실패: {type(exc).__name__}")

    @staticmethod
    def _collect_file(path: Path, hint: Path, acquisition_root: MobileAcquisitionRoot) -> Iterable[ArtifactRecord]:
        if is_ios_keychain_candidate(hint):
            yield collect_ios_keychain_inventory(path)
        elif (
            acquisition_root.kind == "ios-backup"
            and path.parent == acquisition_root.path
            and is_ios_backup_metadata_file(path)
        ):
            yield from collect_ios_backup_metadata(path)
        elif is_chat_app_database_candidate(hint):
            yield collect_chat_app_database_inventory(path, hint=hint)
        elif path.suffix.lower() in MOBILE_EXPORT_SUFFIXES:
            yield from collect_mobile_export(
                path,
                hint=hint,
                source_tool=acquisition_root.source_tool if acquisition_root.source_tool in VENDOR_HINTS else "",
            )
