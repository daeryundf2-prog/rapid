"""Mobile export provider: finds acquisition roots and routes their files."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from ....core import collection_index
from ....core.files import inner_dir_pruned_below, path_is_within
from ....core.models import ArtifactRecord
from ....core.phone_sources import ios_backup_stores, is_phone_source
from ..._walk import sorted_evidence_files
from ..adb_backup import (
    InnerBudget,
    adb_backup_error_record,
    collect_adb_backup,
    write_inner_index,
)
from ..constants import MOBILE_EXPORT_SUFFIXES, VENDOR_HINTS
from ..detect import is_chat_app_database_candidate
from ..ios import (
    is_ios_backup_metadata_file,
    is_ios_keychain_candidate,
)
from ..ios.backup import load_ios_plist_metadata
from ..roots import (
    ANDROID_TREE,
    IOS_TREE,
    NO_MOBILE_ACQUISITION_NOTICE,
    MobileAcquisitionRoot,
    detect_mobile_acquisition_roots,
    root_for_path,
)
from .chat_database import collect_chat_app_database_inventory
from .exports import collect_mobile_export
from .ios_sources import collect_ios_backup_metadata, collect_ios_keychain_inventory
from .records import PROVIDER_NAME

# WHY: evidence completeness: the packages of the vendor tools; only their own programs open them, or an unpacking comes first.
_VENDOR_PACKAGE_SUFFIXES = frozenset({".ufdr", ".xry", ".xrep", ".mfdb", ".ofb", ".ofbr", ".clbe"})
_DUMP_SUFFIXES = frozenset({".zip", ".tar", ".bin", ".dar"})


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
        # WHY: evidence completeness: What a phone holds and what stayed closed, for the check at the end of the run (``core.phone_sources``).
        self.phone_sources: list[str] = []
        self.unread_containers: list[str] = []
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
        self.phone_sources, self.unread_containers = [], []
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
        device_roots = [item for item in roots if item.kind in (ANDROID_TREE, IOS_TREE)]
        device_tables = 0
        read_roots: set[Path] = set()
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
            device_root = next((item for item in device_roots if item.contains(path)), None)
            if device_root is not None and is_phone_source(path, path.relative_to(device_root.path)):
                self.phone_sources.append(str(path))
            if acquisition_root is None:
                continue
            owner = next(filter(None, (item.device_file_owner(path) for item in device_roots)), "")
            device_table = bool(owner) and path.suffix.lower() in MOBILE_EXPORT_SUFFIXES
            if device_table and (owner == "system" or path.suffix.lower() == ".xlsx"):
                device_tables += 1
                continue
            emitted = False
            # WHY: the name of the examiner's folder ("whatsapp-case") is no evidence of the app that a file of the phone belongs to.
            hint = path.relative_to(device_root.path) if owner and device_root is not None else acquisition_root.relative_hint(path)
            root_details = acquisition_root.to_details(root)
            try:
                for record in self._collect_file(path, hint, acquisition_root, bool(owner), self.collection_notes):
                    emitted = True
                    record.details.update(root_details)
                    if record.artifact_type == "mobile-export-source":
                        read_roots.add(path.parent)
                    yield record
                device_tables += device_table and not emitted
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
        if device_tables:
            self.collection_notes.append(
                f"휴대폰의 시스템·앱 폴더에 있는 CSV·JSON·XLSX {device_tables:,}개는 다른 도구의 내보내기 표가 아니어서 통화·앱 등의 기록으로 읽지 않았습니다."
            )
        self._note_closed(roots, files, read_roots, unpacked=bool(device_roots))
        if inner_dir is not None and inner_copies:
            try:
                write_inner_index(inner_dir, inner_copies)
            except OSError as exc:
                self.collection_notes.append(f"adb 해제 사본 목록 기록 실패: {type(exc).__name__}")

    def _note_closed(self, roots: list[MobileAcquisitionRoot], files: list[Path], read_roots: set[Path], *, unpacked: bool) -> None:
        """The encrypted backups and vendor packages that stayed closed."""
        for backup in (item.path for item in roots if item.kind == "ios-backup"):
            self.phone_sources.extend(map(str, ios_backup_stores(backup)))
            if load_ios_plist_metadata(backup / "Manifest.plist").get("is_encrypted"):
                self.unread_containers.append(
                    f"암호가 걸린 아이폰 백업({backup.name})이라 안의 문자·통화·앱 기록을 읽지 못했습니다. 백업 암호로 푼 자료를 넣으세요."
                )
        vendor_folders = {item.path: item.kind for item in roots if not item.single_file}
        closed: list[Path] = []
        for path in files:
            kind = vendor_folders.get(path.parent, "")
            suffix = path.suffix.lower()
            if (
                suffix in _VENDOR_PACKAGE_SUFFIXES
                or suffix in _DUMP_SUFFIXES and kind == "cellebrite-ufed" and not unpacked
                or path.name.lower() == "report.xml" and kind.endswith("-report") and kind != "leapp-report"
            ):
                closed.append(path)
        for exported in (True, False):
            names = [path.name for path in closed if (path.parent in read_roots) is exported]
            if not names:
                continue
            more = f" 외 {len(names) - 5}개" if len(names) > 5 else ""
            listed = f"{', '.join(names[:5])}{more}"
            if exported:
                self.collection_notes.append(f"전용 형식의 추출물은 열지 않고 함께 있는 내보내기 표만 읽었습니다: {listed}.")
            else:
                self.unread_containers.append(
                    f"휴대폰 추출물 {len(names):,}개를 열지 못했습니다: {listed}. ZIP·TAR는 먼저 풀고, 전용 형식은 그 도구에서 CSV나 XLSX로 내보낸 뒤 그 폴더를 넣으세요."
                )

    @staticmethod
    def _collect_file(
        path: Path, hint: Path, acquisition_root: MobileAcquisitionRoot, device_file: bool, notes: list[str]
    ) -> Iterable[ArtifactRecord]:
        if is_ios_keychain_candidate(hint):
            yield collect_ios_keychain_inventory(path)
        elif (
            acquisition_root.kind == "ios-backup"
            and path.parent == acquisition_root.path
            and is_ios_backup_metadata_file(path)
        ):
            yield from collect_ios_backup_metadata(path)
        elif is_chat_app_database_candidate(hint, device_path=device_file):
            yield collect_chat_app_database_inventory(path, hint=hint)
        elif path.suffix.lower() == ".xlsx" and not acquisition_root.single_file and path.parent != acquisition_root.path:
            # WHY: evidence completeness: a report folder also holds the documents copied from the phone; a report below it is known by its sheets.
            return
        elif path.suffix.lower() in MOBILE_EXPORT_SUFFIXES:
            yield from collect_mobile_export(
                path,
                hint=hint,
                source_tool=acquisition_root.source_tool if acquisition_root.source_tool in VENDOR_HINTS else "",
                notes=None if device_file else notes,
                app_file=device_file and path.suffix.lower() not in (".csv", ".tsv"),
            )
