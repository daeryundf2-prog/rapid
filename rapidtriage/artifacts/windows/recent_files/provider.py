"""Windows Recent items and Jump Lists provider."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from types import MappingProxyType

from ....core.evidence_volumes import windows_root_notes, windows_volumes
from ....core.files.recorded_times import file_modified
from ....core.models import ArtifactRecord
from ....core.unread_evidence import note_damaged_start
from ..._coverage import cut_source_rows, isolated_rows
from ..common import collect_user_homes
from .appid_index import build_appid_index
from .constants import (
    PARSER_VERSION,
    RECENT_PATTERNS,
    RECENT_ROOT,
    SHORTCUT_PATTERN,
    TEMPLATE_PROFILE_NAMES,
)
from .jumplist import APPID_RESOLUTION_KEYS
from .shortcuts import (
    iter_profile_shortcuts,
    lnk_invalid_content_details,
    lnk_row_timestamp,
    recent_file_metadata,
    shortcut_location,
)


class WindowsRecentFilesProvider:
    collector_kind = "recent-files"
    name = "windows-recent-files"
    description = "Windows Recent items and Jump Lists collected from per-user profile directories"
    target_platform = "windows"

    #: AppID -> 증거에서 확인된 실행 파일. collect() 가 채운다.
    _appid_index: Mapping[str, str] = MappingProxyType({})

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        self.collection_notes = windows_root_notes(root)
        # 점프리스트 AppID 는 실행 파일 경로의 CRC-64 다(core/appid.py). 역산은 안 되지만
        # 증거 안에서 이미 본 실행 파일 경로를 같은 식으로 해싱해 맞추면 앱 이름이 나온다.
        # 바로가기의 대상 경로가 그 목록이므로 먼저 모은다 — 못 맞추면 이름을 비워 둔다.
        self._appid_index = build_appid_index(root)
        yield from collect_user_homes(self.name, root, self._collect_user)
        for volume in windows_volumes(root):
            start_menu = volume.path / "ProgramData" / "Microsoft" / "Windows" / "Start Menu"
            yield from self._isolated(start_menu, lambda path=start_menu: self._collect_all_users_start_menu(path))

    def _isolated(self, path: Path, collect: Callable[[], Iterable[ArtifactRecord]]) -> Iterable[ArtifactRecord]:
        return isolated_rows(self.name, path, collect, subject_ko="최근 사용 폴더나 바로가기를")

    def _collect_user(self, user_root: Path) -> Iterable[ArtifactRecord]:
        recent_root = user_root.joinpath(*RECENT_ROOT)
        for artifact_type, suffix, extra_parts in RECENT_PATTERNS:
            scan_root = recent_root.joinpath(*extra_parts)
            yield from self._isolated(
                scan_root,
                lambda folder=scan_root, kind=artifact_type, end=suffix: self._collect_recent_folder(user_root, folder, kind, end),
            )
        # Shortcuts outside Recent (Desktop, Start Menu, SendTo, Quick
        # Launch, WinX ...) are the same Shell Link format, scoped with a
        # ``location`` label so they are not mistaken for recent-file use.
        for candidate in iter_profile_shortcuts(user_root, recent_root):
            location = shortcut_location(candidate, user_root)
            artifact_type = "recent-shortcut" if location == "office-recent" else "shell-shortcut"
            yield from self._records_for(candidate, artifact_type, user_root, location)

    def _collect_recent_folder(self, user_root: Path, folder: Path, artifact_type: str, suffix: str) -> Iterable[ArtifactRecord]:
        if not folder.is_dir():
            return
        for candidate in sorted(folder.iterdir(), key=lambda item: item.name.lower()):
            if candidate.name.lower().endswith(suffix) and candidate.is_file():
                yield from self._records_for(candidate, artifact_type, user_root, "recent")

    def _collect_all_users_start_menu(self, start_menu: Path) -> Iterable[ArtifactRecord]:
        if not start_menu.is_dir():
            return
        for candidate in sorted(start_menu.rglob(SHORTCUT_PATTERN), key=lambda item: str(item).lower()):
            if candidate.is_file():
                yield from self._records_for(candidate, "shell-shortcut", None, "all-users-start-menu")

    def _records_for(
        self, candidate: Path, artifact_type: str, user_root: Path | None, location: str
    ) -> Iterable[ArtifactRecord]:
        return self._isolated(candidate, lambda: self._file_records(candidate, artifact_type, user_root, location))

    def _file_records(
        self, candidate: Path, artifact_type: str, user_root: Path | None, location: str
    ) -> Iterable[ArtifactRecord]:
        stat_result = candidate.stat()
        metadata = recent_file_metadata(candidate, artifact_type, self._appid_index)
        entries = metadata.pop("_jumplist_entries", None)
        effective_type = artifact_type
        if artifact_type in {"recent-shortcut", "shell-shortcut"} and metadata.get("lnk_parse_status") == "unsupported-header":
            effective_type = f"{artifact_type}-invalid-content"
            metadata.update(lnk_invalid_content_details(candidate))
        user_name = user_root.name if user_root is not None else ""
        source_path = str(candidate.resolve())
        details: dict[str, object] = {
            "parser": "windows-recent-files",
            "parser_version": PARSER_VERSION,
            "user": user_name,
            "location": location,
            "profile_template": user_name.lower() in TEMPLATE_PROFILE_NAMES,
            "entry_name": candidate.name,
            "entry_hint": candidate.stem,
            "size": stat_result.st_size,
            # Host mtime of the acquired copy: provenance only, never an event.
            **file_modified(candidate, stat_result).fields("source_file_mtime"),
            **metadata,
        }
        if effective_type != artifact_type:
            details["artifact_type"] = effective_type
        if effective_type in {"recent-shortcut", "shell-shortcut"}:
            details.update(lnk_row_timestamp(details))
        yield ArtifactRecord(
            provider=self.name,
            artifact_type=effective_type,
            path=source_path,
            supported=self.supported(),
            details=details,
        )
        # WHY: evidence attribution: the AppID names the application of the whole container, so every entry row carries
        # the name, path and basis resolved for it.
        appid_fields = {key: metadata[key] for key in APPID_RESOLUTION_KEYS if key in metadata}
        if effective_type != artifact_type or details.get("jump_list_parse_status") == "damaged-header":
            note_damaged_start(candidate)
        elif details.get("lnk_incomplete"):
            yield from cut_source_rows(self.name, candidate, f"{candidate.name} 바로가기 파일이 잘렸거나 손상되어 대상 경로, 볼륨 정보, 시각이 일부 없을 수 있습니다.")
        elif details.get("jumplist_incomplete"):
            yield from cut_source_rows(
                self.name, candidate, f"{candidate.name} 점프 목록이 잘렸거나 손상되어 항목 {len(entries or []):,}개만 읽었습니다. 나머지 항목은 결과에 없습니다."
            )
        for index, entry in enumerate(entries or []):
            yield ArtifactRecord(
                provider=self.name,
                artifact_type="jumplist-entry",
                path=source_path,
                supported=self.supported(),
                details={
                    "parser": "windows-recent-files",
                    "parser_version": PARSER_VERSION,
                    "artifact_type": "jumplist-entry",
                    "user": user_name,
                    "location": location,
                    "jumplist_kind": "automatic" if artifact_type == "jumplist-automatic" else "custom",
                    "application_id_hash": candidate.stem.split(".", 1)[0],
                    **appid_fields,
                    "source_path": source_path,
                    "source_hashes": metadata.get("source_hashes", {}),
                    "source_index": index,
                    "coverage_status": "decoded-destlist-entry" if entry.get("destlist_entry_present") else "embedded-lnk-stream",
                    "reportability": "triage",
                    **entry,
                },
            )
