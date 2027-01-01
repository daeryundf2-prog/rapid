"""The Windows messenger provider: reads each app root and emits its rows."""

from __future__ import annotations

import dataclasses
import hashlib
from collections.abc import Iterable, Iterator, Mapping
from itertools import chain
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._coverage import isolated_rows
from ..common import collect_user_homes, evidence_profile_folder
from .app_run import PARSER, AppRun
from .apps import APPS, DEFAULT_LIMITS, AppSpec, MessengerLimits
from .carved_stores import read_cache_store, read_leveldb_store
from .file_stores import read_encrypted_store, read_file_store, read_zoom_chat_logs
from .files import (
    _app_versions,
    _existing_roots,
    _glob_dirs,
    _glob_files,
    _inventory_counts,
    _key_file_presence,
)
from .sqlite_stores import read_sqlite_store


class WindowsMessengerProvider:
    name = PARSER
    collector_kind = "windows-messenger"
    description = (
        "Windows desktop messengers: Teams, Slack, Discord, Telegram Desktop, WhatsApp Desktop, Skype, LINE, WeChat, Zoom, "
        "Viber, Facebook Messenger, Signal (inventory), QQ (inventory)"
    )
    target_platform = "windows"

    def __init__(self, limits: MessengerLimits | None = None) -> None:
        self.limits = limits or DEFAULT_LIMITS
        self.collection_notes: list[str] = []
        if limits is not None and limits != DEFAULT_LIMITS:
            self.options_key = "limits:" + hashlib.sha256(repr(dataclasses.astuple(limits)).encode()).hexdigest()[:12]

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        self.collection_notes = []
        found_any = False
        homes = collect_user_homes(self.name, root, self._collect_user)
        if (root / "Documents" / "Zoom").is_dir() and not (root / "AppData").is_dir() and not (root / "Application Data").is_dir():
            # WHY: A data drive can hold chat artifacts under Documents beside the user profiles.
            # WHY: provenance: the folder of an extracted image names no user; a profile exported without its AppData does.
            named = evidence_profile_folder(root / "Documents" / "Zoom", root) == root
            homes = chain(homes, self._collect_user(root, user=root.name if named else ""))
        for record in homes:
            found_any = True
            yield record
        if not found_any:
            self.collection_notes.append(
                "데스크톱 메신저(Teams·Slack·Discord·Telegram·WhatsApp·Skype·LINE·WeChat·Zoom·Viber·Facebook Messenger·Signal·QQ) "
                "앱 폴더가 사용자 프로필에서 발견되지 않았습니다."
            )

    def _collect_user(self, user_home: Path, *, user: str | None = None) -> Iterator[ArtifactRecord]:
        name = user_home.name if user is None else user
        for spec in APPS:
            yield from isolated_rows(
                self.name, user_home, lambda spec=spec: self._collect_spec(user_home, spec, name), subject_ko=f"{spec.label_ko} 폴더를"
            )

    def _collect_spec(self, user_home: Path, spec: AppSpec, user: str) -> Iterator[ArtifactRecord]:
        roots = list(_existing_roots(user_home, spec))
        if not roots:
            for parts in spec.chat_logs:
                directory = user_home.joinpath(*parts)
                if directory.is_dir():
                    run = AppRun(spec=spec, user=user, root=directory, limits=self.limits)
                    run.guard(directory, "text-log", read_zoom_chat_logs)
                    yield from run.rows
                    if run.capped:
                        self.collection_notes.append(f"{spec.label_ko}({run.user}): 상한 도달 — {', '.join(run.capped)}")
        for index, app_root in enumerate(roots):
            # Home-relative stores (Downloads, Documents\Zoom) belong to the user, not to one app root:
            # read them with the first root only so a second root (Store build) never repeats them.
            yield from self._collect_app(user_home, spec, app_root, user=user, home_stores=index == 0)

    def _collect_app(self, user_home: Path, spec: AppSpec, app_root: Path, *, user: str, home_stores: bool = True) -> Iterator[ArtifactRecord]:
        run = AppRun(spec=spec, user=user, root=app_root, limits=self.limits)
        inventory = _inventory_counts(app_root, self.limits.max_inventory_files)
        for pattern in spec.sqlite:
            for path in _glob_files(app_root, pattern, self.limits.max_store_files):
                run.guard(path, "sqlite", read_sqlite_store)
        for pattern in spec.leveldb:
            for directory in _glob_dirs(app_root, pattern):
                run.guard(directory, "leveldb", read_leveldb_store)
        for pattern in spec.caches:
            for directory in _glob_dirs(app_root, pattern):
                run.guard(directory, "chromium-cache", read_cache_store)
        for pattern in spec.encrypted:
            for path in sorted(app_root.glob(pattern), key=lambda item: str(item).lower())[: self.limits.max_store_files]:
                run.guard(path, "encrypted", read_encrypted_store)
        for pattern in spec.file_stores:
            for directory in _glob_dirs(app_root, pattern):
                run.guard(directory, "file-store", read_file_store)
        for parts in spec.home_file_stores if home_stores else ():
            directory = user_home.joinpath(*parts)
            if directory.is_dir():
                run.guard(directory, "file-store", read_file_store, saved_by_user=True)
        for parts in spec.chat_logs if home_stores else ():
            directory = user_home.joinpath(*parts)
            if directory.is_dir():
                run.guard(directory, "text-log", read_zoom_chat_logs)
        yield _inventory_row(run, user_home, inventory)
        yield from run.rows
        if run.capped:
            self.collection_notes.append(f"{spec.label_ko}({run.user}): 상한 도달 — {', '.join(run.capped)}")


def _inventory_row(run: AppRun, user_home: Path, inventory: Mapping[str, object]) -> ArtifactRecord:
    spec = run.spec
    message_rows = run.counts.get("chat-message", 0)
    encrypted_stores = [store for store in run.stores if str(store.get("status")) == "inventory-only"]
    inventory_only = message_rows == 0
    if inventory_only and spec.inventory_reason_ko:
        reason = spec.inventory_reason_ko
    elif inventory_only:
        reason = f"{spec.label_ko}: 앱 폴더는 있으나 읽을 수 있는 메시지 후보가 없습니다(저장소 없음·비어 있음·미지원 구조)."
    else:
        reason = ""
    versions = _app_versions(user_home, spec)
    details = {
        **run.base_details(run.root, "directory", recovery_method="filesystem-inventory", offset=None),
        "store_path": str(run.root),
        "app_root": str(run.root),
        "present": True,
        "app_version": versions[0] if versions else "",
        "app_version_candidates": versions,
        "app_version_source": "app-x.y.z-folder" if versions else "",
        "encryption_state": spec.encryption_state,
        "file_count": inventory["file_count"],
        "total_bytes": inventory["total_bytes"],
        "files_truncated": inventory["truncated"],
        **inventory["last_modified"].fields("last_file_modified"),  # type: ignore[attr-defined]
        "last_file_modified_source": "max-file-mtime-in-app-folder (acquisition copies may reset it)",
        "stores": run.stores[: run.limits.max_store_list],
        "store_count": len(run.stores),
        "encrypted_store_count": len(encrypted_stores),
        "message_rows": message_rows,
        "attachment_rows": run.counts.get("chat-attachment", 0),
        "contact_rows": run.counts.get("chat-contact", 0),
        "parse_error_count": run.parse_errors,
        "duplicate_candidates_merged": run.duplicates,
        "bytes_read": run.bytes_read,
        "caps_hit": list(run.capped),
        "inventory_only": inventory_only,
        "key_material_files": _key_file_presence(run.root, spec.key_files),
        "reason_ko": reason,
        "coverage_status": "inventory-only" if inventory_only else "rows-recovered",
        "timestamp": "",
        "timestamp_source": "none-inventory-row",
    }
    return ArtifactRecord(provider=PARSER, artifact_type="chat-app-inventory", path=str(run.root), supported=True, details=details)
