"""Windows browser artifact provider."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from pathlib import Path

from ....core.evidence_volumes import windows_root_notes
from ....core.link_safe_walk import RootLinkGuard
from ....core.models import ArtifactRecord
from ....core.sqlite_snapshot import DatabaseCopy
from ..._coverage import isolated_rows
from ..browser_cache import MAX_CACHE_ENTRIES, CacheBudget
from ..browser_webstorage import MAX_WEB_STORAGE_ENTRIES, WebStorageBudget
from ..common import collect_user_homes
from ..legacy_formats import (
    BROWSER,
    unread_legacy_notes,
    unread_xp_folder_notes,
)
from ..location_urls import LocationUrlScanner
from ..web_upload import WebUploadScanner
from .ai_exports import collect_ai_service_export_artifacts
from .cache_storage import (
    collect_chromium_cache_rows,
    collect_chromium_web_storage_rows,
)
from .chromium_history import (
    collect_sqlite_deleted_record_rows,
    extract_chromium_history_and_downloads,
)
from .chromium_profile import chromium_local_state_rows, collect_chromium_profile_rows
from .cloud_sync import collect_desktop_cloud_sync_db_artifacts
from .constants import (
    CHROMIUM_BROWSER_ROOTS,
    CHROMIUM_SINGLE_PROFILE_ROOTS,
    FIREFOX_PROFILE_ROOT,
    PROVIDER_NAME,
)
from .firefox import collect_firefox_profile_rows, extract_firefox_history_and_downloads
from .index_dat import collect_index_dat_artifacts
from .profile_records import (
    build_browser_artifacts,
    build_browser_storage_only_artifacts,
)
from .row_records import BrowserRowContext, browser_parse_error_record
from .webcache import collect_webcachev01_artifacts


class WindowsBrowserArtifactsProvider:
    collector_kind = "browser"
    name = PROVIDER_NAME
    description = "Windows browser history/download collectors backed by real profile files"
    target_platform = "windows"

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        self.collection_notes = [
            *windows_root_notes(root),
            *unread_legacy_notes(root, BROWSER),
            *unread_xp_folder_notes(root, [*CHROMIUM_BROWSER_ROOTS, *((name, parts) for name, parts, _ in CHROMIUM_SINGLE_PROFILE_ROOTS)]),
        ]
        scanner = WebUploadScanner()
        locations = LocationUrlScanner()
        for record in self._collect_rows(root):
            # Map URLs are read before the upload scanner redacts token-bearing query values.
            locations.observe(record)
            scanner.observe(record)
            yield record
        yield from scanner.candidates
        yield from locations.candidates
        if locations.capped:
            yield browser_parse_error_record(
                BrowserRowContext(provider=self.name, user="", browser="", profile=""),
                Path("location-url-candidate"),
                reason="location-url-candidate-cap-reached",
            )
        if scanner.error or scanner.capped:
            yield browser_parse_error_record(
                BrowserRowContext(provider=self.name, user="", browser="", profile=""),
                Path("web_upload_patterns.yaml"),
                reason="web-upload-patterns-unavailable" if scanner.error else "web-upload-candidate-cap-reached",
                error=ValueError(scanner.error) if scanner.error else None,
            )

    def _collect_rows(self, root: Path) -> Iterable[ArtifactRecord]:
        cache_budget = CacheBudget(MAX_CACHE_ENTRIES)
        storage_budget = WebStorageBudget(MAX_WEB_STORAGE_ENTRIES)
        storage_guard = RootLinkGuard(root)
        yield from collect_user_homes(
            self.name,
            root,
            lambda user_root: self._collect_user(user_root, cache_budget, storage_budget, storage_guard),
        )
        for collector in (
            collect_webcachev01_artifacts,
            collect_index_dat_artifacts,
            collect_desktop_cloud_sync_db_artifacts,
            collect_ai_service_export_artifacts,
        ):
            yield from self._isolated(root, lambda collector=collector: collector(root))

    def _isolated(self, path: Path, collect: Callable[[], Iterable[ArtifactRecord]]) -> Iterable[ArtifactRecord]:
        return isolated_rows(self.name, path, collect, subject_ko="브라우저 폴더를")

    def _collect_user(
        self,
        user_root: Path,
        cache_budget: CacheBudget,
        storage_budget: WebStorageBudget,
        storage_guard: RootLinkGuard,
    ) -> Iterable[ArtifactRecord]:
        budgets = (cache_budget, storage_budget, storage_guard)
        for browser_name, relative_parts in CHROMIUM_BROWSER_ROOTS:
            user_data_root = user_root.joinpath(*relative_parts)
            yield from self._isolated(
                user_data_root,
                lambda name=browser_name, path=user_data_root: self._collect_chromium_root(
                    user_root.name, name, path, *budgets
                ),
            )
        for browser_name, roaming_parts, local_parts in CHROMIUM_SINGLE_PROFILE_ROOTS:
            profile_dir = user_root.joinpath(*roaming_parts)
            local_root = user_root.joinpath(*local_parts)
            yield from self._isolated(
                profile_dir,
                lambda name=browser_name, path=profile_dir, local=local_root: self._collect_single_profile_root(
                    user_root.name, name, path, local, *budgets
                ),
            )
        yield from self._collect_firefox_root(user_root)

    def _collect_chromium_root(
        self,
        user_name: str,
        browser_name: str,
        user_data_root: Path,
        cache_budget: CacheBudget,
        storage_budget: WebStorageBudget,
        storage_guard: RootLinkGuard,
    ) -> Iterable[ArtifactRecord]:
        if not user_data_root.is_dir():
            return
        yield from chromium_local_state_rows(
            provider=self.name, user=user_name, browser=browser_name, user_data_root=user_data_root
        )
        for profile_dir in sorted(user_data_root.iterdir(), key=lambda item: item.name.lower()):
            if not profile_dir.is_dir():
                continue
            yield from self._isolated(
                profile_dir,
                lambda path=profile_dir: self._collect_chromium_profile(
                    user_name, browser_name, path, cache_budget, storage_budget, storage_guard
                ),
            )

    def _collect_single_profile_root(
        self,
        user_name: str,
        browser_name: str,
        profile_dir: Path,
        local_root: Path,
        cache_budget: CacheBudget,
        storage_budget: WebStorageBudget,
        storage_guard: RootLinkGuard,
    ) -> Iterable[ArtifactRecord]:
        if not profile_dir.is_dir():
            return
        yield from chromium_local_state_rows(
            provider=self.name, user=user_name, browser=browser_name, user_data_root=profile_dir
        )
        yield from self._collect_chromium_profile(
            user_name,
            browser_name,
            profile_dir,
            cache_budget,
            storage_budget,
            storage_guard,
            extra_cache_roots=(local_root,) if local_root.is_dir() else (),
        )

    def _collect_firefox_root(self, user_root: Path) -> Iterable[ArtifactRecord]:
        firefox_root = user_root.joinpath(*FIREFOX_PROFILE_ROOT)
        if not firefox_root.is_dir():
            firefox_root = user_root / "Application Data" / "Mozilla" / "Firefox" / "Profiles"
        if not firefox_root.is_dir():
            return
        for profile_dir in sorted(firefox_root.iterdir(), key=lambda item: item.name.lower()):
            if profile_dir.is_dir():
                yield from self._isolated(
                    profile_dir, lambda path=profile_dir: self._collect_firefox_profile(user_root.name, path)
                )

    def _collect_firefox_profile(self, user_name: str, profile_dir: Path) -> Iterable[ArtifactRecord]:
        places_path = profile_dir / "places.sqlite"
        # WHY: a partial Firefox collection can contain independent SQLite
        # files for cookies, forms and legacy downloads without places.sqlite.
        database_copy = DatabaseCopy()
        history_rows, download_rows = (
            extract_firefox_history_and_downloads(places_path, database_copy=database_copy) if places_path.is_file() else ([], [])
        )
        if history_rows or download_rows:
            yield from build_browser_artifacts(
                provider=self.name,
                # WHY: with downloads the summary is the history-downloads aggregate, which the timeline skips
                # because the per-row source records below already carry every visit and download timestamp.
                artifact_type="browser-history-downloads" if download_rows else "browser-history",
                user=user_name,
                browser="firefox",
                profile=profile_dir.name,
                source_path=places_path,
                database_copy=database_copy,
                history_rows=history_rows,
                download_rows=download_rows,
            )
        yield from collect_firefox_profile_rows(
            provider=self.name, user=user_name, profile=profile_dir.name, places_path=places_path
        )

    def _collect_chromium_profile(
        self,
        user_name: str,
        browser_name: str,
        profile_dir: Path,
        cache_budget: CacheBudget,
        storage_budget: WebStorageBudget,
        storage_guard: RootLinkGuard,
        *,
        extra_cache_roots: tuple[Path, ...] = (),
    ) -> Iterable[ArtifactRecord]:
        history_path = profile_dir / "History"
        history_rows: list[dict[str, object]] = []
        download_rows: list[dict[str, object]] = []
        database_copy = DatabaseCopy()
        if history_path.is_file():
            # Snapshot/SQLite failures are reported as browser-parse-error
            # rows by collect_chromium_profile_rows below.
            history_rows, download_rows = extract_chromium_history_and_downloads(
                history_path, database_copy=database_copy
            )
            yield from collect_sqlite_deleted_record_rows(provider=self.name, source_path=history_path)
        if not history_rows and not download_rows:
            # An unreadable or empty History must not hide the rest of
            # the profile: keep the storage-only inventory.
            yield from build_browser_storage_only_artifacts(
                provider=self.name,
                user=user_name,
                browser=browser_name,
                profile=profile_dir.name,
                profile_dir=profile_dir,
            )
        else:
            yield from build_browser_artifacts(
                provider=self.name,
                artifact_type="browser-history-downloads",
                user=user_name,
                browser=browser_name,
                profile=profile_dir.name,
                source_path=history_path,
                database_copy=database_copy,
                history_rows=history_rows,
                download_rows=download_rows,
            )
        yield from collect_chromium_profile_rows(
            provider=self.name,
            user=user_name,
            browser=browser_name,
            profile=profile_dir.name,
            profile_dir=profile_dir,
        )
        context = BrowserRowContext(provider=self.name, user=user_name, browser=browser_name, profile=profile_dir.name)
        yield from collect_chromium_cache_rows(context, profile_dir, cache_budget, extra_roots=extra_cache_roots)
        yield from collect_chromium_web_storage_rows(context, profile_dir, storage_budget, guard=storage_guard)
