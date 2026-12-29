from __future__ import annotations

import contextlib
import importlib.util
import inspect
import os
import threading
import warnings
from array import array
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

from ..core.ai_agent_kinds import AI_AGENT_LABELS
from ..core.collection_scope import evidence_kind
from ..core.collector_errors import (
    REASON_PARTLY_READ,
    classify_collector_error,
    is_empty_file,
    is_recycle_record,
)
from ..core.no_content import is_companion_file
from ..core.provider_progress import StageCancelled
from ..core.sqlite_salvage import source_damage_sink
from ..core.unread_evidence import ReadWatch, refused_read, watching
from ._coverage import (
    COLLECTION_ERROR_TYPE,
    damaged_start_rows,
    damaged_start_text,
    failed_source_record,
    is_deleted_copy,
    is_filler,
    named_in_passing,
    row_reason,
    says_error,
    says_incomplete,
    says_unread,
    unreadable_path_record,
    without_empty_sources,
)
from ._owners import needs_file, owners, system_file_owner
from ._starts import begins_wrong
from .ai_agents import AiAgentProvider
from .android import AndroidApkProvider
from .cloud import CloudExportProvider
from .cloud_sync import CloudSyncClientsProvider
from .email import EmailArtifactsProvider
from .email_clients import EmailClientsProvider
from .generic import GenericDocumentArtifactProvider
from .journald import JournaldProvider
from .kakaotalk_macos import KakaoTalkMacOsProvider
from .kakaotalk_memory import KakaoTalkMemoryProvider
from .kakaotalk_windows import KakaoTalkWindowsProvider
from .knowledgec import KnowledgeCProvider
from .linux import LinuxSystemArtifactsProvider
from .macos import MacOsSystemArtifactsProvider
from .media import MediaImageProvider
from .memory import MemoryVolatilityProvider
from .mobile import MobileExportProvider
from .p2p import P2PArtifactsProvider
from .synthetic_media import SyntheticMediaProvider
from .unified_log import UnifiedLogProvider
from .windows.browser import WindowsBrowserArtifactsProvider
from .windows.eventlog import WindowsEventLogProvider
from .windows.execution import WindowsExecutionProvider
from .windows.filesystem import WindowsFilesystemProvider
from .windows.media_players import WindowsMediaPlayersProvider
from .windows.messenger import WindowsMessengerProvider
from .windows.os_account import WindowsOsAccountProvider
from .windows.phone_link import WindowsPhoneLinkProvider
from .windows.prefetch import WindowsPrefetchProvider
from .windows.recent_files import WindowsRecentFilesProvider
from .windows.registry import WindowsRegistryProvider
from .windows.remote_access import WindowsRemoteAccessProvider
from .windows.search_index import WindowsSearchIndexProvider
from .windows.shellbags import WindowsShellbagsProvider
from .windows.system import WindowsSystemArtifactsProvider

PLUGIN_FILE_PATTERN = "*_provider.py"
PLUGIN_MODULE_PREFIX = "rapidtriage_ext_"
PLUGIN_DIRS_ENV = "RAPIDTRIAGE_PLUGIN_DIRS"

# Per-process collect() memo shared by the manifest stage and the artifacts
# stage. A single run asks every provider for the same artifact list twice;
# keying on (collector_kind, root path) lets the second caller reuse the
# first result so each provider walks/parses the tree only once per run.
# A failed collect is memoized as its exception and re-raised to later
# callers for the same (kind, root), so the manifest stage never re-runs a
# provider that already failed (and was isolated) in the artifacts stage.
# The cache is cleared at the start of every run so a long-lived server
# process never serves stale results for a root that changed on disk.
_COLLECT_CACHE_MAX_ENTRIES = 256
_collect_cache: dict[tuple[str, str, str], list[object]] = {}
_collect_failures: dict[tuple[str, str, str], Exception] = {}
_collect_cache_lock = threading.Lock()
# WHY: names the evidence rows a collector gave before an error stopped it, carried on the exception.
PARTIAL_ROWS_ATTR = "rapidtriage_partial_rows"


def collect_rows(provider: object, root_path: Path) -> Iterator[object]:
    """``provider.collect(root_path)``, plus one ``collection-error`` row per SQLite file that was read only in part, per
    file that it opened and could not read, and per file whose start is damaged, unless it names that file itself.

    A file that it only opened in passing is no error of this collector (:func:`needs_file`): ``provider.opened_in_passing``
    names it."""
    kind, name = (str(getattr(provider, key, "")) for key in ("collector_kind", "name"))
    passed: list[dict[str, str]] = []
    provider.opened_in_passing = passed  # type: ignore[attr-defined]
    notes: dict[tuple[Path, str], None] = {}
    failure: Exception | None = None
    named: set[str] = set()
    refused: set[str] = set()
    told: set[str] = set()
    with source_damage_sink(lambda source, reason_ko: notes.setdefault((source, reason_ko))), watching(root_path) as watch:
        try:
            for row in without_empty_sources(_rows_past_refused_files(provider, root_path, watch)):
                if says_error(row):
                    place = root_path / str(getattr(row, "path", ""))
                    if not says_unread(row) and _cannot_be_damaged(kind, place):
                        if row.artifact_type == COLLECTION_ERROR_TYPE:
                            continue
                        row.details = {k: v for k, v in row.details.items() if k not in ("collection_status", "reason_ko")} | {"parser_error": False}
                        yield row
                        continue
                    if row.details.get("error_type") in {"lnk-invalid-content", "prefetch-invalid-content"} and (
                        row.details.get("prefetch_parse_status") != "size-exceeded" and not is_deleted_copy(place)
                    ):
                        row.details.update(collection_status="unreadable-partial", reason_ko=damaged_start_text(place))
                    if (refusal := refused_read(place)) is not None and row_reason(row) != classify_collector_error(refusal):
                        # WHY: provenance: nothing is known of the content of evidence that the system did not let this program read.
                        row = unreadable_path_record(name, place, refusal, subject_ko="이 파일을")
                        place = Path(row.path)
                        if os.path.normcase(str(place)) in named:
                            continue
                    if not says_incomplete(row) and any(source == place for source, _reason in notes):
                        # WHY: provenance: the reader of the database already said that this file is damaged, and how far it was read.
                        continue
                    told.add(os.path.normcase(str(place)))
                    if says_incomplete(row):
                        named.add(os.path.normcase(str(place)))
                    makers = owners(place) if says_unread(row) else (system_file_owner(place),)
                    if any(makers) and kind not in makers:
                        passed.append(named_in_passing(row))
                        continue
                yield row
        except Exception as exc:
            failure = exc
    for source, reason_ko in notes:
        if os.path.normcase(str(source)) in named:
            continue
        yield failed_source_record(name, source, reason_ko, reason=REASON_PARTLY_READ)
    if failure is None or not isinstance(failure, StageCancelled):
        for source, error in watch.unread(lambda path, head: needs_file(kind, path) and begins_wrong(path, head)):
            refused.add(os.path.normcase(str(source)))
            if named.isdisjoint(os.path.normcase(str(place)) for place in (source, *source.parents)):
                refusal = unreadable_path_record(name, source, error, subject_ko="이 파일을")
                if needs_file(kind, source):
                    yield refusal
                else:
                    passed.append(named_in_passing(refusal))
        for place, (source, error) in watch.passed_over.items():
            if place not in refused | named:
                yield unreadable_path_record(name, source, error, subject_ko="이 파일을")
        for source, damaged in watch.damaged_starts():
            if os.path.normcase(str(source)) not in told | refused and not _cannot_be_damaged(kind, source):
                for row in damaged_start_rows(name, source, damaged=damaged):
                    if system_file_owner(source) in ("", kind):
                        yield row
                    else:
                        passed.append(named_in_passing(row))
    if failure is not None:
        raise failure


def _cannot_be_damaged(kind: str, place: Path) -> bool:
    """Whether a reader that finds no file of its format at ``place`` met no damage: the file is empty, or it is the record
    that Windows keeps of a recycled file under the extension of that file, or holds none (:func:`is_filler`)."""
    return is_empty_file(place) or is_companion_file(place) or is_filler(place) or kind != "windows-filesystem" and is_recycle_record(place)


MAX_PASSED_OVER = 1000


def _rows_past_refused_files(provider: object, root_path: Path, watch: ReadWatch) -> Iterator[Any]:
    """The rows of the collector. One that a file of the evidence ends (held open by another program, no permission, changed
    while it was read) is run again without that file, and gives the rows that it had not given yet.

    WHY: evidence completeness: Explorer holds its thumbnail caches on every running PC, and one of them cost the rows of all
    files behind it."""
    given = array("q")
    kinds: set[str] = set()
    while True:
        known, at, same = len(given), 0, True
        try:
            for row in provider.collect(root_path):  # type: ignore[attr-defined]
                key = hash((getattr(row, "artifact_type", ""), str(getattr(row, "path", ""))))
                if at < known and given[at] == key:
                    at += 1
                    continue
                if at < known:
                    same = False
                    break
                given.append(key)
                kinds.add(getattr(row, "artifact_type", ""))
                at = known = len(given)
                yield row
            if same:
                return
        except OSError as exc:
            # WHY: format: Windows names the file when it refuses to open it, not when it refuses to read a part of it.
            named = [(Path(exc.filename), exc)] if isinstance(exc.filename, str) and os.path.isfile(exc.filename) else []
            found = {os.path.normcase(os.path.abspath(path)): (path, error) for path, error in (*named, *watch.unread())}
            for path, _error in list(found.values()):
                # WHY: evidence completeness: a program holds the files of its folder together, so the others are asked for at once.
                with contextlib.suppress(OSError):
                    for beside in path.parent.iterdir():
                        place = os.path.normcase(os.path.abspath(beside))
                        if beside.suffix != path.suffix or place in found or not beside.is_file():
                            continue
                        if (refusal := refused_read(beside)) is not None:
                            found[place] = beside, refusal
            new = {place: item for place, item in found.items() if place not in watch.passed_over}
            if not new or len(watch.passed_over) >= MAX_PASSED_OVER:
                raise
            watch.passed_over.update(new)
            own = {hash((kind, text)) for kind in kinds for path, _error in new.values() for text in (str(path), str(path.resolve()))}
            given = array("q", (key for key in given if key not in own))
        if not same:
            # WHY: provenance: what is new in a second pass that does not repeat the first one cannot be told.
            raise list(watch.passed_over.values())[-1][1]


def collect_cached(provider: object, root_path: Path) -> list[object]:
    """Return ``provider.collect(root_path)`` cached by collector, root and evidence kind."""
    kind = str(getattr(provider, "collector_kind", "") or "").strip().lower()
    # Providers configured with non-default collector options (e.g. the
    # eventlog ``structure_rows``/``record_detail`` switches) expose an
    # ``options_key`` so differently-shaped collections never share a slot.
    options_key = str(getattr(provider, "options_key", "") or "")
    key = (f"{kind}|{options_key}" if options_key else kind, str(root_path), evidence_kind.get())
    with _collect_cache_lock:
        cached = _collect_cache.get(key)
        failure = _collect_failures.get(key)
    if cached is not None:
        return cached
    if failure is not None:
        raise failure
    # collect() may return a generator; materialize once so every caller of
    # the cached value sees the full list instead of an exhausted iterator.
    # WHY: evidence rows found before an error ride on the exception as PARTIAL_ROWS_ATTR so the caller can keep them.
    items: list[object] = []
    try:
        for item in collect_rows(provider, root_path):
            items.append(item)
    except Exception as exc:
        if items:
            setattr(exc, PARTIAL_ROWS_ATTR, items)
        with _collect_cache_lock:
            if len(_collect_failures) >= _COLLECT_CACHE_MAX_ENTRIES:
                _collect_failures.clear()
            _collect_failures[key] = exc
        raise
    with _collect_cache_lock:
        if len(_collect_cache) >= _COLLECT_CACHE_MAX_ENTRIES:
            _collect_cache.clear()
        _collect_cache[key] = items
    return items


def clear_collect_cache() -> None:
    with _collect_cache_lock:
        _collect_cache.clear()
        _collect_failures.clear()


def _builtin_providers() -> list[object]:
    return [
        GenericDocumentArtifactProvider(),
        AndroidApkProvider(),
        CloudExportProvider(),
        CloudSyncClientsProvider(),
        EmailArtifactsProvider(),
        # R5 L1 (communication and media apps)
        EmailClientsProvider(),
        LinuxSystemArtifactsProvider(),
        JournaldProvider(),
        MacOsSystemArtifactsProvider(),
        KnowledgeCProvider(),
        UnifiedLogProvider(),
        MediaImageProvider(),
        MemoryVolatilityProvider(),
        SyntheticMediaProvider(),
        MobileExportProvider(),
        P2PArtifactsProvider(),
        *(AiAgentProvider(kind) for kind in AI_AGENT_LABELS),
        KakaoTalkMacOsProvider(),
        KakaoTalkWindowsProvider(),
        KakaoTalkMemoryProvider(),
        WindowsBrowserArtifactsProvider(),
        WindowsRecentFilesProvider(),
        WindowsOsAccountProvider(),
        WindowsExecutionProvider(),
        WindowsFilesystemProvider(),
        WindowsEventLogProvider(),
        WindowsRegistryProvider(),
        WindowsRemoteAccessProvider(),
        WindowsMessengerProvider(),
        # R5 L1 (communication and media apps)
        WindowsMediaPlayersProvider(),
        WindowsPhoneLinkProvider(),
        WindowsSearchIndexProvider(),
        WindowsShellbagsProvider(),
        WindowsPrefetchProvider(),
        WindowsSystemArtifactsProvider(),
    ]


def plugin_search_dirs(env: Mapping[str, str] | None = None) -> list[Path]:
    """Directories scanned for out-of-tree ``*_provider.py`` provider plugins.

    ``RAPIDTRIAGE_PLUGIN_DIRS`` entries (os.pathsep-separated) are scanned first,
    then the user plugin dir ``~/.rapidtriage/plugins/``.
    """
    environ = env if env is not None else os.environ
    dirs: list[Path] = []
    seen: set[str] = set()
    for entry in str(environ.get(PLUGIN_DIRS_ENV, "")).split(os.pathsep):
        entry = entry.strip()
        if entry:
            dirs.append(Path(entry).expanduser())
    dirs.append(Path.home() / ".rapidtriage" / "plugins")
    deduped: list[Path] = []
    for directory in dirs:
        key = str(directory)
        if key not in seen:
            seen.add(key)
            deduped.append(directory)
    return deduped


def _load_plugin_module(path: Path):
    spec = importlib.util.spec_from_file_location(f"{PLUGIN_MODULE_PREFIX}{path.stem}", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot build a module spec for {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _is_provider_class(member: object, module_name: str) -> bool:
    return (
        inspect.isclass(member)
        and member.__module__ == module_name
        and isinstance(getattr(member, "collector_kind", None), str)
        and bool(str(member.collector_kind).strip())
        and callable(getattr(member, "supported", None))
        and callable(getattr(member, "collect", None))
    )


def plugin_provider_classes(env: Mapping[str, str] | None = None) -> list[type]:
    """Import ``*_provider.py`` plugin files and return contract-conforming classes.

    A plugin file that fails to import, or that defines no class with a non-empty
    string ``collector_kind`` plus callable ``supported()``/``collect()``, is
    skipped with a RuntimeWarning — provider enumeration never crashes on a bad
    plugin. See docs/rapidtriage-provider-sdk.md for the full contract.
    """
    classes: list[type] = []
    for directory in plugin_search_dirs(env):
        try:
            is_dir = directory.is_dir()
        except OSError:
            is_dir = False
        if not is_dir:
            continue
        for path in sorted(directory.glob(PLUGIN_FILE_PATTERN)):
            try:
                module = _load_plugin_module(path)
            except Exception as exc:
                warnings.warn(
                    f"skipping RapidTriage provider plugin {path}: import failed: {exc}",
                    RuntimeWarning,
                )
                continue
            found = [
                member
                for _, member in inspect.getmembers(module, inspect.isclass)
                if _is_provider_class(member, module.__name__)
            ]
            if not found:
                warnings.warn(
                    f"skipping RapidTriage provider plugin {path}: no class implements the provider contract "
                    "(collector_kind + supported() + collect())",
                    RuntimeWarning,
                )
                continue
            classes.extend(found)
    return classes


def plugin_providers(env: Mapping[str, str] | None = None) -> list[object]:
    """Instantiate plugin provider classes, skipping ones that fail to construct."""
    providers: list[object] = []
    for cls in plugin_provider_classes(env):
        try:
            providers.append(cls())
        except Exception as exc:
            warnings.warn(
                f"skipping RapidTriage provider plugin {cls.__module__}.{cls.__name__}: "
                f"construction failed: {exc}",
                RuntimeWarning,
            )
    return providers


def all_providers() -> list[object]:
    providers = _builtin_providers()
    seen = {str(getattr(provider, "collector_kind", "")).strip().lower() for provider in providers}
    for provider in plugin_providers():
        kind = str(getattr(provider, "collector_kind", "")).strip().lower()
        if not kind:
            continue
        if kind in seen:
            warnings.warn(
                f"skipping RapidTriage provider plugin {type(provider).__module__}.{type(provider).__name__}: "
                f"collector_kind '{kind}' is already registered",
                RuntimeWarning,
            )
            continue
        seen.add(kind)
        providers.append(provider)
    return providers


def artifact_collectors() -> dict[str, object]:
    collectors: dict[str, object] = {}
    for provider in all_providers():
        collector_kind = getattr(provider, "collector_kind", None)
        if collector_kind:
            collectors[str(collector_kind).strip().lower()] = provider
    return collectors


def get_artifact_collector(kind: str) -> object:
    normalized = kind.strip().lower()
    collectors = artifact_collectors()
    if normalized not in collectors:
        supported = ", ".join(sorted(collectors))
        raise KeyError(f"unsupported artifact collector kind: {kind} (supported: {supported})")
    return collectors[normalized]
