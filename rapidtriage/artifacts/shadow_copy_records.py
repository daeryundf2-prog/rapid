"""The ``shadow-copy-records`` collector: records that only the old files of a volume shadow copy hold.

``windows-filesystem`` lists the files of a shadow copy that are gone or different now (``vss-file``) and an image
extraction keeps their content. This collector gives those files to the collectors of the present files and reports what
they find as ``shadow-copy-record`` rows: a type of its own, with the time of the shadow copy, never in the timeline.

WHY: evidence: most records of an old file are in the present file too, and counting them again would double them. A changed
file is therefore read a second time as it is now, and a record both have is left out.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import tempfile
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from functools import partial
from pathlib import Path, PurePosixPath

from ..core import collection_index
from ..core.models import ArtifactRecord
from ..core.task_labels import TASK_LABELS
from ..core.vss_store import (
    SHADOW_FILE_LOG_NAME,
    SHADOW_FILE_LOG_VERSION,
    vss_copy_folder,
)
from ._coverage import COLLECTION_ERROR_TYPE, isolated_rows, truncated_source_record
from .cloud_sync import CloudSyncClientsProvider
from .deleted_db_rows import DeletedDatabaseRowsProvider
from .windows.browser import WindowsBrowserArtifactsProvider
from .windows.eventlog import WindowsEventLogProvider
from .windows.execution import WindowsExecutionProvider
from .windows.prefetch import WindowsPrefetchProvider
from .windows.recent_files import WindowsRecentFilesProvider
from .windows.registry import WindowsRegistryProvider
from .windows.shellbags import WindowsShellbagsProvider

KIND = "shadow-copy-records"
RECORD_TYPE = "shadow-copy-record"
PARSER = "rapidtriage-shadow-copy-records"
PARSER_VERSION = "shadow-copy-records-v2"
COLLECTORS: tuple[Callable[[], object], ...] = (
    WindowsBrowserArtifactsProvider,
    CloudSyncClientsProvider,
    DeletedDatabaseRowsProvider,
    WindowsRecentFilesProvider,
    WindowsPrefetchProvider,
    WindowsEventLogProvider,
    WindowsRegistryProvider,
    WindowsShellbagsProvider,
    WindowsExecutionProvider,
)
MAX_FILE_BYTES = 512 << 20
MAX_WORK_BYTES = 2 << 30
MAX_ROWS_PER_COLLECTOR = 20_000
_MAX_TEXT = 1_000
_REPEATED = "repeated"

FILE_GONE, NOT_IN_PRESENT, NOT_COMPARED = "file-gone", "not-in-present-file", "not-compared"
_BASIS_KO = {
    FILE_GONE: "이 기록이 든 파일은 지금 볼륨에 없습니다",
    NOT_IN_PRESENT: "같은 파일이 지금도 있지만, 지금 파일에서 읽은 기록에는 이 내용이 없습니다",
    NOT_COMPARED: "지금 파일의 기록과 비교하지 못했습니다. 지금 파일에도 있을 수 있습니다",
}
_LOG_SUFFIXES = ("-wal", "-journal", ".log", ".log1", ".log2")
"""What SQLite and the registry keep next to a file and need to read it as it was."""
# WHY: no evidence reader here uses these, and they are most of what an uninstalled program leaves in a shadow copy.
_NOT_READ = frozenset(
    [".dll", ".exe", ".sys", ".msi", ".msp", ".cab", ".mui", ".cat", ".manifest", ".cer", ".crt", ".der", ".rtf", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".ico", ".svg", ".tif", ".mp3", ".mp4", ".avi", ".mov", ".wmv", ".amr", ".wav", ".zip", ".7z", ".rar", ".iso", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".ttf", ".otf", ".winmd", ".pdb", ".nls", ".tlb", ".chm", ".hlp", ".strings"]
)
RECORD_TYPES = frozenset({
    "browser-history", "browser-visit", "browser-download", "browser-search", "browser-bookmark", "browser-typed-url",
    "cloud-sync-account", "cloud-sync-file", "cloud-sync-event",
    "jumplist-entry", "recent-shortcut", "shell-shortcut",
    "prefetch-file", "eventlog-event",
    "registry-user-activity", "registry-office-mru", "registry-network-share", "registry-persistence-entry", "execution-pca",
    "shellbag-entry", "userassist-schema-entry", "bam-entry", "shimcache-entry", "amcache-entry",
    "sqlite-deleted-record",
})
"""Rows that are a record of their own; the others describe a file or sum up a collection."""
# WHY: provenance: what a record says. Two copies of a file also differ in offsets, hashes, counts and header fields, and a
# record that is in both would then count as found in the old one only.
_SAID = (
    "user", "user_profile", "user_sid", "browser", "profile", "url", "title", "host", "term", "target_path", "client", "account", "sync_root",
    "item_path", "item_id", "file_name", "operation", "sync_state", "log_local_time", "application_id_hash", "destlist_path",
    "destlist_last_modified_filetime", "entry_name", "target_created_at_filetime", "target_accessed_at_filetime", "target_modified_at_filetime",
    "header_executable_name", "header_prefetch_hash", "run_count", "last_run_filetimes", "provider_name", "channel", "event_id", "record_id",
    "timestamp_filetime", "key_path", "value_name", "activity_value", "share_path", "file_path", "last_opened_at", "command",
    "executable_path", "path", "decoded_name", "run_counter", "focus_count", "table_label", "rowid", "recovered_values", "lost_columns",
    "deleted_row_state",
)


@dataclass(frozen=True)
class _OldFile:
    path: str
    """With slashes, from the root of the volume."""
    status: str
    copy: Path | None
    present: Path | None
    modified: str


@dataclass
class _Shadow:
    created: str
    store: str
    files: dict[str, _OldFile] = field(default_factory=dict)
    """By case-folded path: every file that differs, also when its content was read from a newer shadow copy."""
    own: set[str] = field(default_factory=set)
    """The ones whose content belongs to this shadow copy first."""


def _old_files(root: Path) -> list[_Shadow]:
    folder = vss_copy_folder(root)
    log = folder / SHADOW_FILE_LOG_NAME
    if not log.is_file():
        return []
    shadows: dict[str, _Shadow] = {}
    with log.open(encoding="utf-8") as lines:
        if json.loads(next(lines, "{}")).get("log") != SHADOW_FILE_LOG_VERSION:
            return []
        for line in lines:
            row = json.loads(line)
            key = row["path"].casefold()
            present = root / row["current"]["path"] if row["current"] else None
            copy = folder / row["output_path"] if row["content"] == "copied" and not row["encrypted"] else None
            old = _OldFile(row["path"], row["status"], copy, present, row["modified"] or "")
            created = row["shadow_copy_created_at"]
            shadow = shadows.setdefault(created, _Shadow(created, row["store_identifier"]))
            shadow.store = row["store_identifier"]
            shadow.files[key] = old
            shadow.own.add(key)
            for other in row["also_in"]:
                shadows.setdefault(other, _Shadow(other, "")).files.setdefault(key, old)
    return sorted((shadow for shadow in shadows.values() if shadow.own), key=lambda shadow: shadow.created, reverse=True)


class _WorkTrees:
    """The files of one shadow copy as they were, and the changed ones as they are now, under the same paths."""

    def __init__(self, folder: Path, root: Path, shadow: _Shadow) -> None:
        self.old, self.now = folder / "old", folder / "now"
        self.root, self._shadow = root, shadow
        self._created = datetime.fromisoformat(shadow.created.replace("Z", "+00:00")).timestamp() if shadow.created else 0.0
        self.basis: dict[str, str] = {}
        """By the case-folded path of the main file: how its records are compared."""
        self.sources: dict[str, tuple[str, _OldFile | None]] = {}
        """By case-folded path in the trees: the copied file that was read and its entry in the list."""
        self.left_out: Counter[str] = Counter()
        self._bytes = 0
        self.old.mkdir()
        self.now.mkdir()
        for main in dict.fromkeys(self.main_name(shadow.files[key].path) for key in sorted(shadow.own)):
            self._add(main)

    def main_name(self, path: str) -> str:
        """The file that ``path`` belongs to when it is a log of another one, else itself."""
        suffix = next((item for item in _LOG_SUFFIXES if path.casefold().endswith(item)), "")
        main = path[: len(path) - len(suffix)]
        return main if suffix and (main.casefold() in self._shadow.files or (self.root / main).is_file()) else path

    def _add(self, main: str) -> None:
        folded = main.casefold()
        suffix = PurePosixPath(folded).suffix
        if suffix in _NOT_READ or "kakao" in folded or (folded.startswith("windows/prefetch/") and suffix != ".pf"):
            return
        listed = self._shadow.files.get(main.casefold())
        body = self._as_it_was(main)
        if body is None:
            if listed is None or listed.copy is None:
                self.left_out["no-content"] += 1
            return
        if suffix == ".evtx" and self._same_events(body, listed):
            self.left_out["same-events"] += 1
            return
        logs = {main + suffix: self._as_it_was(main + suffix) for suffix in _LOG_SUFFIXES}
        unknown = [name for name in logs if (entry := self._shadow.files.get(name.casefold())) is not None and entry.copy is None]
        parts = {main: body, **{name: path for name, path in logs.items() if path is not None}}
        if not all(self._copy(path, self.old / name) for name, path in parts.items()):
            for name in parts:
                (self.old / name).unlink(missing_ok=True)
            return
        self.left_out["log-unknown"] += bool(unknown)
        for name, path in parts.items():
            self.sources[name.casefold()] = str(path), self._shadow.files.get(name.casefold())
        if listed is not None and listed.status == "deleted":
            self.basis[main.casefold()] = FILE_GONE
            return
        present = listed.present if listed is not None else self.root / main
        self.basis[main.casefold()] = NOT_COMPARED
        if present is not None and present.is_file() and self._copy(present, self.now / main):
            for suffix in _LOG_SUFFIXES:
                log = present.with_name(present.name + suffix)
                if log.is_file() and not self._copy(log, self.now / (main + suffix)):
                    return
            self.basis[main.casefold()] = NOT_IN_PRESENT

    @staticmethod
    def _same_events(old: Path, listed: _OldFile | None) -> bool:
        """Whether every event of an old log is in the present one, which is told without decoding any."""
        if listed is None or listed.present is None:
            return False
        try:
            return _event_records(old) <= _event_records(listed.present)
        except OSError:
            return False

    def _as_it_was(self, path: str) -> Path | None:
        """The content of ``path`` at the time of the shadow copy: the old copy, or the present file when it is not listed as different."""
        listed = self._shadow.files.get(path.casefold())
        if listed is not None:
            return listed.copy
        present = self.root / path
        try:
            # WHY: provenance: a file written after the shadow copy that is not listed was not there then.
            return present if present.is_file() and present.stat().st_mtime <= self._created else None
        except OSError:
            return None

    def _copy(self, source: Path, target: Path) -> bool:
        try:
            size = source.stat().st_size
            if size > MAX_FILE_BYTES or self._bytes + size > MAX_WORK_BYTES:
                self.left_out["limit"] += 1
                return False
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
        except OSError:
            self.left_out["not-readable"] += 1
            return False
        self._bytes += size
        return True


class ShadowCopyRecordsProvider:
    name = "shadow-copy-records"
    collector_kind = KIND
    description = "Records that only the old files of volume shadow copies hold"
    target_platform = "windows"

    def __init__(self) -> None:
        self.collection_notes: list[str] = []

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        self.collection_notes = []
        for shadow in _old_files(root):
            with tempfile.TemporaryDirectory(prefix="rapidtriage-oldfiles-", dir=collection_index.snapshot_scratch_directory(root, root)) as folder:
                # WHY: provenance: the collectors give a resolved path, and it is replaced in their rows.
                trees = _WorkTrees(Path(folder).resolve(), root, shadow)
                self._note_left_out(shadow, trees.left_out)
                present_too: Counter[str] = Counter()
                for make in COLLECTORS if trees.basis else ():
                    provider = make()
                    label = TASK_LABELS.get(str(provider.collector_kind), str(provider.collector_kind))  # type: ignore[attr-defined]
                    yield from isolated_rows(
                        self.name, vss_copy_folder(root), partial(self._records, provider, trees, shadow, present_too),
                        subject_ko=f"쉐도 복사본({shadow.created})의 옛 파일을 '{label}'(으)로",
                    )
                self._note_present_too(shadow, present_too)

    def _note_present_too(self, shadow: _Shadow, present_too: Counter[str]) -> None:
        repeated = present_too.pop(_REPEATED, 0)
        if any(present_too.values()):
            kinds = ", ".join(f"{label} {count:,}개" for label, count in present_too.items() if count)
            self.collection_notes.append(f"쉐도 복사본({shadow.created})의 옛 파일과 지금 파일에 똑같이 있는 기록은 넣지 않았습니다: {kinds}.")
        if repeated:
            self.collection_notes.append(f"쉐도 복사본({shadow.created})의 옛 파일 안에서 같은 내용이 되풀이된 기록 {repeated:,}개는 한 번씩만 넣었습니다.")

    def _note_left_out(self, shadow: _Shadow, left_out: Counter[str]) -> None:
        reasons = {
            "no-content": "옛 내용을 꺼내지 못해 읽지 않았습니다",
            "limit": f"크기 상한(파일 하나 {MAX_FILE_BYTES >> 20} MiB, 모두 {MAX_WORK_BYTES >> 30} GiB)을 넘어 읽지 않았습니다",
            "not-readable": "복사하지 못해 읽지 않았습니다",
            "same-events": "이벤트 로그의 모든 이벤트가 지금 파일에도 있어 넣지 않았습니다",
            "log-unknown": "함께 쓰던 로그(WAL, LOG)의 그때 내용을 알 수 없어, 마지막 변경이 빠졌을 수 있습니다",
        }
        self.collection_notes += [
            f"쉐도 복사본({shadow.created})의 옛 파일 {count:,}개: {reasons[reason]}." for reason, count in left_out.items() if count
        ]

    def _records(self, provider: object, trees: _WorkTrees, shadow: _Shadow, present_too: Counter[str]) -> Iterator[ArtifactRecord]:
        # WHY: a module-level import of the evidence collection would cycle: the package imports this module.
        from . import collect_rows

        kind = str(provider.collector_kind)  # type: ignore[attr-defined]
        label = TASK_LABELS.get(kind, kind)
        present: set[bytes] = set()
        cut = False
        if NOT_IN_PRESENT in trees.basis.values():
            for record in collect_rows(provider, trees.now):
                assert isinstance(record, ArtifactRecord)
                cut |= bool(record.details.get("truncated"))
                if record.artifact_type in RECORD_TYPES:
                    present.add(_content(record, trees.now))
        seen: set[bytes] = set()
        given = same = repeated = 0
        for record in collect_rows(provider, trees.old):
            assert isinstance(record, ArtifactRecord)
            if record.artifact_type == COLLECTION_ERROR_TYPE:
                reason = str(record.details.get("reason_ko") or record.details.get("error") or "")
                self.collection_notes.append(f"쉐도 복사본({shadow.created})의 옛 파일 {_original(record.path, trees.old)}: {reason}")
                continue
            if record.artifact_type not in RECORD_TYPES:
                continue
            content = _content(record, trees.old)
            if content in present:
                same += 1
                continue
            if content in seen:
                repeated += 1
                continue
            seen.add(content)
            if given == MAX_ROWS_PER_COLLECTOR:
                yield truncated_source_record(
                    self.name, vss_copy_folder(trees.root), f"쉐도 복사본({shadow.created})의 '{label}' 기록은 "
                    f"{MAX_ROWS_PER_COLLECTOR:,}개까지만 목록에 넣었습니다. 나머지는 옛 파일을 직접 여세요.", rows_read=given,
                )
                return
            given += 1
            yield self._row(record, kind, trees, shadow, cut=cut)
        present_too[label] += same
        present_too[_REPEATED] += repeated

    def _row(self, record: ArtifactRecord, kind: str, trees: _WorkTrees, shadow: _Shadow, *, cut: bool) -> ArtifactRecord:
        original = _original(record.path, trees.old)
        read, listed = trees.sources.get(original.casefold(), ("", None))
        basis = trees.basis.get(trees.main_name(original).casefold(), NOT_COMPARED)
        if cut and basis == NOT_IN_PRESENT:
            basis = NOT_COMPARED
        details = _without_tree(record.details, trees.old)
        when, when_kind = _time(details)
        path = read or str(vss_copy_folder(trees.root))
        return ArtifactRecord(
            provider=self.name,
            artifact_type=RECORD_TYPE,
            path=path,
            supported=True,
            details={
                "parser": PARSER,
                "parser_version": PARSER_VERSION,
                "source_path": path,
                "source_format": "vss-file",
                "shadow_copy_created_at": shadow.created,
                "store_identifier": shadow.store,
                "record_kind": kind,
                "record_kind_label": TASK_LABELS.get(kind, kind),
                "record_type": record.artifact_type,
                "record_time": when,
                "record_time_kind": when_kind,
                "record_summary": _summary(details),
                "original_path": "\\" + original.replace("/", "\\"),
                "shadow_file_status": listed.status if listed is not None else "",
                "comparison": basis,
                "record": _short(details),
                "evidence_note": f"{shadow.created}에 만든 쉐도 복사본의 옛 파일에서 읽은 기록이며 지금의 기록이 아닙니다. {_BASIS_KO[basis]}.",
            },
        )


def _event_records(path: Path) -> set[bytes]:
    """The size, number and time of every record of an event log (EVTX: magic, size, record identifier, time written)."""
    if path.stat().st_size > MAX_FILE_BYTES:
        raise OSError("too large")
    data = path.read_bytes()
    return {data[match.end() : match.end() + 20] for match in re.finditer(rb"\*\*\x00\x00", data)}


def _original(path: str, tree: Path) -> str:
    """The path on the volume of a file below ``tree``."""
    try:
        return Path(path).relative_to(tree).as_posix()
    except ValueError:
        return Path(path).name


def _without_tree(value: object, tree: Path) -> object:
    """``value`` with the paths of the temporary tree as paths of the volume."""
    if isinstance(value, str):
        return value.replace(str(tree) + "/", "").replace(str(tree) + "\\", "").replace(str(tree), "") if str(tree) in value else value
    if isinstance(value, Mapping):
        return {str(key): _without_tree(item, tree) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_without_tree(item, tree) for item in value]
    return value


def _content(record: ArtifactRecord, tree: Path) -> bytes:
    """What the record says, without where it was read from."""
    details = record.details
    said = {key: details[key] for key in _SAID if details.get(key) not in (None, "")}
    # WHY: format: a registry key has one time for all its values, so a value is not another one because the key changed.
    if details.get("timestamp_label") != "last_written":
        said["timestamp"] = details.get("timestamp")
    text = json.dumps([record.artifact_type, _original(record.path, tree).casefold(), _without_tree(said, tree)], sort_keys=True, default=str)
    return hashlib.blake2b(text.encode("utf-8", "surrogatepass"), digest_size=16).digest()


def _time(details: object) -> tuple[str, str]:
    from ..core.timeline.detail_events import explicit_row_timestamp

    found = explicit_row_timestamp(details) if isinstance(details, Mapping) else None
    return (str(found[0]), str(found[1])) if found else ("", "")


_SUMMARY_KEYS = (
    "raw_preview", "display_name", "title", "url", "target_path", "file_name", "executable_name", "header_executable_name", "operation_label",
    "account", "key_path", "value_name", "event_id", "name",
)


def _summary(details: object) -> str:
    assert isinstance(details, Mapping)
    found = [str(details[key]) for key in _SUMMARY_KEYS if details.get(key) not in (None, "", [], {})]
    return found[0][:400] if details.get("raw_preview") else " · ".join(dict.fromkeys(found))[:400]


def _short(details: object) -> dict[str, object]:
    """The fields of the record; a long text is cut and a long list or table is left out."""
    assert isinstance(details, Mapping)
    kept: dict[str, object] = {}
    for key, value in details.items():
        if value in (None, "", [], {}):
            continue
        if isinstance(value, str):
            kept[key] = value if len(value) <= _MAX_TEXT else f"{value[:_MAX_TEXT]}… (전체 {len(value):,}자)"
        elif not isinstance(value, (list, dict)) or len(json.dumps(value, ensure_ascii=False, default=str)) <= _MAX_TEXT:
            kept[key] = value
    return kept
