"""Execution-trace indicators: Prefetch / Amcache / ShimCache / BAM / SRUM (catalogue: Windows §3)."""

from __future__ import annotations

import datetime as dt
import re
from collections import defaultdict
from collections.abc import Iterator

from ...artifacts.windows.prefetch import prefetch_executable_entry
from .base import (
    PERSISTENCE_MARKERS,
    FlagContext,
    RowRef,
    RowView,
    Rule,
    RuleResult,
    as_list,
    base_name,
    evidence,
    extension,
    parse_time,
    register,
    select,
    split_windows_path,
    suspicious_command,
    under_system_dir,
    user_writable_marker,
)
from .registry import removable_letters, removable_or_network, squirrel_autostart

# WHY: the Prefetch header format holds 30 UTF-16 units: 29 characters of the executable's name and the terminator.
PREFETCH_NAME_LENGTH = 29
PREFETCH = select(types={"prefetch-file"}, kinds={"windows-prefetch"})
# WHY: artifact types of a hive (``*-schema-*``) and of a .reg export (``*-entry``) -> the source they belong to.
TRACE_SOURCES = {
    "prefetch-file": "prefetch",
    "amcache-schema-row": "amcache",
    "amcache-entry": "amcache",
    "shimcache-schema-entry": "shimcache",
    "shimcache-entry": "shimcache",
    "bam-schema-entry": "bam",
    "bam-entry": "bam",
    "recent-apps-entry": "recent-apps",
}
SUPERFETCH_PATH = "superfetch-path-candidate"
RUNNABLE_EXTENSIONS = frozenset({"exe", "com", "scr", "bat", "cmd", "ps1", "msi"})
TRACES = select(types=TRACE_SOURCES, kinds={"windows-prefetch", "windows-execution", "windows-registry"})
# WHY: Amcache and ShimCache artifacts record files Windows has seen, a SuperFetch path is a string of an undocumented
# format without a time or a count; the other sources record runs.
PRESENCE_SOURCES = frozenset({"amcache", "shimcache"})
RUN_TRACES = select(types=[name for name, source in TRACE_SOURCES.items() if source not in PRESENCE_SOURCES], kinds=TRACES.kinds)
PRESENCE_TRACES = select(types=[name for name, source in TRACE_SOURCES.items() if source in PRESENCE_SOURCES] + [SUPERFETCH_PATH], kinds=TRACES.kinds)
SUSPICIOUS_EXEC_MARKERS = (
    "\\temp\\",
    "\\tmp\\",
    "\\appdata\\roaming\\",
    "\\downloads\\",
    "\\users\\public\\",
    "\\$recycle.bin\\",
)
SYSTEM_BINARIES = (
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "services.exe",
    "smss.exe",
    "wininit.exe",
    "winlogon.exe",
    "lsm.exe",
    "spoolsv.exe",
    "taskhost.exe",
    "taskhostw.exe",
    "conhost.exe",
    "dllhost.exe",
    "rundll32.exe",
    "cmd.exe",
    "powershell.exe",
)
SYSTEM_BINARY_DIRS = ("windows\\system32\\", "windows\\syswow64\\", "windows\\winsxs\\", "windows\\servicing\\")


def _prefetch_name(row: RowView) -> str:
    # WHY: RowView.text strips spaces that can distinguish executable names in Prefetch evidence.
    name = row.get("executable_hint", "header_executable_name", "filename_executable_hint")
    return name if isinstance(name, str) else ""


def prefetch_executable_path(row: RowView) -> str:
    """The executable's own path among a Prefetch row's referenced files (``""`` when not listed).

    Uses ``executable_reference_path`` (picked by the parser from *every* decoded path, before
    the 1,000-entry inline cap), then the decoded file-metrics entries (``referenced_files[].path``)
    and the inline ``referenced_paths`` list (rows of older parser versions). A 29-unit UTF-16
    header name is a prefix match; an ``.exe``/``.com``/``.scr`` candidate is preferred.
    """
    name = _prefetch_name(row)
    if not name:
        return ""
    text = row.text("executable_reference_path")
    if not text:
        decoded = [item.get("path") for item in as_list(row.get("referenced_files")) if isinstance(item, dict)]
        text = prefetch_executable_entry(name, [*decoded, *as_list(row.get("referenced_paths"))])
    if not text:
        return ""
    start = text.find("\\")
    return text[start:] if start > 0 else text


def trace_path(row: RowView) -> str:
    if row.type == "prefetch-file":
        return prefetch_executable_path(row)
    return row.text("executable_path", "decoded_name", "display_path", "full_path", "path_candidate")


def trace_name(row: RowView) -> str:
    if row.type == "prefetch-file":
        return _prefetch_name(row).lower()
    return base_name(trace_path(row))


def source_label(row: RowView) -> str:
    return TRACE_SOURCES.get(row.type, row.type)


def suspicious_location(rule: Rule, path: str, ctx: FlagContext) -> str:
    """Why the place of ``path`` is suspicious (``""``: it is not, or the catalogue excludes it)."""
    lowered = "\\" + split_windows_path(path)[1]
    if not path or any(str(prefix).lower() in lowered for prefix in rule.param("exclude_markers", [])):
        return ""
    return user_writable_marker(path, SUSPICIOUS_EXEC_MARKERS) or removable_or_network(path, removable_letters(ctx))


@register("execution.suspicious_path")
class SuspiciousPath(Rule):
    """Executed from Temp/Downloads/AppData/Public/Recycle Bin or a removable drive."""

    selector = RUN_TRACES

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        path = trace_path(row)
        reason = suspicious_location(self, path, ctx)
        if not reason:
            return None
        return RuleResult(evidence(source=source_label(row), path=path, reason=reason, last_run_at=row.text("last_run_at", "timestamp")))


# WHY: an installer or Windows servicing unpacks its parts into a folder it names itself directly below Temp, in the
# format of a GUID (dismhost.exe) or of GetTempFileName ("GUMA150.tmp"); nobody chose that place for the file.
UNPACK_FOLDER = re.compile(r"\\te?mp\\(?:[^\\]*[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}?|[^\\]+\.tmp)\\")
SERVICING_DIRS = ("windows\\winsxs\\", "windows\\assembly\\")


def unpacked_by_a_program(path: str) -> bool:
    """The file lies in a generated folder directly below Temp, or in a component store of Windows."""
    rest = split_windows_path(path)[1]
    return rest.startswith(SERVICING_DIRS) or UNPACK_FOLDER.search("\\" + rest) is not None


class PresenceRule(Rule):
    """Reports a file once per source, whatever number of control sets, hive backups or Ag*.db files list it."""

    def __init__(self, params=None) -> None:
        super().__init__(params)
        self.found: dict[tuple[str, str, str], tuple[RowRef, dict[str, object], bool]] = {}

    def keep(self, row: RowView, path: str, facts: dict[str, object]) -> None:
        hive = row.path().replace("/", "\\").casefold()
        if row.type == SUPERFETCH_PATH:
            hive = hive.rpartition("\\")[0]
        current = hive.replace("\\regback\\", "\\")
        key = (source_label(row), current, path.casefold())
        known = self.found.get(key)
        # WHY: the hive in use is better evidence than its RegBack copy, whichever was read first.
        if known is None or (known[2] and hive == current):
            self.found[key] = (row.ref, facts, hive != current)


@register("execution.presence_suspicious_path")
class PresenceSuspiciousPath(PresenceRule):
    """A program file that was once in Temp/Downloads/AppData/Public/Recycle Bin or on a removable drive."""

    selector = PRESENCE_TRACES

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        path = trace_path(row)
        if row.type == SUPERFETCH_PATH and extension(path) not in RUNNABLE_EXTENSIONS:
            return None
        reason = suspicious_location(self, path, ctx)
        if reason and not unpacked_by_a_program(path):
            # WHY: the timestamp is the key's last write or the file's modification, and neither proves a run.
            times = {"timestamp": row.text("timestamp"), "timestamp_label": row.text("timestamp_label")}
            source = "superfetch" if row.type == SUPERFETCH_PATH else source_label(row)
            self.keep(row, path, evidence(source=source, path=path, reason=reason, **times))
        return None

    def finalize(self, ctx: FlagContext) -> Iterator[tuple[RowRef, RuleResult]]:
        for ref, facts, _backup in self.found.values():
            superfetch = facts["source"] == "superfetch"
            note = "SuperFetch 문자열 후보: 실행 시각과 횟수가 없음" if superfetch else "Amcache·ShimCache는 존재 흔적: 실행 증거가 아님"
            yield ref, RuleResult(facts, note=note)


@register("execution.runcount_spike")
class RunCountSpike(Rule):
    """All eight Prefetch run times within ``window_minutes``: a burst of repeated runs."""

    selector = PREFETCH

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if trace_name(row) in SYSTEM_BINARIES or under_system_dir(trace_path(row)):
            return None  # Windows components run in bursts by design
        times = sorted(moment for moment in (parse_time(value) for value in as_list(row.get("last_run_times"))) if moment is not None)
        minimum = int(self.param("min_runs", 8))
        if len(times) < minimum:
            return None
        span = times[-1] - times[0]
        if span > dt.timedelta(minutes=float(self.param("window_minutes", 60))):
            return None
        return RuleResult(
            evidence(executable=trace_name(row), run_count=row.get("run_count"), first=times[0], last=times[-1], runs_in_window=len(times)),
            note=f"최근 실행 {len(times)}회가 {int(span.total_seconds() // 60)}분 안에 몰림",
        )


@register("execution.name_mismatch")
class NameMismatch(Rule):
    """A Windows system binary name (svchost.exe, lsass.exe …) executed outside System32/SysWOW64."""

    selector = TRACES

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        path = trace_path(row)
        name = base_name(path)
        if name not in SYSTEM_BINARIES:
            return None
        _drive, rest = split_windows_path(path)
        if not rest or rest.startswith(SYSTEM_BINARY_DIRS) or "\\" not in rest:
            return None
        return RuleResult(evidence(source=source_label(row), name=name, path=path))


@register("execution.deleted_executable")
class DeletedExecutable(Rule):
    """Prefetch/Amcache/BAM executable absent from the file listing although its folder was listed."""

    selector = select(
        types=[name for name, source in TRACE_SOURCES.items() if source != "shimcache"], kinds=TRACES.kinds
    )
    needs = "file-listing"

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        path = trace_path(row)
        if not path or ctx.file_missing(path) is not True:
            return None
        return RuleResult(evidence(source=source_label(row), path=path), note="같은 폴더의 다른 파일은 목록에 있으나 이 실행 파일은 없음")


@register("execution.cross_mismatch")
class CrossMismatch(PresenceRule):
    """ShimCache executable outside Windows/Program Files with no Prefetch or Amcache entry of that name."""

    selector = TRACES

    def __init__(self, params=None) -> None:
        super().__init__(params)
        self.seen: set[str] = set()

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        source = source_label(row)
        if source == "shimcache":
            path = trace_path(row)
            if path.lower().endswith(".exe") and not under_system_dir(path) and not unpacked_by_a_program(path):
                self.keep(row, path, evidence(path=path))
        elif source in {"prefetch", "amcache"}:
            name = trace_name(row)
            if name:
                self.seen.add(name)
        return None

    def finalize(self, ctx: FlagContext) -> Iterator[tuple[RowRef, RuleResult]]:
        if not self.seen:
            return  # no Prefetch/Amcache at all (e.g. disabled on servers): nothing to compare
        for (_source, _hive, path), (ref, facts, _backup) in self.found.items():
            name = base_name(path)
            if name not in self.seen and name[:PREFETCH_NAME_LENGTH] not in self.seen:
                yield ref, RuleResult(facts, note="ShimCache에만 있음(Prefetch/Amcache 없음)")


@register("execution.srum_bulk_upload")
class SrumBulkUpload(Rule):
    """SRUM network usage row with BytesSent ≥ ``min_bytes_sent`` for an app outside ``allowed_apps``."""

    selector = select(prefixes=("srum-",))

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        sent = row.number("bytes_sent", "BytesSent")
        if sent is None or sent < float(self.param("min_bytes_sent", 500 * 1024 * 1024)):
            return None
        app = row.text("executable_path", "app_id", "application_name")
        lowered = app.lower()
        if any(str(item).lower() in lowered for item in self.param("allowed_apps", [])):
            return None
        return RuleResult(evidence(app=app, bytes_sent=int(sent), bytes_received=row.get("bytes_received"), timestamp=row.text("timestamp")))


@register("execution.multi_source")
class MultiSource(Rule):
    """Same executable path (outside Windows/Program Files) in Prefetch, Amcache and BAM: execution corroborated.

    The volume is left out: Prefetch and BAM name it as a device, Amcache by drive letter."""

    selector = TRACES

    def __init__(self, params=None) -> None:
        super().__init__(params)
        self.sources: dict[str, set[str]] = defaultdict(set)
        self.rows: dict[str, list[RowRef]] = defaultdict(list)

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if source_label(row) == "shimcache":
            return None
        path = trace_path(row)
        rest = split_windows_path(path)[1]
        if not rest or under_system_dir(path):
            return None
        self.sources[rest].add(source_label(row))
        self.rows[rest].append(row.ref)
        return None

    def finalize(self, ctx: FlagContext) -> Iterator[tuple[RowRef, RuleResult]]:
        minimum = int(self.param("min_sources", 3))
        for rest, sources in self.sources.items():
            if len(sources) >= minimum:
                for ref in self.rows[rest]:
                    yield ref, RuleResult(evidence(executable=base_name(rest), path=rest, sources=sorted(sources)), note="실행 신뢰도 보강 지표(의심 아님)")


# --- R5 L2: startup items (StartupApproved registry rows and Startup-folder files) ---------------

STARTUP_ITEMS = select(types={"startup-item"}, kinds={"windows-registry", "windows-system"})


@register("execution.startup_user_path")
class StartupUserPath(Rule):
    """An enabled (or state-unknown) startup item whose command/target is in a user-writable path,
    a script, encoded PowerShell or a LOLBin (StartupApproved rows joined with Run, Startup-folder files)."""

    selector = STARTUP_ITEMS

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if row.flag("enabled") is False:
            return None  # disabled in Task Manager: not run at logon
        command = row.text("command", "target_path")
        if not command:
            return None
        probe = "\\" + split_windows_path(command.strip('"').split('"')[0])[1]
        if any(str(marker).lower() in probe for marker in self.param("exclude_markers", [])):
            return None
        reasons = suspicious_command(command, PERSISTENCE_MARKERS)
        item_kind = row.text("item_kind")
        if item_kind == "script":
            reasons.append("시작프로그램 폴더의 스크립트")
        elif item_kind == "executable" and row.text("scope") == "user":
            # A file dropped straight into the user's Startup folder: the row's ``command`` is only
            # the file name, so the user-writable marker of the folder never reaches the probe.
            reasons.append("시작프로그램 폴더의 실행 파일")
        if not reasons:
            return None
        name = row.text("item_name", "value_name")
        if all(reason.startswith("사용자 쓰기 경로") for reason in reasons) and squirrel_autostart(
            name, command, list(self.param("squirrel_value_prefixes", []))
        ):
            return None
        # A StartupApproved\Run row whose command was joined from the Run value of the same name:
        # ``registry.run_user_path`` already flags that Run value at grade B, so this row (which adds
        # only the enabled state) is capped at C instead of double-counting one autostart as two B flags.
        from_run = row.text("startup_source").startswith("startup-approved-run") and row.flag("run_value_found") is True
        return RuleResult(
            evidence(
                item_name=name,
                command=command,
                startup_source=row.text("startup_source_label", "startup_source"),
                scope=row.text("scope"),
                reasons=reasons,
            ),
            note="같은 Run 값이 registry.run_user_path로 따로 표시됨(사용 상태 보강, C로 낮춤)" if from_run else None,
            grade="C" if from_run else None,
        )
