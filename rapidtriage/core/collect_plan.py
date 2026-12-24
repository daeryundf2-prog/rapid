from __future__ import annotations

import datetime as dt
import os
import shutil
import stat
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from .audit import compute_sha256
from .input_root import InputRoot, resolve_input_root
from .link_safe_walk import RootLinkGuard, lstat_is_link

COLLECT_PLAN_VERSION = "1.0"
MAX_MATCHES_PER_TARGET = 50
DEFAULT_COLLECT_EXPORT_MAX_FILE_COUNT = 5000
DEFAULT_COLLECT_EXPORT_MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
BROAD_DIRECTORY_LABELS = {
    "Windows user profiles",
    "Registry hive directory",
    "macOS user profiles",
}


class CollectPlanError(ValueError):
    """Raised when a collect-plan request cannot be built."""


@dataclass(frozen=True)
class CollectTarget:
    category: str
    label: str
    relative_path: str
    kind: str
    artifact_kind: str
    recommended_action: str
    notes: str = ""


WINDOWS_TARGETS: tuple[CollectTarget, ...] = (
    CollectTarget(
        "EventLogs",
        "Windows EVTX log directory",
        "Windows/System32/winevt/Logs",
        "directory",
        "eventlog",
        "scan-or-import",
        "Binary EVTX files emit bounded native triage and recovery-candidate rows when recoverable; export XML/JSON/CSV with EvtxECmd, Hayabusa, Chainsaw, or Velociraptor for report-grade provider message rendering.",
    ),
    CollectTarget(
        "EventLogs",
        "External event log parser exports",
        "analysis/*event*",
        "glob",
        "eventlog",
        "import",
        "Use this for Hayabusa/Chainsaw/EvtxECmd/Velociraptor exports placed next to the mounted image.",
    ),
    CollectTarget(
        "AccountUsage",
        "Windows user profiles",
        "Users",
        "directory",
        "windows-os-account",
        "scan",
        "Profiles, NTUSER.DAT, UsrClass.dat, Recent items, browser data, and PowerShell history normally fan out below this path.",
    ),
    CollectTarget(
        "AccountUsage",
        "Registry hive directory",
        "Windows/System32/config",
        "directory",
        "windows-os-account",
        "scan-or-export",
        "SYSTEM/SOFTWARE/SAM/SECURITY hives support computer/account/timezone/current-control-set/service/mounted-device/LSA/privilege exports plus bounded hbin-aware native key-tree and deleted key/value candidate scans.",
    ),
    CollectTarget(
        "AccountUsage",
        "Per-user NTUSER.DAT hives",
        "Users/*/NTUSER.DAT",
        "glob",
        "windows-os-account",
        "scan-or-export",
        "User hives are high value for UserAssist, Run keys, ShellBags, typed paths, account settings, native key-tree pivots, and deleted key/value candidates.",
    ),
    CollectTarget(
        "BrowserHistory",
        "Chromium browser profiles",
        "Users/*/AppData/Local/*/*/User Data/*/History",
        "glob",
        "browser",
        "scan",
        "Chrome, Edge, Brave, and Chromium-style History SQLite databases are searched from user profiles.",
    ),
    CollectTarget(
        "BrowserHistory",
        "Firefox profiles",
        "Users/*/AppData/Roaming/Mozilla/Firefox/Profiles/*/places.sqlite",
        "glob",
        "browser",
        "scan",
        "Firefox places.sqlite contains history and download-related browsing context.",
    ),
    CollectTarget(
        "EvidenceOfExecution",
        "PowerShell PSReadLine history",
        "Users/*/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
        "glob",
        "windows-execution",
        "scan",
        "Fast signal for interactive commands, LotL behavior, staged downloads, and cleanup attempts.",
    ),
    CollectTarget(
        "EvidenceOfExecution",
        "Windows Prefetch directory",
        "Windows/Prefetch",
        "directory",
        "windows-prefetch",
        "scan",
        "Prefetch parsing provides executable hints, best-effort run counts, last run times, and referenced path pivots.",
    ),
    CollectTarget(
        "EvidenceOfExecution",
        "Amcache hive",
        "Windows/AppCompat/Programs/Amcache.hve",
        "file",
        "windows-execution",
        "export-or-import",
        "RapidTriage emits bounded native path/hash candidates and can import Amcache registry exports; export with a trusted parser for exact timestamps, hashes, publisher fields, and normalized execution rows.",
    ),
    CollectTarget(
        "EvidenceOfExecution",
        "SRUM database",
        "Windows/System32/sru/SRUDB.dat",
        "file",
        "windows-execution",
        "inventory-or-export",
        "Preserve SRUDB.dat for ESE header/hash/string/table-family pivots; export with SrumECmd or libesedb/esedbexport for full application resource and network usage rows.",
    ),
    CollectTarget(
        "SearchIndex",
        "Windows Search EDB",
        "ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.edb",
        "file",
        "windows-search-index",
        "inventory-or-export",
        "Preserve Windows.edb for ESE header/hash/string pivots; export CSV/JSON with WinSearchDBAnalyzer, ESEDatabaseView, or libesedb/esedbexport for normalized keyword-search rows.",
    ),
    CollectTarget(
        "SearchIndex",
        "Windows Search parser exports",
        "analysis/*search*",
        "glob",
        "windows-search-index",
        "import",
        "Place Windows Search CSV, JSON, JSONL, or NDJSON exports here to index paths, titles, URLs, and content snippets.",
    ),
    CollectTarget(
        "Persistence",
        "Task Scheduler XML tasks",
        "Windows/System32/Tasks",
        "directory",
        "windows-system",
        "scan",
        "Scheduled tasks provide persistence, execution, author, user SID, command, trigger, hidden/run-level, and suspicious-action risk clues.",
    ),
    CollectTarget(
        "Persistence",
        "Startup folders",
        "Users/*/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup",
        "glob",
        "recent-files",
        "scan",
        "Startup entries are quick persistence review targets.",
    ),
    CollectTarget(
        "Persistence",
        "WMI repository",
        "Windows/System32/wbem/Repository",
        "directory",
        "windows-system",
        "review",
        "Useful for WMI persistence; RapidTriage extracts bounded string pivots, but preserve it for dedicated WMI parser validation.",
    ),
    CollectTarget(
        "RemoteAccess",
        "Remote Desktop cache",
        "Users/*/AppData/Local/Microsoft/Terminal Server Client/Cache",
        "glob",
        "windows-remote-access",
        "review",
        "RDP cache artifacts can support remote-access review and screenshots/thumbnails workflows.",
    ),
    CollectTarget(
        "RemoteAccess",
        "Default RDP connection files",
        "Users/*/Documents/*.rdp",
        "glob",
        "windows-remote-access",
        "scan",
        "RDP files can expose full address, username hint, gateway host, display mode, and modified time.",
    ),
    CollectTarget(
        "RemoteAccess",
        "Remote-access application logs",
        "ProgramData/*/*log*",
        "glob",
        "docs",
        "search",
        "TeamViewer, AnyDesk, VPN, EDR, and support-tool logs often land under ProgramData vendor folders.",
    ),
    CollectTarget(
        "FileSystemTimeline",
        "Master File Table",
        "$MFT",
        "file",
        "windows-filesystem",
        "inventory-or-export",
        "Native $MFT files are hashed and scanned for bounded FILE header/path pivots; external CSV/JSON exports remain best for full timeline decoding.",
    ),
    CollectTarget(
        "FileSystemTimeline",
        "USN Journal",
        "$Extend/$UsnJrnl/$J",
        "file",
        "windows-filesystem",
        "inventory-or-export",
        "Native USN journal files are hashed and recoverable v2/v3 records are emitted; external parser exports remain best for full validation.",
    ),
    CollectTarget(
        "FileSystemTimeline",
        "Recycle Bin",
        "$Recycle.Bin",
        "directory",
        "recent-files",
        "scan",
        "Deleted-file names and paths are high-value triage clues.",
    ),
    CollectTarget(
        "FileSystemTimeline",
        "MFT/USN parser exports",
        "analysis/*",
        "glob",
        "windows-filesystem",
        "import",
        "Place MFT/USN CSV, JSON, JSONL, or NDJSON exports here for normalized filesystem timeline import.",
    ),
    CollectTarget(
        "CloudAndSync",
        "Common sync folders",
        "Users/*/*Drive*",
        "glob",
        "cloud-export",
        "scan",
        "OneDrive, Google Drive, iCloud Drive, and similar folders can hold synced evidence and metadata exports.",
    ),
)

MACOS_TARGETS: tuple[CollectTarget, ...] = (
    CollectTarget(
        "AccountUsage",
        "macOS user profiles",
        "Users",
        "directory",
        "macos-system",
        "scan",
        "User homes provide browser, quarantine, LaunchAgent, documents, downloads, and review context.",
    ),
    CollectTarget(
        "BrowserHistory",
        "Safari history databases",
        "Users/*/Library/Safari/History.db",
        "glob",
        "macos-system",
        "scan",
        "Safari History.db is normalized by macos-system when present.",
    ),
    CollectTarget(
        "BrowserHistory",
        "Chromium browser profiles",
        "Users/*/Library/Application Support/*/*/History",
        "glob",
        "macos-system",
        "scan",
        "Chrome, Edge, Brave, and Chromium-style profile databases are searched from user homes.",
    ),
    CollectTarget(
        "BrowserHistory",
        "Firefox profiles",
        "Users/*/Library/Application Support/Firefox/Profiles/*/places.sqlite",
        "glob",
        "macos-system",
        "scan",
        "Firefox places.sqlite contains history and download-related browsing context.",
    ),
    CollectTarget(
        "EvidenceOfExecution",
        "LaunchServices quarantine database",
        "Users/*/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2",
        "glob",
        "macos-system",
        "scan",
        "Quarantine events help trace downloaded files back to agents and origin URLs.",
    ),
    CollectTarget(
        "Persistence",
        "User LaunchAgents",
        "Users/*/Library/LaunchAgents",
        "glob",
        "macos-system",
        "scan",
        "User LaunchAgents are common persistence and auto-run targets.",
    ),
    CollectTarget(
        "Persistence",
        "System LaunchDaemons",
        "Library/LaunchDaemons",
        "directory",
        "macos-system",
        "scan",
        "System LaunchDaemons provide machine-wide persistence clues.",
    ),
    CollectTarget(
        "FileSystemTimeline",
        "User Trash folders",
        "Users/*/.Trash",
        "glob",
        "files",
        "scan",
        "Deleted-file staging area for user-level recovery and intent review.",
    ),
    CollectTarget(
        "RemoteAccess",
        "Remote login and shell history candidates",
        "Users/*/.*history",
        "glob",
        "docs",
        "search",
        "Shell history is useful for remote login, command execution, and cleanup review when present.",
    ),
    CollectTarget(
        "CloudAndSync",
        "macOS cloud and sync folders",
        "Users/*/Library/Mobile Documents",
        "glob",
        "cloud-export",
        "scan",
        "iCloud Drive and Mobile Documents can contain synchronized user evidence.",
    ),
    CollectTarget(
        "Messenger",
        "macOS KakaoTalk containers",
        "Users/*/Library/Containers/com.kakao.KakaoTalkMac*/Data",
        "glob",
        "kakaotalk-macos",
        "inventory",
        "Inventories KakaoTalk Mac DB candidates, SQLite openability, table/count metadata, WAL/SHM companions, and encrypted/custom-store blockers without exporting message content.",
    ),
)

PROFILE_TARGETS: Mapping[str, tuple[CollectTarget, ...]] = {
    "windows-core": WINDOWS_TARGETS,
    "macos-core": MACOS_TARGETS,
    "intrusion": tuple(
        target
        for target in WINDOWS_TARGETS + MACOS_TARGETS
        if target.category in {"EventLogs", "EvidenceOfExecution", "Persistence", "RemoteAccess", "AccountUsage", "SearchIndex"}
    ),
    "browser-history": tuple(
        target for target in WINDOWS_TARGETS + MACOS_TARGETS if target.category in {"BrowserHistory", "CloudAndSync"}
    ),
    "filesystem-timeline": tuple(
        target for target in WINDOWS_TARGETS + MACOS_TARGETS if target.category == "FileSystemTimeline"
    ),
    "full": WINDOWS_TARGETS + MACOS_TARGETS,
}


def supported_collect_profiles() -> tuple[str, ...]:
    return tuple(PROFILE_TARGETS.keys())


def build_collect_plan(root: Path | InputRoot, *, profile: str = "full", input_kind: str | None = None) -> dict[str, object]:
    return _build_collect_plan(root, profile, input_kind)


def _build_collect_plan(
    root: Path | InputRoot,
    profile: str,
    input_kind: str | None,
    *,
    export_globs: dict[str, list[Path]] | None = None,
) -> dict[str, object]:
    normalized_profile = profile.strip().lower()
    if normalized_profile not in PROFILE_TARGETS:
        supported = ", ".join(supported_collect_profiles())
        raise CollectPlanError(f"unsupported collect profile: {profile} (supported: {supported})")

    input_root = resolve_input_root(root, kind=input_kind)
    root_path = input_root.root_path
    if root_path.exists() and not root_path.is_dir():
        raise CollectPlanError("collect-plan expects a mounted/exported folder root, not an evidence container file")

    targets = [describe_target(root_path, target, export_globs=export_globs) for target in PROFILE_TARGETS[normalized_profile]]
    return {
        "command": "collect-plan",
        "schema_version": COLLECT_PLAN_VERSION,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "profile": normalized_profile,
        "root": str(root_path),
        "input_root": input_root.to_dict(),
        "summary": summarize_targets(targets),
        "targets": targets,
        "next_steps": build_next_steps(targets),
    }


def run_collect_export(
    root: Path | InputRoot,
    output_dir: Path,
    *,
    profile: str = "intrusion",
    input_kind: str | None = None,
    copy_files: bool = False,
    max_file_count: int = DEFAULT_COLLECT_EXPORT_MAX_FILE_COUNT,
    max_total_bytes: int = DEFAULT_COLLECT_EXPORT_MAX_TOTAL_BYTES,
    overwrite: bool = False,
) -> dict[str, object]:
    export_globs: dict[str, list[Path]] = {}
    plan = _build_collect_plan(root, profile, input_kind, export_globs=export_globs)
    root_path = Path(plan["root"])
    evidence_dir = output_dir / "evidence"
    output_dir.mkdir(parents=True, exist_ok=True)
    if copy_files:
        evidence_dir.mkdir(parents=True, exist_ok=True)

    entries: list[dict[str, object]] = []
    skipped: list[dict[str, object]] = []
    copied_bytes = selected_bytes = 0
    seen_sources: set[str] = set()

    guard = RootLinkGuard(root_path)
    for target in plan["targets"]:
        for folder in target.get("unreadable") or []:
            skipped.append(skip_record(target, source_path=Path(folder), reason="unreadable-directory"))
        if not bool(target.get("exists")):
            skipped.append(skip_record(target, reason="missing-target"))
            continue
        if target.get("label") in BROAD_DIRECTORY_LABELS:
            skipped.append(skip_record(target, reason="broad-directory-inventory-only"))
            continue

        def note_unreadable(path: Path, exc: OSError, target: Mapping[str, object] = target) -> None:
            if str(path) not in (target.get("unreadable") or []):
                skipped.append(skip_record(target, source_path=path, reason="unreadable-directory", error=str(exc)))

        for source_path in iter_target_export_files(target, export_globs, note_unreadable):
            if lstat_is_link(source_path):
                skipped.append(skip_record(target, source_path=source_path, reason="symlink-skipped"))
                continue
            if not guard.allows(source_path):
                # WHY: a folder link in evidence taken from another machine resolves to this machine's own files.
                skipped.append(skip_record(target, source_path=source_path, reason="outside-root-link"))
                continue
            source_key = str(source_path.resolve())
            if source_key in seen_sources:
                skipped.append(skip_record(target, source_path=source_path, reason="duplicate-source"))
                continue
            seen_sources.add(source_key)
            try:
                source_stat = source_path.stat()
            except OSError as exc:
                skipped.append(skip_record(target, source_path=source_path, reason="stat-failed", error=str(exc)))
                continue
            if not stat.S_ISREG(source_stat.st_mode):
                skipped.append(skip_record(target, source_path=source_path, reason="not-a-file"))
                continue
            if max_file_count and len(entries) >= max_file_count:
                skipped.append(skip_record(target, source_path=source_path, reason="max-file-count"))
                continue
            if max_total_bytes and selected_bytes + source_stat.st_size > max_total_bytes:
                skipped.append(skip_record(target, source_path=source_path, reason="max-total-bytes"))
                continue
            try:
                source_sha256 = compute_sha256(source_path)
            except OSError as exc:
                # WHY: a live hive or log another process holds is unreadable; the rest of the evidence is still exported.
                skipped.append(skip_record(target, source_path=source_path, reason="read-failed", error=str(exc)))
                continue

            relative_path = safe_relative(source_path, root_path)
            destination_path = evidence_dir / relative_path
            entry = {
                "category": target["category"],
                "artifact_kind": target["artifact_kind"],
                "target_label": target["label"],
                "source_path": str(source_path),
                "relative_path": relative_path,
                "destination_path": str(destination_path),
                "size": source_stat.st_size,
                "modified_at": dt.datetime.fromtimestamp(source_stat.st_mtime, dt.timezone.utc).isoformat(),
                "sha256": source_sha256,
                "copied": False,
            }
            if copy_files:
                if destination_path.exists() and not overwrite:
                    skipped.append(skip_record(target, source_path=source_path, reason="destination-exists"))
                    continue
                try:
                    destination_path.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(source_path, destination_path)
                    entry["destination_sha256"] = compute_sha256(destination_path)
                except OSError as exc:
                    skipped.append(skip_record(target, source_path=source_path, reason="copy-failed", error=str(exc)))
                    continue
                entry["copied"] = True
                entry["copy_verified"] = entry["destination_sha256"] == entry["sha256"]
                copied_bytes += source_stat.st_size
            else:
                skipped.append(skip_record(target, source_path=source_path, reason="dry-run"))
            selected_bytes += source_stat.st_size
            entries.append(entry)

    return {
        "command": "collect-export",
        "schema_version": COLLECT_PLAN_VERSION,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "profile": plan["profile"],
        "root": str(root_path),
        "output_dir": str(output_dir),
        "evidence_dir": str(evidence_dir),
        "safety": {
            "copy_files": copy_files,
            "max_file_count": max_file_count,
            "max_total_bytes": max_total_bytes,
            "overwrite": overwrite,
            "broad_directory_labels_skipped": sorted(BROAD_DIRECTORY_LABELS),
        },
        "summary": {
            "planned_target_count": plan["summary"]["target_count"],
            "present_target_count": plan["summary"]["present_count"],
            "selected_file_count": len(entries),
            "copied_file_count": sum(1 for entry in entries if entry.get("copied")),
            "skipped_count": len(skipped),
            "copied_bytes": copied_bytes,
            "copy_mismatch_count": sum(1 for entry in entries if entry.get("copy_verified") is False),
        },
        "plan": plan,
        "entries": entries,
        "skipped": skipped,
        "next_steps": [
            f"Re-ingest copied evidence with: rapidtriage run {evidence_dir} --mode hacking --read-only",
            "Review skipped rows before treating the export as complete.",
        ],
    }


def describe_target(
    root: Path, target: CollectTarget, *, export_globs: dict[str, list[Path]] | None = None
) -> dict[str, object]:
    base = {
        "category": target.category,
        "label": target.label,
        "relative_path": target.relative_path,
        "kind": target.kind,
        "artifact_kind": target.artifact_kind,
        "recommended_action": target.recommended_action,
        "notes": target.notes,
    }
    if target.kind == "glob":
        matches = sorted(root.glob(target.relative_path), key=lambda item: item.as_posix().lower())
        # WHY: the plan preview omits evidence beyond 50 matches. Export applies its own file and byte limits.
        if export_globs is not None:
            export_globs[target.relative_path] = matches
        visible_matches = [describe_path(match, root) for match in matches[:MAX_MATCHES_PER_TARGET]]
        base.update(
            {
                "path": str(root / target.relative_path),
                "exists": bool(matches),
                "match_count": len(matches),
                "matches": visible_matches,
                "truncated": len(matches) > MAX_MATCHES_PER_TARGET,
            }
        )
        if unreadable := unreadable_folders(root, target.relative_path):
            base["unreadable"] = unreadable
        return base

    path = root / target.relative_path
    base.update(describe_path(path, root))
    if unreadable := unreadable_folders(root, target.relative_path):
        base["unreadable"] = unreadable
    return base


def iter_target_export_files(
    target: Mapping[str, object], export_globs: Mapping[str, list[Path]], on_unreadable: Callable[[Path, OSError], None]
) -> Iterable[Path]:
    if target.get("kind") == "glob":
        for match in export_globs[str(target["relative_path"])]:
            yield from iter_exportable_files(match, on_unreadable)
        return
    if target.get("path"):
        yield from iter_exportable_files(Path(str(target["path"])), on_unreadable)


def iter_exportable_files(path: Path, on_unreadable: Callable[[Path, OSError], None]) -> Iterable[Path]:
    """Files at or below ``path``; a link (symlink, junction) is yielded itself and never followed."""
    pending = [path]
    while pending:
        current = pending.pop()
        try:
            if lstat_is_link(current) or not current.is_dir():
                yield current
                continue
            pending.extend(sorted(current.iterdir(), key=lambda item: item.name.lower(), reverse=True))
        except OSError as exc:
            on_unreadable(current, exc)


def skip_record(
    target: Mapping[str, object],
    *,
    reason: str,
    source_path: Path | None = None,
    error: str | None = None,
) -> dict[str, object]:
    record = {
        "category": target.get("category"),
        "artifact_kind": target.get("artifact_kind"),
        "target_label": target.get("label"),
        "source_path": str(source_path) if source_path else target.get("path"),
        "reason": reason,
    }
    if error:
        record["error"] = error
    return record


def describe_path(path: Path, root: Path) -> dict[str, object]:
    exists = path_exists(path)
    record: dict[str, object] = {
        "path": str(path),
        "relative_path": safe_relative(path, root),
        "exists": exists,
    }
    if not exists:
        return record
    try:
        stat_result = path.stat()
    except OSError:
        record["error"] = "stat-failed"
        return record
    if path.is_dir():
        record["path_kind"] = "directory"
        record["direct_child_count"] = count_direct_children(path)
    elif path.is_file():
        record["path_kind"] = "file"
        record["size"] = stat_result.st_size
    else:
        record["path_kind"] = "other"
    record["modified_at"] = dt.datetime.fromtimestamp(stat_result.st_mtime, dt.timezone.utc).isoformat()
    return record


def safe_relative(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def count_direct_children(path: Path) -> int | None:
    """Entries of ``path``; ``None`` when it cannot be listed (never 0: an unread folder is not an empty one)."""
    try:
        return sum(1 for _ in path.iterdir())
    except OSError:
        return None


def summarize_targets(targets: Sequence[Mapping[str, object]]) -> dict[str, object]:
    present = [target for target in targets if bool(target.get("exists"))]
    missing = [target for target in targets if not bool(target.get("exists"))]
    category_counts: dict[str, dict[str, int]] = {}
    artifact_counts: dict[str, dict[str, int]] = {}
    for target in targets:
        increment_summary(category_counts, str(target["category"]), bool(target.get("exists")))
        increment_summary(artifact_counts, str(target["artifact_kind"]), bool(target.get("exists")))
    return {
        "target_count": len(targets),
        "present_count": len(present),
        "missing_count": len(missing),
        "category_counts": category_counts,
        "artifact_kind_counts": artifact_counts,
        "missing_by_category": summarize_missing(missing),
    }


def increment_summary(summary: dict[str, dict[str, int]], key: str, exists: bool) -> None:
    if key not in summary:
        summary[key] = {"target_count": 0, "present_count": 0, "missing_count": 0}
    summary[key]["target_count"] += 1
    if exists:
        summary[key]["present_count"] += 1
    else:
        summary[key]["missing_count"] += 1


def summarize_missing(targets: Iterable[Mapping[str, object]]) -> dict[str, list[str]]:
    missing: dict[str, list[str]] = {}
    for target in targets:
        category = str(target["category"])
        missing.setdefault(category, []).append(str(target["label"]))
    return missing


def build_next_steps(targets: Sequence[Mapping[str, object]]) -> list[str]:
    present_artifacts = sorted({str(target["artifact_kind"]) for target in targets if target.get("exists")})
    steps = [
        "Review present targets before running heavy extraction; this plan does not copy evidence.",
        "Run rapidtriage run ROOT --mode hacking --read-only for a broad first pass after the plan looks correct.",
    ]
    if present_artifacts:
        steps.append("Focused collectors likely to produce rows: " + ", ".join(present_artifacts) + ".")
    if any(target.get("kind") == "glob" and target.get("truncated") for target in targets):
        steps.append("One or more glob targets were truncated in the plan; inspect the source folder directly before exporting.")
    return steps


def path_exists(path: Path) -> bool:
    """``path.exists()``, false for a path whose parent folder cannot be read (listed under ``unreadable``)."""
    try:
        return path.exists()
    except OSError:
        return False


def unreadable_folders(root: Path, relative_path: str) -> list[str]:
    """Folders on the way to ``relative_path`` (a path or glob) this user cannot list: evidence below them is not missing, it is unseen."""
    parts = PurePosixPath(relative_path).parts
    unreadable = []
    for depth in range(len(parts) + 1):
        for folder in [root] if depth == 0 else root.glob("/".join(parts[:depth])):
            try:
                if folder.is_dir():
                    with os.scandir(folder):
                        pass
            except PermissionError:
                unreadable.append(str(folder))
            except OSError:
                continue
    return unreadable
