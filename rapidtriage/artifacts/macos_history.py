"""macOS shell histories with their saved sessions, the installation history and the crontabs.

Sources: ``/etc/bashrc_Apple_Terminal`` and ``/etc/zshrc_Apple_Terminal`` (SHELL_SESSION_DIR, one ``<session id>.history``
per Terminal window); plaso ``install_history.py`` (InstallHistory.plist); crontab(1) of macOS (``/usr/lib/cron/tabs``,
a link to ``/private/var/at/tabs``) and crontab(5)."""

from __future__ import annotations

import datetime as dt
import plistlib
from collections.abc import Iterator
from pathlib import Path
from xml.parsers.expat import ExpatError

from ..core.models import ArtifactRecord
from ..core.triage_rules.antiforensics.unix_activity import MACOS_CHANGEABLE_DIRS
from ._coverage import failed_source_record
from ._shared import hashed_source_or_refusal
from .linux import (
    SHELL_HISTORY_NAMES,
    command_risk_flags,
    command_risk_score,
    hashed_text_lines,
    line_locator,
    parse_cron_line,
    shell_history_rows,
)
from .linux_units import in_root

PARSER_VERSION = "macos-history-v5"
SESSION_FOLDERS = ((".bash_sessions", False), (".zsh_sessions", True))
INSTALL_HISTORY = ("Library", "Receipts", "InstallHistory.plist")
ROOT_HOMES = (("private", "var", "root"), ("var", "root"))
# WHY: format rule (crontab(1) of macOS): the users' tables are in /usr/lib/cron/tabs, a link to /private/var/at/tabs;
# /etc/crontab (/private/etc/crontab) names the user to run as.
CRON_TABS = (("private", "var", "at", "tabs"), ("usr", "lib", "cron", "tabs"), ("var", "at", "tabs"))
SYSTEM_CRONTABS = (("private", "etc", "crontab"), ("etc", "crontab"))


def _record(provider: str, artifact_type: str, path: Path, hashes: dict[str, str], fields: dict[str, object], *, coverage: str = "parsed") -> ArtifactRecord:
    location = str(path.resolve())
    return ArtifactRecord(
        provider=provider,
        artifact_type=artifact_type,
        path=location,
        supported=True,
        details={
            "parser": artifact_type,
            "parser_version": PARSER_VERSION,
            "coverage_status": coverage,
            "reportability": "triage",
            "source_path": location,
            "source_hashes": hashes,
            **fields,
        },
    )


def root_home(root: Path) -> list[Path]:
    """The home of the root account, which does not lie below ``Users``."""
    return next(([path] for parts in ROOT_HOMES if (path := root.joinpath(*parts)).is_dir()), [])


def collect_shell_histories(home: Path, provider: str) -> Iterator[ArtifactRecord]:
    files = [(home / name, name, None, "") for name in SHELL_HISTORY_NAMES]
    for folder, zsh in SESSION_FOLDERS:
        directory = home / folder
        if directory.is_dir():
            # WHY: evidence completeness: a window that is still open keeps its commands in <session id>.historynew.
            names = sorted(path.name for path in directory.iterdir() if path.suffix in {".history", ".historynew"})
            files += [(directory / name, f"{folder}/{name}", zsh, name.rpartition(".")[0]) for name in names]
    for path, name, zsh, session in files:
        if not path.is_file():
            continue
        hashes, rows = yield from shell_history_rows(path, name, home.name, zsh=zsh, provider=provider)
        for row in rows:
            yield _record(provider, "macos-shell-history", path, hashes, {**row, "session_id": session})


def collect_install_history(root: Path, provider: str) -> Iterator[ArtifactRecord]:
    path = root.joinpath(*INSTALL_HISTORY)
    if not path.is_file():
        return
    source = hashed_source_or_refusal(provider, path, algorithms=("sha256",))
    if isinstance(source, ArtifactRecord):
        yield source
        return
    try:
        entries = plistlib.loads(source.read())
        if not isinstance(entries, list):
            raise ValueError("the top level is no array")
    except (ValueError, LookupError, AttributeError, RecursionError, ExpatError) as exc:
        yield failed_source_record(
            provider,
            path,
            f"설치 기록({path.name})을 해석하지 못했습니다({type(exc).__name__}: {str(exc)[:200]}). 원본 파일을 직접 확인하세요.",
            reason="install-history-unreadable",
            source_hashes=source.hashes,
        )
        return
    for index, entry in enumerate(entries):
        fields = entry if isinstance(entry, dict) else {}
        installed = fields.get("date")
        identifiers = fields.get("packageIdentifiers")
        yield _record(
            provider,
            "macos-install-history",
            path,
            source.hashes,
            {
                "source_index": index,
                "name": str(fields.get("displayName") or ""),
                "version": str(fields.get("displayVersion") or ""),
                "installed_at": installed.replace(tzinfo=dt.timezone.utc).isoformat() if isinstance(installed, dt.datetime) else "",
                "process_name": str(fields.get("processName") or ""),
                "package_identifiers": [str(item) for item in identifiers] if isinstance(identifiers, list) else [],
                "content_type": str(fields.get("contentType") or ""),
            },
            coverage="parsed" if fields else "partial",
        )


def collect_crontabs(root: Path, provider: str) -> Iterator[ArtifactRecord]:
    """One ``macos-cron-entry`` row per job of the users' crontabs and of ``/etc/crontab``."""
    seen: set[Path] = set()
    tables: list[tuple[Path, bool]] = []
    for parts in CRON_TABS:
        folder = in_root(root, root.joinpath(*parts))
        if folder is not None and folder.is_dir() and folder not in seen:
            seen.add(folder)
            tables += [(path, False) for path in sorted(folder.iterdir(), key=lambda item: item.name) if not path.name.startswith(".")]
    for parts in SYSTEM_CRONTABS:
        path = in_root(root, root.joinpath(*parts))
        if path is not None and path not in seen:
            seen.add(path)
            tables.append((path, True))
    for path, has_user_field in tables:
        if path.is_symlink() or not path.is_file():
            continue
        hashes, lines = yield from hashed_text_lines(path, provider=provider)
        for index, line in enumerate(lines):
            parsed = parse_cron_line(line, has_user_field=has_user_field)
            if not parsed:
                continue
            # WHY: evidence completeness: the folders anyone can write on macOS (/Users/Shared, /private/tmp) are the
            # ones the LaunchAgent rule names, not the Linux ones (/home, /dev/shm).
            flags = ["scheduled-command", *command_risk_flags(str(parsed["command"]), MACOS_CHANGEABLE_DIRS)]
            fields = {
                **line_locator(index),
                "owner": path.name,
                **parsed,
                "risk_flags": sorted(set(flags)),
                "risk_score": command_risk_score(flags),
            }
            yield _record(provider, "macos-cron-entry", path, hashes, fields)
