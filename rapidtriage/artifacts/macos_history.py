"""macOS shell histories with their saved sessions, and the installation history.

Sources: ``/etc/bashrc_Apple_Terminal`` and ``/etc/zshrc_Apple_Terminal`` (SHELL_SESSION_DIR, one ``<session id>.history``
per Terminal window); plaso ``install_history.py`` (InstallHistory.plist)."""

from __future__ import annotations

import datetime as dt
import plistlib
from collections.abc import Iterator
from pathlib import Path
from xml.parsers.expat import ExpatError

from ..core.models import ArtifactRecord
from ._coverage import failed_source_record
from ._shared import hashed_source_or_refusal
from .linux import SHELL_HISTORY_NAMES, shell_history_rows

PARSER_VERSION = "macos-history-v1"
SESSION_FOLDERS = ((".bash_sessions", False), (".zsh_sessions", True))
INSTALL_HISTORY = ("Library", "Receipts", "InstallHistory.plist")
ROOT_HOMES = (("private", "var", "root"), ("var", "root"))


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
