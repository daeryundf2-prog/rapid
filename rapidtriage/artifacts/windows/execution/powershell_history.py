"""PSReadLine command history records."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import hashed_source_or_refusal
from ..antiforensics import redact_recovery_passwords
from ..common import caseless_glob, collect_user_homes
from .constants import (
    PARSER_VERSION,
    POWERSHELL_HISTORY,
    PROVIDER_NAME,
    SUSPICIOUS_COMMAND_TERMS,
)
from .values import path_modified_at


def powershell_history_entries(lines: Sequence[str]) -> Iterator[tuple[int, int, str]]:
    """Logical PSReadLine history entries with their 1-based physical line range.

    PSReadLine saves a multi-line command by ending every line but the last with
    a backtick; reading the file back drops that backtick and joins the lines
    with a newline (PSReadLine History.cs, ReadHistoryFile)."""
    parts: list[str] = []
    start = 0
    for number, line in enumerate(lines, start=1):
        if not parts:
            start = number
        if line.endswith("`"):
            parts.append(line[:-1])
            continue
        parts.append(line)
        yield start, number, "\n".join(parts)
        parts = []
    if parts:
        yield start, len(lines), "\n".join(parts)


def collect_powershell_history(root: Path) -> Iterable[ArtifactRecord]:
    return collect_user_homes(PROVIDER_NAME, root, _user_powershell_history)


def _user_powershell_history(user_root: Path) -> Iterable[ArtifactRecord]:
    """Every host's history: PSReadLine names the file ``<host name>_history.txt`` (console, ISE, VS Code)."""
    folder = user_root.joinpath(*POWERSHELL_HISTORY[:-1])
    for path in sorted(folder.glob(caseless_glob("*_history.txt")), key=lambda item: item.name.lower()):
        if path.is_file() and not path.is_symlink():
            yield from _history_file_rows(user_root, path)


def _history_file_rows(user_root: Path, path: Path) -> Iterable[ArtifactRecord]:
    source = hashed_source_or_refusal(PROVIDER_NAME, path, algorithms=("sha256",))
    if isinstance(source, ArtifactRecord):
        yield source
        return
    text = source.read().decode("utf-8", errors="replace")
    # WHY: file format: only CR and LF end a line; splitlines() also cuts a command at U+2028, U+0085 or form feed.
    lines = re.split(r"\r\n|\r|\n", text)
    if not lines[-1]:
        lines.pop()
    source_path = str(path.resolve())
    source_hashes = source.hashes
    modified_at = path_modified_at(path)
    for index, (first_line, last_line, command) in enumerate(powershell_history_entries(lines)):
        # A BitLocker recovery password typed on the command line (manage-bde -unlock
        # -RecoveryPassword ...) is masked before the row is built.
        command = redact_recovery_passwords(command.strip())
        if not command:
            continue
        risk_flags = [f"suspicious-command:{term}" for term in SUSPICIOUS_COMMAND_TERMS if term in command.lower()]
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="powershell-history-command",
            path=source_path,
            supported=True,
            details={
                "parser": "windows-powershell-history",
                "parser_version": PARSER_VERSION,
                "coverage_status": "parsed",
                "reportability": "triage",
                "source_path": source_path,
                "source_format": "text",
                "source_hashes": source_hashes,
                "source_index": index,
                "source_line_start": first_line,
                "source_line_end": last_line,
                "user": user_root.name,
                "command_line": command,
                "timestamp": modified_at,
                "timestamp_source": "history_file_modified_at",
                "risk_flags": risk_flags,
                "risk_score": min(100, len(risk_flags) * 25),
            },
        )
