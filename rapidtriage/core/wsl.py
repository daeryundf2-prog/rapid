"""Advisory for runs that cross from WSL into a Windows drive."""

from __future__ import annotations

import logging
import os
import re
import sys
from pathlib import Path

LOGGER = logging.getLogger(__name__)
WSL_DRIVE_WARNING = (
    "Accessing a Windows drive through WSL /mnt/<drive> can slow file scans."
)


def _is_wsl() -> bool:
    if sys.platform != "linux":
        return False
    if os.environ.get("WSL_DISTRO_NAME") or os.environ.get("WSL_INTEROP"):
        return True
    try:
        version = (
            Path("/proc/version").read_text(encoding="utf-8", errors="replace").lower()
        )
    except OSError:
        return False
    return "microsoft" in version or "wsl" in version


def _drive_path(path: Path) -> str | None:
    try:
        absolute = path.expanduser().resolve().as_posix()
    except (OSError, RuntimeError):
        return None
    match = re.fullmatch(r"/mnt/([a-z])(?:/(.*))?", absolute, re.DOTALL)
    if match is None:
        return None
    return match[1].upper() + ":\\" + (match[2] or "").replace("/", "\\")


def _powershell_path(value: str | None, variable: str) -> str:
    if value is None:
        return variable
    # PowerShell recognizes typographic single quotes as delimiters too.
    return "'" + re.sub(r"['‘’‚‛]", lambda match: match[0] * 2, value) + "'"


def warn_wsl_drive_paths(
    input_path: Path,
    output_dir: Path | None,
    *,
    mode: str | None = None,
    read_only: bool = False,
    dry_run: bool = False,
) -> str | None:
    """Log the native PowerShell equivalent for drive paths and return it for doctor."""
    if not _is_wsl():
        return None
    source = _drive_path(input_path)
    destination = _drive_path(output_dir) if output_dir is not None else None
    if source is None and destination is None:
        return None

    args = ["python", "-m", "rapidtriage"]
    args.extend(["run"] if mode else ["doctor", "--input-path"])
    args.append(_powershell_path(source, "$InputPath"))
    if mode:
        args.extend(["--mode", mode])
    if read_only:
        args.append("--read-only")
    if dry_run:
        args.append("--dry-run")
    if output_dir is not None:
        args.extend(["--output-dir", _powershell_path(destination, "$OutputDir")])
    command = " ".join(args)
    LOGGER.warning(
        "%s In native Windows PowerShell, keep your other options and fill in any path variables: %s",
        WSL_DRIVE_WARNING,
        command,
    )
    return command
