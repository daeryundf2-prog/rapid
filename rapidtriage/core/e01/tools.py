"""External tool preflight, probes, and command execution records."""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..process_bounds import child_timeout_seconds, run_bounded_command
from .contract import E01_REQUIRED_TOOLS, CommandRunner, ToolResolver
from .partitions import parse_mmls_partitions

TOOL_PREFLIGHT_PROFILES: dict[str, dict[str, object]] = {
    "ewfmount": {
        "purpose": "Expose E01/Ex01 evidence as a read-only raw image through libewf.",
        "package": "libewf",
        "version_commands": (("ewfmount", "--version"), ("ewfmount", "-V")),
        "install_hint": "Install libewf/ewf-tools, then verify `ewfmount` is on PATH.",
        "windows_hint": "On Windows, ewfmount is usually absent; a Sleuth Kit build with EWF support can read the image directly. WSL2 or a vendor export are alternatives.",
    },
    "mmls": {
        "purpose": "Enumerate partitions and filesystem offsets before recovery.",
        "package": "sleuthkit",
        "version_commands": (("mmls", "--version"), ("mmls", "-V")),
        "install_hint": "Install Sleuth Kit, then verify `mmls` is on PATH.",
        "windows_hint": "On Windows, the native Sleuth Kit win32 build works; WSL2 or a vendor export also work.",
    },
    "tsk_recover": {
        "purpose": "Recover files from the selected partition into the run output directory.",
        "package": "sleuthkit",
        "version_commands": (("tsk_recover", "--version"), ("tsk_recover", "-V")),
        "install_hint": "Install Sleuth Kit, then verify `tsk_recover` is on PATH.",
        "windows_hint": "On Windows, the native Sleuth Kit win32 build works; WSL2 or a vendor export also work.",
    },
}
E01_VALIDATION_TOOLS = ("ewfverify", "fls", "fsstat")


def missing_e01_tools(tool_resolver: ToolResolver = shutil.which) -> list[str]:
    return [tool for tool in E01_REQUIRED_TOOLS if tool_resolver(tool) is None]


def sleuthkit_direct_e01_probe(
    source_path: Path,
    *,
    runner: CommandRunner | None = None,
    tool_resolver: ToolResolver = shutil.which,
) -> subprocess.CompletedProcess[str] | None:
    """Return the ``mmls`` result when this Sleuth Kit build reads E01 directly.

    Sleuth Kit builds compiled with libewf can open EWF segment sets without an
    ``ewfmount`` FUSE layer. The probe runs ``mmls`` on the image itself; a zero
    return code with at least one parsed partition row means direct read works.
    Returns ``None`` when the probe is unavailable or the image is unreadable.
    """
    if tool_resolver("mmls") is None or tool_resolver("tsk_recover") is None:
        return None
    run_command = runner if runner is not None else default_runner
    try:
        result = run_command(["mmls", str(source_path)])
    except OSError:
        return None
    if result.returncode != 0:
        return None
    if not parse_mmls_partitions(result.stdout or ""):
        return None
    return result


def sleuthkit_direct_fs_probe(
    source_path: Path,
    *,
    additional_parts: Sequence[Path] = (),
    runner: CommandRunner | None = None,
    tool_resolver: ToolResolver = shutil.which,
) -> subprocess.CompletedProcess[str] | None:
    """Return the ``fsstat -o 0`` result when the image is a bare filesystem.

    Some images store a filesystem starting at sector 0 with no partition
    table (superfloppy layout or a carved/single-volume export). ``mmls``
    reports nothing to enumerate there; ``fsstat`` can still identify the
    filesystem so ``tsk_recover -o 0`` can recover it directly.
    """
    if tool_resolver("fsstat") is None or tool_resolver("tsk_recover") is None:
        return None
    run_command = runner if runner is not None else default_runner
    try:
        result = run_command(["fsstat", "-o", "0", str(source_path), *map(str, additional_parts)])
    except OSError:
        return None
    if result.returncode != 0:
        return None
    if "file system type" not in (result.stdout or "").lower():
        return None
    return result


def e01_preflight_summary(
    tool_preflight: Sequence[Mapping[str, object]],
    *,
    missing_tools: Sequence[str] | None = None,
) -> dict[str, object]:
    rows = list(tool_preflight)
    missing = list(missing_tools) if missing_tools is not None else [
        str(row.get("tool")) for row in rows if not row.get("available")
    ]
    available = [str(row.get("tool")) for row in rows if row.get("available")]
    version_missing = [
        str(row.get("tool"))
        for row in rows
        if row.get("available") and not row.get("version")
    ]
    status = "ready" if rows and not missing else "blocked"
    if status == "ready" and version_missing:
        status = "ready-version-unverified"
    remediation_steps = [
        str(TOOL_PREFLIGHT_PROFILES.get(tool, {}).get("install_hint") or f"Install {tool} and ensure it is on PATH.")
        for tool in missing
    ]
    if missing:
        remediation_steps.append("If this workstation cannot install the tools, mount/export the image read-only with a trusted forensic suite and scan the exported folder.")
    return {
        "profile_version": "e01-dependency-preflight-v2",
        "status": status,
        "required_tools": list(E01_REQUIRED_TOOLS),
        "available_tools": available,
        "missing_tools": missing,
        "available_count": len(available),
        "missing_count": len(missing),
        "version_unverified_tools": version_missing,
        "blocked": bool(missing),
        "direct_extract_ready": bool(rows and not missing),
        "remediation_steps": remediation_steps,
        "windows_guidance": [
            "A native Windows Sleuth Kit build with EWF support can read E01/Ex01 directly; otherwise use WSL2 with libewf+Sleuth Kit or scan a trusted read-only export folder.",
            "Keep the external mount/export log with the RapidForensic run output.",
        ],
        "fallback_strategy": "mount-or-export-first" if missing else "auto-extract-then-scan",
        "operator_message": (
            f"Missing E01 tools: {', '.join(missing)}. Install libewf/Sleuth Kit or mount/export first."
            if missing
            else "All required E01 tools are available; direct extraction can be attempted."
        ),
    }


def default_runner(command: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return run_bounded_command(command, encoding="utf-8")


def tsk_recover_timeout_seconds(partition_size_bytes: int | None) -> int:
    """Scale the recovery wall-clock bound to the selected partition size.

    The 3600s generic child timeout kills ``tsk_recover`` partway through
    multi-hundred-GB images (observed on a 126 GB E01: killed at 3600s with
    ~190k files written). Scale by a conservative 5 MiB/s minimum read+write
    throughput plus headroom; an explicit operator override via
    RAPIDTRIAGE_CHILD_TIMEOUT_SECONDS always wins.
    """
    if os.environ.get("RAPIDTRIAGE_CHILD_TIMEOUT_SECONDS", "").strip():
        return child_timeout_seconds()
    default = child_timeout_seconds()
    if not partition_size_bytes or partition_size_bytes <= 0:
        return default
    scaled = int(partition_size_bytes / (5 * 1024 * 1024)) + 600
    return max(default, scaled)


def run_sized_command(
    command: Sequence[str], size_bytes: int | None, *, runner: CommandRunner
) -> subprocess.CompletedProcess[str]:
    """Run a tool that reads ``size_bytes`` of an image; the default runner's time limit grows with them."""
    if runner is not default_runner:
        return runner(command)
    return run_bounded_command(command, timeout_seconds=tsk_recover_timeout_seconds(size_bytes), encoding="utf-8")


def collect_tool_preflight(
    tools: Sequence[str],
    *,
    runner: CommandRunner = default_runner,
    tool_resolver: ToolResolver = shutil.which,
) -> list[dict[str, object]]:
    preflight: list[dict[str, object]] = []
    for tool in tools:
        resolved = tool_resolver(tool)
        profile = TOOL_PREFLIGHT_PROFILES.get(tool, {})
        version_commands = profile.get("version_commands")
        if not isinstance(version_commands, tuple):
            version_commands = ((tool, "--version"),)
        row: dict[str, object] = {
            "tool": tool,
            "path": resolved,
            "available": resolved is not None,
            "version": None,
            "purpose": profile.get("purpose") or "External tool required by the selected evidence workflow.",
            "package": profile.get("package") or tool,
            "install_hint": profile.get("install_hint") or f"Install {tool} and ensure it is on PATH.",
            "windows_hint": profile.get("windows_hint") or "Install the tool natively on Windows when a build exists, or use WSL2 / a trusted mounted/exported evidence folder.",
            "version_command": list(version_commands[0]),
            "version_commands": [list(command) for command in version_commands],
            "remediation": None if resolved is not None else profile.get("install_hint") or f"Install {tool} and ensure it is on PATH.",
        }
        if resolved is not None:
            attempts: list[dict[str, object]] = []
            try:
                for command in version_commands:
                    command_list = list(command)
                    result = runner(command_list)
                    text = (result.stdout or result.stderr or "").strip().splitlines()
                    attempt = {
                        "command": command_list,
                        "returncode": result.returncode,
                        "preview": text[0] if text else "",
                    }
                    attempts.append(attempt)
                    if result.returncode == 0 and text:
                        row["version"] = text[0]
                        row["version_command"] = command_list
                        row["version_returncode"] = result.returncode
                        break
                else:
                    row["version_returncode"] = attempts[-1]["returncode"] if attempts else None
            except (OSError, IndexError) as exc:
                row["version_error"] = str(exc)
            row["version_attempts"] = attempts
        preflight.append(row)
    return preflight


def command_record(
    purpose: str,
    command: Sequence[str],
    result: subprocess.CompletedProcess[str],
    *,
    limit: int = 2000,
) -> dict[str, object]:
    return {
        "purpose": purpose,
        "command": list(command),
        "returncode": result.returncode,
        "stdout_preview": (result.stdout or "")[:limit],
        "stderr_preview": (result.stderr or "")[:limit],
    }


def unmount_e01_mount(
    mount_dir: Path,
    *,
    runner: CommandRunner = default_runner,
    tool_resolver: ToolResolver = shutil.which,
) -> None:
    if not mount_dir.exists():
        return
    if tool_resolver("umount") is not None:
        runner(["umount", str(mount_dir)])
    if tool_resolver("fusermount") is not None:
        runner(["fusermount", "-u", str(mount_dir)])
