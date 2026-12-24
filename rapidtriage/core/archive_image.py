from __future__ import annotations

import shutil
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from .disk_image import (
    load_raw_image_stage_checkpoint,
    raw_image_source_signature,
    write_raw_image_stage_checkpoint,
)
from .e01 import (
    collect_tool_preflight,
    command_record,
    describe_source_integrity,
    extraction_coverage_warnings,
)
from .extraction_failures import set_aside_previous_extraction
from .process_bounds import run_bounded_command

ARCHIVE_IMAGE_SUFFIXES = (".iso", ".dmg", ".wim", ".swm")
ARCHIVE_IMAGE_TOOLS = ("7zz", "7z", "bsdtar")
ARCHIVE_IMAGE_STAGE_CHECKPOINT_NAME = "rapidtriage-archive-image-stage-status.json"
CommandRunner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]
ToolResolver = Callable[[str], str | None]


class ArchiveImageExtractionError(RuntimeError):
    """Raised when an ISO/DMG/WIM-style image cannot be extracted."""


@dataclass(frozen=True)
class ArchiveImageExtractionResult:
    source_path: Path
    stage_dir: Path
    extract_dir: Path
    tool: str
    command: tuple[str, ...]
    source_integrity: dict[str, object] = field(default_factory=dict)
    tool_preflight: tuple[dict[str, object], ...] = ()
    command_history: tuple[dict[str, object], ...] = ()
    warnings: tuple[str, ...] = ()
    commercial_grade_ready: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "command": "archive-image-extract",
            "source_path": str(self.source_path),
            "stage_dir": str(self.stage_dir),
            "extract_dir": str(self.extract_dir),
            "tool": self.tool,
            "extract_command": list(self.command),
            "tools": list(ARCHIVE_IMAGE_TOOLS),
            "source_integrity": self.source_integrity,
            "tool_preflight": list(self.tool_preflight),
            "command_history": list(self.command_history),
            "warnings": list(self.warnings),
            "commercial_grade_ready": self.commercial_grade_ready,
            "commercial_grade_blockers": [
                "Archive/optical extraction relies on external extractor behavior and needs format-specific validation.",
                "DMG/WIM/SWM edge cases, encrypted images, and malformed image corpora are not fully native validated.",
            ],
            "safety": {
                "read_only_source": True,
                "writes_to_stage_dir_only": True,
                "fallback": "Mount/export the image read-only with platform or forensic tooling and scan that folder.",
            },
        }


def is_archive_image_path(path: Path) -> bool:
    return path.suffix.lower() in ARCHIVE_IMAGE_SUFFIXES


def resolve_archive_image_tool(
    suffix: str,
    *,
    tool_resolver: ToolResolver = shutil.which,
) -> str | None:
    normalized_suffix = suffix.lower()
    for tool in ("7zz", "7z"):
        if tool_resolver(tool) is not None:
            return tool
    if normalized_suffix == ".iso" and tool_resolver("bsdtar") is not None:
        return "bsdtar"
    return None


def missing_archive_image_tools(
    suffix: str,
    *,
    tool_resolver: ToolResolver = shutil.which,
) -> list[str]:
    if resolve_archive_image_tool(suffix, tool_resolver=tool_resolver):
        return []
    if suffix.lower() == ".iso":
        return ["7zz or 7z or bsdtar"]
    return ["7zz or 7z"]


def default_runner(command: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return run_bounded_command(command)


def extract_archive_image_to_directory(
    image_path: Path,
    stage_dir: Path,
    *,
    runner: CommandRunner = default_runner,
    tool_resolver: ToolResolver = shutil.which,
) -> ArchiveImageExtractionResult:
    source_path = image_path.expanduser().resolve()
    if not source_path.is_file():
        raise ArchiveImageExtractionError(f"archive image not found: {source_path}")
    if not is_archive_image_path(source_path):
        raise ArchiveImageExtractionError(f"unsupported archive image extension: {source_path.name}")

    tool_preflight = collect_tool_preflight(ARCHIVE_IMAGE_TOOLS, runner=runner, tool_resolver=tool_resolver)
    tool = resolve_archive_image_tool(source_path.suffix, tool_resolver=tool_resolver)
    if tool is None:
        joined = ", ".join(missing_archive_image_tools(source_path.suffix, tool_resolver=tool_resolver))
        raise ArchiveImageExtractionError(
            f"{source_path.suffix.upper().lstrip('.')} direct input requires external extraction tools: {joined}. "
            "Install 7-Zip/bsdtar or mount/export the image first."
        )

    stage = stage_dir.expanduser().resolve()
    extract_dir = stage / "filesystem"
    checkpoint_path = stage / ARCHIVE_IMAGE_STAGE_CHECKPOINT_NAME
    signature = raw_image_source_signature((source_path,))
    command_history: list[dict[str, object]] = []
    if load_raw_image_stage_checkpoint(checkpoint_path).get("source_signature") != signature:
        # WHY: files another image left in this folder would be reported as this evidence.
        try:
            moved = set_aside_previous_extraction(stage, extract_dir, [checkpoint_path])
        except OSError as exc:
            raise ArchiveImageExtractionError(
                f"the files of an earlier extraction in {extract_dir} could not be set aside: {exc}. Choose another output folder."
            ) from exc
        if moved is not None:
            command_history.append({"stage": "previous-extraction-set-aside", "moved_to": str(moved)})
    write_raw_image_stage_checkpoint(checkpoint_path, {"source_signature": signature})
    extract_dir.mkdir(parents=True, exist_ok=True)

    if tool == "bsdtar":
        command = (tool, "-xf", str(source_path), "-C", str(extract_dir))
    else:
        command = (tool, "x", "-y", f"-o{extract_dir}", str(source_path))

    result = runner(command)
    command_history.append(command_record("archive-image-extract", command, result))
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip()
        raise ArchiveImageExtractionError(f"{tool} failed for archive image: {detail}")

    return ArchiveImageExtractionResult(
        source_path=source_path,
        stage_dir=stage,
        extract_dir=extract_dir,
        tool=tool,
        command=command,
        source_integrity=describe_source_integrity(source_path),
        tool_preflight=tuple(tool_preflight),
        command_history=tuple(command_history),
        warnings=(
            "Archive image extraction is tool-orchestrated; validate mounted/exported results before report conclusions.",
            *extraction_coverage_warnings({}, (), None, command_history),
        ),
    )
