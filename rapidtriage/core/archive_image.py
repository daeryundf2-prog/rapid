from __future__ import annotations

import os
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from .e01 import (
    collect_tool_preflight,
    command_record,
    default_runner,
    describe_source_integrity,
)
from .e01.contract import CommandRunner, ToolResolver
from .failures import missing_tools_error
from .image_parts import swm_problem

ARCHIVE_IMAGE_SUFFIXES = (".iso", ".dmg", ".wim", ".swm")
ARCHIVE_IMAGE_TOOLS = ("7zz", "7z", "bsdtar")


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
    extraction_notes: tuple[str, ...] = ()
    """What of the image is missing, in Korean, for the run report."""
    extraction_status: str = "complete"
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
            "extraction_notes_ko": list(self.extraction_notes),
            "extraction_status": self.extraction_status,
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


def _replace_tree(fresh: Path, current: Path) -> None:
    """Put ``fresh`` in the place of ``current``, whose folders may be read-only as the image stored them."""
    retired = Path(tempfile.mkdtemp(prefix="replaced-", dir=current.parent))
    current.rename(retired / current.name)
    fresh.rename(current)
    for folder, names, _files in os.walk(retired):
        for name in names:
            path = os.path.join(folder, name)
            if not os.path.islink(path):
                os.chmod(path, 0o700)
    shutil.rmtree(retired, ignore_errors=True)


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
        missing = missing_archive_image_tools(source_path.suffix, tool_resolver=tool_resolver)
        error = ArchiveImageExtractionError(
            f"{source_path.suffix.upper().lstrip('.')} direct input requires external extraction tools: "
            f"{', '.join(missing)}. Install 7-Zip/bsdtar or mount/export the image first."
        )
        raise missing_tools_error(error, missing)

    stage = stage_dir.expanduser().resolve()
    extract_dir = stage / "filesystem"
    stage.mkdir(parents=True, exist_ok=True)
    extract_dir.mkdir(parents=True, exist_ok=True)
    fresh = next(extract_dir.iterdir(), None) is None
    # WHY: evidence provenance: files an earlier image left in this folder would be reported as files of this one.
    target_dir = extract_dir if fresh else Path(tempfile.mkdtemp(prefix="filesystem-", dir=stage))

    if tool == "bsdtar":
        command = (tool, "-xf", str(source_path), "-C", str(target_dir))
    else:
        command = (tool, "x", "-y", f"-o{target_dir}", str(source_path))

    result = runner(command)
    command_history = [command_record("archive-image-extract", command, result)]
    extracted = any(path.is_file() for path in target_dir.rglob("*"))
    warnings = ["Archive image extraction is tool-orchestrated; validate mounted/exported results before report conclusions."]
    notes = [problem] if (problem := swm_problem(source_path)) else []
    status = "complete"
    if result.returncode != 0:
        detail = (result.stderr or "").strip() or (result.stdout or "").strip()
        if not (fresh and extracted):
            if not fresh:
                shutil.rmtree(target_dir, ignore_errors=True)
            raise ArchiveImageExtractionError(" ".join((*notes, f"{tool} failed for archive image: {detail}")))
        # WHY: 7-Zip and bsdtar go on after a damaged entry of the evidence image and only then end with an error code.
        status = "partial"
        warnings.append(f"{tool} ended with code {result.returncode}: files of the image are missing or incomplete. {detail[:1000]}")
        notes.append(f"{tool}이 오류로 끝나 이미지의 파일 일부가 없거나 잘려 있을 수 있습니다(종료 코드 {result.returncode}).")
    elif not extracted:
        status = "empty"
        warnings.append(
            f"{tool} reported success but wrote no file: the image is empty or damaged, or {tool} does not read its file system "
            "(bsdtar reads no UDF)."
        )
    if not fresh:
        _replace_tree(target_dir, extract_dir)
        warnings.append("Files an earlier extraction had left in this output folder were removed; only this image's files are here.")

    return ArchiveImageExtractionResult(
        source_path=source_path,
        stage_dir=stage,
        extract_dir=extract_dir,
        tool=tool,
        command=command,
        source_integrity=describe_source_integrity(source_path),
        tool_preflight=tuple(tool_preflight),
        command_history=tuple(command_history),
        warnings=tuple(warnings),
        extraction_notes=tuple(notes),
        extraction_status=status,
    )
