"""How a stored path is shown to a person: the evidence, then the path inside it.

``kim.dd › \\Users\\kim\\Documents\\퇴사 전 정리.docx`` instead of the place the extraction copied the file to.
A recovered file has the name and folder it had before it was deleted. Only the text changes: stored
rows, ids and the paths that files are opened by stay as they are. The console applies the same rule
to what ``console_view`` sends it (``frontend/src/utils/evidencePath.ts``).
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cached_property, lru_cache
from pathlib import Path, PureWindowsPath

from .extraction_failures.deleted_listing import deleted_log_path
from .extraction_failures.existing_listing import existing_log_path
from .extraction_failures.fat_listing import FAT_ENTRY_LOG_NAME
from .extraction_failures.stage_files import (
    DELETED_SWEEP_DIR,
    E01_EXTRACT_DIR_NAME,
    E01_LEGACY_EXTRACT_DIR_NAMES,
    SYSTEM_DIR_NAME,
    normalize_relative_key,
)
from .run_summary_file import recorded_path_here
from .zip_members import ARCHIVED_SOURCE_SEPARATOR

EVIDENCE_SEPARATOR = " › "
UNKNOWN_FOLDER = "(삭제 전 위치 기록 없음)"
UNREADABLE_FOLDER = "(삭제 전 위치 확인 불가, 복구 기록 일부 손상)"
_DELETED_PREFIX = f"{DELETED_SWEEP_DIR}/"
_STAGE_DIRS = ("_e01", "_disk_image", "_archive_image", "_virtual_disk")
_EXTRACT_DIRS = (E01_EXTRACT_DIR_NAME, *E01_LEGACY_EXTRACT_DIR_NAMES)


@dataclass(frozen=True)
class EvidencePath:
    """``path`` starts at the root of the evidence; ``recovered``: the file was deleted and is shown where it was."""

    evidence: str
    path: str
    member: str
    recovered: bool

    @property
    def name(self) -> str:
        last = self.member or self.path
        return last.replace("\\", "/").rstrip("/").rpartition("/")[2] or self.evidence

    @property
    def text(self) -> str:
        return EVIDENCE_SEPARATOR.join(part for part in (self.evidence, self.path, self.member) if part)


@dataclass(frozen=True)
class EvidenceDisplay:
    """The display rule of one run. ``roots``: the folders its stored paths start with."""

    evidence: str
    roots: tuple[str, ...]
    stage: str = ""

    @classmethod
    def for_run(cls, summary: Mapping[str, object]) -> EvidenceDisplay:
        """From the run summary, also of a run whose folder was moved or whose extracted files are gone."""
        source = summary.get("source")
        source = source if isinstance(source, Mapping) else {}
        root = str(source.get("analysis_root") or summary.get("root") or "")
        stage = str(source.get("stage_dir") or "")
        here = recorded_path_here(summary, root) if root else ""
        return cls(
            evidence=_last_name(str(source.get("source_path") or "") or root),
            roots=tuple(dict.fromkeys(text for text in (root, here) if text)),
            stage=recorded_path_here(summary, stage) if stage else "",
        )

    @classmethod
    def for_unfinished_run(cls, root: str, output_dir: Path) -> EvidenceDisplay:
        """Before the run has a summary: an image is read from the folder its files are extracted to."""
        for extracted in (output_dir / stage / name for stage in _STAGE_DIRS for name in _EXTRACT_DIRS):
            if extracted.is_dir():
                return cls(_last_name(root), (str(extracted),), str(extracted.parent))
        return cls(_last_name(root), (root,))

    def locate(self, stored: str) -> EvidencePath | None:
        """Where ``stored`` is in the evidence; ``None`` for a path outside the evidence of the run."""
        container, _, member = stored.partition(ARCHIVED_SOURCE_SEPARATOR)
        inside = self._inside(container)
        if inside is None:
            return None
        recovered = bool(self.stage) and inside.startswith(_DELETED_PREFIX)
        if recovered:
            leaf, colon, stream = inside.removeprefix(_DELETED_PREFIX).partition(":")
            inside = self._before_deletion(leaf) + colon + stream
        separator = "\\" if "\\" in container or container.startswith("/") and self.windows else "/"
        path = separator + inside.replace("/", separator) if inside else ""
        return EvidencePath(self.evidence, path, member, recovered)

    def show(self, stored: str) -> str:
        """``stored`` as a person reads it; a path outside the evidence is returned as it is."""
        found = self.locate(stored)
        return found.text if found else stored

    def show_in(self, text: str) -> str:
        """``text`` with each stored path in it as :meth:`show` gives it; such a path ends at a dash, a quote or the end."""
        for root in self.roots:
            place = r"(?:\\\\|[\\/])".join(map(re.escape, re.split(r"[\\/]", root.rstrip("\\/"))))
            text = re.sub(rf"{place}(?:[\\/].*?)?(?= — |['\"](?!\w)|\n|$)", lambda found: self.show(found[0].replace("\\\\", "\\")), text, flags=re.IGNORECASE)
        return text

    def name(self, stored: str) -> str:
        """The file name of ``stored`` alone, without the record number of a recovered copy."""
        found = self.locate(stored)
        return found.name if found else stored.replace("\\", "/").rstrip("/").rpartition("/")[2]

    def console_view(self) -> dict[str, object]:
        """``recovered``: the original paths of the extracted deleted files, by folder.

        A copy whose file name is ``<record>-<original name>`` is listed by its name alone, any other one
        as ``[copy, original name]``."""
        folders: dict[str, list[object]] = {}
        recovered, issues = self._recovered
        for copy, original in recovered.values():
            folder, slash, name = original.rpartition("/")
            folders.setdefault(folder + slash, []).append(copy if copy.partition("-")[2] == name else [copy, name])
        return {
            "evidence": self.evidence,
            "roots": list(self.roots),
            "extracted": bool(self.stage),
            "windows": self.windows,
            "recovered": folders,
            **({"recovery_log_issues": issues} if issues else {}),
        }

    @cached_property
    def windows(self) -> bool:
        """Whether the evidence is named as Windows names it, also on Linux and macOS: the run was made on Windows, or
        its image holds an NTFS or FAT volume (the built-in reader left its log of the files there)."""
        if any(PureWindowsPath(root).drive for root in self.roots):
            return True
        logs = (existing_log_path(Path(self.stage)), _logs(self.stage)[1]) if self.stage else ()
        return any(log.is_file() for log in logs)

    def _inside(self, container: str) -> str | None:
        text = container.replace("\\", "/")
        for root in self.roots:
            prefix = root.replace("\\", "/").rstrip("/")
            if text[: len(prefix)].casefold() == prefix.casefold() and text[len(prefix) : len(prefix) + 1] in ("", "/"):
                return text[len(prefix) :].strip("/")
        # WHY: the search index stores paths from the evidence root ("\Users\x", source_paths.expand_evidence_path).
        return text.lstrip("/") if container.startswith("\\") and not container.startswith("\\\\") else None

    @cached_property
    def _recovered(self) -> tuple[Mapping[str, tuple[str, str]], dict[str, list[int]]]:
        return _recovered_files(self.stage, *_log_times(self.stage)) if self.stage else ({}, {})

    def _before_deletion(self, leaf: str) -> str:
        recovered, issues = self._recovered
        known = recovered.get(normalize_relative_key(leaf))
        if known:
            return known[1]
        number, dash, name = leaf.partition("-")
        return f"{UNREADABLE_FOLDER if issues else UNKNOWN_FOLDER}/{name if dash and name and number.isdigit() else leaf}"


def _last_name(path: str) -> str:
    return PureWindowsPath(path).name or path.rstrip("\\/") or path


def _logs(stage: str) -> tuple[Path, Path]:
    return deleted_log_path(Path(stage)), Path(stage) / SYSTEM_DIR_NAME / FAT_ENTRY_LOG_NAME


def _log_times(stage: str) -> tuple[int, ...]:
    return tuple(os.stat(log).st_mtime_ns if log.is_file() else 0 for log in _logs(stage))


@lru_cache(maxsize=4)
def _recovered_files(stage: str, *_revision: int) -> tuple[Mapping[str, tuple[str, str]], dict[str, list[int]]]:
    """``(copy name, original path)`` of each extracted deleted file, by the key of its copy name."""
    found: dict[str, tuple[str, str]] = {}
    issues: dict[str, list[int]] = {}
    for log in _logs(stage):
        if not log.is_file():
            continue
        with log.open("rb") as lines:
            for number, line in enumerate(lines, 1):
                try:
                    row = json.loads(line)
                except (ValueError, RecursionError):
                    row = None
                if not isinstance(row, dict):
                    issues.setdefault(log.name, []).append(number)
                    continue
                copy = row.get("output_path") or row.get("listed_path") or ""
                source = row.get("source_path")
                if not isinstance(copy, str) or (source is not None and not isinstance(source, str)):
                    issues.setdefault(log.name, []).append(number)
                    continue
                if copy.startswith(_DELETED_PREFIX) and source:
                    leaf = copy.removeprefix(_DELETED_PREFIX)
                    found[normalize_relative_key(leaf)] = (leaf, source.strip("/"))
    return found, issues
