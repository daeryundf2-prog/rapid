from __future__ import annotations

import os
import re
from collections.abc import Iterable
from pathlib import Path, PurePosixPath, PureWindowsPath

from .local_paths import lexically_within, names_remote_or_device


class AmbiguousEvidencePathError(ValueError):
    """A path written from the evidence root names different files under two roots of the run."""


def expand_evidence_path(raw_path: str, evidence_roots: Iterable[Path], *, missing_under: Path | None = None) -> str:
    """The full path of ``\\Users\\x``, a path written from the evidence root as the search index stores it.

    ``container::member`` keeps its member. Any other path, and one that names nothing below the roots, is
    returned as it is (on Windows, where it names no drive, below ``missing_under`` when given); whether the
    result may be read is still decided by the caller's own root check.
    """
    container, separator, member = str(raw_path or "").partition("::")
    tail = _rooted_tail(container)
    roots = list(evidence_roots)
    if not tail or (os.name != "nt" and any(lexically_within(container, str(root)) for root in roots)):
        return raw_path
    found: list[Path] = []
    for root in dict.fromkeys(Path(root).expanduser().resolve() for root in roots):
        try:
            candidate = root.joinpath(*tail).resolve()
            if is_relative_to(candidate, root) and candidate not in found and candidate.exists():
                found.append(candidate)
        except (OSError, ValueError):
            continue
    if len(found) > 1:
        raise AmbiguousEvidencePathError(raw_path)
    if not found and missing_under is not None and os.name == "nt":
        found.append(missing_under.joinpath(*tail))
    return f"{found[0]}{separator}{member}" if found else raw_path


def _rooted_tail(text: str) -> list[str]:
    """Names of a path that starts at a root without naming its drive or share; ``[]`` for any other path."""
    if not text.startswith(("\\", "/")) or text[1:2] in ("\\", "/"):
        return []
    parts = PureWindowsPath(text).parts[1:]
    return [] if any(":" in part for part in parts) else list(parts)


def candidate_source_paths(raw_path: str, allowed_roots: Iterable[Path]) -> list[Path]:
    """Return safe source-path candidates for absolute, relative, and Windows-style paths.

    "~" is kept as recorded: it is the home of a user of the evidence or a part of a name, never the home of the examiner."""
    text = str(raw_path or "").strip()
    if not text:
        return []

    given_roots = [Path(root).expanduser() for root in allowed_roots]
    roots = [root.resolve() for root in given_roots]
    candidates: list[Path] = []
    requested = Path(text)
    # WHY: a path in an evidence row belongs to the source computer; only roots the run itself reads from are looked up.
    foreign = names_remote_or_device(text) and not any(lexically_within(text, str(root)) for root in (*given_roots, *roots))

    def add(path: Path) -> None:
        try:
            resolved = path.resolve()
        except OSError:
            return
        if resolved not in candidates:
            candidates.append(resolved)

    if foreign:
        windows_tail = windows_path_tail(text)
        for root in roots if windows_tail else ():
            add(root.joinpath(*windows_tail))
    elif requested.is_absolute():
        add(requested)
        # A drive-letter Windows path is only absolute on Windows hosts; the
        # recorded path still needs mapping into extracted/mounted evidence
        # trees on every platform.
        windows_tail = windows_path_tail(text)
        if windows_tail:
            for root in roots:
                add(root.joinpath(*windows_tail))
    else:
        normalized = text.replace("\\", "/")
        windows_tail = windows_path_tail(text)
        for root in roots:
            if windows_tail:
                add(root.joinpath(*windows_tail))
            add(root / normalized)
        add(Path(normalized))

    return candidates


def resolve_source_path_in_roots(raw_path: str, allowed_roots: Iterable[Path]) -> Path:
    roots = [Path(root).expanduser().resolve() for root in allowed_roots]
    for candidate in candidate_source_paths(raw_path, roots):
        if any(is_relative_to(candidate, root) for root in roots):
            return candidate
    text = str(raw_path or "").strip()
    return Path(text) if names_remote_or_device(text) else Path(text).resolve()


def source_path_resolution_diagnostics(
    raw_path: str, allowed_roots: Iterable[Path], *, withhold_outside_roots: bool = False
) -> dict[str, object]:
    """Where ``raw_path`` was looked for under ``allowed_roots``.

    ``withhold_outside_roots`` (server roots configured): a candidate outside the
    roots gets no path and is never checked, so a refusal does not reveal whether
    a file outside the roots exists (``exists``/``is_file``/``path`` are ``None``).
    """
    roots = [Path(root).expanduser().resolve() for root in allowed_roots]
    candidate_rows: list[dict[str, object]] = []
    for candidate in candidate_source_paths(raw_path, roots):
        matched_roots = [str(root) for root in roots if is_relative_to(candidate, root)]
        if withhold_outside_roots and not matched_roots:
            candidate_rows.append(
                {"path": None, "inside_allowed_roots": False, "matched_roots": [], "exists": None, "is_file": None}
            )
            continue
        try:
            exists = candidate.exists()
            is_file = candidate.is_file()
        except OSError:
            exists = False
            is_file = False
        candidate_rows.append(
            {
                "path": str(candidate),
                "inside_allowed_roots": bool(matched_roots),
                "matched_roots": matched_roots,
                "exists": exists,
                "is_file": is_file,
            }
        )
    return {
        "profile_version": "source-path-resolution-diagnostics-v1",
        "raw_path": str(raw_path or ""),
        "allowed_roots": [str(root) for root in roots],
        "candidate_count": len(candidate_rows),
        "existing_file_count": sum(1 for item in candidate_rows if item["is_file"]),
        "inside_allowed_root_count": sum(1 for item in candidate_rows if item["inside_allowed_roots"]),
        "status": "matched" if any(item["is_file"] and item["inside_allowed_roots"] for item in candidate_rows) else "unresolved",
        "candidates": candidate_rows[:10],
        "candidate_limit": 10,
    }


def recorded_path(value: str) -> PureWindowsPath | PurePosixPath:
    """A path written on the analysis PC, read by that PC's rules whichever system opens the run."""
    windows = re.match(r"[A-Za-z]:[\\/]|\\\\", value)
    return PureWindowsPath(value) if windows else PurePosixPath(value)


def windows_path_tail(raw_path: str) -> list[str]:
    pure = PureWindowsPath(str(raw_path or ""))
    if not pure.drive:
        return []
    tail: list[str] = []
    for part in pure.parts[1:]:
        if part in {"\\", "/"}:
            continue
        tail.append(part)
    return tail


def is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False
