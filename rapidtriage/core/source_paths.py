from __future__ import annotations

import os
from collections.abc import Iterable
from pathlib import Path, PureWindowsPath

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


def _expand_home(path: Path) -> Path:
    """``path`` with a leading ``~`` expanded; one that names no user of this machine (``~WRL0001.tmp``) stays as written."""
    try:
        return path.expanduser()
    except RuntimeError:
        return path


def candidate_source_paths(raw_path: str, allowed_roots: Iterable[Path]) -> list[Path]:
    """Return safe source-path candidates for absolute, relative, and Windows-style paths."""
    recorded = str(raw_path or "")
    text = recorded.strip()
    if not text:
        return []

    given_roots = [Path(root).expanduser() for root in allowed_roots]
    roots = [root.resolve() for root in given_roots]
    candidates: list[Path] = []
    requested = _expand_home(Path(text))
    # WHY: a path in an evidence row belongs to the source computer; only roots the run itself reads from are looked up.
    foreign = names_remote_or_device(text) and not any(lexically_within(text, str(root)) for root in (*given_roots, *roots))

    def add(path: Path) -> None:
        try:
            resolved = _expand_home(path).resolve()
            resolved.is_file()
        except (OSError, ValueError):
            # WHY: an evidence name this host's file system cannot hold (NUL, over 255 bytes) names no file here.
            return
        if resolved not in candidates:
            candidates.append(resolved)

    # WHY: evidence can hold "memo.txt " beside "memo.txt"; the name as recorded is looked up before the
    # stripped one, or the viewer shows and hashes the other file.
    if recorded != text and not foreign and Path(recorded).is_absolute():
        add(Path(recorded))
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
    if names_remote_or_device(text) or "\0" in text:
        return Path(text)
    return _expand_home(Path(text)).resolve()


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


def is_folder_sidecar(candidate: Path, source: Path) -> bool:
    """Whether ``candidate`` is a file kept in ``source``'s own folder (both resolved).

    WHY: evidence can hold a link named like a sidecar (``photo.ocr.txt``) that leads to any file this account
    can read; its text would be shown and stored as evidence.
    """
    try:
        return candidate.is_file() and candidate.resolve().parent == source.resolve().parent
    except OSError:
        return False


def refused_sidecar_links(candidates: Iterable[Path], source: Path) -> list[str]:
    """Names of the sidecars that were not read because their link leaves ``source``'s folder."""
    return sorted({item.name for item in candidates if item.is_file() and not is_folder_sidecar(item, source)})
