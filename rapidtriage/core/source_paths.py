from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path, PureWindowsPath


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


def _expand_home(path: Path) -> Path:
    try:
        return path.expanduser()
    except RuntimeError:
        # WHY: an evidence name such as ~WRL0001.tmp (a Word temporary file) is no home folder path.
        return path


def candidate_source_paths(raw_path: str, allowed_roots: Iterable[Path]) -> list[Path]:
    """Return safe source-path candidates for absolute, relative, and Windows-style paths."""
    recorded = str(raw_path or "")
    text = recorded.strip()
    if not text:
        return []

    roots = [Path(root).expanduser().resolve() for root in allowed_roots]
    candidates: list[Path] = []
    requested = _expand_home(Path(text))

    def add(path: Path) -> None:
        try:
            resolved = _expand_home(path).resolve()
        except (OSError, ValueError):
            return
        if resolved not in candidates:
            candidates.append(resolved)

    # WHY: evidence can hold "memo.txt " beside "memo.txt"; the name as recorded is looked up before the
    # stripped one, or the viewer shows and hashes the other file.
    if recorded != text and Path(recorded).is_absolute():
        add(Path(recorded))
    if requested.is_absolute():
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
    return Path(text).expanduser().resolve()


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
