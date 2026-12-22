"""Scoped file picker over the allowed analysis roots."""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path

from fastapi import HTTPException

from ....core.jobs import RunJobStore
from ....core.local_paths import ANALYSIS_OUTPUT_ROOTS_ENV, ANALYSIS_ROOTS_ENV
from .path_policy import _under_any, confine_path, extra_analysis_roots
from .scope import INPUT_SCOPE, OUTPUT_SCOPE, run_scope

# --- scoped file picker (GET /api/browse?scope=analysis-input|analysis-output) -----------

BROWSE_SCOPES = {"analysis-input": INPUT_SCOPE, "analysis-output": OUTPUT_SCOPE}


def _browse_root_entries(roots: list[Path]) -> list[dict[str, object]]:
    """One entry per distinct existing root (lexical and resolved forms collapse)."""
    entries: list[dict[str, object]] = []
    seen: set[str] = set()
    for root in roots:
        try:
            resolved = root.resolve()
            is_dir = resolved.is_dir()
            is_file = resolved.is_file()
        except (OSError, RuntimeError, ValueError):
            continue
        key = os.path.normcase(str(resolved))
        if key in seen or not (is_dir or is_file):
            continue
        seen.add(key)
        entry: dict[str, object] = {"name": str(resolved), "path": str(resolved), "kind": "directory" if is_dir else "file", "evidence_candidate": True}
        if is_file:
            try:
                entry["size_bytes"] = resolved.stat().st_size
            except OSError:
                entry["size_bytes"] = None
        entries.append(entry)
    return entries


SERVER_ROOTS_SCOPE = f"서버 허용 루트({ANALYSIS_ROOTS_ENV}·{ANALYSIS_OUTPUT_ROOTS_ENV})"


def browse_analysis_scope(
    store: RunJobStore, *, run_id: str | None, scope_name: str, path: str | None, show_hidden: bool
) -> dict[str, object]:
    """The analysis dialog's picker: only the run's allowed input (or output) roots."""
    label = BROWSE_SCOPES.get(scope_name)
    if label is None:
        raise HTTPException(status_code=400, detail=f"알 수 없는 찾아보기 범위(scope)입니다: {scope_name} (analysis-input 또는 analysis-output)")
    if not run_id:
        raise HTTPException(status_code=400, detail="분석 찾아보기(scope)에는 run_id가 필요합니다")
    scope = run_scope(store, run_id, require_ready=False)
    roots = scope.input_roots() if scope_name == "analysis-input" else scope.output_roots()
    return _browse_within_roots(
        roots, path=path, show_hidden=show_hidden, scope_label=label, extra={"scope": scope_name, "run_id": run_id}
    )


def browse_server_roots(path: str | None, *, show_hidden: bool) -> dict[str, object] | None:
    """The unscoped picker when the operator set server roots: only inside them (``None`` when none are set).

    ``RAPIDTRIAGE_ANALYSIS_ROOTS`` + ``RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS``: the
    evidence and output folders a run may use. No home folder, no drive list.
    """
    roots = extra_analysis_roots()
    roots.extend(root for root in extra_analysis_roots(ANALYSIS_OUTPUT_ROOTS_ENV) if root not in roots)
    if not roots:
        return None
    return _browse_within_roots(roots, path=path, show_hidden=show_hidden, scope_label=SERVER_ROOTS_SCOPE, extra={})


def _browse_within_roots(
    roots: list[Path], *, path: str | None, show_hidden: bool, scope_label: str, extra: Mapping[str, object]
) -> dict[str, object]:
    """List ``roots`` (no ``path``) or a folder under them.

    A ``path`` must lie under a root (``confine_path``: lexical form, links
    never followed out) or the answer is 403 in Korean. ``parent`` is ``None``
    at a root (the console goes back to the root list by browsing without
    ``path``); ``home`` is empty and ``roots`` lists only ``roots``.
    """
    from ....core.browse import (
        BROWSE_ENTRY_LIMIT,
        BROWSE_PROFILE_VERSION,
        BrowseError,
        browse_directory,
    )

    root_entries = _browse_root_entries(roots)
    base: dict[str, object] = {
        "profile_version": BROWSE_PROFILE_VERSION,
        **extra,
        "scope_label": scope_label,
        "home": "",
        "separator": os.sep,
        "roots": [{"name": entry["name"], "path": entry["path"], "kind": entry["kind"]} for entry in root_entries],
        "limit": BROWSE_ENTRY_LIMIT,
    }
    root_listing = {
        **base,
        "path": "",
        "parent": None,
        "at_roots": True,
        "entries": root_entries,
        "entry_count": len(root_entries),
        "truncated": False,
        "hidden_count": 0,
    }
    if not path or not path.strip():
        return root_listing
    resolved = confine_path(path, roots, label="찾아보기", scope=scope_label)
    directory = resolved.parent if resolved.is_file() else resolved
    if directory != resolved and not _under_any(directory, roots):
        return root_listing  # a file root (e.g. the run's disk image): its folder is not browsable
    try:
        listing = browse_directory(directory, show_hidden=show_hidden)
    except BrowseError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    root_keys = {os.path.normcase(str(entry["path"])) for entry in root_entries}
    parent = listing.get("parent")
    at_root = os.path.normcase(str(listing.get("path"))) in root_keys
    if at_root or not isinstance(parent, str) or not _under_any(Path(parent), roots):
        parent = None
    return {**listing, **base, "parent": parent, "at_roots": False}
