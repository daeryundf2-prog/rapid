"""Path policy of analyses: lexical checks, allowed roots and link walks that never follow."""

from __future__ import annotations

import ntpath
import os
import stat
from collections.abc import Iterable
from pathlib import Path

from fastapi import HTTPException

from ....core.evidence_text import path_from_argument
from ....core.jobs import is_relative_to
from ....core.local_paths import (
    ANALYSIS_OUTPUT_ROOTS_ENV,
    ANALYSIS_ROOTS_ENV,
    configured_root_entries,
    local_path_problem,
    one_spelling,
)
from .state import _BACKSLASH

# --- path policy ----------------------------------------------------------------


def _forbidden(label: str, reason: str) -> HTTPException:
    return HTTPException(status_code=403, detail=f"{label} 경로를 허용하지 않습니다: {reason}")


def lexical_absolute_path(raw: str, *, label: str) -> str:
    """Reject UNC/device/relative/home paths without touching the filesystem; return ``abspath``."""
    text = str(raw or "").strip()
    if not text:
        raise HTTPException(status_code=400, detail=f"{label} 경로가 비어 있습니다")
    if "\x00" in text:
        raise HTTPException(status_code=400, detail=f"{label} 경로에 NUL 문자가 있습니다")
    problem = local_path_problem(text)
    if problem is not None:
        raise _forbidden(label, problem)
    return os.path.abspath(text)


def _root_forms(values: Iterable[object]) -> list[Path]:
    """Lexical and resolved forms of local absolute root paths."""
    roots: list[Path] = []
    for value in values:
        candidates: list[Path] = []
        if isinstance(value, Path):
            candidates = [value]
        elif isinstance(value, str) and value.strip():
            text = value.strip()
            if os.name == "nt" and text.replace("/", _BACKSLASH).startswith(_BACKSLASH * 2):
                continue
            candidates = [Path(os.path.abspath(text))]
            try:
                candidates.append(Path(text).resolve())
            except (OSError, RuntimeError, ValueError):
                pass
        for candidate in candidates:
            if candidate not in roots:
                roots.append(candidate)
    return roots


def extra_analysis_roots(env: str = ANALYSIS_ROOTS_ENV) -> list[Path]:
    """Roots from ``env`` (an os.pathsep list): quotes stripped; relative/UNC/``~`` entries ignored with a warning.

    ``RAPIDTRIAGE_ANALYSIS_ROOTS`` (default) lists input roots,
    ``RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS`` output roots.
    """
    return _root_forms(configured_root_entries(env))


def _under_any(path: Path, roots: Iterable[Path]) -> bool:
    return any(path == root or is_relative_to(path, root) for root in roots)


def under_configured_roots(path: str | Path, env: str = ANALYSIS_ROOTS_ENV) -> bool:
    """Whether ``path`` (lexical or resolved form) lies under a root listed in ``env``; false when unset."""
    roots = extra_analysis_roots(env)
    return bool(roots) and any(_under_any(form, roots) for form in _root_forms([str(path)]))


def confine_run_roots(input_roots: Iterable[Path], output_roots: Iterable[Path]) -> tuple[list[Path], list[Path]]:
    """A run's own roots that stay inside the operator's configured server roots.

    With ``RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS`` set, a run output root is kept only
    under it; with ``RAPIDTRIAGE_ANALYSIS_ROOTS`` set, a run input root is kept only
    under an input root, an output root or a kept run output root (an image run
    scans ``<output>/_e01/fs``). Unset lists keep the run's roots as they are.
    A run registered before the lists were set (``runs.json``) or imported from a
    summary that names another root then reaches nothing outside them.
    """
    configured_inputs = extra_analysis_roots()
    configured_outputs = extra_analysis_roots(ANALYSIS_OUTPUT_ROOTS_ENV)
    outputs = list(output_roots)
    if configured_outputs:
        outputs = [root for root in outputs if _under_any(root, configured_outputs)]
    inputs = list(input_roots)
    if configured_inputs:
        allowed = [*configured_inputs, *configured_outputs, *outputs]
        inputs = [root for root in inputs if _under_any(root, allowed)]
    return inputs, outputs


MAX_LINK_HOPS = 40
_EXTENDED_PREFIXES = ("\\\\?\\", "\\??\\")


def _link_target(path: Path) -> str | None:
    """The stored target of ``path`` when it is a symlink/junction (``lstat``/``readlink``: never followed)."""
    from ....core.link_safe_walk import lstat_is_link

    try:
        if not lstat_is_link(path):
            return None
        return os.readlink(path)
    except (OSError, ValueError):
        return None  # missing, or a reparse point that is not a readable link


def _link_escape(label: str, scope: str, target: object) -> HTTPException:
    return HTTPException(status_code=403, detail=f"{label} 경로가 링크를 거쳐 허용 범위({scope}) 밖을 가리킵니다: {target}")


def _normalized_link_target(target: str, link: Path) -> str | None:
    """Absolute local form of a link target, or ``None`` when it names a network/device path."""
    text = target
    for prefix in _EXTENDED_PREFIXES:
        if text.startswith(prefix):
            text = text[len(prefix):]
            if text[:4].upper() == "UNC\\":
                return None  # \\?\UNC\server\share
            break
    if text.replace("/", _BACKSLASH).startswith(_BACKSLASH * 2) or text.startswith("//"):
        return None  # \\server\share, //server/share
    if not os.path.isabs(text) or (os.name == "nt" and not ntpath.splitdrive(text)[0]):
        text = os.path.join(os.path.dirname(link), text)
    return os.path.abspath(text)


def precheck_links(lexical: Path, roots: list[Path], *, label: str, scope: str) -> None:
    """Before ``resolve()``: follow link components lexically and refuse network or outside targets.

    Each component below the matching root is ``lstat``-ed (never followed);
    a symlink/junction's stored target is read with ``readlink`` and, when it
    names a UNC/device path or lands outside ``roots``, the request is refused
    without ever opening the target (``resolve`` could otherwise reach a
    remote share first). Targets inside ``roots`` are walked the same way.
    """
    current = Path(lexical)
    for _hop in range(MAX_LINK_HOPS):
        base = max((root for root in roots if current == root or is_relative_to(current, root)), key=lambda r: len(r.parts), default=None)
        if base is None:
            raise _link_escape(label, scope, current)
        parts = current.relative_to(base).parts
        probe = base
        for index, part in enumerate(parts):
            probe = probe / part
            target = _link_target(probe)
            if target is None:
                continue
            normalized = _normalized_link_target(target, probe)
            if normalized is None:
                raise _link_escape(label, scope, target)
            current = Path(normalized).joinpath(*parts[index + 1 :])
            break
        else:
            return
    raise _link_escape(label, scope, current)


def same_folder_spelling(lexical: Path, roots: list[Path]) -> Path:
    """``lexical`` respelled under the root it is really in, else ``lexical`` unchanged.

    A path already under a root keeps its own tail but takes **the root's spelling**: the run
    records the folder the way it was allowed, whatever the caller typed.

    The root check compares path components, so another spelling of an allowed folder
    (``evidence`` for ``Evidence`` on a case-insensitive volume, a Unicode-normalization or 8.3
    variant) failed it. When ``lexical`` is outside every root by components, the components
    after the part it shares with a root's own spelling are probed top-down with ``lstat`` (never
    followed): a link there refuses the respelling before anything follows it (an outside link
    could lead to a network share, or be re-pointed after the check), and the first directory
    the filesystem reports as the same directory as the root (``os.path.samefile``: device and
    inode) puts ``lexical`` under the root's spelling. A folder that only looks alike (a separate
    ``evidence`` on a case-sensitive volume) is another directory and stays outside. A path on
    another drive/anchor is never probed. The result still goes through the link walk and the
    resolved check.
    """
    from ....core.link_safe_walk import info_is_link

    inside = [root for root in roots if _under_any(lexical, [root])]
    if inside:
        # Under a root already. On Windows ``Path`` compares case-folded, so "evidence" counts as
        # under "Evidence" and the probe below never runs — the caller's spelling would be the
        # one recorded. Respell the root part so the run names the folder the way it was allowed.
        root = max(inside, key=lambda candidate: len(candidate.parts))
        return root.joinpath(*lexical.relative_to(root).parts)
    parts = lexical.parts
    for root in roots:
        shared = 0
        for mine, theirs in zip(parts, root.parts):
            if mine != theirs:
                break
            shared += 1
        if shared == 0:
            continue  # another drive or anchor: nothing to probe
        for depth in range(shared + 1, len(parts) + 1):
            probe = Path(*parts[:depth])
            try:
                info = os.lstat(probe)
            except (OSError, ValueError):
                break
            if info_is_link(info):
                return lexical
            if not stat.S_ISDIR(info.st_mode):
                break
            try:
                if os.path.samefile(probe, root):
                    return root.joinpath(*parts[depth:])
            except (OSError, ValueError):
                break
    return lexical


def confine_path(raw: str, roots: list[Path], *, label: str, scope: str) -> Path:
    """Lexical form check, root check (by components, else by folder identity), lexical link walk,
    then resolve and re-check."""
    lexical = same_folder_spelling(Path(lexical_absolute_path(path_from_argument(raw), label=label)), roots)
    if not _under_any(lexical, roots):
        raise HTTPException(status_code=403, detail=f"{label} 경로가 허용 범위({scope}) 밖에 있습니다: {lexical}")
    precheck_links(lexical, roots, label=label, scope=scope)
    try:
        resolved = one_spelling(lexical)
    except (OSError, RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=f"{label} 경로를 해석할 수 없습니다: {exc}") from exc
    if not _under_any(resolved, roots):
        raise HTTPException(
            status_code=403,
            detail=f"{label} 경로가 링크를 거쳐 허용 범위({scope}) 밖을 가리킵니다: {resolved}",
        )
    return resolved
