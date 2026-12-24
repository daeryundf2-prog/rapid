"""Versions of the parsers a collector's rows come from, for the reuse key of its stored output.

Nothing is listed by hand: the modules a collector imports are followed through the package source, function-level
imports included, and every version they declare counts. A collector that reads another one's records (remote access
reads Prefetch files and shortcuts) therefore changes with it. An import that no row depends on costs one more
collection of the evidence, never a stale row.
"""

from __future__ import annotations

import hashlib
import importlib
import re
from collections.abc import Iterable, Mapping
from functools import cache
from pathlib import Path

PACKAGE = "rapidtriage"
PACKAGE_DIR = Path(__file__).resolve().parents[2]
COLLECTORS = f"{PACKAGE}.artifacts"
SHARED = f"{PACKAGE}.core"

_IMPORT = re.compile(
    r"^[ \t]*(?:from[ \t]+(?P<dots>\.*)(?P<base>[\w.]*)[ \t]+import[ \t]+(?:\((?P<block>[^)]*)\)|(?P<line>.+))"
    r"|import[ \t]+(?P<modules>.+))",
    re.MULTILINE,
)
_VERSION_NAME = re.compile(r"^([A-Z][A-Z0-9_]*_VERSION)\s*(?::[^=\n]+)?=", re.MULTILINE)
_VERSION_LITERAL = re.compile(r"parser_version(?:[\"']\s*:|\s*=)\s*[\"']([^\"']+)[\"']")
# WHY: evidence rows: core modules also version reports, databases and checkpoints, which change no collector's rows.
_CORE_VERSION_SUFFIXES = ("PARSER_VERSION", "DECRYPT_VERSION")


def parser_versions(kinds: Iterable[str]) -> dict[str, dict[str, str]]:
    """``{kind: {declared version: value}}`` of the registered collectors among ``kinds``."""
    from ...artifacts import artifact_collectors

    collectors = artifact_collectors()
    return {kind: _collector_versions(collectors[kind]) for kind in kinds if kind in collectors}


def _collector_versions(collector: object) -> dict[str, str]:
    module = type(collector).__module__
    if not module.startswith(f"{PACKAGE}."):
        return _plugin_version(collector)
    versions: dict[str, str] = {}
    for reached in sorted(_reached_modules(module)):
        names, literals = _declared_versions(reached)
        if names:
            loaded = importlib.import_module(reached)
            versions.update(
                {f"{reached}.{name}": str(value) for name in names if isinstance(value := getattr(loaded, name), (str, int))}
            )
        if literals:
            versions[f"{reached}:parser_version"] = " ".join(literals)
    return versions


def _plugin_version(collector: object) -> dict[str, str]:
    """The SHA-256 of an out-of-tree plugin file: the provider contract asks for no version."""
    code = getattr(type(collector).collect, "__code__", None)  # type: ignore[attr-defined]
    if code is None or not Path(code.co_filename).is_file():
        return {}
    return {"plugin-file-sha256": hashlib.sha256(Path(code.co_filename).read_bytes()).hexdigest()}


@cache
def _reached_modules(start: str) -> frozenset[str]:
    """``start`` and the collector and core modules it imports, directly or through others.

    Core modules are not followed back into the collectors: the registry in core names all of them.
    """
    reached: set[str] = set()
    pending = [start]
    while pending:
        module = pending.pop()
        if module in reached or module == COLLECTORS:
            continue
        reached.add(module)
        in_core = module.startswith(f"{SHARED}.")
        pending += [name for name in _imports(module) if not (in_core and name.startswith(COLLECTORS))]
    return frozenset(reached)


@cache
def _imports(module: str) -> frozenset[str]:
    found: set[str] = set()
    # WHY: Python source format: a comment inside an import list may hold a parenthesis or a comma.
    for match in _IMPORT.finditer(re.sub(r"#.*", "", _source(module))):
        if match["modules"]:
            found.update(_names(match["modules"]))
            continue
        base = _absolute(module, len(match["dots"]), match["base"])
        found.add(base)
        found.update(f"{base}.{name}" for name in _names(match["block"] or match["line"] or ""))
    return frozenset(name for name in found if name.startswith((f"{COLLECTORS}.", f"{SHARED}.")) and _module_file(name))


def _names(text: str) -> list[str]:
    return [part.split()[0] for part in text.split(",") if part.strip()]


def _absolute(module: str, level: int, base: str) -> str:
    if not level:
        return base
    file = _module_file(module)
    parts = module.split(".")
    keep = len(parts) - level + (1 if file is not None and file.name == "__init__.py" else 0)
    return ".".join([*parts[:keep], *([base] if base else [])])


@cache
def _module_file(module: str) -> Path | None:
    location = PACKAGE_DIR.joinpath(*module.split(".")[1:])
    return next((file for file in (location / "__init__.py", location.with_suffix(".py")) if file.is_file()), None)


@cache
def _source(module: str) -> str:
    file = _module_file(module)
    return file.read_text(encoding="utf-8") if file is not None else ""


@cache
def _declared_versions(module: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    source = _source(module)
    names: Mapping[str, None] = dict.fromkeys(_VERSION_NAME.findall(source))
    if module.startswith(f"{SHARED}."):
        names = {name: None for name in names if name.endswith(_CORE_VERSION_SUFFIXES)}
    return tuple(names), tuple(sorted(set(_VERSION_LITERAL.findall(source))))
