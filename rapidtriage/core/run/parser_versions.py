"""Versions of the parsers a collector's rows come from, for the reuse key of its stored output.

Nothing is listed by hand: the modules a collector imports are followed through the package source, function-level
imports included, and every version they declare counts. A collector that reads another one's records (remote access
reads Prefetch files and shortcuts) therefore changes with it. An import that no row depends on costs one more
collection of the evidence, never a stale row. A class-level collection_version belongs only to that collector and its subclasses.
"""

from __future__ import annotations

import hashlib
import importlib
import logging
import re
import uuid
from collections.abc import Mapping
from functools import cache
from pathlib import Path

from ... import artifacts

logger = logging.getLogger(__name__)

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


class _SourceMissing(LookupError):
    """A module of the package has no ``.py`` file (a build that ships byte code only)."""


def parser_versions() -> dict[str, dict[str, str]]:
    """``{kind: {declared version: value}}`` of every registered collector.

    The versions of a collector that cannot be read are replaced by a value no other run has: its rows are collected
    again rather than taken over from a parser nobody can compare.
    """
    versions: dict[str, dict[str, str]] = {}
    unknown: list[str] = []
    for kind, collector in artifacts.artifact_collectors().items():
        try:
            versions[kind] = _collector_versions(type(collector))
        except _SourceMissing:
            versions[kind] = {}
        if not versions[kind]:
            versions[kind] = {"unverified": uuid.uuid4().hex}
            unknown.append(kind)
    if unknown:
        logger.warning(
            "수집기 %d종의 해석기 판 번호를 읽지 못해 --resume 때 재사용하지 않고 다시 수집합니다: %s", len(unknown), ", ".join(unknown)
        )
    return versions


def _collector_versions(collector: type) -> dict[str, str]:
    """Versions behind the collector class, the classes it extends and, for a plugin, what its file imports."""
    versions: dict[str, str] = {}
    for owner in collector.__mro__:
        if owner.__module__.startswith(f"{PACKAGE}."):
            versions.update(_module_versions(owner.__module__))
            # WHY: evidence selection belongs to the collector alone. Importing its helpers does not select its rows.
            if version := vars(owner).get("collection_version"):
                versions[f"{owner.__module__}.{owner.__qualname__}.collection_version"] = str(version)
        elif owner.__module__.startswith(artifacts.PLUGIN_MODULE_PREFIX):
            versions.update(_plugin_versions(owner.__module__))
    return versions


def _module_versions(start: str) -> dict[str, str]:
    versions: dict[str, str] = {}
    for reached in sorted(_reached_modules(start)):
        names, literals = _declared_versions(reached)
        if names:
            loaded = importlib.import_module(reached)
            versions.update(
                {f"{reached}.{name}": str(value) for name in names if isinstance(value := getattr(loaded, name), (str, int))}
            )
        if literals:
            versions[f"{reached}:parser_version"] = " ".join(literals)
    return versions


def _plugin_versions(module: str) -> dict[str, str]:
    """SHA-256 of an out-of-tree plugin file (the provider contract asks for no version) and what it imports from here."""
    versions: dict[str, str] = {}
    for directory in artifacts.plugin_search_dirs():
        path = directory / f"{module.removeprefix(artifacts.PLUGIN_MODULE_PREFIX)}.py"
        if not path.is_file():
            continue
        data = path.read_bytes()
        versions[f"plugin:{path}"] = hashlib.sha256(data).hexdigest()
        for name in _imported_names(data.decode("utf-8", errors="replace"), module):
            if name != COLLECTORS and _module_file(name):
                versions.update(_module_versions(name))
    if not versions:
        raise _SourceMissing(module)
    return versions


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
    return frozenset(name for name in _imported_names(_source(module), module) if _module_file(name))


def _imported_names(source: str, module: str) -> set[str]:
    """Names of this package that ``source`` imports: modules, and ``module.name`` for each name taken from one."""
    modules: set[str] = set()
    names: set[str] = set()
    # WHY: Python source format: a comment inside an import list may hold a parenthesis or a comma.
    for match in _IMPORT.finditer(re.sub(r"#.*", "", source)):
        if match["modules"]:
            modules.update(_names(match["modules"]))
            continue
        base = _absolute(module, len(match["dots"]), match["base"])
        modules.add(base)
        names.update(f"{base}.{name}" for name in _names(match["block"] or match["line"] or ""))
    prefixes = (f"{COLLECTORS}.", f"{SHARED}.")
    modules = {name for name in modules if name.startswith(prefixes)}
    if missing := next((name for name in modules if _module_file(name) is None), None):
        raise _SourceMissing(missing)
    return modules | {name for name in names if name.startswith(prefixes)}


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
    if file is None:
        raise _SourceMissing(module)
    return file.read_text(encoding="utf-8")


@cache
def _declared_versions(module: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    source = _source(module)
    names: Mapping[str, None] = dict.fromkeys(_VERSION_NAME.findall(source))
    if module.startswith(f"{SHARED}."):
        names = {name: None for name in names if name.endswith(_CORE_VERSION_SUFFIXES)}
    return tuple(names), tuple(sorted(set(_VERSION_LITERAL.findall(source))))
