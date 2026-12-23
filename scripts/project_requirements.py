#!/usr/bin/env python3
"""What pyproject.toml requires, and whether an installation provides it.

``scripts/build-windows-bundle.py`` checks its lock file and the assembled bundle with it. Run as a
script by the start scripts: exit 0 when this interpreter already has this checkout installed
(editable, same version) with every dependency of the base package and the named extras, so that a
start needs neither pip nor the internet; exit 1 and the reasons otherwise.

Usage: python scripts/project_requirements.py [EXTRA ...]
"""

from __future__ import annotations

import importlib.metadata
import json
import re
import sys
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import url2pathname

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib
try:
    from packaging.requirements import Requirement
    from packaging.utils import canonicalize_name
except ModuleNotFoundError:
    from pip._vendor.packaging.requirements import Requirement
    from pip._vendor.packaging.utils import canonicalize_name

REPO_ROOT = Path(__file__).resolve().parent.parent


def project_version(root: Path = REPO_ROOT) -> str:
    """``__version__`` of ``rapidtriage/__init__.py``, the only place a version is written."""
    text = (root / "rapidtriage" / "__init__.py").read_text(encoding="utf-8")
    match = re.search(r'(?m)^__version__ = "([^"]+)"', text)
    if match is None:
        raise ValueError("rapidtriage/__init__.py has no __version__")
    return match.group(1)


def project_requirements(extras: Iterable[str], root: Path = REPO_ROOT) -> list[Requirement]:
    """The base dependencies of pyproject.toml and those of ``extras``."""
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    optional = project["optional-dependencies"]
    return [Requirement(line) for line in (*project["dependencies"], *(line for extra in extras for line in optional[extra]))]


def requirement_problems(
    requirements: Iterable[Requirement],
    version_of: Callable[[str], str | None],
    environment: Mapping[str, str] | None = None,
) -> list[str]:
    """One line per requirement ``version_of`` (canonical name -> version) does not satisfy."""
    problems = []
    for requirement in requirements:
        if requirement.marker and not requirement.marker.evaluate({"extra": "", **(environment or {})}):
            continue
        version = version_of(canonicalize_name(requirement.name))
        if version is None:
            problems.append(f"{requirement.name} is missing (needs {requirement})")
        elif not requirement.specifier.contains(version, prereleases=True):
            problems.append(f"{requirement.name} {version} does not satisfy {requirement}")
    return problems


def _installed_version(name: str) -> str | None:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None


def installation_problems(extras: Iterable[str], root: Path = REPO_ROOT) -> list[str]:
    """Why ``pip install -e root[extras]`` still has work to do here; empty when it has none."""
    try:
        installed = importlib.metadata.distribution("rapidtriage")
    except importlib.metadata.PackageNotFoundError:
        return ["rapidtriage is not installed"]
    problems = []
    version = project_version(root)
    if installed.version != version:
        problems.append(f"rapidtriage {installed.version} is installed, this checkout is {version}")
    record = Path(str(installed.locate_file(f"rapidtriage-{installed.version}.dist-info/direct_url.json")))
    origin = json.loads(record.read_text(encoding="utf-8")) if record.is_file() else {}
    source = url2pathname(urlsplit(str(origin.get("url") or "")).path)
    if not origin.get("dir_info", {}).get("editable") or not source or Path(source).resolve() != root.resolve():
        problems.append("the installed rapidtriage is not an editable install of this checkout")
    return problems + requirement_problems(project_requirements(extras, root), _installed_version)


def main(argv: list[str] | None = None) -> int:
    problems = installation_problems(sys.argv[1:] if argv is None else argv)
    for problem in problems:
        print(problem)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
