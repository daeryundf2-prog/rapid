"""Service and timer units with their drop-in files, by the search order of systemd.unit(5)."""

from __future__ import annotations

import os
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

# WHY: format rule (systemd.unit(5), "UNIT FILE LOAD PATH"): an earlier directory overrides a later one.
SYSTEM_PATHS = (("etc", "systemd", "system"), ("run", "systemd", "system"), ("usr", "local", "lib", "systemd", "system"),
                ("usr", "lib", "systemd", "system"), ("lib", "systemd", "system"))  # fmt: skip
USER_PATHS = (("etc", "systemd", "user"), ("run", "systemd", "user"), ("usr", "local", "lib", "systemd", "user"),
              ("usr", "lib", "systemd", "user"), ("lib", "systemd", "user"))  # fmt: skip
HOME_PATHS = ((".config", "systemd", "user"), (".local", "share", "systemd", "user"))
SUFFIXES = (".service", ".timer")
TIMER_KEYS = ("OnActiveSec", "OnBootSec", "OnStartupSec", "OnUnitActiveSec", "OnUnitInactiveSec", "OnCalendar")
# WHY: format rule (path_resolution(7)): the kernel gives up with ELOOP after 40 links.
MAX_LINK_HOPS = 40


@dataclass
class Unit:
    name: str
    file: Path | None = None
    overridden_by: Path | None = None
    drop_ins: list[Path] = field(default_factory=list)
    link: Path | None = None
    link_target: str = ""
    # WHY: a link of the unit (its file or a drop-in) whose target is not in the evidence is reported with the target it names.
    missing: list[tuple[Path, str]] = field(default_factory=list)

    @property
    def path(self) -> Path:
        if self.file is not None:
            return self.file
        return self.drop_ins[0] if self.drop_ins else self.missing[0][0]


def in_root(root: Path, path: Path, listings: dict[Path, frozenset[str] | None] | None = None) -> Path | None:
    """``path`` (below ``root``) with its links followed as on the evidence system, ``None`` if it is not there.

    An absolute link target starts at ``root`` and ``..`` stops there, so no file of the analysis machine is reached.
    ``listings`` keeps the folders read, for a caller that asks about many names of one folder.
    """
    listings = {} if listings is None else listings
    current, parts, hops = root, list(path.relative_to(root).parts), 0
    while parts:
        part = parts.pop(0)
        if part in {"", "."}:
            continue
        if part == "..":
            current = current.parent if current != root else root
            continue
        candidate = current / part
        if not _named(current, part, listings):
            return None
        if candidate.is_symlink():
            hops += 1
            if hops > MAX_LINK_HOPS:
                return None
            target = _link_target(candidate)
            if target.startswith("/"):
                current = root
            parts = [*target.split("/"), *parts]
        else:
            current = candidate
    return current


def _named(folder: Path, name: str, listings: dict[Path, frozenset[str] | None]) -> bool:
    """Whether ``folder`` holds an entry of exactly ``name``; a folder that cannot be listed is asked for the path."""
    # WHY: evidence identity: Linux names are case-sensitive, while the disk of the analysis machine may not be (APFS,
    # NTFS); asking it whether ``folder/name`` exists would find ``Var/WWW`` for ``var/www``.
    if folder not in listings:
        try:
            listings[folder] = frozenset(os.listdir(folder))
        except NotADirectoryError:
            listings[folder] = frozenset()
        except OSError:
            listings[folder] = None
    names = listings[folder]
    if names is not None:
        return name in names
    entry = folder / name
    # WHY: evidence identity: on Windows a target with a drive letter replaces the folder and names a file of the analysis machine.
    return entry.parent == folder and os.path.lexists(entry)


def system_units(root: Path) -> Iterator[tuple[str, list[Unit]]]:
    """``(scope, units)``: the system units, then the units for every user."""
    yield "system", _units(root, [root.joinpath(*parts) for parts in SYSTEM_PATHS])
    yield "user", _units(root, [root.joinpath(*parts) for parts in USER_PATHS])


def home_units(root: Path, home: Path) -> list[Unit]:
    """The user units that one home folder (below the evidence ``root``) holds."""
    return _units(root, [home.joinpath(*parts) for parts in HOME_PATHS])


def _link_target(path: Path) -> str:
    """The path that the link ``path`` names, as it was written; empty for anything else."""
    if not path.is_symlink():
        return ""
    target = os.readlink(path)
    if os.name == "nt" and target.startswith("\\\\?\\"):
        # WHY: path format: Windows puts this mark before an absolute target; the link of the evidence does not hold it.
        target = target[4:]
        target = "\\\\" + target[4:] if target.upper().startswith("UNC\\") else target
    return target


def _units(root: Path, directories: list[Path]) -> list[Unit]:
    units: list[Unit] = []
    effective: dict[str, Unit] = {}
    drop_ins: dict[str, dict[str, Path]] = {}
    missing: dict[str, list[tuple[Path, str]]] = {}
    seen: set[Path] = set()
    listings: dict[Path, frozenset[str] | None] = {}
    for listed in directories:
        # WHY: evidence identity: /lib is a link to /usr/lib on merged-/usr systems; one unit file is one row.
        directory = in_root(root, listed, listings)
        if directory is None or not directory.is_dir() or directory in seen:
            continue
        seen.add(directory)
        for path in sorted(directory.iterdir(), key=lambda item: item.name):
            target = _link_target(path)
            if path.name.endswith(SUFFIXES) and target == "/dev/null":
                # WHY: format rule (systemd.unit(5)): a link to /dev/null masks the unit; a file behind it never runs.
                effective.setdefault(path.name, Unit(path.name, path))
            elif path.name.endswith(SUFFIXES):
                # WHY: evidence identity: `systemctl link` and Alias= leave absolute links; they name a file of the
                # evidence, never one of the analysis machine.
                file = in_root(root, path, listings)
                if file is None or not file.is_file():
                    if target:
                        missing.setdefault(path.name, []).append((path, target))
                    continue
                unit = Unit(path.name, file, link=path if target else None, link_target=target)
                if path.name in effective:
                    unit.overridden_by = effective[path.name].file
                else:
                    effective[path.name] = unit
                units.append(unit)
            elif path.name.endswith(tuple(f"{suffix}.d" for suffix in SUFFIXES)):
                folder = in_root(root, path, listings)
                if folder is None or not folder.is_dir():
                    continue
                for config in sorted(folder.glob("*.conf")):
                    file = in_root(root, config, listings)
                    if file is None or not file.is_file():
                        if target := _link_target(config):
                            missing.setdefault(path.name[:-2], []).append((config, target))
                        continue
                    drop_ins.setdefault(path.name[:-2], {}).setdefault(config.name, file)
    for name, files in drop_ins.items():
        if name not in effective:
            effective[name] = Unit(name)
            units.append(effective[name])
        effective[name].drop_ins = [files[config] for config in sorted(files)]
    for name, links in missing.items():
        if name not in effective:
            effective[name] = Unit(name)
            units.append(effective[name])
        effective[name].missing = links
    return units


def timer_details(name: str, lines: Iterable[str]) -> dict[str, object]:
    """systemd.timer(5): the settings that start the unit, and which unit they start."""
    section, schedule = "", []
    details: dict[str, object] = {"activates": name.removesuffix(".timer") + ".service", "description": "", "persistent": False, "wanted_by": []}
    for line in lines:
        if line.startswith("[") and line.endswith("]"):
            section = line.strip("[]")
            continue
        key, separator, value = (part.strip() for part in line.partition("="))
        if not separator:
            continue
        if section == "Timer" and key in TIMER_KEYS:
            # WHY: format rule (systemd.timer(5)): an empty value drops every start time given before.
            schedule = [*schedule, f"{key}={value}"] if value else []
        elif section == "Timer" and key == "Unit" and value:
            details["activates"] = value
        elif section == "Timer" and key == "Persistent":
            details["persistent"] = value.lower() in {"1", "yes", "true", "on"}
        elif section == "Unit" and key == "Description":
            details["description"] = value
        elif section == "Install" and key == "WantedBy":
            details["wanted_by"] = [*details["wanted_by"], value] if value else []
    return {**details, "schedule": schedule} if schedule else {}
