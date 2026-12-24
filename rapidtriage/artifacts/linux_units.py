"""Service and timer units with their drop-in files, by the search order of systemd.unit(5)."""

from __future__ import annotations

import os
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from ..core.link_safe_walk import RootLinkGuard

# WHY: format rule (systemd.unit(5), "UNIT FILE LOAD PATH"): an earlier directory overrides a later one.
SYSTEM_PATHS = (("etc", "systemd", "system"), ("run", "systemd", "system"), ("usr", "local", "lib", "systemd", "system"),
                ("usr", "lib", "systemd", "system"), ("lib", "systemd", "system"))  # fmt: skip
USER_PATHS = (("etc", "systemd", "user"), ("run", "systemd", "user"), ("usr", "local", "lib", "systemd", "user"),
              ("usr", "lib", "systemd", "user"), ("lib", "systemd", "user"))  # fmt: skip
HOME_PATHS = ((".config", "systemd", "user"), (".local", "share", "systemd", "user"))
SUFFIXES = (".service", ".timer")
TIMER_KEYS = ("OnActiveSec", "OnBootSec", "OnStartupSec", "OnUnitActiveSec", "OnUnitInactiveSec", "OnCalendar")


@dataclass
class Unit:
    name: str
    file: Path | None = None
    overridden_by: Path | None = None
    drop_ins: list[Path] = field(default_factory=list)

    @property
    def path(self) -> Path:
        return self.file if self.file is not None else self.drop_ins[0]


def system_units(root: Path, guard: RootLinkGuard) -> Iterator[tuple[str, list[Unit]]]:
    """``(scope, units)``: the system units, then the units for every user."""
    yield "system", _units([root.joinpath(*parts) for parts in SYSTEM_PATHS], guard)
    yield "user", _units([root.joinpath(*parts) for parts in USER_PATHS], guard)


def home_units(home: Path, guard: RootLinkGuard) -> list[Unit]:
    """The user units that one home folder holds."""
    return _units([home.joinpath(*parts) for parts in HOME_PATHS], guard)


def _units(directories: list[Path], guard: RootLinkGuard) -> list[Unit]:
    units: list[Unit] = []
    effective: dict[str, Unit] = {}
    drop_ins: dict[str, dict[str, Path]] = {}
    seen: set[Path] = set()
    for directory in directories:
        # WHY: evidence identity: /lib is a link to /usr/lib on merged-/usr systems; one unit file is one row.
        if not directory.is_dir() or directory.resolve() in seen:
            continue
        seen.add(directory.resolve())
        for path in sorted(directory.iterdir(), key=lambda item: item.name):
            if path.name.endswith(SUFFIXES) and path.is_symlink() and os.readlink(path) == "/dev/null":
                # WHY: format rule (systemd.unit(5)): a link to /dev/null masks the unit; a file behind it never runs.
                effective.setdefault(path.name, Unit(path.name, path))
            elif not guard.allows(path):
                # WHY: an absolute link in copied evidence resolves on the analysis computer, whose units are no evidence.
                continue
            elif path.name.endswith(SUFFIXES) and path.is_file():
                unit = Unit(path.name, path)
                if path.name in effective:
                    unit.overridden_by = effective[path.name].file
                else:
                    effective[path.name] = unit
                units.append(unit)
            elif path.name.endswith(tuple(f"{suffix}.d" for suffix in SUFFIXES)) and path.is_dir():
                for config in path.glob("*.conf"):
                    if guard.allows(config):
                        drop_ins.setdefault(path.name[:-2], {}).setdefault(config.name, config)
    for name, files in drop_ins.items():
        if name not in effective:
            effective[name] = Unit(name)
            units.append(effective[name])
        effective[name].drop_ins = [files[config] for config in sorted(files)]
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
