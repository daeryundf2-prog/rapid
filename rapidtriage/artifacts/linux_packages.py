"""Package transactions of APT (``history.log``) and of DNF and YUM (``dnf.rpm.log``, ``yum.log``).

Sources: apt-pkg/deb/dpkgpm.cc (``WriteHistoryTag``, local time without a zone); dnf/logging.py and
dnf/transaction.py ``FILE_ACTIONS`` (time with its offset); yum ``rpmtrans.py`` (time without a year)."""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Iterator, Sequence

APT_ACTIONS = ("Install", "Reinstall", "Upgrade", "Downgrade", "Remove", "Purge")
APT_PACKAGE = re.compile(r"(?<![^\s,()])(?P<package>[^\s,()]+) \((?P<versions>[^()]*)\)")
RPM_LINE = re.compile(
    r"(?:(?P<iso>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?P<offset>Z|[+-]\d\d:?\d\d) +\S+|(?P<bsd>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d))"
    r" +(?P<action>[A-Za-z-]+): (?P<package>\S+)$"
)
# WHY: log format: Upgraded, Downgraded, Reinstalled and Obsoleted name the old package that made way for the new one.
RPM_ACTIONS = {
    "Installed": "install",
    "Dep-Installed": "install",
    "Upgrade": "upgrade",
    "Updated": "upgrade",
    "Upgraded": "replaced",
    "Downgrade": "downgrade",
    "Downgraded": "replaced",
    "Reinstall": "reinstall",
    "Reinstalled": "replaced",
    "Obsoleted": "replaced",
    "Erase": "remove",
    "Erased": "remove",
}
RPM_ARCHITECTURES = frozenset({"x86_64", "i386", "i486", "i586", "i686", "noarch", "aarch64", "armv7hl", "ppc64le", "s390x", "src"})


def apt_packages(text: str) -> Iterator[tuple[str, str, str]]:
    """``(name, architecture, versions)`` of each ``name:architecture (versions)``."""
    for match in APT_PACKAGE.finditer(text):
        name, separator, architecture = match["package"].lstrip(":").partition(":")
        if name and bool(separator) == bool(architecture):
            yield name, architecture, match["versions"]


def apt_transactions(lines: Sequence[str]) -> Iterator[tuple[int, dict[str, object]]]:
    """``(line index of the action, row)``: one row per package of each transaction."""
    block: dict[str, tuple[int, str]] = {}
    for index, line in enumerate([*lines, ""]):
        tag, separator, value = line.partition(": ")
        if separator and line[:1].isalpha():
            block[tag] = (index, value.strip())
            continue
        if line.strip() or not block:
            continue
        shared = {
            "timestamp": _apt_time(block.get("Start-Date")),
            "timestamp_timezone": "local-unknown",
            "transaction_end": _apt_time(block.get("End-Date")),
            "command_line": block.get("Commandline", (0, ""))[1],
            "requested_by": block.get("Requested-By", (0, ""))[1],
            "transaction_error": block.get("Error", (0, ""))[1],
        }
        for action in APT_ACTIONS:
            position, packages = block.get(action, (0, ""))
            for name, architecture, version_list in apt_packages(packages):
                versions = [part.strip() for part in version_list.split(",")]
                automatic = "automatic" in versions
                versions = [part for part in versions if part != "automatic"]
                yield position, {
                    **shared,
                    "action": action.lower(),
                    "package": name,
                    "architecture": architecture,
                    "version": versions[-1] if versions else "",
                    "previous_version": versions[0] if len(versions) > 1 else "",
                    "installed_automatically": automatic,
                    "raw_preview": f"{action}: {name}{':' if architecture else ''}{architecture} ({version_list})",
                }
        block = {}


def _apt_time(entry: tuple[int, str] | None) -> str:
    match = re.fullmatch(r"(\d{4}-\d\d-\d\d) +(\d\d:\d\d:\d\d)", entry[1]) if entry else None
    return f"{match[1]}T{match[2]}" if match else ""


def rpm_events(lines: Sequence[str]) -> Iterator[tuple[int, dict[str, object]]]:
    for index, line in enumerate(lines):
        match = RPM_LINE.match(line)
        action = RPM_ACTIONS.get(match["action"]) if match else None
        if match is None or action is None:
            continue
        name, version, architecture = split_nevra(match["package"], bare=action in {"remove", "replaced"})
        yield index, {
            "timestamp": _utc(match["iso"], match["offset"]) if match["iso"] else "",
            "timestamp_timezone": "UTC" if match["iso"] else "local-unknown",
            "timestamp_hint": match["bsd"] or f"{match['iso']}{match['offset']}",
            "action": action,
            "package": name,
            "version": version,
            "architecture": architecture,
            "raw_preview": line[:1000],
        }


def _utc(stamp: str, offset: str) -> str:
    offset = "+00:00" if offset == "Z" else offset if ":" in offset else f"{offset[:3]}:{offset[3:]}"
    try:
        return dt.datetime.fromisoformat(stamp + offset).astimezone(dt.timezone.utc).isoformat()
    except (OverflowError, ValueError):
        return ""


def split_nevra(text: str, *, bare: bool = False) -> tuple[str, str, str]:
    """``name-[epoch:]version-release.arch``; YUM writes the epoch first: ``epoch:name-version-release.arch``.

    ``bare``: YUM writes only the name of a package that it erased or that another one replaced."""
    body, _, architecture = text.rpartition(".")
    if architecture not in RPM_ARCHITECTURES:
        body, architecture = text, ""
    epoch = ""
    if match := re.match(r"(\d+):", body):
        epoch, body = match[0], body[match.end() :]
    parts = body.rsplit("-", 2)
    if len(parts) != 3:
        return body, "", architecture
    name, version, release = parts
    versioned = (version[:1].isdigit() and release[:1].isdigit()) or name == "gpg-pubkey"
    if bare and not (architecture or epoch or ":" in version or versioned):
        return body, "", ""
    return name, f"{epoch}{version}-{release}", architecture
