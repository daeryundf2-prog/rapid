"""Suspicious-term, persistence-key, path and URL hints over registry text."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

RUN_KEY_SUFFIXES = (
    r"Microsoft\Windows\CurrentVersion\Run",
    r"Microsoft\Windows\CurrentVersion\RunOnce",
    r"Microsoft\Windows\CurrentVersion\RunOnceEx",
    r"Microsoft\Windows\CurrentVersion\RunServices",
    r"Microsoft\Windows\CurrentVersion\RunServicesOnce",
    r"Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    r"Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
)

def run_command_value(suffix: str, root: bool, name: str) -> bool:
    return not suffix.casefold().endswith("\\runonceex") or (
        not root and name.casefold() not in {"", "(default)", "depend"}
    )


PERSISTENCE_TERMS = ("run\\", "\\runonce", "\\policies\\explorer\\run", "\\services\\")
SUSPICIOUS_VALUE_TERMS = (
    "powershell",
    "cmd.exe",
    "wscript",
    "cscript",
    "rundll32",
    "regsvr32",
    "mshta",
    "certutil",
    "bitsadmin",
    "appdata",
    "temp\\",
)
HIVE_PIVOT_TERMS = SUSPICIOUS_VALUE_TERMS + (
    "runonce",
    "currentversion\\run",
    "usbstor",
    "terminal server client",
    "typedurls",
    "userassist",
)


def registry_risk_flags(key: str, values: Mapping[str, str], *, run_key: bool = False) -> list[str]:
    flags: list[str] = []
    lowered_key = key.lower()
    if run_key or "\\services\\" in lowered_key:
        flags.append("persistence-key")
    for term in suspicious_value_flags(" ".join(values.values())):
        flags.append(term)
    return sorted(set(flags))


def suspicious_value_flags(value: str) -> list[str]:
    lowered = value.lower()
    return [f"suspicious-value:{term}" for term in SUSPICIOUS_VALUE_TERMS if term in lowered]


def registry_cell_risk_flags(candidate: Mapping[str, object]) -> list[str]:
    flags: list[str] = []
    name = str(candidate.get("name") or "")
    lowered = name.lower()
    if candidate.get("allocation_status") == "free-or-deleted-candidate":
        flags.append("deleted-or-free-cell-candidate")
    if candidate.get("cell_kind") == "key-node" and any(term.strip("\\") in lowered for term in PERSISTENCE_TERMS):
        flags.append("persistence-key-cell-candidate")
    flags.extend(suspicious_value_flags(name))
    return sorted(set(flags))


def executable_hint(command: str) -> str:
    match = re.search(r"(?i)([a-z]:\\[^\"']+?\.exe|[\w.-]+\.exe)", command)
    return match.group(1) if match else ""


def suspicious_hive_strings(strings: Sequence[str]) -> list[dict[str, object]]:
    hits: list[dict[str, object]] = []
    for index, value in enumerate(strings):
        flags = suspicious_value_flags(value)
        lowered = value.lower()
        flags.extend(f"hive-pivot:{term}" for term in HIVE_PIVOT_TERMS if term in lowered and f"suspicious-value:{term}" not in flags)
        if flags:
            hits.append({"index": index, "value": value, "risk_flags": sorted(set(flags))})
    return hits


def registry_path_candidates(strings: Sequence[str]) -> list[str]:
    candidates = []
    for value in strings:
        if re.search(r"(?i)[a-z]:\\", value) or value.startswith("\\\\"):
            candidates.append(value)
    return sorted(set(candidates))


def registry_url_candidates(strings: Sequence[str]) -> list[str]:
    candidates = []
    for value in strings:
        candidates.extend(match.rstrip(".,;)") for match in re.findall(r"https?://[^\s\"'<>]+", value))
    return sorted(set(candidates))
