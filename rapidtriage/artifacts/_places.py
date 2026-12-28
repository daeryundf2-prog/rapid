"""Where in the evidence a file lies, for collectors that know a product by a name in the path."""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from ..core.extraction_failures import (
    E01_EXTRACT_DIR_NAME,
    E01_LEGACY_EXTRACT_DIR_NAMES,
)

PLACE_RULE_VERSION = "place-in-evidence-v1"
"""Part of the reuse key of every collector that imports this module. WHY: provenance: a rule on places adds or drops whole rows and changes no
value in a row, so the parser versions stay and earlier decisions find the rows that are still there."""

_SYSTEM_FOLDERS = frozenset({
    "appdata", "application data", "application support", "containers", "etc", "group containers", "inetpub", "program files",
    "program files (x86)", "programdata", "system32", "var", ".backend-ai-go", ".config", ".jan", ".lmstudio", ".local", ".ollama",
})  # fmt: skip
_WORK_FOLDERS = frozenset({"temp", "tmp", "rapidtriage", E01_EXTRACT_DIR_NAME, *E01_LEGACY_EXTRACT_DIR_NAMES})


def place_in_evidence(root: Path) -> Callable[[Path], str]:
    """What a name rule may see of a path below ``root``: ``/<name of root>/<path in it>``, in lower case with forward slashes.

    WHY: provenance: folders above the chosen one are named by the examiner (a case called "AnyDesk"), not by the evidence. They count only
    from a system folder on, as when ``AppData\\Roaming`` was chosen, and never where RapidTriage or a temporary folder holds a copy."""
    *above, _name = map(str.lower, root.parts)
    start = max((index for index, part in enumerate(above) if part in _SYSTEM_FOLDERS), default=len(above))
    if not _WORK_FOLDERS.isdisjoint(above[start:]):
        start = len(above)
    top, base = "/".join([*above[start:], root.name.lower()]), str(root)

    def place(path: Path) -> str:
        text = str(path)
        inside = text.removeprefix(base)
        return "/" + f"{top}/{inside.lower()}".replace("\\", "/").replace("//", "/").lstrip("/")

    return place
