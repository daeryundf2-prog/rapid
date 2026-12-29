"""Which files of the evidence lie where Windows and programs keep their own."""

from __future__ import annotations

import re
from collections.abc import Sequence

_PROGRAM_FOLDERS = frozenset({
    "windows", "program files", "program files (x86)", "programdata", "msocache", "config.msi", "recovery", "$windows.~bt", "$windows.~ws", "$winreagent",
})  # fmt: skip


def in_program_folder(parts: Sequence[str]) -> bool:
    """Whether the file at ``parts`` (its path below the evidence root) lies in a folder of Windows or a program.

    WHY: evidence: what lies in ``Windows/Temp`` or loose in ``ProgramData`` can be a person's, and so can everything
    below ``Users`` or in a folder that is not known."""
    folders = [part.casefold() for part in parts[:-1]]
    for place, folder in enumerate(folders[:4]):
        if folder == "users":
            return False
        if folder in _PROGRAM_FOLDERS:
            inside = folders[place + 1 :]
            return bool(inside) if folder == "programdata" else folder != "windows" or inside[:1] != ["temp"]
    return False


def parts_below(path: str, root: str) -> list[str]:
    """The parts of ``path`` below ``root``, or all of them when it lies elsewhere."""
    path, root = path.replace("\\", "/"), root.replace("\\", "/").rstrip("/")
    inside = path[len(root) :] if root and path.casefold().startswith(f"{root}/".casefold()) else path
    return re.split("/+", inside.strip("/"))
