"""Anti-forensics indicators: wipers, cleaners, timestomping and disk-encryption tools (plan r3-os-depth §3.1 O1).

The signature list is the rule params (``catalog/antiforensics.yaml``, one entry per tool
with its source URL): ``products`` are regexes over a program's display name (word
boundaries, so an unrelated "… Cleaner" app never matches ``\\bccleaner\\b``),
``executables`` exact file names, ``services`` exact service names and ``commands``
regexes over command lines. ``builtin`` tools (cipher.exe, the BitLocker wizard) ship with
Windows: their file names alone are not flagged, only execution traces and command lines.

Command regexes are matched at the *start of each command segment*
(:func:`command_segments`): the line is split at ``&``, ``;``, ``|`` and newlines, a
leading ``&``/``call``/``start``/``cmd /c``/``powershell -command`` wrapper is dropped,
and the executable token (quoted or not) is reduced to its file name, so
``"C:\\Windows\\system32\\cipher.exe" /w:C:\\`` is matched as ``cipher.exe /w:C:\\``
and a mere mention (``Write-Host "do not run sdelete"``) is not a match.
"""

from __future__ import annotations

from . import (  # noqa: F401  (imports register the rule implementations)
    hosts,
    signatures,
    tools,
    unix_activity,
    windows_activity,
)
from .signatures import INSTALL_TYPES, TRACE_TYPES
from .windows_activity import WmiPersistenceRunsACommand

__all__ = [
    "INSTALL_TYPES",
    "TRACE_TYPES",
    "WmiPersistenceRunsACommand",
]
