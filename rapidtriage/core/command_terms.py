"""Command-line forms behind the suspicious-command terms of the triage flags and the artifact collectors.

A leaf module (``re`` only), so the collectors can use it without importing the triage-rule registry.
"""

from __future__ import annotations

import re

# WHY: argument format of powershell.exe: "-e", "-ec", every prefix of "-encodedcommand", any dash or "/" ("/e" alone is a common switch of others).
_ENCODED_NAMES = "|".join(["encodedcommand"[:length] for length in range(14, 1, -1)] + ["ec"])
ENCODED_COMMAND = re.compile(
    rf"(?:^|[\s\"'])(?:[-\u2013\u2014\u2015](?:{_ENCODED_NAMES}|e)|/(?:{_ENCODED_NAMES}))\s+[\"']?[A-Za-z0-9+/=]{{16,}}", re.IGNORECASE
)
# WHY: the literal term "powershell -enc" missed "powershell.exe -nop -w hidden -enc <base64>", "-e" and "-ec" (the
# argument format above); the gap to the switch is bounded so a long script block stays a linear scan. A quote after
# the image may be JSON-escaped (\") as in the VSS form below.
ENCODED_POWERSHELL_COMMAND = re.compile(
    rf"(?:^|[\\/\s\"'])(?:powershell|pwsh)(?:\.exe)?(?:\\?[\"'])?(?=\s).{{0,256}}?(?:{ENCODED_COMMAND.pattern})",
    re.IGNORECASE,
)
# WHY: process-creation evidence records "vssadmin.exe delete shadows" and a quoted image path for the same command
# as the literal term; a JSON-encoded field escapes the quote as \".
VSS_DELETE_COMMAND = re.compile(r"\bvssadmin(?:\.exe)?(?:\\?[\"'])?\s+delete\s+shadows", re.IGNORECASE)
_TERM_PATTERNS = {
    "powershell -enc": ENCODED_POWERSHELL_COMMAND,
    "vssadmin delete shadows": VSS_DELETE_COMMAND,
}


def term_in(term: str, lowered: str) -> bool:
    """Whether the lowercased text holds the suspicious-command term, in any form of its command."""
    if term in lowered:
        return True
    pattern = _TERM_PATTERNS.get(term)
    return pattern is not None and pattern.search(lowered) is not None
