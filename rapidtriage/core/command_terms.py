"""Terms of suspicious commands, found in every spelling the program itself accepts."""

from __future__ import annotations

import re
from collections.abc import Iterable

# WHY: argument format of powershell.exe: "-e", "-ec", every prefix of "-encodedcommand", any dash or "/" ("/e" alone is a common switch of others).
_ENCODED_NAMES = "|".join(["encodedcommand"[:length] for length in range(14, 1, -1)] + ["ec"])
ENCODED_COMMAND = re.compile(
    rf"(?:^|[\s\"'])(?:[-\u2013\u2014\u2015](?:{_ENCODED_NAMES}|e)|/(?:{_ENCODED_NAMES}))\s+[\"']?[A-Za-z0-9+/=]{{16,}}", re.IGNORECASE
)
# WHY: process creation evidence holds the program as its parent typed it (path, ".exe", closing quote) and with other
# options before the telling one; each term has words of which one must be present before its pattern is tried.
_SPELLINGS = {
    "powershell -enc": (("powershell", "pwsh"), ENCODED_COMMAND),
    "iex ": (("iex",), re.compile(r"\biex\s*\(|\|\s*iex\b")),
    "vssadmin delete shadows": (("vssadmin",), re.compile(r"\bvssadmin(?:\.exe)?\\?[\"']?\s+delete\s+shadows\b")),
}


def command_terms(text: str, terms: Iterable[str]) -> list[str]:
    """The ``terms`` (lower case) that ``text`` contains, in their order."""
    lowered = text.lower()
    return [term for term in terms if term in lowered or _spelled(term, lowered)]


def _spelled(term: str, lowered: str) -> bool:
    words, pattern = _SPELLINGS.get(term, ((), None))
    return pattern is not None and any(word in lowered for word in words) and pattern.search(lowered) is not None
