"""Terms of suspicious commands, found in every spelling the program itself accepts."""

from __future__ import annotations

import base64
import re
from collections.abc import Iterable

# WHY: process creation evidence holds the program as its parent typed it (path, ".exe", closing quote, escaped in JSON).
_POWERSHELL = re.compile(r"(?<![A-Za-z0-9_.-])(?:powershell|pwsh)(?:\.exe)?(?:\\?[\"'])?(?=\s)", re.IGNORECASE)
_ARGUMENT = re.compile(r"\s+(\S+)")
_OPTION = re.compile("[-/\u2013\u2014\u2015]([A-Za-z]+)")
_BASE64 = re.compile(r"(?:\\?[\"'])?([A-Za-z0-9+/]+)")
# WHY: argument format of powershell.exe: "-e", "-ec" and every prefix of "-encodedcommand"; a script or a command takes the rest.
_ENCODED_OPTIONS = frozenset({"e", "ec", *("encodedcommand"[:length] for length in range(2, 15))})
_LAST_OPTIONS = tuple(name[:length] for name in ("command", "file") for length in range(1, len(name) + 1))
MAX_ARGUMENTS = 40
_IEX = re.compile(r"\biex\s*\(|\|\s*iex\b", re.IGNORECASE)
_SHADOWS = re.compile(r"\bvssadmin(?:\.exe)?\\?[\"']?\s+delete\s+shadows\b", re.IGNORECASE)


def runs_encoded_powershell(text: str) -> bool:
    """Whether ``text`` calls PowerShell with an encoded command of its own: UTF-16LE text in base64."""
    return any(_has_encoded_option(text, program.end()) for program in _POWERSHELL.finditer(text))


def _has_encoded_option(text: str, position: int) -> bool:
    after_option = False
    for _ in range(MAX_ARGUMENTS):
        argument = _ARGUMENT.match(text, position)
        if argument is None:
            return False
        position = argument.end()
        option = _OPTION.fullmatch(argument[1])
        if option is None:
            if not after_option:
                return False  # WHY: evidence semantics: the script or command that the other arguments belong to
            after_option = False
            continue
        name = option[1].lower()
        if name in _ENCODED_OPTIONS:
            value = _ARGUMENT.match(text, position)
            return value is not None and _is_encoded_text(value[1])
        if name in _LAST_OPTIONS:
            return False
        after_option = True
    return False


def _is_encoded_text(argument: str) -> bool:
    value = _BASE64.match(argument)
    if value is None:
        return False
    # WHY: evidence semantics: a log can cut a long command: what is whole of it is decoded.
    digits = value[1]
    padded = digits + "=" * (-len(digits) % 4) if len(digits) % 4 != 1 else digits[:-1]
    data = base64.b64decode(padded)
    try:
        command = data[: len(data) // 2 * 2].decode("utf-16-le")
    except UnicodeDecodeError:
        return False
    return any(character.isascii() for character in command) and all(
        character.isprintable() or character.isspace() for character in command
    )


_SPELLINGS = {
    "powershell -enc": runs_encoded_powershell,
    "iex ": _IEX.search,
    "vssadmin delete shadows": _SHADOWS.search,
}


def command_terms(text: str, terms: Iterable[str]) -> list[str]:
    """The ``terms`` (lower case) that ``text`` contains, in their order."""
    lowered = text.lower()
    return [term for term in terms if term in lowered or (term in _SPELLINGS and _SPELLINGS[term](text))]
