"""YARA-lite rule text parsing."""

from __future__ import annotations

import itertools
import math
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from .model import Rule, RuleConfigError, SkippedRule
from .values import HASH_RE, URL_RE, dedupe_rules, is_domain_literal

YARA_RULE_RE = re.compile(
    r"^[ \t]*(?:(?:private|global)\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^{]*)?\{", re.IGNORECASE | re.MULTILINE
)
_YARA_TOKEN_RE = re.compile(
    r"""
    (?P<skip>\s+|//[^\r\n]*|/\*.*?\*/)
    |(?P<text>"(?:\\[^\r\n]|[^"\\\r\n])*")
    |(?P<regex>/(?![/*])(?:\\[^\r\n]|[^/\\\r\n])+/[is]*)
    |(?P<string>\$[A-Za-z0-9_]*\*?)
    |(?P<word>[A-Za-z_][A-Za-z0-9_]*)
    |(?P<number>[0-9]+)
    |(?P<mark>.)
    """,
    re.VERBOSE | re.DOTALL,
)
_YARA_ESCAPE_RE = re.compile(r"\\(?:x([0-9A-Fa-f]{2})|(.))", re.DOTALL)
_YARA_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}
# WHY: rules match text without case and in any encoding; every other modifier would change which evidence matches.
_YARA_MODIFIERS = frozenset({"nocase", "ascii", "wide", "private"})
MAX_YARA_STRING_LITERAL_LENGTH = 1024
MAX_YARA_PARENTHESES = 100
MAX_YARA_CONDITION_TERMS = 1_000_000

# WHY: each set holds the indexes of strings that together are the evidence for one way to fulfil a condition.
_Alternatives = set[frozenset[int]]


@dataclass(frozen=True)
class YaraStringDefinition:
    name: str
    value: str


class _YaraTokens:
    """The tokens of a rule file, read one at a time; ``kind`` is empty at the end."""

    def __init__(self, text: str) -> None:
        self._matches = _YARA_TOKEN_RE.finditer(text)
        self.kind = self.value = ""
        self.depth = self.parentheses = 0
        self.names: dict[str, int] = {}
        self.take()

    def take(self) -> str:
        taken = self.value
        for match in self._matches:
            if match.lastgroup != "skip":
                self.kind, self.value = str(match.lastgroup), match.group()
                self.depth += {"{": 1, "}": -1}.get(self.value, 0)
                return taken
        self.kind = self.value = ""
        return taken

    def at(self, *values: str) -> bool:
        return self.kind in {"word", "mark"} and self.value.lower() in values

    def accept(self, *values: str) -> bool:
        if not self.at(*values):
            return False
        self.take()
        return True

    def expect(self, value: str) -> None:
        if not self.accept(value):
            raise self.error(f"expected {value!r} but found {self.found()}")

    def found(self) -> str:
        return repr(self.value[:40]) if self.kind else "the end of the file"

    def error(self, problem: str) -> RuleConfigError:
        return RuleConfigError(problem)

    def skip_rule(self, name: str, problem: str) -> None:
        """Move behind the closing brace of the rule that cannot be used."""
        while self.depth > 0 and self.kind:
            self.take()
        if not self.accept("}"):
            raise RuleConfigError(f"YARA rule {name!r} is not a whole rule: {problem}")


def parse_yara_lite_rules(text: str, path: Path) -> tuple[list[Rule], list[SkippedRule]]:
    """Import a safe YARA subset as local IOC string rules.

    This is intentionally not a native YARA engine. It reads text strings and conditions
    made of string names, ``and``, ``or``, parentheses and ``any/all/N of`` a string set,
    and maps them into the existing bounded rule matcher: one rule for each way to fulfil
    the condition. A rule with any other construct is skipped as a whole and reported,
    because leaving the construct out would change what the rule matches.
    """
    tokens = _YaraTokens(text)
    rules: list[Rule] = []
    skipped: list[SkippedRule] = []
    while tokens.kind:
        if tokens.accept("private"):
            continue
        if tokens.accept("import") and tokens.kind == "text":
            tokens.take()
            continue
        if tokens.accept("include") and tokens.kind == "text":
            skipped.append(SkippedRule(rule=f"include {tokens.take()}", reason="rules of an included file are not read"))
            continue
        if tokens.at("global"):
            raise RuleConfigError("YARA rule file: a global rule limits every other rule and is not supported")
        if not tokens.accept("rule") or tokens.kind != "word":
            raise RuleConfigError(f"YARA rule file: expected a rule but found {tokens.found()}")
        name = tokens.take()
        try:
            rules.extend(_parse_yara_rule(name, tokens, path))
        except RuleConfigError as exc:
            skipped.append(SkippedRule(rule=name, reason=str(exc)))
            tokens.skip_rule(name, str(exc))
    return dedupe_rules(rules), skipped


def _parse_yara_rule(name: str, tokens: _YaraTokens, path: Path) -> list[Rule]:
    tokens.names = {}
    tokens.parentheses = 0
    if tokens.accept(":"):
        while tokens.kind == "word":
            tokens.take()
    tokens.expect("{")
    description = ""
    strings: list[YaraStringDefinition] = []
    if tokens.accept("meta"):
        tokens.expect(":")
        description = _parse_yara_meta(tokens)
    if tokens.accept("strings"):
        tokens.expect(":")
        strings = _parse_yara_strings(tokens)
    tokens.expect("condition")
    tokens.expect(":")
    alternatives = _parse_yara_or(tokens, strings)
    if not tokens.accept("}"):
        raise _unsupported_condition(tokens)
    return [
        build_rule_from_yara_strings(
            name, description or f"Imported YARA string rule from {path.name}", [strings[index] for index in indexes]
        )
        for indexes in sorted(tuple(sorted(alternative)) for alternative in alternatives)
    ]


def _parse_yara_meta(tokens: _YaraTokens) -> str:
    """The first ``description``/``desc`` text; other entries are only checked for their form."""
    description = ""
    while tokens.kind == "word" and not tokens.at("strings", "condition"):
        name = tokens.take().lower()
        tokens.expect("=")
        tokens.accept("-")
        if tokens.kind not in {"text", "number", "word"}:
            raise tokens.error(f"expected a value for {name!r} but found {tokens.found()}")
        is_text = tokens.kind == "text"
        value = tokens.take()
        if is_text and name in {"description", "desc"} and not description:
            description = _decode_yara_text(tokens, value)
    return description


def _parse_yara_strings(tokens: _YaraTokens) -> list[YaraStringDefinition]:
    strings: list[YaraStringDefinition] = []
    while tokens.kind == "string":
        name = tokens.take()
        if name in tokens.names or name.endswith("*"):
            raise tokens.error(f"the string name {name} is used twice or is not a name")
        if name != "$":
            tokens.names[name] = len(strings)
        tokens.expect("=")
        if tokens.kind == "regex":
            raise tokens.error(f"{name} is a regular expression; YARA-lite reads only text strings")
        if tokens.at("{"):
            raise tokens.error(f"{name} is a hex string; YARA-lite reads only text strings")
        if tokens.kind != "text":
            raise tokens.error(f"expected a text for {name} but found {tokens.found()}")
        value = _decode_yara_text(tokens, tokens.take())
        if not value or len(value) > MAX_YARA_STRING_LITERAL_LENGTH:
            raise tokens.error(f"{name} is empty or longer than {MAX_YARA_STRING_LITERAL_LENGTH} characters")
        while tokens.kind == "word" and not tokens.at("condition"):
            if not tokens.accept(*_YARA_MODIFIERS):
                raise tokens.error(f"the modifier {tokens.found()} of {name} is not supported")
        strings.append(YaraStringDefinition(name=name, value=value))
    return strings


def _decode_yara_text(tokens: _YaraTokens, literal: str) -> str:
    def unescape(match: re.Match[str]) -> str:
        if match.group(1):
            return chr(int(match.group(1), 16))
        if match.group(2) not in _YARA_ESCAPES:
            raise tokens.error(f"{match.group()!r} is not an escape of a text string; write a backslash as two")
        return _YARA_ESCAPES[match.group(2)]

    return _YARA_ESCAPE_RE.sub(unescape, literal[1:-1]).strip()


def _unsupported_condition(tokens: _YaraTokens) -> RuleConfigError:
    return tokens.error(
        f"the condition part {tokens.found()} is not supported; YARA-lite reads only string names, and, or, "
        "parentheses and any/all/N of a string set"
    )


def _parse_yara_or(tokens: _YaraTokens, strings: Sequence[YaraStringDefinition]) -> _Alternatives:
    alternatives = _parse_yara_and(tokens, strings)
    while tokens.accept("or"):
        alternatives |= _parse_yara_and(tokens, strings)
    return alternatives


def _parse_yara_and(tokens: _YaraTokens, strings: Sequence[YaraStringDefinition]) -> _Alternatives:
    alternatives = _parse_yara_term(tokens, strings)
    while tokens.accept("and"):
        others = _parse_yara_term(tokens, strings)
        _check_condition_size(tokens, len(alternatives) * len(others), max(map(len, alternatives)) + max(map(len, others)))
        alternatives = {left | right for left in alternatives for right in others}
    return alternatives


def _parse_yara_term(tokens: _YaraTokens, strings: Sequence[YaraStringDefinition]) -> _Alternatives:
    if tokens.accept("("):
        tokens.parentheses += 1
        if tokens.parentheses > MAX_YARA_PARENTHESES:
            raise tokens.error("the condition has too many nested parentheses")
        alternatives = _parse_yara_or(tokens, strings)
        tokens.parentheses -= 1
        if not tokens.accept(")"):
            raise _unsupported_condition(tokens)
        return alternatives
    if tokens.kind == "string" and tokens.value != "$" and not tokens.value.endswith("*"):
        return {frozenset(_yara_string_set(tokens, strings))}
    if tokens.kind != "number" and not tokens.at("any", "all"):
        raise _unsupported_condition(tokens)
    quantifier = tokens.take().lower()
    if not tokens.accept("of"):
        raise _unsupported_condition(tokens)
    if tokens.accept("them"):
        members = list(range(len(strings)))
    else:
        tokens.expect("(")
        found: set[int] = set()
        while True:
            if tokens.kind != "string":
                raise _unsupported_condition(tokens)
            found.update(_yara_string_set(tokens, strings))
            if not tokens.accept(","):
                break
        tokens.expect(")")
        members = sorted(found)
    # WHY: the rule format allows any digit run, but int() refuses very long ones and no rule has a million strings.
    count = {"any": 1, "all": len(members)}.get(quantifier) or (int(quantifier) if len(quantifier) < 7 and quantifier.isdigit() else 0)
    if not 0 < count <= len(members):
        raise tokens.error(f"the condition asks for {quantifier[:20]} of {len(members)} strings")
    _check_condition_size(tokens, math.comb(len(members), count) if 1 < count < len(members) else 1, count)
    return {frozenset(chosen) for chosen in itertools.combinations(members, count)}


def _yara_string_set(tokens: _YaraTokens, strings: Sequence[YaraStringDefinition]) -> list[int]:
    """Indexes of the strings a name (``$a``) or a wildcard (``$a*``) stands for."""
    name = tokens.take()
    if name.endswith("*"):
        found = [index for index, item in enumerate(strings) if item.name.startswith(name[:-1])]
    else:
        found = [tokens.names[name]] if name in tokens.names else []
    if not found:
        raise tokens.error(f"the condition names {name}, but the rule has no such string")
    return found


def _check_condition_size(tokens: _YaraTokens, alternatives: int, terms: int) -> None:
    if alternatives * terms > MAX_YARA_CONDITION_TERMS:
        raise tokens.error("the condition has too many combinations for YARA-lite")


def build_rule_from_yara_strings(
    rule_name: str,
    description: str,
    string_defs: Sequence[YaraStringDefinition],
) -> Rule:
    keywords: set[str] = set()
    hashes: set[str] = set()
    domains: set[str] = set()
    urls: set[str] = set()
    for string_def in string_defs:
        value = string_def.value.strip().lower()
        if not value:
            continue
        if HASH_RE.fullmatch(value):
            hashes.add(value)
        elif URL_RE.fullmatch(value):
            urls.add(value)
        elif is_domain_literal(value):
            domains.add(value)
        else:
            keywords.add(value)
    return Rule(
        id=rule_name,
        description=description,
        keywords=tuple(sorted(keywords)),
        hashes=tuple(sorted(hashes)),
        domains=tuple(sorted(domains)),
        urls=tuple(sorted(urls)),
        match_all=True,
    )
