"""Regex guard of the search page (plan search-2026-10-13 §3.1/§3.4 "정규식").

Python's ``re`` cannot be interrupted, so a hostile pattern on a hostile row
can hold a worker (and the GIL) for minutes. The guard has two layers:

1. **Static analysis on the parse tree** (``re._parser``; never on the
   pattern text). Rejected with 400 "정규식이 너무 복잡합니다(…)":

   * a quantifier with more than ``SMALL_REPEAT_MAX`` repetitions (``*``,
     ``+``, ``{n,}``, ``{n,40}``) whose body contains another variable
     quantifier at any depth (``(a+)+``, ``((a+))+b``, ``((\\w+))+Z``);
   * such a quantifier whose body contains an alternation with overlapping
     branches (same possible first character, or an empty branch:
     ``(a|b|ab)*c``) or a lookaround (``(?=(a+))+b``);
   * a lookaround containing a quantifier;
   * back references and conditional groups;
   * a chain of more than two unbounded quantifiers that can consume the
     same characters (``[a-z]+[a-z]+[a-z]+=``), and two such quantifiers with
     only optional items between them (``\\w+\\w+``, ``\\w+\\s*\\w+``; each pair
     is cubic on a long run). ``\\w+\\s+\\w+`` (a mandatory disjoint
     separator) and ``.*a.*b`` (a mandatory literal) stay allowed.

2. **Bounded matching** (:class:`GuardedRegex`): a row is matched on at most
   ``ROW_MAX_CHARS`` characters, initially in windows of ``SLICE_CHARS`` characters
   (``SLICE_OVERLAP`` overlap, cut at a line end when one is near), so a
   single ``search`` call is bounded; after each call the row's own time
   limit (``ROW_SECONDS``) is checked and a row over it is reported as
   unchecked (never silently as a non-match). A window is searched in place
   (``pos``/``endpos`` on the whole row), so ``^``, ``\\b`` and lookbehinds
   see the real text before it; a match whose end assertions (``$``,
   ``\\Z``, ``\\b``, lookaheads) may have read the window end instead of the
   row is re-checked with more text or left to the next window. A row longer
   than ``ROW_MAX_CHARS`` without a match in its first ``ROW_MAX_CHARS``
   characters is reported as partly checked (:class:`RowTruncated`). Wider
   passes cover matches longer than the overlap within the same deadline.

:func:`analyze_regex` derives the FTS prefilter literal from the same
parse tree (``\\x44``, ``\\u…``, ``\\N{…}``, octal, ``{,n}``, ``(?x)``,
classes with ``]`` are all handled by the parser itself).
"""

from __future__ import annotations

import functools
import math
import re
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field

try:  # Python 3.11+
    from re import _constants as _sre
    from re import _parser as _sre_parse
except ImportError:  # pragma: no cover - Python < 3.11
    import sre_constants as _sre  # type: ignore[no-redef]
    import sre_parse as _sre_parse  # type: ignore[no-redef]

MAX_REGEX_CHARS = 512
SMALL_REPEAT_MAX = 32
ROW_MAX_CHARS = 64 * 1024
SLICE_CHARS = 384
SLICE_OVERLAP = 128
ROW_SECONDS = 0.05
COMPLEX = "정규식이 너무 복잡합니다"

_MAXREPEAT = _sre.MAXREPEAT
_REPEATS = {_sre.MAX_REPEAT, _sre.MIN_REPEAT}
if hasattr(_sre, "POSSESSIVE_REPEAT"):
    _REPEATS.add(_sre.POSSESSIVE_REPEAT)
_ATOMIC = getattr(_sre, "ATOMIC_GROUP", None)
_ASSERTS = {_sre.ASSERT, _sre.ASSERT_NOT}
_CATEGORY_RE = {
    _sre.CATEGORY_DIGIT: re.compile(r"\d"),
    _sre.CATEGORY_NOT_DIGIT: re.compile(r"\D"),
    _sre.CATEGORY_SPACE: re.compile(r"\s"),
    _sre.CATEGORY_NOT_SPACE: re.compile(r"\S"),
    _sre.CATEGORY_WORD: re.compile(r"\w"),
    _sre.CATEGORY_NOT_WORD: re.compile(r"\W"),
    _sre.CATEGORY_LINEBREAK: re.compile(r"\n"),
    _sre.CATEGORY_NOT_LINEBREAK: re.compile(r"[^\n]"),
}
# ASCII letters that Python's Unicode IGNORECASE also matches with a non-ASCII
# letter (U+0130/U+0131, KELVIN SIGN, LONG S): SQLite LIKE would miss those.
_IGNORECASE_UNSAFE_ASCII = frozenset("IiKkSs")
# Representative characters for first-character overlap tests (plus every
# literal and range endpoint of the pattern itself).
_SAMPLE_BASE = (
    [chr(code) for code in range(128)]
    + list("\u0085\u00a0\u00b2\u00e9\u00df\u0130\u0131\u017f\u03a9\u0430\u0663\u1680\u2003\u2028\u212a\u3000\u4e00\uac00\ud7a3\uff10")
)


class RegexRejected(ValueError):
    """Pattern rejected by the static analysis (``reason`` is Korean, for the 400 message)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


# ---------------------------------------------------------------------------
# character-set predicates (first characters)
# ---------------------------------------------------------------------------

Pred = Callable[[str], bool]


@dataclass
class First:
    """Possible first characters of a sub-pattern and whether it can match empty."""

    preds: list[Pred] = field(default_factory=list)
    nullable: bool = False

    def contains(self, char: str) -> bool:
        return any(pred(char) for pred in self.preds)


def _class_pred(items: list[tuple[object, object]], ignorecase: bool) -> Pred:
    negate = bool(items) and items[0][0] is _sre.NEGATE
    body = items[1:] if negate else items

    def member(char: str) -> bool:
        code = ord(char)
        for op, av in body:
            if op is _sre.LITERAL and code == av:
                return True
            if op is _sre.RANGE and av[0] <= code <= av[1]:  # type: ignore[index]
                return True
            if op is _sre.CATEGORY and _CATEGORY_RE[av].match(char):
                return True
        return False

    def pred(char: str) -> bool:
        variants = {variant for variant in (char, char.lower(), char.upper()) if len(variant) == 1} if ignorecase else {char}
        hit = any(member(variant) for variant in variants)
        return not hit if negate else hit

    return pred


def _literal_pred(code: int, ignorecase: bool, *, negate: bool = False) -> Pred:
    wanted = chr(code)

    def pred(char: str) -> bool:
        if ignorecase:
            hit = char.lower() == wanted.lower() or char.upper() == wanted.upper()
        else:
            hit = char == wanted
        return not hit if negate else hit

    return pred


def _any_pred(dotall: bool) -> Pred:
    return (lambda char: True) if dotall else (lambda char: char != "\n")


class _Analyzer:
    def __init__(self, flags: int) -> None:
        self.ignorecase = bool(flags & re.IGNORECASE)
        self.dotall = bool(flags & re.DOTALL)
        self.samples: set[str] = set(_SAMPLE_BASE)

    # -- samples ---------------------------------------------------------------

    def collect_samples(self, data: Iterable[tuple[object, object]]) -> None:
        for op, av in data:
            if op in (_sre.LITERAL, _sre.NOT_LITERAL):
                self._add_code(int(av))  # type: ignore[arg-type]
            elif op is _sre.IN:
                for item_op, item_av in av:  # type: ignore[union-attr]
                    if item_op is _sre.LITERAL:
                        self._add_code(int(item_av))
                    elif item_op is _sre.RANGE:
                        low, high = item_av
                        for code in (low - 1, low, high, high + 1):
                            self._add_code(code)
            for child in self._children(op, av):
                self.collect_samples(child)

    def _add_code(self, code: int) -> None:
        if 0 <= code <= 0x10FFFF:
            char = chr(code)
            self.samples.update({char, char.lower()[:1] or char, char.upper()[:1] or char})

    @staticmethod
    def _children(op: object, av: object) -> list[list[tuple[object, object]]]:
        if op in _REPEATS:
            return [list(av[2])]  # type: ignore[index]
        if op is _sre.SUBPATTERN:
            return [list(av[3])]  # type: ignore[index]
        if op is _sre.BRANCH:
            return [list(item) for item in av[1]]  # type: ignore[index]
        if op in _ASSERTS:
            return [list(av[1])]  # type: ignore[index]
        if _ATOMIC is not None and op is _ATOMIC:
            return [list(av)]  # type: ignore[arg-type]
        if op is _sre.GROUPREF_EXISTS:
            return [list(item) for item in av[1:] if item is not None]  # type: ignore[index]
        return []

    def overlap(self, left: First, right: First) -> bool:
        return any(left.contains(char) and right.contains(char) for char in self.samples)

    # -- first sets --------------------------------------------------------------

    def first_of_item(self, op: object, av: object) -> First:
        if op is _sre.LITERAL:
            return First([_literal_pred(int(av), self.ignorecase)])  # type: ignore[arg-type]
        if op is _sre.NOT_LITERAL:
            return First([_literal_pred(int(av), self.ignorecase, negate=True)])  # type: ignore[arg-type]
        if op is _sre.ANY:
            return First([_any_pred(self.dotall)])
        if op is _sre.IN:
            return First([_class_pred(list(av), self.ignorecase)])  # type: ignore[arg-type]
        if op in _REPEATS:
            low = int(av[0])  # type: ignore[index]
            inner = self.first_of_seq(av[2])  # type: ignore[index]
            return First(inner.preds, inner.nullable or low == 0)
        if op is _sre.SUBPATTERN:
            return self.first_of_seq(av[3])  # type: ignore[index]
        if _ATOMIC is not None and op is _ATOMIC:
            return self.first_of_seq(av)  # type: ignore[arg-type]
        if op is _sre.BRANCH:
            merged = First()
            for item in av[1]:  # type: ignore[index]
                part = self.first_of_seq(item)
                merged.preds.extend(part.preds)
                merged.nullable = merged.nullable or part.nullable
            return merged
        if op in (_sre.AT,) or op in _ASSERTS:
            return First([], True)
        return First([lambda char: True], True)  # unknown: anything

    def first_of_seq(self, data: Iterable[tuple[object, object]]) -> First:
        merged = First()
        for op, av in data:
            part = self.first_of_item(op, av)
            merged.preds.extend(part.preds)
            if not part.nullable:
                return merged
        merged.nullable = True
        return merged

    # -- rules -------------------------------------------------------------------

    def check(self, data: list[tuple[object, object]], *, in_large_repeat: bool = False, in_assert: bool = False) -> None:
        for op, av in data:
            if op in (_sre.GROUPREF, _sre.GROUPREF_EXISTS) or op is getattr(_sre, "GROUPREF_IGNORE", None):
                raise RegexRejected(f"{COMPLEX}(역참조·조건 그룹은 쓸 수 없습니다)")
            if op in _REPEATS:
                low, high, body = av  # type: ignore[misc]
                variable = high != low
                large = high == _MAXREPEAT or int(high) > SMALL_REPEAT_MAX
                if in_large_repeat and variable and int(high) > 1:
                    raise RegexRejected(f"{COMPLEX}(반복 안에 다시 반복이 있습니다)")
                if in_assert and int(high) > 1:
                    raise RegexRejected(f"{COMPLEX}(전후방 탐색 안에 반복이 있습니다)")
                if large:
                    self._check_repeat_body(list(body))
                self.check(list(body), in_large_repeat=in_large_repeat or large, in_assert=in_assert)
                continue
            if op in _ASSERTS:
                if in_large_repeat:
                    raise RegexRejected(f"{COMPLEX}(반복 안에 전후방 탐색이 있습니다)")
                self.check(list(av[1]), in_large_repeat=in_large_repeat, in_assert=True)  # type: ignore[index]
                continue
            if op is _sre.BRANCH:
                for item in av[1]:  # type: ignore[index]
                    self.check(list(item), in_large_repeat=in_large_repeat, in_assert=in_assert)
                    self.check_chains(list(item))
                continue
            for child in self._children(op, av):
                self.check(child, in_large_repeat=in_large_repeat, in_assert=in_assert)

    def _check_repeat_body(self, body: list[tuple[object, object]]) -> None:
        """Alternations inside a large repeat must not overlap (``(a|b|ab)*``)."""
        for op, av in body:
            if op is _sre.BRANCH:
                firsts = [self.first_of_seq(item) for item in av[1]]  # type: ignore[index]
                if any(item.nullable for item in firsts):
                    raise RegexRejected(f"{COMPLEX}(반복 안의 선택지가 빈 문자열과 일치합니다)")
                for index, left in enumerate(firsts):
                    for right in firsts[index + 1 :]:
                        if self.overlap(left, right):
                            raise RegexRejected(f"{COMPLEX}(반복 안의 선택지들이 같은 글자로 시작할 수 있습니다)")
            for child in self._children(op, av):
                self._check_repeat_body(child)

    def _flatten(self, data: Iterable[tuple[object, object]]) -> Iterator[tuple[object, object]]:
        """Items of a sequence with plain (non-repeated) groups inlined."""
        for op, av in data:
            if op is _sre.SUBPATTERN:
                yield from self._flatten(av[3])  # type: ignore[index]
            elif _ATOMIC is not None and op is _ATOMIC:
                yield from self._flatten(av)  # type: ignore[arg-type]
            else:
                yield op, av

    def check_chains(self, data: list[tuple[object, object]]) -> None:
        """Unbounded quantifiers competing for the same characters (polynomial backtracking)."""
        # open: (first set of an unbounded repeat, chain length, mandatory item seen since)
        open_: list[list[object]] = []
        for op, av in self._flatten(data):
            if op in _REPEATS:
                low, high, body = av  # type: ignore[misc]
                self.check_chains(list(body))
                if high == _MAXREPEAT or int(high) > SMALL_REPEAT_MAX:
                    current = self.first_of_seq(body)
                    chain = 1
                    for other, length, separated in open_:
                        if self.overlap(other, current):  # type: ignore[arg-type]
                            if not separated:
                                raise RegexRejected(f"{COMPLEX}(같은 글자를 나눠 가질 수 있는 반복이 연달아 있습니다)")
                            chain = max(chain, int(length) + 1)  # type: ignore[call-overload]
                    if chain > 2:
                        raise RegexRejected(f"{COMPLEX}(같은 글자를 나눠 가질 수 있는 반복이 세 개 이상 이어집니다)")
                    if int(low) >= 1:
                        open_ = self._close(open_, current)
                    open_.append([current, chain, False])
                    continue
                if low == 0:
                    continue  # optional bounded item: chains continue through it
                item_first = self.first_of_seq(body)
            elif op is _sre.BRANCH:
                for item in av[1]:  # type: ignore[index]
                    self.check_chains(list(item))
                item_first = self.first_of_item(op, av)
                if item_first.nullable:
                    continue
            else:
                item_first = self.first_of_item(op, av)
                if item_first.nullable:
                    continue
            open_ = self._close(open_, item_first)

    def _close(self, open_: list[list[object]], item_first: First) -> list[list[object]]:
        """A mandatory item: repeats that cannot consume it end here; the others continue past it."""
        kept = []
        for entry in open_:
            if self.overlap(entry[0], item_first):  # type: ignore[arg-type]
                entry[2] = True
                kept.append(entry)
        return kept


@dataclass
class RegexInfo:
    compiled: re.Pattern[str]
    flags: int
    literal: str


def _parse(pattern: str, flags: int) -> tuple[list[tuple[object, object]], int]:
    parsed = _sre_parse.parse(pattern, flags)
    return list(parsed.data), int(parsed.state.flags)


def analyze_regex(pattern: str, ignorecase: bool = False) -> RegexInfo:
    """Compile and statically check ``pattern``; :class:`RegexRejected` / ``re.error`` when unusable."""
    if len(pattern) > MAX_REGEX_CHARS:
        raise RegexRejected(f"정규식이 너무 깁니다(최대 {MAX_REGEX_CHARS}자)")
    flags = re.IGNORECASE if ignorecase else 0
    compiled = re.compile(pattern, flags)
    data, effective = _parse(pattern, flags)
    analyzer = _Analyzer(effective)
    analyzer.collect_samples(data)
    analyzer.check(data)
    analyzer.check_chains(data)
    return RegexInfo(compiled=compiled, flags=effective, literal=max(_required_literals(data, effective), key=len, default=""))


# ---------------------------------------------------------------------------
# required literal (FTS prefilter)
# ---------------------------------------------------------------------------


def _usable_char(char: str, ignorecase: bool) -> bool:
    if char in "\x00\n\r":
        return False
    if not ignorecase:
        return True
    if char.isascii():
        return char not in _IGNORECASE_UNSAFE_ASCII
    return char.lower() == char == char.upper()


def leading_word(pattern: str, *, ignorecase: bool) -> str | None:
    """A required word prefix, accounting for flags, optional groups and quantifiers."""
    try:
        items, _ = _parse(pattern.lstrip("^"), re.IGNORECASE if ignorecase else 0)
    except (re.error, OverflowError):
        return None
    while items:
        op, arg = items[0]
        if op is _sre.AT:
            items = items[1:]
        elif op is _sre.SUBPATTERN:
            items = arg[3]
        elif op in _REPEATS and arg[0]:
            items = arg[2]
        else:
            break
    word = ""
    for op, arg in items:
        if op is not _sre.LITERAL:
            break
        char = chr(arg)
        # unicode61 folds long s and the Kelvin sign. The caller must also
        # look up dotless i, which Python matches but unicode61 keeps distinct.
        if not char.isalnum() or (ignorecase and not char.isascii() and char.lower() != char.upper()):
            break
        word += char
    return word.lower() if len(word) >= 2 else None


def _required_literals(data: list[tuple[object, object]], flags: int) -> list[str]:
    if flags & getattr(re, "LOCALE", 0):
        return []
    ignorecase = bool(flags & re.IGNORECASE)
    literals: list[str] = []
    run: list[str] = []

    def flush() -> None:
        if run:
            literals.append("".join(run))
            run.clear()

    def walk(items: Iterable[tuple[object, object]]) -> None:
        for op, av in items:
            if op is _sre.LITERAL:
                char = chr(int(av))  # type: ignore[arg-type]
                if _usable_char(char, ignorecase):
                    run.append(char)
                else:
                    flush()
            elif op is _sre.SUBPATTERN and not av[1] and not av[2]:  # type: ignore[index]
                walk(av[3])  # type: ignore[index]
            elif op in _REPEATS and int(av[0]) >= 1:  # type: ignore[index]
                flush()
                literals.extend(_required_literals(list(av[2]), flags))  # type: ignore[index]
            else:
                flush()

    walk(data)
    flush()
    return literals


# ---------------------------------------------------------------------------
# bounded matching
# ---------------------------------------------------------------------------


_END_ATS = frozenset(
    getattr(_sre, name)
    for name in (
        "AT_END",
        "AT_END_LINE",
        "AT_END_STRING",
        "AT_BOUNDARY",
        "AT_NON_BOUNDARY",
        "AT_LOC_BOUNDARY",
        "AT_LOC_NON_BOUNDARY",
        "AT_UNI_BOUNDARY",
        "AT_UNI_NON_BOUNDARY",
    )
    if hasattr(_sre, name)
)
_END_AT_READ = 2


def _read_ahead(data: Iterable[tuple[object, object]]) -> int:
    """Characters past a match's end the pattern may read (``$``, ``\\Z``, ``\\b``, ``\\B``, lookaheads).

    Searched with ``endpos``, these checks take the window end for the end of
    the row. ``$`` reads two characters (a final newline, then the end); a
    lookahead reads its body past its position. 0: a match found with
    ``endpos`` is a match of the whole row.
    """
    ahead = 0
    for op, av in data:
        if op is _sre.AT:
            if av in _END_ATS:
                ahead = max(ahead, _END_AT_READ)
        elif op in _ASSERTS:
            direction, body = av  # type: ignore[misc]
            inner = _read_ahead(body)
            if direction == 1:
                inner += min(int(body.getwidth()[1]), SLICE_CHARS)
            ahead = max(ahead, inner)
        else:
            for child in _Analyzer._children(op, av):
                ahead = max(ahead, _read_ahead(child))
    return ahead


def _overlap(size: int) -> int:
    return size * SLICE_OVERLAP // SLICE_CHARS


def _windows(limit: int, text: str, size: int = SLICE_CHARS) -> Iterator[tuple[int, int, int | None]]:
    """``(start, end, next_start)`` over ``text[:limit]``; ``next_start`` is ``None`` for the last window."""
    overlap = _overlap(size)
    start = 0
    while True:
        end = min(limit, start + size)
        if end < limit:
            cut = text.rfind("\n", start + size - overlap, end)
            if cut > start:
                end = cut + 1
        if end >= limit:
            yield start, end, None
            return
        next_start = max(start + 1, end - overlap)
        yield start, end, next_start
        start = next_start


class RowTimeout(Exception):
    """A row exceeded ``ROW_SECONDS`` (between bounded calls); the caller reports it, never as a non-match."""


class RowTruncated(Exception):
    """A row longer than ``ROW_MAX_CHARS`` has no match in its first ``limit`` characters; the caller reports it as partly checked."""

    def __init__(self, limit: int) -> None:
        super().__init__(limit)
        self.limit = limit


class GuardedRegex:
    """``search``/``spans`` on bounded windows of the whole row with a per-row time limit."""

    def __init__(self, compiled: re.Pattern[str], *, row_seconds: float = ROW_SECONDS) -> None:
        self.compiled = compiled
        self.pattern = compiled.pattern
        self.row_seconds = row_seconds
        data, flags = _parse(compiled.pattern, compiled.flags)
        self.read_ahead = _read_ahead(data)
        # Unlike the FTS prefilter, the second check uses Python's own case rules.
        # Keep complete words even when they contain I, K, S or non-ASCII letters.
        words = sorted(dict.fromkeys(_required_literals(data, flags & ~re.IGNORECASE)), key=len, reverse=True)
        self.second_literal = self.second_ignorecase = None
        if len(words) > 1 and len(words[1]) >= 3:
            pattern = re.escape(words[1])
            self.second_literal = re.compile(pattern)
            if flags & re.IGNORECASE:
                self.second_ignorecase = re.compile(pattern, flags & (re.IGNORECASE | re.ASCII))

    def _settled(self, match_end: int, window_end: int, length: int) -> bool:
        """A match ending at ``match_end`` read nothing at or past ``window_end``, or that is the row's end."""
        return window_end >= length or match_end + self.read_ahead <= window_end

    def search(self, text: str) -> tuple[int, int] | None:
        """First match span or ``None``.

        A match that may have read the window end instead of the row is left to
        the next window when that one starts at or before it, else matched again
        at its start with one more slice of text; if that is not settled either,
        the window is searched on from the next character.

        :class:`RowTimeout` when the row is over its time limit; :class:`RowTruncated` when the
        row is longer than ``ROW_MAX_CHARS`` and has no match in its first ``ROW_MAX_CHARS``.
        """
        length = len(text)
        limit = min(length, ROW_MAX_CHARS)
        found = self._search_by(text, limit, time.monotonic() + self.row_seconds)
        if found is None and limit < length:
            raise RowTruncated(limit)
        return found

    def matches_by(self, text: str, deadline: float) -> bool:
        """Whether the pattern matches anywhere in the whole ``text``; :class:`RowTimeout` when
        that is not known by ``deadline`` (``time.monotonic``)."""
        return self._search_by(text, len(text), deadline) is not None

    def _search_by(self, text: str, limit: int, deadline: float) -> tuple[int, int] | None:
        """One ``search`` call cannot be stopped, so the first pass uses small windows. They miss a
        match longer than their overlap; wider passes follow, up to the whole text, while the time
        left allows for a pass that takes the square of the growth longer (two repeats that share
        characters are cubic in the window)."""
        # The exact spelling is cheap even when the case-insensitive search would scan the whole row.
        if self.second_literal and SLICE_CHARS < limit <= ROW_MAX_CHARS and self.second_literal.search(text, 0, limit) is None:
            if self.second_ignorecase is None or self.second_ignorecase.search(text, 0, limit) is None:
                return None
        size = SLICE_CHARS
        while True:
            began = time.monotonic()
            found = self._first(text, limit, size, deadline)
            if found is not None or size >= limit or self.longest + self.read_ahead <= _overlap(size):
                return found
            now = time.monotonic()
            growth = math.sqrt(max(0.0, deadline - now) / max(now - began, 1e-6))
            if growth < 2:
                raise RowTimeout()
            size = min(limit, int(size * growth))

    @functools.cached_property
    def longest(self) -> int:
        """The most characters one match can have."""
        return int(_sre_parse.parse(self.pattern, self.compiled.flags).getwidth()[1])

    def _first(self, text: str, limit: int, size: int, deadline: float) -> tuple[int, int] | None:
        """First match span in ``text[:limit]``, searched in windows of ``size`` characters."""
        length = len(text)
        for start, end, next_start in _windows(limit, text, size):
            pos = start
            while pos <= end:
                found = self.compiled.search(text, pos, end)
                if found is None:
                    break
                if self._settled(found.end(), end, length):
                    return found.span()
                begin = found.start()
                if next_start is not None and begin >= next_start:
                    break
                more = min(length, end + size)
                again = self.compiled.match(text, begin, more)
                if again is not None and self._settled(again.end(), more, length):
                    return again.span()
                if time.monotonic() > deadline:
                    raise RowTimeout()
                pos = begin + 1
            if next_start is not None and time.monotonic() > deadline:
                raise RowTimeout()
        return None

    def spans(self, text: str, start: int, end: int, limit: int) -> list[tuple[int, int]]:
        """Non-empty match spans inside the snippet window ``text[start:end]`` (at most one slice), relative to ``start``.

        The window is matched in place, so anchors and word boundaries see the row around it;
        a span that may have read the window end instead of the row is left out.
        """
        end = min(end, start + SLICE_CHARS)
        length = len(text)
        out: list[tuple[int, int]] = []
        for found in self.compiled.finditer(text, start, end):
            match_start, match_end = found.span()
            if match_end > match_start and self._settled(match_end, end, length):
                out.append((match_start - start, match_end - start))
                if len(out) >= limit:
                    break
        return out
