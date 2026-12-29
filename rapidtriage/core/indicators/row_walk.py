"""Scalar traversal of JSON rows with JSON pointers and source context."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from typing import Protocol

from ..json_stream import ARRAY_TYPES
from .field_policy import (
    EVIDENCE_PAYLOAD_MEMBERS,
    INDICATOR_EXCLUDED_ARTIFACT_TYPES,
    is_evidence_named_map,
    is_payload_head,
    is_provenance_leaf,
    is_provenance_subtree,
)
from .tokens import holds_indicator

MAX_SCALAR_LENGTH = 4096


class RowRules(Protocol):
    """Rules with conditions beside the indicator value."""

    def names(self, indicator_type: str, value: str) -> bool: ...

    def matching(self, row: Mapping[str, object]) -> list[str]: ...


_ROW = re.compile(r"(?:/providers/\d+)?/(?:artifacts|candidates|results|inventory)/\d+")
_PLAIN_TYPES = frozenset({str, int, float, bool})


class _RowRuleIds:
    """The conditional rules a row satisfies, worked out once and only when a rule names an indicator of the row."""

    __slots__ = ("_ids", "_row", "_rules")

    def __init__(self, rules: RowRules, row: Mapping[str, object]) -> None:
        self._rules, self._row = rules, row
        self._ids: list[str] | None = None

    def ids(self, indicator_type: str, value: str) -> list[str]:
        if not self._rules.names(indicator_type, value):
            return []
        if self._ids is None:
            self._ids = self._rules.matching(self._row)
        return self._ids


def iter_scalar_contexts(
    value: object, pointer: str = "", *, wanted: Callable[[str], bool] | None = None,
    row_rules: RowRules | None = None, rejections: Counter[str] | None = None, inherited: dict[str, str] | None = None,
) -> Iterable[tuple[str, str, dict[str, str]]]:
    """``(pointer, text, context)`` of the scalar members of every mapping in ``value`` that may hold evidence.

    ``wanted`` leaves out the texts it refuses before their pointer and context are made.
    """
    if isinstance(value, Mapping):
        if str(value.get("artifact_type") or "") in INDICATOR_EXCLUDED_ARTIFACT_TYPES:
            return
        context = context_from_mapping(value)
        if inherited and not _ROW.fullmatch(pointer) and not (context.get("path") or context.get("source_path")):
            for name in ("path", "source_path"):
                if name in inherited:
                    context[name] = inherited[name]
        if inherited and "_rule_ids" in inherited:
            context["_rule_ids"] = inherited["_rule_ids"]
        if row_rules is not None and _ROW.fullmatch(pointer):
            context["_rule_ids"] = _RowRuleIds(row_rules, value)
        head = is_payload_head(pointer)
        for key, item in value.items():
            if item is None:
                continue
            key_text = str(key)
            if head and key_text not in EVIDENCE_PAYLOAD_MEMBERS:
                continue
            if type(item) not in _PLAIN_TYPES and isinstance(item, (Mapping, *ARRAY_TYPES)):
                if key_text != "ioc_hits" and (not is_provenance_subtree(key_text) or is_evidence_named_map(pointer)):
                    if not is_evidence_named_map(pointer) and is_provenance_leaf(key_text):
                        continue
                    yield from iter_scalar_contexts(
                        item, f"{pointer}/{escape_pointer(key_text)}", wanted=wanted, rejections=rejections, row_rules=row_rules, inherited=context
                    )
                continue
            if is_provenance_leaf(key_text) and not is_evidence_named_map(pointer):
                continue
            chain = value.get("url_chain")
            if key_text == "source_url" and isinstance(chain, list) and chain and item == chain[0]:
                continue  # WHY: Chromium repeats the first redirect in the artifact’s source_url.
            text = str(item)
            if _eligible(text, wanted, rejections):
                yield f"{pointer}/{escape_pointer(key_text)}", text, context
        return
    if isinstance(value, ARRAY_TYPES):
        for index, item in enumerate(value):
            if isinstance(item, str) and _eligible(item, wanted, rejections):
                yield f"{pointer}/{index}", item, inherited or {}
            elif type(item) not in _PLAIN_TYPES:
                yield from iter_scalar_contexts(item, f"{pointer}/{index}", wanted=wanted, rejections=rejections, row_rules=row_rules, inherited=inherited)


def _eligible(text: str, wanted: Callable[[str], bool] | None, rejections: Counter[str] | None) -> bool:
    if len(text) > MAX_SCALAR_LENGTH:
        note_long_field(text, rejections)
        return False
    return bool(text) and (wanted is None or wanted(text))


def note_long_field(text: str, rejections: Counter[str] | None) -> None:
    """Count a field left out for its length when it holds something an indicator scan would have read."""
    if rejections is not None and holds_indicator(text):
        rejections["field:too-long"] += 1


CONTEXT_KEYS: tuple[str, ...] = ("path", "source_path", "artifact_type", "kind", "event_type", "source", "parser")


def context_from_mapping(value: Mapping[str, object]) -> dict[str, str]:
    context: dict[str, str] = {}
    for key in CONTEXT_KEYS:
        item = value.get(key)
        if item not in (None, ""):
            context[key] = str(item)
    return context


def escape_pointer(value: str) -> str:
    return value.replace("~", "~0").replace("/", "~1")
