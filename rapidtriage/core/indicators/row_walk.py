"""Scalar traversal of JSON rows with JSON pointers and source context."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping

from ..json_stream import ARRAY_TYPES
from .field_policy import (
    EVIDENCE_PAYLOAD_MEMBERS,
    is_evidence_named_map,
    is_payload_head,
    is_provenance_leaf,
    is_provenance_subtree,
)

MAX_SCALAR_LENGTH = 4096


_PLAIN_TYPES = frozenset({str, int, float, bool})


def iter_scalar_contexts(
    value: object, pointer: str = "", *, wanted: Callable[[str], bool] | None = None
) -> Iterable[tuple[str, str, dict[str, str]]]:
    """``(pointer, text, context)`` of the scalar members of every mapping in ``value`` that may hold evidence.

    ``wanted`` leaves out the texts it refuses before their pointer and context are made.
    """
    if isinstance(value, Mapping):
        context: dict[str, str] | None = None
        head = is_payload_head(pointer)
        for key, item in value.items():
            if item is None:
                continue
            key_text = str(key)
            if head and key_text not in EVIDENCE_PAYLOAD_MEMBERS:
                continue
            if type(item) not in _PLAIN_TYPES and isinstance(item, (Mapping, *ARRAY_TYPES)):
                if key_text != "ioc_hits" and (not is_provenance_subtree(key_text) or is_evidence_named_map(pointer)):
                    yield from iter_scalar_contexts(item, f"{pointer}/{escape_pointer(key_text)}", wanted=wanted)
                continue
            text = str(item)
            if not text or len(text) > MAX_SCALAR_LENGTH or (wanted is not None and not wanted(text)):
                continue
            if is_provenance_leaf(key_text) and not is_evidence_named_map(pointer):
                continue
            if context is None:
                context = context_from_mapping(value)
            yield f"{pointer}/{escape_pointer(key_text)}", text, context
        return
    if isinstance(value, ARRAY_TYPES):
        for index, item in enumerate(value):
            if type(item) not in _PLAIN_TYPES:
                yield from iter_scalar_contexts(item, f"{pointer}/{index}", wanted=wanted)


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
