"""Scalar traversal of JSON rows with JSON pointers and source context."""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from .field_policy import (
    EVIDENCE_PAYLOAD_MEMBERS,
    is_evidence_named_map,
    is_payload_head,
    is_provenance_leaf,
    is_provenance_subtree,
)

# WHY: EVTX rows keep script blocks and command lines whole up to 64 KiB; a shorter limit skipped the URLs and addresses in them without a trace.
MAX_SCALAR_LENGTH = 64 * 1024


def iter_scalar_contexts(value: object, pointer: str = "") -> Iterable[tuple[str, str, dict[str, str]]]:
    if isinstance(value, Mapping):
        context = context_from_mapping(value)
        head = is_payload_head(pointer)
        for key, item in value.items():
            key_text = str(key)
            if head and key_text not in EVIDENCE_PAYLOAD_MEMBERS:
                continue
            child_pointer = f"{pointer}/{escape_pointer(key_text)}"
            if isinstance(item, (Mapping, list)):
                if key_text == "ioc_hits" or (is_provenance_subtree(key_text) and not is_evidence_named_map(pointer)):
                    continue
                if isinstance(item, list):
                    skipped = is_provenance_leaf(key_text) and not is_evidence_named_map(pointer)
                    yield from _iter_list_contexts(item, child_pointer, None if skipped else context)
                else:
                    yield from iter_scalar_contexts(item, child_pointer)
                continue
            if item is None or (is_provenance_leaf(key_text) and not is_evidence_named_map(pointer)):
                continue
            text = str(item)
            if text and len(text) <= MAX_SCALAR_LENGTH:
                yield child_pointer, text, context
        return
    if isinstance(value, list):
        yield from _iter_list_contexts(value, pointer, None)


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


def _iter_list_contexts(
    items: list[object], pointer: str, context: dict[str, str] | None
) -> Iterable[tuple[str, str, dict[str, str]]]:
    """Scalars under a list; its own plain items belong to the field that holds it (``context``; ``None``: not scanned)."""
    for index, item in enumerate(items):
        child_pointer = f"{pointer}/{index}"
        if isinstance(item, list):
            yield from _iter_list_contexts(item, child_pointer, context)
        elif isinstance(item, Mapping):
            yield from iter_scalar_contexts(item, child_pointer)
        elif context is not None and item is not None:
            text = str(item)
            if text and len(text) <= MAX_SCALAR_LENGTH:
                yield child_pointer, text, context
