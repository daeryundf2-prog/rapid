"""Capability evidence signals found in a run's artifacts."""

from __future__ import annotations

import bisect
import re
from collections.abc import Mapping, Sequence
from typing import Any

from .catalog import CAPABILITY_GROUPS

# Every character that occurs in a capability term; any other character can
# never be part of a term match, so row texts are split on runs of them.
_CAPABILITY_TERM_CHARS = frozenset(
    char
    for group in CAPABILITY_GROUPS
    for capability in group["capabilities"]
    for term in capability["terms"]
    for char in str(term).lower()
)
_NON_TERM_CHARS_RE = re.compile("[^" + "".join(re.escape(char) for char in sorted(_CAPABILITY_TERM_CHARS)) + "]+")


def infer_artifact_types(capability_id: str, terms: Sequence[str]) -> tuple[str, ...]:
    normalized_terms = tuple(term.replace(" ", "-").lower() for term in terms if term)
    candidates = [capability_id]
    candidates.extend(term for term in normalized_terms[:3] if term not in candidates)
    return tuple(item for item in candidates if item)


class ArtifactSignalIndex:
    """Artifact rows flattened once for capability signal counting.

    ``compact_text`` runs exactly once per row. A capability term can only
    match inside a maximal run of characters that occur in capability terms,
    so each row text is split into such segments and identical segments are
    shared across rows (field names repeat in every row). A term's matching
    rows are found with ``str.find`` over the NUL-joined unique segments and
    memoized as a row bitmask; a capability's count is the popcount of its
    terms' OR-ed masks -- the same as counting rows where any term is a
    substring of the row text. Terms using other characters fall back to a
    scan of the full row texts.
    """

    __slots__ = ("_masks", "payloads")

    def __init__(self, artifacts: Mapping[str, Any]) -> None:
        self.payloads: list[dict[str, Any]] = []
        for name, payload in artifacts.items():
            texts = [compact_text(row).lower() for row in artifact_rows(payload)]
            segment_masks: dict[str, int] = {}
            for row_index, text in enumerate(texts):
                bit = 1 << row_index
                for segment in _NON_TERM_CHARS_RE.split(text):
                    if segment:
                        segment_masks[segment] = segment_masks.get(segment, 0) | bit
            segments = list(segment_masks)
            starts: list[int] = []
            position = 0
            for segment in segments:
                starts.append(position)
                position += len(segment) + 1
            self.payloads.append(
                {
                    "name": str(name).lower(),
                    "size": artifact_payload_size(payload),
                    "texts": texts,
                    "joined": "\x00".join(segments),
                    "starts": starts,
                    "segment_masks": [segment_masks[segment] for segment in segments],
                    "all_rows": (1 << len(texts)) - 1,
                }
            )
        self._masks: dict[tuple[int, str], int] = {}

    def _term_mask(self, payload_index: int, term: str) -> int:
        key = (payload_index, term)
        mask = self._masks.get(key)
        if mask is not None:
            return mask
        payload = self.payloads[payload_index]
        mask = 0
        if not term:
            mask = payload["all_rows"]
        elif _CAPABILITY_TERM_CHARS.issuperset(term):
            joined: str = payload["joined"]
            starts: list[int] = payload["starts"]
            segment_masks: list[int] = payload["segment_masks"]
            found = joined.find(term)
            while found >= 0:
                segment = bisect.bisect_right(starts, found) - 1
                mask |= segment_masks[segment]
                if segment + 1 >= len(starts):
                    break
                found = joined.find(term, starts[segment + 1])
        else:
            for row_index, text in enumerate(payload["texts"]):
                if term in text:
                    mask |= 1 << row_index
        self._masks[key] = mask
        return mask

    def signal_count(self, lower_terms: Sequence[str]) -> int:
        count = 0
        for index, payload in enumerate(self.payloads):
            if any(term in payload["name"] for term in lower_terms):
                count += payload["size"]
                continue
            if not payload["texts"]:
                continue
            mask = 0
            for term in lower_terms:
                mask |= self._term_mask(index, term)
            count += mask.bit_count()
        return count


def capability_signal_count(
    terms: Sequence[str],
    *,
    run_summary: Mapping[str, Any] | None = None,
    artifacts: Mapping[str, Any] | None = None,
    prepared: ArtifactSignalIndex | None = None,
) -> int:
    lower_terms = tuple(str(term).lower() for term in terms)
    if not lower_terms:
        return 0
    count = 0
    if run_summary:
        count += text_signal_count(run_summary, lower_terms)
    if artifacts:
        index = prepared if prepared is not None else ArtifactSignalIndex(artifacts)
        count += index.signal_count(lower_terms)
    return count


def text_signal_count(payload: Mapping[str, Any], lower_terms: Sequence[str]) -> int:
    summary = payload.get("summary") if isinstance(payload.get("summary"), Mapping) else {}
    count = 0
    for key, value in summary.items():
        text = f"{key} {value}".lower()
        if any(term in text for term in lower_terms):
            count += int(value) if isinstance(value, int) and value > 0 else 1
    for key in ("mode", "root", "source", "scan_scope_root"):
        value = payload.get(key)
        if value and any(term in str(value).lower() for term in lower_terms):
            count += 1
    return count


def artifact_payload_size(payload: Any) -> int:
    if isinstance(payload, Mapping):
        pagination = payload.get("pagination")
        if isinstance(pagination, Mapping) and isinstance(pagination.get("total"), int):
            return max(0, int(pagination["total"]))
        # JSONL-backed run outputs hold only a preview inline.
        if isinstance(payload.get("record_count"), int):
            return max(0, int(payload["record_count"]))
        rows = payload.get("artifacts") or payload.get("items") or payload.get("rows")
        if isinstance(rows, Sequence) and not isinstance(rows, (str, bytes, bytearray)):
            return len(rows)
    if isinstance(payload, Sequence) and not isinstance(payload, (str, bytes, bytearray)):
        return len(payload)
    return 1 if payload else 0


def artifact_rows(payload: Any) -> list[Any]:
    if isinstance(payload, Mapping):
        for key in ("artifacts", "items", "rows", "matches"):
            rows = payload.get(key)
            if isinstance(rows, list):
                return rows
        return [payload]
    if isinstance(payload, list):
        return payload
    return []


def compact_text(value: Any, *, depth: int = 0) -> str:
    if value is None or depth > 2:
        return ""
    if isinstance(value, (str, int, float, bool)):
        return str(value)[:500]
    if isinstance(value, Mapping):
        parts = []
        for key, item in list(value.items())[:20]:
            parts.append(str(key))
            parts.append(compact_text(item, depth=depth + 1))
        return " ".join(parts)
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return " ".join(compact_text(item, depth=depth + 1) for item in list(value)[:12])
    return ""
