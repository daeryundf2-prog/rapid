"""Which detail keys may move to a profile, and the value comparison hoisting relies on."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, MutableMapping, Sequence
from typing import Any

from ..json_safe import json_default

PROFILE_REF_KEY = "profile_ref"
CONTEXT_REF_KEY = "context_ref"
# Rows of one type that share a source file are context-hoisted only when
# the file contributes at least this many rows.
CONTEXT_MIN_ROWS = 8
# Dictionary encoding of short-vocabulary string labels: applied to types
# with at least CODE_MIN_ROWS rows, for keys with at most CODE_MAX_DISTINCT
# distinct values averaging CODE_MIN_AVERAGE_CHARS characters or more.
CODE_MIN_ROWS = 64
CODE_MAX_DISTINCT = 64
CODE_MIN_AVERAGE_CHARS = 6
PROFILES_PAYLOAD_KEY = "artifact_type_profiles"
ENVELOPE_KEY = "artifact_record"
PROFILE_VERSION = "artifact-type-profiles-v1"

# Governance/validation blocks measured as per-type boilerplate on the BSH
# subset run (scripts/measure-artifact-record-bloat.py --deep-sample): exact
# names here plus the suffix families below are the hoist candidates (e.g.
# commercial_uplift_evidence, core_accuracy_gates, *_validation_matrix,
# *_report_grade_assessment, *_analyst_review_profile, *_native_capabilities,
# *_report_citation_manifest, commercial_grade_blockers).
HOIST_DETAIL_KEYS = frozenset(
    {
        "forensic_review",
        "recommended_parsers",
        "validation_guidance",
        "reportability_decision",
        "triage_recommendation",
        "not_proof_of",
        "source_viewer_locator",
        "message_rendering",
        "record_projection",
        "note",
    }
)
# Suffix families of per-record governance/validation blocks. Within them
# only sub-values identical across every record of a type are hoisted, so a
# block that embeds per-record data keeps that data on the record.
HOIST_DETAIL_KEY_SUFFIXES = (
    "_profile",
    "_manifest",
    "_matrix",
    "_assessment",
    "_evidence",
    "_capabilities",
    "_gates",
    "_checks",
    "_plan",
    "_guidance",
    "_contract",
    "_limitations",
    "_blockers",
)
# Identity/provenance keys stay on every record even if a provider names
# them like a profile block.
NEVER_HOIST_DETAIL_KEYS = frozenset(
    {
        "source_path",
        "source_hashes",
        "source_index",
        "path",
        "timestamp",
        "event_created_at",
        "record_id",
        "event_id",
        "artifact_type",
    }
)
# Scalar ``details`` values identical across every record of a type (labels
# such as parser, parser_version, coverage_status, evidence_strength,
# reportability, validation flags) are hoisted too, except identity-like
# names: paths, hashes, ids, offsets, sizes, counts, and timestamps stay on
# every record even when they happen to be equal.
NEVER_HOIST_SCALAR_SUFFIXES = (
    "_path",
    "_paths",
    "_hash",
    "_hashes",
    "_sha256",
    "_md5",
    "_sha1",
    "_id",
    "_ids",
    "_offset",
    "_size",
    "_index",
    "_count",
    "_total",
    "_at",
    "_time",
    "_timestamp",
    "_name",
)


def is_hoistable_detail_key(key: str) -> bool:
    """True for measured per-type boilerplate keys (never identity keys)."""
    if key in NEVER_HOIST_DETAIL_KEYS:
        return False
    if key in HOIST_DETAIL_KEYS:
        return True
    return key.endswith(HOIST_DETAIL_KEY_SUFFIXES)


def is_hoistable_scalar_key(key: str) -> bool:
    """True when a constant scalar ``details`` value may move to the profile."""
    if key in NEVER_HOIST_DETAIL_KEYS:
        return False
    lowered = key.lower()
    return not (lowered.endswith(NEVER_HOIST_SCALAR_SUFFIXES) or lowered in {"id", "name", "size", "count", "offset"})


_SCALAR_TYPES = (str, int, float, bool, type(None))


class _Missing:
    __slots__ = ()

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "<missing>"


_MISSING: Any = _Missing()


def _canonical(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=json_default)


_EXACT_SCALAR_TYPES = (str, type(None))
_NUMERIC_TYPES = (bool, int, float)


def _all_identical(values: Sequence[object]) -> bool:
    first = values[0]
    first_type = type(first)
    if first_type in _EXACT_SCALAR_TYPES or first_type in _NUMERIC_TYPES:
        # Scalars: ``type(...) is`` keeps 1, 1.0 and True apart.
        return all(type(value) is first_type and value == first for value in values[1:])
    if not all(value is first or value == first for value in values[1:]):
        return False
    if len(values) == 1:
        return True
    # ``==`` treats 1 == 1.0 == True inside containers; confirm with JSON
    # identity so a hoisted value always re-expands to the exact original.
    canonical = _canonical(first)
    return all(value is first or _canonical(value) == canonical for value in values[1:])


def _key_selector(keys: Iterable[str] | Callable[[str], bool]) -> Callable[[str], bool]:
    if callable(keys):
        return keys
    allowed = frozenset(keys)
    return lambda key: key in allowed and key not in NEVER_HOIST_DETAIL_KEYS


def _any_key(_key: str, _value: object) -> bool:
    return True


def cap_list_field(details: MutableMapping[str, object], key: str, limit: int) -> None:
    """Bound ``details[key]`` to ``limit`` items with truncation markers.

    Adds ``<key>_truncated: true`` and ``<key>_total: n`` only when items
    were dropped, so uncapped records keep their exact field set.
    """
    value = details.get(key)
    if not isinstance(value, list) or len(value) <= limit:
        return
    details[f"{key}_total"] = len(value)
    details[f"{key}_truncated"] = True
    details[key] = value[:limit]
