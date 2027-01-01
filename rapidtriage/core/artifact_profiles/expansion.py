"""Merge profile templates back into a stored row."""

from __future__ import annotations

import copy
from collections.abc import Mapping
from typing import Any

from .hoist_rules import _MISSING, CONTEXT_REF_KEY, ENVELOPE_KEY, PROFILE_REF_KEY


def _merge(template: object, residue: object = _MISSING, *, copy_template: bool = True) -> object:
    """Inverse of ``_split``: deep-merge a residue over its template.

    ``copy_template=False`` shares template sub-objects with the result
    (read-only consumers; avoids a deepcopy per row).
    """
    if residue is _MISSING:
        return copy.deepcopy(template) if copy_template else template
    if isinstance(template, dict) and isinstance(residue, dict):
        merged = {
            key: (
                _merge(value, residue[key], copy_template=copy_template)
                if key in residue
                else (copy.deepcopy(value) if copy_template else value)
            )
            for key, value in template.items()
        }
        for key, value in residue.items():
            if key not in template:
                merged[key] = value
        return merged
    if isinstance(template, list) and isinstance(residue, list) and len(template) == len(residue):
        return [
            _merge(item, residue_item, copy_template=copy_template)
            for item, residue_item in zip(template, residue)
        ]
    return residue


def _merge_shared(template: object, residue: object = _MISSING) -> object:
    return _merge(template, residue, copy_template=False)


def _merge_profile_level(
    expanded: dict[str, object],
    level: Mapping[str, object],
    *,
    copy_templates: bool,
    native: Any = None,
) -> None:
    if native is not None and not copy_templates:
        # Rust merge of plain nodes; any other node is merged by ``_merge_shared``.
        def merge(template: object, residue: object) -> object:
            return native.profile_merge(template, residue, _MISSING, _merge_shared)

    else:

        def merge(template: object, residue: object) -> object:
            return _merge(template, residue, copy_template=copy_templates)

    detail_templates = level.get("details")
    if isinstance(detail_templates, Mapping):
        details = dict(expanded.get("details") or {})
        for key, template in detail_templates.items():
            details[key] = merge(template, details.get(key, _MISSING))
        expanded["details"] = details
    envelope_template = level.get(ENVELOPE_KEY)
    if envelope_template is not None:
        expanded[ENVELOPE_KEY] = merge(envelope_template, expanded.get(ENVELOPE_KEY) or {})


def decoded_details(details: Mapping[str, object], codes: Mapping[str, object]) -> dict[str, object]:
    """``details`` with each coded label in place of its index; a number outside the labels of its key is kept as an error record.

    The native viewer scans (``rowscan/profile.rs``) read codes the same way."""
    decoded = dict(details)
    for key, values in codes.items():
        index = decoded.get(key)
        if isinstance(index, int) and not isinstance(index, bool) and isinstance(values, list):
            decoded[key] = values[index] if 0 <= index < len(values) else {"raw_code": index, "decode_error": "out-of-range"}
    return decoded


def expand_profile(
    record: Mapping[str, object],
    profiles: Mapping[str, Mapping[str, object]] | None,
    *,
    copy_templates: bool = True,
    include_type_templates: bool = True,
    native: Any = None,
) -> dict[str, object]:
    """Return ``record`` with its profile templates merged back (inverse of hoisting).

    The per-source context (``context_ref``) is merged first, then the
    per-type profile. With ``copy_templates=False`` the expanded row shares
    (read-only) template objects with ``profiles``. With
    ``include_type_templates=False`` only codes and the per-file context are
    restored: the row keeps everything that varies, without the per-type
    boilerplate (``profile_ref`` is kept so the row can still be expanded).
    ``native`` (``rapidcore_native``, opt-in EVTX engine) merges shared
    (``copy_templates=False``) templates in Rust with the same result.
    """
    expanded = dict(record)
    ref = expanded.pop(PROFILE_REF_KEY, None)
    context_ref = expanded.pop(CONTEXT_REF_KEY, None)
    if not ref or not profiles:
        return expanded
    profile = profiles.get(str(ref))
    if not isinstance(profile, Mapping):
        return expanded
    codes = profile.get("codes")
    if isinstance(codes, Mapping) and isinstance(expanded.get("details"), Mapping):
        expanded["details"] = decoded_details(expanded["details"], codes)  # type: ignore[arg-type]
    contexts = profile.get("contexts")
    if context_ref and isinstance(contexts, Mapping):
        # Contexts are keyed by the row's source file (path).
        context = contexts.get(str(expanded.get("path") or ""))
        if isinstance(context, Mapping):
            _merge_profile_level(expanded, context, copy_templates=copy_templates, native=native)
    if not include_type_templates:
        expanded[PROFILE_REF_KEY] = ref
        return expanded
    _merge_profile_level(expanded, profile, copy_templates=copy_templates, native=native)
    return expanded
