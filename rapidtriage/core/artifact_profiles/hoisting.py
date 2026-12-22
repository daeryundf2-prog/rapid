"""Hoist constant blocks out of an in-memory list of rows."""

from __future__ import annotations

from collections.abc import Callable, Iterable, MutableMapping, Sequence

from .hoist_rules import (
    _MISSING,
    _SCALAR_TYPES,
    CODE_MAX_DISTINCT,
    CODE_MIN_AVERAGE_CHARS,
    CODE_MIN_ROWS,
    CONTEXT_MIN_ROWS,
    CONTEXT_REF_KEY,
    ENVELOPE_KEY,
    PROFILE_REF_KEY,
    _all_identical,
    _any_key,
    _key_selector,
    is_hoistable_detail_key,
    is_hoistable_scalar_key,
)


def _split(values: Sequence[object]) -> tuple[bool, object, list[object]]:
    """Split ``values`` into a shared template and per-value residues.

    Returns ``(hoisted, template, residues)``. A residue of ``_MISSING``
    means the value equals the template exactly. ``hoisted`` is False when
    nothing is shared (the caller keeps the values untouched).
    """
    if _all_identical(values):
        return True, values[0], [_MISSING] * len(values)
    if all(isinstance(value, dict) for value in values):
        first = values[0]
        shared_keys = [key for key in first if all(key in value for value in values[1:])]
        template: dict[str, object] = {}
        residues: list[dict[str, object]] = [dict(value) for value in values]  # type: ignore[arg-type]
        for key in shared_keys:
            hoisted, child_template, child_residues = _split([value[key] for value in values])  # type: ignore[index]
            if not hoisted:
                continue
            template[key] = child_template
            for residue, child in zip(residues, child_residues):
                if child is _MISSING:
                    del residue[key]
                else:
                    residue[key] = child
        if not template:
            return False, None, list(values)
        return True, template, [residue if residue else _MISSING for residue in residues]
    if all(isinstance(value, list) for value in values):
        length = len(values[0])  # type: ignore[arg-type]
        if (
            length
            and all(len(value) == length for value in values)  # type: ignore[arg-type]
            and all(isinstance(item, dict) for value in values for item in value)  # type: ignore[union-attr]
        ):
            list_template: list[object] = []
            list_residues: list[list[object]] = [[None] * length for _ in values]
            any_hoisted = False
            for index in range(length):
                column = [value[index] for value in values]  # type: ignore[index]
                hoisted, child_template, child_residues = _split(column)
                if hoisted:
                    any_hoisted = True
                    list_template.append(child_template)
                    for residue, child in zip(list_residues, child_residues):
                        residue[index] = {} if child is _MISSING else child
                else:
                    # An empty-object template merges back to the full item.
                    list_template.append({})
                    for residue, item in zip(list_residues, column):
                        residue[index] = item
            if not any_hoisted:
                return False, None, list(values)
            return True, list_template, [
                _MISSING if all(item == {} for item in residue) else residue for residue in list_residues
            ]
    return False, None, list(values)


def _hoist_group(
    group: Sequence[MutableMapping[str, object]],
    candidate: Callable[[str, object], bool],
    *,
    hoist_envelope: bool,
) -> dict[str, object]:
    """Hoist the constant parts shared by every row of ``group``; return the templates."""
    first_details = group[0]["details"]
    assert isinstance(first_details, dict)
    candidate_keys = [
        key
        for key, value in first_details.items()
        if candidate(str(key), value) and all(key in record["details"] for record in group[1:])  # type: ignore[operator]
    ]
    detail_templates: dict[str, object] = {}
    for key in candidate_keys:
        hoisted, template, residues = _split([record["details"][key] for record in group])  # type: ignore[index]
        if not hoisted:
            continue
        detail_templates[key] = template
        for record, residue in zip(group, residues):
            details = record["details"]
            assert isinstance(details, dict)
            if residue is _MISSING:
                del details[key]
            else:
                details[key] = residue
    profile: dict[str, object] = {}
    if detail_templates:
        profile["details"] = detail_templates
    if hoist_envelope and all(isinstance(record.get(ENVELOPE_KEY), dict) for record in group):
        hoisted, template, residues = _split([record[ENVELOPE_KEY] for record in group])
        if hoisted and template:
            profile[ENVELOPE_KEY] = template
            for record, residue in zip(group, residues):
                record[ENVELOPE_KEY] = {} if residue is _MISSING else residue
    return profile


def hoist_constant_blocks(
    records: list[MutableMapping[str, object]],
    *,
    keys: Iterable[str] | Callable[[str], bool] = is_hoistable_detail_key,
    hoist_envelope: bool = True,
    hoist_scalars: bool = True,
    source_contexts: bool = True,
    context_min_rows: int = CONTEXT_MIN_ROWS,
    encode_values: bool = True,
) -> tuple[list[MutableMapping[str, object]], dict[str, dict[str, object]]]:
    """Hoist per-type constant (parts of) ``details`` blocks into profiles.

    ``records`` are artifact row dicts (``provider``/``artifact_type``/
    ``path``/``details``[/``artifact_record``]); they are updated in place
    and returned. ``keys`` is a key collection or predicate selecting the
    ``details`` keys that may be hoisted; a key is hoisted for a type only
    when every record of that type carries it. ``hoist_scalars`` also
    hoists scalar values that are identical across the type (see
    ``is_hoistable_scalar_key``). Returns ``(records, profiles)`` where
    ``profiles[artifact_type]`` holds ``details`` (and, with
    ``hoist_envelope``, ``artifact_record``) templates.

    With ``source_contexts``, rows of one type that share a source file
    (``path``; at least ``context_min_rows`` of them, e.g. every event of one
    EVTX or every reference of one PF) then hoist whatever is still
    identical across that file into ``profiles[type]["contexts"][path]``
    and carry ``context_ref: true`` (looked up by the row's ``path``):
    per-file context is stored once per
    file instead of once per row. Only exactly-equal values move, so this is
    lossless like the type level.

    With ``encode_values``, short-vocabulary string labels still on the rows
    are dictionary-encoded (``profiles[type]["codes"][key]`` lists the
    values, rows hold the index); ``expand_profile`` decodes them first.
    """
    selector = _key_selector(keys)

    def type_candidate(key: str, value: object) -> bool:
        return selector(key) or (
            hoist_scalars and isinstance(value, _SCALAR_TYPES) and is_hoistable_scalar_key(key)
        )

    by_type: dict[str, list[MutableMapping[str, object]]] = {}
    for record in records:
        if isinstance(record, MutableMapping) and isinstance(record.get("details"), dict):
            by_type.setdefault(str(record.get("artifact_type") or ""), []).append(record)
    profiles: dict[str, dict[str, object]] = {}
    for artifact_type in sorted(by_type):
        group = by_type[artifact_type]
        if len(group) < 2:
            continue
        profile = _hoist_group(group, type_candidate, hoist_envelope=hoist_envelope)
        contexts: dict[str, object] = {}
        if source_contexts:
            by_path: dict[str, list[MutableMapping[str, object]]] = {}
            for record in group:
                by_path.setdefault(str(record.get("path") or ""), []).append(record)
            for path in sorted(by_path):
                rows = by_path[path]
                if not path or len(rows) < max(2, context_min_rows):
                    continue
                context = _hoist_group(rows, _any_key, hoist_envelope=hoist_envelope)
                if context:
                    contexts[path] = context
                    for record in rows:
                        record[CONTEXT_REF_KEY] = True
        if contexts:
            profile["contexts"] = contexts
        if encode_values:
            codes = _encode_low_cardinality(group)
            if codes:
                profile["codes"] = codes
        if profile:
            profiles[artifact_type] = profile
            for record in group:
                record[PROFILE_REF_KEY] = artifact_type
    return records, profiles


def _encode_low_cardinality(group: Sequence[MutableMapping[str, object]]) -> dict[str, list[str]]:
    """Dictionary-encode short-vocabulary string labels left on the rows.

    For a ``details`` key whose remaining string values take at most
    ``CODE_MAX_DISTINCT`` distinct values across the type (status labels,
    categories, fidelity codes), the profile keeps the value list and each
    row keeps the integer index. Only keys every carrying row holds as a
    string are encoded; identity-like names are never encoded.
    """
    if len(group) < CODE_MIN_ROWS:
        return {}
    vocab: dict[str, dict[str, int]] = {}
    rejected: set[str] = set()
    for record in group:
        details = record["details"]
        assert isinstance(details, dict)
        for key, value in details.items():
            if key in rejected:
                continue
            if not isinstance(value, str) or not is_hoistable_scalar_key(str(key)):
                rejected.add(key)
                vocab.pop(key, None)
                continue
            values = vocab.setdefault(key, {})
            if value not in values:
                if len(values) >= CODE_MAX_DISTINCT:
                    rejected.add(key)
                    vocab.pop(key, None)
                    continue
                values[value] = len(values)
    codes: dict[str, list[str]] = {}
    for key in sorted(vocab):
        values = vocab[key]
        if sum(len(value) for value in values) / max(1, len(values)) < CODE_MIN_AVERAGE_CHARS:
            continue
        codes[key] = list(values)
        for record in group:
            details = record["details"]
            assert isinstance(details, dict)
            if key in details:
                details[key] = values[details[key]]
    return codes
