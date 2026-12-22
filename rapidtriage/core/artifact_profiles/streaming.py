"""Bounded-memory hoisting over a row stream."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import Any

from .hoist_rules import (
    _EXACT_SCALAR_TYPES,
    _MISSING,
    _NUMERIC_TYPES,
    _SCALAR_TYPES,
    CODE_MAX_DISTINCT,
    CODE_MIN_AVERAGE_CHARS,
    CODE_MIN_ROWS,
    CONTEXT_MIN_ROWS,
    CONTEXT_REF_KEY,
    ENVELOPE_KEY,
    PROFILE_REF_KEY,
    _any_key,
    _canonical,
    _key_selector,
    is_hoistable_detail_key,
    is_hoistable_scalar_key,
)

# ---------------------------------------------------------------------------
# Streaming (bounded-memory) hoisting
# ---------------------------------------------------------------------------


_CanonicalCache = dict[int, tuple[object, str]]


def _same(value: object, template: object, cache: _CanonicalCache | None) -> bool:
    """Strict equality (JSON-identical) with the template's canonical form cached."""
    template_type = type(template)
    if template_type in _EXACT_SCALAR_TYPES or template_type in _NUMERIC_TYPES:
        return type(value) is template_type and value == template
    if value is template:
        return True
    if value != template:
        return False
    canonical = None
    if cache is not None:
        hit = cache.get(id(template))
        if hit is not None and hit[0] is template:
            canonical = hit[1]
    if canonical is None:
        canonical = _canonical(template)
        if cache is not None:
            cache[id(template)] = (template, canonical)
    return _canonical(value) == canonical


def _common(left: object, right: object, cache: _CanonicalCache | None = None) -> tuple[bool, object]:
    """Shared template of a running template and one more value.

    Folding ``_common`` over a column yields the template ``_split`` builds
    from the whole column (keys/elements shared by every value, leaves equal
    in every value), so templates can be built one row at a time. When
    nothing changes the same ``left`` object is returned, so cached
    canonical forms stay valid.
    """
    if _same(right, left, cache):
        return True, left
    if isinstance(left, dict) and isinstance(right, dict):
        template: dict[str, object] = {}
        unchanged = True
        for key, value in left.items():
            if key in right:
                hoisted, child = _common(value, right[key], cache)
                if hoisted:
                    template[key] = child
                    unchanged = unchanged and child is value
                    continue
            unchanged = False
        if unchanged:
            return True, left
        return (True, template) if template else (False, None)
    if (
        isinstance(left, list)
        and isinstance(right, list)
        and left
        and len(left) == len(right)
        and all(isinstance(item, dict) for item in left)
        and all(isinstance(item, dict) for item in right)
    ):
        list_template: list[object] = []
        any_hoisted = False
        unchanged = True
        for left_item, right_item in zip(left, right):
            hoisted, child = _common(left_item, right_item, cache)
            if hoisted:
                any_hoisted = True
                list_template.append(child)
                unchanged = unchanged and child is left_item
            else:
                list_template.append({})
                unchanged = unchanged and left_item == {}
        if unchanged and any_hoisted:
            return True, left
        return (True, list_template) if any_hoisted else (False, None)
    return False, None


def _residue(value: object, template: object, cache: _CanonicalCache | None = None) -> object:
    """What ``value`` keeps after ``template`` is hoisted (``_MISSING`` if nothing)."""
    if _same(value, template, cache):
        return _MISSING
    if isinstance(value, dict) and isinstance(template, dict):
        residue: dict[str, object] = {}
        for key, item in value.items():
            if key in template:
                child = _residue(item, template[key], cache)
                if child is not _MISSING:
                    residue[key] = child
            else:
                residue[key] = item
        return residue if residue else _MISSING
    if isinstance(value, list) and isinstance(template, list) and len(value) == len(template):
        items = [_residue(item, part, cache) for item, part in zip(value, template)]
        if all(item is _MISSING for item in items):
            return _MISSING
        return [{} if item is _MISSING else item for item in items]
    return value


class _TemplateTracker:
    """Running templates of one row group (a type, or one source file of a type).

    ``native`` (``rapidcore_native``, opt-in EVTX engine) folds plain rows in
    Rust (``profile_observe_details``/``profile_common``); it declines anything
    else and this Python fold runs instead, so the templates are identical.
    """

    __slots__ = ("cache", "count", "envelope", "envelope_ok", "native", "templates")

    def __init__(
        self,
        first_details: Mapping[str, object],
        candidate: Callable[[str, object], bool],
        native: Any = None,
    ) -> None:
        self.cache: _CanonicalCache = {}
        self.count = 0
        self.native = native
        self.templates: dict[str, object] = {
            key: _MISSING for key, value in first_details.items() if candidate(str(key), value)
        }
        self.envelope: object = _MISSING
        self.envelope_ok = True

    def observe(self, details: Mapping[str, object], envelope: object) -> None:
        self.count += 1
        native = self.native
        if native is None or not native.profile_observe_details(self.templates, details, _MISSING):
            for key in list(self.templates):
                if key not in details:
                    del self.templates[key]
                    continue
                current = self.templates[key]
                if current is _MISSING:
                    self.templates[key] = details[key]
                    continue
                hoisted, template = _common(current, details[key], self.cache)
                if hoisted:
                    self.templates[key] = template
                else:
                    del self.templates[key]
        if not self.envelope_ok:
            return
        if not isinstance(envelope, dict):
            self.envelope_ok = False
            self.envelope = _MISSING
        elif self.envelope is _MISSING:
            self.envelope = envelope
        else:
            folded = native.profile_common(self.envelope, envelope) if native is not None else None
            hoisted, template = folded if folded is not None else _common(self.envelope, envelope, self.cache)
            if hoisted:
                self.envelope = template
            else:
                self.envelope_ok = False
                self.envelope = _MISSING

    def profile(self) -> dict[str, object]:
        self.cache = {}
        if self.count < 2:
            return {}
        profile: dict[str, object] = {}
        if self.templates:
            profile["details"] = dict(self.templates)
        if self.envelope_ok and isinstance(self.envelope, dict) and self.envelope:
            profile[ENVELOPE_KEY] = self.envelope
        return profile


def _strip_level(row: dict[str, object], level: Mapping[str, object], cache: _CanonicalCache | None = None) -> None:
    details = row.get("details")
    templates = level.get("details")
    if isinstance(details, dict) and isinstance(templates, Mapping):
        for key, template in templates.items():
            if key in details:
                residue = _residue(details[key], template, cache)
                if residue is _MISSING:
                    del details[key]
                else:
                    details[key] = residue
    envelope_template = level.get(ENVELOPE_KEY)
    if envelope_template is not None and isinstance(row.get(ENVELOPE_KEY), dict):
        residue = _residue(row[ENVELOPE_KEY], envelope_template, cache)
        row[ENVELOPE_KEY] = {} if residue is _MISSING else residue


class StreamingProfileBuilder:
    """Bounded-memory equivalent of ``hoist_constant_blocks`` over a row stream.

    Pass 1 (``observe``) sees every un-hoisted row once and keeps only running
    templates per artifact_type (O(#candidate keys)) plus row counts per
    (type, source file); ``finish_types`` freezes the type templates.
    Pass 2 (``strip_type`` then ``observe_context``) removes the type level
    from each row and builds per-file context templates (only for files with
    at least ``context_min_rows`` rows) and short-vocabulary code tables;
    ``finish_contexts`` freezes them. Pass 3 (``strip_context``) removes the
    file level and dictionary-encodes labels. ``profiles`` has the shape
    ``expand_profile`` reverses.
    """

    def __init__(
        self,
        *,
        keys: Iterable[str] | Callable[[str], bool] = is_hoistable_detail_key,
        hoist_scalars: bool = True,
        context_min_rows: int = CONTEXT_MIN_ROWS,
        native: Any = None,
    ) -> None:
        selector = _key_selector(keys)

        def type_candidate(key: str, value: object) -> bool:
            return selector(key) or (
                hoist_scalars and isinstance(value, _SCALAR_TYPES) and is_hoistable_scalar_key(key)
            )

        self._type_candidate = type_candidate
        self._context_min_rows = max(2, context_min_rows)
        self._types: dict[str, _TemplateTracker] = {}
        self._path_counts: dict[tuple[str, str], int] = {}
        self._contexts: dict[tuple[str, str], _TemplateTracker] = {}
        self._vocab: dict[str, dict[str, dict[str, int]]] = {}
        self._rejected: dict[str, set[str]] = {}
        self._code_index: dict[str, dict[str, dict[str, int]]] = {}
        # Canonical forms of frozen templates (passes 2 and 3).
        self._canonical_cache: _CanonicalCache = {}
        # rapidcore_native (opt-in EVTX engine): Rust folds/strips, same profiles and rows.
        self._native = native
        self.profiles: dict[str, dict[str, object]] = {}

    def _strip_level(self, row: dict[str, object], level: Mapping[str, object]) -> None:
        if self._native is None or not self._native.profile_strip_level(row, level):
            _strip_level(row, level, self._canonical_cache)

    # pass 1 ------------------------------------------------------------
    def observe(self, row: Mapping[str, object]) -> None:
        details = row.get("details")
        if not isinstance(details, dict):
            return
        artifact_type = str(row.get("artifact_type") or "")
        tracker = self._types.get(artifact_type)
        if tracker is None:
            tracker = _TemplateTracker(details, self._type_candidate, self._native)
            self._types[artifact_type] = tracker
        tracker.observe(details, row.get(ENVELOPE_KEY))
        path_key = (artifact_type, str(row.get("path") or ""))
        self._path_counts[path_key] = self._path_counts.get(path_key, 0) + 1

    def finish_types(self) -> None:
        for artifact_type in sorted(self._types):
            profile = self._types[artifact_type].profile()
            if profile:
                self.profiles[artifact_type] = profile

    # pass 2 ------------------------------------------------------------
    def strip_type(self, row: dict[str, object]) -> None:
        if not isinstance(row.get("details"), dict):
            return
        profile = self.profiles.get(str(row.get("artifact_type") or ""))
        if profile:
            self._strip_level(row, profile)

    def observe_context(self, row: Mapping[str, object]) -> None:
        details = row.get("details")
        if not isinstance(details, dict):
            return
        artifact_type = str(row.get("artifact_type") or "")
        path = str(row.get("path") or "")
        key = (artifact_type, path)
        if path and self._path_counts.get(key, 0) >= self._context_min_rows:
            tracker = self._contexts.get(key)
            if tracker is None:
                tracker = _TemplateTracker(details, _any_key, self._native)
                self._contexts[key] = tracker
            tracker.observe(details, row.get(ENVELOPE_KEY))
        type_tracker = self._types.get(artifact_type)
        if type_tracker is None or type_tracker.count < CODE_MIN_ROWS:
            return
        vocab = self._vocab.setdefault(artifact_type, {})
        rejected = self._rejected.setdefault(artifact_type, set())
        for name, value in details.items():
            if name in rejected:
                continue
            if not isinstance(value, str) or not is_hoistable_scalar_key(str(name)):
                rejected.add(name)
                vocab.pop(name, None)
                continue
            values = vocab.setdefault(name, {})
            if value not in values:
                if len(values) >= CODE_MAX_DISTINCT:
                    rejected.add(name)
                    vocab.pop(name, None)
                    continue
                values[value] = len(values)

    def finish_contexts(self) -> None:
        for artifact_type, path in sorted(self._contexts):
            context = self._contexts[(artifact_type, path)].profile()
            if context:
                profile = self.profiles.setdefault(artifact_type, {})
                contexts = profile.setdefault("contexts", {})
                assert isinstance(contexts, dict)
                contexts[path] = context
        self._contexts.clear()
        for artifact_type in sorted(self._vocab):
            codes = {
                name: list(values)
                for name, values in sorted(self._vocab[artifact_type].items())
                if sum(len(value) for value in values) / max(1, len(values)) >= CODE_MIN_AVERAGE_CHARS
            }
            if codes:
                self.profiles.setdefault(artifact_type, {})["codes"] = codes
                self._code_index[artifact_type] = {
                    name: {value: index for index, value in enumerate(values)} for name, values in codes.items()
                }
        self._vocab.clear()

    # pass 3 ------------------------------------------------------------
    def strip_context(self, row: dict[str, object]) -> dict[str, object]:
        details = row.get("details")
        if not isinstance(details, dict):
            return row
        artifact_type = str(row.get("artifact_type") or "")
        profile = self.profiles.get(artifact_type)
        if not profile:
            return row
        contexts = profile.get("contexts")
        if isinstance(contexts, Mapping):
            context = contexts.get(str(row.get("path") or ""))
            if isinstance(context, Mapping):
                self._strip_level(row, context)
                row[CONTEXT_REF_KEY] = True
        code_index = self._code_index.get(artifact_type)
        if code_index:
            for name, index in code_index.items():
                value = details.get(name)
                if isinstance(value, str) and value in index:
                    details[name] = index[value]
        row[PROFILE_REF_KEY] = artifact_type
        return row
