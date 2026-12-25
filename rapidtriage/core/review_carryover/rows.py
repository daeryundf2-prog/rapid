"""Indexed rows of the re-analysed run."""

from __future__ import annotations

import hashlib
from collections.abc import Iterator, Mapping
from pathlib import Path

from ..artifact_profiles import iter_payload_records, resolve_records_path
from ..case import (
    CaseBookmarkError,
    load_source_payload,
    resolve_case_source_row,
    resolve_pointer_tokens,
    source_row_sha256,
)
from ..json_stream import iter_jsonl_lines
from ..submission import iter_reference_rows
from .comparison import (
    _COMPARISON_DETAIL_KEYS,
    _FILE_ATTRIBUTE_KEYS,
    _canonical_json,
    _copy_time_form,
    _event_payload_field,
    _legacy_display_form,
    _location_bound,
    _without_engine_provenance,
    _without_keys_added_since,
)

CARRYOVER_FILE_NAME = "rapidtriage-review-carryover.json"
CASE_JSON_FILE_NAME = "rapidtriage-case.json"
RUN_SUMMARY_FILE_NAME = "rapidtriage-run-summary.json"


class _Rows:
    """Source payloads of one run, read once, with paths normalized for comparison."""

    def __init__(self, output_dir: Path, recorded_output_dir: str, root: str) -> None:
        self.output_dir = output_dir
        self.recorded_output_dir = recorded_output_dir
        # Output folder first: it may sit inside the input root.
        prefixes = ((recorded_output_dir, "<OUTPUT>"), (str(output_dir), "<OUTPUT>"), (root, "<ROOT>"))
        self.replacements = [(prefix, token) for prefix, token in prefixes if prefix]
        self.payloads: dict[Path, dict[str, object]] = {}
        # WHY: a digest maps to row positions only, never row bodies, so a large JSONL output stays small.
        self.digest_indexes: dict[tuple[Path, str], dict[bytes, int | None]] = {}
        self.identity_groups: dict[tuple[Path, str], dict[bytes, list[int]]] = {}
        self.candidate_indexes: dict[tuple[Path, str], dict[bytes, int | list[int]] | None] = {}
        # WHY: the provenance keys like= can drop, spelled as this run's normalized row identity spells them.
        self.added_detail_keys = frozenset(self._normalize(key) for key in _COMPARISON_DETAIL_KEYS)
        self.details_key, self.sidecars_key, self.profile_key, self.reason_key = (
            self._normalize(key) for key in ("details", "preview_sidecars", "image_profile", "reason")
        )

    def forget(self, path: Path | None = None) -> None:
        """Drop the row indexes of one source payload (of every payload without ``path``)."""
        for cache in (self.digest_indexes, self.identity_groups, self.candidate_indexes):
            for key in [key for key in cache if path is None or key[0] == path]:
                del cache[key]

    def digest_index(self, path: Path, collection: str) -> dict[bytes, int | None]:
        """Saved row digest -> whole-row position in one collection, read once.
        A digest that occurs more than once has no unique position (``None``)."""
        key = (path, collection)
        if key not in self.digest_indexes:
            payload = self.payload(path)
            index: dict[bytes, int | None] = {}
            command = str(payload.get("command") or "")
            for location, row in iter_reference_rows(payload, command=command, pointer=f"/{collection}/0"):
                digest = bytes.fromhex(source_row_sha256(row))
                index[digest] = None if digest in index else int(location.rsplit("/", 1)[1])
            self.digest_indexes[key] = index
        return self.digest_indexes[key]

    def identity_positions(self, path: Path, collection: str, row: object) -> list[int]:
        """Positions of the rows of one collection that share ``row``'s whole-row comparable identity.
        The index keeps one fixed-size digest per distinct row and is read once per collection."""
        key = (path, collection)
        if key not in self.identity_groups:
            groups: dict[bytes, list[int]] = {}
            for position, item in self.iter_rows(path, collection):
                groups.setdefault(self._identity_digest(item), []).append(position)
            self.identity_groups[key] = groups
        return self.identity_groups[key].get(self._identity_digest(row), [])

    def _identity_digest(self, row: object) -> bytes:
        return hashlib.sha256(self.identity(row).encode("utf-8", "surrogatepass")).digest()

    def candidate_index(self, path: Path, collection: str) -> dict[bytes, int | list[int]] | None:
        """Comparison digest -> resolver positions of the rows of one collection, read once. Every row
        that can match an original row is filed under that row's :meth:`comparison_digest`.
        ``None``: the positions cannot be trusted, so the caller scans the rows."""
        key = (path, collection)
        if key not in self.candidate_indexes:
            self.candidate_indexes[key] = self._candidate_index(path, collection)
        return self.candidate_indexes[key]

    def _candidate_index(self, path: Path, collection: str) -> dict[bytes, int | list[int]] | None:
        index: dict[bytes, int | list[int]] = {}
        rows = 0
        for position, row in self.iter_rows(path, collection):
            rows += 1
            digests = {self.comparison_digest(self.normalized(row))}
            for form in (_legacy_display_form(row), _copy_time_form(row)):
                if form is not None:
                    digests.add(self.comparison_digest(self.normalized(form)))
            for digest in digests:
                held = index.get(digest)
                if held is None:
                    index[digest] = position
                elif isinstance(held, list):
                    held.append(position)
                else:
                    index[digest] = [held, position]
        payload = self.payload(path)
        if payload.get("command") == "artifacts" and payload.get("records_path"):
            records = resolve_records_path(payload)
            # WHY: a JSONL file with records that are not rows is damaged; its rows are compared one by one instead.
            if records is None or rows != sum(1 for _, line in iter_jsonl_lines(records) if line.strip()):
                return None
        return index

    def normalized(self, row: object) -> object:
        """``row`` as this run compares it, before any nested pointer or ``like=`` original."""
        return self._normalize(_without_engine_provenance(row))

    def comparison_digest(self, normalized: object) -> bytes:
        """Digest of a :meth:`normalized` row (of either run) without any key ``like=`` can drop from
        this run's rows. When this run's row, compared ``like=`` an original, equals that original
        (directly or as its legacy EVTX comparison), both rows have the same digest here."""
        details = normalized.get(self.details_key) if isinstance(normalized, dict) else None
        if isinstance(details, dict):
            kept = {key: value for key, value in details.items() if key not in self.added_detail_keys}
            sidecars = kept.get(self.sidecars_key)
            if isinstance(sidecars, list):
                kept[self.sidecars_key] = [
                    {**item, self.profile_key: {
                        key: value for key, value in item[self.profile_key].items() if key != self.reason_key
                    }}
                    if isinstance(item, dict) and isinstance(item.get(self.profile_key), dict)
                    else item
                    for item in sidecars
                ]
            normalized = {**normalized, self.details_key: kept}
        if isinstance(normalized, dict) and normalized.get("time_origin") == "acquisition-copy":
            normalized = {key: value for key, value in normalized.items() if key not in _FILE_ATTRIBUTE_KEYS}
        return hashlib.sha256(_canonical_json(normalized).encode("utf-8", "backslashreplace")).digest()

    def local(self, raw: str) -> Path:
        """A path the run recorded, read under where its output folder is now."""
        path = Path(raw)
        if self.recorded_output_dir:
            try:
                return self.output_dir / path.relative_to(self.recorded_output_dir)
            except ValueError:
                pass
        return path

    def payload(self, path: Path) -> dict[str, object]:
        if path not in self.payloads:
            payload = load_source_payload(path)
            if payload.get("records_file"):
                payload["records_path"] = str(path.parent / str(payload["records_file"]))
            self.payloads[path] = payload
        return self.payloads[path]

    def row(self, path: Path, pointer: str) -> dict[str, object]:
        payload = self.payload(path)
        return resolve_case_source_row(payload, source_command=str(payload.get("command") or ""), source_pointer=pointer)

    def iter_rows(self, path: Path, collection: str) -> Iterator[tuple[int, object]]:
        payload = self.payload(path)
        if payload.get("command") == "artifacts" and payload.get("records_path"):
            yield from enumerate(iter_payload_records(payload))
            return
        rows = payload.get(collection)
        yield from enumerate(rows if isinstance(rows, list) else [])

    def identity(
        self, row: object, suffix: list[str] | None = None, *, like: object = None,
    ) -> str:
        """Comparable parent and optional nested row, with documented legacy differences."""
        if like is not None:
            row = _without_keys_added_since(row, like)
        normalized = self.normalized(row)
        if suffix:
            value = self._nested(row, suffix)
            if not isinstance(value, dict):
                raise CaseBookmarkError("artifact bookmark pointer must resolve to a JSON object row")
            event_details = (
                isinstance(row, Mapping)
                and str(row.get("artifact_type") or "").startswith("eventlog-")
                and suffix[0] == "details"
            )
            if event_details and len(suffix) > 1 and _event_payload_field(suffix[1]):
                nested = value
            else:
                if suffix == ["details"]:
                    artifact_type = row.get("artifact_type") if isinstance(row, Mapping) else None
                    value = _without_engine_provenance({"artifact_type": artifact_type, "details": value})["details"]
                nested = self._normalize(value, event_details=event_details and len(suffix) == 1)
            # WHY: Different events can contain identical EventData. A nested verdict belongs to its parent row.
            normalized = [normalized, nested]
        return _canonical_json(normalized)

    @staticmethod
    def _nested(row: object, suffix: list[str]) -> object:
        """The object ``suffix`` names in ``row``, without the program's statements where it still stands without them."""
        try:
            return resolve_pointer_tokens(_without_engine_provenance(row), suffix)
        except CaseBookmarkError:
            return resolve_pointer_tokens(row, suffix)

    def _normalize(self, value: object, *, event_details: bool = False) -> object:
        if isinstance(value, str):
            for prefix, token in self.replacements:
                value = value.replace(prefix, token)
            return value
        if isinstance(value, Mapping):
            copy_times = value.get("time_origin") == "acquisition-copy"
            event_row = str(value.get("artifact_type") or "").startswith("eventlog-")
            result = {}
            for key, item in value.items():
                # WHY: EventData is literal evidence, even when a field looks like a derived ID or scan path.
                if event_details and _event_payload_field(str(key)):
                    result[key] = item
                elif not _location_bound(str(key), copy_times):
                    result[self._normalize(key)] = self._normalize(item, event_details=event_row and key == "details")
            return result
        if isinstance(value, list):
            return [self._normalize(item) for item in value]
        return value
