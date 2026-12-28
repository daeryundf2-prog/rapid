"""Counters disclosed in the timeline summary."""

from __future__ import annotations

import datetime as dt
from collections import Counter
from collections.abc import Mapping

from ..filetime import MIN_PLAUSIBLE
from .field_map import BUILD_STAMP_NOTE

# Bounded display previews (the full value stays in the source record):
# disclosed, not promoted to a step warning (R2-A eventlog contract).
PREVIEW_TRUNCATION_FLAGS = frozenset(
    {"event_message_truncated", "message_truncated", "event_data_truncated", "text_truncated", "preview_truncated", "local_file_truncated"}
)
PREVIEW_TRUNCATION_COUNTS = frozenset({"text_truncated_rows", "preview_truncated_rows"})
REFERENCE_BASIS_NOW = "now"
_CUT_SUFFIXES = ("_truncated", "_incomplete", "_limit_reached", "_cap_reached", "_capped", "_limited")
_CUT_NAMES = frozenset(
    {"truncated", "capped", "limit_reached", "truncated_by_cap", "truncated_by_row_cap", "truncated_by_row_limit", "truncated_tables", "truncated_entries"}
)
# WHY: provenance: both flags of one evidence row name the same cut; the other one is counted.
_SAME_CUT = {"record_limit_reached": "scan_truncated", "truncated_entries": "sample_entries_truncated"}
# WHY: schema: how far a source was read, which its own error row says in words.
_READ_COUNTS = frozenset({"truncated_after_rows", "truncated_rows"})
_READ_COUNT_TYPES = {"mft-file": "$MFT", "usn-journal-file": "$UsnJrnl"}


class TimelineStats:
    """Counters disclosed in ``timeline.json`` summary.

    ``now`` is the reference time of the plausibility window (upper bound =
    reference + 1 day); ``reference_basis`` says where it came from
    (``now``, ``run-start``).
    """

    def __init__(self, *, now: dt.datetime | None = None, reference_basis: str = REFERENCE_BASIS_NOW) -> None:
        if now is not None and now.tzinfo is None:
            now = now.replace(tzinfo=dt.timezone.utc)
        self.now = now or dt.datetime.now(dt.timezone.utc)
        self.reference_basis = reference_basis if now is not None else REFERENCE_BASIS_NOW
        self.label_merges: Counter[str] = Counter()
        self.key_level_collapsed: Counter[str] = Counter()
        self.aggregate_types_skipped: Counter[str] = Counter()
        self.build_stamp_fields: Counter[str] = Counter()
        self.cross_record_merges = 0
        self.timezone_relabelled = 0
        # Row-level truncation seen while streaming every artifact row (the
        # run steps promote it to step warnings): kind -> Counter.
        self.row_truncation_flags: dict[str, Counter[str]] = {}
        self.row_truncation_counts: dict[str, Counter[str]] = {}
        self.row_truncation_rows: Counter[str] = Counter()
        self.partly_read: dict[str, dict[str, dict[str, object]]] = {}
        """kind -> source -> how many of its records were read, and how many it has when that is known."""
        self.row_preview_flags: dict[str, Counter[str]] = {}
        self.row_preview_counts: dict[str, Counter[str]] = {}
        self.row_preview_rows: Counter[str] = Counter()
        # Capped scans that say how many candidates they skipped
        # (synthetic-media ``unscanned_candidate_count``): kind -> coverage.
        self.scan_coverage: dict[str, dict[str, object]] = {}
        self.out_of_range: Counter[str] = Counter()
        self.out_of_range_by_type: Counter[str] = Counter()
        self.out_of_range_samples: list[dict[str, object]] = []
        self.unparseable: Counter[str] = Counter()
        self.duplicates: Counter[str] = Counter()
        self.merged_detections = 0
        self.unmapped_types: Counter[str] = Counter()
        self.excluded_types: Counter[str] = Counter()
        self.copy_time_candidates = 0
        self.unselected_files = 0
        self.recycle_indexes_without_time = 0
        self.legacy_file_time_events = 0
        self.evidence_timezone: dict[str, object] | None = None

    def as_dict(self) -> dict[str, object]:
        return {
            "out_of_range_excluded_count": sum(self.out_of_range.values()),
            "out_of_range_reason_counts": dict(self.out_of_range),
            "out_of_range_by_event_type": dict(self.out_of_range_by_type.most_common()),
            "out_of_range_samples": self.out_of_range_samples,
            "unparseable_timestamp_count": sum(self.unparseable.values()),
            "unparseable_by_field": dict(self.unparseable.most_common()),
            "duplicate_events_removed": sum(self.duplicates.values()),
            "duplicate_events_by_type": dict(self.duplicates.most_common()),
            "eventlog_detections_merged": self.merged_detections,
            "unmapped_artifact_type_counts": dict(self.unmapped_types.most_common()),
            "excluded_artifact_type_counts": dict(self.excluded_types.most_common()),
            "acquisition_copy_time_candidates_not_emitted": self.copy_time_candidates,
            **({"unselected_category_files_not_emitted": self.unselected_files} if self.unselected_files else {}),
            **({"recycle_indexes_without_time": self.recycle_indexes_without_time} if self.recycle_indexes_without_time else {}),
            "legacy_file_time_events": self.legacy_file_time_events,
            "label_variants_merged": sum(self.label_merges.values()),
            "label_variants_merged_by_type": dict(self.label_merges.most_common()),
            "cross_record_merges": self.cross_record_merges,
            "key_level_events_collapsed": sum(self.key_level_collapsed.values()),
            "key_level_events_collapsed_by_type": dict(self.key_level_collapsed.most_common()),
            "aggregate_rows_not_emitted": dict(self.aggregate_types_skipped),
            "build_stamp_fields_not_emitted": dict(self.build_stamp_fields),
            "build_stamp_note": BUILD_STAMP_NOTE,
            "offset_timezone_relabelled_utc": self.timezone_relabelled,
            "input_row_truncation": self.row_truncation_disclosure(),
            "valid_range": {
                "min": MIN_PLAUSIBLE.isoformat(),
                "max": self.max_plausible().isoformat(),
                "max_basis": f"{self.reference_basis} + 1 day",
                "reference_time": self.now.isoformat(),
                "invalid_sentinels": ["1980-01-01T00:00:00 (DOS zero)", "1601-01-01 (FILETIME zero)"],
                "local_wall_clock_bounds": "min - 12h .. max + 14h (UTC 오프셋 -12:00~+14:00 중 하나로라도 범위에 들면 유지)",
            },
        }

    def max_plausible(self) -> dt.datetime:
        return self.now + dt.timedelta(days=1)

    def observe_row_truncation(self, kind: str, artifact_type: str, details: Mapping[str, object]) -> None:
        """Count ``*_truncated: true`` flags, ``scan_capped`` and numeric
        ``*_truncated_rows``/``*_truncated_count`` disclosures of one row.

        Bounded display previews (EVTX message/EventData previews, the
        ``text_truncated_rows`` tally) are disclosed separately from cuts of
        evidence payloads (command lines, script blocks, reference lists,
        ``payload_truncated_rows``): only the latter become step warnings.
        """
        if artifact_type == "eventlog-summary":
            return  # WHY: this artifact restates the tallies of the eventlog-file rows.
        if artifact_type == "recycle-bin-entry" and not details.get("deleted_at"):
            self.recycle_indexes_without_time += 1
        flagged = False
        previewed = False
        self._note_partly_read(kind, artifact_type, details)
        unscanned = details.get("unscanned_candidate_count")
        if details.get("scan_capped") is True and isinstance(unscanned, int) and unscanned > 0:
            scanned = int(details.get("scan_file_count") or 0)
            skipped = int(details.get("skipped_oversize_count") or 0)
            self.scan_coverage[kind] = {
                "unscanned": unscanned,
                "scanned": scanned,
                "candidates": scanned + skipped + unscanned,
                "reason": str(details.get("scan_cap_reason") or "max-files"),
                "max_files": details.get("max_files"),
                "cpu_budget_seconds": details.get("scan_cpu_budget_seconds"),
            }
        for key, value in details.items():
            name = str(key)
            if name == "native_records_truncated":
                continue  # WHY: a damaged event log lost whole evidence records; no value was cut, and its error row says so.
            if value is True and (name.endswith(_CUT_SUFFIXES) or name in _CUT_NAMES):
                if details.get(_SAME_CUT.get(name, "")) is True:
                    continue
                if name.endswith("may_be_truncated"):
                    continue
                if name in PREVIEW_TRUNCATION_FLAGS:
                    self.row_preview_flags.setdefault(kind, Counter())[f"{artifact_type}.{name}"] += 1
                    previewed = True
                    continue
                self.row_truncation_flags.setdefault(kind, Counter())[f"{artifact_type}.{name}"] += 1
                flagged = True
            elif (
                isinstance(value, int)
                and not isinstance(value, bool)
                and value > 0
                and (name.endswith(("_truncated_rows", "_truncated_count")) or name.startswith("truncated_"))
                and name not in _READ_COUNTS
            ):
                target = self.row_preview_counts if name in PREVIEW_TRUNCATION_COUNTS else self.row_truncation_counts
                target.setdefault(kind, Counter())[name] += value
        if flagged:
            self.row_truncation_rows[kind] += 1
        elif previewed:
            self.row_preview_rows[kind] += 1

    def _note_partly_read(self, kind: str, artifact_type: str, details: Mapping[str, object]) -> None:
        """A source that was read up to a limit of this program: its own name, or ``$MFT`` and ``$UsnJrnl`` for all volumes."""
        name = _READ_COUNT_TYPES.get(artifact_type)
        if name is not None and details.get("scan_truncated") is True:
            read, total = details.get("native_record_count"), details.get("record_total")
        elif artifact_type == "collection-error" and details.get("truncated") is True:
            name, read, total = str(details.get("source_path") or ""), details.get("rows_read"), details.get("rows_total")
        else:
            return
        source = self.partly_read.setdefault(kind, {}).setdefault(name, {"read": 0, "total": 0})
        source["read"] = int(source["read"]) + int(read or 0)  # type: ignore[call-overload]
        known = isinstance(total, int) and source["total"] is not None
        source["total"] = int(source["total"]) + int(total) if known else None  # type: ignore[call-overload]

    def row_truncation_disclosure(self) -> dict[str, object]:
        kinds = sorted(
            set(self.row_truncation_flags)
            | set(self.row_truncation_counts)
            | set(self.row_preview_flags)
            | set(self.row_preview_counts)
            | set(self.scan_coverage)
        )
        return {
            kind: {
                **({"scan_coverage": dict(self.scan_coverage[kind])} if kind in self.scan_coverage else {}),
                **({"partly_read": self.partly_read[kind]} if kind in self.partly_read else {}),
                "rows_with_truncation": self.row_truncation_rows.get(kind, 0),
                "flag_counts": dict(self.row_truncation_flags.get(kind, Counter()).most_common()),
                "count_fields": dict(self.row_truncation_counts.get(kind, Counter()).most_common()),
                "preview_only_rows": self.row_preview_rows.get(kind, 0),
                "preview_flag_counts": dict(self.row_preview_flags.get(kind, Counter()).most_common()),
                "preview_count_fields": dict(self.row_preview_counts.get(kind, Counter()).most_common()),
            }
            for kind in kinds
        }
