"""Depth row and per-source statistics."""

from __future__ import annotations

from dataclasses import dataclass, field

from .constants import (
    DEPTH_PARSER,
    DEPTH_PARSER_VERSION,
    MAX_DEPTH_KEYS_PER_DECODER,
    MAX_DEPTH_ROWS_PER_TYPE,
    MAX_EXPORT_VALUE_CHARS,
)
from .sources import KeyView


@dataclass
class DepthRow:
    artifact_type: str
    label: str
    view: KeyView
    fields: dict[str, object]
    timestamp: str = ""
    timestamp_label: str = ""
    timestamp_timezone: str = "UTC"
    preview: str = ""
    risk_flags: tuple[str, ...] = ()


def last_written_row(
    artifact_type: str,
    label: str,
    view: KeyView,
    fields: dict[str, object],
    *,
    preview: str,
    risk_flags: tuple[str, ...] = (),
) -> DepthRow:
    """A row dated by the LastWrite of its key (undated for an export, which has none)."""
    return DepthRow(
        artifact_type,
        label,
        view,
        fields,
        timestamp=view.last_written,
        timestamp_label="last_written" if view.last_written else "",
        preview=preview,
        risk_flags=risk_flags,
    )


# ``timestamp_label`` -> ``timestamp_kind`` (the console's time-semantics column). A key LastWrite
# (PCA Store/Persisted, App Paths, MountPoints2 ...) is never a per-item run or open time.
TIMESTAMP_KINDS = {
    "last_written": "last-written",
    "last_written_mru_head": "last-written",
    "last_connected": "last-connected",
    "first_connected": "first-connected",
    "last_opened": "last-opened",
    "startup_disabled": "disabled",
    # RecentApps: the program subkey's LastAccessedTime is a launch time, the item subkey's
    # LastAccessedTime is when the file was opened with that program.
    "last_run": "run",
    "item_last_accessed": "last-accessed",
}


def timestamp_kind(row: DepthRow) -> str:
    return TIMESTAMP_KINDS.get(row.timestamp_label, "") if row.timestamp else ""


@dataclass
class DepthStats:
    counts: dict[str, int] = field(default_factory=dict)
    capped: list[str] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)
    key_budget_exhausted: list[str] = field(default_factory=list)
    oversized_values: list[str] = field(default_factory=list)
    cut_values: list[str] = field(default_factory=list)

    def summary(self) -> dict[str, object]:
        return {
            "parser": DEPTH_PARSER,
            "parser_version": DEPTH_PARSER_VERSION,
            "row_counts": dict(sorted(self.counts.items())),
            "capped_types": sorted(set(self.capped)),
            "row_cap_per_type": MAX_DEPTH_ROWS_PER_TYPE,
            "key_budget_exhausted_decoders": sorted(set(self.key_budget_exhausted)),
            "key_budget_per_decoder": MAX_DEPTH_KEYS_PER_DECODER,
            "oversized_export_value_count": len(self.oversized_values),
            "oversized_export_values": self.oversized_values[:20],
            "cut_export_value_count": len(self.cut_values),
            "cut_export_values": self.cut_values[:20],
            "export_value_char_cap": MAX_EXPORT_VALUE_CHARS,
            "decoder_errors": self.errors[:20],
            "decoder_error_count": len(self.errors),
        }
