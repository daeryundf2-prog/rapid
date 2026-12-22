"""Artifact rows of one opened hive or one .reg export."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ....core.models import ArtifactRecord
from .constants import DEPTH_PARSER, DEPTH_PARSER_VERSION
from .decoders import iter_depth_rows
from .reg_export import export_sources, read_export_lines
from .rows import DepthStats, timestamp_kind
from .sources import HiveKeySource

# ---------------------------------------------------------------------------
# Hive integration
# ---------------------------------------------------------------------------


def hive_kind_for_path(path: Path) -> str:
    upper = path.name.upper()
    if upper == "NTUSER.DAT":
        return "NTUSER"
    return upper if upper in {"SOFTWARE", "SYSTEM"} else ""


def hive_depth_records(context: object, stats: DepthStats) -> Iterable[ArtifactRecord]:
    """Depth rows of one opened hive (``NativeHiveRowContext``)."""
    kind = hive_kind_for_path(context.path)  # type: ignore[attr-defined]
    if not kind:
        return
    from ..registry import registry_profile_folder

    user = (registry_profile_folder(context.path) or context.user_sid) if kind == "NTUSER" else ""  # type: ignore[attr-defined]
    source = HiveKeySource(context.hive, kind, user)  # type: ignore[attr-defined]
    for row in iter_depth_rows(source, stats):
        record = context.row(  # type: ignore[attr-defined]
            row.artifact_type,
            label=row.label,
            relative_key=row.view.rel,
            key=row.view.native,
            fields=row.fields,
            timestamp=row.timestamp,
            timestamp_label=row.timestamp_label,
            raw_preview=row.preview,
            risk_flags=row.risk_flags,
        )
        record.details.update(
            {
                "parser": DEPTH_PARSER,
                "parser_version": DEPTH_PARSER_VERSION,
                "recovery_method": "parsed",
                "source_offset": record.details.get("key_cell_offset"),
                "timestamp_timezone": row.timestamp_timezone if row.timestamp else "",
                "timestamp_kind": timestamp_kind(row),
            }
        )
        yield record


def export_depth_records(
    path: Path,
    source_hashes: Mapping[str, str],
    stats: DepthStats | None = None,
    *,
    lines: Sequence[str] | None = None,
) -> Iterable[ArtifactRecord]:
    """Depth rows of one ``.reg`` export (keys of several hives/users are kept apart).

    Pass the ``lines`` decoded from the read that produced ``source_hashes``.
    """
    from ..registry import WindowsRegistryProvider

    stats = stats or DepthStats()
    resolved = str(path.resolve())
    for source in export_sources(read_export_lines(path) if lines is None else lines, stats):
        for row in iter_depth_rows(source, stats):
            key_path = f"{source.mount}\\{row.view.rel}"
            details: dict[str, object] = {
                "parser": DEPTH_PARSER,
                "parser_version": DEPTH_PARSER_VERSION,
                "coverage_status": "mapped-reg-export",
                "reportability": "review",
                "label": row.label,
                "source_path": resolved,
                "source_format": "reg",
                "source_hashes": dict(source_hashes),
                "recovery_method": "parsed",
                "source_offset": row.view.line or None,
                "source_offset_unit": "line",
                "hive_name": source.hive_kind,
                "hive_hint": source.mount,
                "hive_mount": source.mount,
                "user_sid": source.user_sid,
                "key_path": key_path,
                "key": key_path,
                "key_last_written_at": "",
                **row.fields,
                "timestamp": row.timestamp,
                "timestamp_label": row.timestamp_label if row.timestamp else "",
                "timestamp_timezone": row.timestamp_timezone if row.timestamp else "",
                "timestamp_kind": timestamp_kind(row),
                "risk_flags": sorted(set(row.risk_flags)),
                "risk_score": min(100, 25 * len(set(row.risk_flags))),
                "raw_preview": (row.preview or key_path)[:2000],
            }
            yield ArtifactRecord(
                provider=WindowsRegistryProvider.name,
                artifact_type=row.artifact_type,
                path=resolved,
                supported=True,
                details=details,
            )
