"""Sentences about zeros in an EWF image that the disk did not hold."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

_SHOWN = 5

UNCHECKED_CHUNKS_WARNING = (
    "libewf returns zeros for an E01 chunk with a bad checksum without an error, and this extraction path does not "
    "check for that. Run the E01 hash check to see whether and where the container is damaged."
)


def _ranges(rows: Sequence[Mapping[str, object]]) -> str:
    shown = ", ".join(f"{row['start_sector']}+{row['sector_count']}" for row in rows[:_SHOWN])
    return shown + (", ..." if len(rows) > _SHOWN else "")


def _streams(report: Mapping[str, object], cause: str) -> str:
    rows = [row for row in report.get("affected_streams") or () if row["cause"] == cause]
    if not rows:
        return ""
    names = [
        f"{row['path'] or 'MFT record ' + str(row['mft_segment'])}"
        + ("" if row["stream"] == "$DATA" else f" ({row['stream']})")
        + (" (deleted)" if row["deleted"] else "")
        for row in rows
    ]
    return " Files with data there: " + ", ".join(names[:_SHOWN]) + (f" and {len(names) - _SHOWN:,} more" if len(names) > _SHOWN else "") + "."


def container_damage_warnings(report: Mapping[str, object]) -> list[str]:
    warnings: list[str] = []
    if report.get("damaged_sector_count"):
        warnings.append(
            f"{report['damaged_sector_count']:,} sectors of the E01 container are damaged (chunk checksum mismatch; "
            f"sector+count: {_ranges(report['damaged_sector_ranges'])}). Copies hold zeros there, so their hashes are "  # type: ignore[arg-type]
            "not those of the original files." + _streams(report, "chunk-checksum")
            + " Only chunks this extraction read were checked; container_damage in the recovered-root manifest has the full list."
        )
    if report.get("unverified_zero_chunk_count"):
        warnings.append(
            f"{report['unverified_zero_chunk_count']:,} E01 chunks that read as zeros could not be checked against the "
            "container; they can be damaged chunks."
        )
    warnings.extend(acquisition_error_warnings(report))
    return warnings


def acquisition_error_warnings(report: Mapping[str, object]) -> list[str]:
    if report.get("acquisition_error_sector_count"):
        return [
            f"The acquisition could not read {report['acquisition_error_sector_count']:,} sectors of the original disk "
            f"(sector+count: {_ranges(report['acquisition_error_ranges'])}); the image holds zeros there."  # type: ignore[arg-type]
            + _streams(report, "acquisition-error")
        ]
    if report.get("acquisition_error_problem"):
        return [f"The list of acquisition read errors could not be read from the E01 container ({report['acquisition_error_problem']})."]
    return []
