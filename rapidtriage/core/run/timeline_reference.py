"""Upper bound reference time for timeline plausibility."""

from __future__ import annotations

import datetime as dt
from collections.abc import Mapping

from ..filetime import parse_iso_utc

# WHY: roots whose files are a disk image's volume (extracted or mounted): their mtimes are the volume's NTFS $SI
# modified times, which bound neither the volume's own metadata ($SI/$FN created/changed, USN, $MFT) nor lazily
# stamped logs.
IMAGE_VOLUME_INPUT_KINDS = frozenset({"mounted-image", "e01-derived", "disk-image-derived", "archive-image-derived"})


def timeline_reference_time(
    fingerprint: Mapping[str, object],
    run_started_at: dt.datetime,
    files_payload: Mapping[str, object] | None = None,
    *,
    input_kind: str = "folder",
) -> tuple[dt.datetime, str]:
    """Upper bound reference for timeline plausibility (+1 day is added).

    No evidence time can be later than the newest file that holds it, so the
    acquisition time of a folder/live root is anchored, in order, to

    1. ``acquisition``: the newest input mtime of a complete (untruncated)
       run fingerprint;
    2. ``acquisition-listing``: the newest ``source_file_mtime`` of the files
       stage listing (candidates + inventory) of an acquisition copy when that
       scan was not capped (``limit_reached`` false);
    3. ``run-start``: the run start otherwise (a truncated listing may have
       missed newer files).

    An image-volume root (``IMAGE_VOLUME_INPUT_KINDS``) always uses ``run-start``.
    The chosen basis is recorded as the timeline ``valid_range.max_basis``.
    """
    if input_kind in IMAGE_VOLUME_INPUT_KINDS:
        # WHY: hunt4 evidence — a file copied onto an NTFS volume keeps its old modified time while its $SI/$FN
        # created, MFT-changed and USN FILE_CREATE times are the copy day; a newest-mtime bound dropped those events.
        return run_started_at, "run-start"
    summary = fingerprint.get("summary") if isinstance(fingerprint.get("summary"), Mapping) else {}
    latest = summary.get("latest_mtime_epoch") if isinstance(summary, Mapping) else None
    if isinstance(latest, (int, float)) and latest > 0 and not summary.get("truncated"):
        try:
            acquired = dt.datetime.fromtimestamp(float(latest), dt.timezone.utc)
        except (OverflowError, OSError, ValueError):
            acquired = None
        if acquired is not None and acquired <= run_started_at:
            return acquired, "acquisition"
    listed = files_listing_latest_mtime(files_payload)
    if listed is not None and listed <= run_started_at:
        return listed, "acquisition-listing"
    return run_started_at, "run-start"


def files_listing_latest_mtime(files_payload: Mapping[str, object] | None) -> dt.datetime | None:
    """Newest acquisition-copy ``source_file_mtime`` of an uncapped files listing."""
    if not isinstance(files_payload, Mapping):
        return None
    summary = files_payload.get("summary") if isinstance(files_payload.get("summary"), Mapping) else {}
    if not isinstance(summary, Mapping) or summary.get("limit_reached") or summary.get("time_origin") != "acquisition-copy":
        return None
    latest: dt.datetime | None = None
    for key in ("candidates", "inventory"):
        rows = files_payload.get(key)
        for row in rows or ():
            if not isinstance(row, Mapping):
                continue
            parsed = parse_iso_utc(row.get("source_file_mtime"))
            if parsed is not None and (latest is None or parsed > latest):
                latest = parsed
    return latest
