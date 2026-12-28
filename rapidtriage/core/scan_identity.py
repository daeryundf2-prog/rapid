"""Compare a current file with observations recorded by a scan."""

from __future__ import annotations

import datetime as dt
from collections.abc import Mapping


def scan_identity(row: Mapping[str, object], size: int, modified_ns: int, hashes: Mapping[str, str]) -> str:
    """Size or a digest can disprove identity; another modification time only leaves it open (a copy, a restore)."""
    if isinstance(row.get("size"), int) and row["size"] != size:
        return "changed"
    recorded = row.get("hashes")
    recorded = recorded if isinstance(recorded, Mapping) else row
    matched = False
    for key, digest in hashes.items():
        expected = recorded.get(key)
        if isinstance(expected, str) and expected:
            if expected.lower() != digest.lower():
                return "changed"
            matched = True
    if matched:
        return "matched"
    # Only compare the host file's scan time, never an original filesystem
    # time carried by an extracted copy. Document rows round to microseconds.
    epoch = row.get("modified_epoch")
    if not isinstance(epoch, (int, float)) and row.get("modified_at_origin") == "acquisition-copy":
        try:
            stamp = dt.datetime.fromisoformat(str(row.get("modified_at")).replace("Z", "+00:00"))
            if stamp.tzinfo:
                epoch = stamp.timestamp()
        except (ValueError, OverflowError, OSError):
            pass
    if isinstance(epoch, (int, float)) and abs(modified_ns / 1e9 - epoch) > 0.000001:
        return "time-changed"
    return "unverified"
