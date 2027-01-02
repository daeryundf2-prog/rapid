"""User-run export bundle of the local telemetry log (nothing is sent anywhere).

``rapidtriage telemetry export --out <folder>`` writes ``events.jsonl`` (every
recorded event, already whitelisted and hashed) and ``manifest.json`` (event
counts, time range, SHA-256 of the events file). The salt is never exported,
so the receiver cannot link ids to this install's raw ids. The user reviews
the bundle and hands it over themselves.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from collections import Counter
from pathlib import Path

from .recorder import iter_events, valid_export_record
from .schema import SCHEMA_VERSION

BUNDLE_EVENTS = "events.jsonl"
BUNDLE_MANIFEST = "manifest.json"


class TelemetryExportError(Exception):
    """The bundle folder is not empty or an event fails the privacy check."""


def export_bundle(out_dir: Path, *, source_dir: Path | None = None) -> dict[str, object]:
    """Write the bundle into the empty (or new) ``out_dir``; returns the manifest."""
    if out_dir.exists() and any(out_dir.iterdir()):
        raise TelemetryExportError(f"export folder is not empty: {out_dir}")
    encode = json.JSONEncoder(ensure_ascii=True, separators=(",", ":")).encode
    body = bytearray()
    counts: Counter[str] = Counter()
    stamps: list[str] = []
    try:
        for number, event in enumerate(iter_events(source_dir, strict=True), start=1):
            if not valid_export_record(event):
                raise TelemetryExportError(f"event {number} fails the privacy check")
            body.extend(encode(event).encode("utf-8"))
            body.extend(b"\n")
            counts[event["event"]] += 1
            stamps.append(event["ts"])
    except (ValueError, OverflowError) as exc:
        raise TelemetryExportError("invalid telemetry log, export cancelled") from exc
    out_dir.mkdir(parents=True, exist_ok=True)
    # WHY: format: a text write on Windows ends lines with CR LF, so the hash in the manifest was of other bytes than the file.
    (out_dir / BUNDLE_EVENTS).write_bytes(body)
    manifest = {
        "command": "telemetry.export",
        "schema_version": SCHEMA_VERSION,
        "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "event_count": len(stamps),
        "events_by_name": dict(sorted(counts.items())),
        "from": min(stamps, default=None),
        "to": max(stamps, default=None),
        "events_sha256": hashlib.sha256(body).hexdigest(),
        "salt_included": False,
    }
    (out_dir / BUNDLE_MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest
