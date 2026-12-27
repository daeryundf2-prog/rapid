"""Hunt 7 (Windows) regressions: event-log rule counts, BAM key paths, damaged task files, legacy .evt strings,
ShimCache header counts, task actions and paths, Defender MPLog, XP Chromium profiles and SRUM dates."""

from __future__ import annotations

import dataclasses
import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.eventlog import build_builtin_detection_records
from rapidtriage.core.models import ArtifactRecord
from rapidtriage.core.triage_rules.engine import TriageInputs, run_triage_flags


def run_rules(kind: str, rows: list[dict[str, object]]) -> dict[str, object]:
    with tempfile.TemporaryDirectory() as tmp:
        payload_path = Path(tmp) / f"{kind}.json"
        payload_path.write_text(json.dumps({"kind": kind, "artifacts": rows, "record_count": len(rows)}), encoding="utf-8")
        return run_triage_flags(
            TriageInputs(output_dir=Path(tmp), artifact_payloads={kind: payload_path}), Path(tmp) / "out", source_label="synthetic"
        )


class EventRuleCountTests(unittest.TestCase):
    """W01: an event and the built-in detection row beside it are one flagged event."""

    def test_event_with_builtin_detection_row_is_flagged_once(self) -> None:
        def event(path: str, **details: object) -> ArtifactRecord:
            base = {"parser": "synthetic", "evtx_record_state": "live", "timestamp": "2026-01-02T03:04:05+00:00"}
            return ArtifactRecord(
                provider="windows-eventlog-artifacts", artifact_type="eventlog-event", path=path, supported=True, details={**base, **details}
            )

        events = [
            event(
                "C:/ev/System.evtx", event_id="104", provider_name="Microsoft-Windows-Eventlog", channel="System", record_id="7",
                computer="HOST1", event_category="system-log-cleared",
            ),
            event(
                "C:/ev/Microsoft-Windows-Bits-Client%4Operational.evtx", event_id="59", provider_name="Microsoft-Windows-Bits-Client",
                channel="Microsoft-Windows-Bits-Client/Operational", record_id="9", url="https://payload.example.net/a.exe",
                computer="HOST1", event_category="bits-client-event",
            ),
        ]
        rows: list[dict[str, object]] = []
        for record in events:
            rows.append(dataclasses.asdict(record))
            detections = build_builtin_detection_records([record])
            self.assertTrue(detections)
            rows.extend(dataclasses.asdict(detection) for detection in detections)
        by_rule = run_rules("eventlog", rows)["by_rule"]
        self.assertEqual(by_rule.get("eventlog.log_cleared"), 1)
        self.assertEqual(by_rule.get("eventlog.bits_non_microsoft_transfer"), 1)


if __name__ == "__main__":
    unittest.main()
