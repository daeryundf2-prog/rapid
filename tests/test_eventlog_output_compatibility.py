"""Synthetic EVTX output and replay compatibility across the provider GUID promotion."""

import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows import eventlog
from rapidtriage.core.artifacts import write_artifact_records_jsonl
from tests.test_parser_quality_eventlog import (
    BASE_TIME,
    Event,
    EvtxWriter,
    filetime,
    write_evtx,
)


class EventlogOutputCompatibilityTests(unittest.TestCase):
    def test_native_jsonl_keeps_the_existing_guid_position(self):
        writer = EvtxWriter()
        writer.build_chunk([Event(record_id=1, provider="Fixture", channel="Application",
                                  event_id=9000, when=filetime(BASE_TIME))])
        with tempfile.TemporaryDirectory() as tmp:
            path = write_evtx(Path(tmp) / "sample.evtx", writer)
            for mode in ("triage", "full"):
                with self.subTest(mode=mode):
                    records = eventlog.collect_native_evtx_events(path, record_detail=mode, structure_rows=False)
                    output = Path(tmp) / "rows.jsonl"
                    write_artifact_records_jsonl([r.to_dict() for r in records], output)
                    (line,) = output.read_bytes().splitlines()
                    self.assertIn(b'"event_id_qualifiers":"","provider_guid":"', line)
