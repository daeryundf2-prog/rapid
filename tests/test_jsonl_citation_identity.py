"""A shortened stream cannot give a cited ordinal to the next surviving row."""

import tempfile
import unittest
from pathlib import Path

from rapidtriage.api.app.jsonl_records import iter_artifact_records, iter_records_at
from rapidtriage.core.artifact_profiles.output_rows import read_payload_record
from rapidtriage.core.artifacts.payload import finalize_artifact_payload


class CitationIdentityTests(unittest.TestCase):
    def test_removed_line_inside_and_beyond_preview(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rows.jsonl"
            rows = [{"name": name} for name in "ABC"]
            payload = finalize_artifact_payload({"artifacts": rows}, records_path=path, preview_limit=1)
            self.assertEqual(read_payload_record(payload, 1), rows[1])
            first, _, last = path.read_bytes().splitlines(keepends=True)
            path.write_bytes(first + last)
            for source in (payload, {"artifacts": rows, "records_path": str(path)}):
                self.assertIsNone(read_payload_record(source, 1))
                self.assertEqual(list(iter_records_at(source, None, [0, 1])), [(0, rows[0])])
                self.assertEqual(list(iter_artifact_records(source, payload_path=None)), [(0, rows[0])])
