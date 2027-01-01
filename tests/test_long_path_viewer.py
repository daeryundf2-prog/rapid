import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.extraction_failures import (
    LONG_PATH_SOURCE_ID,
    ZERO_BYTE_SOURCE_ID,
)
from rapidtriage.core.extraction_failures.sidecars import SidecarFile
from rapidtriage.core.files.candidates import (
    build_sidecar_file_candidate,
    file_inventory_record,
)
from tests.test_console_api_review import ReviewRun


class LongPathViewerTests(unittest.TestCase):
    def test_recorded_copy_opens_under_its_logical_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            evidence = base / 'evidence'
            evidence.mkdir()
            for i in range(10):
                (evidence / str(i)).write_bytes(bytes([i]))
            run = ReviewRun(base, timeline=b'{}', files=b'{}')
            copy = run.dir / '41.bin'
            copy.write_bytes(b'doc')
            rows = []
            for name, category, target in [('original.docx', LONG_PATH_SOURCE_ID, str(copy)), ('empty.docx', ZERO_BYTE_SOURCE_ID, None)]:
                sidecar = SidecarFile(name, 3 if target else 0, None, category, 41, target, None, {}, False)
                candidate = build_sidecar_file_candidate(evidence, sidecar, ['documents'])
                assert candidate is not None
                rows.append(file_inventory_record(candidate, reason='filtered'))
            run.paths['files'].write_text(json.dumps({'inventory': rows}, default=str), encoding="utf-8")
            def fetch(name):
                return run.client.get(f'/api/runs/{run.run_id}/source-file', params={'path': str(evidence / name)})
            for i in range(10):
                self.assertEqual(fetch(str(i)).content, bytes([i]))
            self.assertEqual(fetch('empty.docx').status_code, 404)
            self.assertEqual(fetch('original.docx').content, b'doc')
            self.assertEqual(rows[0]['recovery']['content_path'], str(copy))
            self.assertEqual(rows[0]['path'], str(evidence / 'original.docx'))
