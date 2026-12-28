import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.core.case_db.helpers import normalize_path_for_db
from rapidtriage.core.case_db.run_locator import canonical_run_case
from rapidtriage.core.extraction_failures import (
    LONG_PATH_SOURCE_ID,
    ZERO_BYTE_SOURCE_ID,
)
from rapidtriage.core.extraction_failures.sidecars import SidecarFile
from rapidtriage.core.files.candidates import (
    build_sidecar_file_candidate,
    file_inventory_record,
)
from rapidtriage.core.jobs import RunJobStore
from tests.test_console_api_review import TOKEN, ReviewRun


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

    def test_a_recorded_copy_shows_the_times_of_the_evidence_not_of_the_recovery(self):
        for recorded in (True, False):
            with self.subTest(recorded=recorded), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp).resolve()
                evidence = base / 'evidence'
                evidence.mkdir()
                run = ReviewRun(base, timeline=b'{}', files=b'{}')
                stage = run.dir / '_e01'
                copy = stage / 'long' / '41.bin'
                copy.parent.mkdir(parents=True)
                copy.write_bytes(b'doc')
                times = {'modified_at': '2020-05-01T10:00:00+00:00', 'created_at': '2019-05-01T10:00:00+00:00'}
                sidecar = SidecarFile('original.docx', 3, None, LONG_PATH_SOURCE_ID, 41, str(copy), None, times, False)
                candidate = build_sidecar_file_candidate(evidence, sidecar, ['documents'])
                assert candidate is not None
                row = file_inventory_record(candidate, reason='filtered')
                run.paths['files'].write_text(json.dumps({'inventory': [row]}, default=str), encoding='utf-8')
                summary_path = run.dir / 'rapidtriage-run-summary.json'
                summary = json.loads(summary_path.read_text(encoding='utf-8'))
                summary['source']['stage_dir'] = str(stage)
                summary_path.write_text(json.dumps(summary), encoding='utf-8')
                store = RunJobStore()
                run_id = store.import_completed_run(run.dir).run_id
                if recorded:
                    database, case_id = canonical_run_case(store.get(run_id).summary, run_id)
                    database.parent.mkdir(parents=True, exist_ok=True)
                    with closing(sqlite3.connect(database)) as connection, connection:
                        connection.execute('CREATE TABLE IF NOT EXISTS file_record'
                                           ' (id INTEGER PRIMARY KEY, case_id, normalized_path, created_at, modified_at)')
                        connection.execute('INSERT INTO file_record (case_id, normalized_path, created_at, modified_at) VALUES (?, ?, ?, ?)',
                                           (case_id, normalize_path_for_db(row['path']), row['fs_created_at'], row['fs_modified_at']))
                client = TestClient(create_app(store, auth_token=TOKEN), headers={'X-RapidTriage-Token': TOKEN})
                meta = client.get(f'/api/runs/{run_id}/source-metadata', params={'path': row['path']}).json()
                self.assertEqual({key: meta[key] for key in times}, times if recorded else dict.fromkeys(times))
