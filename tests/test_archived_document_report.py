import hashlib
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from rapidtriage.core.case_report import build_case_report_markdown
from rapidtriage.core.submission import build_submission_manifest


class DocumentReportTests(unittest.TestCase):
    def test_sizes_and_digests_name_the_file_measured(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            archive = root / 'set.zip'
            with zipfile.ZipFile(archive, 'w') as z:
                z.writestr('member.txt', b'm')
            for name in ('a.txt', 'b.md', '한글.txt', 'two words.txt', '.note', 'test.csv', '연구.md', '1.txt', 'A-B.rtf', 'readme', 'set.zip::member.txt'):
                with self.subTest(name=name):
                    path = root / name
                    member = '::' in name
                    if not member:
                        path.write_bytes(b'm')
                    output = root / 'docs.json'
                    output.write_text(json.dumps({'command': 'docs', 'candidates': [{'path': str(path), 'size': 1}]}), encoding="utf-8")
                    bookmark = {'bookmark_id': 'B', 'snapshot': {'path': str(path)}, 'review': {'status': 'relevant', 'include_in_report': True},
                                'reference': {'command': 'docs', 'file': str(output), 'pointer': '/candidates/0'}}
                    manifest = build_submission_manifest({'bookmarks': [bookmark]}, allowed_roots=[root])
                    report = build_case_report_markdown(run_summary={}, case_payload={}, submission_manifest=manifest)
                    self.assertIn(hashlib.sha256((archive if member else path).read_bytes()).hexdigest(), report)
                    self.assertIn('| 크기 | 1바이트 |', report)
                    self.assertEqual('들어 있는 파일' in report, member)
