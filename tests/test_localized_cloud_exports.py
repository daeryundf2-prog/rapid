import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.cloud.classification import detect_row_export_type
from rapidtriage.artifacts.cloud.collection import (
    CloudSkips,
    collect_cloud_csv,
    normalize_scoped_row,
)
from rapidtriage.artifacts.cloud.scope import CloudExportScope


class CloudColumnTests(unittest.TestCase):
    def test_scoped_rows(self):
        for kind, row, key, value in (
            ("cloud-mail", {"제목": "S", "보낸 사람": "A", "받는 사람": "B", "본문": "T"}, "body_preview", "T"),
            ("cloud-message", {"발신자": "A", "내용": "T"}, "sender", "A"),
            ("cloud-file", {"파일명": "a", "파일 ID": "F", "크기": "20"}, "size", "20"),
        ):
            with self.subTest(kind):
                self.assertEqual(detect_row_export_type("table", row), "")
                self.assertEqual(detect_row_export_type("table", row, family="google"), kind)
                details = normalize_scoped_row(kind, row, source_path="table", scope=None)
                self.assertEqual(details[key], value)
                self.assertEqual(details["raw"], row)

    def test_mail_files(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            scope = CloudExportScope(root, "google", "export", "test")
            for suffix, text in (
                ("csv", "내보내기\n\n제목,보낸 사람,보낸 시각\nS,A,2026. 12. 29. 오후 3:20"),
                ("html", "<table><tr><th>제목</th><th>보낸 사람</th><th>보낸 시각</th></tr>"
                         "<tr><td>S</td><td>A</td><td>2026. 12. 29. 오후 3:20</td></tr></table>"),
            ):
                path = root / ("table." + suffix)
                path.write_bytes(text.encode("cp949"))
                record, = collect_cloud_csv(path, scope=scope, skips=CloudSkips())
                self.assertEqual(record.details["timestamp"], "2026-12-29T15:20:00")
                self.assertEqual(record.details["from"], "A")
                self.assertEqual(record.details["raw"]["제목"], "S")
