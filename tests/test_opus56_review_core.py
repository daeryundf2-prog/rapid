"""Report, review map and user activity defects found in the blind re-review of 2026-12-24 (synthetic data only)."""

from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

from rapidtriage.core.submission import (
    missing_submission_message,
    processing_comparison,
)
from rapidtriage.core.user_activity import classify_row

try:
    import rapidtriage.api.app  # noqa: F401 - only tells whether fastapi is installed
    from rapidtriage.core.jobs import RunJobStore
    from tests.test_rapidtriage_api import api_test_client
except ModuleNotFoundError as exc:  # pragma: no cover - optional dependency
    if exc.name != "fastapi":
        raise
    api_test_client = None

EML = (
    b"From: a@example.com\r\nTo: b@example.com\r\nSubject: wire transfer\r\n"
    b"Date: Tue, 05 Mar 2024 23:30:00 +0900\r\nMessage-ID: <1@x>\r\n\r\npay 100\r\n"
)


@unittest.skipIf(api_test_client is None, "fastapi is not installed")
class ReportSourceTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name).resolve()
        documents = self.tmp / "ev" / "Users" / "alice" / "Documents"
        documents.mkdir(parents=True)
        self.mail = documents / "mail.eml"
        self.mail.write_bytes(EML)
        with zipfile.ZipFile(documents / "bundle docs.zip", "w") as archive:
            archive.writestr("a/inner wire.txt", "wire transfer invoice password")
        self.client = api_test_client(RunJobStore(), case_db_roots=[str(self.tmp)])
        self.addCleanup(self.client.close)
        started = self.client.post(
            "/api/runs",
            json={"root": str(self.tmp / "ev"), "mode": "fraud", "output_dir": str(self.tmp / "out"), "read_only": True, "wait": True},
        )
        self.run = f"/api/runs/{started.json()['run_id']}"

    def report(self, collection: str, kind: str, locator: str):
        marked = self.client.post(
            f"{self.run}/actions/mark",
            json={
                "selection": {"rows": [{"collection": collection, "kind": kind, "locator": locator}]},
                "mark": {"status": "relevant", "include_in_report": True},
                "dry_run": False,
            },
        )
        self.assertEqual(marked.status_code, 200, marked.text)
        return self.client.post(f"{self.run}/case-report", json={})

    def mail_row(self) -> int:
        rows = self.client.get(f"{self.run}/artifacts", params={"kind": "email", "limit": 50}).json()["artifacts"]["email"]["artifacts"]
        return next(index for index, row in enumerate(rows) if row["artifact_type"] == "email-message")

    def test_a_mail_changed_after_processing_is_not_reported(self) -> None:
        locator = f"/artifacts/{self.mail_row()}"
        self.assertEqual(self.report("artifacts", "email", locator).status_code, 200)
        times = self.mail.stat()
        self.mail.write_bytes(EML.replace(b"pay 100", b"pay 900"))
        os.utime(self.mail, ns=(times.st_atime_ns, times.st_mtime_ns))
        refused = self.report("artifacts", "email", locator)
        self.assertEqual(refused.status_code, 409, refused.text)
        self.assertIn("처리한 뒤 원본 파일이 바뀜", refused.json()["detail"])
        skipped = self.client.get(f"{self.run}/submission-manifest").json()["skipped"][0]
        self.assertEqual((skipped["reason"], skipped["processing_comparison"]["basis"]), ("source-changed", "sha256"))
        self.assertNotEqual(skipped["processing_comparison"]["recorded"], skipped["processing_comparison"]["current"])

    def test_a_document_inside_an_archive_cites_the_archive(self) -> None:
        documents = json.loads((self.tmp / "out" / "rapidtriage-docs.json").read_text(encoding="utf-8"))["candidates"]
        inner = next(index for index, row in enumerate(documents) if "::" in row["path"])
        report = self.report("docs", "", f"/candidates/{inner}")
        self.assertEqual(report.status_code, 200, report.text)
        evidence = self.client.get(f"{self.run}/submission-manifest").json()["items"][0]["evidence"]
        self.assertEqual((Path(evidence["path"]).name, evidence["archive_member"]), ("bundle docs.zip", "a/inner wire.txt"))

    def test_search_keeps_a_wall_clock_as_written_and_out_of_utc_ranges(self) -> None:
        for name, text in (
            ("etc/passwd", "root:x:0:0:root:/root:/bin/bash\n"),
            ("var/log/dpkg.log", "2024-03-05 23:30:00 install anydesk:amd64 <none> 6.3.0\n"),
        ):
            path = self.tmp / "ev" / name
            path.parent.mkdir(parents=True)
            path.write_text(text, encoding="utf-8")
        started = self.client.post(
            "/api/runs",
            json={"root": str(self.tmp / "ev"), "mode": "fraud", "output_dir": str(self.tmp / "out2"), "read_only": True, "wait": True},
        )
        run = f"/api/runs/{started.json()['run_id']}"
        self.client.post(f"{run}/search/index/build", json={"mode": "full"})
        deadline = time.monotonic() + 60
        while self.client.get(f"{run}/search/index").json()["status"] != "ready":
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.1)

        def rows(query: str) -> list[tuple[object, ...]]:
            found = self.client.post(f"{run}/search/query", json={"q": query}).json()["rows"]
            return [(row["ts"], row["ts_local"], row["timestamp_timezone"]) for row in found if row["artifact_type"] == "linux-package-event"]

        self.assertEqual(rows("anydesk"), [("2024-03-05T23:30:00", None, "local-unknown")])
        self.assertEqual(rows("anydesk AND time:[2024-03-05T23:00:00Z .. 2024-03-06T00:00:00Z]"), [])

    def test_an_unreadable_case_db_is_named_in_the_review_map(self) -> None:
        healthy = self.client.get(f"{self.run}/review-map").json()
        self.assertEqual(healthy["unreadable"], [])
        Path(healthy["database"]).write_bytes(b"not a database" * 100)
        self.assertEqual(self.client.get(f"{self.run}/review-map").json()["unreadable"], ["case_db"])


class ProcessingComparisonTests(unittest.TestCase):
    def test_a_file_row_is_compared_by_size_and_time(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "a.txt"
            path.write_bytes(b"12345")
            os.utime(path, ns=(0, 1_700_000_000_123_456_700))
            row = {"size": 5, "modified_at": "2023-11-14T22:13:20.123457+00:00", "time_origin": "acquisition-copy"}
            self.assertEqual(processing_comparison(row, path.stat(), {})["status"], "matches")
            self.assertEqual(processing_comparison({**row, "size": 6}, path.stat(), {})["status"], "changed")
            later = {**row, "modified_at": "2023-11-14T22:13:21.123457+00:00"}
            self.assertEqual(processing_comparison(later, path.stat(), {})["status"], "changed")
            self.assertEqual(processing_comparison({"path": str(path)}, path.stat(), {}), {"status": "unrecorded"})

    def test_an_indicator_row_says_why_it_cannot_be_reported(self) -> None:
        message = missing_submission_message({"skipped": [{"bookmark_id": "R1", "summary": "x", "reason": "indicator-row"}]})
        self.assertIn("지표가 나온 원본 행을 대신 포함하세요", str(message))


class UserActivityZoneTests(unittest.TestCase):
    def test_a_wall_clock_is_labelled_and_an_instant_is_not(self) -> None:
        device = {"artifact_type": "usb-setupapi-device", "details": {"product": "USB", "first_install_at": "2024-03-05T23:30:00.123"}}
        row = classify_row("usb-setupapi-device", "windows-system", device)
        self.assertEqual((row.time_zone, row.other_time_zone), ("", "local-unknown"))
        visit = {"artifact_type": "browser-visit", "details": {"url": "https://a", "timestamp": "2024-03-05T23:30:00+00:00"}}
        self.assertEqual(classify_row("browser-visit", "browser", visit).time_zone, "")


if __name__ == "__main__":
    unittest.main()
