"""Mail dates written with a 12-hour clock, as exports and some mailers do (not RFC 5322, whose hour is 00-23)."""

from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from email import message_from_bytes
from pathlib import Path

from rapidtriage.artifacts.cloud.provider import CloudExportProvider
from rapidtriage.artifacts.email import EmailArtifactsProvider
from rapidtriage.core.mail_decoding import MAIL_POLICY, parse_mail_date

HEADER = "Mon, 15 Jan 2024 1:30:00 PM +0900"


class MeridiemDateTests(unittest.TestCase):
    def test_the_half_of_the_day_and_the_zone_after_it_are_read(self) -> None:
        for text, expected in (
            (HEADER, "2024-01-15T13:30:00+09:00"),
            ("Jan 15, 2024, 1:30:00\u202fPM UTC", "2024-01-15T13:30:00+00:00"),
            ("Jan 15, 2024 12:10:00 AM UTC", "2024-01-15T00:10:00+00:00"),
            ("Jan 15, 2024 12:10 p.m. GMT", "2024-01-15T12:10:00+00:00"),
            ("15 Jan 2024 11:59:60 pm +0000", "2024-01-15T23:59:59+00:00"),
            ("15 Jan 2024 13:30:00 PM +0900", "2024-01-15T13:30:00+09:00"),
            ("15 Jan 2024 1:30:00 PM", "2024-01-15T13:30:00"),
            ("15 Jan 2024 1:30:00 PM KST", "2024-01-15T13:30:00"),
            ("15 Jan 2024 01:30:00 PMT", "2024-01-15T01:30:00"),
            ("Mon, 15 Jan 2024 13:30:00 +0900", "2024-01-15T13:30:00+09:00"),
        ):
            with self.subTest(text):
                moment = parse_mail_date(text)
                assert moment is not None
                self.assertEqual(moment.isoformat(), expected)

    def test_the_header_text_never_states_the_morning_in_universal_time(self) -> None:
        for value in (HEADER, "Mon, 15 Jan 2024 1:30:00 PM -0000"):
            with self.subTest(value):
                message = message_from_bytes(f"Date: {value}\n\nhello".encode(), policy=MAIL_POLICY)
                self.assertEqual(str(message["Date"]), value)

    def test_rows_of_mail_files_and_cloud_exports_have_the_afternoon(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            mail = f"From: a@example.com\nTo: b@example.com\nSubject: row\nDate: {HEADER}\n\nhello\n"
            (root / "mail.eml").write_text(mail, encoding="utf-8")
            with zipfile.ZipFile(root / "takeout.zip", "w") as archive:
                archive.writestr("Takeout/archive_browser.html", "<html>Takeout</html>")
                rows = [{"subject": "row", "from": "a@example.com", "messageId": "1", "date": "Jan 15, 2024, 1:30:00\u202fPM UTC"}]
                archive.writestr("Takeout/Mail/messages.json", json.dumps(rows))
                archive.writestr("Takeout/Mail/All mail.mbox", f"From a@example.com Mon Jan 15 13:30:00 2024\n{mail}\n")
            sent = [row.details["sent_at"] for row in EmailArtifactsProvider().collect(root) if row.artifact_type == "email-message"]
            exported = [row.details["timestamp"] for row in CloudExportProvider().collect(root) if row.artifact_type == "cloud-mail"]
        self.assertEqual(sent, ["2024-01-15T04:30:00+00:00"])
        self.assertEqual(sorted(exported), ["2024-01-15T04:30:00+00:00", "2024-01-15T13:30:00+00:00"])


if __name__ == "__main__":
    unittest.main()
