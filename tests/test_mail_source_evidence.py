import base64
import tempfile
import unittest
import zipfile
from pathlib import Path

from rapidtriage.artifacts.email import EmailArtifactsProvider
from rapidtriage.artifacts.email_pst import collect_outlook_container
from tests.pst_builder import PLAIN, STRING, PstBuilder, mail


class MailSourceTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)

    def messages(self):
        return [r.details for r in EmailArtifactsProvider().collect(self.root) if r.artifact_type == "email-message"]

    def test_zip(self):
        envelope = b"From a@example.test Tue Jun 10 10:00:00 2025\n"
        for line in (b"From Monday", b"From a@example.test we heard news"):
            body = b"begin\n" + line + b"\nend\n"
            source = envelope + b"Subject: one\nContent-Length: %d\n\n" % len(body) + body + b"\n" + envelope + b"Subject: two\n\nOK\n"
            (self.root / "file.mbox").write_bytes(source)
            with zipfile.ZipFile(self.root / "file.zip", "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("file.mbox", source)
            rows = self.messages()
            self.assertEqual(sorted(r["subject"] for r in rows), ["one", "one", "two", "two"])
            self.assertEqual(sum(line.decode() in r["body_preview"] for r in rows), 2)

    def pst(self, props):
        builder = PstBuilder(crypt=PLAIN)
        fields = {(0x0C1A, STRING): "agent", (0x0C1F, STRING): "a@example.test"}
        fields.update(props)
        builder.message(builder.folder("Inbox"), mail("item", props=fields))
        path = self.root / "mail.pst"
        path.write_bytes(builder.build())
        return next(r.details for r in collect_outlook_container(path, environ={}) if r.artifact_type == "email-message")

    def test_author(self):
        row = self.pst({(0x0042, STRING): "writer", (0x0C1F, STRING): "", (0x5D01, STRING): "a@example.test"})
        self.assertEqual((row["from"], row["sender_smtp_address"]), ("writer", ""))
        self.assertIn("a@example.test", row["sent_by"])

    def test_exchange(self):
        row = self.pst({(0x0C1F, STRING): "/O=EX/CN=A", (0x0C1E, STRING): "EX", (0x5D01, STRING): "a@example.test",
                        (0x007D, STRING): "From: writer <b@example.test>\r\nSender: agent <a@example.test>\r\n"})
        self.assertEqual((row["sender_smtp_address"], row["sender_x500_address"], row["address_type"]), ("b@example.test", "", "SMTP"))

    def test_zone(self):
        for zone in ("+0960", "-0075", "+1260 (X)"):
            date = "Mon, 15 Jan 2024 12:30:00 " + zone
            with self.subTest(zone=zone):
                (self.root / "file.eml").write_text("Subject: item\nDate: " + date + "\n\ntext")
                row = self.messages()[0]
                self.assertEqual((row["date"], row["sent_at"]), (date, "2024-01-15T12:30:00"))
            with self.subTest(pst=zone):
                row = self.pst({(0x007D, STRING): "Date: " + date + "\r\n"})
                self.assertTrue(row["sent_at"].startswith("2026-01-05T00:30:00"))
