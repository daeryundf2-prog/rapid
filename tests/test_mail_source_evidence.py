import base64
import hashlib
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

    def test_invalid_encoding(self):
        (self.root / "file.eml").write_bytes(
            b"Content-Type: multipart/mixed; boundary=x\n\n--x\n\nouter\n--x\nContent-Type: message/rfc822\n"
            b"Content-Disposition: attachment\nContent-Transfer-Encoding: base64\n\n!bad!\n--x--\n")
        part = self.messages()[0]["attachments"][0]
        self.assertEqual(part["enclosed_message_decode_error"], "base64")
        self.assertNotIn("enclosed_message", part)

    def test_encoded(self):
        for kind in ("global", "rfc822"):
            payload = base64.b64encode(b"From: b@example.test\r\nSubject: inner\r\n\r\ninner body")
            (self.root / "file.eml").write_bytes(
                f"Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n\r\nouter\r\n--x\r\nContent-Type: message/{kind}\r\n"
                "Content-Disposition: attachment; filename=mail.eml\r\nContent-Transfer-Encoding: base64\r\n\r\n".encode()
                + payload + b"\r\n--x--\r\n")
            part = self.messages()[0]["attachments"][0]
            self.assertEqual(part["size"], len(payload))
            self.assertEqual(part["hash_basis"], "enclosed-message-source-bytes")
            self.assertEqual(part["sha256"], hashlib.sha256(payload).hexdigest())
            inner = part["enclosed_message"]
            self.assertEqual((inner["from"], inner["subject"], inner["body_preview"]), ("b@example.test", "inner", "inner body"))

    def test_same(self):
        row = self.pst({(0x0042, STRING): "alternate", (0x0065, STRING): "a@example.test"})
        self.assertNotIn("sent_by", row)

    def test_quoted(self):
        row = self.pst({(0x0C1A, STRING): "group, unit", (0x0C1F, STRING): '"unit a"@example.test'})
        self.assertEqual(row["from"], '"group, unit" <"unit a"@example.test>')

    def test_html(self):
        from tests.pst_builder import BINARY

        self.assertEqual(self.pst({(0x1013, BINARY): b'<p>A<a title="5 > 1">B</a>C</p>'})["body_preview"], "ABC")

    def test_rtf(self):
        from tests.pst_builder import BINARY, compress_rtf

        self.assertEqual(self.pst({(0x1009, BINARY): compress_rtf(rb'{\rtf1\ansi\uc1 A\u123\{BC}')})["body_preview"], "A{BC")

    def test_whitespace(self):
        for body in ("a\r\nb", "a  b", "a b", "x" * 4001):
            (self.root / "item.eml").write_text("Subject: x\n\n" + body)
            self.assertEqual(self.messages()[0]["body_truncated"], len(" ".join(body.split())) > 4000)
