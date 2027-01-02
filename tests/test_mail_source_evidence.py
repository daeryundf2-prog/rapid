import base64
import hashlib
import quopri
import tempfile
import unittest
from pathlib import Path

from rapidtriage.api.app.email.attachment_file import file_attachment
from rapidtriage.api.app.email.preview import build_email_preview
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

    def pst(self, props):
        builder = PstBuilder(crypt=PLAIN)
        fields = {(0x0C1A, STRING): "agent", (0x0C1F, STRING): "a@example.test"}
        fields.update(props)
        builder.message(builder.folder("Inbox"), mail("item", props=fields))
        path = self.root / "mail.pst"
        path.write_bytes(builder.build())
        return next(r.details for r in collect_outlook_container(path, environ={}) if r.artifact_type == "email-message")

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

    def test_files_inside_encoded_forwards_can_be_listed_and_saved(self):
        inner = b"Subject: inner\r\nContent-Type: application/octet-stream; name=f.bin\r\n\r\nabc=1"
        path = self.root / "forward.eml"
        for kind in ("global", "rfc822"):
            for encoding, encode in (("base64", base64.b64encode), ("quoted-printable", quopri.encodestring)):
                with self.subTest(kind=kind, encoding=encoding):
                    stored = encode(inner)
                    path.write_bytes(
                        f"Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: message/{kind}\r\n"
                        f"Content-Transfer-Encoding: {encoding}\r\n\r\n".encode() + stored + b"\r\n--x--\r\n")
                    preview = build_email_preview(path, ".eml")["email"]["messages"][0]
                    file, = preview["attachments"][0]["enclosed_attachments"]
                    self.assertEqual((file["within"], file["filename"], file["size"]), ([1], "f.bin", 5))
                    self.assertEqual(b"".join(file_attachment(path, 1, 1, [1]).blocks()), b"abc=1")
                    self.assertEqual(b"".join(file_attachment(path, 1, 1).blocks()), stored)

    def test_quoted(self):
        row = self.pst({(0x0C1A, STRING): "group, unit", (0x0C1F, STRING): '"unit a"@example.test'})
        self.assertEqual(row["from"], '"group, unit" <"unit a"@example.test>')

    def test_whitespace(self):
        for body in ("a\r\nb", "a  b", "a b", "x" * 4001):
            (self.root / "item.eml").write_text("Subject: x\n\n" + body, encoding="utf-8")
            self.assertEqual(self.messages()[0]["body_truncated"], len(" ".join(body.split())) > 4000)
