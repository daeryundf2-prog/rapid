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
