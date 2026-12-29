"""A mail attachment the bounded viewer parse cuts short is hashed from the whole message, or marked unhashed."""

from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
from email import policy
from email.message import EmailMessage
from pathlib import Path

HAS_FASTAPI = True
try:
    from rapidtriage.api.app.email import (
        build_email_attachment_package,
        build_email_preview,
    )
    from rapidtriage.api.app.mailbox_items import MailboxItemFile, describe_rebuilt_mail
except ModuleNotFoundError as exc:
    if exc.name != "fastapi":
        raise
    HAS_FASTAPI = False

from rapidtriage.core.memory_file import MemoryFile

SMALL = b"small attachment bytes\n" * 40
LARGE = os.urandom(6 * 1024 * 1024)


def large_mail() -> bytes:
    """About 8 MB: a small attachment, then a 6 MiB one that runs past the 5 MiB parse limit."""
    message = EmailMessage(policy=policy.SMTP)
    message["Subject"] = "cut"
    message.set_content("body")
    message.add_attachment(SMALL, maintype="application", subtype="octet-stream", filename="small.bin")
    message.add_attachment(LARGE, maintype="application", subtype="pdf", filename="large.pdf")
    return message.as_bytes()


@unittest.skipUnless(HAS_FASTAPI, "fastapi is not installed")
class CutAttachmentHashTests(unittest.TestCase):
    def test_an_attachment_before_a_cut_body_keeps_its_own_size_and_hash(self) -> None:
        from unittest.mock import patch

        message = EmailMessage(policy=policy.SMTP)
        message.set_content("note")
        message.add_attachment(b"abc", maintype="application", subtype="octet-stream", filename="memo.txt")
        trailing = EmailMessage(policy=policy.SMTP)
        trailing.set_content("trailing text " * 200)
        message.attach(trailing)
        raw = message.as_bytes()
        with tempfile.TemporaryDirectory() as tmp, patch(
            "rapidtriage.api.app.email.messages.EMAIL_PREVIEW_MESSAGE_MAX_BYTES", raw.index(b"trailing") + 80
        ):
            source = Path(tmp) / "tail.eml"
            source.write_bytes(raw)
            [row] = build_email_preview(source, ".eml")["email"]["messages"][0]["attachments"]
            self.assertEqual((row["size"], row["sha256"], row["exportable"]), (3, hashlib.sha256(b"abc").hexdigest(), True))
            self.assertNotIn("truncated", row)

    def test_cut_attachment_is_hashed_whole_and_viewer_row_is_marked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "big.eml"
            source.write_bytes(large_mail())
            rows = build_email_preview(source, ".eml")["email"]["messages"][0]["attachments"]
            small, large = (
                build_email_attachment_package(
                    run_id="run-cut",
                    source_path=source,
                    suffix=".eml",
                    message_index=1,
                    attachment_index=index,
                    include_content=False,
                )
                for index in (1, 2)
            )
        self.assertEqual(rows[0]["sha256"], hashlib.sha256(SMALL).hexdigest())
        self.assertNotIn("truncated", rows[0])
        self.assertEqual((rows[1]["hash_basis"], rows[1]["sha256"], rows[1]["size"]), ("truncated-preview", "", None))
        self.assertTrue(rows[1]["truncated"])
        self.assertEqual(small["hashes"]["sha256"], hashlib.sha256(SMALL).hexdigest())
        self.assertEqual(large["hashes"]["sha256"], hashlib.sha256(LARGE).hexdigest())
        self.assertEqual(large["size"], len(LARGE))
        self.assertIn(hashlib.sha256(LARGE).hexdigest(), large["copy_safe_citation"]["text"])

    def test_cut_attachment_without_a_whole_read_has_no_hash(self) -> None:
        # WHY: a rebuilt MSG evidence item is parsed as .eml under its .msg name; the whole-message read cannot take it.
        source = MemoryFile.holding("/evidence/rebuilt.msg", large_mail())
        package = build_email_attachment_package(
            run_id="run-cut",
            source_path=source,
            suffix=".eml",
            message_index=1,
            attachment_index=2,
            include_content=True,
        )
        self.assertEqual(package["hash_basis"], "truncated-preview")
        self.assertTrue(package["truncated"])
        self.assertEqual((package["size"], package["hashes"]["sha256"]), (None, ""))
        self.assertEqual((package["content_status"], package["content_base64"]), ("truncated", ""))
        self.assertEqual(package["email_attachment_proof_manifest"]["attachment"]["sha256"], "")

    def test_cut_attachment_of_a_rebuilt_msg_takes_the_stored_hash(self) -> None:
        source = MailboxItemFile.holding("/evidence/mail.msg", large_mail())
        source.container, source.note = Path("/evidence/mail.msg"), "rebuilt"
        source.stored = [
            {"size": len(data), "hash_basis": "stored-attachment-bytes", "sha256": hashlib.sha256(data).hexdigest()}
            for data in (SMALL, LARGE)
        ]
        package = build_email_attachment_package(
            run_id="run-cut",
            source_path=source,
            suffix=".eml",
            message_index=1,
            attachment_index=2,
            include_content=True,
        )
        row = describe_rebuilt_mail(build_email_preview(source, ".eml"), source)["email"]["messages"][0]["attachments"][1]
        self.assertEqual((package["size"], package["hashes"]["sha256"]), (len(LARGE), hashlib.sha256(LARGE).hexdigest()))
        self.assertEqual(package["hash_basis"], "stored-attachment-bytes")
        self.assertNotIn("truncated", package)
        self.assertEqual(package["content_status"], "too-large")
        self.assertEqual((row["sha256"], row["hash_basis"]), (hashlib.sha256(LARGE).hexdigest(), "stored-attachment-bytes"))
        self.assertNotIn("truncated", row)
        self.assertFalse(row["exportable"])


if __name__ == "__main__":
    unittest.main()
