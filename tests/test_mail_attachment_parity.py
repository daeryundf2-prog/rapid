"""The same message lists the same attachments from an ``.eml`` file, a Thunderbird folder and a ``readpst`` export.

Shapes: RFC 1847 (multipart/signed), RFC 2046 5.1.4 (an alternative that holds a mixed part, as Apple Mail writes),
RFC 2046 5.2.1 (message/rfc822), RFC 2183 (``inline`` says how to show a part, not that it is no file).
"""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.email.provider import EmailArtifactsProvider
from rapidtriage.artifacts.email_clients.provider import EmailClientsProvider
from rapidtriage.artifacts.email_pst.readpst import normalize_readpst_tree
from rapidtriage.core.triage_rules.email import attachment_inline

HEAD = b"From: a@a.com\r\nTo: b@b.com\r\nSubject: s\r\nDate: Mon, 15 Jan 2024 10:30:00 +0900\r\nMIME-Version: 1.0\r\n"
TEXT = b"Content-Type: text/plain\r\n\r\nhi\r\n"
HTML = b"Content-Type: text/html\r\n\r\n<p>hi</p>\r\n"
PDF_BYTES = b"ABCDEF"
PDF = (
    b"Content-Type: application/pdf; name=c.pdf\r\nContent-Disposition: %s; filename=c.pdf\r\n"
    b"Content-Transfer-Encoding: base64\r\n\r\nQUJDREVG\r\n"
)
PNG = b"Content-Type: image/png; name=i.png\r\nContent-ID: <i>\r\nContent-Disposition: inline; filename=i.png\r\n\r\nxx\r\n"
INNER = b"From: x@x.com\r\nSubject: inner\r\n\r\nin"


def multipart(subtype: bytes, boundary: bytes, *parts: bytes) -> bytes:
    body = b"".join(b"--" + boundary + b"\r\n" + part for part in parts)
    return b"Content-Type: multipart/" + subtype + b"; boundary=" + boundary + b"\r\n\r\n" + body + b"--" + boundary + b"--\r\n"


SIGNATURE = b"Content-Type: application/pkcs7-signature; name=smime.p7s\r\nContent-Disposition: attachment; filename=smime.p7s\r\n\r\nzz\r\n"
PDF_ROW = ("c.pdf", 6, hashlib.sha256(PDF_BYTES).hexdigest())
SHAPES: dict[str, tuple[bytes, list[tuple[str, int, str]], int]] = {
    "alternative": (multipart(b"alternative", b"A", TEXT, multipart(b"mixed", b"M", HTML, PDF % b"attachment", HTML)), [PDF_ROW], 0),
    "file-only": (PDF % b"attachment", [PDF_ROW], 0),
    "inline-pdf": (multipart(b"mixed", b"M", TEXT, PDF % b"inline"), [PDF_ROW], 0),
    "signed": (
        multipart(b"signed", b"S", multipart(b"mixed", b"M", TEXT, PDF % b"attachment"), SIGNATURE),
        [PDF_ROW, ("smime.p7s", 2, hashlib.sha256(b"zz").hexdigest())],
        0,
    ),
    "forwarded": (
        multipart(b"mixed", b"M", TEXT, b"Content-Type: message/rfc822\r\n\r\n" + INNER + b"\r\n"),
        [("", len(INNER), hashlib.sha256(INNER).hexdigest())],
        0,
    ),
    "picture-in-body": (
        multipart(b"mixed", b"M", multipart(b"related", b"R", HTML, PNG), PDF % b"attachment"),
        [("i.png", 2, hashlib.sha256(b"xx").hexdigest()), PDF_ROW],
        1,
    ),
}


def listed(details: dict[str, object]) -> list[tuple[str, int, str]]:
    return [(item["filename"], item["size"], item["sha256"]) for item in details["attachments"]]  # type: ignore[index,union-attr]


class MailAttachmentParityTests(unittest.TestCase):
    def test_link_in_named_text_part_does_not_belong_to_sender_body(self) -> None:
        from rapidtriage.api.app.email.preview import build_email_preview

        url = b"https://drive.google.com/file/d/demo"
        text = b"Content-Type: text/plain\r\n\r\n" + url + b"\r\n"
        named = text.replace(b"text/plain", b'text/plain; name="notes.txt"')
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mail.eml"
            for body, in_body in (
                (text, True), (named, True), (text.replace(b"text/plain", b"text/html"), True),
                (multipart(b"mixed", b"M", text, PNG), True), (TEXT, False),
                (multipart(b"mixed", b"M", TEXT, named), False), (multipart(b"mixed", b"M", named, PNG), True),
            ):
                path.write_bytes(HEAD + body)
                preview = build_email_preview(path, ".eml")["email"]["messages"][0]
                with self.subTest(body=body):
                    self.assertEqual(bool(preview["share_links"]), in_body)
                    if body.endswith(b"--M--\r\n") and not in_body:
                        self.assertEqual(preview["attachments"][0]["filename"], "notes.txt")

    def test_numbered_preview_includes_every_decoded_attachment(self) -> None:
        from rapidtriage.api.app.email.preview import build_email_preview

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mail.mbox"
            for count in (0, 1, 2, 5, 19, 20, 21, 50, 51, 99, 100, 101):
                names = [f"a{i}.pdf" for i in range(1, count + 1)]
                parts = [(PDF % b"attachment").replace(b"c.pdf", name.encode()) for name in names]
                path.write_bytes(b"From a\n" + HEAD + multipart(b"mixed", b"M", TEXT, *parts))
                preview = build_email_preview(path, ".mbox")["email"]
                message = preview["messages"][0]
                with self.subTest(count=count):
                    self.assertEqual(len(preview["attachment_package_profile"]["links"]), min(count, 100))
                    self.assertEqual(message["attachment_count"], min(count, 100))
                    self.assertEqual(message.get("attachments_truncated", False), count > 100)
                    self.assertEqual(message.get("attachment_total", message["attachment_count"]), count)
                    self.assertEqual([(a["index"], a["filename"]) for a in message["attachments"]], list(enumerate(names[:100], 1)))

    def test_every_reader_lists_the_same_files(self) -> None:
        for name, (body, files, inline) in SHAPES.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                (root / "eml").mkdir()
                (root / "eml" / "m.eml").write_bytes(HEAD + body)
                store = root / "pc/Users/kim/AppData/Roaming/Thunderbird/Profiles/x.default/Mail/Local Folders"
                store.mkdir(parents=True)
                (store / "Inbox").write_bytes(b"From - Mon Jan 15 10:30:00 2024\r\n" + HEAD + body + b"\r\n")
                (store / "Inbox.msf").touch()
                (root / "pst").mkdir()
                (root / "pst" / "mbox").write_bytes(b'From "a" Mon Jan 15 10:30:00 2024\n' + HEAD + body)
                rows = {
                    "eml": list(EmailArtifactsProvider().collect(root / "eml")),
                    "thunderbird": list(EmailClientsProvider().collect(root / "pc")),
                    "readpst": normalize_readpst_tree(root / "pst", base={"source_path": "a.pst"})[0],
                }
                for reader, records in rows.items():
                    message = next(row.details for row in records if row.artifact_type == "email-message")
                    self.assertEqual(listed(message), files, reader)
                    if reader == "eml":
                        continue
                    self.assertEqual((message["attachment_count"], message["inline_attachment_count"]), (len(files) - inline, inline), reader)
                    self.assertEqual(sum(row.artifact_type == "email-attachment" for row in records), len(files), reader)

    def test_the_transfer_rule_counts_a_pdf_marked_inline(self) -> None:
        self.assertFalse(attachment_inline({"content_type": "application/pdf", "content_disposition": "inline"}))
        self.assertTrue(attachment_inline({"content_type": "image/png", "content_disposition": "inline"}))


if __name__ == "__main__":
    unittest.main()
