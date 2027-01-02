"""Bodies, attachments and dates of EML, EMLX, mbox and cloud mail with Korean charsets and damaged MIME."""

from __future__ import annotations

import base64
import email
import hashlib
import io
import plistlib
import tempfile
import unittest
from datetime import datetime
from email import policy
from email.message import EmailMessage
from pathlib import Path

from rapidtriage.api.app.email.messages import (
    parse_mbox_messages_with_diagnostics,
    read_email_messages_with_diagnostics,
    summarize_email_message,
)
from rapidtriage.api.app.runops.source_search import build_source_search
from rapidtriage.artifacts._mbox import MboxReader
from rapidtriage.artifacts.cloud.mail import (
    extract_email_text_body,
    mbox_message_row,
    normalize_cloud_mail,
)
from rapidtriage.artifacts.email import attachment_summaries, sources
from rapidtriage.artifacts.email.message_parts import (
    attachment_parts,
    email_date_to_utc,
    message_body_parts,
    message_body_summary,
    own_message_parts,
    unknown_body_charsets,
)
from rapidtriage.artifacts.email.sources import collect_emlx, split_emlx
from rapidtriage.artifacts.email_external import external_email_body_preview
from rapidtriage.artifacts.email_pst import normalize_readpst_tree, pffexport_message
from rapidtriage.artifacts.email_pst.readpst import mbox_message
from rapidtriage.core.docs import (
    extract_document_text,
    extract_text,
    run_docs_search,
)
from rapidtriage.core.mail_decoding import MAIL_POLICY
from rapidtriage.core.source_reader.previews import build_source_read_preview
from tests.email_pst_fixtures import write_item


def parse(raw: bytes) -> EmailMessage:
    return email.message_from_bytes(raw, policy=policy.default)  # type: ignore[return-value]


def cloud_mbox_rows(data: bytes) -> list[dict[str, object]]:
    return [mbox_message_row(message.raw) for message in MboxReader(io.BytesIO(data), message_limit=10)]


KOREAN_BODIES = {
    "iso-2022-kr 7bit": b"Content-Type: text/plain; charset=ISO-2022-KR\nContent-Transfer-Encoding: 7bit\n\n\x1b$)C\x0eGQ1[\x0f ok\n",
    "euc-kr quoted-printable": b"Content-Type: text/plain; charset=\"euc-kr\"\nContent-Transfer-Encoding: quoted-printable\n\n=C7=D1=\n=B1=DB ok\n",
    "ks_c_5601-1987 base64": b"Content-Type: text/plain; charset=ks_c_5601-1987\nContent-Transfer-Encoding: base64\n\nx9Gx2yBvaw==\n",
    "utf-8 8bit": b"Content-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: 8bit\n\n\xed\x95\x9c\xea\xb8\x80 ok\n",
}

NESTED = (
    b"Subject: nested\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"M\"\n\npreamble is no text\n"
    b"--M\nContent-Type: multipart/related; boundary=R\n\n"
    b"--R\nContent-Type: multipart/alternative; boundary=A\n\n"
    b"--A\nContent-Type: text/plain; charset=euc-kr\nContent-Transfer-Encoding: base64\n\nx9Gx2w==\n"
    b"--A\nContent-Type: text/html; charset=us-ascii\n\n<p>web <b>part</b></p>\n--A--\n"
    b"--R\nContent-Type: image/png\nContent-ID: <logo@example.com>\nContent-Disposition: attachment; filename=logo.png\nContent-Transfer-Encoding: base64\n\niVBORw==\n--R--\n"
    b"--M\nContent-Type: text/plain; charset=utf-8\nContent-Disposition: attachment;\n filename*0*=UTF-8''%EA%B3%84;\n filename*1*=%EC%95%BD.txt\n\nattached text\n"
    b"--M--\nepilogue is no text\n"
)


class BodyTests(unittest.TestCase):
    def test_each_message_names_its_omitted_mime_content(self) -> None:
        for part, label in (
            (b"message/delivery-status\n\nReporting-MTA: dns; host.invalid\n\nAction: failed", "message/delivery-status"),
            (b'message/partial; id="id"; number=1; total=2\n\nfragment', "message/partial"),
            (b'message/external-body; access-type=local-file\n\nContent-Type: text/plain\n\n', "message/external-body"),
            (b"multipart/mixed\n\nunsplit", "boundary"),
        ):
            raw = (b"Content-Type: multipart/report; boundary=B\n\n--B\nContent-Type: text/plain\n\nkept\n"
                   b"--B\nContent-Type: " + part + b"\n--B--\n")
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "message.eml"
                path.write_bytes(raw)
                row = next(iter(sources.collect_eml(path))).details
                self.assertIn(label, " ".join(row.get("mime_warnings", [])))
                source = read_email_messages_with_diagnostics(path, ".eml")[0][0]
                viewer = summarize_email_message(source, 1, source_path=path)
                self.assertIn(label, viewer["message_incomplete_note_ko"])
                cloud = normalize_cloud_mail(mbox_message_row(raw), source_path="mail.mbox")
                self.assertIn(label, " ".join(cloud["mime_warnings"]))
                self.assertEqual(row["body_preview"], "kept")
                self.assertEqual(row["body_sha256"], hashlib.sha256(b"kept").hexdigest())

    def test_missing_boundary_warning_stays_with_the_attached_mail(self) -> None:
        raw = (b"Content-Type: multipart/mixed; boundary=M\n\n \n--M\nContent-Type: message/rfc822\n\n"
               b"Subject: inner\nContent-Type: multipart/mixed\n\nunsplit\n--M--\n \n")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nested.eml"
            path.write_bytes(raw)
            row = next(iter(sources.collect_eml(path))).details
            self.assertNotIn("mime_warnings", row)
            nested = row["attachments"][0]["enclosed_message"]
            self.assertIn("boundary", " ".join(nested.get("mime_warnings", [])))

    def test_multipart_notes_are_reported_only_on_their_message(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mail.mbox"
            path.write_bytes(b"From a\n" + NESTED + b"\nFrom b\nSubject: second\n\nplain\n")
            first, second = [record.details for record in sources.collect_mbox(path) if "body_preview" in record.details]
            warnings = " ".join(first.get("mime_warnings", []))
            self.assertIn("preamble", warnings)
            self.assertIn("epilogue", warnings)
            self.assertEqual(first["body_preview"], "한글 web part")
            self.assertNotIn("mime_warnings", second)

    def test_the_sentence_of_a_mail_program_above_the_parts_is_no_omission(self) -> None:
        for preamble, told in (("This is a multi-part message in MIME format.", False), ("This is a multi-part message in MIME format. 송금", True)):
            raw = f"Content-Type: multipart/mixed; boundary=B\n\n{preamble}\n--B\nContent-Type: text/plain\n\nhi\n--B--\n".encode()
            with self.subTest(preamble), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "mail.eml"
                path.write_bytes(raw)
                self.assertEqual("mime_warnings" in next(iter(sources.collect_eml(path))).details, told)

    def test_korean_charsets(self) -> None:
        """KS X 1001: 한 is C7D1, 글 is B1DB. RFC 1557 (ISO-2022-KR): ESC $ ) C, then SO, the same codes without
        their high bits (47 51 31 5B) and SI."""
        for name, raw in KOREAN_BODIES.items():
            with self.subTest(name=name):
                preview, digest, truncated = message_body_summary(parse(raw))
                self.assertEqual((preview, truncated), ("한글 ok", False))
                self.assertEqual(digest, hashlib.sha256("한글 ok".encode()).hexdigest())
                self.assertEqual(extract_email_text_body(parse(raw)).strip(), "한글 ok")

    def test_hangul_outside_ks_x_1001(self) -> None:
        """WHATWG Encoding 4.2: these labels all name the EUC-KR encoding, whose index is code page 949.
        똠 (8C 63) and 뢔 are not among the 2,350 syllables of KS X 1001."""
        text = "똠방각하 뢔 계약"
        for label in ("euc-kr", "KS_C_5601-1987", "windows-949", "ksc5601", "korean"):
            encoded = base64.b64encode(text.encode("cp949"))
            name = label.encode()
            raw = (
                b"From a\nSubject: =?" + name + b"?B?" + encoded + b"?=\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=M\n\n"
                b"--M\nContent-Type: text/plain; charset=" + name + b"\nContent-Transfer-Encoding: base64\n\n" + encoded + b"\n"
                b"--M\nContent-Type: application/zip\nContent-Disposition: attachment;\n filename*=" + name + b"''%8Cc.zip\nContent-Transfer-Encoding: base64\n\nUEs=\n--M--\n"
            )
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "a.mbox"
                path.write_bytes(raw)
                row = next(iter(sources.collect_mbox(path))).details
                self.assertEqual((row["subject"], row["body_preview"]), (text, text))
                self.assertEqual([entry["filename"] for entry in row["attachments"]], ["똠.zip"])
                cloud = cloud_mbox_rows(raw)[0]
                self.assertEqual((cloud["subject"], cloud["body"].strip()), (text, text))
                pst = normalize_readpst_tree(Path(tmp), base={"source_path": "m.pst"})[0][0].details
                self.assertEqual((pst["subject"], pst["body_preview"], pst["attachments"][0]["filename"]), (text, text, "똠.zip"))
                indexed = extract_text(path, "mbox")
                self.assertEqual(indexed.count(text), 2)
                viewer = read_email_messages_with_diagnostics(path, ".mbox")[0][0]
                summary = summarize_email_message(viewer, 1, source_path=path)
                self.assertEqual((summary["subject"], summary["body_preview"].strip()), (text, text))

    def test_reading_a_korean_label_keeps_the_stored_header(self) -> None:
        raw = b"Subject: =?euc-kr?B?jGM=?=\n\nx\n"
        message = email.message_from_bytes(raw, policy=MAIL_POLICY)
        self.assertEqual(str(message["Subject"]), "똠")
        self.assertEqual(message.as_bytes(), raw)

    def test_body_of_nested_multiparts_and_their_attachments(self) -> None:
        """RFC 2046 5.1 nesting, preamble and epilogue; RFC 2231 3 / 4 filename continuation in UTF-8 (계약.txt)."""
        message = parse(NESTED)
        self.assertEqual(message_body_summary(message)[0], "한글 web part")
        logo, memo = attachment_summaries(message, raw=NESTED)
        self.assertEqual((logo["index"], logo["filename"], logo["inline"], logo["content_id"]), (1, "logo.png", True, "<logo@example.com>"))
        self.assertEqual((logo["size"], logo["sha256"]), (4, hashlib.sha256(b"\x89PNG").hexdigest()))
        self.assertEqual((memo["index"], memo["filename"], memo["inline"]), (2, "계약.txt", False))
        self.assertEqual(memo["bounded_preview_hex"], b"attached text".hex())

    def test_cloud_body_is_the_message_text_not_an_attached_text_file(self) -> None:
        raw = (
            b"MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=M\n\n"
            b"--M\nContent-Type: text/plain\nContent-Disposition: ATTACHMENT; filename=a.txt\n\nattached text\n"
            b"--M\nContent-Type: multipart/alternative; boundary=A\n\n--A\nContent-Type: text/plain; charset=euc-kr\nContent-Transfer-Encoding: base64\n\nx9Gx2w==\n--A--\n--M--\n"
        )
        self.assertEqual(extract_email_text_body(parse(raw)).strip(), "한글")

    def test_explicit_text_attachments_do_not_supply_the_senders_body_or_links(self) -> None:
        for header in (b"Content-Type: text/plain; name=a.txt\nContent-Disposition: attachment",
                       b"Content-Type: text/html\nContent-Disposition: attachment; filename=b.html"):
            with self.subTest(header=header), tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "a.eml"
                raw = (b"Content-Type: multipart/mixed; boundary=M\n\n--M\n" + header +
                       b"\n\nhttps://drive.google.com/file/d/demo\n--M\nContent-Type: text/html\n\n<p>outer</p>\n--M--\n")
                path.write_bytes(raw)
                source = read_email_messages_with_diagnostics(path, ".eml")[0][0]
                preview = summarize_email_message(source, 1, source_path=path)
                self.assertEqual((preview["attachment_count"], preview["share_links"]), (1, []))
                self.assertEqual(message_body_summary(source.message)[0], "outer")
                self.assertEqual(extract_email_text_body(source.message).strip(), "outer")
                records, _ = normalize_readpst_tree(path.parent, base={"source_path": "x.pst"})
                self.assertEqual(records[0].details["body_preview"], "outer")

    def test_every_text_leaf_is_body_or_attachment_across_mime_shapes(self) -> None:
        smil = b"Content-Type: application/smil; name=0.smil\nContent-ID: <0.smil>\n\n<smil/>"
        image = b"Content-Type: image/png\nContent-ID: <logo>\n\nimage"
        html = b"Content-Type: text/html\nContent-ID: <body@x>\n\n<p>meeting</p>"
        plain = b"Content-Type: text/plain\n\nhello"
        named = b'Content-Type: text/plain\nContent-Disposition: inline; filename="body.txt"\n\nhello'
        attached = b"Content-Type: text/plain\nContent-Disposition: attachment\n\nprivate"
        for kind, children, expected in (
            (b'related; type="application/smil"; start="<0.smil>"', [smil, plain, image], "hello"),
            (b"related", [image, html], "meeting"),
            (b"related", [smil, named, plain], "hello hello"),
            (b"related", [b"Content-Type: text/html\n\n<p> </p>", named], "hello"),
            (b'related; start="body@x"', [plain, html, attached], "meeting"),
            (b"related", [plain, html, b"Content-Type: text/css\n\np{}"], "hello"),
            (b"mixed", [named, attached], "hello"),
            (b"mixed", [html.replace(b"text/html", b"text/html; name=mail.html"), image], "meeting"),
        ):
            with self.subTest(kind=kind, children=children):
                raw = b"Content-Type: multipart/" + kind + b"; boundary=B\n\n--B\n" + b"\n--B\n".join(children) + b"\n--B--\n"
                message = parse(raw)
                bodies, files = set(message_body_parts(message)), set(attachment_parts(message))
                text = {part for part in own_message_parts(message) if part.get_content_maintype() == "text"}
                self.assertFalse(text - bodies - files)
                if named in children:
                    self.assertTrue(bodies & files)
                self.assertEqual(message_body_summary(message)[0], expected)
                self.assertEqual(" ".join(extract_email_text_body(message).split()), expected)
                self.assertEqual(mbox_message(message, folder="", deleted="")["body_preview"], expected)

    def test_an_html_copy_of_the_plain_text_is_not_a_second_body(self) -> None:
        plain = "Please pay here <https://a.example/>\n"
        for html, expected in (
            ("<p>Please <b>pay</b> <a href='https://a.example/'>here</a></p>", "Please pay here <https://a.example/>"),
            ("<p>Please pay there</p>", "Please pay here <https://a.example/> Please pay there"),
        ):
            with self.subTest(html=html):
                parts = f"--B\nContent-Type: text/plain\n\n{plain}\n--B\nContent-Type: text/html\n\n{html}\n--B--\n"
                row = mbox_message(parse(b"Content-Type: multipart/alternative; boundary=B\n\n" + parts.encode()), folder="", deleted="")
                self.assertEqual(row["body_preview"], expected)
                if expected == plain.strip():
                    self.assertEqual(row["body_sha256"], hashlib.sha256(plain.encode()).hexdigest())

    def test_cloud_mail_with_an_explicit_text_attachment_only_has_no_body(self) -> None:
        raw = b"Content-Type: text/plain\nContent-Disposition: attachment; filename=a.txt\n\nattached"
        row = mbox_message_row(raw)
        self.assertEqual((row["attachmentCount"], row["body"]), (1, ""))

    def test_named_html_renditions_keep_the_body_and_its_link(self) -> None:
        html = (b"Content-Type: text/html; name=body.html\r\nContent-ID: <main>\r\nContent-Disposition: inline\r\n\r\n"
                b"<p>meeting https://drive.google.com/file/d/demo</p>")
        other = b"Content-Type: text/plain; name=file.txt\r\nContent-Disposition: attachment\r\n\r\nprivate"
        empty = b"Content-Type: text/plain\r\n\r\n"
        for kind, first in ((b"alternative", other), (b"related", html), (b'related; start="<main>"', other),
                            (b"alternative", empty), (b'related; start="<main>"', empty)):
            with self.subTest(kind=kind, first=first), tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "mail.eml"
                second = other if first == html else html
                path.write_bytes(b"Content-Type: multipart/" + kind + b"; boundary=M\r\n\r\n--M\r\n" + first
                                 + b"\r\n--M\r\n" + second + b"\r\n--M--\r\n")
                source = read_email_messages_with_diagnostics(path, ".eml")[0][0]
                preview = summarize_email_message(source, 1, source_path=path)
                self.assertEqual((preview["attachment_count"], len(preview["share_links"])), (1 if first == empty else 2, 1))
                rows, _ = normalize_readpst_tree(path.parent, base={"source_path": "a.pst"})
                for body in (message_body_summary(source.message)[0], extract_email_text_body(source.message),
                             external_email_body_preview(source.message), rows[0].details["body_preview"]):
                    self.assertIn("meeting", body)
                    self.assertNotIn("private", body)

    def test_related_text_resource_does_not_supply_a_senders_link(self) -> None:
        main = b"Content-Type: text/html; name=body.html\nContent-ID: <main>\n\n<p>meeting</p>"
        resource = b"Content-Type: text/plain\nContent-ID: <extra>\n\nhttps://drive.google.com/file/d/demo"
        for start, parts in ((b"", (main, resource)), (b'; start="<main>"', (resource, main)), (b'; start="<missing>"', (main, resource))):
            with self.subTest(start=start), tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "mail.eml"
                raw = b"Content-Type: multipart/related; boundary=M" + start + b"\n\n--M\n" + b"\n--M\n".join(parts) + b"\n--M--\n"
                path.write_bytes(raw)
                source = read_email_messages_with_diagnostics(path, ".eml")[0][0]
                preview = summarize_email_message(source, 1, source_path=path)
                self.assertEqual(preview["share_links"], [])
                self.assertEqual(message_body_summary(source.message)[0], "meeting")
                self.assertEqual(extract_email_text_body(source.message).strip(), "meeting")
                self.assertEqual(external_email_body_preview(source.message), "<p>meeting</p>")
                self.assertIn("drive.google.com", extract_text(path, "eml"))

    def test_cloud_body_of_an_html_mail(self) -> None:
        """RFC 2046 5.1.4: a sender may offer HTML alone, or beside an empty plain part."""
        head = b"MIME-Version: 1.0\nContent-Type: multipart/alternative; boundary=X\n\n"
        html = b"--X\nContent-Type: text/html\n\n<p>hello <b>there</b></p>\n--X--\n"
        for raw in (head + html, head + b"--X\nContent-Type: text/plain\n\n \n" + html, b"Content-Type: text/html\n\n<p>hello <b>there</b></p>\n"):
            with self.subTest(raw=raw):
                self.assertEqual(extract_email_text_body(parse(raw)).split(), ["hello", "there"])

    def test_cloud_body_is_not_taken_from_an_enclosed_message(self) -> None:
        """RFC 2046 5.2.1: an enclosed message is a message of its own."""
        head = b"MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=X\n\n"
        enclosed = b"--X\nContent-Type: message/rfc822\n\nSubject: in\n\ninner text\n--X--\n"
        self.assertEqual(extract_email_text_body(parse(head + b"--X\nContent-Type: text/html\n\n<p>outer</p>\n" + enclosed)).strip(), "outer")
        self.assertEqual(extract_email_text_body(parse(head + enclosed)), "")

    def test_cloud_mail_that_is_one_file_has_no_text_body(self) -> None:
        raw = b"Content-Type: application/pdf\nContent-Transfer-Encoding: base64\n\nJVBERi0=\n"
        self.assertEqual(extract_email_text_body(parse(raw)), "")

    def test_cloud_body_with_an_unknown_charset_is_read_as_utf8(self) -> None:
        for head in (b"", b"MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=M\n\n--M\n"):
            raw = head + b"Content-Type: text/plain; charset=x-no-such-charset\nContent-Transfer-Encoding: base64\n\n7ZWc6riA\n"
            with self.subTest(multipart=bool(head)):
                self.assertEqual(extract_email_text_body(parse(raw)).strip(), "한글")

    def test_an_unknown_charset_is_named_beside_the_text(self) -> None:
        """No decoder exists for these labels: ASCII and UTF-8 stay readable, other bytes become U+FFFD."""
        for label, reported in (("x-no-such-charset", "x-no-such-charset"), ("idna", "idna"), ("hex", "hex"), ('""', "(empty)")):
            raw = f"From a\nSubject: x\nContent-Type: text/plain; charset={label}\nContent-Transfer-Encoding: 8bit\n\nref 123 ".encode() + b"\xb0\xe8\n"
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "a.mbox"
                path.write_bytes(raw)
                viewer = read_email_messages_with_diagnostics(path, ".mbox")[0][0]
                rows = (
                    next(iter(sources.collect_mbox(path))).details,
                    normalize_readpst_tree(Path(tmp), base={"source_path": "m.pst"})[0][0].details,
                    summarize_email_message(viewer, 1, source_path=path),
                    normalize_cloud_mail(cloud_mbox_rows(raw)[0], source_path="a.mbox"),
                )
                for row in rows:
                    self.assertEqual(row["body_unknown_charsets"], [reported])
                    self.assertEqual(row["body_preview"].strip(), "ref 123 \ufffd\ufffd")
                    self.assertTrue(row.get("body_sha256", "viewer"))
        known = parse(b"Content-Type: text/plain; charset=utf-16\n\nab\n")
        self.assertEqual(unknown_body_charsets(known), {})


class AttachmentTests(unittest.TestCase):
    def test_forward_as_the_entire_message_belongs_to_one_attachment(self) -> None:
        inner = b"Subject: inner\r\n\r\nhttps://drive.google.com/file/d/demo"
        for kind in ("rfc822", "global"):
            with self.subTest(kind=kind):
                raw = f"Subject: outer\r\nContent-Type: message/{kind}\r\n\r\n".encode() + inner
                message = parse(raw)
                self.assertEqual(message_body_summary(message), ("", "", False))
                attachment, = attachment_summaries(message, raw=raw)
                self.assertEqual(attachment["sha256"], hashlib.sha256(inner).hexdigest())
                self.assertEqual(attachment["enclosed_message"]["subject"], "inner")
                self.assertEqual(attachment["source_byte_offset"], raw.index(inner))

    def test_a_named_part_is_an_attachment_whatever_its_disposition(self) -> None:
        """RFC 2183 2: Content-Disposition is optional; 2.3: the file name serves a part "detached and stored in a
        separate file", inline or not. RFC 2045 5.1 ``name`` is the older place for it."""
        raw = (
            b"MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=x\n\n--x\nContent-Type: text/plain\n\nhi\n"
            b"--x\nContent-Type: application/pdf; name=a.pdf\n\n%PDF\n"
            b"--x\nContent-Type: application/pdf\nContent-Disposition: inline; filename=b.pdf\n\n%PDF-2\n"
            b"--x\nContent-Type: image/png; name=image001.png\nContent-ID: <image001.png@01DA>\nContent-Transfer-Encoding: base64\n\niVBORw==\n--x--\n"
        )
        entries = attachment_summaries(parse(raw), raw=raw)
        self.assertEqual([(entry["index"], entry["filename"], entry["inline"]) for entry in entries], [(1, "a.pdf", False), (2, "b.pdf", False), (3, "image001.png", True)])
        self.assertEqual([entry["sha256"] for entry in entries], [hashlib.sha256(data).hexdigest() for data in (b"%PDF", b"%PDF-2", b"\x89PNG")])
        self.assertEqual(message_body_summary(parse(raw))[0], "hi")

    def test_an_unnamed_file_part_is_listed_and_the_body_is_not(self) -> None:
        """RFC 2183 2 (no Content-Disposition) and RFC 2046 5.1.4 (alternatives are forms of the same body)."""
        raw = (
            b"MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=x\n\n"
            b"--x\nContent-Type: multipart/alternative; boundary=y\n\n--y\nContent-Type: text/plain\n\nhi\n--y\nContent-Type: text/html\n\n<p>hi</p>\n"
            b"--y\nContent-Type: application/x-amp\n\namp\n--y--\n"
            b"--x\nContent-Type: application/pdf\n\n%PDF\n"
            b"--x\nContent-Type: text/plain\n\nfooter\n"
            b"--x\nContent-Type: image/png\nContent-ID: <a@b>\nContent-Disposition: inline\nContent-Transfer-Encoding: base64\n\niVBORw==\n--x--\n"
        )
        entries = attachment_summaries(parse(raw), raw=raw)
        self.assertEqual([(entry["filename"], entry["content_type"], entry["inline"]) for entry in entries], [("", "application/pdf", False), ("", "image/png", True)])
        self.assertEqual(entries[0]["sha256"], hashlib.sha256(b"%PDF").hexdigest())
        self.assertEqual(cloud_mbox_rows(b"From a\n" + raw)[0]["attachmentCount"], 2)

    def test_a_mail_that_is_one_file_lists_that_file(self) -> None:
        for head, expected in (
            (b"Content-Type: application/pdf\n", 1),
            (b"Content-Type: text/plain; name=body.txt\n", 0),
            (b"Content-Type: multipart/mixed\n", 0),
        ):
            with self.subTest(head=head):
                raw = b"MIME-Version: 1.0\n" + head + b"\n%PDF\n"
                self.assertEqual(len(attachment_summaries(parse(raw), raw=raw)), expected)


class DamagedMimeTests(unittest.TestCase):
    def test_cut_message_keeps_its_last_attachment(self) -> None:
        """A download cut inside a base64 attachment: no closing boundary, last quantum incomplete (RFC 4648 4)."""
        payload = bytes(range(60))
        raw = (
            b"MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=M\n\n--M\nContent-Type: text/plain\n\nkept body\n"
            b"--M\nContent-Type: application/zip\nContent-Disposition: attachment; filename=a.zip\nContent-Transfer-Encoding: base64\n\n" + base64.b64encode(payload)[:-1]
        )
        message = parse(raw)
        self.assertEqual(message_body_summary(message)[0], "kept body")
        entry = attachment_summaries(message, raw=raw)[0]
        self.assertEqual(entry["filename"], "a.zip")
        self.assertEqual(entry["bounded_preview_hex"][:118], payload[:59].hex())

    def test_enclosed_message_of_a_cut_mail_is_hashed_as_stored(self) -> None:
        """RFC 2046 5.2.1, cut in the middle of a line: the enclosure runs to the end of the data, at its source offset."""
        inner = b"Subject: inner\r\nDate: Tue, 05 Mar 2024 10:00:00 +0900\r\n\r\ninner bo"
        raw = (
            b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"M\"\r\n\r\n--M\r\nContent-Type: text/plain\r\n\r\nouter body\r\n"
            b"--M \t\r\nContent-Type: message/rfc822\r\n\r\n" + inner
        )
        entry = attachment_summaries(parse(raw), raw=raw, raw_offset=1000)[0]
        self.assertEqual((entry["sha256"], entry["size"]), (hashlib.sha256(inner).hexdigest(), len(inner)))
        self.assertEqual((entry["hash_basis"], entry["source_byte_offset"]), ("enclosed-message-source-bytes", 1000 + raw.index(inner)))
        self.assertEqual((entry["enclosed_message"]["subject"], entry["enclosed_message"]["body_preview"]), ("inner", "inner bo"))
        self.assertEqual(message_body_summary(parse(raw))[0], "outer body")

    def test_messages_enclosed_in_each_other_keep_their_own_attachment(self) -> None:
        innermost = b"Subject: C\n\nbody C\n"
        middle = b"Subject: B\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=B\n\n--B\nContent-Type: text/plain\n\nbody B\n--B\nContent-Type: message/rfc822\n\n" + innermost + b"\n--B--\n"
        raw = b"Subject: A\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=A\n\n--A\nContent-Type: message/rfc822\n\n" + middle + b"\n--A--\n"
        entries = attachment_summaries(parse(raw), raw=raw)
        self.assertEqual([entry["enclosed_message"]["subject"] for entry in entries], ["B"])
        nested = entries[0]["enclosed_message"]["attachments"]
        self.assertEqual([entry["enclosed_message"]["subject"] for entry in nested], ["C"])
        self.assertEqual((nested[0]["sha256"], nested[0]["source_byte_offset"]), (hashlib.sha256(innermost).hexdigest(), raw.index(innermost)))


class DateTests(unittest.TestCase):
    def test_mail_dates_become_utc(self) -> None:
        """RFC 5322 3.3 offsets and 4.3 obsolete zone names (EST = -0500); the day may change."""
        for value, expected in (
            ("Tue, 05 Mar 2024 08:59:59 +0900", "2024-03-04T23:59:59+00:00"),
            ("Tue, 5 Mar 2024 20:00:00 -0530", "2024-03-06T01:30:00+00:00"),
            ("Tue, 05 Mar 2024 10:00:00 EST", "2024-03-05T15:00:00+00:00"),
            ("Tue, 05 Mar 24 10:00:00 +0000 (UTC)", "2024-03-05T10:00:00+00:00"),
            ("Tue, 35 Mar 2024 10:00:00 +0000", ""),
            ("2024-05-01 01:30 +09:00", "2024-04-30T16:30:00+00:00"),
            ("2024-05-01T01:30:00Z", "2024-05-01T01:30:00+00:00"),
            ("2024-05-01 1:30 PM +0900", "2024-05-01T04:30:00+00:00"),
            ("1 May 2024 01:30 +09:00(KST)", "2024-04-30T16:30:00+00:00"),
            ("Wed, 1 May 2024 01:30 +09:00", "2024-04-30T16:30:00+00:00"),
            ("1 May 2024 01:30 -03:30 (local)", "2024-05-01T05:00:00+00:00"),
            ("not a date", ""),
        ):
            with self.subTest(value=value):
                self.assertEqual(email_date_to_utc(value), expected)

    def test_invalid_offset_minutes_do_not_roll_into_the_next_hour(self) -> None:
        for date in ("1 May 2024 01:30 +0960", "1 May 2024 01:30 -03:70", "2024-05-01 01:30 +0960"):
            with self.subTest(date=date):
                raw = f"Date: {date}\n\nbody".encode()
                row = mbox_message_row(raw)
                self.assertEqual(row["date"], date)
                self.assertEqual(email_date_to_utc(row["date"]), "")
                cloud = normalize_cloud_mail(row, source_path="a.mbox")
                self.assertEqual((cloud["timestamp"], cloud["timestamp_status"]), (date, "unparsed"))

    def test_minus_zero_offset_is_utc_and_an_unknown_zone_is_not(self) -> None:
        """RFC 5322 3.3: "-0000" also indicates Universal Time. A zone that is missing or not known (4.3) leaves
        the wall clock without an offset; the header class prints both as "-0000"."""
        for zone, suffix in (("-0000", "Z"), ("-0000 (UTC)", "Z"), ("+0000", "Z"), ("", ""), ("KST", "")):
            raw = f"From a\nSubject: x\nDate: Mon, 04 Mar 2024 01:02:03 {zone}\n\nb\n".encode()
            with self.subTest(zone=zone), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "a.mbox"
                path.write_bytes(raw)
                row = next(iter(sources.collect_mbox(path))).details
                self.assertEqual(row["email_thread_profile"]["date_utc"], "2024-03-04T01:02:03" + suffix.replace("Z", "+00:00"))
                if not suffix:
                    stored = f"Mon, 04 Mar 2024 01:02:03 {zone}".strip()
                    self.assertEqual((row["date"], row["email_thread_profile"]["date_raw"]), (stored, stored))
                    self.assertEqual(cloud_mbox_rows(raw)[0]["date"], stored)
                self.assertEqual(normalize_readpst_tree(Path(tmp), base={"source_path": "m.pst"})[0][0].details["date"], "2024-03-04T01:02:03" + suffix)
                item = write_item(Path(tmp) / "Message00001", {"InternetHeaders.txt": raw.split(b"\n", 1)[1]})
                self.assertEqual(pffexport_message(item, folder="", deleted="")["date"], "2024-03-04T01:02:03" + suffix)


class MailboxTests(unittest.TestCase):
    def test_message_limit_keeps_offsets_of_the_first_messages(self) -> None:
        """RFC 4155: a message starts after its ``From `` line; the offset is the byte position in the file."""
        data = "From a\nSubject: 한글\n\nx\n>From y\n\nFrom b\nSubject: two\n\ny\n\nFrom c\nSubject: three\n\nz\n".encode()
        messages = list(MboxReader(io.BytesIO(data), message_limit=10))
        self.assertEqual([message.offset for message in messages], [data.index(line) + 7 for line in (b"From a", b"From b", b"From c")])
        self.assertIn(b"\n>From y\n", messages[0].raw)
        cut = MboxReader(io.BytesIO(data), message_limit=2)
        self.assertEqual((list(cut), cut.read, cut.total), (messages[:2], 2, 3))

    def test_every_message_of_a_large_mailbox_is_searchable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a.mbox"
            path.write_text("\n".join(f"From a\nSubject: mail-{index}\n\nx\n" for index in range(1, 61)), encoding="utf-8")
            result = extract_document_text(path, "mbox")
            self.assertEqual((result.status, result.text.count("Subject: mail-"), result.reason), ("ok", 60, ""))
            self.assertTrue(run_docs_search(Path(tmp), ["mail-60"])["candidates"][0]["matched"])
            self.assertIn("mail-60", build_source_read_preview(path, max_chars=20_000, hex_bytes=16)["text"])
            self.assertEqual(len(build_source_search(path, ["mail-60"])["matches"]), 1)

    def test_text_of_a_mail_that_is_one_file_is_searchable(self) -> None:
        """RFC 2045 5: a message without a multipart body can be one file."""
        body = base64.b64encode("계약 조항".encode())
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a.eml"
            path.write_bytes(
                b"Subject: x\nMIME-Version: 1.0\nContent-Type: application/octet-stream; name=a.txt\nContent-Transfer-Encoding: base64\n\n" + body
            )
            result = extract_document_text(path, "eml")
        self.assertIn("계약 조항", result.text)
        self.assertEqual([(entry["name"], entry["status"]) for entry in result.attachments], [("a.txt", "ok")])

    def test_takeout_mailbox_rows(self) -> None:
        data = (
            b"From 1@xxx Mon Mar 04 01:02:03 +0000 2024\r\nSubject: =?EUC-KR?Q?=C7=D1=B1=DB?=\r\nMessage-ID: <1@example.com>\r\n"
            b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=M\r\n\r\n--M\r\nContent-Type: text/plain\r\n\r\none\r\n"
            b"--M\r\nContent-Type: application/pdf; name=a.pdf\r\n\r\n%PDF\r\n--M--\r\n\r\n"
            b"From 2@xxx Tue Mar 05 01:02:03 +0000 2024\r\nSubject: Re: two\r\nIn-Reply-To: <1@example.com>\r\nReferences: <0@example.com>\r\n <1@example.com>\r\n\r\ntwo\r\n"
        )
        first, second = cloud_mbox_rows(data)
        self.assertEqual((first["subject"], first["body"].strip(), first["attachmentCount"]), ("한글", "one", 1))
        self.assertEqual((second["body"].strip(), second["attachmentCount"]), ("two", 0))
        self.assertEqual(second["gmailThreadProfile"]["thread_root_id"], "<0@example.com>")
        self.assertEqual(second["gmailThreadProfile"]["references"], ["<0@example.com>", "<1@example.com>"])

    def test_blank_lines_after_the_separator_do_not_hide_the_headers(self) -> None:
        for blank in (b"\n", b"\r\n", b" \n\n"):
            with self.subTest(blank=blank), tempfile.TemporaryDirectory() as tmp:
                data = b"From a\n" + blank + b"Subject: A\nMessage-ID: <m1@x>\n\nfirst\n\nFrom b\nSubject: B\n\nsecond\n"
                messages = list(MboxReader(io.BytesIO(data), message_limit=10))
                self.assertEqual([m.offset for m in messages], [data.index(b"Subject: A"), data.index(b"Subject: B")])
                self.assertEqual([mbox_message_row(m.raw)["subject"] for m in messages], ["A", "B"])
                path = Path(tmp) / "a.mbox"
                path.write_bytes(data)
                shown, _ = parse_mbox_messages_with_diagnostics(path)
                self.assertEqual([(m.raw, m.raw_offset) for m in shown], [(m.raw, m.offset) for m in messages])


class EmlxTests(unittest.TestCase):
    MESSAGE = b"Subject: x\n\nbody\n"

    def test_cut_file_reports_the_missing_bytes(self) -> None:
        """Apple Mail .emlx: decimal byte count, message, property list. The count is larger than what is left."""
        message, container = split_emlx(b"5000      \n" + self.MESSAGE)
        self.assertEqual(message, self.MESSAGE)
        self.assertEqual((container["declared_message_length"], container["message_length"], container["message_offset"]), (5000, len(self.MESSAGE), 11))
        self.assertFalse(container["declared_length_within_file"])
        self.assertEqual(container["trailer_length"], 0)

    def test_file_without_a_length_line_is_a_plain_message(self) -> None:
        message, container = split_emlx(self.MESSAGE)
        self.assertEqual(message, self.MESSAGE)
        self.assertEqual((container["length_prefix_present"], container["message_offset"]), (False, 0))

    def test_trailer_values_and_damaged_trailer(self) -> None:
        trailer = plistlib.dumps({"flags": 8590195713, "remote-id": b"\x00\xff", "seen": True, "dates": [datetime(2024, 3, 5, 1, 2, 3)]})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "1.emlx"
            path.write_bytes(b"%d\n" % len(self.MESSAGE) + self.MESSAGE + trailer)
            details = next(iter(collect_emlx(path))).details
        self.assertEqual(details["body_preview"], "body")
        self.assertEqual(
            details["emlx_container"]["trailer_metadata"],
            {"flags": 8590195713, "remote-id": {"bytes_hex": "00ff", "length": 2}, "seen": True, "dates": ["2024-03-05T01:02:03+00:00"]},
        )
        _message, container = split_emlx(b"%d\n" % len(self.MESSAGE) + self.MESSAGE + trailer[:-30])
        self.assertEqual(container["trailer_format"], "unparsed")
        self.assertEqual(container["trailer_sha256"], hashlib.sha256(trailer[:-30]).hexdigest())


if __name__ == "__main__":
    unittest.main()
