"""Mails and documents inside ZIP files: rows, search text, timeline events and the disclosure of what stays unread."""

from __future__ import annotations

import io
import json
import sqlite3
import tempfile
import unittest
import zipfile
from collections import Counter
from email.message import EmailMessage
from pathlib import Path

from rapidtriage.artifacts.cloud.provider import CloudExportProvider
from rapidtriage.artifacts.email import EmailArtifactsProvider
from rapidtriage.artifacts.email_clients import EmailClientsProvider
from rapidtriage.cli import main
from rapidtriage.core.case_db.run_search_rows import IMPORT_REVISION, import_revision
from rapidtriage.core.docs import extract_document_text, run_docs_search
from rapidtriage.core.timeline.artifact_events import extract_artifact_events
from rapidtriage.core.timeline.stats import TimelineStats

DATE = "Mon, 05 Jan 2026 09:30:00 +0900"


def docx_bytes(text: str) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(
            "word/document.xml",
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r>'
            f"<w:t>{text}</w:t></w:r></w:p></w:body></w:document>",
        )
    return buffer.getvalue()


def mail(subject: str, body: str = "본문입니다", **attachments: bytes) -> bytes:
    message = EmailMessage()
    message["From"] = "kim@example.test"
    message["To"] = "lee@example.test"
    message["Subject"] = subject
    message["Date"] = DATE
    message["Message-ID"] = f"<{abs(hash(subject))}@example.test>"
    message.set_content(body)
    for name, data in attachments.items():
        message.add_attachment(data, maintype="application", subtype="octet-stream", filename=name.replace("__", "."))
    return message.as_bytes()


def write_zip(path: Path, members: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return path


def encrypt_flag(path: Path) -> None:
    """Set the "encrypted" bit of every member in both ZIP headers (the data itself stays as it is)."""
    data = bytearray(path.read_bytes())
    for signature, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        start = data.find(signature)
        while start >= 0:
            data[start + offset] |= 1
            start = data.find(signature, start + 4)
    path.write_bytes(data)


class MailInZipTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve() / "evidence"
        self.root.mkdir()

    def rows(self, artifact_type: str | None = None) -> list:
        rows = list(EmailArtifactsProvider().collect(self.root))
        return [row for row in rows if artifact_type in (None, row.artifact_type)]

    def test_every_mail_of_a_zip_becomes_a_row_with_its_member_path_and_hash(self) -> None:
        archive = write_zip(
            self.root / "보관_받은메일함.zip",
            {"첫 메일.eml": mail("첫째"), "하위/둘.eml": mail("둘째"), "README.html": b"<p>x</p>"},
        )
        rows = self.rows()
        self.assertEqual([row.artifact_type for row in rows], ["email-message"] * 2)
        self.assertEqual([row.details["subject"] for row in rows], ["첫째", "둘째"])
        self.assertEqual(rows[0].path, f"{archive}::첫 메일.eml")
        self.assertEqual(rows[1].details["archive_entry_name"], "하위/둘.eml")
        self.assertEqual(len(rows[0].details["archive_sha256"]), 64)
        self.assertNotEqual(rows[0].details["source_hashes"], rows[1].details["source_hashes"])

    def test_mbox_and_emlx_members_are_read(self) -> None:
        first, second = mail("가"), mail("나")
        write_zip(
            self.root / "a.zip",
            {
                "box.mbox": b"From a Mon Jan  5 09:30:00 2026\n" + first + b"\nFrom b Mon Jan  5 09:30:00 2026\n" + second,
                "1.emlx": f"{len(first)}\n".encode() + first,
            },
        )
        self.assertEqual(sorted(row.details["subject"] for row in self.rows("email-message")), ["가", "가", "나"])
        self.assertEqual(self.rows("email-mailbox")[0].details["message_count"], 2)

    def test_what_a_zip_keeps_unread_is_said(self) -> None:
        (self.root / "broken.zip").write_bytes(b"PK\x03\x04 not a zip")
        encrypt_flag(write_zip(self.root / "locked.zip", {"a.eml": mail("잠김"), "b.eml": mail("잠김2")}))
        write_zip(self.root / "outlook.zip", {"backup.pst": b"!BDN", "inner.zip": b"PK"})
        reasons = {row.details["reason_ko"] for row in self.rows("collection-error")}
        self.assertEqual(len(reasons), 3)
        for expected in ("ZIP으로 열지 못해", "메일 2개가 암호로", "압축 파일 1개는 열지 않아"):
            self.assertTrue(any(expected in reason for reason in reasons), expected)
        (mailbox,) = self.rows("email-container-inventory")
        self.assertEqual((mailbox.details["status"], mailbox.details["archive_entry_name"]), ("blocked", "backup.pst"))

    def test_a_damaged_member_does_not_stop_the_others(self) -> None:
        path = write_zip(self.root / "a.zip", {"a.eml": mail("손상 " * 50), "b.eml": mail("정상")})
        data = bytearray(path.read_bytes())
        data[60:90] = b"\xff" * 30
        path.write_bytes(data)
        self.assertEqual([row.details["subject"] for row in self.rows("email-message")], ["정상"])
        self.assertEqual(len(self.rows("collection-error")), 1)

    def test_no_mail_has_two_rows_when_another_provider_reads_its_mailbox(self) -> None:
        """A ZIP inside a cloud export folder and a Thunderbird folder named like a file are read by their own providers."""
        export = self.root / "export"
        export.mkdir()
        (export / "archive_browser.html").write_text("<html></html>", encoding="utf-8")
        mbox = b"From x@example.test Mon Jan  5 00:00:00 2026\n"
        write_zip(export / "part.zip", {"Mail/all.mbox": mbox + mail("클라우드"), "single.eml": mail("낱개")})
        folder = self.root / "Users/kim/AppData/Roaming/Thunderbird/Profiles/a.default/Mail/Local Folders"
        folder.mkdir(parents=True)
        (folder / "2025.mbox").write_bytes(mbox + mail("썬더버드"))
        (self.root / "loose.mbox").write_bytes(mbox + mail("파일"))
        subjects = Counter(
            row.details["subject"]
            for provider in (EmailArtifactsProvider(), EmailClientsProvider(), CloudExportProvider())
            for row in provider.collect(self.root)
            if row.artifact_type in ("email-message", "cloud-mail")
        )
        self.assertEqual(subjects, {"클라우드": 1, "낱개": 1, "썬더버드": 1, "파일": 1})
        cloud = next(row for row in CloudExportProvider().collect(self.root) if row.artifact_type == "cloud-mail")
        self.assertEqual((cloud.details["timestamp"], cloud.details["raw"]["date"]), ("2026-01-05T00:30:00+00:00", DATE))

    def test_search_distinguishes_text_attachments_from_the_message_body(self) -> None:
        from rapidtriage.core.docs.mail_text import document_hit

        source = self.root / "mail.eml"
        for subtype, disposition, name, in_attachment in (
            ("plain", None, None, False), ("html", None, None, False),
            ("plain", "inline", None, False), ("html", "inline", None, False),
            ("plain", None, "message.txt", False),  # WHY: a name on the sole body is not evidence of another file.
            ("plain", "attachment", "note.txt", True), ("html", "attachment", "note.html", True),
        ):
            with self.subTest(subtype=subtype, disposition=disposition, name=name):
                message = EmailMessage()
                message["Subject"] = "Cover"
                text = "ATTACHONLY" if subtype == "plain" else "<p>ATTACHONLY</p>"
                if in_attachment:
                    message.set_content("body")
                    message.add_attachment(text, subtype=subtype, filename=name)
                else:
                    message.set_content(text, subtype=subtype)
                    if disposition:
                        message["Content-Disposition"] = disposition
                    if name:
                        message.set_param("name", name)
                source.write_bytes(message.as_bytes())
                candidate, = run_docs_search(self.root, ["ATTACHONLY"])["candidates"]
                body = extract_document_text(source, "eml").text
                self.assertEqual(body.count("ATTACHONLY"), 1)
                hit = document_hit(candidate, body, "ATTACHONLY")["metadata"]
                self.assertEqual(hit.get("matched_attachment"), name if in_attachment else None)
                self.assertNotIn("matched_attachment", document_hit(candidate, body, "Cover")["metadata"])

    def test_named_mime_text_in_an_archived_message_is_not_the_senders_text(self) -> None:
        from rapidtriage.api.app.email.preview import build_email_preview
        from rapidtriage.core.docs.mail_text import document_hit

        message = EmailMessage()
        message.set_content("Cover")
        for index in range(10):
            label = f"note{index}.txt"
            message.add_attachment(f"https://drive.google.com/file/d/needle{index}", filename=label)
            del message.get_payload()[-1]["Content-Disposition"]
            message.get_payload()[-1].set_param("name", label)
        source = self.root / "source.eml"
        source.write_bytes(message.as_bytes())
        preview = build_email_preview(source, ".eml")["email"]["messages"][0]
        self.assertEqual(preview["share_links"], [])
        self.assertEqual(preview["attachment_count"], 10)
        archive = write_zip(self.root / "mail.zip", {"copy.eml": source.read_bytes()})
        extracted = extract_document_text(Path(f"{archive}::copy.eml"), "eml")
        names = [item["name"] for item in extracted.attachments if item.get("has_text")]
        row = {"item_kind": "message", "attachments_indexed": names}
        for index in range(10):
            hit = document_hit(row, extracted.text, f"needle{index}")
            self.assertEqual(hit["metadata"]["matched_attachment"], f"note{index}.txt")
            self.assertEqual(extracted.text.count(f"needle{index}"), 1)

    def test_attachment_text_is_searchable_and_unread_attachments_are_counted(self) -> None:
        write_zip(
            self.root / "a.zip",
            {
                "m.eml": mail(
                    "견적",
                    계약__docx=docx_bytes("비밀유지 조항"),
                    사진__png=b"\x89PNG",
                    묶음__zip=b"PK",
                    자료__7z=b"7z",
                    깨짐__docx=b"PK broken",
                ),
                "별도.docx": docx_bytes("따로 있는 문서"),
            },
        )
        payload = run_docs_search(self.root, ["비밀유지", "따로"])
        self.assertEqual({Path(row["path"]).name.split("::")[-1] for row in payload["results"]}, {"m.eml", "별도.docx"})
        attachments = payload["summary"]["attachments"]
        self.assertEqual((attachments["count"], attachments["indexed_count"]), (5, 1))
        self.assertEqual(attachments["not_indexed_status_counts"], {"archive": 1, "error": 2, "image": 1})
        self.assertEqual(payload["summary"]["archives"]["document_count"], 2)

    def test_attachments_of_an_attached_mail_are_read(self) -> None:
        inner = mail("안쪽", 내역__docx=docx_bytes("안쪽 첨부 문구"))
        source = self.root / "outer.eml"
        source.write_bytes(mail("바깥", 전달__eml=inner))
        result = extract_document_text(source, "eml")
        self.assertIn("안쪽 첨부 문구", result.text)
        self.assertEqual([item["status"] for item in result.attachments], ["ok", "ok"])

    def test_documents_of_an_attached_zip_are_read_and_the_rest_is_counted(self) -> None:
        inner = write_zip(self.root.parent / "inner.zip", {"폴더/조건.docx": docx_bytes("압축 안 문구"), "a.png": b"\x89PNG", "app.log": b"x"})
        locked = write_zip(self.root.parent / "locked.zip", {"b.docx": docx_bytes("잠긴 문구")})
        encrypt_flag(locked)
        source = self.root / "m.eml"
        source.write_bytes(mail("압축", 자료__zip=inner.read_bytes(), 잠김__zip=locked.read_bytes()))
        result = extract_document_text(source, "eml")
        self.assertIn("압축 안 문구", result.text)
        self.assertEqual(
            {item["name"]: item["status"] for item in result.attachments},
            {
                "자료.zip": "ok",
                "자료.zip::폴더/조건.docx": "ok",
                "자료.zip::a.png": "image",
                "자료.zip::app.log": "document",
                "잠김.zip": "no-text",
                "잠김.zip::b.docx": "encrypted",
            },
        )

    def test_unlabelled_korean_headers_and_inline_images_are_read(self) -> None:
        raw = (
            "From: 김철수 <kim@example.test>\r\nSubject: 견적서 확인\r\nDate: " + DATE + "\r\nMIME-Version: 1.0\r\n"
            'Content-Type: multipart/related; boundary="b"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\n본문 한글\r\n'
            "--b\r\nContent-Type: image/png\r\nContent-ID: <logo>\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw==\r\n"
            '--b\r\nContent-Type: application/pdf; name="계약.pdf"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERg==\r\n--b--\r\n'
        ).encode("cp949")
        (self.root / "a.eml").write_bytes(raw)
        row = self.rows("email-message")[0]
        self.assertEqual(row.details["subject"], "견적서 확인")
        self.assertIn("김철수", row.details["from"])
        self.assertIn("본문 한글", row.details["body_preview"])
        self.assertEqual([item["filename"] for item in row.details["attachments"]], ["", "계약.pdf"])

    def test_mails_are_timeline_events_in_utc(self) -> None:
        (self.root / "a.eml").write_bytes(mail("시각"))
        rows = [
            {"artifact_type": row.artifact_type, "path": row.path, "provider": row.provider, "details": row.details}
            for row in self.rows()
        ]
        events = extract_artifact_events(
            {"command": "artifacts", "kind": "email", "artifacts": rows}, Path("email.json"), stats=TimelineStats()
        )
        self.assertEqual([event["timestamp"] for event in events], ["2026-01-05T00:30:00+00:00"])
        self.assertEqual(events[0]["event_type"], "artifact-email-message-sent")
        self.assertIn("시각", events[0]["summary"])

    def test_run_indexes_zip_members_in_the_case_database_and_report(self) -> None:
        archive = write_zip(self.root / "a.zip", {"하위/m.eml": mail("견적", 계약__docx=docx_bytes("비밀유지 조항"))})
        output = self.root.parent / "out"
        self.assertEqual(main(["run", str(self.root), "--mode", "fraud", "--output-dir", str(output)]), 0)
        with sqlite3.connect(output / "rapidtriage-case.db") as connection:
            stored = connection.execute(
                "SELECT f.path, d.body FROM indexed_document d JOIN file_record f ON f.id = d.file_record_id"
            ).fetchall()
            source_id = connection.execute("SELECT MAX(id) FROM evidence_source").fetchone()[0]
            self.assertEqual(import_revision(connection, source_id), IMPORT_REVISION)
        connection.close()
        self.assertEqual([path for path, _ in stored], [f"{archive}::하위/m.eml"])
        self.assertIn("비밀유지 조항", stored[0][1])
        report = (output / "rapidtriage-run-report.md").read_text(encoding="utf-8")
        self.assertIn("메일 첨부 1건 중 1건은 본문을 검색 색인에 넣었습니다.", report)
        self.assertIn("ZIP 파일 1개에서 문서와 메일 ", report)
        timeline = json.loads((output / "rapidtriage-timeline.json").read_text(encoding="utf-8"))
        self.assertIn("artifact-email-message-sent", {event["event_type"] for event in timeline["events"]})


if __name__ == "__main__":
    unittest.main()
