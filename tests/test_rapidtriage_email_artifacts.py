from __future__ import annotations

import json
import os
import tempfile
import unittest
from email.message import EmailMessage
from pathlib import Path

from rapidtriage.artifacts.email import (
    is_maildir_message,
)
from rapidtriage.artifacts.email.sources import collect_eml, collect_mail_container
from rapidtriage.cli import build_parser, main


class RapidTriageEmailArtifactsTests(unittest.TestCase):
    def test_parser_exposes_email_collector_kind(self) -> None:
        parser = build_parser()
        commands = parser._subparsers._group_actions[0].choices
        self.assertIn("email", commands["artifacts"].format_help())

    def test_email_collector_parses_eml_mbox_and_mailbox_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            write_email_fixture(root)
            output = root / "email-artifacts.json"

            exit_code = main(["artifacts", str(root), "--kind", "email", "--output", str(output)])

            self.assertEqual(exit_code, 0)
            payload = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(payload["kind"], "email")
            artifact_types = {artifact["artifact_type"] for artifact in payload["artifacts"]}
            self.assertEqual(artifact_types, {"email-message", "email-mailbox", "email-container-inventory"})
            containers = [artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "email-container-inventory"]
            self.assertEqual(sorted(Path(item["path"]).name for item in containers), ["archive.pst", "offline.ost"])
            messages = [artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "email-message"]
            mailboxes = [artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "email-mailbox"]
            self.assertGreaterEqual(len(messages), 4)
            self.assertGreaterEqual(len(mailboxes), 3)

            eml = next(artifact for artifact in messages if artifact["details"]["source_format"] == "eml")
            self.assertEqual(eml["details"]["subject"], "Password review")
            self.assertEqual(eml["details"]["attachment_count"], 1)
            self.assertIn("sensitive-email-content", eml["details"]["risk_flags"])
            eml_manifest = eml["details"]["email_expansion_citation_manifest"]
            self.assertEqual(eml_manifest["manifest_version"], "email-expansion-citation-manifest-v1")
            self.assertEqual(len(eml_manifest["manifest_sha256"]), 64)
            self.assertEqual(
                eml["details"]["email_expansion_citation_manifest_hash"],
                eml_manifest["manifest_sha256"],
            )
            eml_mailbox_manifest = eml["details"]["email_mailbox_parser_manifest"]
            self.assertEqual(eml_mailbox_manifest["manifest_version"], "email-mailbox-parser-manifest-v1")
            self.assertEqual(eml_mailbox_manifest["artifact_type"], "email-message")
            self.assertEqual(eml_mailbox_manifest["row_citation"]["source_viewer_locator"]["viewer"], "email-message-row")
            self.assertEqual(len(eml_mailbox_manifest["row_citation"]["row_hash"]), 64)
            self.assertEqual(
                eml["details"]["email_mailbox_parser_manifest_hash"],
                eml_mailbox_manifest["manifest_sha256"],
            )
            self.assertEqual(eml["details"]["email_thread_profile"]["normalized_subject"], "Password review")
            self.assertEqual(eml["details"]["email_thread_profile"]["participant_count"], 2)
            attachment = eml["details"]["attachments"][0]
            self.assertEqual(attachment["index"], 1)
            self.assertEqual(attachment["filename"], "invoice.pdf")
            self.assertEqual(len(attachment["sha256"]), 64)
            self.assertEqual(attachment["bounded_preview_hex"], b"invoice bytes".hex())
            self.assertFalse(attachment["bounded_preview_truncated"])
            self.assertIn("trusted parser", attachment["export_warning"])
            attachment_locator = attachment["source_viewer_locator"]
            self.assertEqual(attachment_locator["profile_version"], "email-attachment-source-viewer-locator-v1")
            self.assertEqual(attachment_locator["viewer"], "source-email-attachment")
            self.assertEqual(attachment_locator["message_index"], 1)
            self.assertEqual(attachment_locator["message_id"], "<fixture-message@example.test>")
            self.assertEqual(attachment_locator["attachment_index"], 1)
            self.assertEqual(attachment_locator["filename"], "invoice.pdf")
            self.assertEqual(attachment_locator["sha256"], attachment["sha256"])
            self.assertEqual(attachment_locator["bounded_preview_sha256"], attachment["bounded_preview_sha256"])
            self.assertIn("/api/runs/{run_id}/source-email-attachment", attachment_locator["endpoint"])
            attachment_locator_profile = eml["details"]["email_attachment_locator_profile"]
            self.assertEqual(attachment_locator_profile["attachment_count"], 1)
            self.assertEqual(attachment_locator_profile["locator_count"], 1)
            self.assertEqual(attachment_locator_profile["locators"][0]["locator_sha256"], attachment_locator["locator_sha256"])
            self.assertEqual(eml_manifest["message_citation_count"], 1)
            self.assertEqual(eml_manifest["attachment_citation_count"], 1)
            self.assertIn("row_hash", eml_manifest["message_citations"][0])
            self.assertEqual(
                eml_manifest["attachment_citations"][0]["source_viewer_locator"]["profile_version"],
                "email-attachment-source-viewer-locator-v1",
            )
            self.assertEqual(eml_manifest["attachment_citations"][0]["attachment_index"], 1)

            self.assertIn("emlx", {artifact["details"]["source_format"] for artifact in messages})

            maildir = next(artifact for artifact in messages if artifact["details"]["source_format"] == "maildir")
            self.assertEqual(maildir["details"]["subject"], "maildir fixture")

            pst = next(artifact for artifact in mailboxes if artifact["details"]["source_format"] == "pst")
            self.assertIn("alice@example.test", pst["details"]["email_candidates"])
            self.assertIn("mailbox-container-candidate", pst["details"]["risk_flags"])
            self.assertFalse(pst["details"]["validation_checks"]["native_mailbox_decoding_available"])
            # WHY: evidence of the CFReDS 2015 PC image: the 16 MB Outlook OST has 12 published messages, but its row said "message_count": 0.
            self.assertIsNone(pst["details"]["message_count"])
            for inventory in (row["details"] for row in payload["artifacts"] if row["artifact_type"] == "email-container-inventory"):
                self.assertNotEqual(inventory["status"], "normalized")
                self.assertEqual({inventory[f"{name}_count"] for name in ("message", "attachment", "calendar_event", "contact")}, {None})
            self.assertTrue(pst["details"]["validation_checks"]["bounded_candidate_inventory_present"])
            mapi_profile = pst["details"]["mapi_container_review_profile"]
            self.assertEqual(mapi_profile["profile_version"], "mapi-container-review-v1")
            self.assertEqual(mapi_profile["native_object_decode_status"], "not-implemented")
            self.assertGreaterEqual(mapi_profile["folder_path_candidate_count"], 1)
            self.assertGreaterEqual(mapi_profile["attachment_name_candidate_count"], 1)
            self.assertEqual(mapi_profile["deleted_item_recovery_status"], "not-performed")
            pst_manifest = pst["details"]["email_expansion_citation_manifest"]
            self.assertEqual(pst_manifest["manifest_version"], "email-expansion-citation-manifest-v1")
            self.assertEqual(len(pst_manifest["manifest_sha256"]), 64)
            self.assertGreaterEqual(pst_manifest["candidate_citation_count"], 3)
            self.assertEqual(pst_manifest["candidate_citations"][0]["source_viewer_locator"]["viewer"], "bounded-container-string")
            pst_mailbox_manifest = pst["details"]["email_mailbox_parser_manifest"]
            self.assertEqual(pst_mailbox_manifest["manifest_version"], "email-mailbox-parser-manifest-v1")
            self.assertEqual(pst_mailbox_manifest["artifact_type"], "email-mailbox")
            self.assertEqual(pst_mailbox_manifest["row_citation"]["source_viewer_locator"]["viewer"], "email-mailbox-inventory")
            self.assertEqual(
                pst["details"]["email_mailbox_parser_manifest_hash"],
                pst_mailbox_manifest["manifest_sha256"],
            )


def write_email_fixture(root: Path) -> None:
    message = EmailMessage()
    message["From"] = "alice@example.test"
    message["To"] = "bob@example.test"
    message["Subject"] = "Password review"
    message["Date"] = "Mon, 1 Apr 2024 00:00:00 +0000"
    message["Message-ID"] = "<fixture-message@example.test>"
    message.set_content("password email body")
    message.add_attachment(b"invoice bytes", maintype="application", subtype="pdf", filename="invoice.pdf")
    (root / "message.eml").write_bytes(message.as_bytes())

    (root / "mailbox.mbox").write_text(
        "From alice@example.test Mon Apr 01 00:00:00 2024\n"
        "From: alice@example.test\n"
        "To: bob@example.test\n"
        "Subject: mbox fixture\n"
        "\n"
        "secret mailbox keyword\n",
        encoding="utf-8",
    )

    emlx = EmailMessage()
    emlx["From"] = "apple@example.test"
    emlx["To"] = "bob@example.test"
    emlx["Subject"] = "emlx fixture"
    emlx.set_content("apple mail body")
    emlx_bytes = emlx.as_bytes()
    (root / "message.emlx").write_bytes(str(len(emlx_bytes)).encode("ascii") + b"\n" + emlx_bytes)

    maildir_message = EmailMessage()
    maildir_message["From"] = "maildir@example.test"
    maildir_message["To"] = "bob@example.test"
    maildir_message["Subject"] = "maildir fixture"
    maildir_message.set_content("maildir body")
    maildir_cur = root / "Maildir" / "cur"
    maildir_cur.mkdir(parents=True)
    # NTFS treats ':' in a filename as an alternate data stream separator, so
    # the maildir info suffix uses '_' on Windows to keep the message readable.
    maildir_info = ":2,S" if os.name != "nt" else "_2,S"
    (maildir_cur / f"1714093200.M1P1Q1.host{maildir_info}").write_bytes(maildir_message.as_bytes())

    for name in ("archive.pst", "offline.ost", "message.msg"):
        (root / name).write_bytes(
            b"Subject: Container Fixture\r\n"
            b"alice@example.test\x00bob@example.test\x00"
            + b"IPM.Note\x00invoice.pdf\x00Inbox\x00Deleted Items\x00"
            + "secret mailbox keyword".encode("utf-16le")
        )

    def test_an_unreadable_msg_says_how_many_strings_were_left_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "broken.msg"
            path.write_bytes(b"\x00".join(b"candidate text %04d" % number for number in range(321)))
            details = collect_mail_container(path).details
            path.write_bytes(b"one short text")
            whole = collect_mail_container(path).details
        self.assertEqual((details["string_candidates_found"], len(details["string_candidates"])), (321, 200))
        self.assertEqual((details["container_candidate_limit"], details["container_candidates_truncated"]), (200, True))
        self.assertIn("Only 200 of the 321 string candidates found are listed.", details["legal_limitations"])
        self.assertEqual((whole["string_candidates_found"], whole["container_candidates_truncated"]), (1, False))
        self.assertFalse(any("candidates found" in text for text in whole["legal_limitations"]))

    def test_a_message_says_that_its_signature_results_were_not_verified(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "signed.eml"
            path.write_bytes(b"From: a@example.test\r\nSubject: s\r\nAuthentication-Results: mx; dkim=pass\r\n\r\nbody\r\n")
            (row,) = collect_eml(path)
        self.assertIn("DKIM", row.details["legal_limitations"][0])
        self.assertIn("no signature was verified", row.details["legal_limitations"][0])


class MaildirDetectionTests(unittest.TestCase):
    """``cur``/``new`` 라는 폴더 이름만으로 메일이라고 보면 소스 트리가 통째로 걸린다.

    실제 사건 수집에서 ``.cargo/registry/.../libc-0.2.191/src/new/mod.rs`` 가 메일
    한 통으로 잡혔다. 제목·발신·수신·시각이 전부 빈 행이라 분석관에게는 "읽지 못한
    메일" 로 보인다.
    """

    def test_a_source_file_under_new_is_not_a_mail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "libc-0.2.191" / "src" / "new"
            source.mkdir(parents=True)
            mod = source / "mod.rs"
            mod.write_text("use crate::prelude::*;\n\npub fn new() -> i32 {\n    0\n}\n", encoding="utf-8")
            self.assertFalse(is_maildir_message(mod))

    def test_one_header_like_line_is_not_enough(self) -> None:
        """소스 주석의 ``From:`` 한 줄로 메일이 되면 안 된다."""
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "pkg" / "cur"
            source.mkdir(parents=True)
            note = source / "notes.rs"
            note.write_text("// From: upstream patch\nfn main() {}\n", encoding="utf-8")
            self.assertFalse(is_maildir_message(note))

    def test_a_real_maildir_message_is_still_read(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "Maildir" / "cur"
            folder.mkdir(parents=True)
            message = EmailMessage()
            message["Return-Path"] = "<alice@example.test>"
            message["From"] = "alice@example.test"
            message["To"] = "bob@example.test"
            message["Subject"] = "회의 자료"
            message.set_content("본문")
            name = "1714093200.M1P1Q1.host" + (":2,S" if os.name != "nt" else "_2,S")
            path = folder / name
            path.write_bytes(message.as_bytes())
            self.assertTrue(is_maildir_message(path))

    def test_an_empty_file_under_cur_is_not_a_mail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "Maildir" / "cur"
            folder.mkdir(parents=True)
            empty = folder / "1714093200.M2P2Q2.host"
            empty.write_bytes(b"")
            self.assertFalse(is_maildir_message(empty))


if __name__ == "__main__":
    unittest.main()
