"""The built-in .msg reader on synthetic files: rows, damage, text index, viewer and run output."""

from __future__ import annotations

import hashlib
import json
import struct
import tempfile
import unittest
import zipfile
from datetime import datetime
from email import message_from_bytes
from email.message import EmailMessage
from pathlib import Path

from rapidtriage.artifacts.email import EmailArtifactsProvider
from rapidtriage.cli import main
from rapidtriage.core.doc_text.ole import OleError, OleFile, OleStream
from rapidtriage.core.docs import run_docs_search
from rapidtriage.core.mail_decoding import MAIL_POLICY, parse_mail_date
from rapidtriage.core.pst.mail import to_message
from rapidtriage.core.pst.msg import MsgFile
from tests.msg_builder import (
    FLOAT64,
    msg_compound,
    msg_file,
    msg_tree,
    write_compound,
)
from tests.pst_builder import (
    ADDRESS,
    APPOINTMENT,
    BINARY,
    INT32,
    MV_BINARY,
    OBJECT,
    STRING,
    STRING8,
    TASK,
    TIME,
    Item,
    PstBuilder,
    attached,
    attached_mail,
    compress_rtf,
    mail,
)
from tests.test_pst_reader import LEE, docx

BIG = bytes(range(256)) * 5000


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class MsgCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve() / "evidence"
        self.root.mkdir()
        self.provider = EmailArtifactsProvider()

    def write(self, data: bytes, name: str = "견적.msg") -> Path:
        path = self.root / name
        path.write_bytes(data)
        return path

    def rows(self, data: bytes, name: str = "견적.msg") -> list:
        self.write(data, name)
        return list(self.provider.collect(self.root))

    @staticmethod
    def of(rows: list, artifact_type: str) -> list[dict]:
        return [row.details for row in rows if row.artifact_type == artifact_type]


class ItemTests(MsgCase):
    def test_a_mail_gives_the_same_fields_with_both_sector_sizes(self) -> None:
        headers = "Return-Path: <kim@example.test>\r\nReceived: from a by b\r\nReceived: from c by d\r\n\r\n"
        inner = mail("안쪽", "안쪽 본문", attachments=[attached("안.txt", b"abc")])
        item = mail(
            "RE: 견적서",
            "본문 가나다 " * 900,
            props={(0x007D, STRING): headers, (0x5D01, STRING): "kim@example.test"},
            recipients=[LEE, {0x0C15: 2, 0x3001: "박참조", 0x3003: "/O=ORG/CN=PARK", 0x39FE: "park@example.test"}, {0x0C15: 3, 0x3001: "숨은"}],
            attachments=[attached("계약.bin", BIG), attached("빈.txt", b""), attached_mail("전달", inner)],
        )
        for sector in (512, 4096):
            data = msg_file(item, sector=sector)
            rows = self.rows(data)
            message = rows[0].details
            with self.subTest(sector=sector):
                self.assertEqual([row.path for row in rows], [str(self.root / "견적.msg")] * 5)
                self.assertEqual((message["subject"], message["from"]), ("RE: 견적서", "김철수 <kim@example.test>"))
                self.assertEqual(message["sender_smtp_address"], "kim@example.test")
                self.assertEqual((message["to"], message["cc"], message["bcc"]), ("이영희 <lee@example.test>", "박참조 <park@example.test>", "숨은"))
                self.assertEqual((message["submit_time"], message["read_state"]), ("2026-01-05T00:30:00Z", "읽음"))
                self.assertEqual((message["return_path"], message["received"].count("from")), ("<kim@example.test>", 2))
                self.assertTrue(message["message_id"].endswith("@example.test>"))
                self.assertEqual((message["source_format"], message["recovery_method"]), ("msg", "native-msg-reader"))
                self.assertEqual(message["source_sha256"], sha256(data))
                self.assertNotIn("read_problems", message)
                contract, empty, forwarded = message["attachments"]
                self.assertEqual((contract["size"], contract["sha256"]), (len(BIG), sha256(BIG)))
                self.assertEqual((empty["size"], forwarded["sha256"]), (0, ""))
                self.assertEqual(forwarded["enclosed_message"]["body_preview"], "안쪽 본문")
                inside = self.of(rows, "email-attachment")[-1]
                self.assertEqual((inside["filename"], inside["enclosed_in"], inside["sha256"]), ("안.txt", "전달", sha256(b"abc")))
        self.assertEqual(self.provider.collection_notes, [])

    def test_korean_8_bit_strings_use_the_stored_page_or_say_it_was_guessed(self) -> None:
        texts = {(0x001A, STRING8): "IPM.Note", (0x0037, STRING8): "똠방각하 견적", (0x1000, STRING8): "펩시 콜라"}
        cases = (
            ({(0x3FFD, INT32): 949}, "cp949", "message"),
            ({(0x3FF1, INT32): 0x0412, (0x3FDE, INT32): 28591}, "cp949", "locale"),
            ({(0x3FDE, INT32): 65001}, "cp949-guessed", "internet"),
            ({}, "cp949-guessed", "none"),
        )
        for props, codec, source in cases:
            recipients = Item({**texts, **props})
            attachment = Item({(0x3705, INT32): 1, (0x3707, STRING8): "계약서.hwp", (0x3701, BINARY): b"x"})
            recipients.attachments.append(attachment)
            row = self.rows(msg_file(recipients))[0].details
            with self.subTest(source=source):
                self.assertEqual((row["subject"], row["body_preview"]), ("똠방각하 견적", "펩시 콜라"))
                self.assertEqual(row["attachments"][0]["filename"], "계약서.hwp")
                self.assertEqual((row["text_codecs"], row["code_page_source"]), ([codec], source))

    def test_a_date_without_a_zone_is_utc_neither_in_the_row_nor_in_the_shown_mail(self) -> None:
        cases = (
            ("Mon, 05 Jan 2026 09:30:00", "2026-01-05T09:30:00", "local-unknown"),
            ("Mon, 05 Jan 2026 09:30:00 KST", "2026-01-05T09:30:00", "local-unknown"),
            ("Mon, 05 Jan 2026 09:30:00 -0000", "2026-01-05T09:30:00Z", None),
            ("Mon, 05 Jan 2026 09:30:00 +0900", "2026-01-05T00:30:00Z", None),
        )
        for header, sent, zone in cases:
            item = mail("날짜", props={(0x007D, STRING): f"Date: {header}\r\n\r\n"}, attachments=[attached("a.txt", b"a")])
            for stored in ((0x0039, TIME), (0x0E06, TIME)):
                del item.props[stored]
            data = msg_file(item)
            message, attachment = (row.details for row in self.rows(data))
            shown = message_from_bytes(to_message(MsgFile(data).item, attachment_limit=1024).as_bytes(), policy=MAIL_POLICY)
            with self.subTest(header=header):
                self.assertEqual((message["sent_at"], message.get("sent_at_timezone")), (sent, zone))
                self.assertEqual((attachment["message_date"], attachment.get("message_date_timezone")), (sent, zone))
                self.assertEqual(parse_mail_date(str(shown["Date"])), datetime.fromisoformat(sent.replace("Z", "+00:00")))

    def test_bodies_in_html_and_compressed_rtf(self) -> None:
        page = "<html><body><p>첫 줄&nbsp;&amp;</p><p>둘째</p></body></html>"
        row = self.rows(msg_file(mail("html", props={(0x1013, BINARY): page.encode("cp949"), (0x3FDE, INT32): 949})))[0].details
        self.assertEqual((row["body_preview"], row["body_source"], row["body_formats"]), ("첫 줄 & 둘째", "html", ["html"]))
        rtf = rb"{\rtf1\ansi\ansicpg949 \'c7\'d1\'b1\'db}"
        row = self.rows(msg_file(mail("rtf", props={(0x1009, BINARY): compress_rtf(rtf)})))[0].details
        self.assertEqual((row["body_preview"], row["body_source"]), ("한글", "rtf"))

    def test_appointments_contacts_lists_and_tasks(self) -> None:
        event = Item(
            {
                (0x001A, STRING): "IPM.Appointment",
                (0x0037, STRING): "워크숍",
                ((APPOINTMENT, 0x820D), TIME): "2026-01-05T01:00:00",
                ((APPOINTMENT, 0x820E), TIME): "2026-01-05T02:00:00",
                ((APPOINTMENT, 0x8208), STRING): "대회의실",
            },
            recipients=[LEE],
        )
        row = self.of(self.rows(msg_file(event)), "calendar-event")[0]
        self.assertEqual((row["title"], row["start"], row["location"]), ("워크숍", "2026-01-05T01:00:00Z", "대회의실"))
        self.assertEqual(row["attendees"], ["이영희 <lee@example.test>"])
        member = b"\0" * 22 + b"\x01\x80" + "박참조\0SMTP\0park@example.test\0".encode("utf-16-le")
        listed = Item({(0x001A, STRING): "IPM.DistList", (0x3001, STRING): "전체", ((ADDRESS, 0x8054), MV_BINARY): [member, member]})
        self.assertEqual(self.of(self.rows(msg_file(listed)), "contact")[0]["emails"], ["박참조 <park@example.test>"] * 2)
        task = Item(
            {
                (0x001A, STRING): "IPM.Task",
                (0x0037, STRING): "보고서 제출",
                ((TASK, 0x8101), INT32): 1,
                ((TASK, 0x8102), FLOAT64): 0.25,
                ((TASK, 0x8105), TIME): "2026-02-10T00:00:00",
                ((TASK, 0x811F), STRING): "김철수",
            }
        )
        row = self.of(self.rows(msg_file(task)), "email-message")[0]
        self.assertEqual((row["item_kind"], row["task_status"], row["task_due"]), ("task", "in-progress", "2026-02-10"))
        self.assertEqual((row["task_percent_complete"], row["task_owner"]), (25, "김철수"))
        self.assertNotIn("task_completed", row)

    def test_an_ole_object_is_hashed_by_its_content_stream(self) -> None:
        def ole(streams: dict[str, bytes]) -> Item:
            return Item({(0x3705, INT32): 6, (0x3001, STRING): "개체", (0x3701, OBJECT): streams})

        item = mail("OLE", attachments=[ole({"\x01Ole": b"o", "CONTENTS": b"%PDF"}), ole({"WordDocument": b"w", "1Table": b"t"})])
        content, parts = self.rows(msg_file(item))[0].details["attachments"]
        self.assertEqual((content["sha256"], content["hash_basis"]), (sha256(b"%PDF"), "ole-stream:CONTENTS"))
        self.assertEqual(content["ole_streams"][0], {"name": "\\x01Ole", "size": 1})
        self.assertEqual((parts["sha256"], parts["ole_stream_count"]), ("", 2))
        self.assertIn("한 파일로 꺼낼 내용이 없음", parts["read_error"])


class DamageTests(MsgCase):
    """A damaged part loses only itself, is counted and is named."""

    ITEM = mail(
        "손상 시험", "본문은 남음", recipients=[LEE], attachments=[attached("a.bin", BIG), attached("b.bin", BIG[::-1]), attached("c.txt", b"c")]
    )
    FIRST = "__attach_version1.0_#00000000/__substg1.0_37010102"

    def damaged(self, change) -> dict:  # type: ignore[no-untyped-def]
        written = msg_compound(self.ITEM)
        change(written)
        rows = self.rows(bytes(written.data))
        self.assertIn("MSG 파일 1개에 손상된 부분이", self.provider.collection_notes[0])
        return rows[0].details

    def test_a_looping_or_leaving_sector_chain_loses_one_attachment(self) -> None:
        for target, reason in ((0, "되돌아감"), (0x00FFFFFF, "파일 밖"), (0xFFFFFFFE, "에서 끝남")):
            chain = msg_compound(self.ITEM).chains[self.FIRST]
            row = self.damaged(lambda file: file.link(chain[9], chain[4] if target == 0 else target))  # noqa: B023
            first, second, third = row["attachments"]
            with self.subTest(reason=reason):
                self.assertEqual((row["subject"], row["body_preview"], row["to"]), ("손상 시험", "본문은 남음", "이영희 <lee@example.test>"))
                self.assertIn(reason, first["read_error"])
                self.assertEqual((first["filename"], first["sha256"]), ("a.bin", ""))
                self.assertEqual((second["sha256"], third["sha256"]), (sha256(BIG[::-1]), sha256(b"c")))
                self.assertEqual(row["damage_counts"], {"attachment-unreadable": 1})
                self.assertIn("첨부 0x0", row["read_problems"][0])

    def test_a_short_attachment_stream_cannot_supply_the_whole_files_hash(self) -> None:
        item = mail("견적", attachments=[attached("견적.pdf", b"PDF123456789"), attached("정상.txt", b"abc")])
        tree = msg_tree(item)
        tree["__attach_version1.0_#00000000"]["__substg1.0_37010102"] = b"PDF"
        data = bytes(write_compound(tree).data)
        message = self.rows(data)[0].details
        cut, intact = message["attachments"]
        self.assertEqual((cut["filename"], cut["size"], cut["sha256"]), ("견적.pdf", None, ""))
        self.assertIn("12바이트", cut["read_error"])
        self.assertEqual(message["damage_counts"], {"attachment-unreadable": 1})
        self.assertEqual((intact["size"], intact["sha256"]), (3, sha256(b"abc")))
        omitted, saved = to_message(MsgFile(data).item, attachment_limit=1024).iter_attachments()
        self.assertTrue(omitted["X-Rapid-Not-Included"])
        self.assertEqual(saved.get_payload(decode=True), b"abc")

    def test_a_lost_property_list_keeps_the_stored_texts(self) -> None:
        tree = msg_tree(self.ITEM)
        del tree["__properties_version1.0"]
        row = self.rows(bytes(write_compound(tree).data))[0].details
        self.assertEqual((row["subject"], row["body_preview"], len(row["attachments"])), ("손상 시험", "본문은 남음", 3))
        self.assertEqual(row["submit_time"], "")
        self.assertIn("속성 목록 스트림이 없음", row["read_problems"][0])
        tree = msg_tree(mail("바깥", attachments=[attached_mail("전달", mail("안쪽"))]))
        del tree["__attach_version1.0_#00000000"]["__properties_version1.0"]
        forwarded = self.rows(bytes(write_compound(tree).data))[0].details["attachments"][0]
        self.assertEqual(forwarded["enclosed_message"]["subject"], "안쪽")

    def test_missing_attachments_and_directory_entries_are_counted(self) -> None:
        def cut(file) -> None:  # type: ignore[no-untyped-def]
            index = file.entries["__attach_version1.0_#00000001"]
            sector, at = divmod(index * 128, file.sector)
            struct.pack_into("<I", file.data, (file.chains["directory"][sector] + 1) * file.sector + at + 0x48, 0x00FFFFFF)

        row = self.damaged(cut)
        self.assertLess(len(row["attachments"]), 3)
        self.assertGreaterEqual(row["damage_counts"]["file-structure"], 2)
        self.assertEqual(row["damage_counts"]["attachment-unreadable"], 1)
        self.assertTrue(any("3개 중" in text for text in row["read_problems"]))

    def test_a_cut_file_gives_a_row_with_its_reason(self) -> None:
        data = msg_file(self.ITEM)
        rows = self.rows(data[: len(data) // 2])
        self.assertEqual([row.artifact_type for row in rows], ["email-mailbox"])
        self.assertIn("Outlook 항목 파일(.msg)이 아님", rows[0].details["native_read_error"])
        self.assertIn("MSG 파일 1개의 메일을 읽지 못해", self.provider.collection_notes[0])

    def test_another_compound_file_is_no_msg(self) -> None:
        rows = self.rows(bytes(write_compound({"WordDocument": b"Subject: remains\r\n" * 300}).data))
        self.assertEqual(rows[0].details["subject_candidates"], ["remains"])
        self.assertIn("항목의 속성이 없음", rows[0].details["native_read_error"])

    def test_self_referring_tables_end(self) -> None:
        written = msg_compound(self.ITEM)
        directory = (written.chains["directory"][0] + 1) * written.sector
        struct.pack_into("<I", written.data, directory + 128 + 0x44, 1)
        struct.pack_into("<II", written.data, 0x44, 0, 50)
        opened = OleFile(bytes(written.data))
        self.assertIn("디렉터리 항목의 연결이 손상됨", opened.problems)
        self.assertTrue(opened.exists("__properties_version1.0"))

    def test_a_stream_is_read_in_blocks_and_never_past_its_limit(self) -> None:
        written = msg_compound(mail("큰 첨부", attachments=[attached("a.bin", BIG * 3)]), sector=4096)
        opened = OleFile(bytes(written.data))
        stream = OleStream(opened, written.entries[self.FIRST])
        self.assertEqual([len(block) for block in stream], [1 << 20] * 3 + [len(BIG) * 3 - (3 << 20)])
        with self.assertRaises(OleError):
            stream.read(len(BIG))


class MemberTests(MsgCase):
    """A .msg inside another file is read where that file is."""

    INNER = mail("붙은 메일", "겨울바다", attachments=[attached("안쪽.docx", docx("가을하늘"))])

    def eml(self) -> bytes:
        message = EmailMessage()
        message["From"], message["Subject"] = "lee@example.test", "MSG 첨부"
        message.set_content("첨부 참고")
        message.add_attachment(msg_file(self.INNER), maintype="application", subtype="vnd.ms-outlook", filename="전달.msg")
        return message.as_bytes()

    def test_zip_eml_msg_and_pst_carry_it(self) -> None:
        inner = msg_file(self.INNER)
        builder = PstBuilder()
        builder.message(builder.folder("보관"), mail("PST 바깥", attachments=[attached("전달.msg", inner)]))
        self.write(builder.build(), "a.pst")
        self.write(self.eml(), "b.eml")
        self.write(msg_file(mail("MSG 바깥", attachments=[attached("전달.msg", inner)])), "c.msg")
        with zipfile.ZipFile(self.root / "d.zip", "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("메일/전달.msg", inner)
            archive.writestr("메일/깨짐.msg", b"no compound file")
        rows = list(self.provider.collect(self.root))
        messages = {row.details["subject"]: row for row in rows if row.artifact_type == "email-message"}
        for outside in ("PST 바깥", "MSG 첨부", "MSG 바깥"):
            found = messages[outside].details["attachments"][0]
            with self.subTest(outside=outside):
                self.assertEqual(found["sha256"], sha256(inner))
                self.assertEqual((found["enclosed_message"]["subject"], found["enclosed_message"]["attachment_count"]), ("붙은 메일", 1))
        member = messages["붙은 메일"]
        self.assertEqual(member.path.replace("\\", "/"), f"{self.root / 'd.zip'}::메일/전달.msg".replace("\\", "/"))
        self.assertEqual((member.details["archive_entry_name"], member.details["source_sha256"]), ("메일/전달.msg", sha256(inner)))
        errors = self.of(rows, "collection-error")
        self.assertEqual([row["archive_entry_name"] for row in errors], ["메일/깨짐.msg"])
        self.assertEqual(self.of(rows, "email-attachment")[0]["filename"], "전달.msg")
        payload = run_docs_search(self.root, ["가을하늘"])
        self.assertEqual(sorted(Path(row["path"].partition("::")[0]).name for row in payload["results"]), ["a.pst", "b.eml", "c.msg", "d.zip"])


class IntegrationTests(MsgCase):
    ITEM = mail(
        "견적 송부", "본문입니다", recipients=[LEE], attachments=[attached("계약.docx", docx("비밀유지 조항")), attached("큰.bin", BIG)]
    )

    def test_run_shows_the_mail_and_finds_its_text(self) -> None:
        path = self.write(msg_file(self.ITEM))
        self.write(msg_file(Item({(0x001A, STRING): "IPM.Contact", (0x3001, STRING): "이영희", (0x3A1C, STRING): "010-9999-0000"})), "양식.oft")
        self.write(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 64 + "leftover words".encode("utf-16-le"), "깨짐.msg")
        output = self.root.parent / "out"
        self.assertEqual(main(["run", str(self.root), "--mode", "fraud", "--output-dir", str(output)]), 0)
        rows = [json.loads(line) for line in (output / "artifacts" / "rapidtriage-artifacts-email.jsonl").read_text(encoding="utf-8").splitlines()]
        self.assertEqual(sorted(row["artifact_type"] for row in rows), ["contact", "email-attachment", "email-attachment", "email-mailbox", "email-message"])
        timeline = json.loads((output / "rapidtriage-timeline.json").read_text(encoding="utf-8"))
        sent = [event for event in timeline["events"] if event["event_type"] == "artifact-email-message-sent"]
        self.assertEqual([(event["timestamp"], event["path"]) for event in sent], [("2026-01-05T00:30:00+00:00", str(path))])
        summary = json.loads((output / "rapidtriage-run-summary.json").read_text(encoding="utf-8"))
        warnings = " ".join(text for step in summary["steps"] for text in step.get("warning_messages") or [])
        self.assertIn("MSG 파일 1개를 메일로 읽지 못해", warnings)

    def test_documents_hold_item_and_attachment_text(self) -> None:
        self.write(msg_file(self.ITEM))
        self.write(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 64 + "leftover words".encode("utf-16-le"), "깨짐.msg")
        payload = run_docs_search(self.root, ["비밀유지", "본문입니다", "leftover"])
        found = {Path(row["path"]).name: row["matched_keywords"] for row in payload["results"]}
        self.assertEqual(found, {"견적.msg": ["비밀유지", "본문입니다"], "깨짐.msg": ["leftover"]})
        self.assertEqual(payload["summary"]["extraction_method_counts"], {"outlook-file": 1, "outlook-file-strings": 1})
        self.assertEqual(payload["summary"]["attachments"]["count"], 2)

    def test_file_routes_open_it_as_a_mail_and_serve_the_original(self) -> None:
        from fastapi.testclient import TestClient

        from rapidtriage.api.app import create_app
        from rapidtriage.core.jobs import RunJobStore

        data = msg_file(self.ITEM)
        self.write(data)
        self.write(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 64 + "leftover words".encode("utf-16-le"), "깨짐.msg")
        with zipfile.ZipFile(self.root / "묶음.zip", "w") as archive:
            archive.writestr("안/견적.msg", data)
        run_dir = self.root.parent / "run"
        run_dir.mkdir()
        summary = run_dir / "rapidtriage-run-summary.json"
        source = {"type": "folder", "source_path": str(self.root), "analysis_root": str(self.root)}
        fields = {"profile_version": "rapidtriage-run-summary-v1", "mode": "fraud", "root": str(self.root), "output_dir": str(run_dir)}
        summary.write_text(json.dumps({**fields, "source": source, "outputs": {"summary": str(summary)}}), encoding="utf-8")
        store = RunJobStore()
        run = store.import_completed_run(run_dir).run_id
        client = TestClient(create_app(store, auth_token="t"), headers={"X-RapidTriage-Token": "t"})

        def get(route: str, item: str, **params: object):  # type: ignore[no-untyped-def]
            return client.get(f"/api/runs/{run}/{route}", params={"path": item, **params})

        for name in ("견적.msg", "묶음.zip::안/견적.msg"):
            with self.subTest(name=name):
                preview = get("source-preview", name).json()
                message = preview["email"]["messages"][0]
                self.assertEqual((preview["preview_type"], preview["extension"], preview["size"]), ("email", ".msg", len(data)))
                self.assertEqual((message["subject"], message["to"]), ("견적 송부", "이영희 <lee@example.test>"))
                contract, big = message["attachments"]
                self.assertTrue(contract["exportable"])
                self.assertEqual((big["exportable"], big["size"], big["sha256"]), (False, len(BIG), sha256(BIG)))
                self.assertIn("MSG 파일의 속성으로 다시 만든", preview["viewer_limitations"][0])
                package = get("source-email-attachment", name, message_index=1, attachment_index=1).json()
                self.assertEqual(package["hashes"]["sha256"], contract["sha256"])
                large = get("source-email-attachment", name, message_index=1, attachment_index=2).json()
                self.assertEqual((large["size"], large["hashes"]["sha256"]), (len(BIG), sha256(BIG)))
                self.assertEqual(get("source-file", name).content, data)
        self.assertTrue(get("source-search", "견적.msg", keyword="비밀유지").json()["matches"])
        broken = get("source-preview", "깨짐.msg").json()
        self.assertEqual(broken["preview_type"], "text")
        self.assertIn("MSG 파일을 메일로 읽지 못했습니다", broken["viewer_limitations"][0])
        self.assertEqual(get("source-email-attachment", "깨짐.msg", message_index=1, attachment_index=1).status_code, 422)


if __name__ == "__main__":
    unittest.main()
