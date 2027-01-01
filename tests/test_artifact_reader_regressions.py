"""Synthetic boundary cases for exported records and their source attribution."""

import sqlite3
import tempfile
import unittest
from pathlib import Path


class ExportRegressionTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def database(self, path):
        connection = sqlite3.connect(path)
        self.addCleanup(connection.close)
        return connection

    def mobile(self, name, data):
        from rapidtriage.artifacts.mobile.collector.exports import collect_mobile_export

        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(data, encoding="utf-8")
        return [
            r
            for r in collect_mobile_export(p, hint=Path(name))
            if "summary" not in r.artifact_type
            and r.artifact_type != "mobile-export-source"
        ]

    def pst(self, **kw):
        import io

        from rapidtriage.core.pst.mail import to_message
        from rapidtriage.core.pst.store import PstStore
        from tests.pst_builder import PLAIN, PstBuilder, mail

        builder = PstBuilder(crypt=PLAIN)
        builder.message(builder.folder("Inbox"), mail("Tea", **kw))
        data = builder.build()
        store = PstStore(io.BytesIO(data), len(data))
        item = store.item(next(iter(store.entries())).nid)
        return item, to_message(item, attachment_limit=100)

    def test_pst_comma_in_recipient(self):

        from email.parser import BytesParser
        from email.policy import default

        _, msg = self.pst(
            recipients=[{0x0C15: 1, 0x3001: "Kim, Bo", 0x3003: "bo@example.test"}]
        )
        self.assertEqual(
            [
                (a.display_name, a.addr_spec)
                for a in BytesParser(policy=default)
                .parsebytes(msg.as_bytes())["To"]
                .addresses
            ],
            [("Kim, Bo", "bo@example.test")],
        )

    def test_pst_original_date(self):

        from tests.pst_builder import STRING

        _, msg = self.pst(
            props={(0x007D, STRING): "Date: Mon, 05 Jan 2026 00:00:00 +0000\r\n"}
        )
        self.assertEqual(msg["Date"].datetime.minute, 0)

    def chat(self):
        from rapidtriage.artifacts.kakaotalk_messages import (
            DatabaseResult,
            message_details,
            read_chat_messages,
        )

        p = self.root / "chatLogs_77.edb"
        self.database(p).executescript("""
            create table chatlogs(id,chat_id,sender,type,message,sent_at,is_deleted);
            create table messages(id,sender,type,message,sent_at);
            insert into messages values(3,'C',1,'coffee',1750000000);
            insert into chatlogs values(1,0,'Bo',1,'ok',1750000000,'false');
            insert into chatlogs values(2,3,'Yu',1,'tea','2025-06-15T16:00:00Z',0);
        """)
        rows, cap = read_chat_messages(p, remaining_rows=20)
        self.assertFalse(cap)
        return [
            message_details(row, result=DatabaseResult(p, "test"), source_sha256="")
            for row in rows
        ]

    def test_multiple_chat_tables(self):
        self.assertEqual(
            [r["message_text"] for r in self.chat()], ["ok", "tea", "coffee"]
        )

    def pdf(self, body, extra="", font="/WinAnsiEncoding", order="3 0 R 7 0 R"):
        from rapidtriage.core.doc_text import extract_pdf_document_text

        p = self.root / "report.pdf"

        def stream(txt, meta=""):
            return f"<<{meta} /Length {len(txt)}>>\nstream\n{txt}\nendstream"

        res = "/Font << /F 4 0 R >> " + extra

        def page(i):
            return f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 800] /Resources << {res} >> /Contents {i} 0 R >>"

        objs = [
            "<< /Type /Catalog /Pages 2 0 R >>",
            f"<< /Type /Pages /Kids [{order}] /Count 2 >>",
            page(5),
            f"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding {font} >>",
            stream("BT /F 12 Tf 20 600 Td " + body + " ET"),
            stream(
                "BT /F 12 Tf (draft) Tj ET",
                " /Type /XObject /Subtype /Form /BBox [0 0 100 100] /Resources << /Font << /F 4 0 R >> >>",
            ),
            page(8),
            stream("BT /F 12 Tf 20 600 Td (next) Tj ET"),
        ]
        data = "%PDF-1.4\n"
        x = "xref\n0 9\n0000000000 65535 f \n"
        for n, o in enumerate(objs, 1):
            x += f"{len(data):010} 00000 n \n"
            data += f"{n} 0 obj\n{o}\nendobj\n"
        p.write_bytes(
            (
                data
                + x
                + f"trailer\n<< /Size 9 /Root 1 0 R >>\nstartxref\n{len(data)}\n%%EOF\n"
            ).encode()
        )
        r = extract_pdf_document_text(p)
        self.assertEqual(r.status, "ok")
        return r.text

    def test_pdf_stream_keywords(self):
        self.assertEqual(
            self.pdf("(Use endobj in PDF) Tj ( today) Tj"),
            "Use endobj in PDF today\nnext",
        )

    def test_pdf_form_invocation(self):
        extra = "/XObject << /D 6 0 R >>"
        self.assertEqual(self.pdf("(final) Tj", extra), "final\nnext\n[페이지에서 그리는 명령을 찾지 못한 양식의 글]\ndraft")
        self.assertEqual(
            self.pdf("(final) Tj ET /D Do BT (after) Tj", extra),
            "final\ndraft\nafter\nnext",
        )

    def test_manifest_filename(self):
        import zipfile

        from rapidtriage.core.doc_text import extract_hwpx_text

        p = self.root / "test.hwpx"
        with zipfile.ZipFile(p, "w") as z:
            z.writestr(
                "Contents/section0.xml",
                '<s xmlns="urn:example"><p><run><t>주간 회의</t></run></p></s>',
            )
            z.writestr(
                "META-INF/manifest.xml",
                '<manifest><file-entry full-path="BinData/encryption-guide.txt"/></manifest>',
            )
        self.assertEqual(extract_hwpx_text(p).text, "주간 회의")

    def mirror(self):
        from rapidtriage.artifacts.cloud_sync.collector import (
            ClientInstance,
            CloudSyncCollector,
        )
        from rapidtriage.artifacts.cloud_sync.google_drive import drivefs_mirror

        path = self.root / "mirror.db"
        db = self.database(path)
        db.row_factory = sqlite3.Row
        db.executescript("""create table mirror_item(local_filename,local_mtime,cloud_mtime,is_folder);
            insert into mirror_item values('morning',1750000000,1750086400,0),('album',null,null,1),('school',null,null,1),('evening',null,null,0);""")
        instance = ClientInstance("google-drive", "g", str(self.root))
        rows = drivefs_mirror(
            CloudSyncCollector(self.root),
            instance,
            path,
            db,
            {
                "mirror_item": (
                    "local_filename",
                    "local_mtime",
                    "cloud_mtime",
                    "is_folder",
                )
            },
        )
        return rows, instance.unparsed

    def test_mirror_folder_cap(self):
        from unittest.mock import patch

        with patch(
            "rapidtriage.artifacts.cloud_sync.google_drive.MAX_FILE_ROWS_PER_SOURCE", 2
        ):
            rows, unparsed = self.mirror()
            self.assertEqual([row.details["file_name"] for row in rows], ["morning", "evening"])
            self.assertFalse(unparsed)

    def calendar(self):
        from rapidtriage.artifacts.email_clients.provider import (
            EmailClientsProvider,
            _ClientRun,
        )

        p = self.root / "calendar.sqlite"
        c = self.database(p)
        c.executescript("""
        create table cal_events(cal_id,id,title,event_start);
        insert into cal_events values(1,'a','Lunch',1750000000000000),(1,'b','School',1750000000000000);
        create table cal_attendees(cal_id,item_id,icalstring);
        insert into cal_attendees values(1,'a','ATTENDEE;CN=Bo:mailto:bo@example.org'),(1,'a','ATTENDEE;CN=Yu;SENT-BY="mailto:pa@example.org":mailto:yu@example.org');
        """)
        c.executemany(
            "insert into cal_attendees values(1,'b',?)",
            [(f"ATTENDEE:mailto:s{i}@example.org",) for i in range(101)],
        )
        c.commit()
        run = _ClientRun("Thunderbird", "demo", self.root)
        EmailClientsProvider()._calendar(run, p)
        return run.rows

    def test_attendee_sent_by(self):
        self.assertEqual(
            self.calendar()[0].details["attendees"],
            ["bo@example.org", "yu@example.org"],
        )

    def test_precise_instant(self):
        records = self.mobile(
            "messages.csv",
            "Sender,Text,Timestamp,DateTime\nBo,Hi,2025-06-10,2025-06-10T10:22:00+09:00",
        )
        from datetime import datetime, timezone

        written = records[0].details["timestamp"]
        self.assertEqual(written, "2025-06-10T10:22:00+09:00")
        self.assertEqual(
            datetime.fromisoformat(written).astimezone(timezone.utc).isoformat(),
            "2025-06-10T01:22:00+00:00",
        )

    def test_typed_count(self):
        records = self.mobile(
            "browser.csv", "URL,Title,TypedCount\nhttps://example.org/,Home,3"
        )
        self.assertEqual(
            (records[0].details["visit_count"], records[0].details["typed_count"]),
            ("", "3"),
        )

    def test_pst_utf16_html(self):
        from tests.pst_builder import BINARY, INT32

        item, _ = self.pst(
            props={
                (0x1013, BINARY): "<p>OK</p>".encode("utf-16-le"),
                (0x3FDE, INT32): 1200,
            }
        )
        self.assertEqual(item.body()[0], "OK")

    def test_pst_inline_html(self):
        from rapidtriage.core.pst.items import html_text

        self.assertEqual(html_text("<p>in<b>voice</b>42</p>"), "invoice42")

    def test_rtf_hidden_groups(self):
        from rapidtriage.core.pst.rtf import rtf_content

        self.assertEqual(
            rtf_content(rb"{\rtf1\ansi Today {\v internal}done}")[0], "Today done"
        )

    def test_weekly_recurrence_boundary(self):
        import struct

        from rapidtriage.core.pst.calendar import read_recurrence

        for first, day in enumerate(("SU", "MO")):
            raw = struct.pack(
                "<5H11I",
                0x3004,
                0x3004,
                0x200B,
                1,
                0,
                0,
                2,
                0,
                3,
                0x2022,
                6,
                first,
                0,
                0,
                223027200,
                223099200,
            )
            self.assertIn("WKST=" + day, read_recurrence(raw).rule)

    def test_pdf_differences(self):
        self.assertEqual(
            self.pdf(
                "(ABC) Tj",
                font="<< /Type /Encoding /BaseEncoding /WinAnsiEncoding /Differences [65 /Z] >>",
            ),
            "ZBC\nnext",
        )

    def test_short_utf16(self):
        from rapidtriage.core.doc_text import detect_and_decode_text

        for codec in ("utf-16-le", "utf-16-be"):
            self.assertEqual(
                detect_and_decode_text("Meet 10".encode(codec)), ("Meet 10", codec)
            )

    def test_zero_chat_id(self):
        self.assertEqual(self.chat()[0]["conversation_id"], "0")

    def test_iso_chat_time(self):
        self.assertEqual(self.chat()[1]["timestamp"], "2025-06-15T16:00:00Z")

    def test_teams_equal_instants(self):
        from rapidtriage.artifacts.cloud.messages import teams_message_edited

        self.assertFalse(
            teams_message_edited(
                {
                    "createdDateTime": "2025-06-15T10:00:00+09:00",
                    "lastModifiedDateTime": "2025-06-15T01:00:00Z",
                }
            )
        )

    def test_mail_preview_and_instant(self):
        from rapidtriage.artifacts.cloud.mail import normalize_cloud_mail

        r = normalize_cloud_mail(
            {
                "date": "2025-06-15",
                "sentDateTime": "2025-06-15T10:01:00Z",
                "body": {},
                "bodyPreview": "Hello",
            },
            source_path="mail.json",
        )
        self.assertEqual(
            (r["timestamp"], r["body_preview"]), ("2025-06-15T10:01:00+00:00", "Hello")
        )

    def test_mixed_mail(self):
        from rapidtriage.artifacts.cloud.mail import mbox_message_row

        r = mbox_message_row(
            b"Subject: menu\nContent-Type: multipart/mixed; boundary=m\n\n--m\nContent-Type: text/plain\n\ntea\n--m\nContent-Type: text/plain\n\ncake\n--m--\n"
        )
        self.assertEqual(r["body"].split(), ["tea", "cake"])

    def test_android_acquisition_root(self):
        from rapidtriage.artifacts.android.provider import AndroidApkProvider

        root = self.root / "tmp"
        p = root / "Android/media/demo.app/map.jpg"
        p.parent.mkdir(parents=True)
        p.write_bytes(b"sample")
        for selected in (root, root / "Android", root / "Android/media", p.parent):
            with self.subTest(selected=selected):
                row = next(iter(AndroidApkProvider().collect(selected)))
                self.assertEqual(row.details["package"], "demo.app")
                self.assertEqual(row.details["data_category"], "media")

    def test_sdk_permission(self):
        import zipfile

        from rapidtriage.artifacts.android.apk_archive import parse_manifest

        p = self.root / "demo.apk"
        with zipfile.ZipFile(p, "w") as z:
            z.writestr(
                "AndroidManifest.xml",
                '<manifest package="demo.app"><uses-permission-sdk-23 name="android.permission.CAMERA"/></manifest>',
            )
        with zipfile.ZipFile(p) as z:
            result = parse_manifest(z, set())
        self.assertEqual(result["permissions"], ["android.permission.CAMERA"])
        self.assertEqual(result["permission_declarations"][0]["min_sdk"], 23)

    def odf(self):
        import zipfile

        from rapidtriage.artifacts.generic.zip_document import zip_document_profile

        p = self.root / "work.odt"
        with zipfile.ZipFile(p, "w") as z:
            z.writestr(
                "meta.xml",
                "<meta><keyword>tea</keyword><keyword>coffee</keyword></meta>",
            )
            z.writestr("Pictures/description.png", b"sample")
        return zip_document_profile(p, ".odt")

    def test_odf_image_is_not_macro(self):
        self.assertFalse(self.odf()["macro_profile"]["macro_present"])

    def test_calendar_total(self):
        self.assertEqual(self.calendar()[1].details["attendee_count"], 101)

    def test_unicode_address_delimiters(self):
        from rapidtriage.artifacts.email_clients.mail_stores import address_candidates

        self.assertEqual(
            address_candidates("Kim（bo@example.org）".encode("utf-16le")),
            ["bo@example.org"],
        )
