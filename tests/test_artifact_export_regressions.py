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

    def test_rerun_does_not_remove_unrelated_review_files(self):
        p = self.root / "example.db"
        self.database(p).execute("create table data(value)")
        output = self.root / "out"
        first = self.preview(p, output)
        directory = Path(first["safe_copy"]["copy_directory"])
        memo = directory / "review.txt"
        memo.write_text("keep", encoding="utf-8")
        second = self.preview(p, output)
        self.assertNotEqual(str(directory), second["safe_copy"]["copy_directory"])
        self.assertEqual(memo.read_text(encoding="utf-8"), "keep")

    def preview(self, p, output=None):
        from rapidtriage.core.sqlite_wal import build_sqlite_wal_preview

        return build_sqlite_wal_preview(
            database_path=p, output_dir=output, tool_resolver=lambda _: None
        )

    def test_preview_rerun_ignores_old_exports(self):

        import subprocess

        p = self.root / "notes.db"
        with self.database(p) as db:
            db.execute("create table note(body)")
        output = self.root / "review"
        self.preview(p, output)
        old = output / "trusted-tool-output" / "old.csv"
        old.write_text("rowid,name\n1,Tea\n", encoding="utf-8")
        from rapidtriage.core.sqlite_wal import build_sqlite_wal_preview

        r = build_sqlite_wal_preview(
            database_path=p,
            output_dir=output,
            tool_resolver=lambda _: "stub",
            command_runner=lambda cmd, **kw: subprocess.CompletedProcess(
                cmd, 0, "", ""
            ),
        )
        self.assertTrue(old.exists())
        self.assertEqual(r["trusted_tool_profile"]["exports"], [])
        self.assertFalse(
            r["trusted_tool_profile"]["summary"]["ready_for_candidate_diff"]
        )

    def test_wal_schema_tracks_page_reuse(self):

        p = self.root / "notes.db"
        db = self.database(p)
        db.executescript(
            "pragma journal_mode=wal;create table contacts(name text);insert into contacts values('Bo');"
        )
        self.assertEqual(
            self.preview(p)["schema_profile"]["tables"][0]["name"], "contacts"
        )
        db.executescript(
            "pragma wal_checkpoint(truncate);drop table contacts;create table notes(body text);insert into notes values('lunch');"
        )
        m = self.preview(p)["wal"]["frames"][-1]["page_profile"]["cell_profile"][
            "cells"
        ][0]["schema_mapping"]
        self.assertEqual((m["table_name"], m["columns"][0]["name"]), ("notes", "body"))

    def diff(self, data):
        from rapidtriage.core.sqlite_wal.trusted_diff import (
            sqlite_trusted_semantic_diff_profile,
        )

        path = self.root / "export.csv"
        path.write_text("rowid,id,name,body\n" + data, encoding="utf-8")
        cols = [
            {"name": k, "value_preview": {"text_preview": v}}
            for k, v in [("id", "19"), ("name", "Bo"), ("body", "lunch")]
        ]
        candidate = {
            "candidate_index": 1,
            "rowid": 7,
            "schema_mapping": {"columns": cols},
        }
        wal = {
            "frames": [
                {
                    "page_profile": {
                        "deleted_record_candidate_profile": {"candidates": [candidate]}
                    }
                }
            ]
        }
        return sqlite_trusted_semantic_diff_profile(
            wal, {"status": "complete", "exports": [{"path": str(path)}]}
        )

    def test_explicit_rowid_outranks_ordinary_id(self):

        self.assertEqual(self.diff("12,7,Bo,dinner\n")["status"], "no-match")
        self.assertEqual(self.diff("7,19,Bo,lunch\n")["status"], "matched")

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

    def test_standalone_sms(self):
        records = self.mobile(
            "messages.json", '{"text":"hello","date":"2025-06-10","address":"5550001"}'
        )
        self.assertEqual(records[0].details["message_text"], "hello")

    def test_non_text_messages(self):
        records = self.mobile(
            "Telegram/result.json",
            '{"id":9,"type":"personal_chat","name":"Bo","messages":[{"id":1,"from":"Bo","date_unixtime":"1750000000","text":["hi ",{"type":"bold","text":"all"}]},{"id":2,"type":"service","actor":"Bo","action":"pin_message","message_id":1,"date_unixtime":"1750000001"}]}',
        )
        self.assertEqual(
            [
                (r.details["message_id"], r.details["reply_to_message_id"])
                for r in records
            ],
            [("1", ""), ("2", "1")],
        )
        self.assertEqual(
            self.mobile(
                "messages.csv", "Date,Sender,Attachment\n2025-06-10,Bo,park.jpg"
            )[0].details["sender"],
            "Bo",
        )

    def test_mobile_contact(self):
        records = self.mobile("contacts.csv", "FirstName,LastName,Mobile\nA,B,5550001")
        self.assertEqual(
            (records[0].details["contact_name"], records[0].details["phone_number"]),
            ("A B", "5550001"),
        )

    def zoom(self):
        from rapidtriage.artifacts.windows.messenger.provider import (
            WindowsMessengerProvider,
        )

        p = (
            self.root
            / "Documents/Zoom/2025-06-10 23.00.00 Study/meeting_saved_chat.txt"
        )
        p.parent.mkdir(parents=True)
        p.write_text(
            "23:50:00 From Bo to Everyone:\n\t<b>hi</b> &copy;\n00:05:00 From Yu : ok\n",
            encoding="utf-8-sig",
            newline="",
        )
        return [
            r.details
            for r in WindowsMessengerProvider().collect(self.root)
            if r.artifact_type == "chat-message"
        ]

    def test_zoom_without_installation(self):
        self.assertEqual(len(self.zoom()), 2)

    def skype(self):
        from rapidtriage.artifacts.windows.messenger.provider import (
            WindowsMessengerProvider,
        )

        p = self.root / "AppData/Roaming/Skype/me/main.db"
        p.parent.mkdir(parents=True)
        caps = True
        c = sqlite3.connect(p)
        schema = "create table Accounts(skypename,fullname); create table Conversations(id,displayname); create table Messages(id,author,body_xml,convo_id,timestamp,edited_timestamp,filename,filesize);"
        c.executescript(
            (schema.upper() if caps else schema)
            + """
        insert into Accounts values ('me','My Name');
        insert into Conversations values(8,'Lunch');
        insert into Messages values(1,'me','hello',8,1750000000,null,null,null);
        insert into Messages values(2,'Bo','',8,1750000001,1750000002,null,null);
        insert into Messages values(3,'Bo','menu',8,1750000003,null,'menu.jpg',123);
        """
        )
        c.close()
        return [
            r.details
            for r in WindowsMessengerProvider().collect(self.root)
            if r.artifact_type == "chat-message"
        ]

    def test_skype_uppercase_columns(self):

        rows = self.skype()
        self.assertEqual(len(rows), 3)
        self.assertEqual(
            (rows[0]["direction"], rows[0]["conversation_title"]), ("outgoing", "Lunch")
        )
        self.assertEqual(rows[1]["deleted_state"], "deleted-in-app")

    def firefox(self):
        from rapidtriage.artifacts.windows.browser.firefox import firefox_places_reader
        from rapidtriage.artifacts.windows.browser.row_records import BrowserRowContext

        ctx = BrowserRowContext(
            provider="test", user="Bo", browser="firefox", profile="default"
        )
        c = self.database(":memory:")
        c.row_factory = sqlite3.Row
        c.executescript("""
        create table moz_places(id,url,title,visit_count,last_visit_date);
        insert into moz_places values(1,'https://example.org/file','June Report',2,1750086400000000),
        (2,'https://example.org/book','Saved',0,null);
        create table moz_bookmarks(id,type,fk,title);
        insert into moz_bookmarks values(11,1,2,'Read later');
        create table moz_anno_attributes(id,name);
        insert into moz_anno_attributes values(1,'downloads/destinationFileURI'),(2,'downloads/metaData');
        create table moz_annos(id,place_id,anno_attribute_id,content,dateAdded);
        insert into moz_annos values(1,1,1,'file:///C:/June%20final.pdf',1750000000000000),
        (2,1,2,'{"endTime":1750000005000,"state":1}',1750000005000000);
        create table moz_historyvisits(id,place_id,visit_type,visit_date);
        insert into moz_historyvisits values(1,1,7,1750000000000000),(2,1,7,1750086400000000);
        """)
        return next(
            r.details
            for r in firefox_places_reader(ctx)(c, Path("db"))
            if r.artifact_type == "browser-download"
        )

    def test_firefox_start_before_completion(self):
        self.assertEqual(self.firefox()["timestamp"], "2025-06-15T15:06:40+00:00")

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

    def test_pst_delegate(self):

        from rapidtriage.artifacts.email_pst.native import message_fields
        from tests.pst_builder import STRING

        item, msg = self.pst(
            props={
                (
                    0x007D,
                    STRING,
                ): "From: Team <team@example.test>\r\nSender: Kim <kim@example.test>\r\n"
            }
        )
        fields = message_fields(item, [])
        self.assertEqual(fields["sender_smtp_address"], "team@example.test")
        self.assertEqual(fields["sent_by"], "Kim <kim@example.test>")
        self.assertEqual(str(msg["Sender"]), fields["sent_by"])

    def test_pst_original_date(self):

        from tests.pst_builder import STRING

        _, msg = self.pst(
            props={(0x007D, STRING): "Date: Mon, 05 Jan 2026 00:00:00 +0000\r\n"}
        )
        self.assertEqual(msg["Date"].datetime.minute, 0)

    def phone(self):
        from rapidtriage.artifacts.windows.phone_link import WindowsPhoneLinkProvider

        root = self.root
        base = (
            root
            / "AppData/Local/Packages/Microsoft.YourPhone_8wekyb3d8bbwe/LocalCache/Indexed/test/System/Database"
        )
        base.mkdir(parents=True)
        c = sqlite3.connect(base / "phone.db")
        c.executescript("""
        create table conversation(id,recipient_list);
        insert into conversation values(1,'Bo,Yu');
        create table message(id,thread_id,address,type,body,timestamp,date,read);
        insert into message values(1,1,null,1,'who?',1750000000,null,1),
        (2,1,'Bo',3,'draft',0,1750000001000,0),
        (3,1,'Yu',2,'ok',1750000002,null,1),
        (4,1,'Bo',1,'hi',1750000003,null,'true');
        create table mms(id,msg_box,date);
        insert into mms values(5,1,1750000004);
        create table mms_part(mid,ct,name,text);
        insert into mms_part values(5,'text/plain','list.txt',null),(5,'image/png','map.png',null);
        create table contact(id,name,number,email);
        insert into contact values(6,'Bo','5550001','bo@example.test');
        create table photo(id,name,date_taken);
        insert into photo values(7,'park.jpg',1750000005000);
        create table call_history(number,type,start_time,duration);
        insert into call_history values('5550001',3,1750000006,0);
        """)
        c.close()
        return {
            r.details.get("message_id", r.artifact_type): r.details
            for r in WindowsPhoneLinkProvider().collect(root)
        }

    def test_phone_link_counterpart_is_not_sender(self):
        rows = self.phone()
        self.assertEqual(
            [rows[key]["sender"] for key in ("1", "2", "4")], ["", "", "Bo"]
        )
        self.assertEqual(rows["1"]["conversation_title"], "Bo,Yu")

    def sessions(self, pc, user, lid, domain):
        from rapidtriage.artifacts.windows.eventlog.logon_sessions import (
            build_logon_session_records,
        )
        from rapidtriage.core.models import ArtifactRecord

        def event(n, host, who, logon, dom):
            return ArtifactRecord(
                provider="test",
                artifact_type="eventlog-event",
                path="Security.csv",
                supported=True,
                details=dict(
                    channel="Security",
                    event_id=["4624", "4634"][n],
                    record_id=n + 1,
                    computer=host,
                    user_name=who,
                    logon_id=logon,
                    target_domain_name=dom,
                    timestamp=f"2025-06-15T1{n}:00:00+00:00",
                ),
            )

        rows = build_logon_session_records(
            Path("."),
            [event(0, "PC", "Bo", "0x10", "LOCAL"), event(1, pc, user, lid, domain)],
        )
        return [
            (x.details["session_status"], x.details["duration_seconds"]) for x in rows
        ]

    def test_different_logon_domains(self):
        self.assertEqual(len(self.sessions("PC", "Bo", "0x10", "OFFICE")), 2)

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

    def test_text_false_is_not_deleted(self):
        self.assertEqual(self.chat()[0]["deleted_state"], "")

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
        self.assertEqual(self.pdf("(final) Tj", extra), "final\nnext")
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

    def test_mirror_time_sources(self):
        rows, _ = self.mirror()
        self.assertEqual(rows[0].details["timestamp"], "2025-06-16T15:06:40+00:00")
        self.assertEqual(
            rows[0].details["local_modified_at"], "2025-06-15T15:06:40+00:00"
        )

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

    def test_mboxcl_body(self):
        from rapidtriage.artifacts.email.sources import collect_mbox

        p = self.root / "menu.mbox"
        body = "오늘\n\nFrom me Tue Jun 10 10:00:00 2025\nSee you\n".encode()
        p.write_bytes(
            b"From a\nSubject: Lunch\nContent-Length: %d\n\n" % len(body)
            + body
            + b"\nFrom b\nSubject: Dinner\n\nHello"
        )
        self.assertEqual(
            [
                r.details["subject"]
                for r in collect_mbox(p)
                if r.artifact_type == "email-message"
            ],
            ["Lunch", "Dinner"],
        )

    def test_duration_context(self):
        records = self.mobile(
            "media.csv", "MediaPath,Duration,Width\nDCIM/park.mp4,31,720"
        )
        self.assertEqual(records[0].artifact_type, "mobile-media")
        self.assertEqual(
            self.mobile("screen_time.csv", "App,DurationSeconds\nMaps,600")[
                0
            ].artifact_type,
            "mobile-screen-time",
        )

    def test_typed_contacts(self):
        records = self.mobile(
            "calls.csv", "Date,Phone,Type,Name\n2025-06-10,5550001,Incoming,Kim"
        )
        self.assertEqual(records[0].artifact_type, "mobile-call")
        self.assertEqual(
            self.mobile(
                "accounts.csv", "AccountID,Email,Service\n7,a@example.org,Mail"
            )[0].artifact_type,
            "mobile-account",
        )

    def test_null_coordinates(self):
        records = self.mobile(
            "contacts.json",
            '[{"latitude":null,"longitude":null,"phone":"5550001","name":"Kim"}]',
        )
        self.assertEqual(records[0].artifact_type, "mobile-contact")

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

    def test_heart_rate(self):
        records = self.mobile("health.csv", "Date,HeartbeatsPerMinute\n2025-06-10,72")
        self.assertEqual(records[0].details["metric_value"], "72")

    def test_typed_count(self):
        records = self.mobile(
            "browser.csv", "URL,Title,TypedCount\nhttps://example.org/,Home,3"
        )
        self.assertEqual(
            (records[0].details["visit_count"], records[0].details["typed_count"]),
            ("", "3"),
        )

    def test_windows_filename(self):
        records = self.mobile(
            "files.csv", "FilePath,FileName\nC:\\DCIM\\pic.jpg,pic.jpg"
        )
        self.assertEqual(records[0].details["file_name"], "pic.jpg")

    def test_caption_and_file(self):
        self.assertEqual(self.skype()[2]["attachment_count"], 1)

    def test_zoom_plain_text(self):
        self.assertEqual(self.zoom()[0]["message_text"], "<b>hi</b> &copy;")

    def test_zoom_offsets(self):
        self.assertEqual([r["source_offset"] for r in self.zoom()], [3, 51])

    def test_firefox_target_name(self):
        self.assertEqual(self.firefox()["file_name"], "June final.pdf")

    def chrome(self):
        from rapidtriage.artifacts.windows.browser.chromium_history import (
            chromium_history_row_reader,
        )
        from rapidtriage.artifacts.windows.browser.row_records import BrowserRowContext

        c = self.database(":memory:")
        c.row_factory = sqlite3.Row
        ctx = BrowserRowContext(
            provider="test", user="Bo", browser="chrome", profile="default"
        )
        c.executescript("""
        create table urls(id,url,title,visit_count,last_visit_time);
        insert into urls values(1,'https://example.org','home',1,13394473600000000);
        create table Visits(id,url,transition,visit_time);
        insert into visits values(11,1,1,13394473600000000);
        create table downloads(id,target_path,tab_url,danger_type,opened,start_time);
        insert into downloads values(1,'a.pdf','https://example.org/page',0,0,13394473600000000),
        (2,'b.pdf','https://example.org/page','','0',13394473600000000);
        create table downloads_url_chains(id,chain_index,url);
        insert into downloads_url_chains values(1,0,'https://example.org/a.pdf');
        """)
        return {
            (r.artifact_type, r.details["source_row_id"]): r.details
            for r in chromium_history_row_reader(ctx)(c, Path("db"))
        }

    def test_capitalized_visits(self):
        self.assertIn(("browser-visit", 11), self.chrome())

    def test_download_text_flags(self):
        row = self.chrome()["browser-download", 2]
        self.assertEqual(row["danger_type_name"], "")
        self.assertIs(row["opened"], False)

    def test_download_origin(self):
        row = self.chrome()["browser-download", 2]
        self.assertEqual(
            (row["source_url"], row["tab_url"]), ("", "https://example.org/page")
        )

    def test_incomplete_csv_cannot_prove_a_miss(self):

        result = self.diff("9,1,Yu,coffee\n" * 10000 + "7,19,Bo,lunch\n")
        self.assertEqual(result["status"], "partial-comparison")
        self.assertTrue(result["anomalies"])

    def test_wal_presence_is_not_a_copy(self):

        p = self.root / "memo.db"
        db = self.database(p)
        db.executescript("pragma journal_mode=wal;create table test(n);")
        r = self.preview(p)
        self.assertTrue(r["recovery_scope"]["wal_detected"])
        self.assertFalse(r["safe_copy"]["wal_copied"])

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

    def test_pdf_page_tree(self):
        self.assertEqual(self.pdf("(final) Tj", order="7 0 R 3 0 R"), "next\nfinal")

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

    def test_phone_link_time_fallback(self):
        self.assertEqual(self.phone()["2"]["timestamp"], "2025-06-15T15:06:41+00:00")

    def test_read_flag(self):
        self.assertEqual(self.phone()["4"]["read_state"], "읽음")

    def test_named_mms_parts(self):
        self.assertEqual(self.phone()["5"]["attachments"], ["list.txt", "map.png"])

    def test_direct_contact_email(self):
        self.assertEqual(self.phone()["phone-link-contact"]["email"], "bo@example.test")

    def test_logon_case_and_padding(self):
        self.assertEqual(
            self.sessions("pc", "bo", "0x000010", "LOCAL"), [("closed", 3600)]
        )

    def test_mixed_log(self):
        from rapidtriage.artifacts.windows.system.web_logs import (
            parse_web_server_log_lines,
        )

        a = '192.0.2.1 - - [15/Jun/2025:10:00:00 +0900] "GET /tea HTTP/1.1" 200 3'
        b = '{"timestamp":"2025-06-15T10:01:00+09:00","uri":"/cake","status":201,"method":"POST"}'
        p = parse_web_server_log_lines([a, b])
        self.assertEqual(
            (p["format"], p["uri_samples"], p["parsed_row_count"]),
            ("mixed", ["/tea", "/cake"], 2),
        )

    def test_w3c_fraction(self):
        from rapidtriage.artifacts.windows.system.web_logs import (
            parse_web_server_log_lines,
        )

        p = parse_web_server_log_lines(
            [
                "#Fields: date time cs-method cs-uri-stem sc-status",
                "2025-06-15 10:02:00.125 GET /pay 200",
                "2025-06-15 unknown GET /other 200",
            ]
        )
        self.assertEqual(
            (p["timeline_sample_count"], p["time_parse_error_count"]), (1, 1)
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

    def test_hosted_image(self):
        from rapidtriage.artifacts.cloud.messages import normalize_cloud_message

        r = normalize_cloud_message(
            {
                "body": {"contentType": "text", "content": ""},
                "attachments": [],
                "hostedContents": [{"name": "cake.jpg"}],
            },
            source_path="Teams/messages.json",
        )
        self.assertEqual((r["message_text_preview"], r["attachment_count"]), ("", 1))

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

    def test_odf_keywords(self):
        self.assertEqual(self.odf()["normalized_metadata"]["keywords"], "tea; coffee")

    def test_odf_image_is_not_macro(self):
        self.assertFalse(self.odf()["macro_profile"]["macro_present"])

    def test_utf16_subtitle(self):
        from rapidtriage.artifacts.media.av_sidecars import find_transcript_sidecars

        p = self.root / "show.mp4"
        p.write_bytes(b"sample")
        p.with_suffix(".srt").write_bytes(
            "1\n00:00:01,000 --> 00:00:02,000\n안녕\n\n".encode("utf-16")
        )
        self.assertEqual(
            find_transcript_sidecars(p)[0]["cue_samples"][0]["text"], "안녕"
        )

    def reg(self, key, name, value):
        from rapidtriage.artifacts.windows.registry.reg_export import collect_reg_export

        p = self.root / "export.reg"
        p.write_text(
            f'Windows Registry Editor Version 5.00\n\n[{key}]\n"{name}"="{value}"\n',
            encoding="utf-16",
        )
        return next(iter(collect_reg_export(p))).details

    def test_registry_runonce(self):
        from rapidtriage.artifacts.windows.registry.user_activity import (
            classify_user_activity_key,
        )

        key = r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\RunOnce"
        row = self.reg(key, "Notes", "Notes.exe")
        self.assertIn("RunOnce", classify_user_activity_key(key)["label"])
        self.assertEqual(row["persistence_values"][0]["command"], "Notes.exe")

    def test_usb_value_case(self):
        row = self.reg(
            r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Enum\USBSTOR\Disk\0123",
            "friendlyname",
            "Blue Drive",
        )
        self.assertEqual(row["usb_device"]["friendly_name"], "Blue Drive")
        self.assertIn("friendlyname", row["values"])

    def test_network_drive_values(self):
        from rapidtriage.artifacts.windows.registry.user_activity import (
            decode_user_activity_values,
        )

        row = decode_user_activity_values(
            r"HKEY_CURRENT_USER\Network\Z",
            {
                "RemotePath": r'"\\\\srv\\family"',
                "ProviderName": '"Microsoft Windows Network"',
            },
        )
        self.assertEqual(
            row["ProviderName"]["activity_value"], "Microsoft Windows Network"
        )
        self.assertEqual(row["RemotePath"]["activity_value"], r"\\srv\family")

    def test_calendar_total(self):
        self.assertEqual(self.calendar()[1].details["attendee_count"], 101)

    def test_gloda_docid_lookup(self):
        from unittest.mock import patch

        from rapidtriage.artifacts.email_clients.provider import (
            EmailClientsProvider,
            _ClientRun,
        )

        p = self.root / "global-messages-db.sqlite"
        db = self.database(p)
        db.executescript("""
        create table messages(id integer primary key,headerMessageID);
        insert into messages values(3,'lunch@example.org');
        create table messagesText_content(docid integer primary key,c0body,c1subject);
        insert into messagesText_content values(1,'a','a'),(2,'b','b'),(3,'tea','Lunch');""")
        run = _ClientRun("Thunderbird", "demo", self.root)
        with patch("rapidtriage.artifacts.email_clients.readers.MAX_SQLITE_ROWS", 2):
            EmailClientsProvider()._gloda(run, p)
        row = run.rows[0].details
        self.assertEqual((row["subject"], row["body_length"]), ("Lunch", 3))

    def test_unicode_address_delimiters(self):
        from rapidtriage.artifacts.email_clients.mail_stores import address_candidates

        self.assertEqual(
            address_candidates("Kim（bo@example.org）".encode("utf-16le")),
            ["bo@example.org"],
        )
