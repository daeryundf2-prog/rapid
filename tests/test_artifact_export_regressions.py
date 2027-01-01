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

    def zoom(self):
        from rapidtriage.artifacts.windows.messenger.provider import (
            WindowsMessengerProvider,
        )

        p = self.root / "Documents/Zoom/2025-06-10 23.00.00 Study/meeting_saved_chat.txt"
        p.parent.mkdir(parents=True)
        p.write_text(
            "23:50:00 From Bo to Everyone:\n\t<b>hi</b> &copy;\n00:05:00 From Yu : ok\n",
            encoding="utf-8-sig",
            newline="",
        )
        return [r.details for r in WindowsMessengerProvider().collect(self.root) if r.artifact_type == "chat-message"]

    def test_zoom_without_installation(self):
        self.assertEqual(len(self.zoom()), 2)

    def test_the_folder_of_the_evidence_is_no_zoom_user(self):
        top = self.root
        for folder, user in (("filesystem", ""), ("Users/kim", "kim")):
            with self.subTest(folder=folder):
                self.root = top / folder
                self.assertEqual({row["user"] for row in self.zoom()}, {user})

    def test_zoom_folder_at_the_root_does_not_hide_the_profiles(self):
        log = self.root / "Users/kim/Documents/Zoom/2025-06-10 23.00.00 Call/meeting_saved_chat.txt"
        log.parent.mkdir(parents=True)
        log.write_text("23:50:00 From Kim to Everyone:\n\thi\n", encoding="utf-8")
        (self.root / "Users/kim/AppData/Roaming/Zoom").mkdir(parents=True)
        self.assertEqual({row["sender"] for row in self.zoom()}, {"Bo", "Yu", "Kim"})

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
        return [r.details for r in WindowsMessengerProvider().collect(self.root) if r.artifact_type == "chat-message"]

    def test_skype_uppercase_columns(self):

        rows = self.skype()
        self.assertEqual(len(rows), 3)
        self.assertEqual((rows[0]["direction"], rows[0]["conversation_title"]), ("outgoing", "Lunch"))
        self.assertEqual(rows[1]["deleted_state"], "deleted-in-app")

    def firefox(self):
        from rapidtriage.artifacts.windows.browser.firefox import firefox_places_reader
        from rapidtriage.artifacts.windows.browser.row_records import BrowserRowContext

        ctx = BrowserRowContext(provider="test", user="Bo", browser="firefox", profile="default")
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
        return next(r.details for r in firefox_places_reader(ctx)(c, Path("db")) if r.artifact_type == "browser-download")

    def phone(self):
        from rapidtriage.artifacts.windows.phone_link import WindowsPhoneLinkProvider

        root = self.root
        base = root / "AppData/Local/Packages/Microsoft.YourPhone_8wekyb3d8bbwe/LocalCache/Indexed/test/System/Database"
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
        return {r.details.get("message_id", r.artifact_type): r.details for r in WindowsPhoneLinkProvider().collect(root)}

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
        return [(x.details["session_status"], x.details["duration_seconds"]) for x in rows]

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
        return [message_details(row, result=DatabaseResult(p, "test"), source_sha256="") for row in rows]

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
        p.write_bytes((data + x + f"trailer\n<< /Size 9 /Root 1 0 R >>\nstartxref\n{len(data)}\n%%EOF\n").encode())
        r = extract_pdf_document_text(p)
        self.assertEqual(r.status, "ok")
        return r.text

    def test_firefox_target_name(self):
        self.assertEqual(self.firefox()["file_name"], "June final.pdf")

    def chrome(self):
        from rapidtriage.artifacts.windows.browser.chromium_history import (
            chromium_history_row_reader,
        )
        from rapidtriage.artifacts.windows.browser.row_records import BrowserRowContext

        c = self.database(":memory:")
        c.row_factory = sqlite3.Row
        ctx = BrowserRowContext(provider="test", user="Bo", browser="chrome", profile="default")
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
        return {(r.artifact_type, r.details["source_row_id"]): r.details for r in chromium_history_row_reader(ctx)(c, Path("db"))}

    def test_capitalized_visits(self):
        self.assertIn(("browser-visit", 11), self.chrome())

    def test_column_names_of_a_sync_database_keep_their_case(self):
        from rapidtriage.artifacts.windows.browser.cloud_sync import (
            sqlite_sync_schema_inventory,
        )
        from rapidtriage.core.sqlite_snapshot import DatabaseCopy

        path = self.root / "sync.db"
        database = self.database(path)
        database.executescript("create table Files(FileName, LastRunTime)")
        (table,) = sqlite_sync_schema_inventory(path, database_copy=DatabaseCopy())["tables"]
        self.assertEqual(table["columns"], ["FileName", "LastRunTime"])

    def test_download_text_flags(self):
        row = self.chrome()["browser-download", 2]
        self.assertEqual(row["danger_type_name"], "")
        self.assertIs(row["opened"], False)

    def test_download_origin(self):
        row = self.chrome()["browser-download", 2]
        self.assertEqual((row["source_url"], row["tab_url"]), ("", "https://example.org/page"))

    def test_phone_link_time_fallback(self):
        self.assertEqual(self.phone()["2"]["timestamp"], "2025-06-15T15:06:41+00:00")

    def test_read_flag(self):
        self.assertEqual(self.phone()["4"]["read_state"], "읽음")

    def test_named_mms_parts(self):
        self.assertEqual(self.phone()["5"]["attachments"], ["list.txt", "map.png"])

    def test_direct_contact_email(self):
        self.assertEqual(self.phone()["phone-link-contact"]["email"], "bo@example.test")

    def test_logon_case_and_padding(self):
        self.assertEqual(self.sessions("pc", "bo", "0x000010", "LOCAL"), [("closed", 3600)])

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

    def reg(self, key, name, value):
        from rapidtriage.artifacts.windows.registry.reg_export import collect_reg_export

        p = self.root / "export.reg"
        p.write_text(
            f'Windows Registry Editor Version 5.00\n\n[{key}]\n"{name}"="{value}"\n',
            encoding="utf-16",
        )
        return next(iter(collect_reg_export(p))).details

    def test_usb_value_case(self):
        row = self.reg(
            r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Enum\USBSTOR\Disk\0123",
            "friendlyname",
            "Blue Drive",
        )
        self.assertEqual(row["usb_device"]["friendly_name"], "Blue Drive")
        self.assertIn("friendlyname", row["values"])
