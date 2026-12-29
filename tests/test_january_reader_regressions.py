"""Ordinary evidence the January reader fixes lost, each beside the defect its fix was made for (``..._pair``)."""

from __future__ import annotations

import io
import json
import sqlite3
import struct
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from rapidtriage.core.models import ArtifactRecord

SID = "S-1-5-21-1-2-3-1001"
RUN_TIME = "80,3e,d5,de,b1,9d,d9,01"  # WHY: The FILETIME bytes encode 2023-05-11.


class ReaderCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve() / "evidence"
        self.root.mkdir()

    def write(self, name: str, data: str | bytes) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode())
        return path

    def reg(self, body: str) -> Path:
        return self.write("Windows Defender/export.reg", ("Windows Registry Editor Version 5.00\r\n\r\n" + body + "\r\n").encode("utf-16"))


class MessageTests(ReaderCase):
    def mobile(self, name: str, data: str) -> list[ArtifactRecord]:
        from rapidtriage.artifacts.mobile.collector.exports import collect_mobile_export

        path = self.write(name, data)
        return [row for row in collect_mobile_export(path, hint=Path(name)) if not row.artifact_type.endswith(("-source", "-summary"))]

    def test_json_message_with_empty_party_fields_is_a_row(self) -> None:
        for name, row in (
            ("export.json", {"text": "hello", "from": "", "to": "", "date": "2025-06-10 10:00:00"}),
            ("dump.json", {"body": "memo", "direction": "", "timestamp": 1750000000}),
            ("chat.json", {"message": "memo", "chatId": "", "timestamp": 1750000000}),
        ):
            with self.subTest(name=name):
                self.assertEqual([r.artifact_type for r in self.mobile(name, json.dumps([row]))], ["mobile-message"])

    def test_json_message_with_empty_party_fields_is_a_row_pair(self) -> None:
        contact = {"name": "Kim", "phone": "5551", "latitude": None, "longitude": None}
        self.assertEqual([r.artifact_type for r in self.mobile("contacts.json", json.dumps([contact]))], ["mobile-contact"])

    def test_contact_list_in_an_account_or_call_folder(self) -> None:
        for name, data in (
            ("Profile 1/contacts.csv", "UserID,Name,Phone\n1,Kim,5551\n"),
            ("call_backup/contacts.csv", "Name,Phone,Type\nKim,5551,Mobile\n"),
        ):
            with self.subTest(name=name):
                self.assertEqual([r.artifact_type for r in self.mobile(name, data)], ["mobile-contact"])

    def test_contact_list_in_an_account_or_call_folder_pair(self) -> None:
        call = self.mobile("calls.csv", "Date,Phone,Type,Name\n2025-06-10,5551,Incoming,Kim\n")
        account = self.mobile("accounts.csv", "AccountID,Email,Service\n7,a@example.org,Mail\n")
        self.assertEqual([r.artifact_type for r in (*call, *account)], ["mobile-call", "mobile-account"])

    def test_settings_object_in_a_chat_folder_is_no_message(self) -> None:
        settings = {"text": "theme", "date": "2025-06-10", "version": 1}
        self.assertEqual(self.mobile("messages/settings.json", json.dumps(settings)), [])

    def test_settings_object_in_a_chat_folder_is_no_message_pair(self) -> None:
        message = {"text": "hello", "date": "2025-06-10", "address": "5550001"}
        self.assertEqual([r.artifact_type for r in self.mobile("messages/one.json", json.dumps(message))], ["mobile-message"])

    def phone_link(self, sql: str) -> dict[str, object]:
        from rapidtriage.artifacts.windows.phone_link import WindowsPhoneLinkProvider

        base = "AppData/Local/Packages/Microsoft.YourPhone_8wekyb3d8bbwe/LocalCache/Indexed/t/System/Database/phone.db"
        path = self.write(base, b"")
        with closing(sqlite3.connect(path)) as db:
            db.executescript(
                "create table conversation(thread_id,recipient_list);"
                "create table message(message_id,thread_id,from_address,body,type,timestamp);" + sql
            )
        return next(r.details for r in WindowsPhoneLinkProvider().collect(self.root) if "message_id" in r.details)

    def test_outgoing_phone_link_message_is_not_from_the_other_side(self) -> None:
        row = self.phone_link("insert into conversation values(1,'+8210');insert into message values(1,1,'+8210','hi',2,1750000000)")
        self.assertEqual((row["sender"], row["recipient"]), ("", "+8210"))

    def test_incoming_one_to_one_message_names_the_only_participant(self) -> None:
        row = self.phone_link("insert into conversation values(1,'+8210');insert into message values(1,1,null,'hi',1,1750000000)")
        self.assertEqual(row["sender"], "+8210")

    def test_outgoing_phone_link_message_is_not_from_the_other_side_pair(self) -> None:
        row = self.phone_link("insert into conversation values(1,'+8210,+8211');insert into message values(1,1,null,'hi',1,1750000000)")
        self.assertEqual(row["sender"], "")

    def kakao(self, sql: str) -> list[str]:
        from rapidtriage.artifacts.kakaotalk_messages import (
            DatabaseResult,
            message_details,
            read_chat_messages,
        )

        path = self.root / "chatLogs_77.edb"
        with closing(sqlite3.connect(path)) as db:
            db.executescript(sql)
        rows, _ = read_chat_messages(path, remaining_rows=20)
        return [message_details(row, result=DatabaseResult(path, "t"), source_sha256="")["message_text"] for row in rows]

    LOG = "create table chatLogs(logId,chatId,authorId,type,message,sendAt);insert into chatLogs values(1,77,9,1,'hi',1750000000),(2,77,8,1,'yo',1750000001);"

    def test_friend_status_drafts_and_copies_are_no_chat_messages(self) -> None:
        for extra in (
            "create table friends(userId,nickname,message);insert into friends values(3,'Kim','my status');",
            "create table drafts(id,chat_id,text,created_at);insert into drafts values(1,77,'unsent',1750000002);",
            "create table chatLogs_bak as select * from chatLogs;",
        ):
            with self.subTest(extra=extra[:22]):
                (self.root / "chatLogs_77.edb").unlink(missing_ok=True)
                self.assertEqual(self.kakao(self.LOG + extra), ["hi", "yo"])

    def test_friend_status_drafts_and_copies_are_no_chat_messages_pair(self) -> None:
        texts = self.kakao(
            "create table chatlogs(id,chat_id,sender,type,message,sent_at);create table messages(id,sender,type,message,sent_at);"
            "insert into messages values(3,'C',1,'coffee',1750000000);"
        )
        self.assertEqual(texts, ["coffee"])

    def zoom(self, *homes: str) -> set[str]:
        from rapidtriage.artifacts.windows.messenger.provider import (
            WindowsMessengerProvider,
        )

        for name in homes:
            folder = f"{name}Documents/Zoom/2025-06-10 23.00.00 Call"
            self.write(f"{folder}/meeting_saved_chat.txt", f"23:50:00 From {name.strip('/').rpartition('/')[2] or 'root'} to Everyone:\n\thi\n")
            if name:
                (self.root / name / "AppData/Roaming/Zoom").mkdir(parents=True)
        return {r.details["sender"] for r in WindowsMessengerProvider().collect(self.root) if r.artifact_type == "chat-message"}

    def test_zoom_folder_at_the_root_does_not_hide_the_profiles(self) -> None:
        self.assertEqual(self.zoom("", "Users/kim/"), {"root", "kim"})

    def test_zoom_folder_at_the_root_does_not_hide_the_profiles_pair(self) -> None:
        self.assertEqual(self.zoom(""), {"root"})


class MailTests(ReaderCase):
    def mbox(self, *lines: str) -> int:
        from rapidtriage.artifacts._mbox import MboxReader

        data = "".join(line + "\n" for line in lines).encode()
        return len(list(MboxReader(io.BytesIO(data), message_limit=None)))

    def test_mbox_separators_with_other_dates_start_a_mail(self) -> None:
        for date in ("2025-06-10 10:00:00", "2025-06-10", "1749549600", "06/10/25 10:00:00", "Tue Jun 10 2025", "Tue Jun 10 10.00.00 2025"):
            with self.subTest(date=date):
                line = f"From a@example.test {date}"
                self.assertEqual(self.mbox(line, "Subject: one", "", "body", "", line, "Subject: two", "", "body"), 2)

    def test_mbox_separators_with_other_dates_start_a_mail_pair(self) -> None:
        envelope = "From a@example.test Tue Jun 10 10:00:00 2025"
        self.assertEqual(self.mbox(envelope, "Subject: one", "", "Hello", "", "From Monday we serve tea", "bye"), 1)

    def pst(self, header: str = "", **props: object) -> dict[str, object]:
        from rapidtriage.artifacts.email_pst.native import message_fields
        from rapidtriage.core.pst.store import PstStore
        from tests.pst_builder import PLAIN, STRING, PstBuilder, mail

        builder = PstBuilder(crypt=PLAIN)
        values = {(0x007D, STRING): header, **({(0x5D01, STRING): props["smtp"]} if "smtp" in props else {})}
        builder.message(builder.folder("Inbox"), mail("Tea", props=values))
        data = builder.build()
        store = PstStore(io.BytesIO(data), len(data))
        self.item = store.item(next(iter(store.entries())).nid)
        return message_fields(self.item, [])

    def test_pst_sender_address_survives_a_name_only_from(self) -> None:
        for header in ("From: Kim Bo\r\n", "From: Kim Bo </O=EX/OU=X/CN=KIM>\r\n"):
            with self.subTest(header=header):
                self.assertEqual(self.pst(header, smtp="kim@example.test")["sender_smtp_address"], "kim@example.test")

    def test_pst_sender_is_not_sent_by_itself(self) -> None:
        fields = self.pst("From: Kim <kim@example.test>\r\nSender: Kim <kim@example.test>\r\n")
        self.assertFalse(fields.get("sent_by"))

    def test_pst_sender_address_survives_a_name_only_from_pair(self) -> None:
        fields = self.pst("From: Team <team@example.test>\r\nSender: Kim <kim@example.test>\r\n")
        self.assertEqual((fields["sender_smtp_address"], fields["sent_by"]), ("team@example.test", "Kim <kim@example.test>"))

    def test_zoneless_date_header_does_not_replace_the_submit_time(self) -> None:
        from rapidtriage.core.pst.mail import mail_headers

        self.pst("Date: Mon, 05 Jan 2026 00:00:00\r\n")
        headers = mail_headers(self.item)
        self.assertIsNotNone(headers.date.tzinfo)
        self.assertEqual(headers.date, headers.submitted or headers.delivered)

    def test_zoneless_date_header_does_not_replace_the_submit_time_pair(self) -> None:
        from rapidtriage.core.pst.mail import mail_headers

        self.pst("Date: Mon, 05 Jan 2026 00:00:00 +0000\r\n")
        self.assertEqual(mail_headers(self.item).date.isoformat(), "2026-01-05T00:00:00+00:00")

    def test_html_blocks_and_cells_separate_words(self) -> None:
        from rapidtriage.core.pst.items import html_text

        for html, words in (
            ("<dl><dt>Name</dt><dd>Kim</dd></dl>", ["Name", "Kim"]), ("Hello<hr>World", ["Hello", "World"]),
            ("<table><tr><td>금액<td>100</table>", ["금액", "100"]), ("<header>H</header><footer>F</footer>", ["H", "F"]),
        ):
            with self.subTest(html=html):
                self.assertEqual(html_text(html).split(), words)

    def test_html_blocks_and_cells_separate_words_pair(self) -> None:
        from rapidtriage.core.pst.items import html_text

        self.assertEqual(html_text("<p>in<b>voice</b>42</p>"), "invoice42")


class PdfTests(ReaderCase):
    def pdf(self, body: str, *, font: str = "/WinAnsiEncoding", end: str = "\nendobj\n"):
        from rapidtriage.core.doc_text import extract_pdf_document_text

        def stream(text: str, meta: str = "") -> str:
            return f"<<{meta} /Length {len(text)}>>\nstream\n{text}\nendstream"

        resources = "<< /Font << /F 4 0 R >> /XObject << /Fm 6 0 R >> >>"
        objects = [
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            f"<< /Type /Page /Parent 2 0 R /Resources {resources} /Contents 5 0 R >>",
            f"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding {font} >>",
            stream(body),
            stream("BT /F 12 Tf (stamp) Tj ET", " /Type /XObject /Subtype /Form /BBox [0 0 1 1] /Resources << /Font << /F 4 0 R >> >>"),
        ]
        data = "%PDF-1.4\n" + "".join(f"{number} 0 obj\n{item}{end}" for number, item in enumerate(objects, 1))
        return extract_pdf_document_text(self.write("a.pdf", (data + "trailer\n<< /Root 1 0 R >>\n%%EOF\n").encode("latin-1")))

    @staticmethod
    def text(value: str) -> str:
        return f"BT /F 12 Tf 20 600 Td ({value}) Tj ET"

    @staticmethod
    def differences(value: str) -> str:
        return f"<< /Type /Encoding /BaseEncoding /WinAnsiEncoding /Differences [{value}] >>"

    def test_named_latin_glyphs_and_numbered_glyphs_keep_their_text(self) -> None:
        names = "128 /Euro 147 /quotedblleft /quotedblright 233 /eacute 252 /udieresis"
        result = self.pdf(self.text("caf\\351 \\223M\\374ller\\224 \\200 50"), font=self.differences(names))
        self.assertEqual(result.text.strip(), "café “Müller” € 50")
        self.assertEqual(self.pdf(self.text("ABC"), font=self.differences("65 /g1 /g2 /g3")).text.strip(), "ABC")

    def test_named_latin_glyphs_and_numbered_glyphs_keep_their_text_pair(self) -> None:
        self.assertEqual(self.pdf(self.text("ABC"), font=self.differences("65 /Z")).text.strip(), "ZBC")

    def test_object_number_right_behind_endobj(self) -> None:
        result = self.pdf(self.text("ABC"), end="\nendobj")
        self.assertEqual((result.status, result.text.strip()), ("ok", "ABC"))

    def test_object_number_right_behind_endobj_pair(self) -> None:
        self.assertEqual(self.pdf(self.text("Use endobj in PDF today")).text.strip(), "Use endobj in PDF today")

    def test_a_form_tiled_over_a_page_is_read_once(self) -> None:
        self.assertEqual(self.pdf(self.text("ABC") + "\n" + "/Fm Do\n" * 50).text.split(), ["ABC", "stamp"])

    def test_a_form_tiled_over_a_page_is_read_once_pair(self) -> None:
        self.assertEqual(self.pdf(self.text("ABC")).text.split(), ["ABC"])


class SystemTests(ReaderCase):
    def sessions(self, first: str, second: str) -> list[tuple[object, object]]:
        from rapidtriage.artifacts.windows.eventlog.logon_sessions import (
            build_logon_session_records,
        )

        def event(number: int, event_id: str, domain: str) -> ArtifactRecord:
            return ArtifactRecord(
                provider="t", artifact_type="eventlog-event", path="Security.evtx", supported=True,
                details=dict(channel="Security", event_id=event_id, record_id=number, computer="PC", user_name="bo", logon_id="0x10",
                             target_domain_name=domain, timestamp=f"2025-06-15T1{number}:00:00+00:00"),
            )

        rows = build_logon_session_records(self.root, [event(0, "4624", first), event(1, "4634", second)])
        return [(row.details["session_status"], row.details["duration_seconds"]) for row in rows]

    def test_dns_and_netbios_names_of_one_domain_pair_up(self) -> None:
        self.assertEqual(self.sessions("CORP.LOCAL", "CORP"), [("closed", 3600)])

    def test_dns_and_netbios_names_of_one_domain_pair_up_pair(self) -> None:
        self.assertEqual(len(self.sessions("LOCAL", "OFFICE")), 2)

    def mplogs(self) -> list[str]:
        from rapidtriage.artifacts.windows.eventlog.mplog import candidate_mplog_paths

        return sorted(path.relative_to(self.root).as_posix() for path in candidate_mplog_paths(self.root))

    def test_mplog_taken_out_of_its_folder_is_read(self) -> None:
        self.write("collected/MPLog-20250610-102030.log", "x")
        self.assertEqual(self.mplogs(), ["collected/MPLog-20250610-102030.log"])

    def test_mplog_taken_out_of_its_folder_is_read_pair(self) -> None:
        self.write("Player/mplog-player.log", "x")
        self.write("ProgramData/Microsoft/Windows Defender/Support/MPLog-20250610-102030.log", "x")
        self.assertEqual(self.mplogs(), ["ProgramData/Microsoft/Windows Defender/Support/MPLog-20250610-102030.log"])

    def zones(self, name: str, text: str) -> list[tuple[object, ...]]:
        from rapidtriage.artifacts.windows.system.zone_identifier import (
            collect_zone_identifier_ads,
        )

        self.write(name, text)
        return [(r.details["target_name"], r.details["zone_id"], r.details["host_url"]) for r in collect_zone_identifier_ads(self.root)]

    def test_exported_zone_stream_names_are_read(self) -> None:
        for separator in ("%3A", "_", "\uf022"):
            with self.subTest(separator=separator):
                name = f"D/a.pdf{separator}Zone.Identifier"
                rows = self.zones(name, "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://h.test/a.pdf\r\n")
                (self.root / name).unlink()
                self.assertEqual(rows, [("a.pdf", "3", "https://h.test/a.pdf")])

    def test_exported_zone_stream_names_are_read_pair(self) -> None:
        rows = self.zones("D/a.pdf.Zone.Identifier", "[ZoneTransfer]\r\nZoneId=3\r\n[Other]\r\nHostUrl=https://no.test/\r\n")
        self.assertEqual(rows, [("a.pdf", "3", "")])

    def spool(self, root: str) -> list[str]:
        from rapidtriage.artifacts.windows.system.print_spooler import (
            collect_print_spooler_artifacts,
        )

        return [Path(row.path).name for row in collect_print_spooler_artifacts(self.root / root)]

    def test_printers_folder_as_the_evidence_root(self) -> None:
        self.write("spool/PRINTERS/00002.SPL", "보고서.docx".encode("utf-16le"))
        self.assertIn("00002.SPL", self.spool("spool/PRINTERS"))

    def test_printers_folder_as_the_evidence_root_pair(self) -> None:
        # WHY: A folder name outside the evidence says nothing about its files. "tmp" keeps the /var of a Mac temporary folder out of it.
        self.write("tmp/printer case/evidence/Documents/pattern.spl", "x")
        self.assertEqual(self.spool("tmp/printer case/evidence"), [])

    def wifi(self, ssid: str) -> dict[str, object]:
        from rapidtriage.artifacts.windows.system.network import parse_wifi_profile

        profile = (
            '<?xml version="1.0"?><WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1"><name>x</name>'
            f"<SSIDConfig><SSID>{ssid}</SSID></SSIDConfig></WLANProfile>"
        )
        return parse_wifi_profile(self.write("a.xml", profile))

    def test_wifi_name_whose_bytes_are_cp949(self) -> None:
        ssid = "가게"
        self.assertEqual(self.wifi(f"<hex>{ssid.encode('cp949').hex()}</hex><name>{ssid}</name>")["ssid"], ssid)

    def test_wifi_name_whose_bytes_are_cp949_pair(self) -> None:
        self.assertEqual(self.wifi(f"<hex>{'가게'.encode().hex()}</hex><name>??</name>")["ssid"], "가게")

    def policies(self) -> list[str]:
        from rapidtriage.artifacts.windows.system.defender import (
            collect_defender_policy_artifacts,
        )

        return [entry["name"] for row in collect_defender_policy_artifacts(self.root) for entry in row.details["policy_entries"]]

    def test_defender_policy_of_an_offline_hive(self) -> None:
        self.reg('[HKEY_LOCAL_MACHINE\\OFFLINE_SOFTWARE\\Policies\\Microsoft\\Windows Defender]\r\n"DisableAntiSpyware"=dword:00000001')
        self.assertEqual(self.policies(), ["DisableAntiSpyware"])

    def test_defender_policy_of_an_offline_hive_pair(self) -> None:
        self.reg('[HKEY_LOCAL_MACHINE\\SOFTWARE\\Foo]\r\n"DisableRealtimeMonitoring"=dword:00000001')
        self.assertEqual(self.policies(), [])

    def test_bracket_lines_of_a_preference_dump_are_no_registry_keys(self) -> None:
        self.write("Defender/mppreference.txt", "[2025]\nDisableRealtimeMonitoring : True\n")
        self.assertEqual(self.policies(), ["DisableRealtimeMonitoring"])

    def test_bracket_lines_of_a_preference_dump_are_no_registry_keys_pair(self) -> None:
        self.write("Defender/mppreference.txt", "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Foo]\nDisableRealtimeMonitoring : True\n")
        self.assertEqual(self.policies(), [])


class RegistryTests(ReaderCase):
    def execution(self) -> list[ArtifactRecord]:
        from rapidtriage.artifacts.windows.execution.registry_export import (
            collect_execution_reg_exports,
        )

        return list(collect_execution_reg_exports(self.root))

    def bam(self, key: str, value: str = f"hex:{RUN_TIME},00,00,00,00,00,00,00,00") -> list[tuple[str, object]]:
        self.reg(f'[{key}\\{SID}]\r\n"C:\\\\a.exe"={value}')
        return [(row.artifact_type, row.details["timestamp"][:10]) for row in self.execution()]

    def test_bam_of_a_hive_loaded_under_another_name(self) -> None:
        rows = self.bam("HKEY_LOCAL_MACHINE\\OFFLINE_SYSTEM\\ControlSet001\\Services\\bam\\State\\UserSettings")
        self.assertEqual(rows, [("bam-entry", "2023-06-13")])

    def test_bam_of_a_hive_loaded_under_another_name_pair(self) -> None:
        # WHY: Only an account key contains these execution artifacts.
        key = "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings\\Backup"
        self.reg(f'[{key}]\r\n"C:\\\\a.exe"=hex:{RUN_TIME},00,00,00,00,00,00,00,00')
        self.assertEqual(self.execution(), [])

    def test_bam_value_cut_after_its_time(self) -> None:
        key = "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings"
        self.assertEqual(self.bam(key, f"hex:{RUN_TIME},\\"), [("bam-entry", "2023-06-13")])

    def test_bam_value_cut_after_its_time_pair(self) -> None:
        key = "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings"
        for value in (f"hex:{RUN_TIME[:-3]},\\", '"2025-01-02 03:04:05"'):
            with self.subTest(value=value):
                self.assertEqual(self.bam(key, value), [("bam-entry", "")])

    def amcache(self, key: str, values: str) -> tuple[object, object]:
        self.reg(f"[HKEY_LOCAL_MACHINE\\amcache\\Root\\{key}]\r\n{values}")
        row = self.execution()[0].details
        return row["executable_path"], row["sha1"]

    def test_numbered_values_of_an_old_amcache_file_row(self) -> None:
        self.assertEqual(self.amcache("File\\{1}\\30001", f'"15"="c:\\\\a\\\\b.exe"\r\n"101"="0000{"ab" * 20}"'), ("c:\\a\\b.exe", "ab" * 20))

    def test_numbered_values_of_an_old_amcache_file_row_pair(self) -> None:
        # WHY: A second 40-digit value need not be the file digest.
        row = self.amcache("InventoryApplicationFile\\b.exe|1", f'"LowerCaseLongPath"="c:\\\\a\\\\b.exe"\r\n"LongPathHash"="{"cd" * 20}"')
        self.assertEqual(row, ("c:\\a\\b.exe", ""))

    def activity(self, key: str) -> dict[str, str] | None:
        from rapidtriage.artifacts.windows.registry.user_activity import (
            classify_user_activity_key,
        )

        return classify_user_activity_key("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\" + key)

    def test_other_autostart_keys_are_persistence(self) -> None:
        for key in ("RunOnceEx\\0001", "RunServices", "RunServicesOnce"):
            with self.subTest(key=key):
                self.assertEqual((self.activity(key) or {}).get("category"), "persistence")

    def test_other_autostart_keys_are_persistence_pair(self) -> None:
        self.assertIn("RunOnce ", self.activity("RunOnce")["label"])
        self.assertIsNone(self.activity("Run\\AutorunsDisabled"))

    def usb(self, *instances: tuple[str, str]) -> tuple[dict[str, str], str]:
        from rapidtriage.artifacts.windows.registry.usb import match_usbstor_to_usb

        rows = [{"vid": vid, "pid": pid, "container_id": f"{{c{n}}}", "instance": f"USB\\{n}"} for n, (vid, pid) in enumerate(instances)]
        entry, method, _rivals = match_usbstor_to_usb("SER1", "", {"ser1": rows, "SER1": rows}, {}, {})
        return dict(entry), method

    def test_two_sticks_of_one_model_keep_vendor_and_product(self) -> None:
        self.assertEqual(self.usb(("0781", "5581"), ("0781", "5581")), ({"vid": "0781", "pid": "5581"}, "ambiguous-serial"))

    def test_two_sticks_of_one_model_keep_vendor_and_product_pair(self) -> None:
        self.assertNotIn("instance", self.usb(("0781", "5581"), ("0781", "5581"))[0])
        self.assertEqual(self.usb(("0781", "5581"), ("0951", "1666")), ({}, "ambiguous-serial"))

    def shimcache(self, *words: int) -> tuple[object, list[object], list[object]]:
        from rapidtriage.artifacts.windows.execution.shimcache import (
            decode_shimcache_value_data,
        )

        table, paths, start = b"", b"", 8 + len(words) * 32
        for number, low in enumerate(words):
            name = f"C:\\Windows\\{number}.exe".encode("utf-16le")
            table += struct.pack("<HHIQQII", len(name), len(name) + 2, 0, start + len(paths), 133_000_000_000_000_000, low, 0)
            paths += name + b"\0\0"
        entries, profile = decode_shimcache_value_data(struct.pack("<II", 0xBADC0FFE, len(words)) + table + paths)
        return profile.get("flag_words"), [e.get("exec_flag") for e in entries], [e.get("size_bytes") for e in entries]

    def test_vista_shimcache_execution_flags(self) -> None:
        self.assertEqual(self.shimcache(2, 0, 3)[:2], ("insertion-and-shim-flags", [True, False, True]))

    def test_vista_shimcache_execution_flags_pair(self) -> None:
        # WHY: A single small number can represent a flag or byte count.
        self.assertEqual(self.shimcache(2)[:2], ("undetermined", [None]))
        kind, _flags, sizes = self.shimcache(20480, 2, 1)
        self.assertEqual((kind, sizes), ("file-size", [20480, 2, 1]))


class WindowsSearchTests(unittest.TestCase):
    def presence(self, *, errors: int) -> object:
        from rapidtriage.artifacts.windows.search_index import (
            WindowsSearchIndexProvider,
        )
        from tests.test_parser_quality_registry import HiveWriter, Key
        from tests.test_search_index_files import (
            HELD,
            INDEX,
            extracted,
            index_image,
            indexed,
        )

        with tempfile.TemporaryDirectory() as folder:
            volume = Path(folder) / "fs"
            for name in HELD:
                (volume / name).parent.mkdir(parents=True, exist_ok=True)
                (volume / name).write_bytes(b"x")
            (volume / INDEX).parent.mkdir(parents=True)
            (volume / INDEX).write_bytes(index_image("SystemIndex_0A", "", "big", [indexed("file:C:/Users/lee/secret.txt")]))
            hive = Key("ROOT")
            hive.path(r"Microsoft\Windows NT\CurrentVersion").value("SystemRoot", 1, "C:\\Windows\0".encode("utf-16le"))
            config = volume / "Windows/System32/config"
            config.mkdir(parents=True)
            (config / "SOFTWARE").write_bytes(HiveWriter().build(hive))
            extracted(files=9, errors=errors, truncated=0)(volume)
            rows = [r for r in WindowsSearchIndexProvider().collect(volume) if "present_in_evidence" in r.details]
        return [(r.artifact_type, r.details["present_in_evidence"]) for r in rows]

    def test_whole_extraction_names_the_missing_file(self) -> None:
        self.assertEqual(self.presence(errors=0), [("windows-search-missing-file", False)])

    def test_whole_extraction_names_the_missing_file_pair(self) -> None:
        self.assertEqual(self.presence(errors=3), [("windows-search-indexed-file", None)])


class FirefoxTests(unittest.TestCase):
    FIRST, SECOND = 1750000000000000, 1750086400000000

    def started(self, ended: int) -> str:
        from rapidtriage.artifacts.windows.browser.firefox import firefox_places_reader
        from rapidtriage.artifacts.windows.browser.row_records import BrowserRowContext

        with closing(sqlite3.connect(":memory:")) as db:
            db.row_factory = sqlite3.Row
            db.executescript(f"""
            create table moz_places(id,url,title,visit_count,last_visit_date);
            insert into moz_places values(1,'https://e.test/f','T',2,{self.SECOND});
            create table moz_anno_attributes(id,name);
            insert into moz_anno_attributes values(1,'downloads/destinationFileURI'),(2,'downloads/metaData');
            create table moz_annos(id,place_id,anno_attribute_id,content,dateAdded,lastModified);
            insert into moz_annos values(1,1,1,'file:///C:/a.pdf',{self.FIRST},1),
              (2,1,2,'{{"endTime":{ended // 1000 + 5000},"state":1,"fileSize":5}}',{self.FIRST},1);
            create table moz_historyvisits(id,place_id,visit_type,visit_date);
            insert into moz_historyvisits values(1,1,7,{self.FIRST}),(2,1,7,{self.SECOND});
            """)
            context = BrowserRowContext(provider="t", user="Bo", browser="firefox", profile="p")
            rows = firefox_places_reader(context)(db, Path("db"))
            return next(r.details.get("timestamp") or "" for r in rows if r.artifact_type == "browser-download")

    def test_repeated_download_starts_at_the_last_visit_before_its_end(self) -> None:
        self.assertEqual(self.started(self.SECOND)[:10], "2025-06-16")

    def test_repeated_download_starts_at_the_last_visit_before_its_end_pair(self) -> None:
        self.assertEqual(self.started(self.FIRST)[:10], "2025-06-15")


class TriageRuleTests(ReaderCase):
    def flags(self, **kinds: list[dict[str, object]]) -> dict[str, int]:
        from rapidtriage.core.triage_rules.engine import TriageInputs, run_triage_flags

        paths = {}
        for name, rows in kinds.items():
            kind = name.replace("_", "-")
            paths[kind] = self.write(f"{kind}.json", json.dumps({"artifacts": rows, "record_count": len(rows)}))
        return run_triage_flags(TriageInputs(self.root, paths), self.root / "flags", source_label="t")["by_rule"]

    def test_vendor_update_hosts_count_as_security_hosts(self) -> None:
        from rapidtriage.core.triage_rules.antiforensics.hosts import security_token_hit

        for host in ("liveupdate.symantecliveupdate.com", "nortonlifelock.com", "esetnod32.com"):
            with self.subTest(host=host):
                self.assertIsNotNone(security_token_hit(host))

    def test_vendor_update_hosts_count_as_security_hosts_pair(self) -> None:
        from rapidtriage.core.triage_rules.antiforensics.hosts import security_token_hit

        for host in ("reset.test", "sesettings.com", "avgeek.test"):
            with self.subTest(host=host):
                self.assertIsNone(security_token_hit(host))

    TREE = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree\\"

    def tasks(self, files: list[tuple[str, str]], keys: list[tuple[str, str]]) -> int:
        task = [{"artifact_type": "task-scheduler-task", "path": p, "details": {"task_uri": f"\\{n}", "source_path": p}} for p, n in files]
        tree = [
            {"artifact_type": "registry-key-tree-node", "path": p,
             "details": {"source_path": p, "key_path": self.TREE + n, "value_names": ["Id", "SD"]}}
            for p, n in keys
        ]
        by_rule = self.flags(windows_system=task, windows_registry=tree)
        return sum(count for rule, count in by_rule.items() if "task" in rule)

    def test_detached_tasks_folder_matches_the_only_installation(self) -> None:
        hive = "/ev/C/Windows/System32/config/SOFTWARE"
        self.assertEqual(self.tasks([("/ev/Tasks/A", "A")], [(hive, "A")]), 0)

    def test_detached_tasks_folder_matches_the_only_installation_pair(self) -> None:
        first, second = "/ev/C/Windows/System32/", "/ev/D/Windows/System32/"
        crossed = self.tasks([(first + "Tasks/A", "A"), (second + "Tasks/B", "B")], [(first + "config/SOFTWARE", "B"), (second + "config/SOFTWARE", "A")])
        self.assertGreater(crossed, 0)

    def volume(self, *serials: str) -> bool:
        boot = bytearray(512)
        boot[3:11], boot[72:76] = b"NTFS    ", bytes.fromhex("78563412")
        events = [
            {"artifact_type": "eventlog-event", "details": {
                "channel": "Microsoft-Windows-Partition/Diagnostic", "event_id": 1006,
                "event_data": {"BusType": "7", "Vbr0": boot.hex(), "SerialNumber": serial}}}
            for serial in serials
        ]
        link = {"artifact_type": "recent-shortcut", "details": {"target_path": "E:/a.txt", "drive_type": 2, "volume_serial_number": "12345678"}}
        return "usb.cross_match" in self.flags(eventlog=events, recent_files=[link])

    def test_event_without_a_serial_does_not_cancel_the_volume_match(self) -> None:
        self.assertTrue(self.volume("", "A1"))

    def test_event_without_a_serial_does_not_cancel_the_volume_match_pair(self) -> None:
        self.assertFalse(self.volume("A1", "B1"))


if __name__ == "__main__":
    unittest.main()
