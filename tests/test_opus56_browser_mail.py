"""Regression tests for the browser, mail, cloud, memory and small-app collectors (synthetic inputs only)."""

from __future__ import annotations

import base64
import builtins
import contextlib
import hashlib
import json
import math
import os
import sqlite3
import struct
import tempfile
import unittest
import zipfile
from collections.abc import Iterator
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts import (
    cloud_sync,
    generic,
    linux,
    macos,
    media,
    memory,
)
from rapidtriage.artifacts import email as mail
from rapidtriage.artifacts.ai_agent_records import clean
from rapidtriage.artifacts.windows import browser
from rapidtriage.artifacts.windows.messenger import WindowsMessengerProvider
from rapidtriage.core import sqlite_wal
from rapidtriage.core.sqlite_snapshot import open_sqlite_snapshot
from tests import messenger_fixtures as fx

BAD_DATE_PLIST = b'<?xml version="1.0"?><plist version="1.0"><dict><key>d</key><date>zz</date></dict></plist>'


def of_type(records, artifact_type: str) -> list[dict[str, object]]:
    return [record.details for record in records if record.artifact_type == artifact_type]


def limits(records) -> list[dict[str, object]]:
    return [row for row in of_type(records, "collection-error") if row.get("truncated")]


def unparsed(records) -> list[dict[str, object]]:
    return [row for row in of_type(records, "collection-error") if row.get("parser_error") and row.get("reason") != "unreadable"]


@contextlib.contextmanager
def unreadable(*targets: Path) -> Iterator[None]:
    """Every open of ``targets`` fails, as for a file another Windows program holds locked."""
    names = {os.path.realpath(target) for target in targets}
    path_open, plain_open = Path.open, builtins.open

    def refuse(target) -> None:
        if isinstance(target, (str, os.PathLike)) and os.path.realpath(target) in names:
            raise PermissionError(13, "Permission denied", os.fspath(target))

    def fake_path_open(self, *args, **kwargs):
        refuse(self)
        return path_open(self, *args, **kwargs)

    def fake_open(target, *args, **kwargs):
        refuse(target)
        return plain_open(target, *args, **kwargs)

    with mock.patch.object(Path, "open", fake_path_open), mock.patch.object(builtins, "open", fake_open):
        yield


class TempRootCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()

    def write(self, relative: str, data: bytes | str) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode())
        return path

    def database(self, relative: str, script: str, rows: tuple[str, list] | None = None) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(path)
        try:
            # WHY: Debian and Ubuntu build SQLite with secure_delete on, which zeroes the freed evidence bytes.
            connection.execute("PRAGMA secure_delete=OFF")
            connection.executescript(script)
            if rows:
                connection.executemany(*rows)
            connection.commit()
        finally:
            connection.close()
        return path

    def damage_page_holding(self, path: Path, marker: bytes, page_size: int) -> None:
        data = bytearray(path.read_bytes())
        page = data.index(marker) // page_size
        data[page * page_size : (page + 1) * page_size] = b"\xff" * page_size
        path.write_bytes(data)


class SnapshotTests(TempRootCase):
    def test_one_undecodable_title_does_not_hide_the_other_rows(self) -> None:
        path = self.database(
            "h.db", "CREATE TABLE u(id, t TEXT); INSERT INTO u VALUES (1, 'ok'), (2, CAST(x'b0a1ff' AS TEXT)), (3, 'last');"
        )
        with open_sqlite_snapshot(path) as connection:
            rows = [tuple(row) for row in connection.execute("SELECT id, t FROM u ORDER BY id")]
        self.assertEqual([row[0] for row in rows], [1, 2, 3])
        self.assertIn("\ufffd", rows[1][1])


class SqliteWalTests(TempRootCase):
    def test_deleted_rows_survive_a_freelist_of_more_than_ten_trunk_pages_and_limits_are_named(self) -> None:
        path = self.database(
            "b.db", "PRAGMA page_size=512; CREATE TABLE u(id INTEGER PRIMARY KEY, a TEXT);",
            ("INSERT INTO u VALUES (?, ?)", [(index, f"deleted-{index}" + "z" * 60) for index in range(12000)]),
        )
        self.database("b.db", "DELETE FROM u;")
        self.assertEqual(len(sqlite_wal.sqlite_freelist_deleted_table_rows(path)), 20)
        disclosed = limits(browser.collect_sqlite_deleted_record_rows(provider="p", source_path=path))
        self.assertEqual(len(disclosed), 1)
        self.assertIn("rows", disclosed[0]["limits_reached"])
        self.assertIn("freelist-trunk-pages", disclosed[0]["limits_reached"])

    def test_a_scan_that_read_everything_names_no_limit(self) -> None:
        path = self.database(
            "c.db", "PRAGMA page_size=512; CREATE TABLE u(id INTEGER PRIMARY KEY, a TEXT);",
            ("INSERT INTO u VALUES (?, ?)", [(index, f"row-{index}" + "z" * 90) for index in range(12)]),
        )
        self.database("c.db", "DELETE FROM u;")
        records = list(browser.collect_sqlite_deleted_record_rows(provider="p", source_path=path))
        self.assertTrue(records)
        self.assertEqual({record.artifact_type for record in records}, {"sqlite-deleted-record"})

    def test_wal_preview_decodes_utf16_and_names_its_limits(self) -> None:
        path = self.root / "w.db"
        connection = sqlite3.connect(path, isolation_level=None)
        self.addCleanup(connection.close)
        connection.executescript("PRAGMA encoding='UTF-16le'; PRAGMA journal_mode=WAL; CREATE TABLE t(a TEXT);")
        for index in range(5):
            connection.execute("INSERT INTO t VALUES (?)", (f"방문 {index}",))
        whole = sqlite_wal.build_sqlite_wal_preview(database_path=path, tool_resolver=lambda _name: None)
        self.assertIn("방문 4", json.dumps(whole["wal"], ensure_ascii=False))
        self.assertEqual(whole["recovery_scope"]["deleted_record_scan_limits"], [])
        cut = sqlite_wal.build_sqlite_wal_preview(database_path=path, max_frames=2, tool_resolver=lambda _name: None)
        self.assertEqual(cut["recovery_scope"]["deleted_record_scan_limits"], ["frame-preview-limit-reached"])


class EmailTests(TempRootCase):
    def rows(self, name: str, data: bytes) -> list[dict[str, object]]:
        return [record.details for record in mail.sources.collect_email_path(self.write(name, data))]

    def multipart(self, *parts: bytes) -> bytes:
        head = b"From: a@b.c\r\nSubject: s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n"
        return head + b"".join(b"--B\r\n" + part + b"\r\n" for part in parts) + b"--B--\r\n"

    def test_signature_image_alone_does_not_raise_the_attachment_flag(self) -> None:
        image = b"Content-Type: image/png\r\nContent-ID: <logo>\r\n%sContent-Transfer-Encoding: base64\r\n\r\niVBORw0KGgo="
        for disposition, flagged in ((b"", False), (b"Content-Disposition: inline\r\n", False),
                                     (b'Content-Disposition: attachment; filename="a.png"\r\n', True)):
            with self.subTest(disposition=disposition):
                row = self.rows("sig.eml", self.multipart(b"Content-Type: text/html\r\n\r\n<img src=cid:logo>", image % disposition))[0]
                self.assertEqual(row["attachment_count"], 1)
                self.assertEqual("email-attachments" in row["risk_flags"], flagged)

    def test_body_line_starting_with_from_is_not_a_message(self) -> None:
        separator = b"From a@b Mon Jan  1 00:00:00 2024\n"
        rows = self.rows("a.mbox", separator + b"Subject: one\n\nhello\nFrom now on we meet at 5\nbye\n\n" + separator + b"Subject: two\n\nx\n")
        self.assertEqual([row["subject"] for row in rows if "subject" in row], ["one", "two"])


class LinuxTests(TempRootCase):
    def collect(self, files: dict[str, bytes | str]) -> list:
        self.write("etc/passwd", "kim:x:1000:1000::/home/kim:/bin/bash\n")
        for name, data in files.items():
            self.write(name, data)
        return list(linux.LinuxSystemArtifactsProvider().collect(self.root))

    def test_links_out_of_the_evidence_are_not_followed(self) -> None:
        with tempfile.TemporaryDirectory() as outside_name:
            outside = Path(outside_name)
            (outside / "own.service").write_text("[Service]\nExecStart=/examiner/tool\n", encoding="utf-8")
            (outside / "config.v2.json").write_text('{"Name": "/examiner-container"}', encoding="utf-8")
            units, containers = self.root / "etc/systemd/system", self.root / "var/lib/docker/containers"
            units.mkdir(parents=True)
            containers.mkdir(parents=True)
            (units / "own.service").symlink_to(outside / "own.service")
            (containers / "abc").symlink_to(outside, target_is_directory=True)
            records = self.collect({"etc/systemd/system/real.service": "[Service]\nExecStart=/opt/real\n"})
        text = str([record.details for record in records])
        self.assertIn("/opt/real", text)
        self.assertNotIn("examiner", text)


class MemoryTests(TempRootCase):
    def dump(self, data: bytes) -> dict[str, object]:
        return memory.dump_record.collect_memory_dump_indicators(self.write("a.mem", data)).details

    def test_recovery_key_after_many_urls_is_found(self) -> None:
        urls = b"".join(b"http://example.com/page%d \0" % index for index in range(200))
        pivots = self.dump(urls + bytes(3_000_000) + b" " + b"-".join([b"135795"] * 8) + b" \0")["indicator_pivots"]
        self.assertIn("bitlocker-recovery-key", {pivot["type"] for pivot in pivots})

    def test_previews_hold_no_address_or_url_token(self) -> None:
        details = self.dump(bytes(50) + b"hello secretperson@example.com https://a.example/x?access_token=TOPSECRET bye\0" + bytes(50))
        self.assertTrue(details["indicator_pivots"])
        text = json.dumps(details, ensure_ascii=False)
        self.assertNotIn("secretperson@example.com", text)
        self.assertNotIn("TOPSECRET", text)

    def test_utf16_volatility_export_and_nested_tree(self) -> None:
        rows = [{"PID": 4, "PPID": 0, "ImageFileName": "System",
                 "__children": [{"PID": 100, "PPID": 4, "ImageFileName": "evil.exe", "__children": []}]}]
        self.write("pstree.json", json.dumps(rows).encode("utf-16"))
        self.write("cmdline.json", '[{"PID":1')
        records = list(memory.MemoryVolatilityProvider().collect(self.root))
        self.assertEqual([record.details["pid"] for record in records if Path(record.path).name == "pstree.json"], ["4", "100"])
        self.assertEqual([Path(row["source_path"]).name for row in unparsed(records)], ["cmdline.json"])

    def test_damaged_minidump_stream_leaves_the_others(self) -> None:
        # WHY: MINIDUMP_HEADER, two directory entries, then a SystemInfo stream cut by the end of the file format's data.
        header = struct.pack("<4sIIIIIQ", b"MDMP", 0xA793, 2, 32, 0, 1_700_000_000, 0)
        exception = struct.pack("<IIIIQQ", 1, 0, 0xC0000005, 0, 0, 0x1000) + bytes(136)
        directory = struct.pack("<IIIIII", 6, len(exception), 56, 7, 56, 56 + len(exception))
        parsed = memory.parse_minidump(self.write("a.dmp", header + directory + exception))
        self.assertEqual(parsed["status"], "parsed")
        self.assertEqual(parsed["damaged_streams"], ["SystemInfo"])
        self.assertTrue(parsed["exception"])

CHROME = "AppData/Local/Google/Chrome/User Data/Default"
COOKIES = "CREATE TABLE cookies(creation_utc INTEGER, host_key TEXT, name TEXT, path TEXT, expires_utc INTEGER);"


class BrowserTests(TempRootCase):
    def collect(self) -> list:
        return list(browser.WindowsBrowserArtifactsProvider().collect(self.root))

    def test_damaged_page_keeps_the_rows_before_it(self) -> None:
        path = self.database(
            f"Users/kim/{CHROME}/History",
            "PRAGMA page_size=1024; CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count, typed_count, last_visit_time, hidden);",
            ("INSERT INTO urls VALUES (?, ?, ?, 1, 0, 13350000000000000, 0)",
             [(index, f"https://e.example/{index:04d}", "t" * 100) for index in range(1, 301)]),
        )
        self.damage_page_holding(path, b"https://e.example/0200", 1024)
        records = self.collect()
        self.assertGreater(len(of_type(records, "browser-history")), 100)
        self.assertTrue(of_type(records, "browser-parse-error"))

    def test_both_cookie_databases_are_read(self) -> None:
        for name, host in (("Network/Cookies", "new.example"), ("Cookies", "old.example")):
            self.database(f"Users/kim/{CHROME}/{name}", COOKIES + f"INSERT INTO cookies VALUES (13350000000000000, '{host}', 'n', '/', 0);")
        self.assertEqual({row["host"] for row in of_type(self.collect(), "browser-cookie")}, {"new.example", "old.example"})

    def test_ai_export_limits_are_disclosed(self) -> None:
        rows = [{"role": "user", "content": f"hello there {index}"} for index in range(browser.constants.MAX_AI_CONVERSATION_ROWS + 5)]
        self.write("chatgpt.json", json.dumps(rows))
        (record,) = browser.collect_ai_service_export_artifacts(self.root)
        self.assertTrue(record.details["conversation_row_limit_reached"])
        with mock.patch.object(browser.ai_exports, "MAX_AI_EXPORT_FILE_BYTES", 100):
            self.assertEqual([row["file_byte_limit"] for row in limits(browser.collect_ai_service_export_artifacts(self.root))], [100])


class GenericDocumentTests(TempRootCase):
    def office_file(self, name: str, parts: dict[str, bytes | str]) -> Path:
        with zipfile.ZipFile(self.root / name, "w", zipfile.ZIP_DEFLATED) as archive:
            for part, data in parts.items():
                archive.writestr(part, data)
        return self.root / name

    def documents(self) -> dict[str, dict[str, object]]:
        return {Path(row["source_path"]).name: row
                for row in of_type(generic.collect_document_metadata_risk(self.root), "document-metadata-risk")}

    def test_encrypted_and_damaged_parts_do_not_end_the_provider(self) -> None:
        parts = {"[Content_Types].xml": "<a/>", "docProps/core.xml": "<a><creator>kim</creator></a>"}
        encrypted = self.office_file("locked.docx", parts)
        data = bytearray(encrypted.read_bytes())
        for signature, flags in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            position = data.find(signature)
            while position >= 0:
                data[position + flags] |= 1
                position = data.find(signature, position + 4)
        encrypted.write_bytes(data)
        damaged = self.office_file("damaged.docx", {**parts, "docProps/app.xml": "<a><Company>acme</Company></a>"})
        data = bytearray(damaged.read_bytes())
        start = data.index(b"docProps/core.xml") + len(b"docProps/core.xml")
        data[start : start + 12] = b"\xff" * 12
        damaged.write_bytes(data)
        self.office_file("z.docx", parts)
        rows = self.documents()
        self.assertTrue(rows["locked.docx"]["encrypted"])
        self.assertEqual(rows["damaged.docx"]["company"], "acme")
        self.assertEqual(rows["z.docx"]["author"], "kim")

    def test_metadata_and_digest_come_from_the_same_bytes(self) -> None:
        path = self.office_file("a.docx", {"[Content_Types].xml": "<a/>", "docProps/core.xml": "<a><creator>kim</creator></a>"})
        with mock.patch.object(generic.values, "compute_hashes", side_effect=AssertionError("second read of the evidence")):
            row = self.documents()["a.docx"]
        self.assertEqual((row["author"], row["source_hashes"]["sha256"]), ("kim", hashlib.sha256(path.read_bytes()).hexdigest()))


class GenericSqliteTests(TempRootCase):
    def sticky(self, script: str, rows: tuple[str, list] | None = None) -> list:
        return list(generic.sticky_notes.collect_sticky_notes_sqlite(self.database("plum.sqlite", script, rows)))

    def recovered(self, records: list, word: str) -> list[str]:
        texts = [str(row["text_preview"]) for row in of_type(records, "sticky-note-recovery-candidate")]
        return [text for text in texts if word in text]

    def test_filetime_webkit_and_core_data_times(self) -> None:
        self.assertEqual(generic.values.normalize_sqlite_time(133_444_736_000_000_000), "2023-11-14T22:13:20+00:00")
        self.assertEqual(generic.values.normalize_sqlite_time(13_344_473_600_000_000), "2023-11-14T22:13:20+00:00")
        self.assertEqual(generic.values.normalize_sqlite_time(721_692_800.0, core_data=True), "2023-11-14T22:13:20+00:00")
        self.assertEqual(generic.values.normalize_sqlite_time(1_700_000_000), "2023-11-14T22:13:20+00:00")

    def test_core_data_table_of_a_desktop_ai_app(self) -> None:
        self.database(
            "Library/Application Support/ChatGPT/chat.db",
            "CREATE TABLE ZMESSAGE(Z_PK INTEGER PRIMARY KEY, ZROLE TEXT, ZCONTENT TEXT, ZCREATED REAL);"
            "INSERT INTO ZMESSAGE VALUES (1, 'user', 'hello my question', 721692800.0);",
        )
        (row,) = of_type(generic.desktop_ai.collect_desktop_ai_app_inventory(self.root), "desktop-ai-conversation-candidate")
        self.assertEqual((row["created_at"], row["rowid"]), ("2023-11-14T22:13:20+00:00", 1))

    def test_live_notes_past_the_row_limit_are_disclosed_and_not_reported_as_deleted(self) -> None:
        notes = [(index, f"note number {index} about the weekly plan") for index in range(1, 9)]
        with mock.patch.object(generic.sticky_notes, "STICKY_NOTE_ROW_LIMIT", 5):
            records = self.sticky("CREATE TABLE Note(Id INTEGER PRIMARY KEY, Text TEXT);", ("INSERT INTO Note VALUES (?, ?)", notes))
        self.assertEqual(len(of_type(records, "sticky-note")), 5)
        self.assertEqual(self.recovered(records, "weekly plan"), [])
        self.assertEqual([row["rows_read"] for row in limits(records)], [5])

    def test_exactly_full_limits_are_not_called_partial(self) -> None:
        notes = [(index, f"note number {index} about the weekly plan") for index in range(1, 6)]
        with mock.patch.object(generic.sticky_notes, "STICKY_NOTE_ROW_LIMIT", 5):
            records = self.sticky("CREATE TABLE Note(Id INTEGER PRIMARY KEY, Text TEXT);", ("INSERT INTO Note VALUES (?, ?)", notes))
        self.assertEqual((len(of_type(records, "sticky-note")), limits(records)), (5, []))

    def test_recovery_candidate_limit_is_disclosed(self) -> None:
        path = self.database(
            "plum.sqlite", "PRAGMA page_size=1024; CREATE TABLE Note(Id INTEGER PRIMARY KEY, Text TEXT);",
            ("INSERT INTO Note VALUES (?, ?)", [(index, f"note number {index} about the weekly plan " + "z" * 300) for index in range(200)]),
        )
        self.database("plum.sqlite", "DELETE FROM Note WHERE Id > 0;")
        records = list(generic.sticky_notes.collect_sticky_notes_sqlite(path))
        self.assertEqual(len(of_type(records, "sticky-note-recovery-candidate")), generic.constants.STICKY_NOTE_RECOVERY_LIMIT)
        self.assertEqual([row["limit_kind"] for row in limits(records)], ["sticky-note-recovery"])

    def test_damaged_table_and_row_limits_of_ai_databases_are_disclosed(self) -> None:
        for relative, collect in (
            ("AppData/Roaming/ChatGPT/chat.db", generic.desktop_ai.collect_desktop_ai_app_inventory),
            (".ollama/history.db", generic.collect_local_llm_inventory),
        ):
            with self.subTest(relative=relative):
                path = self.database(
                    relative, "PRAGMA page_size=1024; CREATE TABLE messages(id INTEGER PRIMARY KEY, role TEXT, content TEXT);",
                    ("INSERT INTO messages VALUES (?, 'user', ?)", [(index, f"question {index:04d} " + "x" * 90) for index in range(300)]),
                )
                self.assertEqual([row["row_limit"] for row in limits(collect(self.root))], [200])
                self.damage_page_holding(path, b"question 0100", 1024)
                self.assertEqual([row["source_table"] for row in unparsed(collect(self.root))], ["messages"])

    def test_message_tables_past_the_table_limit_are_disclosed(self) -> None:
        tables = "".join(f"CREATE TABLE a{index:02d}(k);" for index in range(generic.constants.DESKTOP_AI_TABLE_LIMIT))
        self.database("AppData/Roaming/ChatGPT/chat.db", tables + "CREATE TABLE messages(role TEXT, content TEXT);")
        (row,) = limits(generic.desktop_ai.collect_desktop_ai_app_inventory(self.root))
        self.assertEqual((row["table_limit"], row["table_count"]), (generic.constants.DESKTOP_AI_TABLE_LIMIT, generic.constants.DESKTOP_AI_TABLE_LIMIT + 1))

    def test_ai_product_is_read_from_the_evidence_path_only(self) -> None:
        self.write("AppData/ollama/claude case/evidence/notes/plan.json", '{"chat": "a line of plain text"}')
        root = self.root / "AppData/ollama/claude case/evidence"
        self.assertEqual(list(generic.collect_local_llm_inventory(root)), [])
        self.assertEqual(list(generic.desktop_ai.collect_desktop_ai_app_inventory(root)), [])
        self.write("AppData/ollama/claude case/evidence/.ollama/history.json", '{"chat": "a line of plain text"}')
        (row, *_rest) = of_type(generic.collect_local_llm_inventory(root), "local-llm-artifact")
        self.assertEqual(row["product_hint"], "Ollama")


class MacOsTests(TempRootCase):
    def collect(self) -> list:
        return list(macos.MacOsSystemArtifactsProvider().collect(self.root))

    def tcc(self, home: str) -> Path:
        return self.database(
            f"{home}Library/Application Support/com.apple.TCC/TCC.db",
            "CREATE TABLE access(service, client, auth_value); INSERT INTO access VALUES ('kTCCServiceCamera', 'a', 2);",
        )

    def test_home_folder_as_root_gives_each_row_once(self) -> None:
        self.tcc("")
        self.write("Library/LaunchAgents/a.plist", BAD_DATE_PLIST.replace(b"<date>zz</date>", b"<string>x</string>"))
        self.write("Library/LaunchDaemons/d.plist", BAD_DATE_PLIST.replace(b"<date>zz</date>", b"<string>x</string>"))
        records = self.collect()
        self.assertEqual([row["scope"] for row in of_type(records, "macos-tcc-permission")], ["user"])
        self.assertEqual([(row["label"], row["owner"]) for row in of_type(records, "macos-launch-agent")],
                         [("a", self.root.name), ("d", "system")])
        (self.root / "System" / "Library").mkdir(parents=True)
        self.assertEqual([row["scope"] for row in of_type(self.collect(), "macos-tcc-permission")], ["system"])


class AiAgentTests(TempRootCase):
    def test_slack_browser_and_stripe_tokens_are_masked(self) -> None:
        for secret in ("xoxc-1234567890-abcdefghij", "xoxd-AbC%2Bdef%2Fghi%3D%3D", "xoxe-1-abcdef", "sk_live_abcdefghijklmnop1234",
                       "rk_test_abcdefghijklmnop1234", "xoxb-1234-abcd"):
            with self.subTest(secret=secret):
                self.assertEqual(clean(f"value {secret} end").replace("[가림]", "*"), "value * end")
        self.assertEqual(clean("task_live_view and sk_live_ stay"), "task_live_view and sk_live_ stay")


class MessengerTests(TempRootCase):
    def setUp(self) -> None:
        super().setUp()
        self.home = self.root / "Users" / "kim"

    def collect(self) -> list:
        return list(WindowsMessengerProvider().collect(self.root))

    def skype(self, count: int) -> Path:
        return self.database(
            "Users/kim/AppData/Roaming/Skype/kim/main.db",
            "PRAGMA page_size=1024; CREATE TABLE Messages(id INTEGER PRIMARY KEY, convo_id, author, body_xml, timestamp);",
            ("INSERT INTO Messages VALUES (?, 1, 'a', ?, ?)",
             [(index, f"msg {index:04d} " + "x" * 200, 1_700_000_000 + index) for index in range(count)]),
        )

    def test_damaged_page_keeps_earlier_messages_and_is_reported(self) -> None:
        self.damage_page_holding(self.skype(200), b"msg 0100", 1024)
        records = self.collect()
        self.assertGreater(len(of_type(records, "chat-message")), 50)
        (error,) = of_type(records, "chat-parse-error")
        self.assertEqual(error["source_format"], "sqlite")
        (inventory,) = of_type(records, "chat-app-inventory")
        self.assertEqual((inventory["parse_error_count"], inventory["stores"][0]["read_error_count"]), (1, 1))

    def test_unreadable_store_is_an_error_not_an_empty_database(self) -> None:
        skype = self.skype(1)
        wechat = self.write("Users/kim/Documents/WeChat Files/wxid_a/Msg/MicroMsg.db", b"\x8a" * 4096)
        with unreadable(skype, wechat):
            records = self.collect()
        self.assertEqual({row["source_path"] for row in of_type(records, "chat-parse-error")}, {str(skype), str(wechat)})
        stores = [store for row in of_type(records, "chat-app-inventory") for store in row["stores"]]
        self.assertEqual({store["status"] for store in stores if store["path"] in {str(skype), str(wechat)}}, {"parse-error"})

    def test_one_locked_file_leaves_the_rest_of_the_store(self) -> None:
        def message(text: str) -> bytes:
            value = json.dumps({"text": text, "ts": "1700000000.000100", "user": "U1", "channel": "C1"}).encode()
            return fx.leveldb_log([fx.write_batch(1, [(b"k", value)])])

        store = "Users/kim/AppData/Roaming/Slack/IndexedDB/a.leveldb"
        locked = self.write(f"{store}/000001.log", message("locked away"))
        self.write(f"{store}/000003.log", message("still here"))
        with unreadable(locked):
            records = self.collect()
        self.assertEqual([row["message_text"] for row in of_type(records, "chat-message")], ["still here"])
        self.assertEqual([row["source_path"] for row in of_type(records, "chat-parse-error")], [str(locked)])

    def test_zoom_offsets_are_bytes_of_the_file(self) -> None:
        data = b"\xef\xbb\xbf10:00:00 From Kim to Everyone:\r\n\tbad \xff byte\r\n10:00:05 From \xec\x9d\xb4 to Everyone:\r\n\thi\r\n"
        self.write("Users/kim/Documents/Zoom/2024-03-01 10.00.00 Sync 1/meeting_saved_chat.txt", data)
        self.write("Users/kim/AppData/Roaming/Zoom/Zoom.exe", b"MZ")
        rows = of_type(self.collect(), "chat-message")
        self.assertEqual([(row["sender"], row["message_text"]) for row in rows], [("Kim", "bad \ufffd byte"), ("이", "hi")])
        self.assertEqual([row["source_offset"] for row in rows], [0, data.index(b"10:00:05")])


class CloudSyncTests(TempRootCase):
    def test_deeply_nested_stub_is_reported_and_the_next_one_read(self) -> None:
        self.write("a.gdoc", "[" * 32000 + "]" * 32000)
        self.write("b.gdoc", '{"doc_id": "abcdefghijklmnopqrstuvwxyz", "email": "a@b.co"}')
        records = list(cloud_sync.CloudSyncClientsProvider().collect(self.root))
        self.assertEqual([Path(row["source_path"]).name for row in of_type(records, "cloud-sync-file")], ["b.gdoc"])
        errors = [error for record in records for error in record.details.get("source_errors") or []]
        self.assertEqual([Path(error["source"]).name for error in errors], ["a.gdoc"])


PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")
MP4 = b"\0\0\0\x18ftypisom\0\0\0\0isommp42"


class MediaTests(TempRootCase):
    def collect(self) -> dict[str, object]:
        return {Path(record.path).name: record for record in media.MediaImageProvider().collect(self.root)}

    def test_unreadable_image_and_sidecar_do_not_end_the_collector(self) -> None:
        for name in ("a.png", "b.png", "c.png"):
            self.write(name, PNG)
        self.write("d.mp4", MP4)
        subtitle = self.write("d.srt", "1\n00:00:01,000 --> 00:00:02,000\nhi\n")
        with unreadable(self.root / "b.png", subtitle):
            records = self.collect()
        self.assertEqual({name: record.artifact_type for name, record in records.items()},
                         {"a.png": "media-image", "b.png": "collection-error", "c.png": "media-image", "d.mp4": "media-video"})
        self.assertEqual(records["b.png"].details["reason"], "unreadable")
        (sidecar,) = records["d.mp4"].details["transcript_sidecars"]
        self.assertEqual(sidecar["sidecar_hashes"]["hash_status"], "unreadable")

    def test_infinite_and_huge_numbers_in_codec_metadata(self) -> None:
        self.write("d.mp4", MP4)
        self.write("d.ffprobe.json", '{"format": {"duration": 1e999, "size": "7"}, "streams": [{"index": Infinity, "width": NaN, "duration": 1'
                   + "0" * 400 + ', "height": 720}]}')
        (sidecar,) = self.collect()["d.mp4"].details["codec_metadata_sidecars"]
        self.assertEqual((sidecar["format_profile"]["duration_seconds"], sidecar["format_profile"]["size"]), (None, 7))
        stream = sidecar["stream_profiles"][0]
        self.assertEqual((stream["index"], stream["width"], stream["height"], stream["duration_seconds"]), (None, None, 720, None))
        self.assertTrue(math.isfinite(media.values.parse_float("1.5")))
        self.write("d.ffprobe.json", "[" * 100_000)
        (sidecar,) = self.collect()["d.mp4"].details["codec_metadata_sidecars"]
        self.assertEqual(sidecar["parse_status"], "parse-failed")

if __name__ == "__main__":
    unittest.main()
