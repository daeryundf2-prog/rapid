"""Regression tests for the browser, mail, cloud, memory and small-app collectors (synthetic inputs only)."""

from __future__ import annotations

import base64
import builtins
import contextlib
import datetime as dt
import hashlib
import json
import math
import os
import sqlite3
import struct
import tempfile
import time
import unittest
import zipfile
from collections.abc import Iterator
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts import (
    _shared,
    cloud,
    cloud_sync,
    generic,
    linux,
    macos,
    media,
    memory,
)
from rapidtriage.artifacts import email as mail
from rapidtriage.artifacts.ai_agent_records import clean
from rapidtriage.artifacts.ai_agents import AiAgentProvider
from rapidtriage.artifacts.windows import browser
from rapidtriage.artifacts.windows.messenger import WindowsMessengerProvider
from rapidtriage.core import files, sqlite_wal
from rapidtriage.core.sqlite_snapshot import open_sqlite_snapshot
from tests import messenger_fixtures as fx

BAD_DATE_PLIST = b'<?xml version="1.0"?><plist version="1.0"><dict><key>d</key><date>zz</date></dict></plist>'
TAKEOUT_MARK = "archive_browser.html"


def of_type(records, artifact_type: str) -> list[dict[str, object]]:
    return [record.details for record in records if record.artifact_type == artifact_type]


def limits(records) -> list[dict[str, object]]:
    return [row for row in of_type(records, "collection-error") if row["reason"] == "scan-limit-reached"]


def unparsed(records) -> list[dict[str, object]]:
    return [row for row in of_type(records, "collection-error") if row["reason"] == "unparsed"]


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

    def test_temp_folder_inside_the_evidence_gets_no_working_copy(self) -> None:
        source = self.root / "h.db"
        inside = self.root / "Temp"
        inside.mkdir()
        connection = sqlite3.connect(source)
        self.addCleanup(connection.close)
        connection.executescript("PRAGMA journal_mode=WAL; CREATE TABLE u(id); INSERT INTO u VALUES (1), (2);")
        self.assertTrue(source.with_name("h.db-wal").is_file())
        made: list[str] = []
        real = tempfile.mkdtemp

        def recorded(*args, **kwargs):
            made.append(os.path.realpath(real(*args, **kwargs)))
            return made[-1]

        with (
            mock.patch.object(tempfile, "tempdir", str(inside)),
            mock.patch.object(tempfile, "mkdtemp", recorded),
            open_sqlite_snapshot(source) as snapshot,
        ):
            self.assertEqual(snapshot.execute("SELECT COUNT(*) FROM u").fetchone()[0], 2)
        self.assertEqual([name for name in made if name.startswith(str(self.root))], [])


class SqliteWalTests(TempRootCase):
    def wal_cells(self) -> tuple[dict[str, object], list[dict[str, object]]]:
        path = self.root / "a.db"
        connection = sqlite3.connect(path, isolation_level=None)
        self.addCleanup(connection.close)
        connection.executescript("PRAGMA page_size=4096; PRAGMA journal_mode=WAL; CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);")
        connection.execute("INSERT INTO t VALUES (-5, 'neg')")
        connection.execute("INSERT INTO t VALUES (7, ?)", ("A" * 5000,))
        info = sqlite_wal.parse_sqlite_wal_file(path.with_name("a.db-wal"), max_frames=50)
        last = [frame for frame in info["frames"] if frame["page_number"] == 2][-1]
        return info, last["page_profile"]["cell_profile"]["cells"]

    def test_negative_rowid_and_overflow_payload(self) -> None:
        _info, cells = self.wal_cells()
        by_rowid = {cell["rowid"]: cell for cell in cells}
        self.assertEqual(set(by_rowid), {-5, 7})
        # WHY: the SQLite file format keeps min_local + (P - min_local) % (U - 4) bytes of a P-byte payload on its page.
        payload, usable = by_rowid[7]["payload_length"], 4096
        minimum = (usable - 12) * 32 // 255 - 23
        self.assertEqual(by_rowid[7]["local_payload_bytes"], minimum + (payload - minimum) % (usable - 4))
        self.assertIn(by_rowid[7]["overflow_page"], range(2, 10))

    def test_endianness_label_names_the_checksum_order(self) -> None:
        info, _cells = self.wal_cells()
        header = (self.root / "a.db-wal").read_bytes()[:32]
        matching = []
        for label, order in (("little-endian", "<"), ("big-endian", ">")):
            first = second = 0
            for low, high in struct.iter_unpack(order + "II", header[:24]):
                first = (first + low + second) & 0xFFFFFFFF
                second = (second + high + first) & 0xFFFFFFFF
            if (first, second) == struct.unpack(">II", header[24:32]):
                matching.append(label)
        self.assertEqual([info["header"]["endianness"]], matching)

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

    def test_utf16_text_is_readable(self) -> None:
        for encoding in ("UTF-16le", "UTF-16be"):
            with self.subTest(encoding=encoding):
                name = f"{encoding}.db"
                path = self.database(
                    name, f"PRAGMA encoding='{encoding}'; CREATE TABLE u(id INTEGER PRIMARY KEY, a TEXT);",
                    ("INSERT INTO u VALUES (?, ?)", [(index, f"삭제된 방문 기록 {index}") for index in range(3000)]),
                )
                self.database(name, "DELETE FROM u;")
                rows = sqlite_wal.sqlite_freelist_deleted_table_rows(path)
                texts = [value["text_preview"] for row in rows for value in row["values_preview"] if "text_preview" in value]
                self.assertTrue(texts)
                self.assertTrue(all(text.startswith("삭제된 방문 기록 ") for text in texts), texts[:2])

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
        return [record.details for record in mail.collect_email_path(self.write(name, data))]

    def multipart(self, *parts: bytes) -> bytes:
        head = b"From: a@b.c\r\nSubject: s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n"
        return head + b"".join(b"--B\r\n" + part + b"\r\n" for part in parts) + b"--B--\r\n"

    def test_korean_charset_labels_and_raw_headers(self) -> None:
        text = "뷁똠방각하 계약서"
        raw = text.encode("cp949")
        for label in ("euc-kr", "ks_c_5601-1987", "windows-949", "ms949"):
            with self.subTest(label=label):
                subject = b"=?" + label.encode() + b"?B?" + base64.b64encode(raw) + b"?="
                row = self.rows(f"{label}.eml", b"From: a@b.c\r\nSubject: " + subject + b'\r\nContent-Type: text/plain; charset="'
                                + label.encode() + b'"\r\nContent-Transfer-Encoding: 8bit\r\n\r\n' + raw)[0]
                self.assertEqual((row["subject"], row["body_preview"]), (text, text))
        row = self.rows("raw.eml", b"From: a@b.c\r\nSubject: " + raw + b"\r\n\r\n" + raw)[0]
        self.assertEqual((row["subject"], row["body_preview"]), (text, text))

    def test_files_without_attachment_disposition_are_listed(self) -> None:
        row = self.rows("inline.eml", self.multipart(
            b"Content-Type: text/plain\r\n\r\nhi",
            b'Content-Type: application/pdf\r\nContent-Disposition: inline; filename="x.pdf"\r\n'
            b"Content-Transfer-Encoding: base64\r\n\r\nJVBERg==",
            b'Content-Type: application/zip; name="secret.zip"\r\nContent-Transfer-Encoding: base64\r\n\r\nUEsDBA==',
        ))[0]
        self.assertEqual([item["filename"] for item in row["attachments"]], ["x.pdf", "secret.zip"])
        self.assertIn("email-attachments", row["risk_flags"])

    def test_signature_image_alone_does_not_raise_the_attachment_flag(self) -> None:
        image = b"Content-Type: image/png\r\nContent-ID: <logo>\r\n%sContent-Transfer-Encoding: base64\r\n\r\niVBORw0KGgo="
        for disposition, flagged in ((b"", False), (b"Content-Disposition: inline\r\n", False),
                                     (b'Content-Disposition: attachment; filename="a.png"\r\n', True)):
            with self.subTest(disposition=disposition):
                row = self.rows("sig.eml", self.multipart(b"Content-Type: text/html\r\n\r\n<img src=cid:logo>", image % disposition))[0]
                self.assertEqual(row["attachment_count"], 1)
                self.assertEqual("email-attachments" in row["risk_flags"], flagged)

    def test_body_line_starting_with_from_is_not_a_message_and_the_cap_is_disclosed(self) -> None:
        separator = b"From a@b Mon Jan  1 00:00:00 2024\n"
        rows = self.rows("a.mbox", separator + b"Subject: one\n\nhello\nFrom now on we meet at 5\nbye\n\n" + separator + b"Subject: two\n\nx\n")
        self.assertEqual([row["subject"] for row in rows if "subject" in row], ["one", "two"])
        self.assertFalse(rows[-1]["validation_checks"]["message_limit_reached"])
        rows = self.rows("big.mbox", b"".join(separator + b"Subject: m%d\n\nbody\n\n" % index for index in range(260)))
        self.assertTrue(rows[-1]["validation_checks"]["message_limit_reached"])

    def test_damaged_emlx_trailer_keeps_the_message(self) -> None:
        unknown_encoding = b'<?xml version="1.0" encoding="bogus"?><plist version="1.0"><dict/></plist>'
        for index, trailer in enumerate((BAD_DATE_PLIST, unknown_encoding)):
            with self.subTest(index=index):
                row = self.rows(f"{index}.emlx", b"13\nSubject: hi\n\n" + trailer)[0]
                self.assertEqual(row["subject"], "hi")
                self.assertEqual(row["emlx_container"]["trailer_format"], "unparsed")

    def test_html_without_closing_brackets_is_stripped_in_linear_time(self) -> None:
        def cost(size: int) -> float:
            started = time.perf_counter()
            mail.strip_html("<" * size)
            return time.perf_counter() - started

        self.assertLess(cost(40_000), 0.2)
        self.assertEqual(mail.strip_html("<b>a</b> < c").split(), ["a", "<", "c"])


class LinuxTests(TempRootCase):
    def collect(self, files: dict[str, bytes | str]) -> list:
        self.write("etc/passwd", "kim:x:1000:1000::/home/kim:/bin/bash\n")
        for name, data in files.items():
            self.write(name, data)
        return list(linux.LinuxSystemArtifactsProvider().collect(self.root))

    def test_apostrophe_in_key_comment_does_not_end_the_provider(self) -> None:
        records = self.collect({
            "home/kim/.ssh/authorized_keys": "ssh-rsa AAAA kim's laptop\n",
            "var/log/auth.log": "Jan  1 00:00:00 h sshd[1]: Accepted password for kim from 192.0.2.4 port 22\n",
        })
        self.assertTrue([row for record in records if "kim's laptop" in str(row := record.details)])
        self.assertTrue([row for record in records if (row := record.details).get("event_type") == "ssh-accepted"])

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

    def test_shell_times_reboot_jobs_sudo_and_line_numbers(self) -> None:
        records = self.collect({
            "home/kim/.bash_history": "#1700000000\nls -al\npwd\n",
            "etc/crontab": "@reboot root /tmp/evil.sh\n",
            "var/log/secure": "note\x85one line\nJun  5 12:01:02 h sudo[2434]:  kim : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/bash\n",
        })
        history = {row["command"]: row for record in records if (row := record.details).get("command") in ("ls -al", "pwd")}
        self.assertEqual(history["ls -al"]["timestamp"], "2023-11-14T22:13:20+00:00")
        self.assertFalse(history["pwd"]["timestamp"])
        self.assertTrue([row for record in records if (row := record.details).get("schedule") == "@reboot"
                         and row["command"] == "/tmp/evil.sh" and row["user"] == "root"])
        sudo = next(record.details for record in records if record.details.get("event_type") == "sudo-command")
        self.assertEqual((sudo["user"], sudo["command"], sudo["source_index"]), ("kim", "/bin/bash", 1))

    def test_line_cap_is_disclosed(self) -> None:
        records = self.collect({"var/log/auth.log": "x\n" * (linux.MAX_LOG_LINES + 1)})
        self.assertEqual([row["line_limit"] for row in limits(records)], [linux.MAX_LOG_LINES])


class CloudTests(TempRootCase):
    def collect(self) -> list:
        self.write(f"Takeout/{TAKEOUT_MARK}", "<html>Takeout</html>")
        return list(cloud.CloudExportProvider().collect(self.root))

    def test_cp949_and_utf16_exports_are_read(self) -> None:
        table = "Subject,From,To\n계약서,a@b.c,d@e.f\n"
        self.assertEqual(cloud.load_csv_rows(self.write("a.csv", table.encode("cp949")), limit=9)[0]["Subject"], "계약서")
        self.assertEqual(cloud.load_csv_rows(self.write("b.csv", table.encode("utf-16")), limit=9)[0]["Subject"], "계약서")
        for encoding in ("utf-16", "utf-8-sig"):
            self.assertEqual(cloud.load_json(self.write("a.json", '[{"a": "가"}]'.encode(encoding))), [{"a": "가"}])

    def test_corrupt_json_and_oversized_archive_member_are_disclosed(self) -> None:
        self.write("Takeout/My Activity/broken.json", '[{"title": ')
        with zipfile.ZipFile(self.root / "takeout.zip", "w") as archive:
            archive.writestr(f"Takeout/{TAKEOUT_MARK}", "<html>Takeout</html>")
            archive.writestr("Takeout/My Activity/Search/MyActivity.json", "[" + " " * 64 + "]")
        with mock.patch.object(cloud, "CLOUD_ARCHIVE_PARSE_ENTRY_MAX_BYTES", 32):
            records = self.collect()
        self.assertEqual([Path(row["source_path"]).name for row in unparsed(records)], ["broken.json"])
        self.assertEqual([row["skipped_entry_count"] for row in limits(records)], [1])

    def test_milliseconds_and_slack_timestamps_are_kept(self) -> None:
        self.assertEqual(cloud.normalize_timestamp("1700000000123"), "2023-11-14T22:13:20.123000+00:00")
        self.assertEqual(cloud.normalize_timestamp("1700000000.000100"), "2023-11-14T22:13:20.000100+00:00")
        row = cloud.normalize_cloud_message({"text": "hi", "ts": "1700000000.000100"}, source_path="slack/a.json")
        self.assertEqual(row["timestamp"], "2023-11-14T22:13:20.000100+00:00")

    def test_rows_and_digest_come_from_one_read(self) -> None:
        location = '{"locations": [{"latitudeE7": 375000000, "longitudeE7": 1270000000, "timestampMs": "1700000000000"}]}'
        path = self.write("Takeout/Location History/Records.json", location)
        with mock.patch.object(cloud, "compute_hashes", side_effect=AssertionError("second read of the evidence")):
            rows = of_type(self.collect(), "cloud-location")
        self.assertEqual([row["source_hashes"]["sha256"] for row in rows], [hashlib.sha256(path.read_bytes()).hexdigest()])


class MemoryTests(TempRootCase):
    def dump(self, data: bytes) -> dict[str, object]:
        return memory.collect_memory_dump_indicators(self.write("a.mem", data)).details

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

    def test_url_across_a_chunk_edge_is_one_row(self) -> None:
        url = b"http://example.com/aaaa/" + b"b" * 60
        for before in (30, 520):
            with self.subTest(before=before):
                data = bytearray(2 * memory.MEMORY_DUMP_CHUNK_SIZE)
                start = memory.MEMORY_DUMP_CHUNK_SIZE - before
                data[start : start + len(url)] = url
                pivots = [pivot for pivot in self.dump(bytes(data))["indicator_pivots"] if pivot["type"] == "url"]
                self.assertEqual([(pivot["value"], pivot["offset"]) for pivot in pivots], [(url.decode(), start)])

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

    def test_term_search_skips_environment_entries_and_stays_byte_exact(self) -> None:
        text = "ComSpec=C:\\WINDOWS\\system32\\CMD.EXE\0" + "\u0130" * 7 + " run Cmd.exe /c x\0"
        for codec, width in (("latin-1", 1), ("utf-16-le", 2)):
            with self.subTest(codec=codec):
                raw = text.encode(codec, "replace")
                found = memory.first_non_environment_index("cmd.exe".encode(codec), raw.lower(), raw.decode(codec), width=width)
                self.assertEqual(found, text.index("Cmd.exe"))

    def test_term_search_cost_grows_linearly(self) -> None:
        data = bytes(range(256)) * 4096 * 8
        text = data.decode("latin-1")
        started = time.perf_counter()
        for term in memory.MEMORY_SUSPICIOUS_TERMS:
            memory.first_non_environment_index(term.encode("ascii"), data, text)
        self.assertLess(time.perf_counter() - started, 2.0)


CHROME = "AppData/Local/Google/Chrome/User Data/Default"
FIREFOX = "AppData/Roaming/Mozilla/Firefox/Profiles/x.default"
COOKIES = "CREATE TABLE cookies(creation_utc INTEGER, host_key TEXT, name TEXT, path TEXT, expires_utc INTEGER);"


class BrowserTests(TempRootCase):
    def collect(self) -> list:
        return list(browser.WindowsBrowserArtifactsProvider().collect(self.root))

    def test_examiner_folder_above_the_evidence_is_not_the_user(self) -> None:
        evidence = self.root / "Users" / "examiner" / "case" / "C"
        self.write("Users/examiner/case/C/Users/kim/Downloads/claude-export.json", '[{"role": "user", "content": "hello there"}]')
        rows = [record.details for record in browser.collect_ai_service_export_artifacts(evidence)]
        self.assertEqual([row["user"] for row in rows], ["kim"])
        self.write("Users/examiner/case/D/export/claude-export.json", '[{"role": "user", "content": "hello there"}]')
        rows = [record.details for record in browser.collect_ai_service_export_artifacts(evidence.with_name("D"))]
        self.assertNotIn("examiner", [row["user"] for row in rows])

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

    def test_firefox_millisecond_expiry(self) -> None:
        self.database(
            f"Users/kim/{FIREFOX}/cookies.sqlite",
            "CREATE TABLE moz_cookies(id INTEGER PRIMARY KEY, name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER,"
            " creationTime INTEGER, isSecure INTEGER, isHttpOnly INTEGER, sameSite INTEGER);"
            "INSERT INTO moz_cookies VALUES (1, 'ms', '', 'a.example', '/', 1800000000000, 0, 1700000000000000, 0, 0, 0);"
            "INSERT INTO moz_cookies VALUES (2, 's', '', 'a.example', '/', 1800000000, 0, 1700000000000000, 0, 0, 0);",
        )
        expiry = {row["name"]: row["expires_at"] for row in of_type(self.collect(), "browser-cookie")}
        self.assertEqual({name: dt.datetime.fromisoformat(value).timestamp() for name, value in expiry.items()},
                         {"ms": 1_800_000_000.0, "s": 1_800_000_000.0})

    def test_ai_export_limits_are_disclosed(self) -> None:
        rows = [{"role": "user", "content": f"hello there {index}"} for index in range(browser.MAX_AI_CONVERSATION_ROWS + 5)]
        self.write("chatgpt.json", json.dumps(rows))
        (record,) = browser.collect_ai_service_export_artifacts(self.root)
        self.assertTrue(record.details["conversation_row_limit_reached"])
        with mock.patch.object(browser, "MAX_AI_EXPORT_FILE_BYTES", 100):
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

    def test_metadata_part_that_inflates_without_end_is_not_read(self) -> None:
        self.office_file("bomb.docx", {"[Content_Types].xml": "<a/>", "docProps/app.xml": "<a><Company>acme</Company></a>",
                                       "docProps/core.xml": b"<a><creator>kim</creator>" + b" " * (32 << 20) + b"</a>"})
        read: list[int] = []
        original = zipfile.ZipExtFile.read

        def counted(stream, size=-1):
            data = original(stream, size)
            read.append(len(data))
            return data

        with mock.patch.object(zipfile.ZipExtFile, "read", counted):
            row = self.documents()["bomb.docx"]
        self.assertLess(sum(read), 20 << 20)
        self.assertEqual(row["company"], "acme")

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
        with mock.patch.object(generic, "compute_hashes", side_effect=AssertionError("second read of the evidence")):
            row = self.documents()["a.docx"]
        self.assertEqual((row["author"], row["source_hashes"]["sha256"]), ("kim", hashlib.sha256(path.read_bytes()).hexdigest()))

    def test_zip_of_a_newer_format_version_is_reported_and_the_next_file_read(self) -> None:
        first = self.office_file("a.zip", {"a": "b"})
        data = bytearray(first.read_bytes())
        data[data.index(b"PK\x01\x02") + 6] = 99
        first.write_bytes(data)
        self.office_file("b.zip", {"a": "b"})
        rows = of_type(generic.collect_archive_inventory(self.root), "archive-file-inventory")
        self.assertEqual([row["coverage_status"] for row in rows], ["zip-open-failed", "zip-central-directory-parsed"])
        self.assertIn("version", rows[0]["archive_inventory_profile"]["open_error"])
        self.assertIn("archive-open-failed", rows[0]["risk_flags"])


class GenericSqliteTests(TempRootCase):
    def sticky(self, script: str, rows: tuple[str, list] | None = None) -> list:
        return list(generic.collect_sticky_notes_sqlite(self.database("plum.sqlite", script, rows)))

    def recovered(self, records: list, word: str) -> list[str]:
        texts = [str(row["text_preview"]) for row in of_type(records, "sticky-note-recovery-candidate")]
        return [text for text in texts if word in text]

    def test_integer_primary_key_rows_and_dotnet_times(self) -> None:
        moment = dt.datetime(2024, 3, 1, 1, 2, 3)
        ticks = (moment - dt.datetime(1, 1, 1)) // dt.timedelta(microseconds=1) * 10
        records = self.sticky(
            "CREATE TABLE Note(Id INTEGER PRIMARY KEY, Text TEXT, CreatedAt BIGINT);"
            f"INSERT INTO Note VALUES (7, 'my bank password is hunter2', {ticks});"
        )
        (row,) = of_type(records, "sticky-note")
        self.assertEqual((row["rowid"], row["created_at"]), (7, "2024-03-01T01:02:03+00:00"))
        self.assertEqual(self.recovered(records, "password"), [])

    def test_filetime_webkit_and_core_data_times(self) -> None:
        self.assertEqual(generic.normalize_sqlite_time(133_444_736_000_000_000), "2023-11-14T22:13:20+00:00")
        self.assertEqual(generic.normalize_sqlite_time(13_344_473_600_000_000), "2023-11-14T22:13:20+00:00")
        self.assertEqual(generic.normalize_sqlite_time(721_692_800.0, core_data=True), "2023-11-14T22:13:20+00:00")
        self.assertEqual(generic.normalize_sqlite_time(1_700_000_000), "2023-11-14T22:13:20+00:00")

    def test_core_data_table_of_a_desktop_ai_app(self) -> None:
        self.database(
            "Library/Application Support/ChatGPT/chat.db",
            "CREATE TABLE ZMESSAGE(Z_PK INTEGER PRIMARY KEY, ZROLE TEXT, ZCONTENT TEXT, ZCREATED REAL);"
            "INSERT INTO ZMESSAGE VALUES (1, 'user', 'hello my question', 721692800.0);",
        )
        (row,) = of_type(generic.collect_desktop_ai_app_inventory(self.root), "desktop-ai-conversation-candidate")
        self.assertEqual((row["created_at"], row["rowid"]), ("2023-11-14T22:13:20+00:00", 1))

    def test_live_notes_past_the_row_limit_are_disclosed_and_not_reported_as_deleted(self) -> None:
        notes = [(index, f"note number {index} about the weekly plan") for index in range(1, 9)]
        with mock.patch.object(generic, "STICKY_NOTE_ROW_LIMIT", 5):
            records = self.sticky("CREATE TABLE Note(Id INTEGER PRIMARY KEY, Text TEXT);", ("INSERT INTO Note VALUES (?, ?)", notes))
        self.assertEqual(len(of_type(records, "sticky-note")), 5)
        self.assertEqual(self.recovered(records, "weekly plan"), [])
        self.assertEqual([row["row_limit"] for row in limits(records)], [5])

    def test_exactly_full_limits_are_not_called_partial(self) -> None:
        notes = [(index, f"note number {index} about the weekly plan") for index in range(1, 6)]
        with mock.patch.object(generic, "STICKY_NOTE_ROW_LIMIT", 5):
            records = self.sticky("CREATE TABLE Note(Id INTEGER PRIMARY KEY, Text TEXT);", ("INSERT INTO Note VALUES (?, ?)", notes))
        self.assertEqual((len(of_type(records, "sticky-note")), limits(records)), (5, []))

    def test_recovery_candidate_limit_is_disclosed(self) -> None:
        path = self.database(
            "plum.sqlite", "PRAGMA page_size=1024; CREATE TABLE Note(Id INTEGER PRIMARY KEY, Text TEXT);",
            ("INSERT INTO Note VALUES (?, ?)", [(index, f"note number {index} about the weekly plan " + "z" * 300) for index in range(200)]),
        )
        self.database("plum.sqlite", "DELETE FROM Note WHERE Id > 0;")
        records = list(generic.collect_sticky_notes_sqlite(path))
        self.assertEqual(len(of_type(records, "sticky-note-recovery-candidate")), generic.STICKY_NOTE_RECOVERY_LIMIT)
        self.assertEqual([row["limit_kind"] for row in limits(records)], ["sticky-note-recovery"])

    def test_digests_come_from_the_database_copy_that_was_read(self) -> None:
        note = self.database("plum.sqlite", "CREATE TABLE Note(Id INTEGER PRIMARY KEY, Text TEXT); INSERT INTO Note VALUES (1, 'hello');")
        chat = self.database(
            "AppData/Roaming/ChatGPT/chat.db",
            "CREATE TABLE messages(id INTEGER PRIMARY KEY, role TEXT, content TEXT); INSERT INTO messages VALUES (1, 'user', 'my question');",
        )
        with mock.patch.object(generic, "compute_hashes", side_effect=AssertionError("second read of the evidence")):
            rows = [*generic.collect_sticky_notes_sqlite(note), *generic.collect_desktop_ai_app_inventory(self.root)]
        digests = {(record.artifact_type, record.details["source_hashes"]["sha256"]) for record in rows
                   if record.artifact_type != "sticky-note-recovery-candidate"}
        note_digest, chat_digest = (hashlib.sha256(path.read_bytes()).hexdigest() for path in (note, chat))
        self.assertEqual(digests, {("sticky-note", note_digest), ("desktop-ai-app-artifact", chat_digest),
                                   ("desktop-ai-conversation-candidate", chat_digest)})

    def test_damaged_table_and_row_limits_of_ai_databases_are_disclosed(self) -> None:
        for relative, collect in (
            ("AppData/Roaming/ChatGPT/chat.db", generic.collect_desktop_ai_app_inventory),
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
        tables = "".join(f"CREATE TABLE a{index:02d}(k);" for index in range(generic.DESKTOP_AI_TABLE_LIMIT))
        self.database("AppData/Roaming/ChatGPT/chat.db", tables + "CREATE TABLE messages(role TEXT, content TEXT);")
        (row,) = limits(generic.collect_desktop_ai_app_inventory(self.root))
        self.assertEqual((row["table_limit"], row["table_count"]), (generic.DESKTOP_AI_TABLE_LIMIT, generic.DESKTOP_AI_TABLE_LIMIT + 1))

    def test_ai_product_is_read_from_the_evidence_path_only(self) -> None:
        self.write("AppData/ollama/claude case/evidence/notes/plan.json", '{"chat": "a line of plain text"}')
        root = self.root / "AppData/ollama/claude case/evidence"
        self.assertEqual(list(generic.collect_local_llm_inventory(root)), [])
        self.assertEqual(list(generic.collect_desktop_ai_app_inventory(root)), [])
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

    def test_malformed_plist_date_keeps_the_launch_agent_row(self) -> None:
        self.write("Users/kim/Library/LaunchAgents/a.plist", BAD_DATE_PLIST)
        self.write("Users/kim/Library/LaunchAgents/b.plist", BAD_DATE_PLIST.replace(b"<date>zz</date>", b"<string>x</string>"))
        self.assertEqual([row["label"] for row in of_type(self.collect(), "macos-launch-agent")], ["a", "b"])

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

    def test_database_digests_come_from_the_copy_that_was_read(self) -> None:
        tcc = self.tcc("Users/kim/")
        quarantine = self.database(
            "Users/kim/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2",
            "CREATE TABLE LSQuarantineEvent(LSQuarantineTimeStamp REAL, LSQuarantineAgentName TEXT, LSQuarantineDataURLString TEXT,"
            " LSQuarantineOriginURLString TEXT, LSQuarantineSenderName TEXT);"
            "INSERT INTO LSQuarantineEvent VALUES (735000060.0, 'Safari', 'https://e.example/a.zip', 'https://e.example', '');",
        )
        history = self.database(
            "Users/kim/Library/Safari/History.db",
            "CREATE TABLE history_items(id INTEGER PRIMARY KEY, url TEXT); CREATE TABLE history_visits(id INTEGER PRIMARY KEY,"
            " history_item INTEGER, visit_time REAL, title TEXT); INSERT INTO history_items VALUES (1, 'https://e.example/');"
            "INSERT INTO history_visits VALUES (1, 1, 735000000.0, 't');",
        )
        refuse = AssertionError("second read of the evidence")
        with mock.patch.object(macos, "file_hashes", side_effect=refuse), mock.patch.object(browser, "file_hashes", side_effect=refuse):
            records = self.collect()
        for artifact_type, path in (("macos-tcc-permission", tcc), ("macos-quarantine-event", quarantine),
                                    ("macos-browser-history-downloads", history)):
            with self.subTest(artifact_type=artifact_type):
                (row,) = of_type(records, artifact_type)
                self.assertEqual(row["source_hashes"]["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())


class AiAgentTests(TempRootCase):
    def test_damaged_plist_is_noted_and_the_next_source_read(self) -> None:
        no_day = b'<?xml version="1.0"?><plist version="1.0"><dict><key>d</key><date>2024</date></dict></plist>'
        for kind, prefix in (("dori-state", "com.kim.dori-"), ("cataly-hub", "dev.cataly.")):
            with self.subTest(kind=kind):
                for name, data in (("a", BAD_DATE_PLIST), ("b", no_day)):
                    self.write(f"{kind}/Library/LaunchAgents/{prefix}{name}.plist", data)
                records = list(AiAgentProvider(kind).collect(self.root / kind))
                self.assertEqual(len(records), 2)
                self.assertTrue(all("invalid-document" in str(record.details) for record in records))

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
        self.assertTrue(math.isfinite(media.parse_float("1.5")))
        self.write("d.ffprobe.json", "[" * 100_000)
        (sidecar,) = self.collect()["d.mp4"].details["codec_metadata_sidecars"]
        self.assertEqual(sidecar["parse_status"], "parse-failed")

    def test_file_rewritten_while_it_is_read_gives_no_mixed_row(self) -> None:
        target = self.write("a.png", PNG)
        self.write("b.png", PNG)
        original = media.scan_image_structure

        def rewrite_then_scan(path: Path) -> dict[str, object]:
            if path.name == "a.png":
                target.write_bytes(PNG + b"appended by another program")
            return original(path)

        with mock.patch.object(media, "scan_image_structure", rewrite_then_scan):
            records = self.collect()
        self.assertEqual(records["a.png"].details["reason"], "changed during collection")
        self.assertNotIn("hashes", records["a.png"].details)
        self.assertEqual(records["b.png"].artifact_type, "media-image")

    def test_change_check_does_not_trust_the_stat_cache_of_a_run(self) -> None:
        path = self.write("a.db", b"one")
        files.enable_evidence_path_cache(self.root)
        self.addCleanup(files.disable_evidence_path_cache, self.root)
        (listed,) = files.sorted_evidence_files(self.root)
        before = _shared.file_signature(listed)
        path.write_bytes(b"another version")
        self.assertNotEqual(_shared.file_signature(listed), before)


if __name__ == "__main__":
    unittest.main()
