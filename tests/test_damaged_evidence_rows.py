"""One damaged cell, page or file must not hide the readable evidence around it, and what was not read is named."""

from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from collections import Counter
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from rapidtriage.artifacts import clear_collect_cache
from rapidtriage.artifacts.kakaotalk_messages import message_details
from rapidtriage.artifacts.macos import collect_macos_browsers
from rapidtriage.artifacts.windows.browser import WindowsBrowserArtifactsProvider
from rapidtriage.core.artifacts import run_artifact_collection
from rapidtriage.core.sqlite_salvage import readable_copy, source_damage_sink
from rapidtriage.core.sqlite_snapshot import open_sqlite_snapshot
from tests.test_firefox_profile_rows import write_firefox_profile

DEEP_JSON = "[" * 200_000
DEEP_OBJECT = '{"a":' * 200_000
CHROME = "Users/kim/AppData/Local/Google/Chrome/User Data/Default/History"
SKYPE = "Users/kim/AppData/Roaming/Skype/live#3akim/main.db"


def write(path: Path, content: str | bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content if isinstance(content, bytes) else content.encode())


def database(path: Path, *statements: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as connection:
        for statement in statements:
            connection.execute(statement)
        connection.commit()


def chrome_history(root: Path, *extra: str) -> None:
    database(
        root / CHROME,
        "CREATE TABLE urls(id INTEGER PRIMARY KEY, url, title, visit_count, typed_count, last_visit_time, hidden)",
        "CREATE TABLE visits(id INTEGER PRIMARY KEY, url, visit_time, from_visit, transition, visit_duration)",
        *(f"INSERT INTO urls VALUES({n}, 'http://site{n}.kr/', 't', 1, 0, 13300000000000000, 0)" for n in range(1, 21)),
        *(f"INSERT INTO visits VALUES({n}, {n}, 13300000000000000, 0, 0, 0)" for n in range(1, 21)),
        *extra,
    )


def damage_leaf_pages(path: Path, table: str, *positions: int) -> None:
    """Overwrite the header of the ``positions``-th leaf pages of ``table``, in key order."""
    with closing(sqlite3.connect(path)) as connection:
        page_size = connection.execute("PRAGMA page_size").fetchone()[0]
        root = connection.execute("SELECT rootpage FROM sqlite_master WHERE name = ?", (table,)).fetchone()[0]
    data = bytearray(path.read_bytes())
    start = (root - 1) * page_size
    cells = int.from_bytes(data[start + 3 : start + 5], "big")
    offsets = [int.from_bytes(data[start + 12 + 2 * n : start + 14 + 2 * n], "big") for n in range(cells)]
    leaves = [int.from_bytes(data[start + offset : start + offset + 4], "big") for offset in offsets]
    for position in positions:
        page = (leaves[position] - 1) * page_size
        data[page : page + 16] = b"\xff" * 16
    path.write_bytes(data)


def damage_root_page(path: Path, table: str) -> None:
    """Overwrite the first page of ``table``: 0xff is no b-tree page type (sqlite.org/fileformat2 1.6)."""
    with closing(sqlite3.connect(path)) as connection:
        page_size = connection.execute("PRAGMA page_size").fetchone()[0]
        root = connection.execute("SELECT rootpage FROM sqlite_master WHERE name = ?", (table,)).fetchone()[0]
    with path.open("r+b") as handle:
        handle.seek((root - 1) * page_size)
        handle.write(b"\xff" * page_size)


class DamagedEvidenceTest(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.addCleanup(clear_collect_cache)
        self.base = Path(temporary.name)
        self.root = self.base / "evidence"
        self.root.mkdir()

    def collect(self, kind: str, **options: object) -> tuple[Counter[str], dict, list[dict]]:
        records = self.base / f"{kind}.jsonl"
        payload = run_artifact_collection(self.root, kind=kind, records_path=records, **options)
        rows = [json.loads(line) for line in records.read_text(encoding="utf-8").splitlines()]
        return Counter(row["artifact_type"] for row in rows), payload["summary"], rows

    def unread(self, rows: list[dict]) -> list[str]:
        return [f"{row['path']} {row['details'].get('reason_ko')}" for row in rows if row["artifact_type"] == "collection-error"]


class DamagedDatabaseTests(DamagedEvidenceTest):
    def skype(self) -> Path:
        path = self.root / SKYPE
        database(
            path,
            "CREATE TABLE Accounts(id INTEGER PRIMARY KEY, skypename, fullname)",
            "INSERT INTO Accounts VALUES(1, 'live:kim', 'Kim')",
            "CREATE TABLE Messages(id INTEGER PRIMARY KEY, convo_id, chatname, author, timestamp INTEGER, body_xml TEXT)",
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1000) "
            "INSERT INTO Messages SELECT i, 1, 'c', 'live:lee', 1700000000 + i, 'message ' || i || ' end' || hex(zeroblob(40)) FROM n",
        )
        return path

    def test_one_damaged_page_keeps_the_messages_before_and_after_it(self) -> None:
        path = self.skype()
        whole, summary, _rows = self.collect("windows-messenger")
        self.assertEqual((whole["chat-message"], summary["collection_status"]), (1000, "completed"))

        damage_leaf_pages(path, "Messages", 5)
        kept, summary, rows = self.collect("windows-messenger")

        self.assertGreater(kept["chat-message"], 900)
        self.assertLess(kept["chat-message"], 1000)
        text = json.dumps(rows)
        self.assertIn("message 1 end", text)
        self.assertIn("message 1000 end", text)
        self.assertEqual(summary["collection_status"], "unreadable-partial")
        [notice] = self.unread(rows)
        self.assertIn("main.db", notice)
        self.assertIn(f"표 Messages: 손상된 부분을 건너뛰고 {kept['chat-message']:,}행을 읽음", notice)
        self.assertIn("확인하지 못했습니다", notice)

    def test_a_text_order_only_the_phone_knows_does_not_hide_the_damage(self) -> None:
        path = self.base / "contacts2.db"
        with closing(sqlite3.connect(path)) as connection:
            connection.create_collation("LOCALIZED", lambda left, right: (left > right) - (left < right))
            connection.execute("CREATE TABLE contacts(id INTEGER PRIMARY KEY, name TEXT COLLATE LOCALIZED)")
            connection.execute("CREATE INDEX by_name ON contacts(name)")
            connection.executemany("INSERT INTO contacts VALUES(?, ?)", ((number, f"name {number} " + "x" * 80) for number in range(1000)))
            connection.commit()

        def read() -> tuple[int, list[str]]:
            notes: list[str] = []
            with source_damage_sink(lambda _source, reason: notes.append(reason)), open_sqlite_snapshot(path) as connection:
                rows = connection.execute("SELECT id, name FROM contacts").fetchall()
            return len(rows), notes

        self.assertEqual(read(), (1000, []))
        with source_damage_sink(lambda _source, _reason: None), open_sqlite_snapshot(path) as connection:
            # WHY: a stand-in order left behind would search the index of the evidence wrongly and miss rows without an error.
            with self.assertRaisesRegex(sqlite3.OperationalError, "no such collation"):
                connection.execute("SELECT id FROM contacts WHERE name = 'name 1'")
        damage_leaf_pages(path, "contacts", 5)
        rows, notes = read()
        self.assertGreater(rows, 900)
        self.assertIn("contacts", " ".join(notes))

    def test_undecodable_text_changes_only_its_own_cell(self) -> None:
        path = self.skype()
        database(path, "UPDATE Messages SET body_xml = CAST(x'eab0ff' AS TEXT) WHERE id = 7")

        kept, summary, _rows = self.collect("windows-messenger")

        self.assertEqual((kept["chat-message"], summary["collection_status"]), (1000, "completed"))

    def test_rows_between_two_damaged_pages_are_read(self) -> None:
        path = self.skype()
        damage_leaf_pages(path, "Messages", 4, 20)
        target = self.base / "readable.sqlite"

        notes = readable_copy(path, "mode=ro", target)

        with closing(sqlite3.connect(target)) as connection:
            ids = [row[0] for row in connection.execute("SELECT id FROM Messages ORDER BY id")]
        self.assertEqual(len(notes), 1)
        self.assertEqual((ids[0], ids[-1], len(ids)), (1, 1000, len(set(ids))))
        gaps = [(low, high) for low, high in zip(ids, ids[1:]) if high != low + 1]
        self.assertEqual(len(gaps), 2)

    def test_a_damaged_history_cell_costs_no_other_visit(self) -> None:
        chrome_history(self.root)
        whole, _summary, _rows = self.collect("browser")
        for label, url, count in (
            ("undecodable text", "CAST(x'ff80' AS TEXT)", "1"),
            ("text in a number", "'http://last.kr/'", "'abc'"),
            ("infinity in a number", "'http://last.kr/'", "9e999"),
        ):
            with self.subTest(label):
                database(
                    self.root / CHROME,
                    f"INSERT OR REPLACE INTO urls VALUES(99, {url}, 't', {count}, 0, 13300000000000000, 0)",
                )
                kept, summary, _rows = self.collect("browser")
                self.assertEqual(kept["browser-history"], whole["browser-history"] + 1)
                self.assertEqual(kept["browser-visit"], whole["browser-visit"])
                self.assertEqual(summary["parser_error_count"], 0)

    def test_a_number_nobody_could_read_is_not_a_zero(self) -> None:
        chrome_history(
            self.root,
            "CREATE TABLE downloads(id INTEGER PRIMARY KEY, target_path, total_bytes, state, start_time, received_bytes)",
            "INSERT INTO downloads VALUES(1, 'C:\\a.zip', 'abc', 1, 13300000000000000, 5)",
            "UPDATE urls SET visit_count = 'abc' WHERE id = 3",
            "UPDATE urls SET visit_count = 0 WHERE id = 4",
            "UPDATE visits SET visit_duration = 9e999 WHERE id = 5",
        )

        rows = run_artifact_collection(self.root, kind="browser", use_cache=False)["artifacts"]

        def row(kind: str, number: int) -> dict:
            [found] = [item["details"] for item in rows if item["artifact_type"] == kind and item["details"]["source_row_id"] == number]
            return found

        damaged = row("browser-history", 3)
        self.assertIsNone(damaged["visit_count"])
        self.assertEqual((damaged["typed_count"], damaged["unread_fields"]), (0, ["visit_count"]))
        self.assertIn("확인 못 함", damaged["unread_note_ko"])
        zero = row("browser-history", 4)
        self.assertEqual(zero["visit_count"], 0)
        self.assertNotIn("unread_fields", zero)
        visit = row("browser-visit", 5)
        self.assertEqual((visit["visit_duration_micros"], visit["visit_duration_seconds"]), (None, None))
        self.assertEqual(visit["unread_fields"], ["visit_duration_micros"])
        download = row("browser-download", 1)
        self.assertEqual((download["total_bytes"], download["received_bytes"], download["unread_fields"]), (None, 5, ["total_bytes"]))
        [profile] = [item["details"] for item in rows if item["artifact_type"] == "browser-history-downloads"]
        [copied] = [item for item in profile["unified_timeline"] if item["url"] == "http://site3.kr/"]
        self.assertEqual((copied["visit_count"], copied["unread_fields"]), (None, ["visit_count"]))

    def test_an_unread_kakaotalk_message_type_is_not_called_undeleted(self) -> None:
        result = SimpleNamespace(matched=None, path=self.base / "chatLogs_1.edb", decrypted_sha256="")
        for kind, expected in (("abc", (None, "확인 못 함(메시지 종류 값 손상)")), (1, (1, "")), (None, (0, ""))):
            with self.subTest(kind):
                details = message_details({"type": kind, "text": "t"}, result=result, source_sha256="")
                self.assertEqual((details["message_type"], details["deleted_state"]), expected)

    def test_damage_to_one_web_data_table_leaves_other_profile_rows(self) -> None:
        for broken in ("autofill", "credit_cards", "masked_credit_cards", "address_type_tokens", "server_card_metadata"):
            with self.subTest(table=broken):
                path = (self.root / CHROME).with_name("Web Data")
                path.unlink(missing_ok=True)
                database(
                    path,
                    "CREATE TABLE autofill(name, count)", "INSERT INTO autofill VALUES('q', 3)",
                    "CREATE TABLE credit_cards(guid)", "INSERT INTO credit_cards VALUES('local')",
                    "CREATE TABLE masked_credit_cards(id)", "INSERT INTO masked_credit_cards VALUES('server')",
                    "CREATE TABLE server_card_metadata(id, use_count)", "INSERT INTO server_card_metadata VALUES('server', 2)",
                    "CREATE TABLE addresses(guid)", "INSERT INTO addresses VALUES('home')",
                    "CREATE TABLE address_type_tokens(guid, type, value)", "INSERT INTO address_type_tokens VALUES('home', 33, 'test')",
                )
                damage_root_page(path, broken)
                rows = list(WindowsBrowserArtifactsProvider().collect(self.root))
                expected = {"autofill", "credit_cards", "masked_credit_cards", "addresses"} - {broken}
                self.assertCountEqual([r.details["source_table"] for r in rows if r.details.get("source_table")], expected)
                error, = [r.details for r in rows if r.artifact_type == "browser-parse-error"]
                self.assertIn(broken, error["reason"])
                self.assertEqual(error["reason_code"], "corrupt")

    def test_damaged_url_chains_leave_the_download_and_report_the_missing_addresses(self) -> None:
        chrome_history(
            self.root,
            "CREATE TABLE downloads(id INTEGER PRIMARY KEY, target_path TEXT, start_time INTEGER)",
            "INSERT INTO downloads VALUES(4, '보고서.zip', 13344473600000000)",
            "CREATE TABLE downloads_url_chains(id INTEGER, chain_index INTEGER, url TEXT)",
            "INSERT INTO downloads_url_chains VALUES(4, 0, 'https://example.test/file')",
        )
        damage_root_page(self.root / CHROME, "downloads_url_chains")
        rows = list(WindowsBrowserArtifactsProvider().collect(self.root))
        summary, = [r.details for r in rows if r.artifact_type == "browser-history-downloads"]
        download, = [r.details for r in rows if r.artifact_type == "browser-download"]
        error, = [r.details for r in rows if r.artifact_type == "browser-parse-error"]
        self.assertEqual((summary["history_count"], summary["download_count"]), (20, 1))
        self.assertEqual(summary["downloads"][0]["target_path"], "보고서.zip")
        self.assertEqual((download["source_url"], download["target_path"], download["timestamp"]),
                         ("", "보고서.zip", "2023-11-14T22:13:20+00:00"))
        self.assertIn("downloads_url_chains", error["reason"])
        self.assertEqual(error["reason_code"], "corrupt")

    def test_download_citations_do_not_promote_a_tab_or_a_later_redirect_to_the_source(self) -> None:
        chrome_history(
            self.root,
            "CREATE TABLE downloads(id INTEGER PRIMARY KEY, target_path TEXT, tab_url TEXT)",
            "INSERT INTO downloads VALUES(4, 'a.zip', 'https://tab.test/'), (5, 'b.zip', 'https://tab.test/')",
            "CREATE TABLE downloads_url_chains(id INTEGER, chain_index INTEGER, url TEXT)",
            "INSERT INTO downloads_url_chains VALUES(5, 1, 'https://redirect.test/')",
        )
        rows = list(WindowsBrowserArtifactsProvider().collect(self.root))
        summary, = [r.details for r in rows if r.artifact_type == "browser-history-downloads"]
        downloads = [r.details for r in rows if r.artifact_type == "browser-download"]
        self.assertEqual([d["tab_url"] for d in downloads], ["https://tab.test/"] * 2)
        self.assertEqual({d["source_row_id"]: d["url_chain"] for d in downloads}, {4: [], 5: ["https://redirect.test/"]})
        citations = summary["browser_history_download_citation_manifest"]["download_citations"]
        self.assertEqual([r["url"] for r in citations], ["", ""])
        self.assertEqual([d["source_url"] for d in downloads], ["", ""])
        self.assertEqual([r["url"] for r in summary["unified_timeline"] if r["timeline_type"] == "download"], ["", ""])
        gate, = [g for g in summary["core_accuracy_gates"] if g["gap_id"] == "#20"]
        self.assertNotIn("download target/source URL linkage", gate["satisfied_checks"])

    def test_unreadable_downloads_cost_no_visit(self) -> None:
        downloads = "CREATE TABLE downloads(id INTEGER PRIMARY KEY, target_path, total_bytes, state, start_time, received_bytes)"
        chrome_history(self.root, downloads, "INSERT INTO downloads VALUES(1, 'C:\\a.zip', 5, 1, 13300000000000000, 5)")
        places = write_firefox_profile(self.root / "Users/kim/AppData/Roaming/Mozilla/Firefox/Profiles/x.default")
        mac_home = self.base / "mac"
        chrome_history(self.base / "copy", downloads)
        mac_history = mac_home / "Library/Application Support/Google/Chrome/Default/History"
        write(mac_history, (self.base / "copy" / CHROME).read_bytes())
        for path, table in ((self.root / CHROME, "downloads"), (places, "moz_annos"), (mac_history, "downloads")):
            damage_root_page(path, table)

        rows = [record.to_dict() for record in WindowsBrowserArtifactsProvider().collect(self.root)]
        mac_rows = [record.to_dict() for record in collect_macos_browsers(mac_home)]

        def count(kind: str) -> Counter[str]:
            return Counter(row["details"]["browser"] for row in rows if row["artifact_type"] == kind)

        self.assertEqual(count("browser-visit"), {"chrome": 20, "firefox": 2})
        self.assertEqual(count("browser-history"), {"chrome": 20, "firefox": 2})
        self.assertEqual(count("browser-parse-error"), {"chrome": 1, "firefox": 1})
        self.assertEqual({row["details"]["browser"]: row["details"]["history_count"] for row in rows if "history_count" in row["details"]}, {"chrome": 20, "firefox": 2})
        [mac_summary] = [row["details"] for row in mac_rows if row["artifact_type"] == "macos-browser-history-downloads"]
        self.assertEqual((mac_summary["history_count"], mac_summary["download_count"]), (20, 0))
        errors = [row["details"] for row in [*rows, *mac_rows] if row["artifact_type"] == "browser-parse-error"]
        self.assertEqual([(error["reason"], error["reason_code"]) for error in errors], [("방문 기록은 읽었으나 다운로드 기록은 읽지 못함", "corrupt")] * 3)

    def test_a_damaged_history_page_keeps_the_other_visits(self) -> None:
        chrome_history(
            self.root,
            "WITH RECURSIVE n(i) AS (SELECT 21 UNION ALL SELECT i + 1 FROM n WHERE i < 2000) "
            "INSERT INTO visits SELECT i, 1, 13300000000000000 + i, 0, 0, 0 FROM n",
        )
        damage_leaf_pages(self.root / CHROME, "visits", 3)

        kept, _summary, rows = self.collect("browser")

        self.assertGreater(kept["browser-visit"], 1700)
        self.assertEqual(len(self.unread(rows)), 1)


    def change_row_number(self, path: Path, cell: int, *, leaf: int) -> None:
        """Change one byte of the row number of a cell in the first (0) or last (-1) leaf page of ``Messages``."""
        with closing(sqlite3.connect(path)) as connection:
            size = connection.execute("PRAGMA page_size").fetchone()[0]
            root = connection.execute("SELECT rootpage FROM sqlite_master WHERE name = 'Messages'").fetchone()[0]
        data = bytearray(path.read_bytes())
        start = (root - 1) * size
        child = start + (8 if leaf else int.from_bytes(data[start + 12 : start + 14], "big"))
        page = int.from_bytes(data[child : child + 4], "big")
        start = (page - 1) * size
        cells = int.from_bytes(data[start + 3 : start + 5], "big")
        pointer = start + 8 + 2 * (cell % cells)
        at = start + int.from_bytes(data[pointer : pointer + 2], "big")
        at += 2 if data[at] & 0x80 else 1
        data[at + (1 if data[at] & 0x80 else 0)] ^= 0x40
        path.write_bytes(data)

    def test_a_damaged_row_number_costs_no_message(self) -> None:
        for leaf, cell in ((0, 0), (-1, -1)):
            with self.subTest(leaf=leaf):
                path = self.skype()
                self.change_row_number(path, cell, leaf=leaf)

                kept, summary, rows = self.collect("windows-messenger")

                self.assertEqual((kept["chat-message"], summary["collection_status"]), (1000, "unreadable-partial"))
                [notice] = self.unread(rows)
                self.assertIn("행 번호의 순서가 맞지 않아", notice)
                path.unlink()

    def test_the_copy_keeps_the_version_that_firefox_reads_times_by(self) -> None:
        path = self.skype()
        database(path, "PRAGMA user_version = 16", "CREATE VIEW recent AS SELECT id FROM Messages WHERE id > 990")
        damage_leaf_pages(path, "Messages", 5)
        with source_damage_sink(lambda _source, _reason: None), open_sqlite_snapshot(path) as connection:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 16)
            self.assertEqual(connection.execute("SELECT count(*) FROM recent").fetchone()[0], 10)

    def test_rows_that_no_table_holds_any_more_are_named(self) -> None:
        path = self.skype()
        with closing(sqlite3.connect(path)) as connection:
            size = connection.execute("PRAGMA page_size").fetchone()[0]
            root = connection.execute("SELECT rootpage FROM sqlite_master WHERE name = 'Messages'").fetchone()[0]
        data = bytearray(path.read_bytes())
        start = (root - 1) * size
        data[start : start + 8] = b"\x0d\0\0\0\0" + size.to_bytes(2, "big") + b"\0"
        path.write_bytes(data)

        kept, summary, rows = self.collect("windows-messenger")

        self.assertEqual((kept["chat-message"], summary["collection_status"]), (0, "unreadable-partial"))
        self.assertTrue(any("어느 표에도 속하지 않는" in notice for notice in self.unread(rows)))


class ComputedColumnTests(DamagedEvidenceTest):
    def test_a_computed_column_nobody_reads_is_no_gap(self) -> None:
        chrome_history(self.root, "ALTER TABLE urls ADD COLUMN host TEXT AS (substr(url, 8))")

        kept, summary, rows = self.collect("browser")

        self.assertEqual((kept["browser-history"], summary["collection_status"], self.unread(rows)), (20, "completed", []))

    def test_a_caller_that_allows_recursive_views_keeps_them_in_a_collection(self) -> None:
        view = "CREATE VIEW three AS WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 3) SELECT i FROM n"
        chrome_history(self.root, "ALTER TABLE urls ADD COLUMN host TEXT AS (substr(url, 8))", view)
        damaged = self.root / "main.db"
        database(damaged, "CREATE TABLE Messages(id INTEGER PRIMARY KEY, body)", view,
                 *(f"INSERT INTO Messages VALUES({n}, '{'x' * 400}')" for n in range(1, 101)))  # fmt: skip
        damage_leaf_pages(damaged, "Messages", 1)
        for path in (self.root / CHROME, damaged):
            with self.subTest(path=path.name), source_damage_sink(lambda _source, _reason: None):
                with open_sqlite_snapshot(path, recursive_views=True) as connection:
                    self.assertEqual(connection.execute("SELECT count(*) FROM three").fetchone()[0], 3)
                with open_sqlite_snapshot(path) as connection, self.assertRaisesRegex(sqlite3.DatabaseError, "not authorized"):
                    connection.execute("SELECT count(*) FROM three").fetchone()

    def test_a_small_database_cannot_compute_large_rows(self) -> None:
        database(
            self.root / CHROME,
            "CREATE TABLE urls(id INTEGER PRIMARY KEY, url, title TEXT AS (hex(zeroblob(200000))), visit_count, typed_count, "
            "last_visit_time, hidden)",
            *(f"INSERT INTO urls(id, url, visit_count) VALUES({n}, 'http://site{n}.kr/', 1)" for n in range(1, 21)),
        )

        kept, _summary, rows = self.collect("browser")

        self.assertEqual(kept["browser-history"], 20)
        self.assertLess((self.base / "browser.jsonl").stat().st_size, 2_000_000)
        [notice] = self.unread(rows)
        self.assertIn("urls.title", notice)

    def test_a_damaged_database_does_not_compute_them_either(self) -> None:
        database(
            self.root / CHROME,
            "CREATE TABLE urls(id INTEGER PRIMARY KEY, url, title TEXT AS (hex(zeroblob(200000))), visit_count, typed_count, "
            "last_visit_time, hidden)",
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1000) "
            "INSERT INTO urls(id, url, visit_count) SELECT i, 'http://site' || i || '.kr/', 1 FROM n",
        )
        damage_leaf_pages(self.root / CHROME, "urls", 2)

        kept, _summary, rows = self.collect("browser")

        self.assertGreater(kept["browser-history"], 700)
        self.assertLess((self.base / "browser.jsonl").stat().st_size, 20_000_000)
        self.assertEqual(len(self.unread(rows)), 2)

    def test_a_stored_value_close_to_the_file_size_is_read(self) -> None:
        path = self.base / "large.sqlite"
        database(path, "CREATE TABLE t(v)", "INSERT INTO t VALUES(hex(zeroblob(3000000)))")
        with open_sqlite_snapshot(path) as connection:
            self.assertEqual(connection.execute("SELECT length(v), length(hex(v)) FROM t").fetchone()[:], (6_000_000, 12_000_000))
            if sys.version_info >= (3, 11):
                with self.assertRaises(sqlite3.Error):
                    connection.execute("SELECT zeroblob(500000000)").fetchone()


class DamagedFileTests(DamagedEvidenceTest):
    def assert_rows_survive(self, kind: str, bad: str, content: str | bytes, *, named: bool = True) -> None:
        whole, _summary, _rows = self.collect(kind)
        self.assertTrue(whole)
        write(self.root / bad, content)
        clear_collect_cache()
        kept, summary, rows = self.collect(kind)
        self.assertEqual(whole - kept, Counter())
        self.assertNotEqual(summary["collection_status"], "failed-isolated")
        if named:
            self.assertTrue(any(Path(bad).name in notice or "Docker" in notice for notice in self.unread(rows)), rows)

    def test_filesystem_export(self) -> None:
        write(self.root / "mft.csv", "EntryNumber,SequenceNumber,FileName,ParentPath,InUse\n5,1,a.txt,.,True\n")
        self.assert_rows_survive("windows-filesystem", "mft_export.json", DEEP_JSON)

    def test_web_log_line(self) -> None:
        write(self.root / "Windows/System32/drivers/etc/hosts", "127.0.0.1 x\n")
        self.assert_rows_survive(
            "windows-system", "inetpub/logs/LogFiles/W3SVC1/access.log", DEEP_OBJECT + "\n", named=False
        )

    def test_media_sidecar(self) -> None:
        write(self.root / "voice.mp4", b"\0\0\0\x18ftypisom\0\0\0\0isomisom" + bytes(50))
        self.assert_rows_survive("media-image", "voice.mp4.ffprobe.json", DEEP_JSON, named=False)

    def test_kakaotalk_preferences(self) -> None:
        library = "Users/kim/Library/Containers/com.kakao.KakaoTalkMac/Data/Library"
        write(self.root / library / "Application Support/com.kakao.KakaoTalkMac" / ("a" * 78), bytes(range(256)) * 16)
        self.assert_rows_survive(
            "kakaotalk-macos",
            "Users/kim/Library/Preferences/com.kakao.KakaoTalkMac.plist",
            '<?xml version="1.0"?><plist version="1.0"><dict><key>a</key>',
            named=False,
        )
        _kept, _summary, rows = self.collect("kakaotalk-macos")
        self.assertIn("unreadable_plist_paths", json.dumps(rows))

    def test_ai_export(self) -> None:
        write(
            self.root / "chatgpt/conversations.json",
            json.dumps([{"title": "t", "messages": [{"role": "user", "content": "question about files"}]}]),
        )
        self.assert_rows_survive("cloud-export", "chatgpt/z-conversations.json", DEEP_JSON)

    def test_event_message_catalog(self) -> None:
        write(
            self.root / "logs/security-events.jsonl",
            json.dumps({"EventID": 4624, "Channel": "Security", "TimeCreated": "2026-01-01T00:00:00Z", "Computer": "PC"}),
        )
        self.assert_rows_survive("eventlog", "message-catalog.json", DEEP_JSON, named=False)

    def test_volatility_output(self) -> None:
        write(self.root / "windows.pslist.json", json.dumps([{"PID": 4, "ImageFileName": "System"}]))
        self.assert_rows_survive("memory-volatility", "windows.netscan.json", DEEP_JSON)

    def test_docker_container_config(self) -> None:
        containers = "var/lib/docker/containers"
        write(self.root / containers / "bbb/config.v2.json", json.dumps({"ID": "bbb", "Config": {"Image": "nginx"}}))
        self.assert_rows_survive("linux-system", f"{containers}/aaa/config.v2.json", DEEP_JSON)


class StoppingCollector:
    collector_kind = "stopping"
    name = "stopping"
    description = "yields rows, then meets a file it cannot parse"
    target_platform = "any"

    def supported(self) -> bool:
        return True

    def collect(self, root: Path):
        from rapidtriage.core.models import ArtifactRecord

        for number in range(3):
            yield ArtifactRecord(provider=self.name, artifact_type="row", path=str(root / str(number)), supported=True, details={})
        raise RecursionError("nested too deeply")


class StoppedCollectorTests(DamagedEvidenceTest):
    def test_rows_before_a_parse_failure_are_kept_on_every_path(self) -> None:
        for mode in ("inline", "cached", "stream", "pump"):
            with self.subTest(mode), patch(
                "rapidtriage.core.artifacts.collection.get_artifact_collector", return_value=StoppingCollector()
            ):
                payload = run_artifact_collection(
                    self.root,
                    kind="stopping",
                    use_cache=mode == "cached",
                    records_path=self.base / f"{mode}.jsonl" if mode in {"stream", "pump"} else None,
                    check_cancel=(lambda: False) if mode == "pump" else None,
                )
                self.assertEqual(payload["summary"]["artifact_count"], 3)
                self.assertEqual(payload["summary"]["artifact_type_counts"], {"row": 3})
                self.assertEqual(payload["summary"]["collection_status"], "unreadable-partial")
                self.assertEqual(payload["parser_errors"][0]["error_type"], "RecursionError")


if __name__ == "__main__":
    unittest.main()
