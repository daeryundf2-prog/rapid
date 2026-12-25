"""Stores of Windows XP and older: what is read, and that what is not read is named."""

from __future__ import annotations

import datetime as dt
import hashlib
import importlib
import json
import os
import struct
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.email_clients import EmailClientsProvider
from rapidtriage.artifacts.windows.browser import WindowsBrowserArtifactsProvider
from rapidtriage.artifacts.windows.browser.row_records import BrowserRowContext
from rapidtriage.artifacts.windows.browser.webcache import history_row_records
from rapidtriage.artifacts.windows.filesystem import WindowsFilesystemProvider
from rapidtriage.artifacts.windows.os_account import WindowsOsAccountProvider
from rapidtriage.artifacts.windows.registry import WindowsRegistryProvider
from rapidtriage.core.silent_failure import inventory_target_files
from rapidtriage.core.timeline import run_timeline
from rapidtriage.core.timeline.artifact_events import build_artifact_summary
from rapidtriage.core.timeline.detail_events import iter_artifact_detail_events
from rapidtriage.core.user_activity import classify_row
from tests.test_parser_quality_registry import (
    REG_BINARY,
    REG_DWORD,
    REG_SZ,
    HiveWriter,
    Key,
    dword,
    sz,
    write_hive,
)

PROFILE = "Documents and Settings/Kim"
DBX = bytes.fromhex("cfad12fec5fd746f") + bytes(100)


SID = "S-1-5-21-1-2-3-1003"
EPOCH = dt.datetime(1601, 1, 1)
VISIT = dt.datetime(2004, 8, 20, 15, 4, 51)
LOCAL = VISIT - dt.timedelta(hours=5)


def filetime(moment: dt.datetime) -> int:
    return int((moment - EPOCH).total_seconds()) * 10_000_000


def info2(*records: tuple[int, str, int], removed: tuple[int, ...] = (), wide: bool = True) -> bytes:
    """An INFO2 file of (number, original path, size) records deleted at ``VISIT``."""
    data = struct.pack("<IIIII", 5, 0, 0, 800 if wide else 280, 0)
    for number, path, size in records:
        ansi = path.encode("cp949")
        ansi = (b"\0" + ansi[1:] if number in removed else ansi).ljust(260, b"\0")
        data += ansi + struct.pack("<IIQI", number, 2, filetime(VISIT), size)
        data += path.encode("utf-16-le").ljust(520, b"\0") if wide else b""
    return data


def url_record(location: str, primary: dt.datetime, secondary: dt.datetime, *, data: bytes = b"", file_name: str = "", hits: int = 1, version: str = "5.2") -> bytes:
    """A ``URL`` record laid out as the libmsiecf format document says."""
    old = version == "4.7"
    body = bytearray(104)
    start = 104
    placed = []
    for item in (location.encode("cp949") + b"\0", file_name.encode() + b"\0", data):
        placed.append(start)
        body += item + bytes(-len(item) % 8)
        start = len(body)
    struct.pack_into("<QQ", body, 8, filetime(secondary), filetime(primary))
    struct.pack_into("<I", body, 56 if old else 52, placed[0])
    struct.pack_into("<I", body, 64 if old else 60, placed[1] if file_name else 0)
    struct.pack_into("<II", body, 72 if old else 68, placed[2] if data else 0, len(data))
    struct.pack_into("<I", body, 88 if old else 84, hits)
    if old:
        struct.pack_into("<Q", body, 24, filetime(dt.datetime(2005, 1, 2, 3, 4, 6)))
    else:
        struct.pack_into("<HH", body, 24, (2005 - 1980) << 9 | 1 << 5 | 2, 3 << 11 | 4 << 5 | 3)
    body += bytes(-len(body) % 128)
    body[0:8] = b"URL " + struct.pack("<I", len(body) // 128)
    return bytes(body)


def index_dat(*records: bytes, free: tuple[int, ...] = (), version: str = "5.2", folders: tuple[str, ...] = (), table: bool = True) -> bytes:
    """An index.dat of ``records`` and the hash table that lists them; the blocks of those numbered in ``free`` are marked unused."""
    if table:
        offsets, start = [], 0x4000 + 4096
        for number, record in enumerate(records):
            offsets += [] if number in free else [start]
            start += len(record)
        entries = b"".join(struct.pack("<II", 64 * (number + 1), offset) for number, offset in enumerate(offsets))
        records = ((b"HASH" + struct.pack("<III", 32, 0, 0) + entries).ljust(4096, b"\x03"), *records)
        free = tuple(number + 1 for number in free)
    head = bytearray(0x4000)
    head[0:28] = f"Client UrlCache MMF Ver {version}\0".encode()
    struct.pack_into("<II", head, 28, 0x4000 + sum(map(len, records)), 0x4000 if table else 0)
    struct.pack_into("<I", head, 72, len(folders))
    for number, name in enumerate(folders):
        struct.pack_into("<I8s", head, 76 + 12 * number, 1, name.encode())
    block = 0
    for number, record in enumerate(records):
        for _ in range(len(record) // 128):
            head[0x250 + block // 8] |= (number not in free) << block % 8
            block += 1
    return bytes(head) + b"".join(records)


class XpTestCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        (self.root / PROFILE / "Application Data").mkdir(parents=True)

    def put(self, relative: str, data: bytes) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def collect(self, provider):
        rows = list(provider.collect(self.root))
        return rows, " ".join(provider.collection_notes)


class UnreadStoreNoteTests(XpTestCase):
    def test_outlook_express_stores_are_named_and_not_reported_as_a_missing_mail_client(self) -> None:
        folder = f"{PROFILE}/Local Settings/Application Data/Identities/{{A}}/Microsoft/Outlook Express"
        self.put(f"{folder}/alt.example.dbx", DBX)
        self.put(f"{PROFILE}/Application Data/Dropbox/config.dbx", b"encrypted database of another program")
        rows, notes = self.collect(EmailClientsProvider())
        [row] = rows
        self.assertEqual(("email-client-profile", "Kim", "Outlook Express"), (row.artifact_type, row.details["user"], row.details["mail_client"]))
        self.assertEqual(["alt.example"], [item["folder"] for item in row.details["mail_folders"]])
        self.assertIn("alt.example.dbx", notes)
        self.assertNotIn("config.dbx", notes)
        self.assertNotIn("발견되지 않았습니다", notes)

    def test_program_folders_at_their_xp_place_are_named(self) -> None:
        self.put(f"{PROFILE}/Application Data/Thunderbird/Profiles/a.default/prefs.js", b"")
        self.put(f"{PROFILE}/Local Settings/Application Data/Google/Chrome/User Data/Default/History", b"")
        _, mail = self.collect(EmailClientsProvider())
        _, web = self.collect(WindowsBrowserArtifactsProvider())
        self.assertIn("Thunderbird", mail)
        self.assertNotIn("발견되지 않았습니다", mail)
        self.assertIn("chrome", web)

    @unittest.skipIf(os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() == 0, "needs a file that cannot be opened")
    def test_file_that_cannot_be_opened_is_not_given_a_format(self) -> None:
        locked = [
            self.put(f"{PROFILE}/AppData/Local/Packages/App/SystemAppData/Helium/User.dat", b"regf"),
            self.put(f"{PROFILE}/AppData/Roaming/Dropbox/config.dbx", b"encrypted"),
        ]
        for path in locked:
            path.chmod(0)
            self.addCleanup(path.chmod, 0o600)
        _, accounts = self.collect(WindowsOsAccountProvider())
        rows, mail = self.collect(EmailClientsProvider())
        self.assertEqual([], [row.artifact_type for row in rows])
        for notes, name in ((accounts, "User.dat"), (mail, "config.dbx")):
            self.assertIn("확인하지 못한 파일 1개", notes)
            self.assertIn(name, notes)
            self.assertNotIn("를 읽지 않았습니다", notes)

    def test_office_index_is_no_browser_store(self) -> None:
        for relative, count in (("Application Data/Microsoft/Office/Recent/index.dat", 0), ("Local Settings/Temporary Internet Files/Content.IE5/index.dat", 1)):
            self.put(f"{PROFILE}/{relative}", b"x")
            self.assertEqual(count, inventory_target_files(self.root)["target_counts"]["browser"])

    def test_windows_98_registry_is_named(self) -> None:
        self.put("WINDOWS/SYSTEM.DAT", b"CREG" + bytes(60))
        self.put("Games/system.dat", b"not a registry")
        _, notes = self.collect(WindowsOsAccountProvider())
        self.assertIn("SYSTEM.DAT", notes)
        self.assertNotIn("Games", notes)


class RecyclerIndexTests(XpTestCase):
    def bin_rows(self) -> list[dict[str, object]]:
        return [row.details for row in WindowsFilesystemProvider().collect(self.root) if row.artifact_type == "recycle-bin-entry"]

    def test_records_give_the_original_path_the_time_and_the_file_in_the_bin(self) -> None:
        self.put(f"RECYCLER/{SID}/INFO2", info2((1, "C:\\문서\\a.exe", 4096), (2, "C:\\b.txt", 512), (3, "C:\\folder.d", 9000), removed=(2,)))
        self.put(f"RECYCLER/{SID}/Dc1.exe", b"MZ" + bytes(4000))
        self.put(f"RECYCLER/{SID}/Dc3.d/inner.txt", b"x")
        first, second, third = self.bin_rows()
        self.assertEqual(
            ("C:\\문서\\a.exe", "2004-08-20T15:04:51+00:00", SID, "Dc1.exe", "present", "in-bin", "recycled"),
            (*(first[key] for key in ("original_path", "deleted_at", "sid_hint", "recycle_id", "recycle_body_status", "record_state")), first["recovery"]["deletion_state"]),
        )
        self.assertTrue(str(first["paired_payload_path"]).endswith("Dc1.exe"))
        self.assertIn("대응 휴지통 본문 있음: Dc1.exe", build_artifact_summary("recycle-bin-entry", str(first["source_path"]), first))
        self.assertEqual(("C:\\b.txt", "missing", "removed-from-bin"), (second["original_path"], second["recycle_body_status"], second["record_state"]))
        self.assertEqual(("directory", "present"), (third["paired_payload_kind"], third["recycle_body_status"]))

    def test_windows_98_record_keeps_the_drive_of_a_removed_item(self) -> None:
        self.put("RECYCLED/INFO2", info2((7, "C:\\내 문서\\a.txt", 10), removed=(7,), wide=False))
        [row] = self.bin_rows()
        self.assertEqual(("C:\\내 문서\\a.txt", "", "Dc7.txt"), (row["original_path"], row["sid_hint"], row["recycle_id"]))

    def test_content_of_another_length_is_not_called_the_deleted_file(self) -> None:
        self.put(f"RECYCLER/{SID}/INFO2", info2((1, "C:\\a.bin", 4096)))
        self.put(f"RECYCLER/{SID}/Dc1.bin", b"x" * 5000)
        self.assertEqual("size-mismatch", self.bin_rows()[0]["recycle_body_status"])

    def test_damaged_index_is_reported(self) -> None:
        self.put(f"RECYCLER/{SID}/INFO2", info2((1, "C:\\a.txt", 10), (2, "C:\\b.txt", 10))[:-100])
        rows = [row for row in WindowsFilesystemProvider().collect(self.root) if "INFO2" in row.path]
        self.assertEqual(["recycle-bin-entry", "collection-error"], [row.artifact_type for row in rows])


    def test_name_that_this_file_system_refuses_keeps_the_record_and_the_other_users(self) -> None:
        long = bytearray(info2((1, "C:\\x", 10)))
        long[20 + 280 : 20 + 800] = ("C:\\" + "b" * 256).encode("utf-16-le").ljust(520, b"\0")
        self.put(f"RECYCLER/{SID}/INFO2", bytes(long))
        self.put(f"RECYCLER/{SID[:-1]}4/INFO2", info2((1, "C:\\b.txt", 10)))
        self.assertEqual({"C:\\" + "b" * 256, "C:\\b.txt"}, {row["original_path"] for row in self.bin_rows()})

    def test_path_comes_from_the_other_copy_when_one_is_empty_and_a_difference_is_shown(self) -> None:
        empty, other = bytearray(info2((1, "C:\\문서.txt", 10))), bytearray(info2((2, "C:\\a.txt", 10)))
        empty[20 + 280 :] = bytes(520)
        other[20 : 20 + 8] = b"C:\\z.txt"
        self.put(f"RECYCLER/{SID}/INFO2", bytes(empty) + bytes(other[20:]))
        self.put(f"RECYCLER/{SID}/Dc1.txt", b"x" * 10)
        first, second = self.bin_rows()
        self.assertEqual(("C:\\문서.txt", "cp949", "present"), (first["original_path"], first["original_path_encoding"], first["recycle_body_status"]))
        self.assertNotIn("original_path_ansi", first)
        self.assertEqual(("C:\\a.txt", "C:\\z.txt"), (second["original_path"], second["original_path_ansi"]))

    def test_bytes_that_are_no_record_give_no_row(self) -> None:
        noise = bytes(range(255, 5, -1)) * 4
        self.put(f"RECYCLER/{SID}/INFO2", info2((1, "C:\\a.txt", 10)) + noise[:800])
        rows = [row for row in WindowsFilesystemProvider().collect(self.root) if "INFO2" in row.path]
        self.assertEqual(["recycle-bin-entry", "collection-error"], [row.artifact_type for row in rows])


class IndexDatTests(XpTestCase):
    def rows(self, artifact_type: str) -> list[dict[str, object]]:
        return [row.details for row in WindowsBrowserArtifactsProvider().collect(self.root) if row.artifact_type == artifact_type]

    def test_time_zone_of_a_visit_follows_the_kind_of_history(self) -> None:
        history = f"{PROFILE}/Local Settings/History/History.IE5"
        title = "제목".encode("utf-16-le") + b"\0\0"
        data = struct.pack("<HBB", 4 + len(title), 0x10, 0x1F) + title + bytes(4)
        self.put(f"{history}/index.dat", index_dat(url_record("Visited: J. Kim@http://a.kr/", VISIT, VISIT, data=data, hits=3)))
        week = VISIT + dt.timedelta(days=5)
        self.put(f"{history}/MSHist012004081620040823/index.dat", index_dat(url_record(":2004081620040823: J. Kim@http://a.kr/", week, LOCAL)))
        self.put(f"{history}/MSHist012004082020040821/index.dat", index_dat(url_record(":2004082020040821: J. Kim@:Host: a.kr", VISIT, LOCAL)))
        main, weekly, daily = self.rows("browser-history")
        self.assertEqual(
            ("Kim", "http://a.kr/", "제목", 3, "2004-08-20T15:04:51+00:00", "UTC"),
            tuple(main[key] for key in ("user", "url", "title", "visit_count", "timestamp", "timestamp_timezone")),
        )
        self.assertEqual(
            ("2004-08-20T10:04:51", "local-unknown", "2004-08-25T15:04:51+00:00"),
            tuple(weekly[key] for key in ("timestamp", "timestamp_timezone", "history_created_at")),
        )
        self.assertEqual(
            ("2004-08-20T15:04:51+00:00", "UTC", "2004-08-20T10:04:51", "a.kr"),
            tuple(daily[key] for key in ("timestamp", "timestamp_timezone", "last_visited_local_at", "domain")),
        )

    def test_cache_and_cookie_records(self) -> None:
        cache = f"{PROFILE}/Local Settings/Temporary Internet Files/Content.IE5"
        for version in ("5.2", "4.7"):
            with self.subTest(version=version):
                page = url_record(
                    "http://a.kr/p.htm", VISIT, LOCAL, data=b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n", file_name="p[1].htm", version=version
                )
                self.put(f"{cache}/index.dat", index_dat(page, version=version, folders=("ABCD1234",)))
                self.put(f"{cache}/ABCD1234/p[1].htm", b"<html>")
                [entry] = self.rows("browser-cache-entry")
                self.assertEqual(
                    ("http://a.kr/p.htm", "2004-08-20T15:04:51+00:00", "2005-01-02T03:04:06+00:00", "hashed", 6, "text/html"),
                    tuple(entry[key] for key in ("url", "accessed_at", "expires_at", "body_status", "body_size", "content_type")),
                )
        self.put(f"{PROFILE}/Cookies/index.dat", index_dat(url_record("Cookie:j. kim@a.kr/x", VISIT, LOCAL)))
        [cookie] = self.rows("browser-cookie")
        self.assertEqual(("a.kr", "/x", "j. kim"), (cookie["host"], cookie["path"], cookie["webcache_user"]))

    def test_deleted_and_damaged_records_are_told_apart(self) -> None:
        kept, gone = (url_record(f"Visited: k@http://{name}.kr/", VISIT, VISIT) for name in ("kept", "gone"))
        damaged = bytearray(url_record("Visited: k@http://c.kr/", VISIT, VISIT))
        damaged[4:8] = b"\xff\xff\xff\x00"
        self.put(f"{PROFILE}/Local Settings/History/History.IE5/index.dat", index_dat(kept, gone, bytes(damaged), free=(1,)))
        rows = list(WindowsBrowserArtifactsProvider().collect(self.root))
        history = {row.details["url"]: row.details["record_deleted_flag"] for row in rows if row.artifact_type == "browser-history"}
        self.assertEqual({"http://kept.kr/": False, "http://gone.kr/": True, "http://c.kr/": False}, history)
        self.assertEqual(1, sum(row.artifact_type == "collection-error" for row in rows))

    def test_unknown_version_is_reported_and_another_programs_file_is_not(self) -> None:
        self.put("WINDOWS/HelpCtr/index.dat", b"help cache")
        self.put(f"{PROFILE}/Cookies/index.dat", index_dat(version="9.9"))
        [row] = WindowsBrowserArtifactsProvider().collect(self.root)
        self.assertEqual("collection-error", row.artifact_type)
        self.assertIn("9.9", row.details["reason_ko"])


class DamagedIndexDatTests(XpTestCase):
    """A live record that no row shows is reported."""

    NAMES = ("a", "b", "c", "d")

    def read(self, data: bytes) -> tuple[dict[str, bool], list[str], str]:
        self.put(f"{PROFILE}/Local Settings/History/History.IE5/index.dat", data)
        rows = list(WindowsBrowserArtifactsProvider().collect(self.root))
        history = {row.details["url"][7:8]: row.details["record_deleted_flag"] for row in rows if row.artifact_type == "browser-history"}
        errors = [row.details["reason_ko"] for row in rows if row.artifact_type == "collection-error"]
        [store] = [row for row in rows if row.artifact_type == "msiecf-file"]
        return history, errors, store.details["coverage_status"]

    def records(self) -> list[bytes]:
        return [url_record(f"Visited: k@http://{name}.kr/", VISIT, VISIT) for name in self.NAMES]

    def test_whole_file_has_no_error(self) -> None:
        self.assertEqual((dict.fromkeys(self.NAMES, False), [], "parsed"), self.read(index_dat(*self.records())))

    def test_uninitialized_hash_table_blocks_are_no_damage(self) -> None:
        reserved = bytes.fromhex("efbeadde").ljust(4096, b"\0")
        self.assertEqual((dict.fromkeys(self.NAMES, False), [], "parsed"), self.read(index_dat(*self.records(), reserved)))

    def test_cut_file(self) -> None:
        data = index_dat(*self.records())
        for size, left in ((len(data) - 512, "ab"), (0x4000, ""), (0x100, "")):
            with self.subTest(size=size):
                history, errors, status = self.read(data[:size])
                self.assertEqual((dict.fromkeys(left, False), 1, "partial"), (history, len(errors), status))

    def test_no_block_is_read_twice_as_a_hash_table(self) -> None:
        tables = 200
        size = 0x4000 + tables * 128
        blocks = b"".join(b"HASH" + struct.pack("<III", tables, 0x4000 + 128 * (number + 1), 0) + bytes(112) for number in range(tables))
        head = bytearray(index_dat(table=False))
        struct.pack_into("<II", head, 28, size, 0x4000)
        with patch("rapidtriage.artifacts.windows.browser.index_dat.struct.unpack_from", side_effect=struct.unpack_from) as reads:
            self.read(bytes(head) + blocks)
        self.assertLessEqual(reads.call_count, size // 8)

    def test_live_record_without_its_signature(self) -> None:
        records = self.records()
        records[1] = bytes(4) + records[1][4:]
        history, errors, status = self.read(index_dat(*records))
        self.assertEqual((dict.fromkeys("acd", False), 1, "partial"), (history, len(errors), status))

    def test_wrong_length_does_not_hide_the_records_behind_it(self) -> None:
        for table in (True, False):
            for free in ((), (0,)):
                with self.subTest(table=table, free=free):
                    records = self.records()
                    records[0] = records[0][:4] + struct.pack("<I", 6) + records[0][8:]
                    history, errors, _ = self.read(index_dat(*records, free=free, table=table))
                    self.assertEqual({"a": bool(free), "b": False, "c": False, "d": False}, history)
                    # WHY: format: The old length of a deleted record says nothing about the file: its blocks have been used again.
                    self.assertEqual(0 if free else 1, len(errors))

    def test_remains_of_an_old_record_inside_a_live_one_are_not_live(self) -> None:
        old = url_record("Visited: k@http://old.kr/", VISIT, VISIT)
        live = bytearray(url_record("Visited: k@http://new.kr/", VISIT, VISIT) + old)
        live[4:8] = struct.pack("<I", len(live) // 128)
        history, errors, _ = self.read(index_dat(bytes(live)))
        self.assertEqual(({"n": False, "o": True}, []), (history, errors))

    def test_long_values_and_lists_are_cut_and_say_so(self) -> None:
        redirect = bytearray(b"REDR" + struct.pack("<III", 1, 0, 0) + b"http://r.kr/\0").ljust(128, b"\0")
        page = url_record("Visited: k@http://long.kr/" + "x" * 100_000, VISIT, VISIT, data=struct.pack("<HBB", 4, 2, 0) * 100_000)
        umlaut = "Visited: Ärger@http://u.kr/".encode("cp1252").decode("cp949")
        self.put(f"{PROFILE}/Cookies/index.dat", index_dat(page, url_record(umlaut, VISIT, VISIT), *[bytes(redirect)] * 600, table=False))
        rows = [row.details for row in WindowsBrowserArtifactsProvider().collect(self.root)]
        store, long, guessed = rows[0], rows[1], rows[2]
        self.assertEqual((500, 600, True), (len(store["url_list"]), store["url_list_total"], store["url_list_truncated"]))
        self.assertIn("600", store["url_list_note"])
        self.assertTrue(long["url_truncated"])
        self.assertLess(len(long["url"]), 10_000)
        self.assertEqual((True, "cp949"), (guessed["url_encoding_guessed"], guessed["url_encoding"]))


class DeletedVisitTests(XpTestCase):
    ADDRESS = "http://www.google.com/search?q=wipe"

    def test_deleted_visit_is_called_deleted_and_does_not_date_the_search(self) -> None:
        later = VISIT + dt.timedelta(days=3)
        for free, expected in (((0,), (False, "2004-08-23T15:04:51+00:00")), ((0, 1), (True, "2004-08-23T15:04:51+00:00"))):
            for order in ((VISIT, later), (later, VISIT)) if len(free) == 2 else ((VISIT, later),):
                with self.subTest(free=free, order=order):
                    data = index_dat(*(url_record(f"Visited: k@{self.ADDRESS}", moment, moment) for moment in order), free=free)
                    self.put(f"{PROFILE}/Local Settings/History/History.IE5/index.dat", data)
                    rows = list(WindowsBrowserArtifactsProvider().collect(self.root))
                    [search] = [row.details for row in rows if row.artifact_type == "browser-search"]
                    self.assertEqual(expected, (search["record_deleted_flag"], search["timestamp"]))
                    first = next(row.details for row in rows if row.artifact_type == "browser-history")
                    activity = classify_row("browser-history", "browser", {"details": first})
                    self.assertEqual("웹 방문 (지워진 기록)", activity.action_label)

    def test_webcache_rows_take_the_same_way(self) -> None:
        def row(day: int, *, deleted: bool) -> tuple:
            time = f"2024-01-0{day}T00:00:00+00:00"
            fields = {"url": self.ADDRESS, "domain": "www.google.com", "row_kind": "webcache-history", "record_deleted_flag": deleted, "last_visited_at": time}
            return "browser-history", time, "last-visited", fields, "Container_1", day

        context = BrowserRowContext(provider="p", user="k", browser="ie-edge-legacy", profile="WebCacheV01")
        rows = list(history_row_records(context, Path("WebCacheV01.dat"), [row(2, deleted=False), row(3, deleted=True)]))
        self.assertEqual((False, "2024-01-02T00:00:00+00:00"), (rows[2].details["record_deleted_flag"], rows[2].details["timestamp"]))
        payload = {"artifacts": [{"artifact_type": row.artifact_type, "path": row.path, "provider": row.provider, "details": row.details} for row in rows]}
        source = self.put("artifacts_browser.json", json.dumps({"command": "artifacts", "kind": "browser", **payload}).encode())
        events = run_timeline(root=self.root, input_kind="folder", files_inputs=[], docs_inputs=[], artifacts_inputs=[source])["events"]
        marked = {event["timestamp"][:10]: "지워진 기록" in event["summary"] for event in events if "browser-history" in event["event_type"]}
        self.assertEqual({"2024-01-02": False, "2024-01-03": True}, marked)


class FileIsolationTests(XpTestCase):
    def test_a_file_that_fails_does_not_end_the_file_system_collection(self) -> None:
        for name in ("a", "b"):
            self.put(f"{name}/$LogFile", b"RCRD" + bytes(5000))
        for name, sid in (("a", SID), ("b", SID[:-1] + "4")):
            self.put(f"RECYCLER/{sid}/INFO2", info2((1, f"C:\\{name}.txt", 10)))
        for target in ("logfile.build_ntfs_logfile_inventory_record", "recycler_info2.recycle_bin_sibling_index"):
            module, name = target.split(".")
            real = getattr(importlib.import_module(f"rapidtriage.artifacts.windows.filesystem.{module}"), name)
            failed: list[Path] = []

            def fail_once(path: Path, real=real, failed=failed, **options):
                if not failed:
                    failed.append(path)
                    raise OSError(63, "File name too long")
                return real(path, **options)

            with self.subTest(target=target), patch(f"rapidtriage.artifacts.windows.filesystem.{target}", fail_once):
                kinds = Counter(row.artifact_type for row in WindowsFilesystemProvider().collect(self.root))
                expected = {"collection-error": 1, "ntfs-logfile-transaction-candidate": 1 if module == "logfile" else 2, "recycle-bin-entry": 2 if module == "logfile" else 1}
                self.assertEqual(expected, {name: kinds[name] for name in expected})


    def test_a_source_is_opened_once_for_its_rows_and_its_hash(self) -> None:
        names = ("$MFT", "$LogFile", "folder.$I30", "a.txt.Zone.Identifier", "$IAAAAAA.txt", "INFO2")
        for name in names[:4]:
            self.put(f"vol/{name}", b"x" * 2000)
        self.put(f"$Recycle.Bin/{SID}/$IAAAAAA.txt", struct.pack("<QQQ", 1, 5, filetime(VISIT)).ljust(544, b"\0"))
        self.put(f"RECYCLER/{SID}/INFO2", info2((1, "C:\\a.txt", 10)))
        opened: Counter[str] = Counter()
        real_open = Path.open

        def count(path: Path, *args, **kwargs):
            opened[path.name] += 1
            return real_open(path, *args, **kwargs)

        provider = "rapidtriage.artifacts.windows.filesystem.provider"
        # WHY: format: these two read the same files for rows of their own.
        others = [patch(f"{provider}.{name}", return_value=()) for name in ("collect_signature_mismatch_artifacts", "collect_ntfs_volume_information")]
        with others[0], others[1], patch.object(Path, "open", count):
            rows = list(WindowsFilesystemProvider().collect(self.root))
        self.assertEqual(dict.fromkeys(names, 1), {name: opened[name] for name in names})
        hashes = {Path(row.path).name: row.details["source_hashes"]["sha256"] for row in rows if "source_hashes" in row.details}
        self.assertEqual(hashlib.sha256(b"x" * 2000).hexdigest(), hashes["$MFT"])

    def test_source_that_cannot_be_opened_is_an_error_and_keeps_what_is_known_without_it(self) -> None:
        for name in ("$MFT", "$LogFile", "$J", "folder.$I30", "a.txt.Zone.Identifier", "locked.pdf"):
            self.put(f"vol/{name}", b"x" * 2000)
        index = struct.pack("<QQQ", 1, 5, filetime(VISIT)) + "C:\\a.txt".encode("utf-16-le").ljust(520, b"\0")
        self.put(f"$Recycle.Bin/{SID}/$IAAAAAA.txt", index)
        self.put(f"$Recycle.Bin/{SID}/$RAAAAAA.txt", b"hello")
        self.put(f"$Recycle.Bin/{SID}/$IBBBBBB.txt", index)
        self.put(f"$Recycle.Bin/{SID}/$RBBBBBB.txt", b"hello")
        locked = {"$MFT", "$LogFile", "$J", "folder.$I30", "a.txt.Zone.Identifier", "locked.pdf", "$IAAAAAA.txt", "$RBBBBBB.txt"}
        real_open = Path.open

        def refuse(path: Path, *args, **kwargs):
            if path.name in locked:
                raise PermissionError(13, "locked", str(path))
            return real_open(path, *args, **kwargs)

        with patch.object(Path, "open", refuse):
            rows = list(WindowsFilesystemProvider().collect(self.root))
        errors = [row for row in rows if row.artifact_type == "collection-error"]
        self.assertEqual(sorted(locked - {"locked.pdf"}), sorted(Path(row.path).name for row in errors if row.path != str(self.root)))
        [scan] = [row.details["reason_ko"] for row in errors if row.path == str(self.root)]
        self.assertIn("locked.pdf", scan)
        deleted = {row.details["recycle_id"]: row.details for row in rows if row.artifact_type == "recycle-bin-entry"}
        self.assertEqual(("unreadable", True), (deleted["AAAAAA.txt"]["metadata_status"], bool(deleted["AAAAAA.txt"]["paired_payload_path"])))
        self.assertEqual(("C:\\a.txt", "unreadable"), (deleted["BBBBBB.txt"]["original_path"], deleted["BBBBBB.txt"]["recycle_body_status"]))


class XpRegistryValueTests(XpTestCase):
    def hive_rows(self, relative: str, root: Key, artifact_type: str) -> list[dict[str, object]]:
        write_hive(self.root, relative, HiveWriter().build(root))
        return [row.details for row in WindowsRegistryProvider().collect(self.root) if row.artifact_type == artifact_type]

    def test_network_card_is_joined_to_its_interface_by_the_guid(self) -> None:
        guid = "{11111111-2222-3333-4444-555555555555}"
        software = Key("ROOT")
        card = software.path("Microsoft\\Windows NT\\CurrentVersion\\NetworkCards\\2")
        card.value("ServiceName", REG_SZ, sz(guid)).value("Description", REG_SZ, sz("Example Ethernet"))
        [row] = self.hive_rows("WINDOWS/system32/config/software", software, "registry-network-card")
        self.assertEqual(("Example Ethernet", guid), (row["card_description"], row["interface_guid"]))
        system = Key("ROOT")
        system.path("Select").value("Current", REG_DWORD, dword(1))
        adapter = system.path("ControlSet001\\Control\\Class\\{4D36E972-E325-11CE-BFC1-08002BE10318}\\0001")
        adapter.value("NetCfgInstanceId", REG_SZ, sz(guid)).value("DriverDesc", REG_SZ, sz("Example Ethernet"))
        system.path(f"ControlSet001\\Services\\Tcpip\\Parameters\\Interfaces\\{guid.lower()}").value("IPAddress", REG_SZ, sz("10.0.0.2"))
        [interface] = self.hive_rows("WINDOWS/system32/config/system", system, "windows-network-interface")
        self.assertEqual("Example Ethernet", interface["adapter_description"])

    def test_installation_time_of_a_windows_without_install_time_is_a_timeline_event(self) -> None:
        software = Key("ROOT")
        software.path("Microsoft\\Windows NT\\CurrentVersion").value("InstallDate", REG_DWORD, dword(1092955707))
        [row] = self.hive_rows("WINDOWS/system32/config/software", software, "windows-os-version")
        [event] = iter_artifact_detail_events("windows-os-version", row)
        self.assertEqual("2004-08-19T22:48:27+00:00", event["timestamp"])

    def test_outlook_express_accounts_without_their_passwords(self) -> None:
        user = Key("ROOT")
        accounts = "Software\\Microsoft\\Internet Account Manager\\Accounts"
        mail = user.path(f"{accounts}\\00000001")
        mail.value("POP3 Server", REG_SZ, sz("pop.a.kr")).value("POP3 User Name", REG_SZ, sz("kim"))
        mail.value("SMTP Server", REG_SZ, sz("smtp.a.kr")).value("SMTP Email Address", REG_SZ, sz("kim@a.kr"))
        mail.value("POP3 Password2", REG_BINARY, b"secret-bytes")
        news = user.path(f"Identities\\{{B}}\\{accounts}\\00000001")
        news.value("NNTP Server", REG_SZ, sz("news.a.kr"))
        user.path("Identities\\{B}").value("Username", REG_SZ, sz("둘째"))
        user.path(f"{accounts}\\Bigfoot").value("LDAP Server", REG_SZ, sz("ldap.example.com"))
        rows = self.hive_rows(f"{PROFILE}/NTUSER.DAT", user, "email-client-account")
        self.assertEqual(
            [("kim@a.kr", "pop3", "pop.a.kr", "kim", "smtp.a.kr", True, ""), ("news.a.kr", "nntp", "news.a.kr", "", "", False, "둘째")],
            [
                tuple(row[key] for key in ("account", "server_type", "server_hostname", "server_username", "smtp_server", "password_saved", "identity_name"))
                for row in rows
            ],
        )
        self.assertNotIn("secret-bytes", str(rows))


if __name__ == "__main__":
    unittest.main()
