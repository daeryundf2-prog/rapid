"""macOS browser, quarantine, TCC and KnowledgeC databases: which epoch, which user, which profile.

Mac absolute time (CFAbsoluteTime / Core Data) counts seconds from 2001-01-01 UTC, 978307200 s after the Unix
epoch, so 1700000000 (2023-11-14T22:13:20Z) is 721692800. Chromium counts us from 1601, Firefox us from 1970.
"""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts import knowledgec, macos
from rapidtriage.artifacts.windows.browser import WindowsBrowserArtifactsProvider
from tests.test_firefox_profile_rows import (
    DOWNLOAD_ADDED,
    DOWNLOAD_ENDED,
    write_firefox_profile,
)

UNIX_S = 1_700_000_000
MAC_S = 721_692_800
WEBKIT_US = 13_344_473_600_000_000
INSTANT = "2023-11-14T22:13:20+00:00"
SUPPORT = "Library/Application Support"


class _Temp(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name) / "Users" / "sample"
        self.home.mkdir(parents=True)

    def sqlite(self, relative: str, script: str) -> Path:
        path = self.home / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(path)) as db:
            db.executescript(script)
            db.commit()
        return path


class BrowserEpochTests(_Temp):
    def test_bookmark_only_firefox_keeps_session_inventory_on_both_platforms(self) -> None:
        for folder, prefix in ((f"{SUPPORT}/Firefox", "macos-"), ("AppData/Roaming/Mozilla/Firefox", "")):
            with self.subTest(folder=folder):
                places = self.sqlite(
                    f"{folder}/Profiles/a.default/places.sqlite",
                    """
                    CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER);
                    CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER);
                    CREATE TABLE moz_bookmarks(id INTEGER PRIMARY KEY, type INTEGER, fk INTEGER, title TEXT);
                    INSERT INTO moz_places VALUES(1, 'https://www.google.com/search?q=bookmark', '', 0);
                    INSERT INTO moz_bookmarks VALUES(1, 1, 1, '저장');
                    """,
                )
                sessions = places.parent / "sessionstore-backups"
                sessions.mkdir()
                (sessions / "recovery.js").write_text("{}", encoding="utf-8")
                rows = (macos.collect_macos_browsers(self.home) if prefix
                        else WindowsBrowserArtifactsProvider().collect(self.home.parent.parent))
                kinds = [r.artifact_type for r in rows if r.details.get("browser") == "firefox"]
                self.assertCountEqual(kinds, [prefix + "browser-storage-inventory", "browser-history", "browser-bookmark"])

    def test_visits_survive_without_a_profile_summary(self) -> None:
        self.sqlite(
            f"{SUPPORT}/Google/Chrome/Default/History",
            f"CREATE TABLE visits(id INTEGER PRIMARY KEY, url, visit_time); INSERT INTO visits VALUES(4, 1, {WEBKIT_US});",
        )
        self.sqlite(
            f"{SUPPORT}/Firefox/Profiles/x.default/places.sqlite",
            f"""CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY, place_id, visit_date);
                INSERT INTO moz_historyvisits VALUES(5, 1, {UNIX_S}000000);""",
        )
        safari = self.sqlite(
            "Library/Safari/History.db",
            f"""CREATE TABLE history_visits(id INTEGER PRIMARY KEY, history_item, visit_time REAL, title TEXT);
                INSERT INTO history_visits VALUES(6, 1, {MAC_S}, '남은 제목');""",
        )
        rows = list(macos.collect_macos_browsers(self.home))
        visits = [r.details for r in rows if r.artifact_type == "browser-visit"]
        self.assertEqual([(v["browser"], v["source_row_id"]) for v in visits], [("chrome", 4), ("firefox", 5), ("safari", 6)])
        self.assertEqual({(v["timestamp"], v["url"]) for v in visits}, {(INSTANT, "")})
        self.assertEqual(visits[-1]["title"], "남은 제목")
        self.assertEqual([r.details["browser"] for r in rows if r.artifact_type == "browser-parse-error"], ["chrome", "firefox", "safari"])
        with closing(sqlite3.connect(safari)) as db:
            db.execute("CREATE TABLE history_items(id INTEGER PRIMARY KEY, url TEXT)")
        visits = [r for r in macos.collect_macos_browsers(self.home) if r.artifact_type == "browser-visit"]
        self.assertEqual(len(visits), 3)

    def test_firefox_download_target_survives_a_missing_places_table(self) -> None:
        self.sqlite(
            f"{SUPPORT}/Firefox/Profiles/x.default/places.sqlite",
            f"""CREATE TABLE moz_anno_attributes(id INTEGER PRIMARY KEY, name TEXT);
                CREATE TABLE moz_annos(id INTEGER PRIMARY KEY, place_id, anno_attribute_id, content, dateAdded);
                INSERT INTO moz_anno_attributes VALUES(1, 'downloads/destinationFileURI');
                INSERT INTO moz_annos VALUES(3, 1, 1, 'file:///Downloads/%EB%B3%B4%EA%B3%A0.zip', {UNIX_S}000000);""",
        )
        rows = list(macos.collect_macos_browsers(self.home))
        download, = [r.details for r in rows if r.artifact_type == "browser-download"]
        self.assertEqual((download["target_path"], download["timestamp"], download["url_resolved"]), ("/Downloads/보고.zip", INSTANT, False))
        self.assertTrue(any("moz_places" in r.details.get("reason", "") for r in rows))

    def chrome(self, relative: str, url: str) -> None:
        self.sqlite(
            relative,
            f"""
            CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER);
            CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, transition INTEGER, visit_duration INTEGER);
            CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT, start_time INTEGER, end_time INTEGER, total_bytes INTEGER, state INTEGER);
            CREATE TABLE downloads_url_chains (id INTEGER, chain_index INTEGER, url TEXT);
            INSERT INTO urls VALUES (1, '{url}', 'Title', 3, 1, {WEBKIT_US});
            INSERT INTO visits VALUES (1, 1, {WEBKIT_US}, 1, 0);
            INSERT INTO downloads VALUES (4, '/Users/sample/Downloads/a.zip', {WEBKIT_US + 1_000_000}, 0, 10, 1);
            INSERT INTO downloads_url_chains VALUES (4, 1, 'https://cdn.example/a.zip'), (4, 0, '{url}');
            """,
        )

    def test_each_browser_uses_its_own_epoch_and_profile(self) -> None:
        """history_database.cc (Chromium), nsNavHistory (Firefox PRTime) and Safari History.db (CFAbsoluteTime):
        three different numbers for one instant. Reading one with another's epoch moves it by 31 or 369 years."""
        self.chrome(f"{SUPPORT}/Google/Chrome/Profile 1/History", "https://chrome.example/")
        self.chrome(f"{SUPPORT}/BraveSoftware/Brave-Browser/Default/History", "https://brave.example/")
        (self.home / SUPPORT / "Google/Chrome/Local State").write_text("{}", encoding="utf-8")
        self.sqlite(
            f"{SUPPORT}/Firefox/Profiles/ab12.default/places.sqlite",
            f"""
            CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER);
            CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER);
            INSERT INTO moz_places VALUES (1, 'https://firefox.example/', NULL, 2);
            INSERT INTO moz_historyvisits VALUES (1, 1, {UNIX_S - 5}000000), (2, 1, {UNIX_S}000000);
            """,
        )
        (self.home / SUPPORT / "Firefox/Profiles/empty").mkdir()
        self.sqlite(
            "Library/Safari/History.db",
            f"""
            CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT);
            CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL, title TEXT);
            INSERT INTO history_items VALUES (1, 'https://safari.example/');
            INSERT INTO history_visits VALUES (1, 1, {MAC_S}, 'Safari');
            """,
        )
        rows = [r.details for r in macos.collect_macos_browsers(self.home) if r.artifact_type == "macos-browser-history-downloads"]
        self.assertEqual(
            [(r["user"], r["browser"], r["profile"], r["history"][0]["url"], r["history"][0]["last_visited_at"]) for r in rows],
            [
                ("sample", "chrome", "Profile 1", "https://chrome.example/", INSTANT),
                ("sample", "brave", "Default", "https://brave.example/", INSTANT),
                ("sample", "firefox", "ab12.default", "https://firefox.example/", INSTANT),
                ("sample", "safari", "Default", "https://safari.example/", INSTANT),
            ],
        )
        (download,) = rows[0]["downloads"]
        self.assertEqual((download["started_at"], download["ended_at"], download["source_url"], download["target_path"]),
                         ("2023-11-14T22:13:21+00:00", None, "https://chrome.example/", "/Users/sample/Downloads/a.zip"))

    def test_profile_without_history_keeps_its_storage(self) -> None:
        """Cleared history leaves cookies and web storage behind; the profile must stay visible with its name."""
        self.sqlite(f"{SUPPORT}/Microsoft Edge/Profile 3/Cookies", "CREATE TABLE cookies (host_key TEXT)")
        (row,) = macos.collect_macos_browsers(self.home)
        self.assertEqual(row.artifact_type, "macos-browser-storage-inventory")
        self.assertEqual((row.details["browser"], row.details["profile"], row.details["user"]), ("edge", "Profile 3", "sample"))

    def test_profile_without_history_keeps_local_and_account_logins(self) -> None:
        paths = [
            self.sqlite(
                f"{SUPPORT}/Microsoft Edge/Profile 3/{name}",
                f"""CREATE TABLE logins(id INTEGER PRIMARY KEY, origin_url TEXT, date_created INTEGER, password_value BLOB);
                    INSERT INTO logins VALUES(7, 'https://example.invalid/', {WEBKIT_US}, zeroblob(5));""",
            )
            for name in ("Login Data", "Login Data For Account")
        ]
        rows = list(macos.collect_macos_browsers(self.home))
        self.assertEqual([r.artifact_type for r in rows], ["macos-browser-storage-inventory", "browser-login", "browser-login"])
        for row, path in zip(rows[1:], paths, strict=True):
            fields = row.details
            self.assertEqual((row.provider, Path(row.path)), ("macos-system-artifacts", path.resolve()))
            self.assertEqual((fields["browser"], fields["profile"], fields["user"]), ("edge", "Profile 3", "sample"))
            self.assertEqual((fields["source_row_id"], fields["timestamp"], fields["password_stored"]), (7, INSTANT, True))
            self.assertTrue(fields["source_snapshot_id"])
            self.assertNotIn("password_value", fields)


class FirefoxDownloadTests(_Temp):
    """DownloadHistory.sys.mjs keeps the target of a download and its state as annotations of the page in places.sqlite."""

    def setUp(self) -> None:
        super().setUp()
        self.places = write_firefox_profile(self.home / SUPPORT / "Firefox/Profiles/ab12.default")

    def collect(self) -> tuple[dict[str, object], list[dict[str, object]]]:
        rows = list(macos.collect_macos_browsers(self.home))
        (summary,) = [r.details for r in rows if r.artifact_type == "macos-browser-history-downloads"]
        return summary, [r.details for r in rows if r.artifact_type == "browser-parse-error"]

    def test_downloads_are_in_the_profile_summary(self) -> None:
        summary, errors = self.collect()
        self.assertEqual((summary["history_count"], summary["download_count"], errors), (2, 1, []))
        (download,) = summary["downloads"]
        self.assertEqual(
            (download["source_url"], download["target_path"], download["started_at"], download["ended_at"], download["state_name"]),
            ("https://dl.example/report.zip", r"C:\Users\t\Downloads\report.zip", DOWNLOAD_ADDED.isoformat(), DOWNLOAD_ENDED.isoformat(), "FINISHED"),
        )
        self.assertEqual([r["timestamp"] for r in summary["unified_timeline"] if r["timeline_type"] == "download"], [DOWNLOAD_ADDED.isoformat()])
        (citation,) = summary["browser_history_download_citation_manifest"]["download_citations"]
        self.assertEqual((citation["source_table"], citation["source_row_id"]), ("moz_annos", 1))

    def test_unreadable_download_details_are_reported_and_the_download_stays(self) -> None:
        with closing(sqlite3.connect(self.places)) as db:
            db.execute("UPDATE moz_annos SET content = '{not json' WHERE anno_attribute_id = 2")
            db.commit()
        summary, errors = self.collect()
        self.assertEqual([(r["target_path"], r["ended_at"]) for r in summary["downloads"]], [(r"C:\Users\t\Downloads\report.zip", None)])
        self.assertEqual([r["reason"] for r in errors], ["다운로드 metaData JSON 파싱 실패"])

    def test_damaged_annotations_leave_the_history(self) -> None:
        """sqlite.org/fileformat2 1.6: the first byte of a b-tree page is its type, 0xff is none."""
        with closing(sqlite3.connect(self.places)) as db:
            page_size = db.execute("PRAGMA page_size").fetchone()[0]
            page = db.execute("SELECT rootpage FROM sqlite_master WHERE name = 'moz_annos'").fetchone()[0]
        with self.places.open("r+b") as handle:
            handle.seek((page - 1) * page_size)
            handle.write(b"\xff" * page_size)
        summary, errors = self.collect()
        self.assertEqual((summary["history_count"], summary["download_count"]), (2, 0))
        self.assertEqual([r["error_type"] for r in errors], ["DownloadsUnreadableError"])


class DamagedDatabaseTests(_Temp):
    WRECKED = b"SQLite format 3\0" + b"\xff" * 4000

    def damaged(self, relative: str) -> Path:
        path = self.home / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(self.WRECKED)
        return path

    def test_unreadable_safari_header_gets_one_error_for_both_reads(self) -> None:
        self.damaged("Library/Safari/History.db").write_bytes(b"damaged header" * 100)
        rows = list(macos.collect_macos_browsers(self.home))
        self.assertEqual([r.artifact_type for r in rows], ["browser-parse-error"])

    def test_unreadable_history_is_reported_and_the_profile_stays(self) -> None:
        """sqlite.org/fileformat2: the 16-byte magic is no proof of a readable database. The storage of the profile is
        still listed, the damaged file is named, and the next profile and browser are read."""
        wrecked = [self.damaged(f"{SUPPORT}/{name}") for name in ("Google/Chrome/Default/History", "Firefox/Profiles/ab12.default/places.sqlite")]
        wrecked.append(self.damaged("Library/Safari/History.db"))
        self.sqlite(f"{SUPPORT}/Google/Chrome/Default/Cookies", "CREATE TABLE cookies (host_key TEXT)")
        self.sqlite(
            f"{SUPPORT}/Google/Chrome/Profile 1/History",
            f"""
            CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER);
            INSERT INTO urls VALUES (1, 'https://kept.example/', 'Kept', 1, {WEBKIT_US});
            """,
        )
        rows = list(macos.collect_macos_browsers(self.home))
        self.assertEqual(
            [(r.artifact_type, r.details["browser"], r.details["profile"], r.details["user"]) for r in rows],
            [
                ("macos-browser-storage-inventory", "chrome", "Default", "sample"),
                ("browser-parse-error", "chrome", "Default", "sample"),
                ("macos-browser-history-downloads", "chrome", "Profile 1", "sample"),
                ("browser-history", "chrome", "Profile 1", "sample"),
                ("browser-parse-error", "firefox", "ab12.default", "sample"),
                ("browser-parse-error", "safari", "Default", "sample"),
            ],
        )
        errors = [r for r in rows if r.artifact_type == "browser-parse-error"]
        self.assertEqual([Path(r.path) for r in errors], [path.resolve() for path in wrecked])
        self.assertEqual({(r.provider, r.details["error_type"], r.details["parser_error"]) for r in errors}, {("macos-system-artifacts", "DatabaseError", True)})

    def test_empty_history_keeps_the_storage_of_the_profile(self) -> None:
        self.sqlite(f"{SUPPORT}/Google/Chrome/Default/History", "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER)")
        self.sqlite(f"{SUPPORT}/Google/Chrome/Default/Cookies", "CREATE TABLE cookies (host_key TEXT)")
        self.assertEqual([r.artifact_type for r in macos.collect_macos_browsers(self.home)], ["macos-browser-storage-inventory"])

    def test_unreadable_quarantine_and_tcc_databases_are_reported(self) -> None:
        wrecked = [self.damaged("Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"), self.damaged(f"{SUPPORT}/com.apple.TCC/TCC.db")]
        rows = [r for r in macos.MacOsSystemArtifactsProvider().collect(self.home.parent.parent) if r.artifact_type == "collection-error"]
        self.assertEqual([Path(r.path) for r in rows], [path.resolve() for path in wrecked])
        self.assertEqual({(r.details["error_type"], r.details["parser_error"], r.details["collection_status"]) for r in rows}, {("DatabaseError", True, "unreadable-partial")})


class SafariTests(_Temp):
    def test_items_without_visits_and_a_wrecked_database(self) -> None:
        path = self.sqlite(
            "History.db",
            f"""
            CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT);
            CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL, title TEXT);
            INSERT INTO history_items VALUES (1, 'https://a.example/'), (2, 'https://b.example/'), (3, NULL);
            INSERT INTO history_visits VALUES (1, 1, {MAC_S}.25, 'x'), (2, 1, {MAC_S - 9}, 'older'), (3, 3, {MAC_S}, 'lost');
            """,
        )
        self.assertEqual(
            [(r["url"], r["visit_count"], r["last_visited_at"]) for r in macos.extract_safari_history(path)],
            [("https://a.example/", 2, "2023-11-14T22:13:20.250000+00:00"), ("https://b.example/", 0, "")],
        )
        wrecked = path.read_bytes()[:16] + b"\xff" * 4000
        path.write_bytes(wrecked)
        self.assertEqual(macos.extract_safari_history(path), [])

    def test_the_stored_visit_count_and_the_last_known_title(self) -> None:
        """Safari History.db of the dissect.target test data: ``history_items.visit_count`` is 2 with one visit row left, and the
        newest visit of a page has no title. plaso ``safari_history`` reads the count from the same column."""
        path = self.sqlite(
            "History.db",
            """
            CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT, visit_count INTEGER);
            CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL, title TEXT);
            INSERT INTO history_items VALUES (1, 'https://a.example/', 2), (2, 'https://b.example/', 3);
            INSERT INTO history_visits VALUES (1, 1, 30, 'A'), (2, 2, 10, 'old'), (3, 2, 20, 'B'), (4, 2, 25, NULL);
            """,
        )
        self.assertEqual(
            [(r["url"], r["visit_count"], r["title"]) for r in macos.extract_safari_history(path)],
            [("https://a.example/", 2, "A"), ("https://b.example/", 3, "B")],
        )

    def test_only_web_downloads_of_safari_count_as_safari_downloads(self) -> None:
        """LSQuarantineEvent.LSQuarantineTimeStamp is CFAbsoluteTime; every app that sets the quarantine flag writes here."""
        path = self.sqlite(
            "events",
            f"""
            CREATE TABLE LSQuarantineEvent (LSQuarantineTimeStamp REAL, LSQuarantineAgentName TEXT, LSQuarantineDataURLString TEXT,
                LSQuarantineOriginURLString TEXT, LSQuarantineSenderName TEXT);
            INSERT INTO LSQuarantineEvent VALUES ({MAC_S}, 'Safari', 'https://a.example/a.dmg', 'https://a.example/', NULL),
                ({MAC_S + 1}, 'Mail', 'https://b.example/b.dmg', NULL, 'sender'), ({MAC_S + 2}, 'Safari', 'file:///local', NULL, NULL),
                ({MAC_S + 3}, 'Safari', NULL, 'https://c.example/', NULL);
            """,
        )
        rows = macos.extract_safari_download_rows_from_quarantine(path)
        self.assertEqual(
            [(r["source_url"], r["tab_url"], r["started_at"], r["source_row_id"]) for r in rows],
            [("https://c.example/", "https://c.example/", "2023-11-14T22:13:23+00:00", 4), ("https://a.example/a.dmg", "https://a.example/", INSTANT, 1)],
        )
        self.assertEqual(len(macos.extract_quarantine_rows(path)), 4)


class TccTests(_Temp):
    def test_schemas_before_and_after_big_sur(self) -> None:
        """macOS 11 replaced ``allowed`` (0/1) by ``auth_value`` (0 denied, 2 allowed). ``last_modified`` is Unix
        seconds here, unlike every other database in the same folder tree."""
        old = self.sqlite(
            "old.db",
            f"""
            CREATE TABLE access (service TEXT, client TEXT, client_type INTEGER, allowed INTEGER, prompt_count INTEGER, csreq BLOB, last_modified INTEGER);
            INSERT INTO access VALUES ('kTCCServiceCamera', 'com.example.a', 0, 1, 1, x'00', {UNIX_S}), ('kTCCServiceCamera', 'com.example.b', 0, 0, 2, NULL, 0);
            """,
        )
        self.assertEqual(
            [(r["client"], r["allowed"], r["last_modified_at"], r["prompt_count"]) for r in macos.extract_tcc_rows(old)],
            [("com.example.a", True, INSTANT, 1), ("com.example.b", False, "", 2)],
        )
        new = self.sqlite(
            "new.db",
            """
            CREATE TABLE access (service TEXT, client TEXT, auth_value INTEGER, indirect_object_identifier TEXT);
            INSERT INTO access VALUES ('kTCCServiceAppleEvents', 'com.example.a', 2, 'com.apple.finder'), ('kTCCServiceAppleEvents', 'com.example.b', 0, NULL),
                ('kTCCServiceAppleEvents', 'com.example.c', NULL, NULL), ('kTCCServiceAppleEvents', 'com.example.d', 'junk', NULL);
            """,
        )
        self.assertEqual([r["allowed"] for r in macos.extract_tcc_rows(new)], [True, False, "unknown", "unknown"])
        self.assertEqual(macos.extract_tcc_rows(new)[0]["indirect_object_identifier"], "com.apple.finder")

    def test_unknown_and_limited_access_are_not_denials(self) -> None:
        """``access.auth_value``: 0 denied, 1 unknown, 2 allowed, 3 limited (mvt, modules/mixed/tcc.py AUTH_VALUES). Limited
        is a grant for part of the data, such as selected photos."""
        path = self.sqlite(
            "limited.db",
            """
            CREATE TABLE access (service TEXT, client TEXT, auth_value INTEGER);
            INSERT INTO access VALUES ('kTCCServicePhotos', 'a', 0), ('kTCCServicePhotos', 'b', 1), ('kTCCServicePhotos', 'c', 2), ('kTCCServicePhotos', 'd', 3), ('kTCCServicePhotos', 'e', 9);
            """,
        )
        rows = macos.extract_tcc_rows(path)
        self.assertEqual([(r["auth_value"], r["allowed"]) for r in rows], [(0, False), (1, "unknown"), (2, True), (3, "limited"), (9, "unknown")])
        self.assertEqual([("permission-allowed" in macos.tcc_risk_flags(r)) for r in rows], [False, False, True, False, False])

    def test_a_denied_request_is_not_scored_as_a_grant(self) -> None:
        denied = {"service": "kTCCServiceScreenCapture", "client": "/bin/sh", "allowed": False}
        self.assertEqual(macos.tcc_risk_flags(denied), ["high-value-privacy-permission", "scriptable-client"])
        self.assertIn("permission-allowed", macos.tcc_risk_flags(denied | {"allowed": True}))

    def test_absolute_time_limits(self) -> None:
        self.assertEqual(macos.isoformat_from_macos_absolute(MAC_S), INSTANT)
        self.assertEqual(macos.isoformat_from_macos_absolute(-1), "2000-12-31T23:59:59+00:00")
        for value in (None, "", "text", 1e300, float("inf"), float("nan")):
            with self.subTest(value=value):
                self.assertEqual(macos.isoformat_from_macos_absolute(value), "")


class KnowledgeCTests(_Temp):
    def rows(self, script: str) -> list:
        self.sqlite(str(knowledgec.USER_DB), script)
        return list(knowledgec.KnowledgeCProvider().collect(self.home.parent.parent))

    def test_interval_belongs_to_the_home_folder_and_uses_mac_time(self) -> None:
        """Core Data ``ZSTARTDATE`` / ``ZENDDATE`` are seconds since 2001 UTC; a stream-less row of another entity
        is no event; the value column that is not NULL wins in the order string, integer, double."""
        rows = self.rows(
            f"""
            CREATE TABLE ZOBJECT (Z_PK INTEGER PRIMARY KEY, ZSTREAMNAME TEXT, ZSTARTDATE REAL, ZENDDATE REAL, ZVALUESTRING TEXT, ZVALUEINTEGER INTEGER, ZVALUEDOUBLE REAL);
            INSERT INTO ZOBJECT VALUES (5, '/device/isLocked', {MAC_S}, {MAC_S + 60}, NULL, 0, 0.5), (6, NULL, {MAC_S}, {MAC_S}, 'x', 1, NULL),
                (9, '/app/inFocus', {MAC_S}.5, NULL, 'com.example.app', 7, NULL);
            """
        )
        self.assertEqual(
            [(r.details["owner"], r.details["source_row_id"], r.details["start_at"], r.details["end_at"], r.details["value"], r.details["bundle_id"]) for r in rows],
            [
                ("sample", 5, INSTANT, "2023-11-14T22:14:20+00:00", 0, None),
                ("sample", 9, "2023-11-14T22:13:20.500000+00:00", None, "com.example.app", "com.example.app"),
            ],
        )

    def test_infinite_double_is_kept_as_text(self) -> None:
        """SQLite stores 9e999 as +Inf (datatype3); JSON has no such number, so the row must not carry a raw one."""
        (row,) = self.rows("CREATE TABLE ZOBJECT (ZSTREAMNAME, ZSTARTDATE, ZVALUEDOUBLE); INSERT INTO ZOBJECT VALUES ('/app/usage', 9e999, 9e999);")
        self.assertEqual((row.details["value"], row.details["start_at"], row.details["start_raw"]), ("inf", None, "inf"))
        self.assertIn("invalid-start-time", row.details["warnings"])

    def test_split_utf8_at_the_value_limit(self) -> None:
        """RFC 3629: 가 is EA B0 80. The cut must not turn the kept text into undecodable or wrong characters."""
        with patch.object(knowledgec, "MAX_VALUE_BYTES", 4):
            (row,) = self.rows("CREATE TABLE ZOBJECT (ZSTREAMNAME, ZVALUESTRING); INSERT INTO ZOBJECT VALUES ('/app/usage', 'a가가');")
        self.assertEqual(row.details["value"], "a가")
        self.assertIn("value-truncated:ZVALUESTRING", row.details["warnings"])


if __name__ == "__main__":
    unittest.main()
