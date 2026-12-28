"""Firefox profile rows: full ``moz_cookies`` cookies, ``moz_annos`` /
``moz_downloads`` downloads, ``moz_bookmarks`` bookmarks and
``moz_formhistory`` autofill, each carrying the Chromium detail keys so the
existing browser families/columns render them (synthetic fixtures only)."""

from __future__ import annotations

import datetime as dt
import json
import sqlite3
import tempfile
import unittest
from collections import Counter
from contextlib import closing
from pathlib import Path

from rapidtriage.artifacts.windows.browser import (
    BROWSER_COOKIE_VALUE_POLICY,
    BROWSER_MASKED_PREVIEW,
    BrowserRowContext,
    WindowsBrowserArtifactsProvider,
    browser_sqlite_rows,
    chromium_bookmark_rows,
    chromium_cookie_reader,
    chromium_history_row_reader,
    chromium_web_data_reader,
    collect_firefox_profile_rows,
    firefox_file_uri_to_path,
)
from rapidtriage.core.timeline import TimelineStats, extract_artifact_events

UNIX_EPOCH = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
WEBKIT_EPOCH = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)

COOKIE_CREATED = dt.datetime(2026, 2, 3, 4, 5, 6, tzinfo=dt.timezone.utc)
COOKIE_ACCESSED = dt.datetime(2026, 2, 4, 7, 8, 9, tzinfo=dt.timezone.utc)
COOKIE_EXPIRES = dt.datetime(2027, 2, 3, 4, 5, 6, tzinfo=dt.timezone.utc)
DOWNLOAD_ADDED = dt.datetime(2026, 2, 5, 10, 11, 12, tzinfo=dt.timezone.utc)
DOWNLOAD_ANNOTATED = dt.datetime(2026, 2, 5, 10, 11, 7, tzinfo=dt.timezone.utc)
DOWNLOAD_ENDED = dt.datetime(2026, 2, 5, 10, 12, 13, 589000, tzinfo=dt.timezone.utc)
BOOKMARK_ADDED = dt.datetime(2026, 2, 6, 1, 2, 3, tzinfo=dt.timezone.utc)
FORM_FIRST = dt.datetime(2026, 2, 7, 3, 4, 5, tzinfo=dt.timezone.utc)
FORM_LAST = dt.datetime(2026, 2, 8, 6, 7, 8, tzinfo=dt.timezone.utc)
LEGACY_STARTED = dt.datetime(2026, 1, 9, 9, 9, 9, tzinfo=dt.timezone.utc)

SESSION_VALUE = "SESSIONTOKEN-DO-NOT-COLLECT"
FORM_VALUE = "검색어-원문-노출금지"

PLACES_SCHEMA = """
CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR,
    visit_count INTEGER, typed INTEGER, hidden INTEGER, last_visit_date INTEGER, guid TEXT);
CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER,
    visit_type INTEGER, from_visit INTEGER);
CREATE TABLE moz_anno_attributes(id INTEGER PRIMARY KEY, name VARCHAR);
CREATE TABLE moz_annos(id INTEGER PRIMARY KEY, place_id INTEGER, anno_attribute_id INTEGER,
    content LONGVARCHAR, flags INTEGER, expiration INTEGER, type INTEGER, dateAdded INTEGER,
    lastModified INTEGER);
CREATE TABLE moz_bookmarks(id INTEGER PRIMARY KEY, type INTEGER, fk INTEGER, parent INTEGER,
    position INTEGER, title LONGVARCHAR, keyword_id INTEGER, folder_type TEXT, dateAdded INTEGER,
    lastModified INTEGER, guid TEXT);
"""
COOKIES_SCHEMA = """
CREATE TABLE moz_cookies(id INTEGER PRIMARY KEY, originAttributes TEXT NOT NULL DEFAULT '',
    name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER,
    creationTime INTEGER, isSecure INTEGER, isHttpOnly INTEGER, sameSite INTEGER);
"""
FORMHISTORY_SCHEMA = """
CREATE TABLE moz_formhistory(id INTEGER PRIMARY KEY, fieldname TEXT NOT NULL, value TEXT NOT NULL,
    timesUsed INTEGER, firstUsed INTEGER, lastUsed INTEGER, guid TEXT);
"""
LEGACY_DOWNLOADS_SCHEMA = """
CREATE TABLE moz_downloads(id INTEGER PRIMARY KEY, name TEXT, source TEXT, target TEXT,
    tempPath TEXT, startTime INTEGER, endTime INTEGER, state INTEGER, referrer TEXT,
    entityID TEXT, currBytes INTEGER NOT NULL DEFAULT 0, maxBytes INTEGER NOT NULL DEFAULT -1,
    mimeType TEXT, preferredApplication TEXT, preferredAction INTEGER NOT NULL DEFAULT 0,
    autoResume INTEGER NOT NULL DEFAULT 0, guid TEXT);
"""


def micros(moment: dt.datetime) -> int:
    return int((moment - UNIX_EPOCH).total_seconds() * 1_000_000)


def millis(moment: dt.datetime) -> int:
    return int((moment - UNIX_EPOCH).total_seconds() * 1_000)


def seconds(moment: dt.datetime) -> int:
    return int((moment - UNIX_EPOCH).total_seconds())


def webkit(moment: dt.datetime) -> int:
    return int((moment - WEBKIT_EPOCH).total_seconds() * 1_000_000)


def sqlite_file(path: Path, schema: str, rows: dict[str, list[tuple]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    try:
        connection.executescript(schema)
        for table, values in rows.items():
            if not values:
                continue
            marks = ", ".join("?" for _ in values[0])
            connection.executemany(f"INSERT INTO {table} VALUES({marks})", values)
        connection.commit()
    finally:
        connection.close()


def write_firefox_profile(profile: Path) -> Path:
    places = profile / "places.sqlite"
    sqlite_file(
        places,
        PLACES_SCHEMA,
        {
            "moz_places": [
                (1, "https://news.example/kr", "한국 뉴스", 3, 1, 0, micros(BOOKMARK_ADDED), "placeAAAAAAA"),
                (2, "https://dl.example/report.zip", "report.zip", 1, 0, 0, micros(DOWNLOAD_ADDED), "placeBBBBBBB"),
            ],
            "moz_historyvisits": [
                (11, 1, micros(BOOKMARK_ADDED), 2, 0),
                (12, 2, micros(DOWNLOAD_ADDED), 7, 0),
            ],
            "moz_anno_attributes": [(1, "downloads/destinationFileURI"), (2, "downloads/metaData")],
            "moz_annos": [
                (1, 2, 1, "file:///C:/Users/t/Downloads/report.zip", 0, 4, 3, micros(DOWNLOAD_ANNOTATED), micros(DOWNLOAD_ANNOTATED)),
                (
                    2,
                    2,
                    2,
                    json.dumps({"state": 1, "deleted": False, "endTime": millis(DOWNLOAD_ENDED), "fileSize": 66383750}),
                    0,
                    4,
                    3,
                    micros(DOWNLOAD_ANNOTATED),
                    micros(DOWNLOAD_ANNOTATED),
                ),
            ],
            "moz_bookmarks": [
                (1, 2, None, 0, 0, None, None, None, micros(BOOKMARK_ADDED), micros(BOOKMARK_ADDED), "root________"),
                (2, 2, None, 1, 0, None, None, None, micros(BOOKMARK_ADDED), micros(BOOKMARK_ADDED), "menu________"),
                (3, 2, None, 2, 0, "업무", None, None, micros(BOOKMARK_ADDED), micros(BOOKMARK_ADDED), "folderAAAAAA"),
                (4, 1, 1, 3, 0, "한국 뉴스", None, None, micros(BOOKMARK_ADDED), micros(BOOKMARK_ADDED), "bookmarkAAAA"),
                # Corrupt parent cycle: 5 -> 6 -> 5
                (5, 2, None, 6, 0, "순환A", None, None, micros(BOOKMARK_ADDED), micros(BOOKMARK_ADDED), "cycleAAAAAAA"),
                (6, 2, None, 5, 0, "순환B", None, None, micros(BOOKMARK_ADDED), micros(BOOKMARK_ADDED), "cycleBBBBBBB"),
                (7, 1, 1, 5, 0, "순환 북마크", None, None, micros(BOOKMARK_ADDED), micros(BOOKMARK_ADDED), "bookmarkBBBB"),
                (8, 3, None, 3, 1, None, None, None, micros(BOOKMARK_ADDED), micros(BOOKMARK_ADDED), "sepAAAAAAAAA"),
            ],
        },
    )
    sqlite_file(
        profile / "cookies.sqlite",
        COOKIES_SCHEMA,
        {
            "moz_cookies": [
                (
                    1,
                    "",
                    "SID",
                    SESSION_VALUE,
                    ".bank.example",
                    "/",
                    seconds(COOKIE_EXPIRES),
                    micros(COOKIE_ACCESSED),
                    micros(COOKIE_CREATED),
                    1,
                    1,
                    2,
                ),
                (2, "^userContextId=2", "tmp", "", "shop.example", "/cart", 0, micros(COOKIE_ACCESSED), micros(COOKIE_CREATED), 0, 0, 0),
                (
                    3,
                    "",
                    "__utma",
                    "1.1987654321.1700000000.1700000001.1700000002.3",
                    ".ga.example",
                    "/",
                    seconds(COOKIE_EXPIRES),
                    micros(COOKIE_ACCESSED),
                    micros(COOKIE_CREATED),
                    0,
                    0,
                    0,
                ),
            ]
        },
    )
    sqlite_file(
        profile / "formhistory.sqlite",
        FORMHISTORY_SCHEMA,
        {
            "moz_formhistory": [
                (1, "q", FORM_VALUE, 7, micros(FORM_FIRST), micros(FORM_LAST), "formAAAAAAAA"),
                (2, "email", "user@example.invalid", 2, micros(FORM_FIRST), micros(FORM_LAST), "formBBBBBBBB"),
            ]
        },
    )
    return places


def firefox_rows(profile: Path) -> list:
    return collect_firefox_profile_rows(
        provider="browser", user="tester", profile=profile.name, places_path=profile / "places.sqlite"
    )


def details_by_type(records, artifact_type: str) -> list[dict]:
    return [dict(record.details) for record in records if record.artifact_type == artifact_type]


class FirefoxProfileRowTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.profile = Path(self._temp.name) / "abc.default-release"
        write_firefox_profile(self.profile)
        self.records = firefox_rows(self.profile)

    def test_cookie_rows_carry_metadata_but_no_value(self) -> None:
        cookies = details_by_type(self.records, "browser-cookie")
        self.assertEqual(len(cookies), 3)
        bank = next(row for row in cookies if row["name"] == "SID")
        self.assertEqual(bank["host"], ".bank.example")
        self.assertEqual(bank["path"], "/")
        self.assertEqual(bank["created_at"], COOKIE_CREATED.isoformat())
        self.assertEqual(bank["last_accessed_at"], COOKIE_ACCESSED.isoformat())
        self.assertEqual(bank["expires_at"], COOKIE_EXPIRES.isoformat())
        self.assertEqual((bank["is_secure"], bank["is_httponly"], bank["samesite"]), (True, True, "STRICT"))
        self.assertEqual((bank["session_cookie"], bank["is_persistent"]), (False, True))
        self.assertEqual((bank["value_present"], bank["value_encrypted"]), (True, False))
        self.assertEqual(bank["value_policy"], BROWSER_COOKIE_VALUE_POLICY)
        self.assertNotIn("value", bank)
        self.assertNotIn(SESSION_VALUE, json.dumps(cookies, ensure_ascii=False, default=str))

    def test_session_cookie_and_origin_attributes(self) -> None:
        cookies = details_by_type(self.records, "browser-cookie")
        temporary = next(row for row in cookies if row["name"] == "tmp")
        self.assertEqual((temporary["session_cookie"], temporary["is_persistent"]), (True, False))
        self.assertIsNone(temporary["expires_at"])
        self.assertEqual(temporary["value_present"], False)
        self.assertEqual(temporary["origin_attributes"], "^userContextId=2")

    def test_analytics_cookie_rows_still_emitted(self) -> None:
        analytics = details_by_type(self.records, "browser-analytics-cookie")
        self.assertEqual([row["cookie_name"] for row in analytics], ["__utma"])
        self.assertEqual(analytics[0]["host"], ".ga.example")
        self.assertEqual(analytics[0]["cookie_created_at"], COOKIE_CREATED.isoformat())
        self.assertNotIn("1987654321", json.dumps(analytics, ensure_ascii=False, default=str))

    def test_download_rows_from_annotations(self) -> None:
        downloads = details_by_type(self.records, "browser-download")
        self.assertEqual(len(downloads), 1)
        row = downloads[0]
        self.assertEqual(row["source_url"], "https://dl.example/report.zip")
        self.assertEqual(row["target_path"], r"C:\Users\t\Downloads\report.zip")
        self.assertEqual(row["current_path"], r"C:\Users\t\Downloads\report.zip")
        self.assertEqual(row["started_at"], DOWNLOAD_ADDED.isoformat())
        self.assertEqual(row["annotation_added_at"], DOWNLOAD_ANNOTATED.isoformat())
        self.assertEqual(row["ended_at"], DOWNLOAD_ENDED.isoformat())
        self.assertEqual(row["file_name"], "report.zip")
        self.assertEqual((row["state"], row["state_name"]), (1, "FINISHED"))
        self.assertEqual((row["total_bytes"], row["received_bytes"]), (66383750, 66383750))
        self.assertEqual(row["url_chain"], ["https://dl.example/report.zip"])
        self.assertEqual((row["source_table"], row["timestamp_kind"]), ("moz_annos", "download-started"))
        self.assertEqual((row["deleted"], row["url_resolved"]), (False, True))

    def test_bookmark_rows_resolve_folder_path(self) -> None:
        bookmarks = details_by_type(self.records, "browser-bookmark")
        self.assertEqual(len(bookmarks), 2)
        row = next(item for item in bookmarks if item["source_row_id"] == 4)
        self.assertEqual(row["name"], "한국 뉴스")
        self.assertEqual(row["url"], "https://news.example/kr")
        self.assertEqual(row["folder"], "bookmarks-menu/업무")
        self.assertEqual(row["date_added"], BOOKMARK_ADDED.isoformat())
        self.assertEqual(row["guid"], "bookmarkAAAA")
        self.assertEqual((row["bookmark_type"], row["folder_path_truncated"]), ("bookmark", False))
        self.assertEqual(row["domain"], "news.example")

    def test_bookmark_parent_cycle_is_bounded(self) -> None:
        bookmarks = details_by_type(self.records, "browser-bookmark")
        row = next(item for item in bookmarks if item["source_row_id"] == 7)
        self.assertTrue(row["folder_path_truncated"])
        self.assertEqual(sorted(row["folder"].split("/")), ["순환A", "순환B"])

    def test_formhistory_rows_are_bounded_previews(self) -> None:
        autofill = details_by_type(self.records, "browser-autofill")
        self.assertEqual(len(autofill), 2)
        search = next(row for row in autofill if row["field_name"] == "q")
        self.assertEqual(search["value_preview"], BROWSER_MASKED_PREVIEW)
        self.assertTrue(search["value_masked"])
        self.assertEqual(search["value_length"], len(FORM_VALUE))
        self.assertEqual(search["use_count"], 7)
        self.assertEqual(search["date_created"], FORM_FIRST.isoformat())
        self.assertEqual(search["date_last_used"], FORM_LAST.isoformat())
        self.assertEqual(search["source_table"], "moz_formhistory")
        self.assertNotIn(FORM_VALUE, json.dumps(autofill, ensure_ascii=False, default=str))
        self.assertNotIn("user@example.invalid", json.dumps(autofill, ensure_ascii=False, default=str))

    def test_history_rows_unchanged(self) -> None:
        self.assertEqual(len(details_by_type(self.records, "browser-history")), 2)
        self.assertEqual(len(details_by_type(self.records, "browser-visit")), 2)
        self.assertEqual(details_by_type(self.records, "browser-parse-error"), [])

    def test_legacy_moz_downloads_rows(self) -> None:
        sqlite_file(
            self.profile / "downloads.sqlite",
            LEGACY_DOWNLOADS_SCHEMA,
            {
                "moz_downloads": [
                    (
                        1,
                        "setup.exe",
                        "https://old.example/setup.exe",
                        "file:///C:/Users/t/Downloads/setup.exe",
                        "",
                        micros(LEGACY_STARTED),
                        micros(LEGACY_STARTED + dt.timedelta(seconds=30)),
                        1,
                        "https://old.example/",
                        "",
                        1024,
                        1024,
                        "application/octet-stream",
                        "",
                        0,
                        0,
                        "legacyAAAAAA",
                    )
                ]
            },
        )
        downloads = details_by_type(firefox_rows(self.profile), "browser-download")
        legacy = [row for row in downloads if row["source_table"] == "moz_downloads"]
        self.assertEqual(len(legacy), 1)
        self.assertEqual(legacy[0]["target_path"], r"C:\Users\t\Downloads\setup.exe")
        self.assertEqual(legacy[0]["source_url"], "https://old.example/setup.exe")
        self.assertEqual(legacy[0]["started_at"], LEGACY_STARTED.isoformat())
        self.assertEqual((legacy[0]["total_bytes"], legacy[0]["received_bytes"]), (1024, 1024))
        self.assertEqual(legacy[0]["state_name"], "FINISHED")
        self.assertEqual(legacy[0]["mime_type"], "application/octet-stream")

    def test_corrupt_cookie_db_yields_parse_error_and_keeps_places_rows(self) -> None:
        (self.profile / "cookies.sqlite").write_bytes(b"SQLite format 3\x00" + b"\xff" * 512)
        records = firefox_rows(self.profile)
        errors = details_by_type(records, "browser-parse-error")
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0]["coverage_status"], "parser-error")
        self.assertEqual(details_by_type(records, "browser-cookie"), [])
        self.assertEqual(len(details_by_type(records, "browser-history")), 2)

    def test_bad_download_metadata_json_is_a_parse_error(self) -> None:
        connection = sqlite3.connect(self.profile / "places.sqlite")
        try:
            connection.execute("UPDATE moz_annos SET content = '{not json' WHERE anno_attribute_id = 2")
            connection.commit()
        finally:
            connection.close()
        records = firefox_rows(self.profile)
        self.assertEqual(len(details_by_type(records, "browser-parse-error")), 1)
        downloads = details_by_type(records, "browser-download")
        self.assertEqual(len(downloads), 1)
        self.assertEqual(downloads[0]["target_path"], r"C:\Users\t\Downloads\report.zip")
        self.assertEqual(downloads[0]["state_name"], "")

    def test_rows_name_the_snapshot_file_set(self) -> None:
        for artifact_type in ("browser-cookie", "browser-download", "browser-bookmark", "browser-autofill"):
            for row in details_by_type(self.records, artifact_type):
                self.assertIn("source_snapshot_id", row)
                self.assertTrue(row["source_snapshot_files"])

    def test_file_uri_conversion(self) -> None:
        self.assertEqual(firefox_file_uri_to_path("file:///C:/a%20b/c.txt"), r"C:\a b\c.txt")
        self.assertEqual(firefox_file_uri_to_path("file:///home/user/c.txt"), "/home/user/c.txt")
        self.assertEqual(firefox_file_uri_to_path("file://server/share/c.txt"), r"\\server\share\c.txt")
        self.assertEqual(firefox_file_uri_to_path(r"C:\already\path"), r"C:\already\path")
        self.assertEqual(firefox_file_uri_to_path(""), "")


class FirefoxProviderEndToEndTests(unittest.TestCase):
    """The rows must also leave the provider, not just the reader: a collector that
    parses but never reaches the output is the failure mode this guards."""

    def test_windows_firefox_profile_without_downloads_puts_each_visit_on_the_timeline_once(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = root / "Users" / "kim" / "AppData" / "Roaming" / "Mozilla" / "Firefox" / "Profiles" / "abc.default"
            places = write_firefox_profile(profile)
            with closing(sqlite3.connect(places)) as connection, connection:
                connection.execute("DELETE FROM moz_annos")
            records = list(WindowsBrowserArtifactsProvider().collect(root))
            payload = {"kind": "artifacts", "artifacts": [record.to_dict() for record in records]}
            events = extract_artifact_events(payload, root / "artifacts.json")
        summary = next(r for r in records if r.details.get("browser") == "firefox" and "history_count" in r.details)
        self.assertEqual((summary.artifact_type, summary.details["download_count"]), ("browser-history-downloads", 0))
        last_visits = sorted(e["summary"] for e in events if e["timestamp_kind"] == "last-visited")
        self.assertEqual(
            last_visits,
            ["Artifact event: browser-history https://dl.example/report.zip", "Artifact event: browser-history https://news.example/kr"],
        )

    def test_partial_profile_without_places_keeps_independent_databases(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            profile = root / "Users/tester/AppData/Roaming/Mozilla/Firefox/Profiles/partial.default"
            places = write_firefox_profile(profile)
            places.unlink()
            write_firefox_profile(root / "Users/tester/Downloads/unrelated")
            records = list(WindowsBrowserArtifactsProvider().collect(root))

        self.assertEqual(len(details_by_type(records, "browser-cookie")), 3)
        self.assertEqual(len(details_by_type(records, "browser-autofill")), 2)
        self.assertEqual(details_by_type(records, "browser-history"), [])
        self.assertEqual(details_by_type(records, "browser-parse-error"), [])

    def test_provider_emits_every_firefox_row_family(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            profile = root / "Users" / "kim" / "AppData" / "Roaming" / "Mozilla" / "Firefox" / "Profiles" / "abc.default-release"
            write_firefox_profile(profile)
            records = list(WindowsBrowserArtifactsProvider().collect(root))
        produced = {record.artifact_type for record in records}
        self.assertTrue(
            {"browser-cookie", "browser-download", "browser-bookmark", "browser-autofill", "browser-analytics-cookie"} <= produced,
            produced,
        )
        cookies = details_by_type(records, "browser-cookie")
        self.assertEqual(len(cookies), 3)
        self.assertEqual(len(details_by_type(records, "browser-autofill")), 2)
        self.assertEqual(len(details_by_type(records, "browser-download")), 1)
        self.assertEqual({row["browser"] for row in cookies}, {"firefox"})
        self.assertEqual({row["user"] for row in cookies}, {"kim"})
        self.assertEqual({row["profile"] for row in cookies}, {"abc.default-release"})
        self.assertNotIn(SESSION_VALUE, json.dumps([record.details for record in records], ensure_ascii=False, default=str))


    def test_profile_summary_has_the_downloads_and_the_timeline_has_each_time_once(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write_firefox_profile(root / "Users/kim/AppData/Roaming/Mozilla/Firefox/Profiles/abc.default-release")
            rows = [record.to_dict() for record in WindowsBrowserArtifactsProvider().collect(root)]
        (summary,) = [row for row in rows if "history_count" in row["details"]]
        (row,) = [row["details"] for row in rows if row["artifact_type"] == "browser-download"]
        (download,) = summary["details"]["downloads"]
        self.assertEqual((summary["artifact_type"], summary["details"]["download_count"]), ("browser-history-downloads", 1))
        self.assertEqual({key: row[key] for key in download if key != "sqlite_snapshot"}, {key: value for key, value in download.items() if key != "sqlite_snapshot"})
        payload = {
            "command": "artifacts", "kind": "browser", "artifacts": rows,
            "summary": {"artifact_type_counts": Counter(row["artifact_type"] for row in rows)},
        }
        events = Counter(event["event_type"] for event in extract_artifact_events(payload, Path("browser.json"), stats=TimelineStats()))
        self.assertEqual(
            {name: events[f"artifact-browser-{name}"] for name in ("history-last-visited", "visit-visited", "download-started", "download-ended")},
            {"history-last-visited": 2, "visit-visited": 2, "download-started": 1, "download-ended": 1},
        )


class MissingVisitDictionaryTests(unittest.TestCase):
    def test_saved_rows_without_url_or_visit_tables_still_identify_their_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            appdata = root / "Users/kim/AppData"
            sqlite_file(
                appdata / "Local/Google/Chrome/User Data/Default/History",
                "CREATE TABLE keyword_search_terms(keyword_id INTEGER, url_id INTEGER, term TEXT);",
                {"keyword_search_terms": [(2, 7, "retained")]},
            )
            sqlite_file(
                appdata / "Roaming/Mozilla/Firefox/Profiles/a.default/places.sqlite",
                "CREATE TABLE moz_bookmarks(id INTEGER PRIMARY KEY, type INTEGER, fk INTEGER, title TEXT);",
                {"moz_bookmarks": [(41, 1, 7, "saved")]},
            )
            rows = list(WindowsBrowserArtifactsProvider().collect(root))
        search, = details_by_type(rows, "browser-search")
        bookmark, = details_by_type(rows, "browser-bookmark")
        self.assertEqual((search["term"], search["url_id"], search["url"]), ("retained", 7, ""))
        self.assertEqual((bookmark["name"], bookmark["source_row_id"], bookmark["url"]), ("saved", 41, ""))
        self.assertEqual(len(details_by_type(rows, "browser-parse-error")), 2)
        self.assertFalse(details_by_type(rows, "browser-visit"))

    def test_zero_and_missing_references_never_borrow_a_negative_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            appdata = root / "Users/kim/AppData"
            urls = [(-1, "https://other.example/"), (0, "https://zero.example/")]
            sqlite_file(
                appdata / "Local/Google/Chrome/User Data/Default/History",
                """
                CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT);
                CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER);
                CREATE TABLE keyword_search_terms(keyword_id INTEGER, url_id INTEGER, term TEXT);
                """,
                {"urls": urls, "visits": [(1, None, 1), (2, 0, 2)], "keyword_search_terms": [(2, None, "a"), (3, 0, "b")]},
            )
            sqlite_file(
                appdata / "Roaming/Mozilla/Firefox/Profiles/a.default/places.sqlite",
                """
                CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url TEXT);
                CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER);
                """,
                {"moz_places": urls, "moz_historyvisits": [(1, None, 1), (2, 0, 2)]},
            )
            rows = list(WindowsBrowserArtifactsProvider().collect(root))
        for kind, copies in (("browser-visit", 2), ("browser-search", 1)):
            self.assertCountEqual(
                [(r["url_id"], r["url"]) for r in details_by_type(rows, kind)],
                [(None, ""), (0, "https://zero.example/")] * copies,
            )

    def test_search_terms_without_url_clock_do_not_erase_visits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "Users/kim/AppData/Local/Google/Chrome/User Data/Default/History"
            sqlite_file(path, """
                CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER);
                CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, transition INTEGER);
                CREATE TABLE keyword_search_terms(keyword_id INTEGER, url_id INTEGER, term TEXT);
            """, {"urls": [(7, "https://a.example/", "original title", 1)], "visits": [(41, 7, 13348540800000000, 1)],
                  "keyword_search_terms": [(2, 7, "term")]})
            rows = list(WindowsBrowserArtifactsProvider().collect(root))
            def one(kind):
                record, = [r.details for r in rows if r.artifact_type == kind]
                return record
            self.assertEqual(one("browser-visit")["source_row_id"], 41)
            self.assertEqual(one("browser-history")["title"], "original title")
            search = one("browser-search")
            self.assertEqual((search["term"], search["url"]), ("term", "https://a.example/"))
            self.assertFalse(search["timestamp"])
            self.assertEqual(one("browser-history-downloads")["history"][0]["title"], "original title")

    def test_visits_survive_a_missing_url_table_in_either_browser(self) -> None:
        for path, table, columns, dictionary in (
            ("Local/Google/Chrome/User Data/Default/History", "visits", "url, visit_time, transition", "urls"),
            ("Roaming/Mozilla/Firefox/Profiles/a.default/places.sqlite", "moz_historyvisits", "place_id, visit_date, visit_type", "moz_places"),
        ):
            with self.subTest(table=table), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                sqlite_file(root / "Users/kim/AppData" / path, f"CREATE TABLE {table}(id INTEGER PRIMARY KEY, {columns});",
                            {table: [(41, 7, 13348540800000000 if table == "visits" else 1700000000000000, 1)]})
                rows = list(WindowsBrowserArtifactsProvider().collect(root))
                visit, = [r.details for r in rows if r.artifact_type == "browser-visit"]
                self.assertEqual((visit["source_row_id"], visit["url_id"], visit["url"]), (41, 7, ""))
                self.assertTrue(visit["timestamp"])
                self.assertTrue(any(dictionary in r.details["reason"] for r in rows if r.artifact_type == "browser-parse-error"))


class FirefoxChromiumKeyParityTests(unittest.TestCase):
    """The Firefox rows must use the Chromium detail keys, otherwise the existing
    browser family columns and sheets render empty cells for Firefox."""

    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.root = Path(self._temp.name)
        self.profile = self.root / "abc.default-release"
        write_firefox_profile(self.profile)
        self.firefox = firefox_rows(self.profile)
        self.chromium = self._chromium_rows()

    def _chromium_rows(self) -> list:
        chrome = self.root / "Default"
        sqlite_file(
            chrome / "Cookies",
            """
            CREATE TABLE cookies(creation_utc INTEGER, host_key TEXT, top_frame_site_key TEXT, name TEXT,
                value TEXT, encrypted_value BLOB, path TEXT, expires_utc INTEGER, is_secure INTEGER,
                is_httponly INTEGER, last_access_utc INTEGER, has_expires INTEGER, is_persistent INTEGER,
                priority INTEGER, samesite INTEGER, source_scheme INTEGER, source_port INTEGER,
                last_update_utc INTEGER, source_type INTEGER);
            """,
            {
                "cookies": [
                    (
                        webkit(COOKIE_CREATED), ".bank.example", "", "SID", "", b"\x01\x02", "/",
                        webkit(COOKIE_EXPIRES), 1, 1, webkit(COOKIE_ACCESSED), 1, 1, 1, 2, 2, 443,
                        webkit(COOKIE_ACCESSED), 0,
                    )
                ]
            },
        )
        sqlite_file(
            chrome / "History",
            """
            CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER,
                typed_count INTEGER, last_visit_time INTEGER, hidden INTEGER);
            CREATE TABLE downloads(id INTEGER PRIMARY KEY, guid VARCHAR, current_path LONGVARCHAR,
                target_path LONGVARCHAR, start_time INTEGER, received_bytes INTEGER, total_bytes INTEGER,
                state INTEGER, danger_type INTEGER, interrupt_reason INTEGER, end_time INTEGER, opened INTEGER,
                last_access_time INTEGER, referrer VARCHAR, site_url VARCHAR, tab_url VARCHAR,
                tab_referrer_url VARCHAR, mime_type VARCHAR, original_mime_type VARCHAR, by_ext_id VARCHAR,
                by_ext_name VARCHAR, http_method VARCHAR, last_modified VARCHAR);
            """,
            {
                "urls": [(1, "https://dl.example/report.zip", "report.zip", 1, 0, webkit(DOWNLOAD_ADDED), 0)],
                "downloads": [
                    (
                        1, "guid-1", r"C:\Users\t\Downloads\report.zip", r"C:\Users\t\Downloads\report.zip",
                        webkit(DOWNLOAD_ADDED), 66383750, 66383750, 1, 0, 0, webkit(DOWNLOAD_ENDED), 1,
                        webkit(DOWNLOAD_ENDED), "https://dl.example/", "https://dl.example/",
                        "https://dl.example/", "", "application/zip", "application/zip", "", "", "GET", "",
                    )
                ],
            },
        )
        sqlite_file(
            chrome / "Web Data",
            "CREATE TABLE autofill(name VARCHAR, value VARCHAR, count INTEGER, date_created INTEGER, date_last_used INTEGER);",
            {"autofill": [("q", "검색어", 7, seconds(FORM_FIRST), seconds(FORM_LAST))]},
        )
        (chrome / "Bookmarks").write_text(
            json.dumps(
                {
                    "roots": {
                        "bookmark_bar": {
                            "type": "folder",
                            "name": "bookmark_bar",
                            "children": [
                                {
                                    "type": "url",
                                    "id": "5",
                                    "name": "한국 뉴스",
                                    "url": "https://news.example/kr",
                                    "date_added": str(webkit(BOOKMARK_ADDED)),
                                    "date_last_used": str(webkit(BOOKMARK_ADDED)),
                                    "guid": "chrome-guid",
                                }
                            ],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        context = BrowserRowContext(provider="browser", user="tester", browser="chrome", profile="Default")
        errors: list = []
        records = browser_sqlite_rows(context, chrome / "Cookies", errors, chromium_cookie_reader(context))
        records.extend(browser_sqlite_rows(context, chrome / "History", errors, chromium_history_row_reader(context)))
        records.extend(browser_sqlite_rows(context, chrome / "Web Data", errors, chromium_web_data_reader(context)))
        records.extend(chromium_bookmark_rows(context, chrome / "Bookmarks", errors))
        self.assertEqual(errors, [])
        return records

    def _keys(self, records, artifact_type: str) -> set[str]:
        rows = details_by_type(records, artifact_type)
        self.assertTrue(rows, artifact_type)
        keys: set[str] = set()
        for row in rows:
            keys |= {key for key in row if not key.startswith("source_snapshot")}
        return keys

    def test_firefox_rows_cover_every_chromium_detail_key(self) -> None:
        for artifact_type in ("browser-cookie", "browser-download", "browser-bookmark", "browser-autofill"):
            with self.subTest(artifact_type=artifact_type):
                missing = self._keys(self.chromium, artifact_type) - self._keys(self.firefox, artifact_type)
                self.assertEqual(missing, set())

    def test_timestamp_kinds_match_chromium(self) -> None:
        for artifact_type in ("browser-cookie", "browser-download", "browser-bookmark", "browser-autofill"):
            with self.subTest(artifact_type=artifact_type):
                chromium_kinds = {row["timestamp_kind"] for row in details_by_type(self.chromium, artifact_type)}
                firefox_kinds = {row["timestamp_kind"] for row in details_by_type(self.firefox, artifact_type)}
                self.assertTrue(firefox_kinds <= chromium_kinds, (firefox_kinds, chromium_kinds))


if __name__ == "__main__":
    unittest.main()
