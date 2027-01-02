import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from rapidtriage.artifacts.windows.browser.chromium_profile import (
    chromium_session_rows,
)
from rapidtriage.artifacts.windows.browser.cookies import (
    chromium_cookie_reader,
    firefox_cookie_reader,
)
from rapidtriage.artifacts.windows.browser.firefox import firefox_places_reader
from tests.test_browser_profile_decoding import CONTEXT
from tests.test_parser_quality_apps import snss_navigation
from tests.test_parser_quality_prefetch_lnk import TARGET_TIMES


def read(reader, sql):
    with closing(sqlite3.connect(":memory:")) as db:
        db.row_factory = sqlite3.Row
        db.executescript(sql)
        return reader(CONTEXT)(db, Path("synthetic.sqlite"))


def places(end=0, dest="", title="Portal", hidden=0):
    return read(
        firefox_places_reader,
        f"""
        CREATE TABLE moz_places(id,url,title,hidden);
        INSERT INTO moz_places VALUES(7,'https://a.test','{title}',{hidden});
        CREATE TABLE moz_historyvisits(id,place_id,visit_date,visit_type);
        INSERT INTO moz_historyvisits VALUES(1,7,1700000001000000,7);
        CREATE TABLE moz_anno_attributes(id,name);
        INSERT INTO moz_anno_attributes VALUES(1,'downloads/metaData'),(2,'downloads/destinationFileURI');
        CREATE TABLE moz_annos(id,place_id,anno_attribute_id,content);
        INSERT INTO moz_annos VALUES(1,7,1,'{{"state":0,"endTime":{end}}}');
        {f"INSERT INTO moz_annos VALUES(2,7,2,'{dest}');" if dest else ""}
    """,
    )


def cookies(value, host="a.test"):
    return read(
        chromium_cookie_reader,
        f"""
        CREATE TABLE cookies(name,host_key,is_secure,is_httponly,is_persistent,has_expires);
        INSERT INTO cookies VALUES('flag','{host}',{value},{value},{value},{value});
    """,
    )[0].details


class BrowserFieldsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_cookie_flags_distinguish_text_zero_from_damaged_or_missing_values(self):
        for cell, expected in (("'0'", (False, True)), ("'1'", (True, False)), ("'broken'", (None, None)), ("NULL", (None, None))):
            with self.subTest(cell=cell):
                row = cookies(cell)
                for flag in ("is_secure", "is_httponly", "is_persistent"):
                    self.assertIs(row[flag], expected[0])
                self.assertIs(row["session_cookie"], expected[1])
                self.assertIsNone(row["value_present"])
                self.assertIsNone(row["value_encrypted"])

    def test_damaged_expiry_is_not_a_firefox_session_cookie(self):
        cookie, = read(
            firefox_cookie_reader,
            "CREATE TABLE moz_cookies(name, host, expiry); INSERT INTO moz_cookies VALUES ('test', 'example.test', 'broken');",
        )
        for key in ("session_cookie", "is_persistent", "is_secure", "is_httponly", "expires_at", "value_present"):
            self.assertIsNone(cookie.details[key])

    def test_incomplete_firefox_cookie_table_keeps_readable_columns(self):
        cookie, error = read(
            firefox_cookie_reader,
            "CREATE TABLE moz_cookies(name, expiry); INSERT INTO moz_cookies VALUES ('test', 1700000000);",
        )
        self.assertEqual(cookie.artifact_type, "browser-cookie")
        self.assertEqual((cookie.details["name"], cookie.details["host"], cookie.details["expires_at"]),
                         ("test", "", "2023-11-14T22:13:20+00:00"))
        self.assertEqual(error.artifact_type, "browser-parse-error")
        self.assertIn("host", error.details["reason"])

    def test_title(self):
        for dest in ["", "file:///C:/Lab/"]:
            row = next(r.details for r in places(1700000002000, dest) if r.artifact_type == "browser-download")
            self.assertEqual((row["file_name"], row["page_title"]), ("", "Portal"))

    def test_snss_damage(self):
        header = b"SNSS\x03\0\0\0"
        a, b = [snss_navigation(5, i, f"https://{i}.test", "title", TARGET_TIMES["created"]) for i in [0, 1]]
        for broken in (b"\0\0" + b, b[:-10], b"\0"):
            (self.root / "Last Tabs").write_bytes(header + a + broken)
            (row,) = chromium_session_rows(CONTEXT, self.root, [])
            self.assertEqual(row.details.get("snss_unread_offset"), len(header + a))
            self.assertTrue(row.details["snss_issue"])
            self.assertEqual(row.details["snss_parse_status"], "partial")
