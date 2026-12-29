import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from rapidtriage.artifacts.windows.browser.chromium_history import (
    chromium_history_row_reader,
)
from rapidtriage.artifacts.windows.browser.chromium_profile import (
    chromium_local_state_rows,
    chromium_session_rows,
)
from rapidtriage.artifacts.windows.browser.cookies import chromium_cookie_reader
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


def history(
    column="chain_index",
    chain="(1,0,'https://a.test'),(1,1,'https://b.test'),(2,1,'https://b.test')",
    path="file",
    hidden=0,
):
    return read(
        chromium_history_row_reader,
        f"""
        CREATE TABLE urls(id,url,hidden);
        INSERT INTO urls VALUES(1,'https://a.test',{hidden});
        CREATE TABLE downloads(id,target_path,start_time);
        INSERT INTO downloads VALUES(1,'a/{path}',13344473600000000),(2,'b/{path}',13344473600000000);
        CREATE TABLE downloads_url_chains(id,{column},url);
        INSERT INTO downloads_url_chains VALUES {chain};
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

    def account(self, value, **details):
        (self.root / "Local State").write_text(
            json.dumps(
                {
                    "profile": {
                        "info_cache": {"Default": {"active_time": value, **details}}
                    }
                }
            )
        )
        return chromium_local_state_rows(
            provider="browser",
            user="operator",
            browser="chrome",
            user_data_root=self.root,
        )[0].details

    def test_account_time(self):
        for value in (
            1700000000,
            1700000000.0,
            "1700000000",
            13344473600000000,
            "13344473600000000",
        ):
            self.assertEqual(
                self.account(value)["timestamp"], "2023-11-14T22:13:20+00:00"
            )

    def test_title(self):
        for dest in ["", "file:///C:/Lab/"]:
            row = next(
                r.details
                for r in places(1700000002000, dest)
                if r.artifact_type == "browser-download"
            )
            self.assertEqual((row["file_name"], row["page_title"]), ("", "Portal"))

    def test_unfinished(self):
        row = next(r.details for r in places() if r.artifact_type == "browser-download")
        self.assertEqual(
            (row["started_at"], row["ended_at"]), ("2023-11-14T22:13:21+00:00", None)
        )

    def test_chain_origin(self):
        a, b = [r.details for r in history() if r.artifact_type == "browser-download"]
        self.assertEqual(a["source_url"], "https://a.test")
        self.assertEqual(b["source_url"], "")
        self.assertEqual(b["url_chain"], ["https://b.test"])
        self.assertEqual(b["url_chain_indices"], [1])

    def test_repeated_origin(self):
        rows = history(chain="(1,0,'https://a.test'),(1,0,'https://a.test'),(2,0,'https://b.test'),(2,0,'https://c.test')")
        self.assertEqual(
            [r.details["source_url"] for r in rows if r.artifact_type == "browser-download"], ["https://a.test", ""]
        )

    def test_expiry_without_its_flag(self):
        for expires, session in [("0", True), ("'0'", True), ("13344473600000000", False), ("NULL", None)]:
            row = read(
                chromium_cookie_reader,
                f"CREATE TABLE cookies(name,host_key,expires_utc); INSERT INTO cookies VALUES('a','a.test',{expires});",
            )[0].details
            self.assertIs(row["session_cookie"], session)

    def test_chain_schema(self):
        rows = history("idx")
        self.assertEqual(sum(r.artifact_type == "browser-download" for r in rows), 2)
        self.assertTrue(any(r.artifact_type == "browser-parse-error" for r in rows))

    def test_boolean(self):
        for value, flag, session in [
            ("'0'", False, True),
            ("NULL", None, None),
            ("2", None, None),
            ("'1'", True, False),
        ]:
            row = cookies(value)
            self.assertEqual(
                [
                    row[field]
                    for field in [
                        "is_secure",
                        "is_httponly",
                        "is_persistent",
                        "session_cookie",
                    ]
                ],
                [flag, flag, flag, session],
            )
            for rows in (history(hidden=value), places(hidden=value)):
                self.assertIs(
                    next(r.details["hidden"] for r in rows if "hidden" in r.details),
                    flag,
                )

    def test_snss_damage(self):
        header = b"SNSS\x03\0\0\0"
        a, b = [
            snss_navigation(5, i, f"https://{i}.test", "title", TARGET_TIMES["created"])
            for i in [0, 1]
        ]
        for broken in (b"\0\0" + b, b[:-10], b"\0"):
            (self.root / "Last Tabs").write_bytes(header + a + broken)
            (row,) = chromium_session_rows(CONTEXT, self.root, [])
            self.assertEqual(row.details.get("snss_unread_offset"), len(header + a))
            self.assertTrue(row.details["snss_issue"])
            self.assertEqual(row.details["snss_parse_status"], "partial")
