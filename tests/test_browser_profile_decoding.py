"""Chromium/Firefox profile values that decide who, when and which account: epochs, accounts, sessions, sync rows.

Every expected time is worked out from the epoch in the format description, not from the reader:
1700000000 s after 1970-01-01 UTC is 2023-11-14T22:13:20Z, so the same instant is
13344473600000000 us after 1601-01-01 (11644473600 s between the two epochs).
"""

from __future__ import annotations

import json
import os
import sqlite3
import struct
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.windows.browser import (
    chromium_autofill,
    chromium_history,
    chromium_profile,
    cloud_sync,
    cookies,
    firefox,
    review,
    timeline,
    values,
)
from rapidtriage.artifacts.windows.browser.chromium_history import (
    extract_chromium_downloads,
    extract_chromium_history_and_downloads,
)
from rapidtriage.artifacts.windows.browser.row_records import BrowserRowContext
from rapidtriage.artifacts.windows.browser.urls import search_term

UNIX_S = 1_700_000_000
WEBKIT_US = 13_344_473_600_000_000
INSTANT = "2023-11-14T22:13:20+00:00"
CONTEXT = BrowserRowContext(provider="browser", user="sample", browser="chrome", profile="Default")


class _Temp(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, relative: str, data: bytes | str) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
        return path


class BrowserTimelineTests(unittest.TestCase):
    def test_missing_evidence_does_not_earn_timeline_credit_but_link_zero_does(self) -> None:
        for stamp, transition, present in ((None, "", False), (INSTANT, "broken", False), (INSTANT, 0, True)):
            with self.subTest(transition=transition):
                rows = [{"timestamp": stamp, "transition": transition}]
                checks = review.browser_validation_checks(
                    history_rows=rows, download_rows=[], storage_inventory=[], conversation_rows=[], unified_timeline=rows,
                )
                earned = review.timeline_accuracy_checks({"unified_timeline": rows}, checks)
                self.assertEqual("timestamp normalization" in earned, stamp is not None)
                self.assertEqual(checks["visit_transition_metadata_present"], present)
                self.assertEqual("transition semantics" in earned, present)

    def test_depth_counts_dated_and_undated_entries_like_the_integrity_profile(self) -> None:
        rows = [{"timestamp": INSTANT, "timeline_type": "visit"}, {"timestamp": None, "timeline_type": "download"}]
        integrity = timeline.browser_timeline_integrity_profile(rows)
        depth = timeline.build_browser_timeline_depth_manifest(
            browser="chrome", profile="Default", user="sample", source_path=Path("History"), source_hashes={},
            history_rows=rows[:1], download_rows=rows[1:], unified_timeline=rows, timeline_integrity_profile=integrity, citation_manifest={},
        )
        self.assertEqual(integrity["timestamped_count"], 1)
        self.assertEqual(depth["timeline_scope"]["timestamp_source_count"], 1)
        self.assertEqual(depth["integrity"]["timestamp_count"], 1)
        self.assertEqual(depth["integrity"]["missing_timestamp_count"], 1)


class EpochTests(unittest.TestCase):
    def test_microseconds_survive_beyond_double_precision(self) -> None:
        """base/time/time.h: ``base::Time`` counts whole us since 1601; the current value is above 2**53,
        so a reader that goes through a float loses the last digits (…457 becomes …456 or …458)."""
        self.assertGreater(WEBKIT_US, 2**53)
        self.assertEqual(values.webkit_micros_to_iso(WEBKIT_US + 123_457), "2023-11-14T22:13:20.123457+00:00")
        self.assertEqual(values.webkit_micros_to_iso(str(WEBKIT_US + 1)), "2023-11-14T22:13:20.000001+00:00")
        # WHY: timestamp units: PRTime (nsprpub prtime.h) is us since 1970, Date.now() is ms since 1970.
        self.assertEqual(values.unix_micros_to_iso(UNIX_S * 1_000_000 + 1), "2023-11-14T22:13:20.000001+00:00")
        self.assertEqual(values.unix_millis_to_iso(UNIX_S * 1000 + 7), "2023-11-14T22:13:20.007000+00:00")
        self.assertEqual(values.unix_seconds_to_iso(UNIX_S), INSTANT)

    def test_absent_and_impossible_times_are_not_dates(self) -> None:
        """A null ``base::Time`` is 0: it must not become 1601-01-01, and a damaged value must not raise."""
        for value in (None, "", 0, "0", -1, "not a number", 2**62):
            with self.subTest(value=value):
                self.assertIsNone(values.webkit_micros_to_iso(value))

    def test_transition_core_and_qualifiers(self) -> None:
        """ui/base/page_transition_types.h: core type in the low byte, qualifiers above it; SQLite hands the
        32-bit value back signed when CHAIN/SERVER_REDIRECT (0x80000000) is set."""
        raw = 0x80000000 | 0x20000000 | 0x10000000 | 7
        profile = values.chromium_transition_profile(raw - (1 << 32))
        self.assertEqual(profile["transition_core"], "FORM_SUBMIT")
        self.assertEqual(profile["transition_qualifiers"], ["CHAIN_START", "CHAIN_END", "SERVER_REDIRECT"])

    def test_evidence_user_is_counted_from_the_evidence_root(self) -> None:
        """An evidence copy below the examiner's own profile belongs to the evidence user, never to the host user."""
        with tempfile.TemporaryDirectory() as temp:
            case = Path(temp) / "Users" / "examiner" / "case"
            source = case / "Users" / "alice" / "AppData" / "x.db"
            source.parent.mkdir(parents=True)
            source.write_bytes(b"x")
            loose = case / "loose.db"
            loose.write_bytes(b"x")
            self.assertEqual(values.evidence_user_name(source, case), "alice")
            self.assertEqual(values.evidence_user_name(loose, case), "")
            self.assertEqual(values.evidence_user_name(source, case / "Users" / "alice"), "")
            self.assertEqual(values.evidence_user_name(case / "Users", case), "")
            self.assertEqual(values.evidence_user_name(loose, case / "other"), "")

    def test_oversized_source_is_marked_deferred_not_hashed(self) -> None:
        """A file over the hash limit must say so; a digest of a part would be cited as the file's hash."""
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "big.db"
            path.write_bytes(b"abc")
            # WHY: SHA-256 vector for "abc" of FIPS 180-2 appendix B.1.
            self.assertEqual(
                values.safe_browser_file_hashes(path)["sha256"],
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            )
            with patch.object(values, "MAX_BROWSER_DEEP_FILE_HASH_BYTES", 2):
                deferred = values.safe_browser_file_hashes(path)
            self.assertEqual((deferred["sha256"], deferred["hash_status"]), ("", "deferred-large-browser-file"))
            missing = values.safe_browser_file_hashes(Path(temp) / "gone.db")
            self.assertEqual((missing["sha256"], missing["hash_status"]), ("", "unavailable"))


class LocalStateTests(_Temp):
    def rows(self, payload: object) -> list:
        self.write("Local State", payload if isinstance(payload, (bytes, str)) else json.dumps(payload))
        return chromium_profile.chromium_local_state_rows(
            provider="browser", user="sample", browser="chrome", user_data_root=self.root
        )

    def test_profile_last_active_is_unix_seconds_as_a_double(self) -> None:
        """chrome/browser/profiles/profile_attributes_entry.cc: ``active_time`` is written with
        ``InSecondsFSinceUnixEpoch()`` (a double, seconds since 1970), unlike the 1601-based times around it."""
        rows = self.rows(
            {
                "profile": {
                    "info_cache": {
                        "Default": {
                            "active_time": 1700000000.5,
                            "name": "Work",
                            "user_name": "sample@example.test",
                            "gaia_name": "Sample Person",
                            "gaia_id": "1234",
                        },
                        "broken": "not a dictionary",
                        "Profile 2": {"shortcut_name": "Second"},
                    }
                }
            }
        )
        first, second = (row.details for row in rows)
        self.assertEqual((first["timestamp"], first["timestamp_kind"]), ("2023-11-14T22:13:20.500000+00:00", "profile-last-active"))
        self.assertEqual((first["profile"], first["profile_name"]), ("Default", "Work"))
        self.assertEqual((first["account_emails"], first["gaia_name"], first["gaia_id"]), (["sample@example.test"], "Sample Person", "1234"))
        # WHY: evidence of the damaged profile must not leak into the next one: neither account nor time.
        self.assertEqual((second["profile"], second["profile_name"]), ("Profile 2", "Second"))
        self.assertEqual((second["account_emails"], second["timestamp"], second["timestamp_kind"]), ([], None, ""))

    def test_unset_and_impossible_active_times_keep_every_profile(self) -> None:
        """A null ``base::Time`` is written as 0.0: never active, not 1970-01-01. RFC 8259 numbers have no limit, so
        a damaged value can lie beyond any date; the profile stays and so do its neighbours."""
        for value in ("1e300", "-1e300", "NaN", "Infinity", "0.0"):
            with self.subTest(value=value):
                payload = '{"profile": {"info_cache": {"A": {"active_time": VALUE, "name": "a"}, "B": {"active_time": 1700000000.0}}}}'
                rows = self.rows(payload.replace("VALUE", value))
                self.assertEqual(
                    [(r.details["profile"], r.details["timestamp"], r.details["timestamp_kind"]) for r in rows],
                    [("A", None, ""), ("B", INSTANT, "profile-last-active")],
                )

    def test_damaged_local_state_is_reported(self) -> None:
        """RFC 8259 text cut short, and a file of NULs (failed copy): both leave a visible row, never silence."""
        (cut,) = self.rows('{"profile": {"info_cache": {"Default": {')
        self.assertEqual((cut.artifact_type, cut.details["coverage_status"]), ("browser-parse-error", "parser-error"))
        (nulls,) = self.rows(bytes(64))
        self.assertEqual((nulls.artifact_type, nulls.details["anomaly"]), ("browser-acquisition-anomaly", "null-filled-file"))
        self.assertEqual((nulls.details["size"], nulls.details["null_bytes"]), (64, 64))


class PreferencesAccountTests(_Temp):
    def test_signed_in_accounts_and_profile_creation_time(self) -> None:
        """components/signin account_info / google.services prefs name the accounts; ``profile.creation_time``
        is a string of us since 1601 (chrome/common/pref_names.h kProfileCreationTime)."""
        self.write(
            "Preferences",
            json.dumps(
                {
                    "account_info": [
                        {"email": "b@example.test", "full_name": "B", "account_id": "id-b", "gaia": "gaia-b"},
                        "damaged",
                        {"email": "a@example.test", "gaia": "gaia-a"},
                    ],
                    "google": {"services": {"last_username": "c@example.test", "username": "old@example.test", "last_gaia_id": "gaia-c"}},
                    "profile": {"name": "Person 1", "creation_time": str(WEBKIT_US), "exit_type": "Crashed"},
                }
            ),
        )
        (row,) = chromium_profile.chromium_preferences_rows(CONTEXT, self.root, [])
        self.assertEqual((row.details["timestamp"], row.details["timestamp_kind"]), (INSTANT, "profile-created"))
        self.assertEqual(
            [(item["email"], item["account_id"], item["account_source"]) for item in row.details["accounts"]],
            [
                ("b@example.test", "id-b", "account_info"),
                ("a@example.test", "gaia-a", "account_info"),
                ("c@example.test", "gaia-c", "google.services"),
            ],
        )
        self.assertEqual(row.details["account_emails"], ["a@example.test", "b@example.test", "c@example.test"])
        self.assertEqual(row.details["profile_exit_type"], "Crashed")

    def test_legacy_sign_in_name_and_no_account(self) -> None:
        self.assertEqual(
            [item["email"] for item in chromium_profile.chromium_account_fields({"google": {"services": {"username": "old@example.test"}}})],
            ["old@example.test"],
        )
        self.assertEqual(chromium_profile.chromium_account_fields({"account_info": {}, "google": {"services": {}}}), [])


def _string(text: str) -> bytes:
    raw = text.encode("utf-8")
    return struct.pack("<i", len(raw)) + raw + bytes(-len(raw) % 4)


def _string16(text: str) -> bytes:
    raw = text.encode("utf-16-le")
    return struct.pack("<i", len(raw) // 2) + raw + bytes(-len(raw) % 4)


def navigation(tab: int, index: int, url: str, title: str, micros: int, *, referrer: str = "https://r.example/ab") -> bytes:
    """UpdateTabNavigation pickle: components/sessions/core/serialized_navigation_entry.cc ``WriteToPickle``."""
    body = struct.pack("<ii", tab, index) + _string(url) + _string16(title) + _string("state")
    body += struct.pack("<iI", 0x10000001, 0) + _string(referrer) + struct.pack("<i", 0) + _string("https://original.example/") + struct.pack("<i", 1)
    body += struct.pack("<q", micros)
    return struct.pack("<I", len(body)) + body


def command(identifier: int, payload: bytes) -> bytes:
    """components/sessions/core/command_storage_backend.cc: u16 size (id included), u8 id, payload."""
    return struct.pack("<HB", len(payload) + 1, identifier) + payload


class SessionFileTests(_Temp):
    HEADER = b"SNSS" + struct.pack("<i", 1)

    def rows(self, name: str, data: bytes) -> tuple[list, list]:
        self.write(name, data)
        errors: list = []
        return chromium_profile.chromium_session_rows(CONTEXT, self.root, errors), errors

    def test_last_update_per_tab_position_wins_and_the_cut_tail_is_dropped(self) -> None:
        """Commands are appended, so the latest update of (tab, index, URL) is the state at close; a crash
        leaves a half-written last command, which must not hide or alter the complete ones."""
        url = "https://example.test/한글"
        data = self.HEADER + command(6, navigation(5, 0, url, "처음", WEBKIT_US))
        data += command(2, b"\x00" * 9)
        data += command(6, navigation(5, 1, "https://example.test/next", "다음", WEBKIT_US + 2_000_000))
        data += command(6, navigation(5, 0, url, "마지막", WEBKIT_US + 1_000_000))
        data += command(6, navigation(9, 0, "https://cut.example/", "cut", WEBKIT_US))[:-3]
        rows, errors = self.rows("Sessions/Session_13344473600000000", data)
        self.assertEqual(errors, [])
        self.assertEqual(
            [(r.details["tab_id"], r.details["navigation_index"], r.details["url"], r.details["title"], r.details["timestamp"]) for r in rows],
            [
                (5, 0, url, "마지막", "2023-11-14T22:13:21+00:00"),
                (5, 1, "https://example.test/next", "다음", "2023-11-14T22:13:22+00:00"),
            ],
        )
        self.assertEqual({r.details["transition_core"] for r in rows}, {"TYPED"})
        self.assertEqual({r.details["session_file_created_at"] for r in rows}, {INSTANT})
        self.assertEqual({r.details["snss_command_count"] for r in rows}, {4})

    def test_legacy_file_names_and_foreign_files(self) -> None:
        """Before M86 the files were ``Current Tabs`` … in the profile folder; tab-restore uses command id 1."""
        self.write("Sessions/Tabs_1", b"not a session file")
        rows, errors = self.rows("Last Tabs", self.HEADER + command(1, navigation(3, 0, "https://tab.example/", "", WEBKIT_US)))
        self.assertEqual(errors, [])
        self.assertEqual([(r.details["session_kind"], r.details["session_file_created_at"], r.details["url"]) for r in rows], [("Last Tabs", None, "https://tab.example/")])

    def test_entry_cut_inside_the_pickle_keeps_url_without_inventing_a_time(self) -> None:
        payload = navigation(4, 2, "https://example.test/", "title", WEBKIT_US)
        url_end = 4 + 8 + len(_string("https://example.test/"))
        cut = chromium_profile.snss_parse_navigation(payload[:url_end])
        self.assertEqual((cut["url"], cut["title"], cut["timestamp"]), ("https://example.test/", "", None))
        without_time = chromium_profile.snss_parse_navigation(payload[:-8])
        self.assertEqual((without_time["title"], without_time["timestamp"]), ("title", None))
        # WHY: a negative or overlong byte length (damage) is not a navigation.
        self.assertIsNone(chromium_profile.snss_parse_navigation(payload[:12] + struct.pack("<i", -5) + payload[16:]))
        self.assertIsNone(chromium_profile.snss_parse_navigation(payload[:12] + struct.pack("<i", 1 << 20) + payload[16:]))
        # WHY: a pickle that declares fewer bytes than present ends there: the time behind it is foreign data.
        declared = struct.pack("<I", len(payload) - 4 - 8) + payload[4:]
        self.assertIsNone(chromium_profile.snss_parse_navigation(declared)["timestamp"])


class BookmarkAndExtensionTests(_Temp):
    def test_bookmark_folder_path_and_added_time(self) -> None:
        """components/bookmarks/browser/bookmark_codec.cc: ``roots`` → nested ``children``; ``date_added`` is a
        string of us since 1601 and ``date_last_used`` "0" means never."""
        leaf = {"type": "url", "id": "7", "name": "문서", "url": "https://example.test/", "date_added": str(WEBKIT_US), "date_last_used": "0"}
        payload = {
            "roots": {
                "bookmark_bar": {"type": "folder", "name": "북마크바", "children": ["damaged", {"type": "folder", "name": "일", "children": [leaf]}, dict(leaf, id="8")]},
                "synced": None,
            }
        }
        rows = chromium_profile.chromium_bookmark_rows(CONTEXT, self.write("Bookmarks", json.dumps(payload)), [])
        self.assertEqual(
            [(r.details["source_row_id"], r.details["folder"], r.details["timestamp"], r.details["date_last_used"]) for r in rows],
            [("7", "북마크바/일", INSTANT, None), ("8", "북마크바", INSTANT, None)],
        )

    def test_extension_name_comes_from_the_locale_file(self) -> None:
        """Chrome i18n: ``__MSG_name__`` is looked up case-insensitively in ``default_locale``, and a damaged
        locale file or manifest hides neither the id nor the other extensions."""
        good, bad = "a" * 32, "b" * 32
        folder = f"Extensions/{good}/1.2_0"
        self.write(f"{folder}/manifest.json", json.dumps({"name": "__MSG_appName__", "version": "1.2", "default_locale": "fr", "permissions": ["tabs", {"x": 1}], "host_permissions": ["https://*/*"]}))
        self.write(f"{folder}/_locales/fr/messages.json", "{ damaged")
        self.write(f"{folder}/_locales/en/messages.json", json.dumps({"APPNAME": {"message": "Tab Tool"}}))
        self.write(f"Extensions/{bad}/1.0_0/manifest.json", "{ damaged")
        self.write("Preferences", json.dumps({"extensions": {"settings": {good: {"first_install_time": str(WEBKIT_US), "location": 4}, "c" * 32: {"state": 1}}}}))
        errors: list = []
        rows = chromium_profile.chromium_extension_rows(CONTEXT, self.root, errors)
        self.assertEqual([r.details["extension_id"][0] for r in rows], ["a", "c"])
        first = rows[0].details
        self.assertEqual((first["name"], first["version"], first["timestamp"], first["location_name"]), ("Tab Tool", "1.2", INSTANT, "UNPACKED"))
        self.assertEqual(first["permissions"], ["https://*/*", "tabs"])
        self.assertEqual((rows[1].details["on_disk"], rows[1].details["settings_residual_only"]), (False, True))
        self.assertEqual([Path(e.path).parent.parent.name for e in errors], [bad])

    def test_opera_extensions_are_read_and_its_block_list_is_not(self) -> None:
        """Opera Stable profile of the dissect.target test data: ``extensions.opsettings`` holds 426 entries, 393 of them only
        ``blacklist_state``; test_opera.py expects the other 33."""
        self.write("Secure Preferences", json.dumps({"extensions": {"opsettings": {
            "aaaheibinlhdehphhplbjalhlcilbama": {"blacklist_state": 1},
            "pookachmhghnpgjhebhilcidgdphdlhi": {
                "blacklist_state": 1, "first_install_time": str(WEBKIT_US), "location": 1,
                "manifest": {"name": "NewTab. Search", "version": "2.0.0.0"},
            },
        }}}))
        row, = chromium_profile.chromium_extension_rows(CONTEXT, self.root, [])
        self.assertEqual(
            (row.details["extension_id"], row.details["name"], row.details["version"], row.details["timestamp"], row.details["source_table"]),
            ("pookachmhghnpgjhebhilcidgdphdlhi", "NewTab. Search", "2.0.0.0", INSTANT, "extensions.opsettings"),
        )

    def test_newest_installed_extension_version_wins(self) -> None:
        """Extensions/<id>/<version>_<n>: Chrome manifest ``version`` is one to four dot-separated integers compared
        number by number, so 10.0 is newer than 9.0 and 1.2.1 than 1.2, whatever the text order says."""
        for versions, newest in ((("9.0_0", "10.0_0"), "10.0_0"), (("1.2_5", "1.2.1_0"), "1.2.1_0"), (("2.0_9", "2.0_10"), "2.0_10"), (("3.0_0", "damaged"), "3.0_0")):
            with self.subTest(versions=versions):
                extension = "a" * 32
                for version in versions:
                    self.write(f"{newest}/Extensions/{extension}/{version}/manifest.json", json.dumps({"name": "X", "version": version}))
                (row,) = chromium_profile.chromium_extension_rows(CONTEXT, self.root / newest, [])
                self.assertEqual((row.details["version"], Path(row.details["manifest_path"]).parent.name), (newest, newest))


class CookieStoreTests(_Temp):
    def test_unavailable_cookie_file_ids_and_stat_errors_do_not_hide_profile_rows(self) -> None:
        legacy, current = self.root / "Cookies", self.root / "Network" / "Cookies"
        current.parent.mkdir()
        for path, name in ((legacy, "old"), (current, "new")):
            with closing(sqlite3.connect(path)) as db:
                db.executescript(f"CREATE TABLE cookies(name, host_key); INSERT INTO cookies VALUES ('{name}', 'example.test');")
        with closing(sqlite3.connect(self.root / "Login Data")) as db:
            db.executescript("CREATE TABLE logins(id); INSERT INTO logins VALUES (1);")
        original = Path.stat

        def stat(path, **kwargs):
            info = original(path, **kwargs)
            if path not in (legacy, current):
                return info
            if path == blocked:
                raise PermissionError("sharing violation")
            return os.stat_result((info.st_mode, 0, *info[2:]))

        for blocked in (None, legacy, current):
            with self.subTest(blocked=blocked), patch.object(Path, "stat", stat):
                rows = chromium_profile.collect_chromium_profile_rows(
                    provider="browser", user="sample", browser="chrome", profile="Default", profile_dir=self.root
                )
                self.assertEqual([r.details["name"] for r in rows if r.artifact_type == "browser-cookie"],
                                 [name for path, name in ((current, "new"), (legacy, "old")) if path != blocked])
                self.assertEqual([r.artifact_type for r in rows if r.artifact_type != "browser-cookie"],
                                 ["browser-login"] + (["browser-parse-error"] if blocked else []))

    def test_legacy_store_survives_a_separate_or_damaged_network_store(self) -> None:
        legacy, current = self.root / "Cookies", self.root / "Network" / "Cookies"
        current.parent.mkdir()
        for path, name in ((legacy, "old"), (current, "new")):
            with closing(sqlite3.connect(path)) as db:
                db.execute("CREATE TABLE cookies(name, host_key)")
                db.execute("INSERT INTO cookies VALUES (?, 'example.test')", (name,))
                db.commit()

        def rows():
            return chromium_profile.collect_chromium_profile_rows(
                provider="browser", user="sample", browser="chrome", profile="Default", profile_dir=self.root
            )

        self.assertEqual([(r.details["name"], Path(r.path)) for r in rows()], [("new", current.resolve()), ("old", legacy.resolve())])
        current.write_bytes(b"damaged")
        self.assertCountEqual([r.artifact_type for r in rows()], ["browser-cookie", "browser-parse-error"])
        current.unlink()
        current.hardlink_to(legacy)
        self.assertEqual([r.details["name"] for r in rows()], ["old"])


class WebDataTests(unittest.TestCase):
    def rows(self, script: str, reader) -> list[dict]:
        with closing(sqlite3.connect(":memory:")) as db:
            db.row_factory = sqlite3.Row
            db.executescript(script)
            return [record.details for record in reader(CONTEXT)(db, Path("Web Data"))]

    def test_unknown_login_fields_are_distinct_from_zero_and_false(self) -> None:
        rows = self.rows(
            """CREATE TABLE logins(times_used, blacklisted_by_user);
               INSERT INTO logins VALUES ('broken', '0'), (0, 'broken'), (NULL, NULL);""",
            chromium_autofill.chromium_login_reader,
        )
        self.assertEqual(
            [(r["times_used"], r["blacklisted_by_user"], r["password_stored"]) for r in rows],
            [(None, False, None), (0, None, None), (None, None, None)],
        )
        rows = self.rows(
            "CREATE TABLE logins(password_value); INSERT INTO logins VALUES (NULL), (zeroblob(0)), (zeroblob(4));",
            chromium_autofill.chromium_login_reader,
        )
        self.assertEqual([r["password_stored"] for r in rows], [None, False, True])

    def test_unknown_form_usage_and_card_presence_stay_unknown(self) -> None:
        form, card = self.rows(
            """CREATE TABLE autofill(name, count);
               INSERT INTO autofill VALUES ('q', 'broken');
               CREATE TABLE credit_cards(guid, use_count);
               INSERT INTO credit_cards VALUES ('local', -1);""",
            chromium_autofill.chromium_web_data_reader,
        )
        self.assertIsNone(form["use_count"])
        self.assertIsNone(card["use_count"])
        self.assertIsNone(card["card_number_stored"])

    def test_autofill_profiles_before_the_addresses_table(self) -> None:
        """autofill_table.h (schema below 113): ``autofill_profiles`` holds one address per row and its
        ``date_modified`` / ``use_date`` are time_t seconds, not the 1601 us of the login database."""
        (row,) = self.rows(
            f"""
            CREATE TABLE autofill_profiles (guid VARCHAR PRIMARY KEY, company_name VARCHAR, street_address VARCHAR,
                dependent_locality VARCHAR, city VARCHAR, state VARCHAR, zipcode VARCHAR, country_code VARCHAR,
                date_modified INTEGER, use_count INTEGER, use_date INTEGER);
            INSERT INTO autofill_profiles VALUES ('g-1', 'Example Co', '1 Test Road', '', 'Seoul', NULL, '00000', 'KR', {UNIX_S}, 3, {UNIX_S + 60});
            """,
            chromium_autofill.chromium_web_data_reader,
        )
        self.assertEqual((row["timestamp"], row["use_date"], row["use_count"]), (INSTANT, "2023-11-14T22:14:20+00:00", 3))
        self.assertEqual([item["field_name"] for item in row["address_fields"]], ["company_name", "street_address", "city", "zipcode", "country_code"])
        self.assertEqual((row["guid"], row["source_table"]), ("g-1", "autofill_profiles"))

    def test_current_address_table_does_not_hide_legacy_profile_rows(self) -> None:
        rows = self.rows(
            """CREATE TABLE addresses(guid, date_modified);
               CREATE TABLE autofill_profiles(guid, date_modified);
               INSERT INTO addresses VALUES ('new', 1700000001);
               INSERT INTO autofill_profiles VALUES ('old', 1700000000);""",
            chromium_autofill.chromium_web_data_reader,
        )
        self.assertEqual([(r["source_table"], r["guid"]) for r in rows], [("addresses", "new"), ("autofill_profiles", "old")])
        self.assertEqual(rows[1]["timestamp"], INSTANT)

    def test_address_tokens_stay_with_their_own_guid(self) -> None:
        """field_types.h: 3 NAME_FIRST, 9 EMAIL_ADDRESS, 33 CITY, 35 ZIP. Empty tokens carry no value."""
        rows = self.rows(
            f"""
            CREATE TABLE addresses (guid VARCHAR PRIMARY KEY, use_count INTEGER, use_date INTEGER, date_modified INTEGER, language_code VARCHAR, label VARCHAR);
            CREATE TABLE address_type_tokens (guid VARCHAR, type INTEGER, value VARCHAR, verification_status INTEGER);
            INSERT INTO addresses VALUES ('g-1', 1, {UNIX_S}, {UNIX_S}, '', 'home'), ('g-2', 0, 0, {UNIX_S + 1}, '', '');
            INSERT INTO address_type_tokens VALUES ('g-1', 33, 'Seoul', 3), ('g-1', 3, 'First', 3), ('g-1', 9, '', 0), ('g-2', 35, '00000', 3), ('g-2', 900, 'x', 3);
            """,
            chromium_autofill.chromium_web_data_reader,
        )
        self.assertEqual(
            [(r["guid"], r["timestamp"], r["use_date"], [t["field_name"] for t in r["address_fields"]]) for r in rows],
            [
                ("g-1", INSTANT, INSTANT, ["NAME_FIRST", "ADDRESS_HOME_CITY"]),
                ("g-2", "2023-11-14T22:13:21+00:00", None, ["ADDRESS_HOME_ZIP", "TYPE_900"]),
            ],
        )

    def test_sorting_code_and_dependent_locality_tokens(self) -> None:
        """field_types.h: ADDRESS_HOME_SORTING_CODE = 79, ADDRESS_HOME_DEPENDENT_LOCALITY = 81; 80 and 82 are the
        retired billing twins and never name a home address field."""
        (row,) = self.rows(
            """
            CREATE TABLE addresses (guid VARCHAR PRIMARY KEY, use_count INTEGER, use_date INTEGER, date_modified INTEGER);
            CREATE TABLE address_type_tokens (guid VARCHAR, type INTEGER, value VARCHAR);
            INSERT INTO addresses VALUES ('g-1', 0, 0, 0);
            INSERT INTO address_type_tokens VALUES ('g-1', 79, 'CEDEX 09'), ('g-1', 81, '역삼동'), ('g-1', 82, 'x');
            """,
            chromium_autofill.chromium_web_data_reader,
        )
        self.assertEqual(
            [(t["type"], t["field_name"]) for t in row["address_fields"]],
            [(79, "ADDRESS_HOME_SORTING_CODE"), (81, "ADDRESS_HOME_DEPENDENT_LOCALITY"), (82, "TYPE_82")],
        )

    def test_invalid_card_suffix_cannot_leak_through_the_mask(self) -> None:
        rows = self.rows(
            """CREATE TABLE credit_cards(guid);
               INSERT INTO credit_cards VALUES ('local');
               CREATE TABLE masked_credit_cards(id, last_four);
               INSERT INTO masked_credit_cards VALUES ('local', '123456789'), ('server', 'text'), ('ok', '0005');""",
            chromium_autofill.chromium_web_data_reader,
        )
        self.assertNotIn("123456789", json.dumps(rows))
        self.assertEqual([r["card_number_masked"] for r in rows], ["****", "****", "**** **** **** 0005"])
        self.assertEqual([r["unread_fields"] for r in rows[:2]], [["last_four"], ["last_four"]])

    def test_google_account_cards_are_rows_without_a_local_card(self) -> None:
        """payments_autofill_table.cc: a server card is a ``masked_credit_cards`` row (id, last four, expiry) with its use
        in ``server_card_metadata``; ``credit_cards`` holds only cards saved on the device. ``use_date`` is
        microseconds since 1601 there and Unix seconds in ``credit_cards``."""
        server = f"""
            CREATE TABLE masked_credit_cards (id VARCHAR, name_on_card VARCHAR, network VARCHAR, last_four VARCHAR, exp_month INTEGER, exp_year INTEGER);
            CREATE TABLE server_card_metadata (id VARCHAR NOT NULL, use_count INTEGER, use_date INTEGER, billing_address_id VARCHAR);
            INSERT INTO masked_credit_cards VALUES ('server-1', 'Sample Person', 'visaCC', '4242', 1, 2030), ('server-2', '', '', NULL, 0, 0);
            INSERT INTO server_card_metadata VALUES ('server-1', 3, {WEBKIT_US}, '');
            """
        local = f"""
            CREATE TABLE credit_cards (guid VARCHAR, name_on_card VARCHAR, expiration_month INTEGER, expiration_year INTEGER, card_number_encrypted BLOB, date_modified INTEGER, use_count INTEGER, use_date INTEGER);
            INSERT INTO credit_cards VALUES ('local-1', 'Sample Person', 2, 2031, x'01', {UNIX_S}, 1, {UNIX_S});
            """
        for script, tables in ((server, ["masked_credit_cards"] * 2), (local + server, ["credit_cards", "masked_credit_cards", "masked_credit_cards"])):
            with self.subTest(tables=tables):
                rows = self.rows(script, chromium_autofill.chromium_web_data_reader)
                self.assertEqual([r["source_table"] for r in rows], tables)
                first, second = rows[-2:]
                self.assertEqual(
                    (first["guid"], first["card_number_masked"], first["card_number_stored"], first["expiration_month"], first["expiration_year"], first["use_count"], first["use_date"], first["timestamp"]),
                    ("server-1", "**** **** **** 4242", False, 1, 2030, 3, INSTANT, None),
                )
                self.assertNotIn("Sample Person", json.dumps(first, ensure_ascii=False))
                self.assertEqual((second["guid"], second["card_number_masked"], second["use_count"], second["use_date"]), ("server-2", "****", None, None))

    def test_edge_fields_need_an_unambiguous_id_before_attaching_a_site(self) -> None:
        rows = self.rows(
            """CREATE TABLE autofill_edge_field_values(field_id, count);
               CREATE TABLE autofill_edge_field_client_info(field_id, label, domain_value);
               INSERT INTO autofill_edge_field_values VALUES(0, 3), (NULL, 1), (2, 4);
               INSERT INTO autofill_edge_field_client_info VALUES
                   (0, 'zero', 'first.test'), (NULL, 'missing', 'other.test'), (2, 'one', 'a.test'), (2, 'two', 'b.test');""",
            chromium_autofill.chromium_web_data_reader,
        )
        self.assertEqual(
            [(r["field_id"], r["field_name"], r["domain"]) for r in rows],
            [("0", "zero", "first.test"), ("", "", ""), ("2", "", "")],
        )

    def test_edge_flagged_value_never_reaches_the_row(self) -> None:
        """``is_masked`` marks a value Edge itself hides; the row may say it exists, not what it is."""
        (row,) = self.rows(
            f"""
            CREATE TABLE autofill_edge_field_values (field_id INTEGER, value VARCHAR, count INTEGER, date_created INTEGER, date_last_used INTEGER, is_masked INTEGER);
            CREATE TABLE autofill_edge_field_client_info (field_id INTEGER, label VARCHAR, domain_value VARCHAR);
            INSERT INTO autofill_edge_field_client_info VALUES (11, 'Colour', 'shop.example');
            INSERT INTO autofill_edge_field_values VALUES (11, 'ultramarine', 4, {UNIX_S}, {UNIX_S + 1}, 1);
            """,
            chromium_autofill.chromium_web_data_reader,
        )
        self.assertNotIn("ultramarine", json.dumps(row, ensure_ascii=False))
        self.assertTrue(row["value_masked"])
        self.assertEqual((row["field_name"], row["domain"], row["timestamp"], row["use_count"]), ("Colour", "shop.example", INSTANT, 4))

    def test_firefox_cookie_expiry_unit_follows_the_schema_version(self) -> None:
        """CookiePersistentStorage.cpp: the step from schema 15 to 16 is ``UPDATE moz_cookies SET expiry = expiry * 1000``;
        ``creationTime`` and ``lastAccessed`` stay microseconds."""
        for version, expiry in ((15, UNIX_S), (16, UNIX_S * 1000), (17, UNIX_S * 1000)):
            with self.subTest(version=version):
                (row,) = self.rows(
                    f"""
                    PRAGMA user_version = {version};
                    CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, name TEXT, value TEXT, host TEXT, expiry INTEGER, creationTime INTEGER);
                    INSERT INTO moz_cookies VALUES (1, 'a', 'v', '.example.test', {expiry}, {UNIX_S}000000);
                    """,
                    cookies.firefox_cookie_reader,
                )
                self.assertEqual((row["expires_at"], row["created_at"], row["expiry_raw"], row["is_persistent"]), (INSTANT, INSTANT, expiry, True))


class SearchTermTests(unittest.TestCase):
    def test_only_the_result_page_of_a_search_engine_has_a_search_term(self) -> None:
        for url, term in (
            ("https://www.google.com/search?q=lock+box&hl=ko", "lock box"), ("https://www.google.co.kr/webhp?hl=ko#q=lock", "lock"),
            ("http://www.bing.com/news/search?q=lock&FORM=X", "lock"), ("https://m.search.naver.com/search.naver?query=lock", "lock"),
            ("https://kr.search.yahoo.com/search?p=lock", "lock"), ("https://duckduckgo.com/?q=lock", "lock"),
            ("https://www.google.com/images?q=lock", "lock"), ("https://encrypted.google.com/search?q=lock", "lock"),
            ("https://search.yahoo.com/yhs/search?p=lock", "lock"), ("https://www.youtube.com/results?search_query=lock+box", "lock box"),
            ("https://search.shopping.naver.com/search/all?query=lock", "lock"), ("https://kin.naver.com/search/list.nhn?query=lock", "lock"),
            ("http://cafeblog.search.naver.com/search.naver?where=post&query=lock", "lock"),
            ("http://search.naver.com/search.naver?query=%C1%F5%B0%C5+%BB%E8%C1%A6", "증거 삭제"),
            ("https://search.yahoo.co.jp/search?p=%82%A0&ei=Shift_JIS", "あ"), ("https://www.google.fr/search?q=caf%E9&ie=ISO-8859-1", "café"),
            ("https://www.google.co.kr/search?q=%C1%F5%B0%C5&ei=EgRyZXN0GM7", "증거"), ("https://www.google.co.kr/search?q=%C1%F5%B0%C5&ie=hex", "증거"),
            ("https://www.youtube.com/watch?v=x&search_query=lock", ""),
            ("https://www.google.com/sorry/index?continue=https://www.google.com/search&q=EgRyZXN0GM7", ""),
            ("https://www.google.com/url?q=https://a.example/", ""), ("https://mail.google.com/mail/u/0/?q=from:kim", ""),
            ("https://drive.google.com/drive/search?q=plan", ""), ("https://translate.google.com/?q=hello", ""),
            ("https://www.google.com/maps?q=37.5,127.0", ""), ("https://www.notgoogle.com/search?q=lock", ""),
            ("https://cafe.naver.com/list?query=lock", ""), ("https://mail.yahoo.com/d/search?p=2", ""),
        ):
            with self.subTest(url=url):
                self.assertEqual(search_term(url), term)


class FirefoxPlacesTests(unittest.TestCase):
    def test_result_pages_of_a_search_engine_give_search_rows(self) -> None:
        """Firefox stores no terms of a search made from the address bar; the address of the result page has them."""
        with closing(sqlite3.connect(":memory:")) as db:
            db.row_factory = sqlite3.Row
            db.executescript(
                f"""
                CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, last_visit_date INTEGER);
                INSERT INTO moz_places VALUES (1, 'https://search.naver.com/search.naver?where=web&query=%EC%A6%9D%EA%B1%B0+%EC%82%AD%EC%A0%9C', '', {UNIX_S}000000),
                    (2, 'https://example.test/?q=lamp', '', {UNIX_S}000000);
                """
            )
            rows = [r.details for r in firefox.firefox_places_reader(CONTEXT)(db, Path("places.sqlite")) if r.artifact_type == "browser-search"]
        self.assertEqual([(r["term"], r["timestamp"], r["source_row_id"]) for r in rows], [("증거 삭제", INSTANT, 1)])

    def test_bookmark_with_a_missing_parent_says_its_path_is_incomplete(self) -> None:
        """moz_bookmarks.parent of a partly recovered store can point at a lost folder: the known part of the
        path is kept and flagged. ``dateAdded`` is PRTime (us since 1970); type 3 is a separator."""
        with closing(sqlite3.connect(":memory:")) as db:
            db.row_factory = sqlite3.Row
            db.executescript(
                f"""
                CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, last_visit_date INTEGER);
                CREATE TABLE moz_bookmarks (id INTEGER PRIMARY KEY, type INTEGER, fk INTEGER, parent INTEGER, position INTEGER, title TEXT, dateAdded INTEGER, lastModified INTEGER, guid TEXT);
                INSERT INTO moz_places VALUES (1, 'https://example.test/', 'Example', NULL);
                INSERT INTO moz_bookmarks VALUES (3, 2, NULL, 0, 0, '', 0, 0, 'toolbar_____'), (4, 2, NULL, 3, 0, '일', 0, 0, 'g4'), (5, 2, NULL, 99, 0, 'orphan', 0, 0, 'g5'),
                    (10, 1, 1, 4, 0, 'kept', {UNIX_S}000000, {UNIX_S}000001, 'g10'), (11, 1, 1, 5, 0, NULL, {UNIX_S}000000, 0, 'g11'), (12, 3, NULL, 4, 1, NULL, 0, 0, 'g12');
                """
            )
            rows = [r.details for r in firefox.firefox_places_reader(CONTEXT)(db, Path("places.sqlite")) if r.artifact_type == "browser-bookmark"]
        self.assertEqual(
            [(r["source_row_id"], r["folder"], r["folder_path_truncated"], r["name"], r["timestamp"]) for r in rows],
            [(10, "bookmarks-toolbar/일", False, "kept", INSTANT), (11, "orphan", True, "Example", INSTANT)],
        )
        self.assertEqual(rows[0]["date_modified"], "2023-11-14T22:13:20.000001+00:00")

    def test_download_metadata_that_is_not_an_object_keeps_the_download(self) -> None:
        """DownloadHistory.sys.mjs: ``downloads/metaData`` JSON uses Date.now() ms while the annotation uses PRTime."""
        with closing(sqlite3.connect(":memory:")) as db:
            db.row_factory = sqlite3.Row
            db.executescript(
                f"""
                CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, last_visit_date INTEGER);
                CREATE TABLE moz_anno_attributes (id INTEGER PRIMARY KEY, name TEXT);
                CREATE TABLE moz_annos (id INTEGER PRIMARY KEY, place_id INTEGER, anno_attribute_id INTEGER, content TEXT, dateAdded INTEGER);
                INSERT INTO moz_places VALUES (1, 'https://example.test/a.zip', '', NULL), (2, 'https://example.test/b.zip', '', {UNIX_S + 9}000000);
                INSERT INTO moz_anno_attributes VALUES (1, 'downloads/destinationFileURI'), (2, 'downloads/metaData');
                INSERT INTO moz_annos VALUES (1, 1, 1, 'file:///C:/Users/sample/Downloads/%EB%B3%B4%EA%B3%A0.zip', {UNIX_S}000000), (2, 1, 2, '[1, 2]', {UNIX_S}000000),
                    (3, 2, 2, '{{"state":3,"endTime":{UNIX_S}250,"fileSize":2048,"deleted":true}}', {UNIX_S}000000), (4, NULL, 1, 'file:///lost', 0);
                """
            )
            rows = [r.details for r in firefox.firefox_places_reader(CONTEXT)(db, Path("places.sqlite")) if r.artifact_type == "browser-download"]
        first, second = rows
        self.assertEqual((first["target_path"], first["file_name"]), ("C:\\Users\\sample\\Downloads\\보고.zip", "보고.zip"))
        self.assertEqual((first["started_at"], first["ended_at"], first["state_name"]), (INSTANT, None, ""))
        self.assertEqual((second["started_at"], second["ended_at"]), (INSTANT, "2023-11-14T22:13:20.250000+00:00"))
        self.assertEqual((second["state_name"], second["total_bytes"], second["deleted"], second["target_path"]), ("CANCELED", 2048, True, ""))


class CloudSyncDatabaseTests(_Temp):
    def test_epoch_units_by_magnitude(self) -> None:
        """Sync clients store Unix s (10 digits), ms (13), us (16) or Chromium us since 1601 (17): one instant."""
        for raw in (str(UNIX_S), f"{UNIX_S}000", f"{UNIX_S}000000", str(WEBKIT_US)):
            with self.subTest(raw=raw):
                self.assertEqual(cloud_sync.normalize_sync_timestamp(raw), INSTANT)
        self.assertEqual(cloud_sync.normalize_sync_timestamp(" 2023-11-14T22:13:20Z "), "2023-11-14T22:13:20Z")
        self.assertEqual(cloud_sync.normalize_sync_timestamp("12345"), "12345")
        self.assertEqual(cloud_sync.normalize_sync_timestamp(f"{WEBKIT_US + 1}"), "2023-11-14T22:13:20.000001+00:00")
        self.assertEqual(cloud_sync.normalize_sync_timestamp("  "), "")

    def test_number_outside_1980_to_2100_stays_a_number(self) -> None:
        """A magnitude guess that ends in year 1973, 2145 or 5829 is no time: the raw number is shown instead, with
        the same window as ``cloud_sync.values.epoch_to_iso`` (the fourth value is a FILETIME)."""
        for raw in ("315532799", "4102444801", f"{4102444800 + 11644473600}000001", f"{WEBKIT_US}0", "123456789012", "0" * 12):
            with self.subTest(raw=raw):
                self.assertEqual(cloud_sync.normalize_sync_timestamp(raw), raw)
        self.assertEqual(cloud_sync.normalize_sync_timestamp("315532800"), "1980-01-01T00:00:00+00:00")
        self.assertEqual(cloud_sync.normalize_sync_timestamp("4102444800"), "2100-01-01T00:00:00+00:00")
        self.assertEqual(cloud_sync.sync_timestamp_candidates({"modified_time": f"{WEBKIT_US}0"}), {"modified_time": f"{WEBKIT_US}0"})

    def collect(self) -> list:
        return list(cloud_sync.collect_desktop_cloud_sync_db_artifacts(self.root))

    def test_file_rows_with_their_rowid_and_times(self) -> None:
        """A table whose key is ``INTEGER PRIMARY KEY`` renames the projected rowid; the row number must
        still be the table's own key. BLOB text is UTF-8, and an all-NULL row says nothing."""
        path = self.root / "AppData/Local/Google/DriveFS/1/metadata_sqlite_db.sqlite"
        path.parent.mkdir(parents=True)
        with closing(sqlite3.connect(path)) as db:
            db.executescript(
                f"""
                CREATE TABLE items (stable_id INTEGER PRIMARY KEY, local_title TEXT, file_path BLOB, owner_email TEXT, trashed INTEGER, modified_date INTEGER);
                INSERT INTO items VALUES (77, 'plan.docx', CAST('내 드라이브/plan.docx' AS BLOB), 'owner@example.test', 1, {UNIX_S}000), (91, 'later.txt', 'later.txt', NULL, 0, NULL);
                CREATE TABLE colours (rgb TEXT);
                INSERT INTO colours VALUES ('ffffff');
                CREATE TABLE file_status (path TEXT, status TEXT);
                INSERT INTO file_status VALUES (NULL, NULL), ('a.txt', 'uploaded');
                """
            )
            db.commit()
        inventory, *rows = self.collect()
        self.assertEqual((inventory.artifact_type, inventory.details["sync_provider"]), ("desktop-cloud-sync-db", "google-drive"))
        self.assertEqual((inventory.details["table_count"], inventory.details["total_row_count"]), (3, 5))
        self.assertEqual([(r.details["source_table"], r.details["rowid"]) for r in rows], [("file_status", 2), ("items", 77), ("items", 91)])
        status, first, second = (r.details for r in rows)
        self.assertEqual((status["local_path_candidate"], status["sync_status_candidate"]), ("a.txt", "uploaded"))
        self.assertEqual((first["local_path_candidate"], first["owner_or_account_candidate"], first["deleted_state_candidate"]), ("내 드라이브/plan.docx", "owner@example.test", "1"))
        self.assertEqual(first["timestamp_candidates"], {"modified_date": INSTANT})
        self.assertEqual((second["owner_or_account_candidate"], second["timestamp_candidates"]), ("", {}))

    def test_damaged_and_foreign_databases_stay_listed(self) -> None:
        """SQLite file format 1.3: only the 16-byte magic makes a database. A wrecked one is named, not skipped."""
        self.write("AppData/Local/Microsoft/OneDrive/settings/broken.db", b"SQLite format 3\x00" + b"\xff" * 600)
        self.write("AppData/Local/Microsoft/OneDrive/settings/other.db", b"proprietary")
        rows = {Path(r.path).name: r.details for r in self.collect()}
        self.assertEqual(set(rows), {"broken.db", "other.db"})
        self.assertEqual({r["sync_provider"] for r in rows.values()}, {"onedrive"})
        self.assertEqual(rows["broken.db"]["sqlite_schema_inventory"]["open_status"], "sqlite-open-failed")
        self.assertEqual(rows["other.db"]["sqlite_schema_inventory"]["open_status"], "not-sqlite-header")
        self.assertEqual({r["parser_confidence"] for r in rows.values()}, {"low"})

    def test_row_limit_is_shared_by_the_tables(self) -> None:
        path = self.root / "OneDrive/a.db"
        path.parent.mkdir(parents=True)
        with closing(sqlite3.connect(path)) as db:
            for table in ("file_a", "file_b"):
                db.execute(f"CREATE TABLE {table} (path TEXT)")
                db.executemany(f"INSERT INTO {table} VALUES (?)", [(f"{table}-{n}",) for n in range(3)])
            db.commit()
        with patch.object(cloud_sync, "DESKTOP_CLOUD_SYNC_ROW_LIMIT", 4):
            rows = self.collect()[1:]
        self.assertEqual([r.details["local_path_candidate"] for r in rows], ["file_a-0", "file_a-1", "file_a-2", "file_b-0"])


class LegacyChromiumDownloadTests(_Temp):
    def test_only_a_unique_visit_at_the_recorded_time_supplies_transition_and_duration(self) -> None:
        path = self.root / "History"
        with closing(sqlite3.connect(path)) as db:
            db.executescript(f"""
                CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER);
                CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, transition INTEGER, visit_duration INTEGER);
                INSERT INTO urls VALUES(1, 'https://a.test/', '', 2, {WEBKIT_US}),
                                       (2, 'https://b.test/', '', 2, {WEBKIT_US}),
                                       (3, 'https://c.test/', '', 2, {WEBKIT_US});
                INSERT INTO visits VALUES(1, 1, {WEBKIT_US - 1}, 1, 123),
                                         (2, 2, {WEBKIT_US}, 1, 456), (3, 2, {WEBKIT_US}, 8, 789),
                                         (4, 3, {WEBKIT_US}, 0, 321), (5, 3, {WEBKIT_US + 1}, 1, 654);
            """)
        history, _ = extract_chromium_history_and_downloads(path)
        self.assertEqual(
            [(r["source_row_id"], r["transition_core"], r["visit_duration_micros"]) for r in history],
            [(1, "", None), (2, "", None), (3, "LINK", 321)],
        )

    def test_two_invalid_timestamps_cannot_confirm_a_visit(self) -> None:
        path = self.root / "History"
        with closing(sqlite3.connect(path)) as db:
            db.executescript("""
                CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER);
                CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, transition INTEGER, visit_duration INTEGER);
                INSERT INTO urls VALUES(1, 'https://a.test/', '', 1, 'broken'),
                                       (2, 'https://b.test/', '', 1, 9223372036854775807);
                INSERT INTO visits VALUES(1, 1, 'broken', 1, 33), (2, 2, 9223372036854775807, 1, 55);
            """)
            db.row_factory = sqlite3.Row
            rows = chromium_history.chromium_history_row_reader(CONTEXT)(db, path)
        visits = [r.details for r in rows if r.artifact_type == "browser-visit"]
        self.assertEqual([r["visit_duration_micros"] for r in visits], [55, 33])
        history, _ = extract_chromium_history_and_downloads(path)
        self.assertEqual(
            [(r["last_visited_at"], r["transition"], r["transition_core"], r["visit_duration_micros"]) for r in history],
            [(None, "", "", None)] * 2,
        )

    def test_partial_url_table_does_not_hide_downloads_visits_or_searches(self) -> None:
        path = self.root / "History"
        with closing(sqlite3.connect(path)) as db:
            db.executescript(f"""
                CREATE TABLE downloads(id INTEGER PRIMARY KEY, target_path TEXT, start_time INTEGER);
                INSERT INTO downloads VALUES(5, '자료.zip', {WEBKIT_US});
            """)
            history, downloads = extract_chromium_history_and_downloads(path)
            self.assertEqual((history, downloads[0]["target_path"]), ([], "자료.zip"))
            reader = chromium_history.chromium_history_row_reader(CONTEXT)
            db.row_factory = sqlite3.Row
            self.assertEqual([r.artifact_type for r in reader(db, path)], ["browser-download"])
            db.executescript(f"""
                CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER);
                INSERT INTO urls VALUES(1, 'https://example.test/', '제목', 1);
                CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, transition INTEGER);
                INSERT INTO visits VALUES(41, 1, {WEBKIT_US}, 1);
                CREATE TABLE keyword_search_terms(url_id INTEGER, term TEXT);
                INSERT INTO keyword_search_terms VALUES(1, '검색어');
            """)
            rows = {r.artifact_type: r.details for r in reader(db, path)}
        self.assertEqual(rows["browser-visit"]["timestamp"], INSTANT)
        self.assertEqual((rows["browser-search"]["term"], rows["browser-search"]["timestamp"]), ("검색어", None))
        self.assertEqual(rows["browser-download"]["target_path"], "자료.zip")
        history, downloads = extract_chromium_history_and_downloads(path)
        self.assertEqual((history[0]["last_visited_at"], downloads[0]["source_row_id"]), (None, 5))

    def test_top_sites_before_schema_version_4(self) -> None:
        """top_sites_database.cc of 65.0.3325.181 (kVersionNumber 3): the table is ``thumbnails``, last_updated and last_forced are
        base::Time, a forced thumbnail has rank -1. The public LoneWolf image holds 16 such rows."""
        with closing(sqlite3.connect(":memory:")) as connection:
            connection.row_factory = sqlite3.Row
            connection.executescript(
                "CREATE TABLE thumbnails(url TEXT PRIMARY KEY, url_rank INTEGER, title TEXT, thumbnail BLOB, last_updated INTEGER, last_forced INTEGER);"
                f"INSERT INTO thumbnails VALUES('https://forced.example/', -1, '', NULL, 0, {WEBKIT_US}), ('https://a.example/', 0, 'A', NULL, {WEBKIT_US}, 0);"
            )
            rows = chromium_history.chromium_top_sites_reader(CONTEXT)(connection, self.root / "Top Sites")
        self.assertEqual(
            [(r.artifact_type, r.details["url"], r.details["url_rank"], r.details["timestamp"], r.details["timestamp_kind"]) for r in rows],
            [("browser-top-site", "https://forced.example/", -1, INSTANT, "thumbnail-forced"),
             ("browser-top-site", "https://a.example/", 0, INSTANT, "thumbnail-updated")],
        )

    def test_history_before_chrome_20_has_no_visit_duration(self) -> None:
        """visit_database.cc of 19.0.1084.0 creates ``visits`` without visit_duration; 20.0.1132.0 adds the column."""
        path = self.root / "History"
        with closing(sqlite3.connect(path)) as connection:
            connection.executescript(
                "CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER);"
                "CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, from_visit INTEGER, transition INTEGER);"
                f"INSERT INTO urls VALUES(1, 'https://old.example/', 'Old', 2, 1, {WEBKIT_US});"
                f"INSERT INTO visits VALUES(1, 1, {WEBKIT_US - 1}, 0, 0), (2, 1, {WEBKIT_US}, 0, 1);"
            )
            connection.commit()
        errors: list[dict[str, object]] = []
        (row,), downloads = extract_chromium_history_and_downloads(path, errors=errors)
        self.assertEqual((downloads, errors), ([], []))
        self.assertEqual(
            (row["url"], row["last_visited_at"], row["transition_core"], row["visit_duration_micros"]), ("https://old.example/", INSTANT, "TYPED", 0)
        )

    def test_a_download_of_an_old_chrome_has_its_file_address_and_time(self) -> None:
        """plaso ``chrome_8_history``: until Chrome 25 ``downloads`` has ``full_path``, ``url`` and ``start_time`` in Unix
        seconds. Its public sample chrome/History gave 1601-01-01T00:21:46 without file and address."""
        connection = sqlite3.connect(":memory:")
        connection.row_factory = sqlite3.Row
        connection.execute(
            "CREATE TABLE downloads (id INTEGER, full_path TEXT, url TEXT, start_time INTEGER, received_bytes INTEGER, "
            "total_bytes INTEGER, state INTEGER)"
        )
        connection.execute("INSERT INTO downloads VALUES (1, '/home/a/x.exe', 'http://x.example/x.exe', 1306139730, 5, 5, 1)")
        [row] = extract_chromium_downloads(connection)
        self.assertEqual(row["started_at"], "2011-05-23T08:35:30+00:00")
        self.assertEqual((row["target_path"], row["source_url"]), ("/home/a/x.exe", "http://x.example/x.exe"))

    def test_the_end_of_a_download_of_an_old_chrome_is_in_unix_seconds(self) -> None:
        """download_database.cc of Chrome 16.0.912.77 to 25.0.1364.172 binds ``end_time.ToTimeT()``, 0 while a download runs."""
        connection = sqlite3.connect(":memory:")
        connection.row_factory = sqlite3.Row
        connection.execute(
            "CREATE TABLE downloads (id INTEGER PRIMARY KEY, full_path LONGVARCHAR NOT NULL, url LONGVARCHAR NOT NULL, "
            "start_time INTEGER NOT NULL, received_bytes INTEGER NOT NULL, total_bytes INTEGER NOT NULL, state INTEGER NOT NULL, "
            "end_time INTEGER NOT NULL, opened INTEGER NOT NULL)"
        )
        connection.executemany(
            "INSERT INTO downloads VALUES (?, 'C:\\a.zip', 'https://dl.example/a.zip', ?, 10, 10, ?, ?, 0)",
            [(1, UNIX_S - 60, 1, UNIX_S), (2, UNIX_S - 90, 0, 0)],
        )
        self.assertEqual([row["ended_at"] for row in extract_chromium_downloads(connection)], [INSTANT, None])

    def test_a_saved_login_of_an_old_chrome_was_created_in_unix_seconds(self) -> None:
        """login_database.cc binds ``date_created.ToTimeT()`` up to schema 8 and converts the column for schema 9; ``date_synced``
        is ``ToInternalValue()`` in both."""
        for schema, created in ((8, UNIX_S), (9, WEBKIT_US)):
            with self.subTest(schema=schema):
                connection = sqlite3.connect(":memory:")
                connection.row_factory = sqlite3.Row
                connection.execute("CREATE TABLE logins (origin_url TEXT, signon_realm TEXT, username_value TEXT, date_created INTEGER, date_synced INTEGER)")
                connection.execute("INSERT INTO logins VALUES ('https://bank.example/', 'https://bank.example/', 'kim', ?, ?)", (created, WEBKIT_US))
                [row] = chromium_autofill.chromium_login_reader(CONTEXT)(connection, Path("Login Data"))
                self.assertEqual([row.details[name] for name in ("timestamp", "date_created", "date_synced")], [INSTANT] * 3)

    def test_an_icon_stored_before_favicon_schema_6_keeps_unix_seconds_beside_newer_ones(self) -> None:
        """UpgradeToVersion6 of thumbnail_database.cc copies ``favicons.last_updated`` (``ToTimeT``) unchanged."""
        connection = sqlite3.connect(":memory:")
        connection.row_factory = sqlite3.Row
        connection.execute("CREATE TABLE favicon_bitmaps (icon_id INTEGER, last_updated INTEGER, width INTEGER, height INTEGER)")
        connection.executemany("INSERT INTO favicon_bitmaps VALUES (?, ?, 16, 16)", [(1, UNIX_S), (2, WEBKIT_US), (3, 0)])
        latest, _counts = chromium_history.favicon_bitmaps(connection)
        self.assertEqual({icon: bitmap["last_updated"] for icon, bitmap in latest.items()}, {1: INSTANT, 2: INSTANT, 3: None})


if __name__ == "__main__":
    unittest.main()
