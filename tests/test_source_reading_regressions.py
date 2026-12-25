"""Regressions: Windows tool names, ANSI/UTF-8 .reg exports, KakaoTalk paths below the evidence root,
Firefox downloads in the profile summary, legacy Chromium download end times and mbox read limits."""

from __future__ import annotations

import sqlite3
import subprocess
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.email_clients import iter_mbox_messages
from rapidtriage.artifacts.email_external import build_email_external_command
from rapidtriage.artifacts.email_pst import collect_outlook_container
from rapidtriage.artifacts.kakaotalk_macos import (
    iter_kakaotalk_macos_candidate_roots,
    iter_kakaotalk_macos_databases,
)
from rapidtriage.artifacts.kakaotalk_messages import find_picture_paths
from rapidtriage.artifacts.kakaotalk_windows import (
    extract_deviceinfo_values,
    find_kakaotalk_app_databases,
    read_registry_export_lines,
)
from rapidtriage.artifacts.macos import collect_macos_browsers
from rapidtriage.artifacts.windows.browser import (
    WindowsBrowserArtifactsProvider,
    firefox,
)
from rapidtriage.artifacts.windows.browser.chromium_history import (
    extract_chromium_downloads,
)
from rapidtriage.core.timeline.artifact_events import extract_artifact_events
from rapidtriage.core.timeline.field_map import TIMELINE_AGGREGATE_TYPES
from tests.email_pst_fixtures import (
    PST_HEADER,
    fake_pffexport_runner,
    fake_tool_resolver,
)
from tests.kakaotalk_message_fixtures import DEVICEINFO
from tests.test_firefox_profile_rows import DOWNLOAD_ADDED, write_firefox_profile

TOOLS_ON = {"RAPIDTRIAGE_EMAIL_EXTERNAL_TOOLS": "1"}
WINDOWS_PFFEXPORT = r"C:\Program Files\libpff\pffexport.EXE"


def touch(path: Path, data: bytes = b"") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


class WindowsToolNameTests(unittest.TestCase):
    def test_windows_executable_names_get_their_own_arguments(self) -> None:
        source, export = Path("/case/alice.pst"), Path("/out/export")
        pffexport = build_email_external_command(WINDOWS_PFFEXPORT, source, export, "pst")
        readpst = build_email_external_command(r"C:\Tools\READPST.exe", source, export, "pst")
        self.assertEqual(pffexport[1:], ["-f", "all", "-t", str(export / "alice"), str(source)])
        self.assertEqual(readpst[1:], ["-r", "-o", str(export), str(source)])

    def test_resolved_windows_pffexport_is_normalised(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pst = touch(Path(tmp) / "alice.pst", PST_HEADER)
            rows = list(
                collect_outlook_container(
                    pst,
                    tool_resolver=lambda name: WINDOWS_PFFEXPORT if name == "pffexport" else None,
                    command_runner=fake_pffexport_runner,
                    environ=TOOLS_ON,
                )
            )
        inventory = next(row.details for row in rows if row.artifact_type == "email-container-inventory")
        self.assertEqual((inventory["status"], inventory["message_count"]), ("normalized", 4))

    def test_tool_that_exports_nothing_is_not_normalized(self) -> None:
        def silent(command: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(command, 0, "", "")

        with tempfile.TemporaryDirectory() as tmp:
            pst = touch(Path(tmp) / "alice.pst", PST_HEADER)
            rows = list(collect_outlook_container(pst, tool_resolver=fake_tool_resolver, command_runner=silent, environ=TOOLS_ON))
        statuses = [row.details["status"] for row in rows]
        self.assertNotIn("normalized", statuses)
        self.assertIn("내보낸 파일이 없음", rows[-1].details["reason"])


class RegistryExportTests(unittest.TestCase):
    def test_even_length_utf8_regedit4_export_is_not_read_as_utf16(self) -> None:
        lines = ["REGEDIT4", "", r"[HKEY_CURRENT_USER\Software\Kakao\KakaoTalk\DeviceInfo]"]
        lines += [f'"{name}"="{value}"' for name, value in DEVICEINFO.items()]
        data = ("\r\n".join(lines) + "\r\n").encode("utf-8")
        if len(data) % 2:
            data += b" "
        with tempfile.TemporaryDirectory() as tmp:
            read = read_registry_export_lines(touch(Path(tmp) / "kakao.reg", data))
        self.assertEqual(read[0], "REGEDIT4")
        self.assertEqual(extract_deviceinfo_values(read), DEVICEINFO)


class KakaoTalkCaseFolderTests(unittest.TestCase):
    """A case folder named after KakaoTalk, as the evidence root or above it, says nothing about the files in it."""

    ROOTS = (
        "kakaotalk_2024",
        "kakaotalk_2024/image",
        "KakaoTalk-case",
        "kakao_cases/image",
        "cases/Kakao/image",
        "Evidence/KakaoTalk/PC1",
        "cases/Kakao",
        "cases/KakaoTalk",
    )
    STORE = "Users/alice/Library/Containers/com.kakao.KakaoTalkMac/Data/Library/Application Support/com.kakao.KakaoTalkMac"

    def test_windows_app_databases(self) -> None:
        for relative in self.ROOTS:
            with self.subTest(root=relative), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / relative
                for name in (
                    "Users/alice/NTUSER.DAT",
                    "Windows/System32/sru/SRUDB.dat",
                    "ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.edb",
                    "Users/alice/AppData/Local/Microsoft/Windows/Explorer/thumbcache_256.db",
                    "Users/alice/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat",
                    "Users/alice/Documents/budget.db",
                ):
                    touch(root / name)
                kakao = touch(root / "Users/alice/AppData/Local/Kakao/KakaoTalk/users/abc/chat_data/chatLogs_42.edb")
                self.assertEqual(list(find_kakaotalk_app_databases(root)), [kakao])

    def test_shared_pictures(self) -> None:
        for relative in self.ROOTS:
            with self.subTest(root=relative), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / relative
                touch(root / "Users/alice/AppData/Local/Temp/photo.png")
                thumb = touch(root / "Users/alice/AppData/Local/Kakao/KakaoTalk/users/abc/cache/thumb/i_3f9a1c7e5b2d4086.jpg")
                self.assertEqual(list(find_picture_paths(root)), [(thumb, "app-cache")])

    def test_macos_databases(self) -> None:
        for relative in self.ROOTS:
            with self.subTest(root=relative), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / relative
                touch(root / "Users/alice/Library/Application Support/Notes/notes.db")
                touch(root / "Users/alice/Library/Application Support/Notes" / ("a" * 40))
                talk = touch(root / self.STORE / "abc" / "talk.db")
                candidates = list(iter_kakaotalk_macos_candidate_roots(root))
                self.assertEqual(list(iter_kakaotalk_macos_databases(candidates, root)), [talk])


class KakaoTalkRootInsideAppTests(unittest.TestCase):
    """An evidence root picked inside the KakaoTalk or AppData folders still reads as KakaoTalk data."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name)

    def test_windows_database_below_a_kakaotalk_root(self) -> None:
        for relative in ("a/Users/alice/AppData/Local/Kakao/KakaoTalk/users/abc", "b/Users/alice/AppData/Local/Kakao", "c/u2/AppData/Roaming/Kakao"):
            with self.subTest(root=relative):
                root = self.base / relative
                database = touch(root / "misc_v9.dat")
                self.assertEqual(list(find_kakaotalk_app_databases(root)), [database])

    def test_pictures_of_a_kakaotalk_or_received_files_root(self) -> None:
        thumb = touch(self.base / "Users/alice/AppData/Local/Kakao/KakaoTalk/users/abc/cache/thumb/i_3f9a1c7e5b2d4086.jpg")
        for relative in ("Users/alice/AppData", "Users/alice/AppData/Local/Kakao", "Users/alice/AppData/Local/Kakao/KakaoTalk"):
            with self.subTest(root=relative):
                self.assertEqual(list(find_picture_paths(self.base / relative)), [(thumb, "app-cache")])
        received = touch(self.base / "카카오톡 받은 파일" / "photo.jpg")
        self.assertEqual(list(find_picture_paths(received.parent)), [(received, "received-folder")])

    def test_macos_root_inside_the_container(self) -> None:
        data = self.base / "Users/alice/Library/Containers/com.kakao.KakaoTalkMac/Data"
        user = data / "Library/Application Support/com.kakao.KakaoTalkMac/abc"
        talk = touch(user / "talk.db")
        for root in (data, user):
            with self.subTest(root=root.name):
                candidates = list(iter_kakaotalk_macos_candidate_roots(root))
                self.assertEqual(list(iter_kakaotalk_macos_databases(candidates, root)), [talk])


class FirefoxDownloadSummaryTests(unittest.TestCase):
    def test_macos_firefox_summary_carries_downloads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "alice"
            write_firefox_profile(home / "Library" / "Application Support" / "Firefox" / "Profiles" / "abc.default-release")
            records = list(collect_macos_browsers(home))
        summary = next(
            r.details for r in records if r.artifact_type == "macos-browser-history-downloads" and r.details["browser"] == "firefox"
        )
        self.assertEqual(summary["download_count"], 1)
        download = summary["downloads"][0]
        self.assertEqual((download["target_path"], download["started_at"]), (r"C:\Users\t\Downloads\report.zip", DOWNLOAD_ADDED.isoformat()))
        self.assertEqual([row["timestamp"] for row in summary["unified_timeline"] if row["timeline_type"] == "download"], [DOWNLOAD_ADDED.isoformat()])

    def test_unreadable_downloads_keep_the_history(self) -> None:
        damaged = mock.patch.object(firefox, "firefox_download_summary_rows", side_effect=sqlite3.DatabaseError("database disk image is malformed"))
        with tempfile.TemporaryDirectory() as tmp, damaged:
            home = Path(tmp) / "alice"
            write_firefox_profile(home / "Library" / "Application Support" / "Firefox" / "Profiles" / "abc.default-release")
            records = list(collect_macos_browsers(home))
        firefox_rows = [r for r in records if r.details.get("browser") == "firefox"]
        summary = next(r.details for r in firefox_rows if r.artifact_type == "macos-browser-history-downloads")
        self.assertEqual((summary["history_count"], summary["download_count"]), (2, 0))
        self.assertEqual(len([r for r in firefox_rows if r.artifact_type == "browser-parse-error"]), 1)

    def test_windows_firefox_summary_counts_downloads_without_a_second_download_row(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_firefox_profile(root / "Users" / "kim" / "AppData" / "Roaming" / "Mozilla" / "Firefox" / "Profiles" / "abc.default-release")
            records = list(WindowsBrowserArtifactsProvider().collect(root))
        summary = next(r for r in records if r.details.get("browser") == "firefox" and "history_count" in r.details)
        self.assertEqual((summary.artifact_type, summary.details["download_count"]), ("browser-history-downloads", 1))
        self.assertEqual(len([r for r in records if r.artifact_type == "browser-download"]), 1)
        self.assertIn("browser-download", TIMELINE_AGGREGATE_TYPES[summary.artifact_type])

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


class LegacyChromiumDownloadTests(unittest.TestCase):
    def test_end_time_of_the_full_path_schema_is_unix_seconds(self) -> None:
        with closing(sqlite3.connect(":memory:")) as connection:
            connection.row_factory = sqlite3.Row
            connection.execute(
                "CREATE TABLE downloads (id INTEGER PRIMARY KEY, full_path LONGVARCHAR NOT NULL, url LONGVARCHAR NOT NULL, "
                "start_time INTEGER NOT NULL, received_bytes INTEGER NOT NULL, total_bytes INTEGER NOT NULL, "
                "state INTEGER NOT NULL, end_time INTEGER NOT NULL, opened INTEGER NOT NULL)"
            )
            connection.execute(
                "INSERT INTO downloads VALUES (1, 'C:\\a.zip', 'https://dl.example/a.zip', 1357095845, 10, 10, 1, 1357095905, 0)"
            )
            row = extract_chromium_downloads(connection)[0]
        self.assertEqual((row["started_at"], row["ended_at"]), ("2013-01-02T03:04:05+00:00", "2013-01-02T03:05:05+00:00"))


class MboxReadLimitTests(unittest.TestCase):
    FIRST = b"From a@x Mon Jan  1 00:00:00 2024\nSubject: one\n\nbody one\n\n"
    SECOND_HEAD = b"From b@x Mon Jan  1 00:00:00 2024\nSubject: two\n"

    def messages(self, read_limit: int) -> list[tuple[int, bytes, bool]]:
        with tempfile.TemporaryDirectory() as tmp:
            path = touch(Path(tmp) / "Inbox", self.FIRST + self.SECOND_HEAD + b"\nline 1\nline 2\n")
            return list(iter_mbox_messages(path, read_limit=read_limit))

    def test_message_cut_by_the_read_limit_is_truncated(self) -> None:
        messages = self.messages(len(self.FIRST) + len(self.SECOND_HEAD))
        self.assertEqual([truncated for _offset, _raw, truncated in messages], [False, True])

    def test_limit_on_a_message_boundary_truncates_nothing(self) -> None:
        self.assertEqual([truncated for _offset, _raw, truncated in self.messages(len(self.FIRST))], [False])


if __name__ == "__main__":
    unittest.main()
