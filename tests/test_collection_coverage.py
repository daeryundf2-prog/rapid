"""What a collector leaves out is a row and a line in the run summary, never silence.

Large Takeout mailboxes, Korean code pages, damaged members, reached limits and unreadable user folders.
"""

from __future__ import annotations

import errno
import json
import os
import tempfile
import tracemalloc
import unittest
import zipfile
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts import email as email_artifacts
from rapidtriage.artifacts._mbox import MboxReader
from rapidtriage.artifacts.cloud import CloudExportProvider
from rapidtriage.artifacts.cloud import collection as cloud_collection
from rapidtriage.artifacts.email import EmailArtifactsProvider
from rapidtriage.artifacts.email import sources as email_sources
from rapidtriage.artifacts.linux import LinuxSystemArtifactsProvider
from rapidtriage.artifacts.macos import MacOsSystemArtifactsProvider
from rapidtriage.artifacts.windows.browser import WindowsBrowserArtifactsProvider
from rapidtriage.artifacts.windows.execution import srum_database, srum_schema_rows
from rapidtriage.artifacts.windows.execution.provider import WindowsExecutionProvider
from rapidtriage.artifacts.windows.media_players import WindowsMediaPlayersProvider
from rapidtriage.artifacts.windows.messenger import WindowsMessengerProvider
from rapidtriage.artifacts.windows.os_account import WindowsOsAccountProvider
from rapidtriage.artifacts.windows.prefetch import WindowsPrefetchProvider
from rapidtriage.artifacts.windows.recent_files import WindowsRecentFilesProvider
from rapidtriage.artifacts.windows.remote_access import WindowsRemoteAccessProvider
from rapidtriage.core.artifacts import run_artifact_collection
from rapidtriage.core.run import run_triage_mode
from tests.test_parser_quality_prefetch_lnk import build_scca
from tests.windows_artifact_fixtures import (
    _minimal_ese_database_with_catalog,
    build_minimal_lnk,
)

TAKEOUT_NAME = "takeout-20240101T000000Z-001.zip"
MBOX_MEMBER = "Takeout/Mail/All mail Including Spam and Trash.mbox"


def mail(index: int, body: str = "body") -> bytes:
    return (
        f"From {index}@xxx Mon Jan 01 00:00:00 2024\nSubject: message {index}\nFrom: a{index}@example.test\n"
        f"To: b@example.test\nDate: Mon, 01 Jan 2024 00:00:00 +0900\nMessage-ID: <{index}@example.test>\n\n{body}\n"
    ).encode()


def errors_of(records: list) -> list[dict[str, object]]:
    return [record.details for record in records if record.artifact_type == "collection-error"]


class EvidenceCase(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "evidence"
        self.root.mkdir()

    def write(self, name: str, data: bytes) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def takeout(self, members: dict[str, bytes], name: str = TAKEOUT_NAME) -> Path:
        path = self.root / name
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
            for member, data in members.items():
                archive.writestr(member, data)
        return path


class TakeoutMailTests(EvidenceCase):
    def test_every_message_of_a_large_zipped_mbox_becomes_a_row(self) -> None:
        count = 1500
        data = b"".join(mail(index, f"{index:06d} " * 900) for index in range(count))
        self.assertGreater(len(data), 8 * 1024 * 1024)
        self.takeout({MBOX_MEMBER: data})
        mails = []
        problems = []
        for record in CloudExportProvider().collect(self.root):
            if record.artifact_type == "cloud-mail":
                mails.append((record.details["subject"], record.details["source_index"]))
            elif record.artifact_type == "collection-error":
                problems.append(record.details)
        self.assertEqual([subject for subject, _index in mails], [f"message {index}" for index in range(count)])
        self.assertEqual(len({index for _subject, index in mails}), count)
        self.assertEqual(problems, [])

    def test_peak_memory_does_not_follow_the_mailbox_size(self) -> None:
        body = "\n".join(["QUJD" * 19] * 1300)
        peaks = {}
        for count in (10, 130):
            self.takeout({MBOX_MEMBER: b"".join(mail(index, body) for index in range(count))})
            tracemalloc.start()
            try:
                read = sum(record.artifact_type == "cloud-mail" for record in CloudExportProvider().collect(self.root))
                peaks[count] = tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
            self.assertEqual(read, count)
        self.assertLess(peaks[130] - peaks[10], 3 * 1024 * 1024)

    def test_messages_past_the_limit_are_counted_and_disclosed(self) -> None:
        self.takeout({MBOX_MEMBER: b"".join(mail(index) for index in range(7))})
        with mock.patch.object(cloud_collection, "CLOUD_ROW_LIMIT", 5):
            records = list(CloudExportProvider().collect(self.root))
        self.assertEqual(sum(record.artifact_type == "cloud-mail" for record in records), 5)
        (cut,) = errors_of(records)
        self.assertEqual((cut["truncated"], cut["rows_read"], cut["rows_total"], cut["truncated_rows"]), (True, 5, 7, 2))
        self.assertNotIn("parser_error", cut)
        self.assertEqual(cut["archive_entry_name"], MBOX_MEMBER)

    def test_damaged_member_keeps_the_messages_before_the_damage(self) -> None:
        data = b"".join(mail(index, os.urandom(2000).hex()) for index in range(400))
        path = self.takeout({MBOX_MEMBER: data})
        blob = bytearray(path.read_bytes())
        middle = len(blob) // 2
        blob[middle : middle + 64] = b"\xff" * 64
        path.write_bytes(bytes(blob))
        records = list(CloudExportProvider().collect(self.root))
        read = sum(record.artifact_type == "cloud-mail" for record in records)
        self.assertGreater(read, 100)
        (error,) = errors_of(records)
        self.assertTrue(error["parser_error"])
        self.assertEqual(error["rows_read"], read)
        self.assertIn(MBOX_MEMBER, error["reason_ko"])

    def test_one_unparsable_message_does_not_end_the_mailbox(self) -> None:
        self.takeout({MBOX_MEMBER: b"".join(mail(index) for index in range(3))})
        real = cloud_collection.mbox_message_row

        def fail_second(raw: bytes) -> dict[str, object]:
            if b"Subject: message 1\n" in raw:
                raise IndexError("synthetic header")
            return real(raw)

        with mock.patch.object(cloud_collection, "mbox_message_row", fail_second):
            records = list(CloudExportProvider().collect(self.root))
        self.assertEqual(
            [record.details["subject"] for record in records if record.artifact_type == "cloud-mail"],
            ["message 0", "message 2"],
        )
        (error,) = errors_of(records)
        self.assertEqual(error["archive_message_index"], 1)

    def test_loose_mbox_limit_is_disclosed(self) -> None:
        self.write("mail/inbox.mbox", b"".join(mail(index) for index in range(6)))
        with mock.patch.object(email_sources, "MAX_MBOX_MESSAGES", 4):
            records = list(EmailArtifactsProvider().collect(self.root))
        kinds = Counter(record.artifact_type for record in records)
        self.assertEqual(kinds, {"email-message": 4, "email-mailbox": 1, "collection-error": 1})
        (cut,) = errors_of(records)
        self.assertEqual((cut["rows_read"], cut["rows_total"]), (4, 6))
        mailbox = next(record.details for record in records if record.artifact_type == "email-mailbox")
        self.assertEqual((mailbox["message_count"], mailbox["message_total"]), (4, 6))

    def test_loose_mbox_reads_past_the_old_200_message_limit(self) -> None:
        path = self.write("inbox.mbox", b"".join(mail(index) for index in range(230)))
        rows = [row for row in email_artifacts.collect_mbox(path) if row.artifact_type == "email-message"]
        self.assertEqual(rows[-1].details["subject"], "message 229")

    def test_oversize_message_is_cut_not_dropped(self) -> None:
        path = self.write("inbox.mbox", mail(0, "x" * 5000) + mail(1))
        with mock.patch("rapidtriage.artifacts._mbox.MBOX_MESSAGE_MAX_BYTES", 1000):
            rows = [row.details for row in email_artifacts.collect_mbox(path) if row.artifact_type == "email-message"]
        self.assertTrue(rows[0]["message_bytes_truncated"])
        self.assertGreater(rows[0]["message_size"], 5000)
        self.assertEqual(rows[1]["subject"], "message 1")
        self.assertNotIn("message_bytes_truncated", rows[1])

    def test_split_matches_the_mbox_delimiter_rule(self) -> None:
        import io
        import re

        long_line = b"y" * 70_000
        data = (
            b"preamble\n\nFrom a\nS: 1\n\nFrom \nnot a delimiter\n From b\nmid From c\n"
            + long_line + b"From d\nFrom e@x.test Thu Jan  4 00:00:00 2024\r\nS: 2\r\n\r\nbody\r\n"
            b"From f Fri Jan  5 10:00:00 2024\n\n\nFrom g\nS: 3\n\nno newline at end"
        )
        expected = []
        for chunk in re.split(rb"\n(?=From [^\n]+\n)", data):
            chunk = chunk.split(b"\n", 1)[1] if chunk.startswith(b"From ") else chunk
            if chunk.strip():
                expected.append(chunk)
        reader = MboxReader(io.BytesIO(data), message_limit=100)
        messages = list(reader)
        self.assertEqual([message.raw for message in messages], expected)
        for message in messages:
            self.assertEqual(data[message.offset : message.offset + message.size], message.raw)
        self.assertEqual((reader.read, reader.total), (len(expected), len(expected)))


class ExportEncodingTests(EvidenceCase):
    CSV = "CreationDate,UserIds,Operations,AuditData\n2024-01-02T03:04:05Z,홍길동@example.test,파일삭제,{}\n"
    ACTIVITY = ({"header": "검색", "title": "서울 날씨 검색", "time": "2024-01-02T03:04:05Z", "products": ["검색"]},)

    def rows(self) -> list:
        return [record for record in CloudExportProvider().collect(self.root) if record.artifact_type != "cloud-export-archive"]

    def test_korean_csv_in_each_encoding(self) -> None:
        for encoding, recorded in (("cp949", "cp949"), ("utf-16", "utf-16"), ("utf-8-sig", "utf-8-sig")):
            with self.subTest(encoding=encoding):
                self.write("audit.csv", self.CSV.encode(encoding))
                (row,) = self.rows()
                self.assertEqual(row.artifact_type, "cloud-audit")
                self.assertEqual(row.details["source_encoding"], recorded)
                self.assertIn("홍길동", json.dumps(row.details["raw"], ensure_ascii=False))

    def test_korean_json_loose_and_zipped(self) -> None:
        text = json.dumps(self.ACTIVITY, ensure_ascii=False)
        self.write("Takeout/archive_browser.html", b"<html></html>")
        self.write("Takeout/My Activity/Search/MyActivity.json", text.encode("cp949"))
        self.takeout({"Takeout/My Activity/Search/MyActivity.json": text.encode("cp949")})
        rows = self.rows()
        self.assertEqual([row.artifact_type for row in rows], ["cloud-activity", "cloud-activity"])
        for row in rows:
            self.assertEqual(row.details["title"], "서울 날씨 검색")
            self.assertEqual(row.details["source_encoding"], "cp949")

    def test_undecodable_and_invalid_files_are_reported(self) -> None:
        self.takeout(
            {
                "Takeout/My Activity/Search/MyActivity.json": b'[{"title": "cut',
                "Takeout/audit.csv": self.CSV.encode("cp949") + b"2024-01-03T00:00:00Z,\xff\xff,x,{}\n",
            }
        )
        rows = self.rows()
        audits = [row for row in rows if row.artifact_type == "cloud-audit"]
        self.assertEqual(len(audits), 2)
        self.assertEqual(audits[0].details["source_encoding"], "utf-8-replace")
        errors = errors_of(rows)
        self.assertEqual(
            {error["archive_entry_name"] for error in errors},
            {"Takeout/My Activity/Search/MyActivity.json", "Takeout/audit.csv"},
        )
        self.assertTrue(all(error["parser_error"] for error in errors))

    def test_csv_rows_past_the_limit_are_counted(self) -> None:
        lines = "".join(f"2024-01-02T03:04:{index:02d}Z,u{index}@example.test,FileDeleted,{{}}\n" for index in range(8))
        self.write("audit.csv", (self.CSV.splitlines()[0] + "\n" + lines).encode())
        with mock.patch.object(cloud_collection, "CLOUD_ROW_LIMIT", 3):
            rows = self.rows()
        (cut,) = errors_of(rows)
        self.assertEqual((cut["rows_read"], cut["rows_total"], len(rows)), (3, 8, 4))

    def test_json_rows_past_the_archive_limit_are_counted(self) -> None:
        self.takeout({"Takeout/My Activity/Search/MyActivity.json": json.dumps(self.ACTIVITY * 9).encode()})
        with mock.patch.object(cloud_collection, "CLOUD_ROW_LIMIT", 4):
            (cut,) = errors_of(self.rows())
        self.assertEqual((cut["rows_read"], cut["rows_total"]), (4, 9))


class ArchiveMemberTests(EvidenceCase):
    def test_zip_bomb_and_oversize_json_are_refused_with_a_reason(self) -> None:
        self.takeout({MBOX_MEMBER: b"\n" * 300_000, "Takeout/x.json": b"[" + b'"0123456789abcdef",' * 400 + b"0]"})
        with (
            mock.patch.object(cloud_collection, "CLOUD_ARCHIVE_RATIO_FREE_BYTES", 100_000),
            mock.patch.object(cloud_collection, "CLOUD_ARCHIVE_JSON_MAX_BYTES", 1000),
        ):
            errors = errors_of(list(CloudExportProvider().collect(self.root)))
        reasons = {error["archive_entry_name"]: error["reason_ko"] for error in errors}
        self.assertIn("압축 폭탄", reasons[MBOX_MEMBER])
        self.assertIn("상한", reasons["Takeout/x.json"])
        self.assertTrue(all(error["truncated"] for error in errors))

    def test_expanded_total_is_bounded(self) -> None:
        self.takeout({f"Takeout/{index}.mbox": b"".join(mail(n) for n in range(20)) for index in range(3)})
        with mock.patch.object(cloud_collection, "CLOUD_ARCHIVE_TOTAL_FREE_BYTES", 6000), mock.patch.object(
            cloud_collection, "CLOUD_ARCHIVE_MAX_RATIO", 0.001
        ):
            errors = errors_of(list(CloudExportProvider().collect(self.root)))
        self.assertGreaterEqual(len(errors), 2)

    def test_encrypted_and_unparsed_members_are_named(self) -> None:
        path = self.takeout({"Takeout/a.mbox": mail(0), "Takeout/mail.pst": b"!BDN", "Takeout/odd.json": b'{"zz": 1}'})
        real = zipfile.ZipFile.infolist

        def encrypted(archive: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
            entries = real(archive)
            for info in entries:
                if info.filename.endswith(".mbox"):
                    info.flag_bits |= 1
            return entries

        provider = CloudExportProvider()
        with mock.patch.object(zipfile.ZipFile, "infolist", encrypted):
            (error,) = errors_of(list(provider.collect(self.root)))
        self.assertEqual(error["encrypted_entry_count"], 1)
        notes = " ".join(provider.collection_notes)
        self.assertIn(f"{path.name}/Takeout/odd.json", notes)
        self.assertIn(".pst 1개", notes)

    def test_unopenable_takeout_archive_is_reported_but_other_zips_stay_silent(self) -> None:
        self.write(TAKEOUT_NAME, b"PK\x03\x04 cut download")
        self.write("random.zip", b"not a zip")
        (error,) = errors_of(list(CloudExportProvider().collect(self.root)))
        self.assertTrue(str(error["source_path"]).endswith(TAKEOUT_NAME))
        self.assertTrue(error["parser_error"])


class CalendarAndContainerTests(EvidenceCase):
    EVENT = "BEGIN:VEVENT\r\nUID:{0}\r\nDTSTART:20240102T100000Z\r\nSUMMARY:회의 {0}\r\nEND:VEVENT\r\n"

    def collect(self) -> list:
        return list(EmailArtifactsProvider().collect(self.root))

    def test_corrupt_calendar_is_a_row(self) -> None:
        self.write("broken.ics", b"\x00\xff" * 512)
        (error,) = self.collect()
        self.assertEqual(error.artifact_type, "collection-error")
        self.assertTrue(error.details["parser_error"])
        self.assertIn("iCalendar", error.details["reason_ko"])

    def test_cut_calendar_keeps_its_whole_events(self) -> None:
        text = "BEGIN:VCALENDAR\r\n" + self.EVENT.format(1) + "BEGIN:VEVENT\r\nUID:2\r\nSUMMARY:잘린"
        self.write("cut.ics", text.encode("cp949"))
        event, error = self.collect()
        self.assertEqual((event.details["title"], event.details["source_encoding"]), ("회의 1", "cp949"))
        self.assertEqual((error.details["rows_read"], error.details["malformed_count"]), (1, 1))

    def test_empty_calendar_is_not_an_error(self) -> None:
        self.write("empty.ics", b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nEND:VCALENDAR\r\n")
        self.assertEqual(self.collect(), [])

    def test_calendar_event_limit_is_disclosed(self) -> None:
        text = "BEGIN:VCALENDAR\r\n" + "".join(self.EVENT.format(n) for n in range(5)) + "END:VCALENDAR\r\n"
        self.write("many.ics", text.encode())
        from rapidtriage.artifacts.email_pst import containers

        real = containers.parse_ics_events
        with mock.patch.object(containers, "ICS_EVENT_LIMIT", 3), mock.patch.object(
            containers, "parse_ics_events", lambda value: real(value, limit=3)
        ):
            (cut,) = errors_of(self.collect())
        self.assertEqual((cut["rows_read"], cut["rows_total"]), (3, 5))

    def test_outlook_failure_is_a_row_and_the_walk_goes_on(self) -> None:
        self.write("a.pst", b"!BDN" + b"\0" * 600)
        self.write("b.eml", b"Subject: after\n\nbody\n")
        with mock.patch.object(email_sources, "collect_outlook_container", side_effect=ValueError("synthetic")):
            records = self.collect()
        (error,) = errors_of(records)
        self.assertIn("a.pst", error["reason_ko"])
        self.assertIn("after", [record.details.get("subject") for record in records])

    def test_undecoded_outlook_container_is_in_the_notes(self) -> None:
        self.write("a.pst", b"!BDN" + b"\0" * 600)
        provider = EmailArtifactsProvider()
        list(provider.collect(self.root))
        self.assertIn("a.pst", provider.collection_notes[0])


SRUM_TABLE = "{973F5D5C-1D90-4944-BE8E-24B94231A174}"


def srum_entries(count: int):
    for index in range(count):
        yield {
            "table_name": SRUM_TABLE, "table_root_page": 5, "page_num": 6, "tag_num": 1,
            "record_file_offset": 4096 + index, "deleted": False, "markers": [], "unreadable_values": {},
            "row": {"AutoIncId": index, "TimeStamp": "2024-01-02T03:00:00Z", "AppId": index % 40, "BytesSent": 10},
        }


class SrumLimitTests(EvidenceCase):
    def collect(self, rows: int, limit: int) -> list:
        self.write("Windows/System32/sru/SRUDB.dat", _minimal_ese_database_with_catalog())
        real = srum_database.analyze_srudb_native

        def analyze(path: Path, **options: object) -> dict[str, object]:
            result = real(path, **options)
            catalog = result["native_ese_catalog"]
            catalog["tables"] = [
                {"name": SRUM_TABLE, "row_count": rows},
                {"name": "MSysObjects", "row_count": 900},
            ]
            return result

        with (
            mock.patch.object(srum_database, "analyze_srudb_native", analyze),
            mock.patch.object(srum_schema_rows, "iter_srudb_schema_rows", lambda _path, row_limits: srum_entries(min(rows, row_limits[SRUM_TABLE]))),
            mock.patch.object(srum_schema_rows, "MAX_NATIVE_SRUM_SCHEMA_ROWS", limit),
        ):
            return list(WindowsExecutionProvider().collect(self.root))

    def test_rows_past_the_limit_are_flagged_with_the_total(self) -> None:
        records = self.collect(50, 20)
        self.assertEqual(sum(record.artifact_type == "srum-schema-row" for record in records), 20)
        (cut,) = errors_of(records)
        self.assertEqual((cut["truncated"], cut["rows_read"], cut["rows_total"]), (True, 20, 50))
        self.assertIn("50행 중 20행", cut["reason_ko"])

    def test_a_whole_database_has_no_flag_and_is_streamed(self) -> None:
        records = self.collect(50, 50)
        self.assertEqual(errors_of(records), [])
        self.assertEqual(records[-1].artifact_type, "windows-execution-summary")

    def test_default_limit_covers_a_measured_database(self) -> None:
        self.assertGreater(srum_schema_rows.MAX_NATIVE_SRUM_SCHEMA_ROWS, 365_840)

    def test_database_past_the_size_limit_is_disclosed(self) -> None:
        path = self.write("SRUDB.dat", b"")
        (cut,) = srum_schema_rows.build_srum_schema_row_records(
            path, {"native_ese_catalog": {"decode_status": "size-bound-skipped", "file_size": 1}}
        )
        self.assertTrue(cut.details["truncated"])


@contextmanager
def denied_folder(folder: Path):
    """``folder`` refuses to be listed and hides everything below it, as another user's profile does on Windows."""
    folder = folder.resolve()

    def check(path: object) -> None:
        candidate = Path(os.fspath(path)) if not isinstance(path, int) else None
        if candidate is not None and (candidate == folder or folder in candidate.parents):
            raise PermissionError(errno.EACCES, "Access is denied", str(path))

    def guarded(real, *, below_only: bool = False):
        def call(path=".", *args, **kwargs):
            if not (below_only and Path(os.fspath(path)) == folder):
                check(path)
            return real(path, *args, **kwargs)

        return call

    real_stat = Path.stat

    def stat(self: Path, **options: object):
        if self != folder:
            check(self)
        return real_stat(self, **options)

    real_iterdir = Path.iterdir

    def iterdir(self: Path):
        check(self)
        return real_iterdir(self)

    with (
        mock.patch("os.scandir", guarded(os.scandir)),
        mock.patch("os.listdir", guarded(os.listdir)),
        mock.patch.object(Path, "stat", stat),
        mock.patch.object(Path, "iterdir", iterdir),
    ):
        yield


class DeniedUserFolderTests(EvidenceCase):
    """The first user's folder cannot be opened; the second user's rows and one row for the first must appear."""

    def second_user_rows(self, provider, denied: Path) -> list:
        with denied_folder(denied):
            records = list(provider.collect(self.root))
        errors = [error for error in errors_of(records) if Path(str(error["source_path"])) == denied]
        self.assertEqual(len(errors), 1, errors_of(records))
        self.assertTrue(errors[0]["parser_error"])
        self.assertIn("권한", errors[0]["reason_ko"])
        self.assertEqual(len(errors_of(records)), 1, errors_of(records))
        return [record for record in records if record.artifact_type != "collection-error"]

    def test_windows_collectors_go_on_with_the_next_user(self) -> None:
        from datetime import datetime, timezone

        shortcut = build_minimal_lnk("C:\\samples\\a.txt", datetime(2020, 1, 1, tzinfo=timezone.utc))
        for user in ("alpha", "bravo"):
            home = f"Users/{user}"
            self.write(f"{home}/Desktop/a.lnk", shortcut)
            self.write(f"{home}/AppData/Roaming/Microsoft/Windows/Recent/r.lnk", shortcut)
            self.write(f"{home}/Documents/s.rdp", b"full address:s:host.example\n")
            self.write(f"{home}/AppData/Local/Google/Chrome/User Data/Default/Preferences", b"{}")
            self.write(f"{home}/AppData/Roaming/vlc/vlcrc", b"snapshot-path=C:\\x\n")
            self.write(f"{home}/AppData/Roaming/Zoom/data/zoom.txt", b"x")
            self.write(
                f"{home}/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt", b"whoami\n"
            )
        denied = self.root / "Users" / "alpha"
        for provider in (
            WindowsBrowserArtifactsProvider(),
            WindowsRecentFilesProvider(),
            WindowsOsAccountProvider(),
            WindowsRemoteAccessProvider(),
            WindowsMediaPlayersProvider(),
            WindowsMessengerProvider(),
            WindowsExecutionProvider(),
        ):
            with self.subTest(provider=provider.name):
                rows = self.second_user_rows(provider, denied)
                self.assertTrue(rows)
                users = {str(row.details.get("user") or row.details.get("user_name") or "") for row in rows}
                self.assertIn("bravo", users)
                # WHY: the account inventory artifact still names a profile folder it can see but not open.
                self.assertEqual("alpha" in users, provider.name == "windows-os-account")

    def test_linux_and_macos_homes(self) -> None:
        self.write("etc/passwd", b"")
        for user in ("alpha", "bravo"):
            self.write(f"home/{user}/.bash_history", b"id\n")
        rows = self.second_user_rows(LinuxSystemArtifactsProvider(), self.root / "home" / "alpha")
        self.assertEqual([row.details["user"] for row in rows if row.artifact_type == "linux-shell-history"], ["bravo"])
        for user in ("alpha", "bravo"):
            self.write(f"Users/{user}/Library/x", b"")
        rows = self.second_user_rows(MacOsSystemArtifactsProvider(), self.root / "Users" / "alpha")
        self.assertEqual(
            [row.details["user_name"] for row in rows if row.artifact_type == "macos-user-profile"], ["alpha", "bravo"]
        )

    def test_one_denied_prefetch_file_does_not_hide_the_others(self) -> None:
        for name in ("A.EXE-00000001.pf", "B.EXE-00000002.pf"):
            self.write(f"Windows/Prefetch/{name}", build_scca(executable="B.EXE", paths=["C:\\x"], run_times=[]))
        denied = self.root / "Windows" / "Prefetch" / "A.EXE-00000001.pf"
        real = Path.stat

        def stat(path: Path, **options: object):
            if path == denied:
                raise PermissionError(errno.EACCES, "Access is denied", str(path))
            return real(path, **options)

        with mock.patch.object(Path, "stat", stat):
            records = list(WindowsPrefetchProvider().collect(self.root))
        self.assertEqual([Path(str(error["source_path"])).name for error in errors_of(records)], [denied.name])
        self.assertIn("prefetch-file", {record.artifact_type for record in records})

    def test_denied_folder_is_partial_with_the_reason_in_the_summary(self) -> None:
        for user in ("alpha", "bravo"):
            self.write(f"Users/{user}/Documents/s.rdp", b"full address:s:host.example\n")
        records_path = self.root.parent / "out" / "rows.jsonl"
        for options in ({"use_cache": False}, {"use_cache": False, "records_path": records_path}):
            with self.subTest(options=sorted(options)), denied_folder(self.root / "Users" / "alpha"):
                summary = run_artifact_collection(self.root, kind="windows-remote-access", **options)["summary"]
            self.assertEqual(summary["collection_status"], "unreadable-partial")
            self.assertEqual(summary["parser_error_reasons"], {"permission": 1})
            self.assertIn("관리자 권한", summary["collection_notes"][0])


class RunSummaryTests(EvidenceCase):
    def test_reached_limit_is_in_the_run_summary_and_report(self) -> None:
        self.takeout({MBOX_MEMBER: b"".join(mail(index) for index in range(7))})
        output = self.root.parent / "run"
        with mock.patch.object(cloud_collection, "CLOUD_ROW_LIMIT", 5):
            summary = run_triage_mode(self.root, mode="hacking", output_dir=output, case_db=False)
        step = next(step for step in summary["steps"] if step["name"] == "artifacts-cloud-export")
        self.assertEqual(step["warning_level"], "warning")
        self.assertTrue(step["truncated"])
        self.assertIn("메일 7통 중 상한인 5통", " ".join(step["warning_messages"]))
        report = Path(summary["outputs"]["report"]).read_text(encoding="utf-8")
        self.assertIn("메일 7통 중 상한인 5통", report)


if __name__ == "__main__":
    unittest.main()
