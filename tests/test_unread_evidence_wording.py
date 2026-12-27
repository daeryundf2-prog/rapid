"""An intact file is never called damaged, a file that is damaged or refused is named, and each loss is told once."""

from __future__ import annotations

import contextlib
import gzip
import struct
import tempfile
import unittest
import zlib
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from rapidtriage.api.app import run_problems
from rapidtriage.artifacts import (
    WindowsMediaPlayersProvider,
    WindowsSystemArtifactsProvider,
)
from rapidtriage.artifacts._starts import begins_wrong
from rapidtriage.core import e01_native
from rapidtriage.core.artifacts import run_artifact_collection
from rapidtriage.core.case_report import build_case_report_markdown
from rapidtriage.core.collector_errors import without_exception
from rapidtriage.core.docs import extract_document_text, run_docs_search
from rapidtriage.core.e01.damage_warnings import container_damage_notes
from rapidtriage.core.e01_native import extraction as native_extraction
from rapidtriage.core.evidence_display import EvidenceDisplay
from rapidtriage.core.failures import partial_result_failure
from rapidtriage.core.report_disclosures import (
    collect_disclosures,
    unopened_folder_lines,
)
from rapidtriage.core.report_sections import lacking_evidence
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.run.plan import REASON_DAMAGED_IMAGE
from rapidtriage.core.run.profiles import RunModeError
from rapidtriage.core.run.summary.disclosures import unread_document_files
from tests.browser_cache_fixtures import sample_webcache
from tests.fat_volume_gen import FatBuilder
from tests.msg_builder import msg_file
from tests.pst_builder import mail as pst_mail
from tests.test_d12_registry import REG_DWORD, HiveWriter, Key, dword, small_hive
from tests.test_evidence_gaps_are_named import CHROME, LOG, PROFILE, SUPERUSER
from tests.test_linux_login_accounting import utmp
from tests.test_missing_evidence_in_reports import (
    SECTOR,
    RunCase,
    _DamagedMedia,
    status_of,
)
from tests.test_rapidtriage_docs import write_minimal_pdf
from tests.test_unread_evidence import unreadable
from tests.windows_artifact_fixtures import build_minimal_registry_hive

WEBCACHE = "Users/kim/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat"
AMCACHE = "Windows/appcompat/Programs/Amcache.hve"
JOURNAL = "var/log/journal/0123456789abcdef0123456789abcdef/system.journal"


def empty_compound_file() -> bytes:
    """The container of a jump list without an entry: a header, a sector table and a directory with its root alone."""
    header = bytearray(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1".ljust(512, b"\0"))
    struct.pack_into("<HHHHH", header, 24, 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<IIIIIIIII", header, 44, 1, 1, 0, 4096, 0xFFFFFFFE, 0, 0xFFFFFFFE, 0, 0)
    header[80:512] = b"\xff" * 432
    table = struct.pack("<II", 0xFFFFFFFD, 0xFFFFFFFE).ljust(512, b"\xff")
    name = "Root Entry\0".encode("utf-16-le")
    root = bytearray(name.ljust(128, b"\0"))
    struct.pack_into("<HBB", root, 64, len(name), 5, 1)
    struct.pack_into("<III", root, 68, *[0xFFFFFFFF] * 3)
    struct.pack_into("<II", root, 116, 0xFFFFFFFE, 0)
    unused = bytearray(128)
    struct.pack_into("<III", unused, 68, *[0xFFFFFFFF] * 3)
    return bytes(header) + table + bytes(root) + bytes(unused) * 3


def hive_in_use() -> tuple[bytes, bytes, bytes]:
    """A sound hive, the same one with its last change still missing, and the LOG1 that holds that change."""
    root = Key("ROOT")
    for number in range(300):
        root.path(f"Review{number}").value("Data", REG_DWORD, dword(number))
    whole = bytearray(HiveWriter().build(root))
    struct.pack_into("<II", whole, 4, 3, 2)
    checksum = 0
    for (word,) in struct.iter_unpack("<I", whole[:508]):
        checksum ^= word
    struct.pack_into("<I", whole, 508, checksum)
    at = (whole.index(b"Review41") - 4096) // 512 * 512
    page = bytes(whole[4096 + at : 4096 + at + 512])
    file = bytearray(whole)
    file[4096 + at : 4096 + at + 512] = bytes(512)
    size = int.from_bytes(whole[40:44], "little")
    entry = struct.pack("<4sIIIII16sII", b"HvLE", 1024, 0, 2, size, 1, bytes(16), at, 512) + page
    log = bytearray(whole[:512])
    log[28:32] = (6).to_bytes(4, "little")
    return bytes(whole), bytes(file), bytes(log) + entry.ljust(1024, b"\0")


def picture() -> bytes:
    """A sound PNG of a few kilobytes."""

    def chunk(kind: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))

    rows = b"".join(b"\0" + bytes((x * y * 7 + x * x) & 0xFF for x in range(120)) for y in range(60))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 120, 60, 8, 0, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


class Case(RunCase):
    def collect(self, kind: str) -> dict[str, Any]:
        return run_artifact_collection(self.root, kind=kind, use_cache=False)

    def notes(self, kind: str) -> str:
        return " ".join(self.collect(kind)["summary"].get("collection_notes", []))


class IntactFileTests(Case):
    def test_an_empty_jump_list(self) -> None:
        path = f"{PROFILE}/AutomaticDestinations/5f7b5f1e01b83767.automaticDestinations-ms"
        whole = empty_compound_file()
        for data, status in ((whole, "completed"), (whole[:1024], "unreadable-partial")):
            with self.subTest(status=status):
                self.put(path, data)
                self.assertEqual(self.collect("recent-files")["summary"].get("collection_status", "completed"), status)

    def test_a_hive_of_a_running_computer(self) -> None:
        whole, file, log = hive_in_use()
        place = "Windows/System32/config/SOFTWARE"
        self.put(place, whole)
        self.assertEqual(self.collect("windows-registry")["parser_errors"], [])
        self.put(place, file)
        self.put(place + ".LOG1", log)
        summary, report = self.run_only("windows-registry")
        self.assertEqual(status_of(summary, "windows-registry"), "completed")
        self.assertIn("마지막 변경은 로그 파일(LOG1, LOG2)에만 있습니다", report, "the summary row is behind the 200 rows of the preview")
        self.assertNotIn("손상되어 읽지", report)
        self.assertNotIn("이상 없음", report)
        self.assertNotIn("전부 완료", report)
        (self.root / (place + ".LOG1")).unlink()
        self.assertIn("손상되어 그런지는 이 파일만으로 알 수 없습니다", self.notes("windows-registry"))

    def test_a_returned_mail_with_a_shortened_copy(self) -> None:
        inner = "Message-ID: <1@a>\r\nContent-Type: multipart/mixed; boundary=IN\r\n\r\n--IN\r\nContent-Type: text/plain\r\n\r\nfirst lines\r\n"
        whole = (
            "From: MAILER-DAEMON@a\r\nTo: kim@a\r\nSubject: Undelivered\r\nDate: Tue, 2 Jan 2024 03:04:05 +0000\r\n"
            "Content-Type: multipart/report; report-type=delivery-status; boundary=DSN\r\n\r\n--DSN\r\nContent-Type: text/plain\r\n\r\nnot delivered\r\n"
            f"--DSN\r\nContent-Type: message/rfc822\r\n\r\n{inner}\r\n--DSN--\r\n"
        ).encode()
        for data, errors in ((whole, 0), (whole[: whole.index(b"--DSN--")], 1)):
            with self.subTest(errors=errors):
                self.put("Mail/returned.eml", data)
                self.assertEqual(len(self.collect("email")["parser_errors"]), errors)

    def test_a_pdf_with_bytes_after_its_end(self) -> None:
        path = self.root / "whole.pdf"
        write_minimal_pdf(path, "contract text")
        path.write_bytes(path.read_bytes() + b"\0" * 3000)
        read = extract_document_text(path, "pdf")
        self.assertEqual((read.status, read.reason), ("ok", ""))

    def test_an_empty_history(self) -> None:
        self.put(f"{CHROME}/History", b"")
        self.assertEqual(self.collect("browser")["parser_errors"], [])

    def test_empty_files_of_every_kind(self) -> None:
        kinds = {
            f"{CHROME}/Bookmarks": "browser", f"{CHROME}/Preferences": "browser", WEBCACHE: "browser", "Windows/System32/Tasks/Job": "windows-system",
            "Mail/a.zip": "email", "Mail/a.msg": "email", "Mail/a.pst": "email", "Mail/a.ost": "email", "Mail/a.hwpx": "",
        }
        for name in kinds:
            self.put(name, b"")
        for kind in sorted({*kinds.values()} - {""}):
            with self.subTest(kind):
                payload = self.collect(kind)
                self.assertEqual((payload["parser_errors"], payload["summary"].get("collection_notes", [])), ([], []))
        self.assertEqual(unread_document_files(run_docs_search(self.root, ["invoice"]))["listed"], [])
        self.put(f"{CHROME}/History", b"")
        self.put(f"{CHROME}/History-wal", b"\x37\x7f\x06\x82" + bytes(4096))
        self.assertIn("기록은 옆의 History-wal 파일에만 있어 읽지 못했습니다", self.notes("browser"))

    def test_a_msg_file_of_another_program(self) -> None:
        for name, data in (("af.msg", b"namespace eval ::tcl::clock {\n    ::msgcat::mcset af DAYS_OF_WEEK_ABBREV\n}\n" * 20), ("FPEXT.MSG", b"l\x02\0\0D,\0\0\x01\x9c\x02\0" * 90)):
            self.put(f"Program Files/Tcl/msgs/{name}", data)
        payload = self.collect("email")
        self.assertEqual((payload["parser_errors"], payload["summary"].get("collection_notes", [])), ([], []))
        self.assertEqual(payload["summary"]["artifact_count"], 2)
        self.assertEqual(unread_document_files(run_docs_search(self.root, ["invoice"]))["listed"], [])
        self.put("Mail/plan.msg", b"\x7f" * 512 + msg_file(pst_mail("plan"))[512:])
        self.assertEqual([Path(error["path"]).name for error in self.collect("email")["parser_errors"]], ["plan.msg"])

    def test_other_files_that_only_look_odd(self) -> None:
        self.put("$Recycle.Bin/S-1-5-21-1/$IABC123.ini", struct.pack("<QQQI", 2, 9, 133_000_000_000_000_000, 6) + "a.ini\0".encode("utf-16-le"))
        for suffix, kind in (("evtx", "eventlog"), ("eml", "email"), ("mbox", "email"), ("pst", "email"), ("zip", "email"), ("jpg", "media-image")):
            name = f"D.{suffix}\0"
            self.put(f"$Recycle.Bin/S-1-5-21-1/$IXYZ12{suffix[0]}.{suffix}", struct.pack("<QQQ", 1, 9, 133_000_000_000_000_000) + name.encode("utf-16-le").ljust(520, b"\0"))
            with self.subTest(suffix):
                payload = self.collect(kind)
                self.assertEqual((payload["parser_errors"], payload["summary"].get("collection_notes", [])), ([], []))
                self.assertFalse([row for row in payload["artifacts"] if row["artifact_type"] == "email-message"])
        self.put("Users/kim/page.htm", gzip.compress(b"<html>page</html>", mtime=0))
        self.put("Windows/WinSxS/amd64_x/r/config.json", b"\xb2:\xde\x9aPA31\x80\x16\xd7\xd5" * 40)
        self.assertEqual(self.collect("windows-filesystem")["parser_errors"], [])
        for name in ("Windows/WinSxS/amd64_x/r/config.json", "$Recycle.Bin/S-1-5-21-1/$IABC123.ini", "Users/kim/page.htm"):
            path = self.root / name
            self.assertFalse(begins_wrong(path, path.read_bytes()[:512]), name)
        self.assertTrue(begins_wrong(Path("Users/kim/settings.ini"), bytes(range(256)) * 2))

    def test_a_mail_with_the_name_of_a_recycle_record(self) -> None:
        for folder in ("Users/kim/Documents", "$Recycle.Bin/S-1-5-21-1/$RAAAAAA"):
            self.put(f"{folder}/$IREPORT.eml", b"From: a@a\r\nSubject: report\r\nDate: Tue, 2 Jan 2024 03:04:05 +0000\r\n\r\nbody\r\n")
        self.put("_deleted_mft/12-$IABC123.eml", struct.pack("<QQQ", 1, 9, 133_000_000_000_000_000) + bytes(520))
        self.assertEqual([Path(row["path"]).name for row in self.collect("email")["artifacts"]], ["$IREPORT.eml"] * 2)

    def test_a_key_in_a_free_cell_is_read(self) -> None:
        self.put(AMCACHE, build_minimal_registry_hive(datetime(2024, 4, 1, tzinfo=timezone.utc), "Amcache.hve", ["C:\\Tools\\a.exe"]))
        payload = self.collect("windows-execution")
        self.assertEqual(payload["parser_errors"], [])
        self.assertGreater(payload["summary"]["artifact_count"], 0)

    def test_a_placeholder_picture(self) -> None:
        self.put("Pictures/icon.png", picture()[:60])
        self.assertEqual(self.collect("media-image")["parser_errors"], [])


class DamagedFileTests(Case):
    """Each was read as a file without records before."""

    PLACES = (
        ("windows-execution", AMCACHE),
        ("linux-journald", JOURNAL),
        ("linux-system", "var/log/wtmp"),
        ("linux-system", "etc/passwd"),
        ("macos-system", "Users/alice/Library/Safari/History.db"),
        ("macos-knowledgec", "private/var/db/CoreDuet/Knowledge/knowledgeC.db"),
        ("mobile-export", "Android/data/data/com.whatsapp/databases/msgstore.db"),
        ("browser", f"{CHROME}/Sessions/Session_13350000000000000"),
        ("cloud-sync", "Users/kim/AppData/Local/Microsoft/OneDrive/logs/Personal/SyncEngine-2024-05-01.1000.2.odl"),
        ("windows-messenger", "Users/kim/AppData/Roaming/Skype/live#3akim/main.db"),
        ("media-image", "Pictures/plan.jpg"),
    )

    def test_a_damaged_start_is_named_once(self) -> None:
        for number, (kind, place) in enumerate(self.PLACES):
            with self.subTest(place):
                self.root = self.base / f"evidence{number}"
                path = self.put(place, bytes(4096) + b"rest of the file \x01\x02" * 512)
                payload = self.collect(kind)
                self.assertEqual([Path(error["path"]).name for error in payload["parser_errors"]], [path.name])
                self.assertIn(path.name, " ".join(payload["summary"]["collection_notes"]))

    def test_a_cut_amcache(self) -> None:
        self.put(AMCACHE, small_hive()[: 4096 + 1024])
        self.assertIn("Amcache.hve", self.notes("windows-execution"))

    def test_a_record_of_garbage_among_the_logins(self) -> None:
        self.put("var/log/wtmp", utmp())
        self.assertEqual(self.collect("linux-system")["parser_errors"], [])
        self.put("var/log/wtmp", utmp() + b"\xa7" * 384 + utmp())
        self.assertIn("1건은 손상되어 읽지 못했습니다. 읽은 기록은 2개입니다.", self.notes("linux-system"))

    def test_a_cut_picture_and_a_cut_mail_item(self) -> None:
        whole = msg_file(pst_mail("계약", "송금 내용 " * 800))
        cases = (("Pictures/plan.png", picture(), 0.6), ("Mail/계약.msg", whole, 0.4))
        for place, data, kept in cases:
            for cut in (False, True):
                with self.subTest(place, cut=cut):
                    self.root = self.base / f"{Path(place).suffix}{cut}"
                    path = self.put(place, data[: int(len(data) * kept)] if cut else data)
                    summary, report = self.run_only("media-image", "docs", "files")
                    self.assertEqual(path.name in " ".join(lacking_evidence(summary)), cut, report)

    def test_a_database_that_is_cut_is_one_error(self) -> None:
        import sqlite3

        path = self.put(f"{CHROME}/History", b"")
        connection = sqlite3.connect(path)
        connection.executescript("CREATE TABLE urls(id INTEGER PRIMARY KEY, url, title, visit_count, typed_count, last_visit_time, hidden);"
                                 "CREATE TABLE visits(id INTEGER PRIMARY KEY, url, visit_time, from_visit, transition, visit_duration);")
        connection.executemany("INSERT INTO urls VALUES(?,?,?,1,0,13350000000000000,0)", [(n, f"https://a/{n}" * 20, "t" * 300) for n in range(1, 300)])
        connection.commit()
        connection.close()
        path.write_bytes(path.read_bytes()[: path.stat().st_size // 3])
        payload = self.collect("browser")
        self.assertEqual([Path(error["path"]).name for error in payload["parser_errors"]], ["History"])


@unittest.skipIf(SUPERUSER, "the superuser reads every file")
class RefusedFileTests(Case):
    def run_refused(self, *refused: Path) -> tuple[dict[str, Any], str]:
        with contextlib.ExitStack() as held:
            for path in refused:
                held.enter_context(unreadable(path))
            summary = run_triage_mode(self.root, mode="fraud", output_dir=self.base / "out", case_db=False)
        return summary, (self.base / "out" / "rapidtriage-run-report.md").read_text(encoding="utf-8")

    def test_files_that_no_collector_knows_by_name(self) -> None:
        self.put("Users/kim/Documents/open.txt", b"memo")
        bare = self.put("Users/kim/Desktop/이름없는파일", b"x" * 70_000)
        database = self.put("Users/kim/Documents/메모.db", b"y" * 70_000)
        _summary, report = self.run_refused(bare, database)
        self.assertIn("이름없는파일", report)
        self.assertIn("메모.db", report)
        self.assertNotIn("파일 손상·형식 불일치", report)
        self.assertNotIn("이상 없음", report)

    def test_a_mailbox_that_is_also_a_document_is_counted_once(self) -> None:
        path = str(self.root / "업무.pst")
        payload = {
            "candidates": [{"path": path, "text_status": "error", "text_reason": "열지 못함"}],
            "summary": {"mailboxes": {"unreadable": [{"path": path, "reason": "열지 못함"}], "unreadable_count": 1}},
        }
        self.assertEqual(unread_document_files(payload)["count"], 1)

    def test_a_refusal_is_not_told_as_damage(self) -> None:
        for number, (kind, place, data) in enumerate((
            ("browser", WEBCACHE, sample_webcache()[0]),
            ("browser", f"{CHROME}/History", b"SQLite format 3\0" + b"x" * 5000),
            ("windows-execution", AMCACHE, small_hive()),
            ("windows-system", "Windows/System32/wbem/Repository/OBJECTS.DATA", b"x" * 9000),
            ("claude-code", ".claude/projects/p/log.jsonl", b"{}\n"),
        )):
            with self.subTest(place):
                self.root = self.base / f"refused{number}"
                path = self.put(place, data)
                other = self.put("Windows/System32/wbem/Repository/INDEX.BTR", b"x" * 9000)
                with unreadable(path):
                    payload = self.collect(kind)
                self.assertEqual({(Path(error["path"]).name, error["reason"] in ("locked", "permission")) for error in payload["parser_errors"]}, {(path.name, True)})
                self.assertNotIn("앞부분이 손상", " ".join(payload["summary"]["collection_notes"]))
                if kind == "windows-system":
                    self.assertIn(other.name, {Path(row["path"]).name for row in payload["artifacts"]})


class DamagedImageTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()

    def card(self) -> tuple[FatBuilder, bytes]:
        card = FatBuilder(16, 5000)
        folder = card.mkdir(card.root, "DOCS")
        for name in ("PLAN.DOC", "NOTE.DOC"):
            card.add(folder, name, name.encode() * 3000)
        return card, card.image()

    def extract(self, volume: bytes, *unread: tuple[int, int]) -> dict[str, Any]:
        log = SimpleNamespace(damaged_sectors=list, container=SimpleNamespace(acquisition_errors=list(unread), problem=""), unknown_chunks=0)
        source = self.base / "card.dd"
        data = bytearray(volume)
        for start, count in unread:
            data[start * SECTOR : (start + count) * SECTOR] = bytes(count * SECTOR)
        source.write_bytes(data)
        with patch.object(_DamagedMedia, "damage", log), patch.object(native_extraction, "RawMediaHandle", _DamagedMedia):
            return e01_native.extract_e01_native(source, [source], self.base / f"fs{len(list(self.base.iterdir()))}", raw=True)

    def test_a_damaged_file_table(self) -> None:
        card, volume = self.card()
        first, second = (card.reserved, 4), (card.reserved + card.table_sectors, 4)
        whole = self.extract(volume, first)
        self.assertEqual(whole["stats"]["files"], self.extract(volume)["stats"]["files"])
        (note,) = container_damage_notes(whole["container_damage"])
        self.assertIn("이미지에 온전한 사본이 있어 그것으로 읽었습니다", note)
        lost = self.extract(volume, first, second)
        (note,) = container_damage_notes(lost["container_damage"])
        self.assertIn("그 자리에 파일 할당표", note)
        said = " ".join(native_extraction_notes(lost))
        self.assertNotIn("빠른 포맷", said)
        self.assertNotIn("옮기기 전의 기록으로 보이므로", said)

    def test_damage_outside_the_partition_that_was_read(self) -> None:
        _card, volume = self.card()
        report = self.extract(volume)["container_damage"]
        self.assertEqual(report["sectors_outside_partition"], {"chunk-checksum": 0, "acquisition-error": 0})
        outside = {"acquisition_error_sector_count": 10, "affected_streams": [], "affected_stream_count": 0, "sector_size_bytes": 512,
                   "sectors_outside_partition": {"acquisition-error": 10}}
        (note,) = container_damage_notes(outside)
        self.assertIn("모두 이번에 추출한 파티션 밖에 있습니다", note)
        self.assertNotIn("빈 공간", note)

    def test_the_place_that_names_the_files_is_damaged(self) -> None:
        _card, volume = self.card()
        with self.assertRaises(e01_native.DamagedImageError) as raised:
            self.extract(volume, (0, 1))
        self.assertIn("이미지를 만들 때 원본에서 그 자리를 읽지 못했습니다", str(raised.exception))
        source = self.base / "blank.dd"
        source.write_bytes(bytes(SECTOR) + volume[SECTOR:])
        with self.assertRaises(RunModeError) as stopped:
            run_triage_mode(source, mode="fraud", output_dir=self.base / "out", case_db=False)
        self.assertIn("그 자리가 0으로만 채워져 있습니다", str(stopped.exception))
        self.assertNotIn("missing", str(stopped.exception))


def native_extraction_notes(result: dict[str, Any]) -> list[str]:
    from rapidtriage.core.e01_native.fat_extraction import fat_extraction_notes

    return fat_extraction_notes(result["fat_extraction"], result["stats"])


class ToldOnceTests(Case):
    def test_a_cut_log(self) -> None:
        self.put(LOG, b"x" * 70_000)
        summary, report = self.run_only("eventlog")
        part = report[report.index("결과에 영향을 주는 것") :]
        lines = [line for line in part[: part.index("\n#")].splitlines() if "이벤트 로그" in line]
        self.assertEqual(len(lines), 1, lines)
        self.assertNotIn("남은 행", report)
        self.assertNotIn("파서 오류 1건", report)
        submitted = build_case_report_markdown(run_summary=summary, case_payload={}, submission_manifest={})
        self.assertEqual(submitted.count("System.evtx 파일의 앞부분이 손상되었거나"), 1)
        limits = [item["message"] for item in run_problems.summary_problem_items(summary) if item["step"] == "artifacts-eventlog"]
        self.assertEqual(len(limits), 1, limits)

    def test_an_archive_that_cannot_be_opened(self) -> None:
        self.put("Users/kim/Documents/자료.zip", b"PK\x03\x04" + b"x" * 5000)
        self.put("Users/kim/Documents/note.txt", b"invoice")
        summary, _report = self.run_only("email", "docs", "files")
        lines = [finding.line for finding in collect_disclosures(summary).affecting if "ZIP" in finding.text or "압축" in finding.text]
        self.assertEqual(len(lines), 1, lines)

    def test_two_steps_that_name_the_same_file(self) -> None:
        note = "D:\\e\\msgstore.db \u2014 msgstore.db 파일의 앞부분이 손상되었습니다."
        steps = [
            {"name": f"artifacts-{kind}", "status": "failed_isolated", "parser_error_count": 1, "warning_level": "failed", "warning_messages": [f"{kind}: {note}"]}
            for kind in ("mobile-export", "android-apk")
        ]
        summary = {"root": "D:\\e", "steps": steps, "disclosures": {}}
        self.assertEqual(len(lacking_evidence(summary)), 1)

    def test_the_files_after_a_refused_one_are_still_read(self) -> None:
        folder = "Users/kim/AppData/Local/Microsoft/Windows/Explorer"
        whole = b"CMMM" + struct.pack("<IIIIII", 32, 0, 24, 24, 0, 0)
        places = [self.put(f"{folder}/thumbcache_{size}.db", whole) for size in (16, 32, 48, 96)]
        hosts = self.put("Windows/System32/drivers/etc/hosts", b"10.0.0.1 server\n")
        for refused in (places[:1], places[1:3]):
            with self.subTest(refused=len(refused)), contextlib.ExitStack() as held:
                for path in refused:
                    held.enter_context(unreadable(path))
                payload = self.collect("windows-system")
            rows = [Path(row["path"]) for row in payload["artifacts"] if row["artifact_type"] in ("thumbnail-cache-file", "hosts-file")]
            self.assertEqual(rows, [*(path for path in places if path not in refused), hosts])
            self.assertEqual(sorted(Path(error["path"]) for error in payload["parser_errors"]), sorted(refused))

    def test_more_refused_files_than_one_folder_holds(self) -> None:
        whole = b"CMMM" + struct.pack("<IIIIII", 32, 0, 24, 24, 0, 0)
        places = [
            self.put(f"Users/{user}/AppData/Local/Microsoft/Windows/Explorer/thumbcache_{size}.db", whole)
            for user in ("kim", "lee", "park") for size in range(25)
        ]
        with contextlib.ExitStack() as held, patch.object(WindowsSystemArtifactsProvider, "collect", autospec=True, side_effect=WindowsSystemArtifactsProvider.collect) as collect:
            for path in places[:70]:
                held.enter_context(unreadable(path))
            payload = self.collect("windows-system")
        self.assertEqual([Path(row["path"]) for row in payload["artifacts"] if row["artifact_type"] == "thumbnail-cache-file"], sorted(places[70:]))
        self.assertEqual(payload["summary"]["parser_error_count"], 70)
        self.assertLessEqual(collect.call_count, 4)

    def test_a_collector_that_one_refused_file_stops_names_it(self) -> None:
        path = self.put("Users/kim/NTUSER.DAT", b"regf")
        for records in (None, self.base / "rows.jsonl"):
            with self.subTest(records=records), patch.object(WindowsMediaPlayersProvider, "collect", side_effect=PermissionError(13, "denied", str(path))):
                payload = run_artifact_collection(self.root, kind="media-player", records_path=records, use_cache=False)
            self.assertIn(f"{path} \u2014 ", " ".join(payload["summary"]["collection_notes"]))

    def test_the_same_problem_of_several_collectors_is_one_row(self) -> None:
        items = [run_problems._item("parser-error-permission", "error", "e › \\Users\\kim: 열 권한이 없습니다.", step=f"artifacts-{kind}", source="parser_error")
                 for kind in ("browser", "email", "recent-files")]
        (group,) = run_problems.group_problems(items, limit=20)
        self.assertEqual((group["count"], len(group["items"])), (3, 1))
        self.assertTrue(group["items"][0]["step_label"].endswith(" 외 2개"))


class WordsTests(unittest.TestCase):
    def test_no_exception_names(self) -> None:
        for recorded, shown in (
            ("기록을 읽지 못했습니다(DatabaseError: database disk image is malformed). 원본을 확인하세요.", "기록을 읽지 못했습니다. 원본을 확인하세요."),
            ("항목을 끝까지 읽지 못했습니다(EOFError: Compressed file ended (early)). 확인하세요.", "항목을 끝까지 읽지 못했습니다. 확인하세요."),
            ("원본을 읽지 못해 건너뜀(OSError); 나머지는 계속 처리", "원본을 읽지 못해 건너뜀; 나머지는 계속 처리"),
            ("3번째 줄, JSONDecodeError", "3번째 줄"),
            ("문서(2024: 계약).docx", "문서(2024: 계약).docx"),
        ):
            with self.subTest(recorded):
                self.assertEqual(without_exception(recorded), shown)

    def test_a_damaged_image_beside_another_loss(self) -> None:
        tasks = [
            {"id": "image-extract", "label": "증거 이미지 추출", "status": "partial", "reason": REASON_DAMAGED_IMAGE, "message": "파일 333개"},
            {"id": "eventlog", "label": "이벤트 로그", "status": "partial"},
        ]
        cause = partial_result_failure(tasks)["cause"]
        self.assertNotIn("증거 이미지 추출", cause)
        self.assertIn("‘이벤트 로그’ 단계를 끝까지 처리하지 못해", cause)
        self.assertIn("증거 이미지에 손상되었거나", cause)

    def test_a_folder_that_windows_keeps(self) -> None:
        (line,) = unopened_folder_lines({"unopened_folders": {"system_only": ["D:\\e\\System Volume Information"]}}, EvidenceDisplay("e", ("D:\\e",)))
        self.assertIn("보통 Windows만 여는 폴더", line)
        self.assertIn("그 밖의 자료", line)
        self.assertNotIn("관리자", line)

if __name__ == "__main__":
    unittest.main()
