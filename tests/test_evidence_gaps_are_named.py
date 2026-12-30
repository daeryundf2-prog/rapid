"""What a run could not read of the evidence is named: once, for the step that needed it, and in words that hold."""

from __future__ import annotations

import contextlib
import errno
import io
import json
import os
import random
import re
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
import zlib
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from rapidtriage.api.app import row_conditions, run_problems, unanalyzed
from rapidtriage.artifacts._owners import needs_file
from rapidtriage.artifacts.windows.ese_native import EseDatabase
from rapidtriage.artifacts.windows.eventlog.file_rows import cut_log_text
from rapidtriage.cli.runops import _report_run_result
from rapidtriage.core import collector_errors, e01_native, sample_case, submission
from rapidtriage.core.artifacts import run_artifact_collection
from rapidtriage.core.case import load_source_payload, source_row_sha256
from rapidtriage.core.case_report import build_case_report_markdown
from rapidtriage.core.collection_index import document_walk
from rapidtriage.core.collection_scope import current_scope
from rapidtriage.core.docs import extract_document_text
from rapidtriage.core.e01.damage_warnings import (
    container_damage_notes,
    unchecked_damage_notes,
)
from rapidtriage.core.evidence_display import EvidenceDisplay
from rapidtriage.core.failures import partial_result_failure
from rapidtriage.core.files import (
    disable_evidence_path_cache,
    enable_evidence_path_cache,
    iter_evidence_files,
    iter_evidence_paths,
    run_files_scan,
    sorted_evidence_files,
)
from rapidtriage.core.link_safe_walk import unopened_reason
from rapidtriage.core.report_codes import row_cut_sentences
from rapidtriage.core.report_disclosures import collect_disclosures
from rapidtriage.core.report_sections import lacking_evidence
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.run.plan import REASON_DAMAGED_IMAGE
from rapidtriage.core.schema_validation import load_schema
from tests.browser_cache_fixtures import PAGE_SIZE, _page, ese_database, sample_webcache
from tests.evtx_engine_corpus import build_edge_corpus
from tests.fat_volume_gen import FatBuilder
from tests.test_d12_eventlog import CHUNK as LOG_CHUNK
from tests.test_d12_eventlog import HEADER, DeclaredChunkRangeTests
from tests.test_d12_recent_prefetch import v23_prefetch
from tests.test_d12_registry import small_hive
from tests.test_missing_evidence_in_reports import (
    ATTACHMENT,
    RunCase,
    mail,
    outcome_of,
    status_of,
)
from tests.test_rapidtriage_docs import write_minimal_pdf
from tests.test_unread_evidence import unreadable

REPOSITORY = Path(__file__).resolve().parents[1]
PROFILE = "Users/kim/AppData/Roaming/Microsoft/Windows/Recent"
CHROME = "Users/kim/AppData/Local/Google/Chrome/User Data/Default"
LOG = "Windows/System32/winevt/Logs/System.evtx"
SUPERUSER = os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() == 0


def webcache_with_space_tree(last_page: int) -> bytes:
    """The sample database with the tree of its extents: page 1 names page 2, whose last extent ends at ``last_page``."""
    data = bytearray(sample_webcache()[0])
    root = bytearray(_page(0x1 | 0x2, []))
    root[40:56] = struct.pack("<4I", 1, 0, 1, 2)
    root[32:34] = (16).to_bytes(2, "little")
    root[PAGE_SIZE - 4 :] = struct.pack("<HH", 16, 0)
    extents = _page(0x1 | 0x2, [struct.pack("<H", 4) + last_page.to_bytes(4, "big") + struct.pack("<I", 16)])
    data[2 * PAGE_SIZE : 4 * PAGE_SIZE] = bytes(root) + extents
    return bytes(data)


class ClosedListTests(unittest.TestCase):
    """Every reason, status and flag that the code writes is known where a closed list reads it."""

    def test_every_reason_of_a_parser_error(self) -> None:
        reasons = set(collector_errors.PARSER_ERROR_REASONS)
        schema = load_schema("artifacts.schema.json")
        self.assertEqual(set(schema["properties"]["parser_errors"]["items"]["properties"]["reason"]["enum"]), reasons)
        written = (REPOSITORY / "frontend/src/schemas/artifacts.ts").read_text(encoding="utf-8")
        union = next(line for line in written.splitlines() if 'reason?: ("' in line)
        self.assertEqual(set(re.findall(r'"([^"]+)"', union)), reasons)
        self.assertEqual(set(collector_errors.REASON_LABELS_KO), reasons)
        self.assertEqual({f"parser-error-{reason}" for reason in reasons} - set(unanalyzed.MISSING_KO), set())
        source = "".join(path.read_text(encoding="utf-8") for path in (REPOSITORY / "rapidtriage/artifacts").rglob("*.py"))
        self.assertEqual({value for name, value in vars(collector_errors).items() if name.startswith("REASON_") and isinstance(value, str)}, reasons)
        self.assertIn("REASON_CUT", source)

    def test_every_reason_of_an_item_without_a_hash(self) -> None:
        reasons = {value for name, value in vars(submission).items() if name.startswith("UNHASHED_")}
        text = json.dumps(load_schema("submission-manifest.schema.json"))
        self.assertEqual([reason for reason in reasons if f'"{reason}"' not in text], [])

    def test_every_warning_that_says_a_source_was_read_in_part(self) -> None:
        read_in_part = {name for name, _label, _pattern in run_problems.WARNING_REASONS}
        self.assertEqual(read_in_part - unanalyzed.PARTIAL_PARSER_REASON_IDS - set(unanalyzed.MISSING_KO), set())

    def test_the_console_and_the_server_filter_the_same_flags(self) -> None:
        written = (REPOSITORY / "frontend/src/features/filters/rowConditions.ts").read_text(encoding="utf-8")
        block = written[written.index("const PARTIAL_TRUNCATION_KEYS") :]
        self.assertEqual(set(re.findall(r'"([^"]+)"', block[: block.index("]")])), set(row_conditions.PARTIAL_TRUNCATION_KEYS))


class CutSourceInReportTests(RunCase):
    """The rows of a cut source can be marked, and the report is made."""

    def test_each_kind_of_cut_source(self) -> None:
        prefetch = v23_prefetch()
        log = DeclaredChunkRangeTests().two_chunk_file()
        sources = (
            ("email", "Mail/cut.mbox", (mail(1, ATTACHMENT) + mail(2, ATTACHMENT))[:-9000]),
            ("email", "Mail/cut.eml", mail(1, ATTACHMENT).split(b"\n", 1)[1][:9000]),
            ("windows-registry", "Users/kim/NTUSER.DAT", small_hive()[: 4096 + 1024]),
            ("windows-prefetch", "Windows/Prefetch/SAMPLE.EXE-1A2B3C4D.pf", prefetch[: len(prefetch) - 40]),
            ("eventlog", LOG, log[: HEADER + LOG_CHUNK + 2048]),
            ("browser", "Users/kim/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat", sample_webcache()[0][:-PAGE_SIZE]),
            ("recent-files", f"{PROFILE}/Plan.lnk", sample_case.shell_link("C:\\plan.docx")[:-10]),
        )
        for number, (kind, place, data) in enumerate(sources):
            with self.subTest(place):
                self.root = self.base / f"evidence{number}"
                self.put(place, data)
                payload = run_artifact_collection(self.root, kind=kind, use_cache=False)
                self.assertIn("source-cut", [error["reason"] for error in payload["parser_errors"]])
                output = self.base / f"rapidtriage-artifacts-{kind}-{number}.json"
                output.write_text(json.dumps(payload, ensure_ascii=False, default=str), encoding="utf-8")
                stored = load_source_payload(output)["artifacts"]
                bookmarks = [
                    {
                        "bookmark_id": f"B-{index}", "summary": row["artifact_type"], "snapshot": {"path": row["path"]},
                        "review": {"status": "relevant", "include_in_report": True},
                        "reference": {
                            "command": "artifacts", "file": str(output), "pointer": f"/artifacts/{index}", "row_sha256": source_row_sha256(row),
                        },
                    }
                    for index, row in enumerate(stored)
                ]
                manifest = submission.build_submission_manifest({"bookmarks": bookmarks}, allowed_roots=[self.base])
                self.assertEqual(manifest["skipped"], [])
                self.assertEqual(len(manifest["items"]), len(stored))
                report = build_case_report_markdown(run_summary={}, case_payload={}, submission_manifest=manifest)
                self.assertIn(Path(place).name, report)


class DamagedStartTests(RunCase):
    """A file that by its name and place is evidence, but does not begin as its format does."""

    PLACES = (
        ("eventlog", LOG),
        ("eventlog", "Windows/System32/winevt/Logs/Old.evt"),
        ("eventlog", "Windows/System32/LogFiles/WMI/trace.etl"),
        ("windows-registry", "Users/kim/NTUSER.DAT"),
        ("windows-registry", "Windows/System32/config/SOFTWARE"),
        ("windows-prefetch", "Windows/Prefetch/CMD.EXE-0BD30981.pf"),
        ("windows-prefetch", "Windows/Prefetch/AgRobust.db"),
        ("recent-files", f"{PROFILE}/Plan.lnk"),
        ("recent-files", f"{PROFILE}/AutomaticDestinations/5f7b5f1e01b83767.automaticDestinations-ms"),
        ("recent-files", f"{PROFILE}/CustomDestinations/5f7b5f1e01b83767.customDestinations-ms"),
        ("browser", f"{CHROME}/History"),
        ("browser", f"{CHROME}/Login Data"),
        ("browser", f"{CHROME}/Web Data"),
        ("browser", f"{CHROME}/Network/Cookies"),
        ("browser", "Users/kim/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat"),
        ("windows-execution", "Windows/System32/sru/SRUDB.dat"),
        ("windows-search-index", "ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.edb"),
        ("windows-system", "Users/kim/AppData/Local/Microsoft/Windows/Explorer/thumbcache_96.db"),
        ("windows-system", "Windows/System32/wbem/Repository/OBJECTS.DATA"),
        ("windows-system", "ProgramData/Microsoft/Network/Downloader/qmgr0.dat"),
        ("windows-filesystem", "$Recycle.Bin/S-1-5-21-1-2-3-1001/$IABCDEF.docx"),
        ("generic-documents", "Users/kim/AppData/Roaming/Microsoft/Sticky Notes/StickyNotes.snt"),
        ("email", "Users/kim/Documents/mail.pst"),
    )

    def test_each_kind_of_file_is_named_once_and_its_step_is_partial(self) -> None:
        for number, (kind, place) in enumerate(self.PLACES):
            with self.subTest(place):
                self.root = self.base / f"evidence{number}"
                path = self.put(place, bytes(4096) + b"rest of the file " * 512)
                payload = run_artifact_collection(self.root, kind=kind, use_cache=False)
                self.assertEqual([Path(error["path"]).name for error in payload["parser_errors"]], [path.name])
                self.assertEqual(payload["summary"]["collection_status"], "unreadable-partial")
                (note,) = [text for text in payload["summary"]["collection_notes"] if text.startswith(str(path))]
                self.assertIn(path.name, note.partition(" \u2014 ")[2])

    def test_an_empty_file_and_an_encrypted_store_are_no_damage(self) -> None:
        for number, (kind, place) in enumerate(self.PLACES):
            with self.subTest(place):
                self.root = self.base / f"empty{number}"
                self.put(place, b"")
                payload = run_artifact_collection(self.root, kind=kind, use_cache=False)
                self.assertEqual([error["message"] for error in payload["parser_errors"] if error["reason"] == "source-cut"], [])
        self.root = self.base / "empty-hive"
        self.put("Users/kim/NTUSER.DAT", b"")
        summary, _report = self.run_only("media-player", "windows-registry", "windows-execution")
        self.assertEqual(lacking_evidence(summary), [])
        self.root = self.base / "encrypted"
        self.put("Users/kim/AppData/Local/Dropbox/instance1/filecache.dbx", random.Random(3).randbytes(9000))
        payload = run_artifact_collection(self.root, kind="cloud-sync", use_cache=False)
        self.assertEqual(payload["parser_errors"], [])

    TEXTS = (
        ("windows-system", "Windows/System32/LogFiles/Firewall/pfirewall.log",
         "#Version: 1.5\r\n#Fields: date time action protocol src-ip dst-ip\r\n2026-01-02 03:04:05 DROP TCP 192.0.2.1 10.0.0.1\r\n"),
        ("windows-remote-access", "Program Files/TeamViewer/Connections_incoming.txt",
         "123456789\tPC1\t02-01-2026 03:04:05\t02-01-2026 03:14:05\tkim\tRemoteControl\t{a}\r\n"),
        ("windows-remote-access", "Users/kim/AppData/Roaming/TeamViewer/Connections.txt",
         "123456789\t02-01-2026 03:04:05\t02-01-2026 03:14:05\tkim\tRemoteControl\t{a}\r\n"),
        ("windows-remote-access", "Program Files/TeamViewer/TeamViewer15_Logfile.log", "2026/01/02 03:04:05.123  1234  5678 S0   connection\r\n"),
        ("windows-remote-access", "Users/kim/AppData/Roaming/AnyDesk/ad.trace", "   info 2026-01-02 03:04:05.123  front  1234  5678  app - Client-ID: 1\r\n"),
        ("windows-remote-access", "ProgramData/AnyDesk/connection_trace.txt", "Incoming  2026-01-02, 03:04    User   123456789    123456789\r\n"),
        ("media-player", "Users/kim/AppData/Roaming/vlc/vlc-qt-interface.ini", "[RecentsMRU]\r\nlist=file:///C:/a.mp4\r\ntimes=1\r\n"),
        ("cloud-sync", "Users/kim/AppData/Local/Dropbox/host.db", "0" * 40 + "\nQzpcVXNlcnNca2ltXERyb3Bib3g=\n"),
        ("p2p", "Users/kim/AppData/Local/eMule/config/AC_SearchStrings.dat", "검색어\r\nsearch term\r\n"),
        ("p2p", "Users/kim/AppData/Local/eMule/config/preferences.ini", "[eMule]\r\nNick=kim\r\nIncomingDir=C:\\in\r\n"),
    )

    def test_a_text_log_that_was_overwritten_is_named_and_a_whole_one_is_not(self) -> None:
        noise = random.Random(5).randbytes(4096)
        for number, (kind, place, text) in enumerate(self.TEXTS):
            for name, data, damaged in (
                ("noise", noise, True), ("zeros", bytes(len(text)), True), ("start lost", bytes(600) + text.encode() * 20, True),
                ("whole", text.encode(), False), ("UTF-16", text.encode("utf-16"), False), ("empty", b"", False),
                ("room behind", text.encode() + bytes(3000), False), ("room behind UTF-16", text.encode("utf-16-le") + bytes(3000), False),
            ):
                if "UTF-16" in name and place.endswith("host.db"):
                    continue
                with self.subTest(place, name=name):
                    self.root = self.base / f"text{number}-{name}"
                    path = self.put(place, data)
                    payload = run_artifact_collection(self.root, kind=kind, use_cache=False)
                    self.assertEqual([Path(error["path"]).name for error in payload["parser_errors"]], [path.name] if damaged else [])
                    if damaged:
                        self.assertEqual(payload["summary"]["collection_status"], "unreadable-partial")

    def test_the_report_of_a_run_names_the_file(self) -> None:
        self.put(LOG, b"x" * 70_000)
        summary, report = self.run_only("eventlog")
        self.assertEqual(status_of(summary, "eventlog"), "partial")
        self.assertIn("System.evtx 파일의 앞부분이 손상되었거나", report)
        self.assertNotIn("이상 없음", report)


class PartlyDamagedTests(RunCase):
    def test_a_record_whose_body_is_destroyed(self) -> None:
        stored = bytearray(build_edge_corpus()["inactive-chunks.evtx"])
        end = int.from_bytes(stored[HEADER + 48 : HEADER + 52], "little")
        stored[HEADER + 52 : HEADER + 56] = zlib.crc32(stored[HEADER + 512 : HEADER + end]).to_bytes(4, "little")
        whole = bytes(stored)
        broken = bytearray(whole)
        record = whole.index(b"**\0\0", HEADER + 512)
        size = int.from_bytes(whole[record + 4 : record + 8], "little")
        broken[record + 24 : record + size - 4] = b"\xff" * (size - 28)
        for data, status in ((whole, "completed"), (bytes(broken), "unreadable-partial")):
            with self.subTest(status=status):
                self.put(LOG, data)
                payload = run_artifact_collection(self.root, kind="eventlog", use_cache=False)
                self.assertEqual(payload["summary"]["collection_status"], status)
        (note,) = payload["summary"]["collection_notes"]
        self.assertIn("검사값이 맞지 않는 구역이 1개 있어", note)

    def test_recovered_records_are_counted_as_read(self) -> None:
        details = {
            "native_missing_declared_chunk_count": 1, "native_short_active_chunk_count": 0, "native_declared_chunk_count": 11,
            "native_missing_record_count": 0, "native_damaged_chunk_count": 0, "native_live_record_count": 1524,
            "native_slack_recovered_record_count": 0, "native_inactive_chunk_record_count": 0, "native_unchunked_record_count": 115,
        }
        self.assertIn("읽은 기록은 1,639개입니다(정상 구역 1,524개, 그 밖의 자리에서 되찾은 기록 115개).", cut_log_text(Path("System.evtx"), details))

    def test_a_cut_shortcut_and_cut_jump_lists(self) -> None:
        shortcut = sample_case.shell_link("C:\\Users\\kim\\plan.docx")
        automatic, custom = sample_case.automatic_jump_list(), sample_case.custom_jump_list(shortcut)
        for name, data, keep in (
            ("Plan.lnk", shortcut, 90),
            ("AutomaticDestinations/5f7b5f1e01b83767.automaticDestinations-ms", automatic, 1500),
            ("CustomDestinations/5f7b5f1e01b83767.customDestinations-ms", custom, len(custom) - 4),
        ):
            for kept, status in ((data, "completed"), (data[:keep], "unreadable-partial")):
                with self.subTest(name, status=status):
                    self.root = self.base / f"{Path(name).suffix}{status}"
                    self.put(f"{PROFILE}/{name}", kept)
                    payload = run_artifact_collection(self.root, kind="recent-files", use_cache=False)
                    self.assertEqual(payload["summary"].get("collection_status", "completed"), status)

    def test_the_pages_past_the_end_of_a_database_are_counted(self) -> None:
        whole = webcache_with_space_tree(5)
        self.assertEqual(EseDatabase(whole).cut_page_count, 0)
        self.assertEqual(EseDatabase(webcache_with_space_tree(4000)).cut_page_count, 4000 - EseDatabase(whole).page_count)
        self.assertEqual(EseDatabase(ese_database([])).cut_page_count, 0)
        self.put("Users/kim/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat", webcache_with_space_tree(4000))
        payload = run_artifact_collection(self.root, kind="browser", use_cache=False)
        self.assertIn("페이지 적어도 3,9", " ".join(payload["summary"]["collection_notes"]))

    def test_a_hive_bin_with_a_damaged_signature_costs_no_key(self) -> None:
        hive = bytearray(small_hive())
        keys = []
        for signature in (b"hbin", b"XXXX"):
            hive[4096:4100] = signature
            self.put("Users/kim/NTUSER.DAT", bytes(hive))
            payload = run_artifact_collection(self.root, kind="windows-registry", use_cache=False)
            keys.append([row["details"].get("key_path") for row in payload["artifacts"] if row["artifact_type"] == "registry-key-tree-node"])
            self.assertEqual(payload["parser_errors"], [])
        self.assertTrue(keys[0])
        self.assertEqual(keys[0], keys[1])

    def test_a_short_list_of_strings_is_no_loss_of_registry_records(self) -> None:
        (sentence,), unknown = row_cut_sentences({"registry-hive-strings.string_limit_reached": 1}, 1)
        self.assertEqual((sentence, unknown), ("기록 1건은 목록의 앞부분만 저장했습니다(레지스트리에서 찾은 문자열 1건).", []))


class MailWithoutEndTests(RunCase):
    def test_a_mail_in_the_middle_of_a_mailbox(self) -> None:
        middle = mail(2, ATTACHMENT)
        self.put("Mail/kim.mbox", mail(1, b"a") + middle[: len(middle) // 2] + b"\n\n" + mail(3, b"c"))
        summary, report = self.run_only("email")
        self.assertIn("evidence › \\Mail\\kim.mbox \u2014 이 메일함의 메일 1통은 중간에서 끝나" if os.name == "nt" else "kim.mbox \u2014 이 메일함의 메일 1통은", report)
        self.assertEqual(report.count("중간에서 끝"), 1)
        self.assertNotIn("끝이 없는 첨부", report)
        self.assertNotIn("전부 완료", outcome_of(report))
        self.assertNotIn("이상 없음", report)
        self.assertTrue(lacking_evidence(summary))

    def test_a_mailbox_that_stops_at_the_end_of_a_header_line(self) -> None:
        last = mail(2, b"b")
        for kept, status in ((last, "completed"), (last[: last.index(b"Subject")], "unreadable-partial")):
            with self.subTest(status=status):
                self.put("Mail/kim.mbox", mail(1, b"a") + kept)
                payload = run_artifact_collection(self.root, kind="email", use_cache=False)
                self.assertEqual(payload["summary"]["collection_status"], status)


@contextlib.contextmanager
def closed(*folders: Path) -> Iterator[None]:
    """The folders cannot be listed, as those of another user."""
    rule = "*S-1-1-0"
    for folder in folders:
        if os.name == "nt":
            subprocess.run(["icacls", str(folder), "/deny", f"{rule}:(RD)"], check=True, capture_output=True)
        else:
            folder.chmod(0)
    try:
        yield
    finally:
        for folder in folders:
            if os.name == "nt":
                subprocess.run(["icacls", str(folder), "/remove:d", rule], check=True, capture_output=True)
            else:
                folder.chmod(0o700)


@unittest.skipIf(SUPERUSER, "the superuser opens every folder")
class UnopenedFolderTests(RunCase):
    def setUp(self) -> None:
        super().setUp()
        self.put("note.txt", b"invoice")

    def folder(self, name: str) -> Path:
        return self.put(f"{name}/inner.txt", b"secret").parent

    def test_a_run_names_the_folder_with_and_without_carving(self) -> None:
        folder = self.folder("closed")
        for carve in (False, True):
            with self.subTest(carve=carve), closed(folder):
                output = self.base / f"run-{carve}"
                summary = run_triage_mode(self.root, mode="fraud", output_dir=output, case_db=False, carve=carve)
                report = (output / "rapidtriage-run-report.md").read_text(encoding="utf-8")
                submitted = build_case_report_markdown(run_summary=summary, case_payload={}, submission_manifest={})
                problems = [item["message"] for item in run_problems.summary_problem_items(summary)]
                self.assertEqual((summary["plan"]["outcome"], status_of(summary, "files")), ("partial", "partial"))
                line = f"폴더 1개를 열지 못했습니다: {EvidenceDisplay.for_run(summary).show(str(folder))} (열 권한이 없음)."
                self.assertEqual([line in text for text in (report, submitted, " ".join(problems))], [True] * 3)
                self.assertNotIn("이상 없음", report)
                self.assertNotIn("전부 완료", report)
                printed = io.StringIO()
                with contextlib.redirect_stdout(printed):
                    _report_run_result(summary, None, output)
                self.assertIn(line, printed.getvalue())

    def test_a_resumed_run_does_not_take_evidence_with_an_unopened_folder_for_the_same(self) -> None:
        folder, output = self.folder("closed"), self.base / "resumed"
        with closed(folder):
            for resume in (False, True):
                with contextlib.redirect_stderr(io.StringIO()) as errors:
                    summary = run_triage_mode(self.root, mode="fraud", output_dir=output, case_db=False, resume=resume)
        notice = "증거가 앞 처리와 같은지 확인할 수 없어 처음부터 읽습니다."
        self.assertIn(notice, errors.getvalue())
        self.assertIn(notice, (output / "rapidtriage-run-report.md").read_text(encoding="utf-8"))
        self.assertEqual(summary["safety"]["reused_outputs"], [])

    def test_five_names_then_the_number(self) -> None:
        folders = [self.folder(f"closed-{number}") for number in range(7)]
        with closed(*folders):
            summary, report = self.run_only("files")
        self.assertIn("폴더 7개를 열지 못했습니다", report)
        self.assertIn("closed-4 (열 권한이 없음) 외 2개.", report)
        self.assertNotIn("closed-5", report)
        self.assertEqual(len(load_source_payload(Path(summary["outputs"]["files"]))["summary"]["unopened_folders"]["listed"]), 7)

    def test_the_evidence_folder_itself(self) -> None:
        with closed(self.root):
            summary, report = self.run_only("files")
        self.assertEqual(status_of(summary, "files"), "partial")
        self.assertIn("폴더 1개를 열지 못했습니다: evidence", report)

    def test_a_run_without_a_list_of_files_names_it_too(self) -> None:
        folder = self.folder("closed")
        with closed(folder):
            _summary, report = self.run_only("docs")
        self.assertIn("폴더 1개를 열지 못했습니다", report)
        self.assertNotIn("이상 없음", report)
        self.assertNotIn("전부 완료", report)

    def test_a_folder_that_windows_opens_to_no_user(self) -> None:
        folder = self.folder("System Volume Information")
        with closed(folder), patch.object(os.path, "ismount", lambda path: Path(path) == self.root):
            summary, report = self.run_only("files")
        self.assertEqual((summary["plan"]["outcome"], status_of(summary, "files")), ("complete", "completed"))
        self.assertEqual(report.count("보통 Windows만 여는 폴더라"), 1)
        self.assertNotIn("이상 없음", report)
        self.assertNotIn("전부 완료", report)
        with closed(folder):
            summary, report = self.run_only("files")
        self.assertEqual(status_of(summary, "files"), "partial")
        self.assertIn("System Volume Information (열 권한이 없음)", report)

    def test_every_shared_walk_notes_the_folder(self) -> None:
        folder = self.folder("closed")
        walks: dict[str, Callable[[], object]] = {
            "paths": lambda: list(iter_evidence_paths(self.root)),
            "files": lambda: list(iter_evidence_files(self.root)),
            "sorted": lambda: sorted_evidence_files(self.root),
            "documents": lambda: list(document_walk(self.root)),
            "scan": lambda: run_files_scan(self.root),
            "index": lambda: None,
        }
        for name, walk in walks.items():
            with self.subTest(name), closed(folder):
                enable_evidence_path_cache(self.root if name == "index" else None)
                try:
                    walk()
                    scope = current_scope()
                    if name == "index" and scope.index is None:
                        continue
                    self.assertEqual(scope.unopened_folders, {str(folder): "열 권한이 없음"})
                finally:
                    disable_evidence_path_cache(self.root if name == "index" else None)

    def test_what_is_no_folder_of_the_evidence(self) -> None:
        self.assertIsNone(unopened_reason(self.root / "gone", FileNotFoundError()))
        self.assertIsNone(unopened_reason(self.root / "note.txt", NotADirectoryError()))
        self.assertEqual(unopened_reason(self.root, FileNotFoundError()), "경로가 너무 길어 열지 못함")
        self.assertEqual(unopened_reason(self.root, OSError(errno.EIO, "read")), "폴더를 읽는 중 오류가 남")
        with patch("rapidtriage.core.link_safe_walk.lstat_is_link", return_value=True):
            self.assertIsNone(unopened_reason(self.root, PermissionError()))


class DamagedListTests(unittest.TestCase):
    """Damage where the list of files is stored."""

    def test_the_words_for_the_file_list(self) -> None:
        for path, stream, name in (("$MFT", "$DATA", "$MFT(NTFS의 파일 목록)"), ("DOCS", "directory", "폴더 DOCS"), ("", "directory", "최상위 폴더")):
            with self.subTest(name):
                row = {"cause": "chunk-checksum", "path": path, "mft_segment": 0, "stream": stream, "deleted": False, "damaged_bytes": 512}
                (note,) = container_damage_notes({"damaged_sector_count": 1, "sector_size_bytes": 512, "affected_streams": [row], "affected_stream_count": 1})
                self.assertIn(f"그 자리에 파일 목록이 있습니다: {name}. 이미지에 있던 파일이 결과에서 빠졌을 수 있으며", note)
                self.assertNotIn("내용이 있는 파일", note)

    def test_the_damaged_folder_of_a_card_is_named(self) -> None:
        from tests.test_missing_evidence_in_reports import (
            _DamagedMedia,
            native_extraction,
        )

        card = FatBuilder(16, 5000)
        folder = card.mkdir(card.root, "DOCS")
        card.add(folder, "PLAN.DOC", b"plan" * 500)
        volume = card.image()
        at = volume.index(b"P\0L\0A\0N\0") // 512
        log = SimpleNamespace(damaged_sectors=lambda: [(at, 1)], container=SimpleNamespace(acquisition_errors=[], problem=""), unknown_chunks=0)
        with tempfile.TemporaryDirectory() as temporary, patch.object(_DamagedMedia, "damage", log), patch.object(native_extraction, "RawMediaHandle", _DamagedMedia):
            source = Path(temporary) / "card.dd"
            source.write_bytes(volume)
            report = e01_native.extract_e01_native(source, [source], Path(temporary) / "fs", raw=True)["container_damage"]
        self.assertEqual([(row["path"], row["stream"], row["damaged_bytes"]) for row in report["affected_streams"]], [("DOCS", "directory", 512)])

    def test_only_the_parts_that_were_read_are_checked(self) -> None:
        (note,) = unchecked_damage_notes({"chunk_check": "chunks-read"})
        self.assertIn("읽은 부분만 확인했습니다", note)


@unittest.skipIf(SUPERUSER, "the superuser reads every file")
class RefusedFileTests(RunCase):
    def run_refused(self, *refused: Path) -> tuple[dict[str, Any], str]:
        """A whole run while the given files cannot be opened."""
        from rapidtriage.core.run import run_triage_mode

        output = self.base / "out"
        with contextlib.ExitStack() as held:
            for path in refused:
                held.enter_context(unreadable(path))
            summary = run_triage_mode(self.root, mode="fraud", output_dir=output, case_db=False)
        return summary, (output / "rapidtriage-run-report.md").read_text(encoding="utf-8")

    def partial_tasks(self, summary: dict[str, Any]) -> list[str]:
        from rapidtriage.core.run.plan import iter_tasks

        return [str(task["id"]) for task in iter_tasks(summary["plan"]) if task["status"] == "partial"]

    def test_only_the_step_that_needs_a_file_is_partial(self) -> None:
        text = self.put("Users/kim/Documents/memo.txt", b"memo " * 900)
        other = self.put("Users/kim/Documents/data.xyz", b"data " * 900)
        prefetch = self.put("Windows/Prefetch/SAMPLE.EXE-1A2B3C4D.pf", v23_prefetch())
        summary, report = self.run_refused(text, other, prefetch)
        self.assertEqual(self.partial_tasks(summary), ["windows-prefetch", "docs"])
        self.assertIn("memo.txt", report)
        self.assertIn("data.xyz", report)
        self.assertNotIn("Errno", report)
        self.assertNotIn(str(self.root), report[report.index("결과에 영향을 주는 것") : report.index("찾은 자료")])
        self.assertNotIn("이상 없음", report)
        if os.name == "nt":
            self.assertIn("다른 프로그램이나 Windows가", report)
            self.assertNotIn("관리자 권한으로", report)

    def test_the_pictures_after_a_refused_one_are_still_read(self) -> None:
        paths = [self.put(f"Pictures/{name}.jpg", b"\xff\xd8\xff\xe0" + name.encode() * 3000) for name in "abc"]
        with unreadable(paths[1]):
            payload = run_artifact_collection(self.root, kind="media-image", use_cache=False)
        self.assertEqual([Path(row["path"]).name for row in payload["artifacts"]], ["a.jpg", "b.jpg", "c.jpg"])
        self.assertEqual(payload["artifacts"][1]["artifact_type"], "collection-error")

    def test_who_needs_a_file(self) -> None:
        for name, needed, passing in (
            ("Users/kim/NTUSER.DAT", "windows-registry", "media-player"),
            (LOG, "eventlog", "windows-filesystem"),
            ("a/letter.eml", "email", "cloud-export"),
            ("a/data.xyz", "linux-system", "windows-filesystem"),
        ):
            with self.subTest(name):
                self.assertEqual((needs_file(needed, Path(name)), needs_file(passing, Path(name))), (True, False))


class WordsTests(unittest.TestCase):
    def test_a_refused_file_is_not_shown_as_a_system_error(self) -> None:
        for recorded, words in (
            ("[Errno 13] Permission denied: 'D:\\\\e\\\\한글.zip'", "열 권한이 없거나 다른 프로그램이 쓰는 중"),
            ("[WinError 32] 다른 프로세스가 파일을 사용 중입니다", "열 권한이 없거나 다른 프로그램이 쓰는 중"),
            ("[Errno 5] Input/output error", "읽는 중 입출력 오류"),
            ("BadZipFile: File is not a zip file", "손상되었거나 형식이 맞지 않음"),
        ):
            with self.subTest(recorded):
                self.assertEqual(collector_errors.read_failure_text(recorded), words)

    @unittest.skipUnless(sys.platform == "win32", "sharing violations are of Windows")
    def test_a_file_that_another_program_holds(self) -> None:
        import _winapi

        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "held.txt"
            path.write_bytes(b"x")
            handle = _winapi.CreateFile(str(path), _winapi.GENERIC_READ, 0, 0, _winapi.OPEN_EXISTING, 0, 0)
            try:
                with self.assertRaises(PermissionError) as raised:
                    path.read_bytes()
                self.assertEqual(collector_errors.classify_collector_error(raised.exception), "locked")
            finally:
                _winapi.CloseHandle(handle)
        denied = PermissionError(errno.EACCES, "denied", "missing.txt")
        self.assertEqual(collector_errors.classify_collector_error(denied), "permission")

    def test_a_collector_that_a_refused_file_ends(self) -> None:
        refused = PermissionError(errno.EACCES, "denied", "D:\\e\\NTUSER.DAT")
        with patch.object(collector_errors, "held_by_another_program", return_value=True):
            entry = collector_errors.collector_error_entry(refused, kind="media-player", collector_name="media")
        self.assertEqual((entry["reason"], entry["path"]), ("locked", "D:\\e\\NTUSER.DAT"))
        shown = self.shown_error(entry)
        self.assertIn("NTUSER.DAT: 다른 프로그램이나 Windows가 쓰고 있어 열지 못한 파일.", shown)
        self.assertNotIn("권한", shown)

    def shown_error(self, entry: dict[str, object]) -> str:
        summary = {"steps": [{"name": "artifacts-media-player", "parser_error_count": 1}], "outputs": {"artifacts_media-player": "x"}}
        with patch.object(run_problems, "get_output_path"), patch.object(run_problems, "read_output_key", return_value=[entry]):
            (item,) = run_problems._parser_error_items(None, "run", summary, {})
        return item["message"]

    def test_the_place_in_the_evidence_replaces_the_place_on_the_disk(self) -> None:
        display = EvidenceDisplay("kim.E01", ("D:\\out\\_e01\\fs",))
        for text, shown in (
            ("D:\\out\\_e01\\fs\\Users\\Kim's x.db \u2014 x.db 손상", "kim.E01 › \\Users\\Kim's x.db \u2014 x.db 손상"),
            ("열지 못함: 'D:\\\\out\\\\_e01\\\\fs\\\\a.zip'", "열지 못함: 'kim.E01 › \\a.zip'"),
            ("D:\\out\\_e01\\fsx\\a.zip", "D:\\out\\_e01\\fsx\\a.zip"),
        ):
            with self.subTest(text):
                self.assertEqual(display.show_in(text), shown)

    def test_what_to_do_about_a_damaged_file(self) -> None:
        action = partial_result_failure([{"id": "eventlog", "label": "이벤트 로그", "status": "partial"}])["action"]
        self.assertIn("손상된 파일은 다시 처리해도 결과가 같으니", action)

    def test_an_image_with_damage_was_extracted_to_its_end(self) -> None:
        task = {"id": "image-extract", "status": "partial", "reason": REASON_DAMAGED_IMAGE, "message": "파일 333개 · 0.0 GB 추출"}
        summary = {
            "steps": [{"name": "image-extract", "status": "partial"}],
            "plan": {"outcome": "partial", "groups": [{"id": "prepare", "tasks": [task]}]}, "disclosures": {},
        }
        (line,) = [finding.text for finding in collect_disclosures(summary).affecting if finding.step == "image-extract"]
        self.assertTrue(line.startswith("이미지에서 읽을 수 있는 파일은 꺼냈으나"), line)

    def test_the_problem_list_names_a_file_once(self) -> None:
        note = "D:\\e\\System.evtx \u2014 System.evtx 이벤트 로그가 잘렸습니다."
        step = {
            "name": "artifacts-eventlog", "status": "failed_isolated", "parser_error_count": 1, "artifact_count": 3, "warning_level": "failed",
            "warning_messages": [f"eventlog: {note}"], "collection_notes": [note],
        }
        summary = {"root": "D:\\e", "steps": [step], "disclosures": {}}
        self.assertIn("System.evtx", " ".join(item["message"] for item in run_problems.summary_problem_items(summary)))
        self.assertNotIn("System.evtx", " ".join(item["message"] for item in run_problems._beside_parser_errors(summary)))


class DocumentTests(RunCase):
    def test_encrypted_and_cut_documents_are_named(self) -> None:
        whole = self.base / "whole.pdf"
        write_minimal_pdf(whole, "contract text")
        data = whole.read_bytes()
        cases: tuple[tuple[str, bytes, str, bool], ...] = (
            ("whole.pdf", data, "ok", False),
            ("cut.pdf", data[: data.index(b"trailer")], "ok", True),
            ("broken.pdf", data[:40], "error", True),
            ("zeroed.pdf", bytes(600) + data[600:], "error", True),
            ("secret.pdf", data.replace(b"trailer << ", b"trailer << /Encrypt 9 0 R "), "encrypted", True),
        )
        for name, content, status, _listed in cases:
            with self.subTest(name):
                self.assertEqual(extract_document_text(self.put(f"docs/{name}", content), "pdf").status, status)
        summary, report = self.run_only("docs")
        listed = {Path(str(row["path"])).name for row in summary["disclosures"]["documents"]["unread_files"]["listed"]}
        self.assertEqual(listed, {name for name, _content, _status, shown in cases if shown})
        self.assertIn("읽지 못했거나 일부만 읽은 파일 4개", report)
        self.assertNotIn("스캔 이미지일 수 있음", report)

    def test_a_cut_compound_document(self) -> None:
        whole = sample_case.automatic_jump_list()
        for data, status in ((whole, "unsupported"), (whole[:1536], "error"), (bytes(4096), "error")):
            with self.subTest(status=status, size=len(data)):
                self.assertEqual(extract_document_text(self.put("docs/letter.doc", data), "doc").status, status)


class CoverAndSampleTests(RunCase):
    def test_the_lines_of_the_workbook_cover(self) -> None:
        self.put(LOG, DeclaredChunkRangeTests().two_chunk_file()[: HEADER + LOG_CHUNK + 2048])
        summary, _report = self.run_only("eventlog")
        (line,) = [line for line in lacking_evidence(summary) if "System.evtx" in line]
        self.assertIn("이벤트 로그가 잘렸거나", line)
        self.assertNotIn(str(self.root), line)

    def test_the_sample_case_has_no_damaged_file(self) -> None:
        sample = Path(str(sample_case.create_sample_case(self.base / "sample")["evidence_root"]))
        with zipfile.ZipFile(next(sample.rglob("evidence-bundle.zip"))) as archive:
            self.assertIsNone(archive.testzip())
        run: Callable[..., dict[str, Any]] = run_artifact_collection
        for kind in ("recent-files", "generic-documents", "email", "browser", "windows-filesystem"):
            with self.subTest(kind):
                self.assertEqual(run(sample, kind=kind, use_cache=False)["parser_errors"], [])


if __name__ == "__main__":
    unittest.main()
