"""Damaged, cut and unread evidence is named in the automatic report, the submission report and the problem list."""

from __future__ import annotations

import base64
import json
import os
import random
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any, ClassVar
from unittest.mock import patch

from openpyxl import load_workbook

from rapidtriage.api.app.run_problems import summary_problem_items
from rapidtriage.core import e01_native
from rapidtriage.core.artifact_export import (
    ArtifactTypeSource,
    build_artifact_export_workbook,
)
from rapidtriage.core.artifacts import run_artifact_collection
from rapidtriage.core.case_report import (
    build_case_report_markdown,
    write_case_report_exports,
)
from rapidtriage.core.e01_native import extraction as native_extraction
from rapidtriage.core.report_codes import CUT_FIELDS, limit_sentence
from rapidtriage.core.report_disclosures import collect_disclosures
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.run.plan import iter_tasks
from rapidtriage.core.run_report import build_run_report
from rapidtriage.core.timeline.stats import TimelineStats
from tests.browser_cache_fixtures import PAGE_SIZE, ese_database, sample_webcache
from tests.disc_volume_gen import STAMP, UdfDisc
from tests.evtx_engine_corpus import build_edge_corpus
from tests.ewf_writer import CHUNK, ewf_segments
from tests.fat_volume_gen import FatBuilder
from tests.report_pdf_reader import ReadPdf
from tests.test_d12_eventlog import (
    CHUNK as LOG_CHUNK,
)
from tests.test_d12_eventlog import (
    HEADER,
    DeclaredChunkRangeTests,
)
from tests.test_d12_recent_prefetch import v23_prefetch
from tests.test_d12_registry import small_hive
from tests.test_d12_srum import ESE_PAGE
from tests.test_windows_edb_rows import clean, columns
from tests.windows_artifact_fixtures import _minimal_ese_database_with_catalog

SECTOR = 512
ONLY = ("eventlog", "windows-registry", "windows-prefetch", "email", "email-clients", "docs", "image-extract")


class RunCase(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.root = self.base / "evidence"
        self.root.mkdir()

    def put(self, name: str, data: bytes) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def run_only(self, *tasks: str, source: Path | None = None) -> tuple[dict[str, Any], str]:
        """The summary and the automatic report of a run that skips every collector but ``tasks``."""
        from rapidtriage.core.run.plan import build_run_plan

        plan = build_run_plan(mode="fraud")
        kept = {"timeline", *tasks}
        skipped = [task["id"] for task in iter_tasks(plan) if task.get("type") == "provider" and task["id"] not in kept]
        output = self.base / f"out-{len(list(self.base.iterdir()))}"
        summary = run_triage_mode(
            source or self.root, mode="fraud", output_dir=output, case_db=False,
            skip_tasks=[*skipped, *(name for name in ("docs", "files") if name not in kept)],
        )
        return summary, (output / "rapidtriage-run-report.md").read_text(encoding="utf-8")


def status_of(summary: dict[str, Any], task_id: str) -> str:
    return next(str(task["status"]) for task in iter_tasks(summary["plan"]) if task["id"] == task_id)


def outcome_of(report: str) -> str:
    return next(line for line in report.splitlines() if line.startswith("| 처리 결과 |"))


class CutLogTests(RunCase):
    def test_a_log_without_its_last_part_is_not_called_a_shortened_value(self) -> None:
        whole = DeclaredChunkRangeTests().two_chunk_file()
        for data, expected in ((whole, "completed"), (whole[: HEADER + LOG_CHUNK + 2048], "partial")):
            with self.subTest(expected=expected):
                self.put("Windows/System32/winevt/Logs/System.evtx", data)
                summary, report = self.run_only("eventlog")
                self.assertEqual(status_of(summary, "eventlog"), expected)
                self.assertNotIn("긴 값", report)
                self.assertEqual("System.evtx 이벤트 로그가 잘렸거나" in report, expected == "partial")
                self.assertEqual("일부 완료" in outcome_of(report), expected == "partial")
                self.assertNotIn("사유 없음", report)
                problems = " ".join(item["message"] for item in summary_problem_items(summary))
                self.assertEqual("System.evtx 이벤트 로그가 잘렸거나" in problems, expected == "partial")
                submitted = build_case_report_markdown(run_summary=summary, case_payload={}, submission_manifest={})
                limits = submitted[submitted.index(". 한계") : submitted.index("결론 및 의견")]
                self.assertEqual("System.evtx 이벤트 로그가 잘렸거나" in limits, expected == "partial")

    def test_a_log_whose_records_are_overwritten_in_the_middle(self) -> None:
        whole = build_edge_corpus()["inactive-chunks.evtx"]
        zeroed = whole[: HEADER + 32_768] + bytes(32_768) + whole[HEADER + LOG_CHUNK :]
        for data, status in ((whole, "completed"), (zeroed, "unreadable-partial")):
            with self.subTest(status=status):
                self.put("Windows/System32/winevt/Logs/System.evtx", data)
                payload = run_artifact_collection(self.root, kind="eventlog", use_cache=False)
                self.assertEqual(payload["summary"]["collection_status"], status)
                (log,) = [row["details"] for row in payload["artifacts"] if row["artifact_type"] == "eventlog-file"]
                self.assertEqual(log["native_live_record_count"] + log["native_missing_record_count"], 131)
                self.assertEqual(log["native_missing_record_count"] > 0, status != "completed")

    def test_half_a_registry_hive_and_a_cut_prefetch_file(self) -> None:
        prefetch = v23_prefetch()
        self.put("Users/kim/NTUSER.DAT", small_hive()[:4096 + 1024])
        self.put("Windows/Prefetch/SAMPLE.EXE-1A2B3C4D.pf", prefetch[: len(prefetch) - 40])
        self.put("Windows/Prefetch/OTHER.EXE-1A2B3C4D.pf", prefetch[:100])
        summary, report = self.run_only("windows-registry", "windows-prefetch")
        self.assertEqual([status_of(summary, name) for name in ("windows-registry", "windows-prefetch")], ["partial", "partial"])
        for text in ("NTUSER.DAT 레지스트리 하이브가 잘렸거나", "SAMPLE.EXE-1A2B3C4D.pf 프리패치 파일이 잘려", "OTHER.EXE-1A2B3C4D.pf 프리패치 파일이 잘려"):
            self.assertIn(text, report)
        self.assertNotIn("긴 값", report)


class CutFlagTests(unittest.TestCase):
    """Every flag a collector sets says what is missing; none is called a long value unless it is one."""

    LOSSES: ClassVar[dict[str, str]] = {
        "eventlog-file.native_records_truncated": "이벤트 로그 파일 1개는",
        "registry-hive.hive_incomplete": "레지스트리 하이브 1개는",
        "prefetch-file.prefetch_incomplete": "프리패치 파일 1개는",
        "srum-database.schema_rows_truncated": "SRUM 파일 1개는",
        "filesystem.record_limit_reached": "파일시스템 기록 파일 1개는",
        "email-message.message_incomplete": "메일 1통은 중간에서 끝나",
        "email-message.message_bytes_truncated": "메일 1통은 크기 상한까지만",
        "bits.scan_truncated": "상한까지만 읽은 자료가 있어",
        "email-message.attachments_truncated": "목록의 앞부분만",
        "brand.new_truncated": "내용의 일부만 결과에 있습니다",
    }

    def said(self, flags: dict[str, int], **more: object) -> str:
        disclosure = {"rows_with_truncation": sum(flags.values()), "flag_counts": flags, **more}
        step = {"name": "artifacts-email", "status": "completed", "artifact_count": 1}
        found = collect_disclosures({"steps": [step], "disclosures": {"input_row_truncation": {"by_step": {"artifacts-email": disclosure}}}})
        return " ".join(finding.text for finding in found.affecting)

    def test_each_kind_of_loss_has_its_own_sentence(self) -> None:
        for flag, text in self.LOSSES.items():
            with self.subTest(flag=flag):
                said = self.said({flag: 1})
                self.assertIn(text, said)
                self.assertNotIn("긴 값", said)
        both = self.said({"email-message.body_truncated": 2, "eventlog-file.native_records_truncated": 1})
        self.assertIn("긴 값의 일부만", both)
        self.assertIn("메일 본문 2건", both)
        self.assertNotIn("3건", both)

    def test_a_step_code_does_not_claim_a_long_value(self) -> None:
        self.assertNotIn("긴 값", limit_sentence("row-truncation:eventlog") or "")
        self.assertNotIn("긴 값", " ".join(CUT_FIELDS.values()))

    def test_flags_that_were_not_counted_before(self) -> None:
        for flag in ("line_cap_reached", "origin_cap_reached", "hive_incomplete", "truncated_by_cap", "string_limit_reached"):
            stats = TimelineStats()
            stats.observe_row_truncation("kind", "type", {flag: True})
            with self.subTest(flag=flag):
                self.assertEqual(stats.row_truncation_disclosure().get("kind", {}).get("flag_counts"), {f"type.{flag}": 1})

    def test_a_limit_of_the_program_is_named_with_its_counts_and_the_step_stays_complete(self) -> None:
        stats = TimelineStats()
        stats.observe_row_truncation("windows-filesystem", "mft-file", {
            "scan_truncated": True, "record_limit_reached": True, "native_record_count": 5000, "record_total": 312_064,
        })
        stats.observe_row_truncation("windows-filesystem", "usn-journal-file", {"scan_truncated": True, "native_record_count": 5000})
        row_truncation = stats.row_truncation_disclosure()["windows-filesystem"]
        summary = {
            "steps": [{"name": "artifacts-windows-filesystem", "status": "completed", "artifact_count": 9}],
            "plan": {"outcome": "complete", "groups": [{"tasks": [{"id": "windows-filesystem", "status": "completed"}]}]},
            "disclosures": {"input_row_truncation": {"by_step": {"artifacts-windows-filesystem": row_truncation}}},
        }
        outcome = outcome_of(build_run_report(summary))
        self.assertNotIn("전부 완료", outcome)
        self.assertIn("$MFT(312,064건 중 5,000건)", outcome)
        self.assertIn("$UsnJrnl(5,000건까지, 전체 수는 확인하지 않음)", outcome)
        self.assertNotIn("일부 완료", outcome)
        submitted = build_case_report_markdown(run_summary=summary, case_payload={}, submission_manifest={})
        self.assertIn("$MFT(312,064건 중 5,000건)", submitted)


class _DamagedMedia(e01_native.media.RawMediaHandle if hasattr(e01_native, "media") else native_extraction.RawMediaHandle):
    """A raw image that behaves as an E01 with one damaged chunk and unread sectors at the acquisition."""

    damage: Any = None

    def get_bytes_per_sector(self) -> int:
        return SECTOR


class DamagedVolumeTests(unittest.TestCase):
    """The FAT and disc readers name the files on damaged parts, as the NTFS reader does."""

    def extract(self, volume: bytes, damaged: tuple[int, int], unread: tuple[int, int]) -> list[tuple[object, ...]]:
        container = SimpleNamespace(acquisition_errors=[unread], problem="")
        log = SimpleNamespace(damaged_sectors=lambda: [damaged], container=container, unknown_chunks=0)
        with tempfile.TemporaryDirectory() as temporary, patch.object(_DamagedMedia, "damage", log), patch.object(
            native_extraction, "RawMediaHandle", _DamagedMedia
        ):
            source = Path(temporary) / "card.dd"
            source.write_bytes(volume)
            result = e01_native.extract_e01_native(source, [source], Path(temporary) / "fs", raw=True)
        report = result["container_damage"]
        self.assertEqual(report["affected_stream_count"], len(report["affected_streams"]))
        return [(row["cause"], row["path"], row["deleted"], row["damaged_bytes"]) for row in report["affected_streams"]]

    def test_fat_files(self) -> None:
        card = FatBuilder(16, 5000)
        folder = card.mkdir(card.root, "DOCS")
        content = {name: random.Random(name).randbytes(100_000) for name in ("PLAN.DOC", "OLD.DOC", "FINE.DOC")}
        card.add(folder, "PLAN.DOC", content["PLAN.DOC"])
        card.add(folder, "FINE.DOC", content["FINE.DOC"])
        card.add(folder, "OLD.DOC", content["OLD.DOC"], deleted=True)
        volume = card.image()
        at = {name: volume.index(data[:4096]) // SECTOR for name, data in content.items()}
        found = self.extract(volume, (at["PLAN.DOC"] + 64, 64), (at["OLD.DOC"] + 3, 2))
        self.assertEqual(found, [("chunk-checksum", "DOCS/PLAN.DOC", False, 64 * SECTOR), ("acquisition-error", "DOCS/OLD.DOC", True, 2 * SECTOR)])

    def test_disc_files(self) -> None:
        content = random.Random(1).randbytes(60_000)
        disc = UdfDisc("evidence")
        disc.session({"a.docx": content, "b.docx": b"b" * 9000})
        volume = disc.image()
        self.assertLess(STAMP.year, 2100)
        at = volume.index(content[:4096]) // SECTOR
        self.assertEqual(self.extract(volume, (0, 0), (at + 8, 16)), [("acquisition-error", "a.docx", False, 16 * SECTOR)])


class DamagedImageReportTests(unittest.TestCase):
    NOTE = "이미지를 만들 때 원본 매체의 16개 섹터를 읽지 못해 이미지의 그 자리는 0으로 채워져 있습니다."
    SUMMARY: ClassVar[dict[str, Any]] = {
        "source": {
            "type": "e01", "source_path": "D:/e/disc.E01", "analysis_root": "D:/out/_e01/fs",
            "recovered_root_manifest": {"container_damage": {"affected_streams": [
                {"cause": "acquisition-error", "path": "docs/plan.docx", "stream": "$DATA", "deleted": False, "damaged_bytes": 512},
            ]}},
        },
        "steps": [{"name": "docs", "status": "completed", "candidate_count": 1}],
        "silent_failure_detection": {"check_count": 4, "risk_check_count": 0},
        "disclosures": {"image_damage_notes": [NOTE]},
        "plan": {"outcome": "complete", "groups": []},
    }

    def test_the_automatic_report_and_every_format_of_the_submission_report(self) -> None:
        report = build_run_report(self.SUMMARY)
        self.assertIn(self.NOTE, report)
        self.assertNotIn("전부 완료", outcome_of(report))
        self.assertNotIn("이상 없음", report)
        markdown = build_case_report_markdown(run_summary=self.SUMMARY, case_payload={}, submission_manifest={})
        self.assertIn(self.NOTE, markdown[: markdown.index("## 부록 1")])
        with tempfile.TemporaryDirectory() as temporary:
            paths = write_case_report_exports(markdown, Path(temporary) / "rapidtriage-case-report.md")
            with zipfile.ZipFile(paths["docx"]) as archive:
                word = archive.read("word/document.xml").decode("utf-8")
            texts = [Path(paths["html"]).read_text(encoding="utf-8"), word, ReadPdf(Path(paths["pdf"]).read_bytes()).text]
        for text in texts:
            self.assertIn("16개 섹터를 읽지 못해", " ".join(text.split()))

    def test_the_hash_of_a_file_with_zeros_is_not_presented_as_that_of_the_original(self) -> None:
        item = {
            "bookmark_id": "B-1", "summary": "plan.docx", "review": {"status": "relevant"}, "reference": {"command": "files"},
            "evidence": {"path": "D:/out/_e01/fs/docs/plan.docx", "name": "plan.docx", "size": 9, "hashes": {"sha256": "a" * 64}},
        }
        markdown = build_case_report_markdown(run_summary=self.SUMMARY, case_payload={}, submission_manifest={"items": [item]})
        self.assertEqual(markdown.count("원본의 해시와 다를 수 있음"), 2)

    def test_the_hash_check_at_intake_says_what_it_read_as_zeros(self) -> None:
        intake = {"hash_status": "matched", "hash_compared_algorithm": "md5", "hashes": {"md5": "b" * 32}, "hash_reference": "ewf_embedded",
                  "hash_message": "EWF 내장 MD5 매체 해시 b / 계산값 b · 이미지를 만들 때 읽지 못한 섹터 16개(0으로 읽힘)"}
        markdown = build_case_report_markdown(run_summary=self.SUMMARY, case_payload={}, submission_manifest={}, intake_evidence=intake)
        (line,) = [line for line in markdown.splitlines() if line.startswith("| 해시 확인 |")]
        self.assertIn("일치합니다.", line)
        self.assertIn("이미지를 만들 때 읽지 못한 섹터 16개(0으로 읽힘)", line)


@unittest.skipIf(e01_native.pyewf is None, "pyewf is not installed")
class DamagedImageRunTests(RunCase):
    def test_a_run_over_a_damaged_card_and_over_one_with_unread_sectors_only(self) -> None:
        card = FatBuilder(16, 5000)
        content = random.Random(9).randbytes(300_000)
        card.add(card.root, "PLAN.BIN", content)
        volume = card.image()
        volume += bytes(-len(volume) % CHUNK)
        at = volume.index(content[:4096])
        free = len(volume) // SECTOR - 40
        for name, options, texts in (
            ("chunk", {"damaged_chunk": at // CHUNK + 2}, ("64개 섹터가 손상되어", "PLAN.BIN")),
            ("sectors", {"read_errors": [(free, 16)]}, ("16개 섹터를 읽지 못해", "그 자리에 내용이 있는 파일은 찾지 못했습니다")),
            ("whole", {}, ()),
        ):
            with self.subTest(name), patch.dict(os.environ, {"RAPIDTRIAGE_E01_ENGINE": "native"}):
                image = self.base / f"{name}.E01"
                image.write_bytes(ewf_segments(volume, **options)[0])
                summary, report = self.run_only("files", source=image)
                self.assertEqual(status_of(summary, "image-extract"), "partial" if texts else "completed")
                self.assertEqual("일부 완료" in outcome_of(report), bool(texts))
                submitted = build_case_report_markdown(run_summary=summary, case_payload={}, submission_manifest={})
                for text in texts:
                    self.assertIn(text, report)
                    self.assertIn(text, submitted[: submitted.index("## 부록 1")])


class UnreadFileNameTests(RunCase):
    def test_the_report_names_the_documents_that_could_not_be_read(self) -> None:
        archive = self.base / "whole.docx"
        with zipfile.ZipFile(archive, "w") as stream:
            stream.writestr("word/document.xml", "<w:document/>" * 200)
        data = archive.read_bytes()
        for number in range(23):
            self.put(f"docs/cut{number:02}.docx", data[: len(data) // 2])
        summary, report = self.run_only("docs")
        self.assertIn("읽지 못한 파일 23개: ", report)
        self.assertIn("cut00.docx (손상되었거나 형식이 맞지 않음)", report)
        self.assertIn("외 18개. 전체 목록은 처리 결과 폴더의 rapidtriage-docs.json에 있습니다.", report)
        listed = report[report.index("### 읽지 못한 파일") :]
        self.assertIn("cut19.docx", listed)
        self.assertNotIn("cut20.docx", listed)
        self.assertIn("그 밖에 3개가 더 있습니다.", listed)
        self.assertNotIn("전부 완료", outcome_of(report))


def mail(number: int, attachment: bytes) -> bytes:
    text = base64.encodebytes(attachment).decode()
    return (
        f"From s{number}@example.com Mon Mar 23 10:00:00 2015\nFrom: s{number}@example.com\nTo: kim@example.com\nSubject: MAIL{number}\n"
        f'Message-ID: <m{number}@example.com>\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary="B{number}"\n\n--B{number}\n'
        f"Content-Type: text/plain\n\nbody {number}\n--B{number}\nContent-Type: application/octet-stream\n"
        f'Content-Disposition: attachment; filename="a{number}.bin"\nContent-Transfer-Encoding: base64\n\n{text}--B{number}--\n\n'
    ).encode()


ATTACHMENT = random.Random(5).randbytes(12_000)


class CutMailTests(RunCase):
    def rows(self, kind: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        payload = run_artifact_collection(self.root, kind=kind, use_cache=False)
        return payload, [row["details"] for row in payload["artifacts"] if row["artifact_type"] == "email-message"]

    def test_a_mailbox_that_stops_inside_an_attachment(self) -> None:
        last = mail(2, ATTACHMENT)
        for removed in range(1, 5):
            with self.subTest(removed=removed):
                kept = last[: len(last) // 2 - removed]
                self.put("Mail/cut.mbox", mail(1, ATTACHMENT) + kept)
                payload, (whole, cut) = self.rows("email")
                self.assertNotIn("message_incomplete", whole)
                self.assertNotIn("incomplete", whole["attachments"][0])
                self.assertTrue(cut["message_incomplete"])
                (attachment,) = cut["attachments"]
                self.assertEqual((attachment["incomplete"], attachment["hash_scope"]), (True, "available-part"))
                self.assertIn("SHA-256은 남아 있는 부분의 값", attachment["incomplete_note_ko"])
                encoded = b"".join(kept[kept.rindex(b"\n\n") :].split())
                self.assertEqual(attachment["size"], len(ATTACHMENT[: attachment["size"]]))
                self.assertIn(attachment["size"], range(len(encoded) * 3 // 4 - 2, len(encoded) * 3 // 4 + 1))
                self.assertEqual(payload["summary"]["collection_status"], "unreadable-partial")

    def test_a_mailbox_that_stops_inside_the_headers_and_a_whole_one(self) -> None:
        self.put("Mail/cut.mbox", mail(1, b"x") + mail(2, b"y")[:110])
        payload, (_whole, cut) = self.rows("email")
        self.assertTrue(cut["message_incomplete"])
        self.assertEqual(payload["summary"]["collection_status"], "unreadable-partial")
        self.put("Mail/cut.mbox", mail(1, b"x") + mail(2, b"y"))
        payload, whole = self.rows("email")
        self.assertEqual([row for row in whole if "message_incomplete" in row or "attachments_incomplete" in row], [])
        self.assertEqual(payload["summary"]["collection_status"], "completed")

    def test_a_thunderbird_folder(self) -> None:
        last = mail(2, ATTACHMENT)
        profile = "Users/kim/AppData/Roaming/Thunderbird/Profiles/ab.default"
        self.put(f"{profile}/prefs.js", b'user_pref("mail.accountmanager.accounts","account1");\n')
        self.put(f"{profile}/Mail/Local Folders/Inbox", mail(1, ATTACHMENT) + last[: len(last) // 2])
        self.put(f"{profile}/Mail/Local Folders/Inbox.msf", b"")
        payload, (whole, cut) = self.rows("email-clients")
        self.assertNotIn("message_incomplete", whole)
        self.assertTrue(cut["message_incomplete"])
        self.assertEqual(payload["summary"]["collection_status"], "unreadable-partial")
        attached = [row["details"] for row in payload["artifacts"] if row["artifact_type"] == "email-attachment"]
        self.assertEqual([row.get("incomplete") for row in attached], [None, True])

    def test_the_viewer_and_the_report(self) -> None:
        from rapidtriage.api.app.email.messages import (
            read_email_messages_with_diagnostics,
            summarize_email_message,
        )

        last = mail(2, ATTACHMENT)
        path = self.put("Mail/cut.mbox", mail(1, ATTACHMENT) + last[: len(last) // 2])
        sources, _diagnostics = read_email_messages_with_diagnostics(path, ".mbox")
        whole, cut = (summarize_email_message(source, index, source_path=path) for index, source in enumerate(sources, start=1))
        self.assertNotIn("message_incomplete", whole)
        self.assertTrue(cut["message_incomplete"] and cut["attachments"][0]["incomplete"])
        self.assertIn("남아 있는 부분의 값", cut["attachments"][0]["incomplete_note_ko"])
        _summary, report = self.run_only("email")
        self.assertIn("cut.mbox의 마지막 메일이 중간에서 끝납니다.", report)
        self.assertEqual(report.count("남아 있는 부분의 값"), 1)
        self.assertIn("일부 완료", outcome_of(report))


class UnhashedItemTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    def manifest(self, *rows: dict[str, Any]) -> dict[str, Any]:
        from rapidtriage.core.case import source_row_sha256
        from rapidtriage.core.schema_validation import load_schema, validate
        from rapidtriage.core.submission import build_submission_manifest

        source = self.root / "rapidtriage-files.json"
        source.write_text(json.dumps({"command": "files", "candidates": list(rows)}), encoding="utf-8")
        bookmarks = [
            {
                "bookmark_id": f"B-{index}", "summary": row["name"], "snapshot": {"path": row["path"]},
                "review": {"status": "relevant", "include_in_report": True},
                "reference": {"command": "files", "file": str(source), "pointer": f"/candidates/{index}", "row_sha256": source_row_sha256(row)},
            }
            for index, row in enumerate(rows)
        ]
        manifest = build_submission_manifest({"bookmarks": bookmarks}, allowed_roots=[self.root])
        validate(manifest, load_schema("submission-manifest.schema.json"))
        return manifest

    def lost(self, name: str = "계획.docx") -> dict[str, Any]:
        return {
            "path": str(self.root / "_deleted_mft" / f"7-{name}"), "name": f"7-{name}", "size": 0, "is_deleted": True, "categories": ["documents"],
            "time_origin": "listing", "fs_modified_at": "2015-03-23T18:38:46+00:00",
            "recovery": {"original_relative_path": f"docs/{name}", "original_size": 1234, "recovered_size": 0, "limitations": ["삭제된 파일입니다. 이름만 있습니다."]},
        }

    def test_a_deleted_file_without_content_is_listed_with_its_metadata(self) -> None:
        from rapidtriage.core.submission import missing_submission_message

        kept = self.root / "kept.txt"
        kept.write_text("kept", encoding="utf-8")
        manifest = self.manifest(self.lost(), {"path": str(kept), "name": "kept.txt", "categories": []})
        self.assertIsNone(missing_submission_message(manifest))
        self.assertEqual((manifest["summary"]["hashed_item_count"], len(manifest["items"])), (1, 2))
        report = build_case_report_markdown(run_summary={}, case_payload={}, submission_manifest=manifest)
        self.assertIn("내용을 복구하지 못해 해시를 계산할 내용이 없음", report)
        self.assertIn("1,234바이트", report)
        self.assertNotIn("복구한 사본을 분석했습니다", report)
        self.assertIn("2015-03-24 03:38:46 (KST", report)

    def test_a_file_that_does_not_open_is_listed_with_the_reason(self) -> None:
        locked = self.root / "locked.txt"
        locked.write_text("locked", encoding="utf-8")
        real = Path.open

        def refused(path: Path, *args: Any, **options: Any) -> Any:
            if path == locked:
                raise PermissionError(13, "Permission denied", str(path))
            return real(path, *args, **options)

        with patch.object(Path, "open", refused):
            manifest = self.manifest({"path": str(locked), "name": "locked.txt", "categories": []})
        report = build_case_report_markdown(run_summary={}, case_payload={}, submission_manifest=manifest)
        self.assertIn("보고서를 만들 때 파일을 열지 못함", report)
        self.assertIn("6바이트", report)
        self.assertNotIn("Errno", report)

    def test_evidence_that_is_gone_or_no_longer_the_same_still_stops_the_report(self) -> None:
        from rapidtriage.core.submission import missing_submission_message

        gone = {"path": str(self.root / "gone.txt"), "name": "gone.txt", "categories": [], "is_deleted": False}
        recovered = {**self.lost(), "recovery": {"recovered_size": 9, "original_size": 9}}
        for row in (gone, recovered):
            manifest = self.manifest(row)
            self.assertIn("없음", missing_submission_message(manifest) or "")
        with patch("rapidtriage.core.submission.matching_row_pointers", return_value=[]), patch(
            "rapidtriage.core.case.source_row_sha256", return_value="0" * 64
        ):
            from rapidtriage.core import submission

            reference = {"file": str(self.root / "rapidtriage-files.json"), "pointer": "/candidates/0", "command": "files", "row_sha256": "f" * 64}
            bookmark = {"bookmark_id": "B", "snapshot": {"path": self.lost()["path"]}, "review": {"include_in_report": True}, "reference": reference}
            changed = submission.build_submission_manifest({"bookmarks": [bookmark]}, allowed_roots=[self.root])
        self.assertEqual((changed["items"], len(changed["skipped"])), ([], 1))


class WorkbookCoverTests(unittest.TestCase):
    def test_the_cover_counts_values_that_the_results_hold_only_in_part(self) -> None:
        rows = [
            {"details.body_preview": "가" * 4000, "details.body_truncated": True},
            {"details.body_preview": "짧은 본문", "details.body_truncated": False},
            {"value": "x", "details": {"scan_truncated": True}},
        ]
        pairs = [("details.body_preview", "본문"), ("value", "값")]
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "export.xlsx"
            build_artifact_export_workbook(output, cover={}, type_sources=[ArtifactTypeSource("email-message", iter(rows), len(rows), pairs)])
            workbook = load_workbook(output)
            cover = {row[0]: row[1] for row in workbook["표지"].values if len(row) > 1}
            bodies = [row[0] for row in workbook["이메일"].values][2:]
            workbook.close()
        self.assertNotEqual(cover["긴 글자 잘림"], "없음")
        self.assertIn("2개", cover["긴 글자 잘림"])
        self.assertIn("증거 원본", cover["긴 글자 잘림"])
        self.assertTrue(str(bodies[0]).startswith("가" * 4000 + "…["))
        self.assertEqual(bodies[1], "짧은 본문")


class CutDatabaseTests(RunCase):
    """SRUM, search index and browser databases of which a page is not in the file."""

    def test_the_step_is_partial_and_the_database_is_named(self) -> None:
        items = [{"DocID": 1, "System_ItemUrl": "file:C:/1.txt"}]
        index = clean(ese_database([("SystemIndex_0A", columns(), items)]))
        browser, _expected = sample_webcache()
        cases = (
            ("windows-execution", "Windows/System32/sru/SRUDB.dat", _minimal_ese_database_with_catalog(), ESE_PAGE),
            ("windows-search-index", "ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.edb", index, PAGE_SIZE),
            ("browser", "Users/alice/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat", browser, PAGE_SIZE),
        )
        for kind, place, data, page in cases:
            for cut, expected in ((0, "completed"), (page, "unreadable-partial")):
                with self.subTest(kind=kind, cut=cut):
                    self.put(place, data[: len(data) - cut])
                    summary = run_artifact_collection(self.root, kind=kind, use_cache=False)["summary"]
                    self.assertEqual(summary["collection_status"], expected)
                    named = "페이지 1개를 읽지 못했습니다" in " ".join(summary.get("collection_notes") or ())
                    self.assertEqual(named, bool(cut))


class LoginLogTests(RunCase):
    def test_a_login_log_that_stops_inside_a_record(self) -> None:
        record = bytearray(384)
        struct.pack_into("<h", record, 0, 7)
        struct.pack_into("<ii", record, 340, 1_700_000_000, 0)
        self.put("etc/hostname", b"pc\n")
        self.put("var/log/wtmp", bytes(record) * 3 + bytes(record[:100]))
        payload = run_artifact_collection(self.root, kind="linux-system", use_cache=False)
        self.assertEqual(payload["summary"]["collection_status"], "unreadable-partial")
        self.assertIn("기록 중간에서 끝납니다", " ".join(payload["summary"]["collection_notes"]))


if __name__ == "__main__":
    unittest.main()
