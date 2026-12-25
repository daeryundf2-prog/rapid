"""Case reports state what the run recorded: builds, engines, source hash, limits, incomplete collectors."""

from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock
from xml.etree import ElementTree as ET

from rapidtriage.core.audit import write_audit_record
from rapidtriage.core.case_report import (
    build_case_report_markdown,
    write_case_report_exports,
)
from rapidtriage.core.report_run_record import (
    RUN_AUDIT_NAME,
    UNKNOWN,
    load_run_audit,
    load_run_records,
)

TEMPLATES = ("legal-handoff", "executive-summary", "technical-appendix", "hash-only", "korean-expert")
IMAGE = "D:\\evidence\\pc.E01"
BUILD = {
    "version": "9.8.7",
    "python_version": "3.11.0",
    "package_source_sha256": "c" * 64,
    "native_engines": [
        {"engine": "evtx", "label": "EVTX", "selected": "rust", "executed": "python",
         "executed_fallback_reason": "bad chunk", "executed_fallback_count": 2},
        {"engine": "registry", "label": "레지스트리", "selected": "rust", "executed": None, "fallback_reason": ""},
    ],
}
AUDIT = {
    "command": "run",
    "provenance": {
        "options": {"tool_build": BUILD},
        "input_files": [{"label": "image-source", "path": IMAGE, "sha256": "d" * 64}],
    },
}
SUMMARY = {
    "command": "run",
    "mode": "hacking",
    "root": IMAGE,
    "source": {"type": "e01", "source_path": IMAGE, "analysis_root": "D:\\work\\extracted"},
    "safety": {"read_only": False},
    "resource_caps": {"max_extract_size_bytes": 0, "max_file_count": 50, "memory_cap_bytes": 1024},
    "disclosures": {"missing_tools": {}, "caps": {"artifacts-eventlog": ["summary.truncated"]},
                    "timezone": {"evidence_timezone": {"name": "Korea Standard Time", "utc_offset": "+09:00"}}},
    "steps": [
        {"name": "files", "status": "completed", "warning_level": "none"},
        {"name": "artifacts-eventlog", "status": "completed", "artifact_count": 5000, "warning_level": "warning",
         "warning_messages": ["상한/절단 적용 — 결과가 전수가 아님: summary.truncated"]},
        {"name": "artifacts-windows-registry", "status": "failed_isolated", "artifact_count": 3, "parser_error_count": 4,
         "warning_level": "warning", "warning_messages": ["hive | SYSTEM: 손상된 셀"]},
        {"name": "artifacts-browser", "status": "skipped", "warning_messages": [], "plan_reason": "사용자가 건너뜀"},
    ],
}


def report(summary: dict, audit: dict | None, template: str, **manifest: object) -> str:
    return build_case_report_markdown(
        run_summary=summary, run_audit=audit, case_payload={}, submission_manifest=manifest, metadata={"template": template}
    )


class RunRecordInReportTests(unittest.TestCase):
    def test_every_template_and_format_names_the_build_the_source_and_the_incomplete_collectors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for template in TEMPLATES:
                paths = write_case_report_exports(report(SUMMARY, AUDIT, template), Path(tmp) / template / "report.md")
                with zipfile.ZipFile(paths["docx"]) as archive:
                    document = ET.fromstring(archive.read("word/document.xml"))
                texts = {
                    "md": Path(paths["md"]).read_text(encoding="utf-8"),
                    "html": Path(paths["html"]).read_text(encoding="utf-8"),
                    "docx": "\n".join(node.text or "" for node in document.iter() if node.tag.endswith("}t")),
                }
                for name, text in texts.items():
                    with self.subTest(template=template, format=name):
                        for expected in ("9.8.7", "c" * 64, "d" * 64, "UTC+09:00", "bad chunk", "EVTX 엔진은 처리 중 2회 다른 엔진으로",
                                         "상한에 걸려 일부만 남겼습니다", "일부 읽지 못함(4건)", "사용자가 건너뜀"):
                            self.assertIn(expected, text)
                        self.assertNotIn("summary.truncated", text)
                for name in ("html", "docx"):
                    self.assertNotIn("|---|", texts[name])
                    self.assertIn("hive | SYSTEM: 손상된 셀", texts[name])

    def test_missing_records_are_written_as_unknown(self) -> None:
        for template in TEMPLATES:
            with self.subTest(template=template):
                text = report({}, None, template)
                for label in ("분석 프로그램", "프로그램 해시", "Python", "처리 엔진", "SHA-256", "증거 원본"):
                    self.assertIn(f"| {label} | {UNKNOWN} |", text)
                self.assertIn(f"단계별 처리 기록: {UNKNOWN}", text)

    def test_a_large_image_without_a_digest_is_unknown_not_dropped(self) -> None:
        summary = {**SUMMARY, "source": {**SUMMARY["source"], "source_integrity": {"path": IMAGE, "sha256": None}}}
        text = report(summary, {"command": "run", "provenance": {"options": {}}}, "legal-handoff")
        self.assertIn(f"| SHA-256 | {UNKNOWN} |", text)
        self.assertIn("계산한 해시가 없어", text)

    def test_the_audit_is_read_without_its_output_list(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "rapidtriage-run-summary.json").write_text(json.dumps(SUMMARY), encoding="utf-8")
            self.assertIsNone(load_run_audit(folder))
            written = write_audit_record(
                folder / RUN_AUDIT_NAME, command="run", options={"tool_build": BUILD},
                output_files=[("summary", folder / "rapidtriage-run-summary.json")],
            )
            summary, audit = load_run_records(folder / "rapidtriage-run-summary.json")
            self.assertEqual(summary["mode"], "hacking")
            self.assertEqual(audit["provenance"], written["provenance"])
            (folder / RUN_AUDIT_NAME).write_text('{\n  "command": "run",\n', encoding="utf-8")
            self.assertIsNone(load_run_audit(folder))

    def test_the_audit_is_read_past_a_long_media_hash_list(self) -> None:
        media = [{"path": f"/extracted/DCIM/IMG_{index:06d}.JPG", "algorithms": ["sha256", "phash"]} for index in range(200)]
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            written = write_audit_record(
                folder / RUN_AUDIT_NAME, command="run", options={"tool_build": BUILD}, media_hash_files=media,
            )
            with mock.patch("rapidtriage.core.report_run_record.RUN_AUDIT_HEAD_MAX_BYTES", 4096):
                audit = load_run_audit(folder)
        self.assertIsNotNone(audit)
        expected = {key: value for key, value in written["provenance"].items() if key != "media_hash_files"}
        self.assertEqual(audit["provenance"], expected)
        self.assertEqual(audit["provenance"]["options"]["tool_build"]["version"], "9.8.7")


class ExpertReportFactTests(unittest.TestCase):
    def test_handling_sentences_follow_the_record(self) -> None:
        recorded = report(SUMMARY, AUDIT, "korean-expert")
        self.assertIn("E01 이미지에서 파일을 추출하고, 추출한 사본을 분석한 것으로 기록되어 있습니다.", recorded)
        self.assertIn("읽기 전용 실행 옵션은 켜지 않고 실행했습니다.", recorded)
        silent = report({}, None, "korean-expert")
        self.assertIn("읽기 전용 실행 옵션의 기록은 없습니다.", silent)
        self.assertIn("같은 조건으로 재현할 수 있는지 확인할 수 없습니다", silent)


if __name__ == "__main__":
    unittest.main()
