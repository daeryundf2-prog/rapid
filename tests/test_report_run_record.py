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
                        for expected in ("9.8.7", "c" * 64, "d" * 64, "Korea Standard Time", "bad chunk", "실행 중 대체 2회",
                                         "summary.truncated", "artifacts-windows-registry", "일부 실패(파서 오류)", "사용자가 건너뜀"):
                            self.assertIn(expected, text)
                for name in ("html", "docx"):
                    self.assertNotIn("|---|", texts[name])
                self.assertIn("hive | SYSTEM: 손상된 셀", texts["docx"])
                self.assertIn("<td>hive | SYSTEM: 손상된 셀</td>", texts["html"])

    def test_missing_records_are_written_as_unknown(self) -> None:
        for template in TEMPLATES:
            with self.subTest(template=template):
                text = report({}, None, template)
                for label in ("분석에 쓴 Rapid 버전", "분석에 쓴 Rapid 소스 해시(SHA-256)", "원본 이미지 SHA-256", "처리 엔진과 대체 실행",
                              "증거 시스템 시간대", "추출 크기 상한", "단계별 상태"):
                    self.assertIn(f"- {label}: {UNKNOWN}", text)
                self.assertIn("결과가 전수라고 볼 수 없음", text)

    def test_a_large_image_without_a_digest_is_unknown_not_dropped(self) -> None:
        summary = {**SUMMARY, "source": {**SUMMARY["source"], "source_integrity": {"path": IMAGE, "sha256": None}}}
        audit = {"command": "run", "provenance": {"options": {}}}
        self.assertIn(f"- 원본 이미지 SHA-256 (`{IMAGE}`): {UNKNOWN}", report(summary, audit, "legal-handoff"))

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
        self.assertIn("E01 이미지 파일에서 추출한 파일을 분석한 것으로 기록됨", recorded)
        self.assertIn("읽기 전용 실행 옵션: 꺼짐으로 기록됨", recorded)
        self.assertIn("상한·절단이 적용된 단계가 있어 결과가 전수가 아님", recorded)
        silent = report({}, None, "korean-expert")
        self.assertIn("읽기 전용 실행 옵션: 기록이 없어 알 수 없음", silent)
        self.assertIn("기록이 없어 같은 조건의 재현을 보장할 수 없음", silent)
        for text in (recorded, silent):
            for claim in ("읽기 전용으로 처리하였으며", "외부 전송 없음", "신뢰 도구 대조 기록에 근거한다"):
                self.assertNotIn(claim, text)

    def test_a_cut_evidence_table_says_so_and_the_appendix_has_every_item(self) -> None:
        items = [{"path": f"/e/{number}.txt", "sha256": f"{number:064x}"} for number in range(1, 53)]
        text = report(SUMMARY, AUDIT, "korean-expert", items=items)
        self.assertIn("전체 `52`건 중 앞의 `50`건만 표시", text)
        self.assertNotIn("| 51 |", text)
        self.assertIn(f"52. `/e/52.txt` — `{52:064x}`", text)
        self.assertNotIn("건만 표시", report(SUMMARY, AUDIT, "korean-expert", items=items[:50]))


if __name__ == "__main__":
    unittest.main()
