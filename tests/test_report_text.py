"""Codes and recorded messages are printed in Korean by the reports, for new and for older runs."""

from __future__ import annotations

import re
import unittest

from rapidtriage.core.report_text import (
    MODE_LABELS,
    STEP_LABELS,
    detail_text,
    event_text,
    message_text,
    row_limits,
)
from rapidtriage.core.run.profiles import RUN_PROFILES
from rapidtriage.core.run.steps import (
    apply_silent_failure_verdicts,
    build_silent_failure_step,
    docs_index_warning_messages,
    docs_warning_messages,
    extract_warning_messages,
    files_warning_messages,
)
from rapidtriage.core.silent_failure import (
    ARTIFACT_TARGET_RULES,
    build_core_stage_checks,
    build_extract_gap_checks,
    build_parser_error_checks,
)


def recorded_messages() -> list[str]:
    """Every message the step rows and the missing-output checks can record for an empty or capped run."""
    checks = [
        *build_core_stage_checks({}, {}, {}),
        *build_core_stage_checks({"summary": {"candidate_count": 1, "match_count": 1}}, {}, {}),
        *build_parser_error_checks({"browser": {"summary": {"parser_error_count": 2}}}),
        *build_extract_gap_checks({"summary": {"selected_count": 1}}, {"summary": {"selected_count": 1}}, {}),
    ]
    rows: list[dict[str, object]] = [{"name": "timeline"}]
    apply_silent_failure_verdicts(rows, {"checks": checks})
    reasons = ("read-only", "dry-run", "max-file-count", "max-extract-size", "missing", "destination-exists")
    return [
        *(str(check["message"]) for check in checks),
        *(rule.description for rule in ARTIFACT_TARGET_RULES),
        *rows[0]["warning_messages"],
        *build_silent_failure_step({"status": "warning", "risk_check_count": 1, "check_count": 9})["warning_messages"],
        *docs_warning_messages({}),
        *docs_warning_messages({"summary": {"candidate_count": 1}}),
        *docs_index_warning_messages({}),
        *files_warning_messages({}),
        *files_warning_messages({"summary": {"scanned_file_count": 1}}),
        *extract_warning_messages(selected_count=0, extracted_count=0, skipped_count=0, skip_reason_counts={}),
        *extract_warning_messages(selected_count=2, extracted_count=0, skipped_count=2, skip_reason_counts=dict.fromkeys(reasons, 1)),
        *extract_warning_messages(selected_count=2, extracted_count=1, skipped_count=1, skip_reason_counts={}),
    ]


class ReportTextTests(unittest.TestCase):
    def test_every_recorded_message_is_printed_in_korean(self) -> None:
        for message in recorded_messages():
            with self.subTest(message=message):
                shown = message_text(message)
                self.assertRegex(shown, "[가-힣]")
                self.assertNotRegex(shown, r"\b[A-Za-z]+ [a-z]+ [a-z]+\b")
        self.assertEqual({profile.mode for profile in RUN_PROFILES.values()}, set(MODE_LABELS))

    def test_an_older_runs_english_messages_read_like_a_new_run(self) -> None:
        older = "무응답 실패 점검 eventlog-yield [warning]: {} (target_count=14, artifact_count=0)".format(
            "Windows event logs were present but no eventlog artifacts were emitted."
        )
        newer = f"누락 위험 점검: {ARTIFACT_TARGET_RULES[0].description} (target_count=14, artifact_count=0)"
        self.assertEqual(message_text(older), message_text(newer))
        self.assertIn("(대상 파일 14, 산출된 아티팩트 0)", message_text(newer))
        self.assertEqual(message_text("No email artifact rows were collected.", step="artifacts-email"), "수집된 행 없음")
        self.assertEqual(
            message_text("email parser reported 2 isolated error(s). 사유: 파일 손상 2건"),
            "파서 오류 2건(나머지 처리는 계속함). 사유: 파일 손상 2건",
        )
        self.assertEqual(message_text("No files were scanned. Check the evidence root or mounted-image path."), files_warning_messages({})[0])

    def test_unknown_and_evidence_text_is_kept(self) -> None:
        self.assertEqual(message_text("vendor said: No files"), "vendor said: No files")
        self.assertEqual(message_text("browser: 프로필 없음", step="artifacts-browser"), "프로필 없음")
        self.assertEqual(event_text("Artifact event: browser-history https://a.test/AI usage: x"),
                         "아티팩트 이벤트: browser-history https://a.test/AI usage: x")
        self.assertEqual(detail_text("target_count=14, other=2"), "대상 파일 14, other=2")

    def test_only_release_checks_of_rapid_are_left_out_of_a_rows_limits(self) -> None:
        self.assertEqual(
            row_limits(["usn-trusted-timeline-diff-required", "message-text-not-decoded", "known-answer-corpus-required"]),
            ["message-text-not-decoded"],
        )

    def test_step_labels_are_korean_or_a_product_name(self) -> None:
        latin_only = {code for code, text in STEP_LABELS.items() if not re.search("[가-힣]", text)}
        self.assertEqual(latin_only, {"windows-shellbags", "windows-prefetch", "android-apk"})


if __name__ == "__main__":
    unittest.main()
