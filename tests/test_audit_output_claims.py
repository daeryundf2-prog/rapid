"""Machine-readable outputs may claim only what a check of this output has shown.

Source: ISO/IEC 17025:2017 7.2.2 and SWGDE "Requirements for Report Writing in Digital
and Multimedia Forensics": a result is reported as validated only when the validation
was carried out; a check that did not run has no result.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import ClassVar

from rapidtriage.core.bundle.court_exhibit import build_court_exhibit_index
from rapidtriage.core.bundle.readiness import build_submission_readiness_row
from rapidtriage.core.run.parser_isolation import (
    build_parser_crash_isolation_ledger,
    parser_crash_isolation_assessment,
)
from rapidtriage.core.run.performance import performance_commercial_uplift_evidence
from rapidtriage.core.validation.legal_defensibility import (
    build_validation_legal_defensibility_matrix,
)
from rapidtriage.core.validation.parser_fixtures import build_parser_fixture_corpus
from rapidtriage.core.validation_state import move_unrecorded_slots, not_validated


class ValidatedClaimTests(unittest.TestCase):
    def test_performance_and_submission_blocks_do_not_say_validated(self) -> None:
        uplift = performance_commercial_uplift_evidence(
            item_number=68,
            validation_ids=[],
            large_data_controls=[],
            external_validation=[],
        )
        row = build_submission_readiness_row(item_number=64, control="citation", status="blocked", evidence={}, blockers=[])
        for block in (uplift, row, not_validated()):
            self.assertIsNone(block["validated"])
            self.assertIn("not-checked", str(block["validated_reason"]))

    def test_legal_matrix_validates_only_passed_known_answers(self) -> None:
        def rows(known_answer: dict[str, object]) -> dict[int, dict[str, object]]:
            matrix = build_validation_legal_defensibility_matrix(
                known_answer_validation=known_answer,
                parser_fixture_corpus={"fixture_backed_count": 3},
                parser_fp_fn_profile={"parser_count": 3},
                independent_validation_report={"sha256": "a" * 64},
                validation_package_assessment={"status": "json-markdown-hash-manifest-generated"},
                final_qc_execution_report={},
                core_forensics_accuracy_profiles={},
            )
            return {row["item_number"]: row for row in matrix["rows"]}

        failed = rows({"dataset_count": 1, "status": "loaded-with-open-results"})
        self.assertEqual([number for number, row in failed.items() if row["validated"]], [])
        self.assertTrue(rows({"dataset_count": 1, "status": "all-passed"})[81]["validated"])

    def test_present_fixture_files_are_not_a_court_ready_result(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertFalse(build_parser_fixture_corpus(Path(tmp))["ready_for_court_report"])
        self.assertFalse(build_parser_fixture_corpus(Path(__file__).parents[1])["ready_for_court_report"])


class ParserIsolationClaimTests(unittest.TestCase):
    EVENTS: ClassVar = {
        "events": [{"kind": "lnk", "status": "completed"}, {"kind": "evtx", "status": "partial", "parser_error_count": 1}]}

    def test_a_run_without_a_failed_parser_verifies_no_continuation(self) -> None:
        ledger = build_parser_crash_isolation_ledger(
            artifact_payloads={"lnk": {}}, scheduler_manifest={"events": self.EVENTS["events"][:1]}
        )
        self.assertIsNone(ledger["run_continuation_verified"])
        plan = ledger["parser_crash_report_grade_validation_plan"]
        ready = {slot["slot_id"] for slot in plan["ready_slots"]}
        self.assertNotIn("parser-error-hash-inventory", ready)
        self.assertNotIn("failed-parser-json-output", ready)
        self.assertIn("failed-parser-json-output-not-recorded", [slot["blocker"] for slot in plan["blocking_slots"]])

    def test_continuation_is_verified_by_a_parser_that_ended_without_error(self) -> None:
        payloads = {"evtx": {"parser_errors": [{"error_type": "ValueError", "error_hash": "b" * 64}]}}
        ledger = build_parser_crash_isolation_ledger(artifact_payloads=payloads, scheduler_manifest=self.EVENTS)
        self.assertIs(ledger["run_continuation_verified"], True)
        alone = build_parser_crash_isolation_ledger(
            artifact_payloads=payloads, scheduler_manifest={"events": self.EVENTS["events"][1:]}
        )
        self.assertIs(alone["run_continuation_verified"], False)

    def test_no_parser_error_does_not_make_the_run_court_ready(self) -> None:
        assessment = parser_crash_isolation_assessment(error_count=0)
        self.assertIs(assessment["ready_for_court_report"], False)
        self.assertEqual(
            assessment["core_accuracy_gates"][0]["satisfied_checks"], ["native sandbox/fuzzing limitation warning"]
        )


class ReadySlotTests(unittest.TestCase):
    def test_slots_without_evidence_are_not_ready(self) -> None:
        ready = [
            {"slot_id": "a", "status": "ready", "evidence_hash": ""},
            {"slot_id": "b", "status": "ready", "evidence_hash": "c" * 64},
            {"slot_id": "c", "status": "complete", "evidence": {"count": 0, "hash": ""}},
        ]
        blocking: list[dict[str, object]] = []
        move_unrecorded_slots(ready, blocking)
        self.assertEqual([slot["slot_id"] for slot in ready], ["b"])
        self.assertEqual([slot["blocker"] for slot in blocking], ["a-not-recorded", "c-not-recorded"])

    def test_no_warning_is_a_result_of_the_analysis(self) -> None:
        ready = [{"slot_id": "clock-skew-warning-records", "status": "complete", "evidence": {"warning_count": 0}}]
        blocking: list[dict[str, object]] = []
        move_unrecorded_slots(ready, blocking)
        self.assertEqual((len(ready), blocking), (1, []))

    def test_an_empty_exhibit_index_does_not_report_complete_exhibit_rows(self) -> None:
        index = build_court_exhibit_index(manifest={}, selected={"items": []}, output_paths=[])
        plan = index["court_exhibit_report_grade_validation_plan"]
        ready = {slot["slot_id"] for slot in plan["ready_slots"]}
        self.assertNotIn("exhibit-rows-and-row-hashes", ready)
        self.assertNotIn("generated-output-hashes", ready)
        self.assertEqual(plan["ready_slot_count"], len(ready))


class EmptyComparisonTests(unittest.TestCase):
    def test_two_empty_payloads_do_not_pass_a_trusted_comparison(self) -> None:
        from rapidtriage.core.case_db.reporting.indexed_diff import indexed_trusted_diff
        from rapidtriage.core.keyword_packs import build_keyword_pack_trusted_diff
        from rapidtriage.core.trusted_diff import (
            canonical_mismatches,
            exact_mismatches,
            trusted_diff_result,
        )

        for mismatches in (exact_mismatches({}, {}, ["sha256"]), canonical_mismatches({}, {"other": 1}, ["sha256"])):
            result = trusted_diff_result(
                trusted_tools={"t"}, gap_id="#1", blocker="b", trusted_tool="t", compared_fields=["sha256"], mismatches=mismatches
            )
            self.assertEqual((result["status"], result["blocker"]), ("fail", "b"))
        self.assertEqual(canonical_mismatches({"sha256": "a"}, {"sha256": "a"}, ["sha256"]), [])
        self.assertIs(build_keyword_pack_trusted_diff([], [])["commercial_claim_allowed"], False)
        self.assertEqual(indexed_trusted_diff({}, {}, profile="p", item_number=1, trusted_tool="t")["status"], "fail")

    def test_coverage_of_no_rows_is_not_complete(self) -> None:
        from rapidtriage.core.bundle.tamper_evident import (
            build_tamper_verification_matrix,
        )
        from rapidtriage.core.case_db.reporting.citation_index import (
            build_report_citation_coverage_profile,
        )

        profile = build_report_citation_coverage_profile([])
        for key in ("source_reference_complete", "source_hash_complete", "parser_version_complete"):
            self.assertIsNone(profile[key], key)
        matrix = build_tamper_verification_matrix(entries=[], head_hash="")
        self.assertIsNone(matrix["chain_links_valid"])
        self.assertIsNone(matrix["head_hash_matches_last_entry"])


class ValidationMatrixTests(unittest.TestCase):
    def test_source_hash_check_needs_a_source_hash(self) -> None:
        from rapidtriage.artifacts.cloud.review import cloud_validation_matrix
        from rapidtriage.artifacts.email.review import email_validation_matrix
        from rapidtriage.artifacts.mobile.helpers import mobile_validation_matrix

        for hashes, passed in (({}, False), ({"sha256": "d" * 64}, True)):
            for matrix in (
                cloud_validation_matrix({}, hashes),
                email_validation_matrix("eml", {}, hashes),
                mobile_validation_matrix(
                    artifact_type="mobile-message", source_tool="x", validation_checks={}, source_hashes=hashes
                ),
            ):
                self.assertIs(matrix[0]["passed"], passed, matrix[0]["id"])

    def test_links_of_a_deleted_registry_key_are_not_checked(self) -> None:
        """A free cell keeps no reliable sub-key list (msuhanov regf specification, "Key node")."""
        from rapidtriage.artifacts.windows.registry.report_grade import (
            matrix_ids,
            registry_key_tree_validation_matrix,
        )

        matrix = registry_key_tree_validation_matrix({"allocation_status": "free"}, "none", True)
        unchecked = {"root-reachability", "child-parent-backlinks", "subkey-list-resolution", "value-list-resolution"}
        self.assertEqual({row["id"] for row in matrix if row["passed"] is None}, unchecked)
        for passed in (True, False):
            self.assertFalse(unchecked & set(matrix_ids(matrix, passed=passed)))


class ReadinessClaimTests(unittest.TestCase):
    def test_package_status_follows_the_known_answers_and_outputs(self) -> None:
        from rapidtriage.core.validation.package import _package_status

        ready = "release-validation-package-ready"
        self.assertEqual(_package_status({"a": True}, "not-provided"), ready)
        self.assertEqual(_package_status({"a": True}, "all-passed"), ready)
        self.assertNotEqual(_package_status({"a": True}, "loaded-with-open-results"), ready)
        self.assertNotEqual(_package_status({"a": False}, "all-passed"), ready)
