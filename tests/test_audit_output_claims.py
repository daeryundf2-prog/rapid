"""Machine-readable outputs may claim only what a check of this output has shown.

Source: ISO/IEC 17025:2017 7.2.2 and SWGDE "Requirements for Report Writing in Digital
and Multimedia Forensics": a result is reported as validated only when the validation
was carried out; a check that did not run has no result.
"""

from __future__ import annotations

import unittest
from typing import ClassVar

from rapidtriage.core.bundle.readiness import build_submission_readiness_row
from rapidtriage.core.independent_reference import NO_INDEPENDENT_REFERENCE
from rapidtriage.core.run.parser_isolation import (
    build_parser_crash_isolation_ledger,
)


class ValidatedClaimTests(unittest.TestCase):
    def test_a_submission_row_does_not_say_validated(self) -> None:
        row = build_submission_readiness_row(item_number=64, control="citation", status="blocked", evidence={}, blockers=[])
        self.assertIs(row["validated"], False)
        self.assertEqual(row["validated_missing"], [NO_INDEPENDENT_REFERENCE])


class ParserIsolationClaimTests(unittest.TestCase):
    EVENTS: ClassVar = {
        "events": [{"kind": "lnk", "status": "completed"}, {"kind": "evtx", "status": "partial", "parser_error_count": 1}]}

    def test_a_run_without_a_failed_parser_verifies_no_continuation(self) -> None:
        ledger = build_parser_crash_isolation_ledger(
            artifact_payloads={"lnk": {}}, scheduler_manifest={"events": self.EVENTS["events"][:1]}
        )
        self.assertIsNone(ledger["run_continuation_verified"])

    def test_continuation_is_verified_by_a_parser_that_ended_without_error(self) -> None:
        payloads = {"evtx": {"parser_errors": [{"error_type": "ValueError", "error_hash": "b" * 64}]}}
        ledger = build_parser_crash_isolation_ledger(artifact_payloads=payloads, scheduler_manifest=self.EVENTS)
        self.assertIs(ledger["run_continuation_verified"], True)
        alone = build_parser_crash_isolation_ledger(
            artifact_payloads=payloads, scheduler_manifest={"events": self.EVENTS["events"][1:]}
        )
        self.assertIs(alone["run_continuation_verified"], False)

class EmptyComparisonTests(unittest.TestCase):
    def test_coverage_of_no_rows_is_not_complete(self) -> None:
        from rapidtriage.core.bundle.tamper_evident import (
            build_tamper_verification_matrix,
        )

        matrix = build_tamper_verification_matrix(entries=[], head_hash="")
        self.assertIsNone(matrix["chain_links_valid"])
        self.assertIsNone(matrix["head_hash_matches_last_entry"])


class ReadinessClaimTests(unittest.TestCase):
    def test_package_status_follows_the_known_answers(self) -> None:
        from rapidtriage.core.validation.package import package_status

        ready = "release-validation-package-ready"
        self.assertEqual([package_status(status) for status in ("not-provided", "all-passed")], [ready, ready])
        for status in ("loaded", "invalid", "loaded-with-open-results"):
            self.assertNotEqual(package_status(status), ready)


if __name__ == "__main__":
    unittest.main()
