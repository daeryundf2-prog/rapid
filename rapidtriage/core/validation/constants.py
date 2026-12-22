"""Names, gap ids, blockers and plan versions shared by the validation package sections."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from collections.abc import Mapping

VALIDATION_JSON_NAME = "rapidtriage-validation-package.json"
VALIDATION_MARKDOWN_NAME = "rapidtriage-validation-report.md"
VALIDATION_ARTIFACTS_NAME = "rapidtriage-validation-artifacts.json"
VALIDATION_PACKAGE_REQUIRED_OUTPUTS = [VALIDATION_JSON_NAME, VALIDATION_MARKDOWN_NAME, VALIDATION_ARTIFACTS_NAME]
VALIDATION_PACKAGE_REQUIRED_SECTIONS = [
    "known_answer_validation",
    "parser_fixture_corpus",
    "parser_false_positive_false_negative_notes",
    "validation_diff_runner_matrix",
    "final_qc_execution_report",
    "independent_validation_report",
    "validation_package_assessment",
]
FUNCTIONAL_VALIDATION_BATCH_ID = "commercial-uplift-036-040"
KNOWN_ANSWER_TEST_GAP_ID = "#81"
PARSER_FIXTURE_CORPUS_GAP_ID = "#82"
PARSER_FP_FN_GAP_ID = "#83"
INDEPENDENT_VALIDATION_GAP_ID = "#84"
VALIDATION_PACKAGE_GAP_ID = "#85"
VALIDATION_LEGAL_DEFENSIBILITY_ITEM_NUMBERS = [81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 97, 98]
KNOWN_ANSWER_TRUSTED_DIFF_BLOCKER_81 = "trusted-known-answer-manifest-diff-missing"
KNOWN_ANSWER_REPORT_GRADE_VALIDATION_PLAN_VERSION = "known-answer-report-grade-validation-plan-v1"
KNOWN_ANSWER_REPORT_GRADE_BLOCKERS = [
    KNOWN_ANSWER_TRUSTED_DIFF_BLOCKER_81,
    "public-cfreds-cftt-corpus-run-required",
    "parser-scope-coverage-map-required",
    "independent-expected-answer-review-required",
    "dataset-chain-of-custody-required",
    "release-signoff-required",
]
FIXTURE_CORPUS_TRUSTED_DIFF_BLOCKER_82 = "trusted-fixture-corpus-manifest-diff-missing"
FIXTURE_CORPUS_REPORT_GRADE_VALIDATION_PLAN_VERSION = "fixture-corpus-report-grade-validation-plan-v1"
FP_FN_TRUSTED_DIFF_BLOCKER_83 = "trusted-fp-fn-risk-register-diff-missing"
FP_FN_REPORT_GRADE_VALIDATION_PLAN_VERSION = "parser-fp-fn-report-grade-validation-plan-v1"
INDEPENDENT_VALIDATION_TRUSTED_DIFF_BLOCKER_84 = "trusted-independent-validation-signoff-diff-missing"
INDEPENDENT_VALIDATION_REPORT_GRADE_VALIDATION_PLAN_VERSION = "independent-validation-report-grade-validation-plan-v1"
VALIDATION_PACKAGE_TRUSTED_DIFF_BLOCKER_85 = "trusted-validation-package-manifest-diff-missing"
VALIDATION_PACKAGE_REPORT_GRADE_VALIDATION_PLAN_VERSION = "validation-package-report-grade-validation-plan-v1"
VALIDATION_TRUSTED_TOOLS = {
    "known-answer-manifest",
    "fixture-corpus-manifest",
    "fp-fn-risk-register",
    "independent-validation-signoff",
    "validation-package-manifest",
}
INDEPENDENT_VALIDATION_REQUIRED_SIGNOFFS = ["independent-reviewer", "forensic-lead", "release-owner"]
INDEPENDENT_VALIDATION_MINIMUM_SECTIONS = [
    "scope and datasets",
    "tool version and commit",
    "known-answer pass/fail table",
    "false positive/false negative notes",
    "legal/report wording review",
]
EXTERNAL_TOOL_VERSION_GAP_ID = "#95"
EXTERNAL_TOOL_VERSION_TRUSTED_DIFF_BLOCKER_95 = "trusted-external-tool-version-transcript-diff-missing"
EXTERNAL_TOOL_VERSION_REPORT_GRADE_VALIDATION_PLAN_VERSION = "external-tool-version-report-grade-validation-plan-v1"
EXTERNAL_TOOL_VERSION_REPORT_GRADE_BLOCKERS = [
    "trusted-external-tool-version-transcript-diff-missing",
    "per-run-external-parser-version-capture-required",
    "original-tool-logs-required",
    "parser-import-command-transcript-corpus-required",
    "acquisition-tool-version-linkage-required",
    "release-environment-inventory-signoff-required",
]
EXTERNAL_TOOL_VERSION_TRUSTED_TOOLS = {"external-tool-transcript", "release-environment-inventory", "operator-tool-log"}
DEPLOYMENT_OPERATIONS_GAP_IDS = [
    "#101",
    "#102",
    "#103",
    "#104",
    "#105",
    "#106",
    "#107",
    "#108",
    "#109",
    "#110",
    "#111",
    "#112",
    "#113",
    "#114",
    "#115",
    "#116",
    "#117",
    "#118",
    "#119",
    "#120",
]


class ValidationError(ValueError):
    """Raised when validation package options are invalid."""


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def hashlib_json(payload: Mapping[str, object]) -> str:
    return hashlib.sha256(json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()


def optional_int(value: object) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None
