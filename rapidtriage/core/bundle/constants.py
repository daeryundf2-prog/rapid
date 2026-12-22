"""Gap ids, blockers and trusted tools of the submission bundle."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping

COURT_EXHIBIT_EXPORT_GAP_ID = "#94"
TAMPER_EVIDENT_AUDIT_BUNDLE_GAP_ID = "#100"
SUBMISSION_READINESS_PROFILE_VERSION = "submission-package-readiness-matrix-v1"
SUBMISSION_READINESS_ITEM_NUMBERS = (64, 89, 90, 94, 100)
COURT_EXHIBIT_TRUSTED_DIFF_BLOCKER_94 = "trusted-court-exhibit-manifest-diff-missing"
TAMPER_EVIDENT_TRUSTED_DIFF_BLOCKER_100 = "trusted-tamper-signature-attestation-diff-missing"
SUBMISSION_CITATION_TRUSTED_DIFF_BLOCKER_64 = "trusted-citation-index-diff-required"
SUBMISSION_REPRODUCIBILITY_BLOCKER_89 = "trusted-report-replay-diff-required"
SUBMISSION_PROVENANCE_EXTERNAL_BLOCKER_90 = "source-provenance-independent-review-required"
COURT_EXHIBIT_REPORT_GRADE_VALIDATION_PLAN_VERSION = "court-exhibit-report-grade-validation-plan-v1"
COURT_EXHIBIT_REPORT_GRADE_BLOCKERS = [
    "trusted-court-exhibit-manifest-diff-missing",
    "signed-or-notarized-exhibit-manifest-required",
    "jurisdiction-specific-court-form-required",
    "independent-court-exhibit-package-review-required",
    "source-file-copy-bundle-required",
    "final-archive-signature-attestation-required",
]
COURT_EXHIBIT_TRUSTED_TOOLS = {"court-exhibit-checklist", "selected-evidence-manifest", "signed-exhibit-index"}
TAMPER_EVIDENT_TRUSTED_TOOLS = {"external-signature-attestation", "notarization-log", "tamper-bundle-recompute"}
TAMPER_EVIDENT_REPORT_GRADE_VALIDATION_PLAN_VERSION = "tamper-evident-report-grade-validation-plan-v1"
TAMPER_EVIDENT_REPORT_GRADE_BLOCKERS = [
    "trusted-tamper-signature-attestation-diff-missing",
    "detached-signature-required",
    "notarization-or-release-attestation-required",
    "independent-recompute-log-required",
    "archive-hash-manifest-required",
    "signing-key-custody-record-required",
    "long-term-verification-policy-required",
]


def stable_payload_sha256(payload: object) -> str:
    return hashlib.sha256(
        json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()


class BundleError(ValueError):
    """Raised when a submission bundle cannot be created."""


def normalize_trusted_value(value: object) -> object:
    if isinstance(value, list):
        return sorted(json.dumps(item, ensure_ascii=False, sort_keys=True, default=str) for item in value)
    if isinstance(value, Mapping):
        return json.dumps(dict(value), ensure_ascii=False, sort_keys=True, default=str)
    return value
