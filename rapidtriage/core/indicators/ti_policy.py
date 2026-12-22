"""IOC/TI policy constants, error type and payload hash."""

from __future__ import annotations

import hashlib
import json

DEFAULT_MAX_SOURCES_PER_INDICATOR = 10
IOC_TI_GAP_ID = "#63"
IOC_TI_REPORT_GRADE_BLOCKERS = [
    "local-ti-feed-quality-and-timestamp-must-be-documented",
    "indicator-presence-is-a-pivot-not-proof-of-malicious-activity",
    "external-ti-api-enrichment-is-disabled-in-local-only-core",
    "trusted-ioc-ti-enrichment-diff-is-required-before-commercial-claim",
]
IOC_TI_TRUSTED_DIFF_BLOCKER_63 = "trusted-ioc-ti-enrichment-diff-missing"
IOC_TI_REPORT_GRADE_VALIDATION_PLAN_VERSION = "ioc-ti-report-grade-validation-plan-v1"
IOC_TI_REPORT_GRADE_VALIDATION_BLOCKERS = [
    "signed-ti-feed-package-required",
    "stix-taxii-provider-validation-required",
    "confidence-decay-policy-required",
    "trusted-ioc-ti-enrichment-diff-required",
    "external-ti-api-governance-required",
    "ioc-ti-false-positive-correlation-corpus-required",
]


class IndicatorSummaryError(ValueError):
    """Raised when indicator summary input cannot be loaded."""


def stable_ioc_ti_sha256(payload: object) -> str:
    return hashlib.sha256(json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest()
