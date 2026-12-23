"""Gap ids, blockers and trusted tools of the submission bundle."""

from __future__ import annotations

import hashlib
import json

COURT_EXHIBIT_EXPORT_GAP_ID = "#94"
TAMPER_EVIDENT_AUDIT_BUNDLE_GAP_ID = "#100"
BUNDLE_MEMBERS = (
    ("rapidtriage-reviewer.html", "검토용 안내 페이지(먼저 열어 볼 파일)"),
    ("rapidtriage-case-report.md", "보고서 초안(Markdown)"),
    ("rapidtriage-case-report.html", "보고서 초안(HTML)"),
    ("rapidtriage-case-report.docx", "보고서 초안(Word)"),
    ("rapidtriage-case-report.pdf", "보고서 초안(PDF)"),
    ("rapidtriage-case-report.exports.json", "보고서 파일별 해시"),
    ("rapidtriage-submission-manifest.json", "선택한 증거의 경로·크기·해시 목록"),
    ("rapidtriage-selected-evidence.json", "선택한 증거의 검토 상태·메모"),
    ("rapidtriage-court-exhibit-index.json", "증거 번호 색인"),
    ("rapidtriage-tamper-evident-audit-bundle.json", "번들 파일의 해시 체인"),
    ("rapidtriage-submission-readiness.json", "제출 전 확인 항목"),
    ("rapidtriage-bundle-audit.json", "번들 생성 기록"),
    ("rapidtriage-bundle-manifest.json", "번들 파일별 SHA-256 목록"),
)
BUNDLE_CONTENT_NOTE = (
    "이 보고서와 함께 전달되는 검토 묶음의 파일입니다. 증거 파일은 들어 있지 않습니다. 원본 이미지도, 선택한 증거 파일의 "
    "사본도 없으며 선택한 증거의 경로, 해시, 검토 기록과 보고서 초안만 있습니다."
)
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
