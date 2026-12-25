"""Members of the submission bundle and the open items of its readiness file."""

from __future__ import annotations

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
    "이 번들에 증거 파일은 들어 있지 않습니다. 원본 이미지도, 선택한 증거 파일의 "
    "사본도 없으며 선택한 증거의 경로, 해시, 검토 기록과 보고서 초안만 있습니다."
)
SUBMISSION_READINESS_PROFILE_VERSION = "submission-package-readiness-matrix-v1"
SUBMISSION_READINESS_ITEM_NUMBERS = (64, 89, 90, 94, 100)
SUBMISSION_CITATION_TRUSTED_DIFF_BLOCKER_64 = "trusted-citation-index-diff-required"
SUBMISSION_REPRODUCIBILITY_BLOCKER_89 = "trusted-report-replay-diff-required"
SUBMISSION_PROVENANCE_EXTERNAL_BLOCKER_90 = "source-provenance-independent-review-required"
SUBMISSION_COURT_EXHIBIT_BLOCKERS_94 = [
    "trusted-court-exhibit-manifest-diff-missing",
    "signed-or-notarized-exhibit-manifest-required",
    "jurisdiction-specific-court-form-required",
    "independent-court-exhibit-package-review-required",
    "source-file-copy-bundle-required",
    "final-archive-signature-attestation-required",
]
SUBMISSION_NO_EXHIBITS_BLOCKERS_94 = ["exhibit-rows-and-row-hashes-not-recorded", "selected-exhibits-required"]
SUBMISSION_TAMPER_EVIDENT_BLOCKERS_100 = [
    "trusted-tamper-signature-attestation-diff-missing",
    "detached-signature-required",
    "notarization-or-release-attestation-required",
    "independent-recompute-log-required",
    "archive-hash-manifest-required",
    "signing-key-custody-record-required",
    "long-term-verification-policy-required",
]


class BundleError(ValueError):
    """Raised when a submission bundle cannot be created."""
