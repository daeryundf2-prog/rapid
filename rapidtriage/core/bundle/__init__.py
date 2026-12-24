"""Reviewer submission bundle with court exhibit index and hash-chained audit."""

from __future__ import annotations

from .builder import (
    archive_sha256_path,
    build_submission_bundle,
    recorded_archive_sha256,
)
from .constants import BundleError
from .court_exhibit import (
    build_court_exhibit_trusted_diff,
    court_exhibit_core_accuracy_gates,
)
from .reviewer_html import render_reviewer_html
from .tamper_evident import (
    build_tamper_evident_trusted_diff,
    tamper_evident_bundle_core_accuracy_gates,
)

__all__ = [
    "BundleError",
    "archive_sha256_path",
    "build_court_exhibit_trusted_diff",
    "build_submission_bundle",
    "build_tamper_evident_trusted_diff",
    "court_exhibit_core_accuracy_gates",
    "recorded_archive_sha256",
    "render_reviewer_html",
    "tamper_evident_bundle_core_accuracy_gates",
]
