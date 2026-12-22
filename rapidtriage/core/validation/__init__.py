"""Builds the validation package: known answers, parser fixtures, risk notes, external tools and release gates."""

from __future__ import annotations

from .constants import ValidationError
from .external_tools import (
    build_external_tool_version_assessment,
    build_external_tool_version_trusted_diff,
)
from .independent import (
    build_independent_validation_report,
    build_independent_validation_trusted_diff,
)
from .known_answer import build_known_answer_trusted_diff, build_known_answer_validation
from .package import build_validation_package, build_validation_package_assessment
from .package_manifest import (
    build_validation_artifact_manifest,
    build_validation_package_trusted_diff,
)
from .parser_fixtures import (
    build_fixture_corpus_trusted_diff,
    build_parser_fixture_corpus,
)
from .parser_risk import (
    build_fp_fn_trusted_diff,
    build_parser_false_positive_false_negative_notes,
)

__all__ = [
    "ValidationError",
    "build_external_tool_version_assessment",
    "build_external_tool_version_trusted_diff",
    "build_fixture_corpus_trusted_diff",
    "build_fp_fn_trusted_diff",
    "build_independent_validation_report",
    "build_independent_validation_trusted_diff",
    "build_known_answer_trusted_diff",
    "build_known_answer_validation",
    "build_parser_false_positive_false_negative_notes",
    "build_parser_fixture_corpus",
    "build_validation_artifact_manifest",
    "build_validation_package",
    "build_validation_package_assessment",
    "build_validation_package_trusted_diff",
]
