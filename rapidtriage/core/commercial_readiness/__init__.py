"""Commercial-readiness gate: backlog maturity, attached evidence, blockers and the report."""

from __future__ import annotations

from .constants import MATURITY_GATE_ORDER, CommercialReadinessError
from .known_answer import (
    build_known_answer_manifest_template,
    build_known_answer_template_batches,
    parse_item_range,
    write_known_answer_manifest_template,
    write_known_answer_template_batches,
)
from .maturity import calculate_readiness_score
from .report import build_commercial_readiness_report
from .runner_hints import trusted_diff_runner_hint
from .validation_evidence import load_validation_evidence

__all__ = [
    "MATURITY_GATE_ORDER",
    "CommercialReadinessError",
    "build_commercial_readiness_report",
    "build_known_answer_manifest_template",
    "build_known_answer_template_batches",
    "calculate_readiness_score",
    "load_validation_evidence",
    "parse_item_range",
    "trusted_diff_runner_hint",
    "write_known_answer_manifest_template",
    "write_known_answer_template_batches",
]
