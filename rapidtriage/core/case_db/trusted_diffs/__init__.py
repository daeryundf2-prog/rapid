"""Trusted-diff comparisons and core accuracy gates."""

from __future__ import annotations

from .acquisition_quality import (
    acquisition_metadata_core_accuracy_gates,
    clock_skew_core_accuracy_gates,
    contamination_warning_core_accuracy_gates,
    missing_acquisition_metadata_trusted_diff,
    missing_clock_skew_trusted_diff,
    missing_contamination_warning_trusted_diff,
    missing_timezone_validation_trusted_diff,
    timezone_validation_core_accuracy_gates,
)
from .integrity import (
    acquisition_hash_core_accuracy_gates,
    build_forensic_integrity_matrix,
    custody_workflow_core_accuracy_gates,
    immutable_audit_core_accuracy_gates,
    report_reproducibility_core_accuracy_gates,
)
from .provenance import (
    build_report_item_provenance,
    report_item_provenance_core_accuracy_gates,
)
from .report_quality import (
    legal_limitation_core_accuracy_gates,
    parser_confidence_core_accuracy_gates,
    validation_warning_ux_core_accuracy_gates,
)

__all__ = [
    "acquisition_hash_core_accuracy_gates",
    "acquisition_metadata_core_accuracy_gates",
    "build_forensic_integrity_matrix",
    "build_report_item_provenance",
    "clock_skew_core_accuracy_gates",
    "contamination_warning_core_accuracy_gates",
    "custody_workflow_core_accuracy_gates",
    "immutable_audit_core_accuracy_gates",
    "legal_limitation_core_accuracy_gates",
    "missing_acquisition_metadata_trusted_diff",
    "missing_clock_skew_trusted_diff",
    "missing_contamination_warning_trusted_diff",
    "missing_timezone_validation_trusted_diff",
    "parser_confidence_core_accuracy_gates",
    "report_item_provenance_core_accuracy_gates",
    "report_reproducibility_core_accuracy_gates",
    "timezone_validation_core_accuracy_gates",
    "validation_warning_ux_core_accuracy_gates",
]
