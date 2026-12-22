"""Trusted-diff comparisons and core accuracy gates."""

from __future__ import annotations

from .acquisition_quality import (
    acquisition_metadata_core_accuracy_gates,
    build_acquisition_metadata_trusted_diff,
    build_clock_skew_trusted_diff,
    build_contamination_warning_trusted_diff,
    build_timezone_validation_trusted_diff,
    clock_skew_core_accuracy_gates,
    contamination_warning_core_accuracy_gates,
    missing_acquisition_metadata_trusted_diff,
    missing_clock_skew_trusted_diff,
    missing_contamination_warning_trusted_diff,
    missing_timezone_validation_trusted_diff,
    timezone_validation_core_accuracy_gates,
)
from .comparison import (
    missing_integrity_trusted_diff,
    missing_report_quality_trusted_diff,
)
from .integrity import (
    acquisition_hash_core_accuracy_gates,
    build_acquisition_hash_trusted_diff,
    build_custody_workflow_trusted_diff,
    build_forensic_integrity_matrix,
    build_immutable_audit_trusted_diff,
    build_report_reproducibility_trusted_diff,
    custody_workflow_core_accuracy_gates,
    immutable_audit_core_accuracy_gates,
    report_reproducibility_core_accuracy_gates,
)
from .provenance import (
    build_report_item_provenance,
    build_report_provenance_trusted_diff,
    report_item_provenance_core_accuracy_gates,
)
from .report_quality import (
    build_legal_limitation_trusted_diff,
    build_parser_confidence_trusted_diff,
    build_validation_warning_trusted_diff,
    legal_limitation_core_accuracy_gates,
    parser_confidence_core_accuracy_gates,
    validation_warning_ux_core_accuracy_gates,
)

__all__ = [
    "acquisition_hash_core_accuracy_gates",
    "acquisition_metadata_core_accuracy_gates",
    "build_acquisition_hash_trusted_diff",
    "build_acquisition_metadata_trusted_diff",
    "build_clock_skew_trusted_diff",
    "build_contamination_warning_trusted_diff",
    "build_custody_workflow_trusted_diff",
    "build_forensic_integrity_matrix",
    "build_immutable_audit_trusted_diff",
    "build_legal_limitation_trusted_diff",
    "build_parser_confidence_trusted_diff",
    "build_report_item_provenance",
    "build_report_provenance_trusted_diff",
    "build_report_reproducibility_trusted_diff",
    "build_timezone_validation_trusted_diff",
    "build_validation_warning_trusted_diff",
    "clock_skew_core_accuracy_gates",
    "contamination_warning_core_accuracy_gates",
    "custody_workflow_core_accuracy_gates",
    "immutable_audit_core_accuracy_gates",
    "legal_limitation_core_accuracy_gates",
    "missing_acquisition_metadata_trusted_diff",
    "missing_clock_skew_trusted_diff",
    "missing_contamination_warning_trusted_diff",
    "missing_integrity_trusted_diff",
    "missing_report_quality_trusted_diff",
    "missing_timezone_validation_trusted_diff",
    "parser_confidence_core_accuracy_gates",
    "report_item_provenance_core_accuracy_gates",
    "report_reproducibility_core_accuracy_gates",
    "timezone_validation_core_accuracy_gates",
    "validation_warning_ux_core_accuracy_gates",
]
