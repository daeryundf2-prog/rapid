"""Source viewer metadata, review workflow, validation and evidence contracts of the console API."""

from __future__ import annotations

from ....core.hash_cache import compute_hashes_fresh
from .analyst_workbench import source_analyst_workbench_profile
from .assessment import (
    source_viewer_component_assessment,
    structured_viewer_metadata,
    validation_slot_totals,
    viewer_workflow_commercial_uplift_evidence,
    viewer_workflow_reportability_decision,
)
from .cursor_pagination import (
    build_cursor_api_coverage_manifest,
    cursor_api_functional_profile,
    missing_pagination_trusted_diff,
    pagination_core_accuracy_gates,
)
from .families import source_viewer_limitations, source_viewer_specialization_profile
from .preview_sandbox import source_viewer_sandbox
from .run_validation import (
    build_run_validation_diff_inventory,
    build_run_validation_limitations,
    build_run_validation_output_hashes,
    build_run_validation_parser_execution,
    build_run_validation_review_status,
    build_run_validation_source_integrity,
    build_run_validation_warning_inventory,
)
from .source_review import (
    archived_source_viewer_actions,
    source_compare_pin_profile,
    source_compare_workflow_metadata,
    source_review_evidence_tray_profile,
    source_review_workflow_metadata,
    source_viewer_actions,
)
from .ui_virtualization import (
    ui_virtualization_core_accuracy_gates,
    ui_virtualization_metadata,
)

__all__ = [
    "archived_source_viewer_actions",
    "build_cursor_api_coverage_manifest",
    "build_run_validation_diff_inventory",
    "build_run_validation_limitations",
    "build_run_validation_output_hashes",
    "build_run_validation_parser_execution",
    "build_run_validation_review_status",
    "build_run_validation_source_integrity",
    "build_run_validation_warning_inventory",
    "compute_hashes_fresh",
    "cursor_api_functional_profile",
    "missing_pagination_trusted_diff",
    "pagination_core_accuracy_gates",
    "source_analyst_workbench_profile",
    "source_compare_pin_profile",
    "source_compare_workflow_metadata",
    "source_review_evidence_tray_profile",
    "source_review_workflow_metadata",
    "source_viewer_actions",
    "source_viewer_component_assessment",
    "source_viewer_limitations",
    "source_viewer_sandbox",
    "source_viewer_specialization_profile",
    "structured_viewer_metadata",
    "ui_virtualization_core_accuracy_gates",
    "ui_virtualization_metadata",
    "validation_slot_totals",
    "viewer_workflow_commercial_uplift_evidence",
    "viewer_workflow_reportability_decision",
]
