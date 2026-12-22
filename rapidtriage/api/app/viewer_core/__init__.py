"""Source viewer metadata, review workflow, validation and evidence contracts of the console API."""

from __future__ import annotations

from ....core.hash_cache import compute_hashes_fresh
from .analyst_workbench import (
    source_analyst_workbench_profile,
    source_stage10_capability_matrix,
    stage10_capability_entry,
    stage10_capability_entry_from_spec,
    stage10_viewer_item_number,
)
from .assessment import (
    build_viewer_trusted_diff_result,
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
from .families import (
    source_viewer_family,
    source_viewer_family_for_path,
    source_viewer_feature_matrix,
    source_viewer_limitations,
    source_viewer_specialization_profile,
)
from .preview_sandbox import (
    build_preview_sandbox_report_grade_validation_plan,
    build_preview_sandbox_trusted_diff,
    preview_sandbox_diff_value,
    preview_sandbox_policy_profile,
    source_preview_sandbox_manifest,
    source_viewer_sandbox,
)
from .readiness_package import (
    INTERNAL_VALIDATION_PACKAGE_NAMES,
    commercial_readiness_focus_item,
    commercial_readiness_validation_package_mode,
    commercial_readiness_validation_package_profile,
    resolve_commercial_readiness_validation_package,
)
from .run_validation import (
    build_run_validation_diff_inventory,
    build_run_validation_limitations,
    build_run_validation_output_hashes,
    build_run_validation_parser_execution,
    build_run_validation_review_status,
    build_run_validation_source_integrity,
    build_run_validation_warning_inventory,
    summarize_run_validation_diff_output,
)
from .run_workflow import (
    build_run_viewer_route_coverage,
    build_run_viewer_workflow_accuracy_gates,
    collect_bounded_viewer_candidate_path_strings,
    run_viewer_candidate_sort_key,
)
from .source_review import (
    archived_source_viewer_actions,
    source_compare_pin_profile,
    source_compare_workflow_metadata,
    source_evidence_tray_sidecar_contract,
    source_review_evidence_tray_profile,
    source_review_workflow_metadata,
    source_viewer_actions,
)
from .ui_virtualization import (
    browser_e2e_performance_profile,
    build_ui_virtualization_manifest,
    build_ui_virtualization_report_grade_validation_plan,
    build_ui_virtualization_trusted_diff,
    missing_ui_virtualization_trusted_diff,
    ui_virtualization_core_accuracy_gates,
    ui_virtualization_metadata,
)
from .workbench_evidence import (
    build_browser_e2e_performance_contract,
    build_large_result_evidence_manifest,
    build_workbench_large_result_evidence,
    build_workbench_smoke_contract,
)

__all__ = [
    "INTERNAL_VALIDATION_PACKAGE_NAMES",
    "archived_source_viewer_actions",
    "browser_e2e_performance_profile",
    "build_browser_e2e_performance_contract",
    "build_cursor_api_coverage_manifest",
    "build_large_result_evidence_manifest",
    "build_preview_sandbox_report_grade_validation_plan",
    "build_preview_sandbox_trusted_diff",
    "build_run_validation_diff_inventory",
    "build_run_validation_limitations",
    "build_run_validation_output_hashes",
    "build_run_validation_parser_execution",
    "build_run_validation_review_status",
    "build_run_validation_source_integrity",
    "build_run_validation_warning_inventory",
    "build_run_viewer_route_coverage",
    "build_run_viewer_workflow_accuracy_gates",
    "build_ui_virtualization_manifest",
    "build_ui_virtualization_report_grade_validation_plan",
    "build_ui_virtualization_trusted_diff",
    "build_viewer_trusted_diff_result",
    "build_workbench_large_result_evidence",
    "build_workbench_smoke_contract",
    "collect_bounded_viewer_candidate_path_strings",
    "commercial_readiness_focus_item",
    "commercial_readiness_validation_package_mode",
    "commercial_readiness_validation_package_profile",
    "compute_hashes_fresh",
    "cursor_api_functional_profile",
    "missing_pagination_trusted_diff",
    "missing_ui_virtualization_trusted_diff",
    "pagination_core_accuracy_gates",
    "preview_sandbox_diff_value",
    "preview_sandbox_policy_profile",
    "resolve_commercial_readiness_validation_package",
    "run_viewer_candidate_sort_key",
    "source_analyst_workbench_profile",
    "source_compare_pin_profile",
    "source_compare_workflow_metadata",
    "source_evidence_tray_sidecar_contract",
    "source_preview_sandbox_manifest",
    "source_review_evidence_tray_profile",
    "source_review_workflow_metadata",
    "source_stage10_capability_matrix",
    "source_viewer_actions",
    "source_viewer_component_assessment",
    "source_viewer_family",
    "source_viewer_family_for_path",
    "source_viewer_feature_matrix",
    "source_viewer_limitations",
    "source_viewer_sandbox",
    "source_viewer_specialization_profile",
    "stage10_capability_entry",
    "stage10_capability_entry_from_spec",
    "stage10_viewer_item_number",
    "structured_viewer_metadata",
    "summarize_run_validation_diff_output",
    "ui_virtualization_core_accuracy_gates",
    "ui_virtualization_metadata",
    "validation_slot_totals",
    "viewer_workflow_commercial_uplift_evidence",
    "viewer_workflow_reportability_decision",
]
