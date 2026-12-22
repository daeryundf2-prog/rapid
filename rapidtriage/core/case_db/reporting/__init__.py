"""Report candidates, citations, and evidence-selection reporting."""

from __future__ import annotations

from .candidate_citations import (
    attach_report_citation_profile,
    build_report_citation_workflow_summary,
)
from .citation_index import (
    build_citation_manager_trusted_diff,
    build_report_citation_index,
    build_report_citation_manager,
    citation_manager_core_accuracy_gates,
    copy_safe_report_citation,
)
from .export_items import build_review_export_item
from .functional_profiles import build_functional_reporting_profiles
from .packages import (
    build_case_db_report_generation_package,
    build_court_exhibit_package_manifest,
    build_report_quality_matrix,
)
from .selection_history import (
    build_evidence_history_trusted_diff,
    build_evidence_selection_version_history,
    evidence_selection_core_accuracy_gates,
)
from .synthetic_media import build_synthetic_media_summary
from .warning_display import (
    attach_report_warning_display_profile,
    build_report_warning_display_summary,
)

__all__ = [
    "attach_report_citation_profile",
    "attach_report_warning_display_profile",
    "build_case_db_report_generation_package",
    "build_citation_manager_trusted_diff",
    "build_court_exhibit_package_manifest",
    "build_evidence_history_trusted_diff",
    "build_evidence_selection_version_history",
    "build_functional_reporting_profiles",
    "build_report_citation_index",
    "build_report_citation_manager",
    "build_report_citation_workflow_summary",
    "build_report_quality_matrix",
    "build_report_warning_display_summary",
    "build_review_export_item",
    "build_synthetic_media_summary",
    "citation_manager_core_accuracy_gates",
    "copy_safe_report_citation",
    "evidence_selection_core_accuracy_gates",
]
