"""SQLite-backed case database: the names the API, CLI, scripts and tests import from the package."""

from .base import (
    CaseDatabaseError,
    normalize_identifier,
)
from .case_memory import (
    memory_refs_for_target,
    write_pending_mark_memory,
)
from .constants import (
    SCHEMA_VERSION,
)
from .database import (
    CaseDatabase,
    open_case_database,
)
from .fts import (
    build_case_db_fts_trusted_diff,
    case_db_fts_optimization_assessment,
    case_db_search_index_health,
)
from .helpers import (
    build_fts_query,
)
from .reporting import (
    build_citation_manager_trusted_diff,
    build_evidence_history_trusted_diff,
    citation_manager_core_accuracy_gates,
    evidence_selection_core_accuracy_gates,
)
from .review import (
    build_reviewer_workflow_trusted_diff,
    review_workflow_assessment,
)
from .review_conflict import (
    ACTIVE_MARK_SQL,
    ReviewConflictError,
    mark_version,
    review_conflicts,
)
from .review_schema import (
    ReviewToolError,
)
from .review_tools import (
    apply_tag_ids,
    create_case_tag,
    create_histogram_baseline,
    delete_case_tag,
    get_histogram_baseline,
    list_case_tags,
    list_histogram_baselines,
    review_mark_history_entries,
    update_case_tag,
)
from .review_undo import (
    TARGET_CARRIED_KEYS,
    ReviewUndoVersionError,
    verdict_undo,
)
from .review_verdict import (
    verdict_select_sql,
)
from .schema import (
    apply_schema,
    list_tables,
    table_columns,
)
from .trusted_diffs import (
    acquisition_hash_core_accuracy_gates,
    acquisition_metadata_core_accuracy_gates,
    build_acquisition_hash_trusted_diff,
    build_acquisition_metadata_trusted_diff,
    build_clock_skew_trusted_diff,
    build_contamination_warning_trusted_diff,
    build_custody_workflow_trusted_diff,
    build_immutable_audit_trusted_diff,
    build_legal_limitation_trusted_diff,
    build_parser_confidence_trusted_diff,
    build_report_provenance_trusted_diff,
    build_report_reproducibility_trusted_diff,
    build_timezone_validation_trusted_diff,
    build_validation_warning_trusted_diff,
    clock_skew_core_accuracy_gates,
    contamination_warning_core_accuracy_gates,
    custody_workflow_core_accuracy_gates,
    immutable_audit_core_accuracy_gates,
    legal_limitation_core_accuracy_gates,
    parser_confidence_core_accuracy_gates,
    report_item_provenance_core_accuracy_gates,
    report_reproducibility_core_accuracy_gates,
    timezone_validation_core_accuracy_gates,
    validation_warning_ux_core_accuracy_gates,
)

__all__ = [
    "ACTIVE_MARK_SQL",
    "SCHEMA_VERSION",
    "TARGET_CARRIED_KEYS",
    "CaseDatabase",
    "CaseDatabaseError",
    "ReviewConflictError",
    "ReviewToolError",
    "ReviewUndoVersionError",
    "acquisition_hash_core_accuracy_gates",
    "acquisition_metadata_core_accuracy_gates",
    "apply_schema",
    "apply_tag_ids",
    "build_acquisition_hash_trusted_diff",
    "build_acquisition_metadata_trusted_diff",
    "build_case_db_fts_trusted_diff",
    "build_citation_manager_trusted_diff",
    "build_clock_skew_trusted_diff",
    "build_contamination_warning_trusted_diff",
    "build_custody_workflow_trusted_diff",
    "build_evidence_history_trusted_diff",
    "build_fts_query",
    "build_immutable_audit_trusted_diff",
    "build_legal_limitation_trusted_diff",
    "build_parser_confidence_trusted_diff",
    "build_report_provenance_trusted_diff",
    "build_report_reproducibility_trusted_diff",
    "build_reviewer_workflow_trusted_diff",
    "build_timezone_validation_trusted_diff",
    "build_validation_warning_trusted_diff",
    "case_db_fts_optimization_assessment",
    "case_db_search_index_health",
    "citation_manager_core_accuracy_gates",
    "clock_skew_core_accuracy_gates",
    "contamination_warning_core_accuracy_gates",
    "create_case_tag",
    "create_histogram_baseline",
    "custody_workflow_core_accuracy_gates",
    "delete_case_tag",
    "evidence_selection_core_accuracy_gates",
    "get_histogram_baseline",
    "immutable_audit_core_accuracy_gates",
    "legal_limitation_core_accuracy_gates",
    "list_case_tags",
    "list_histogram_baselines",
    "list_tables",
    "mark_version",
    "memory_refs_for_target",
    "normalize_identifier",
    "open_case_database",
    "parser_confidence_core_accuracy_gates",
    "report_item_provenance_core_accuracy_gates",
    "report_reproducibility_core_accuracy_gates",
    "review_conflicts",
    "review_mark_history_entries",
    "review_workflow_assessment",
    "table_columns",
    "timezone_validation_core_accuracy_gates",
    "update_case_tag",
    "validation_warning_ux_core_accuracy_gates",
    "verdict_select_sql",
    "verdict_undo",
    "write_pending_mark_memory",
]
