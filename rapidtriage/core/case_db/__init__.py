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
    case_db_search_index_health,
)
from .helpers import (
    build_fts_query,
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
    delete_case_tag,
    list_case_tags,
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
    "apply_schema",
    "apply_tag_ids",
    "build_fts_query",
    "case_db_search_index_health",
    "create_case_tag",
    "delete_case_tag",
    "list_case_tags",
    "list_tables",
    "mark_version",
    "memory_refs_for_target",
    "normalize_identifier",
    "open_case_database",
    "review_conflicts",
    "review_mark_history_entries",
    "update_case_tag",
    "verdict_select_sql",
    "verdict_undo",
    "write_pending_mark_memory",
]
