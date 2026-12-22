"""Case memory: append-only analysis notes in a run's case DB (docs/ai-action-api.md, "케이스 메모").

An examiner or an agent working a case over several sessions writes down what it found
(``fact``), what it decided (``decision``), what is left (``open_item``) and what it suspects
(``hypothesis``). The next session reads a short, budget-capped brief instead of searching the
run again. The notes are a work record, not evidence: the verdict of a row stays the review
mark (``review_mark``), and every fact cites the rows it rests on.

Tables (registered as a schema extension, so an older case DB gains them on its next writable
open; ``SCHEMA_VERSION`` does not change):

* ``case_memory_entry`` -- one note. Append-only: only ``state`` / ``closed_at`` / ``closed_by`` /
  ``close_reason`` may change (supersede, withdraw, done, reopen); a superseded or withdrawn
  entry never changes again, nothing is ever deleted.
* ``case_memory_source`` -- the rows a note cites: run locator (the console's ``row=`` value),
  the case DB target it resolved to, the SHA-256 of the run-output row when it was written
  (``core.case.source_row_sha256``), its event type and time, and the row's verdict status and
  history version at that moment. Append-only.
* ``case_memory_event`` -- the note's own history (created, superseded, withdrawn, done,
  reopened, source-relinked). Append-only. Every write also leaves an ``audit_event`` row
  (``memory.*``), so the report's audit hash chain covers who noted what when.
* ``case_memory_fts`` -- FTS5 over the note text: ``trigram`` (Korean words with particles match
  their stem; the ``indexed_document_trigram`` rule), ``unicode61`` on SQLite < 3.34. Queries of
  1-2 characters scan the note text for the substring, as the document search does (trigram
  cannot match them). Text is stored NFC.

Local only: nothing here calls a network service or an embedding model. Extension point for
semantic search, not implemented: an optional ``rapidtriage[memory-embed]`` extra would keep
vectors of a local ONNX model (``HF_HUB_OFFLINE=1``) in ``case_memory_vec(entry_id, model, dim,
vector BLOB)`` and rank ``search_entries`` hits by them next to FTS.
"""

from __future__ import annotations

from .brief import (
    BRIEF_DEFAULT_TOKENS,
    BRIEF_MAX_TOKENS,
    BRIEF_MIN_TOKENS,
    build_brief,
    estimate_tokens,
)
from .drafts import (
    MEMORY_KINDS,
    MEMORY_STATES,
    SOURCES_MAX,
    UNRESOLVED_TARGET,
    CaseMemoryError,
    MemoryDraft,
    MemorySource,
    check_entry_count,
    clean_reason,
    clean_session_ref,
    validate_draft,
)
from .reads import (
    SEARCH_LIMIT_MAX,
    get_entry,
    integrity_warnings,
    list_entries,
    memory_refs_for_target,
    search_entries,
)
from .report import case_memory_markdown, case_memory_report
from .schema import memory_tables_present
from .writes import (
    MarkMemory,
    close_entry,
    mark_memory_scope,
    relink_event,
    write_entries,
    write_pending_mark_memory,
)

__all__ = [
    "BRIEF_DEFAULT_TOKENS",
    "BRIEF_MAX_TOKENS",
    "BRIEF_MIN_TOKENS",
    "MEMORY_KINDS",
    "MEMORY_STATES",
    "SEARCH_LIMIT_MAX",
    "SOURCES_MAX",
    "UNRESOLVED_TARGET",
    "CaseMemoryError",
    "MarkMemory",
    "MemoryDraft",
    "MemorySource",
    "build_brief",
    "case_memory_markdown",
    "case_memory_report",
    "check_entry_count",
    "clean_reason",
    "clean_session_ref",
    "close_entry",
    "estimate_tokens",
    "get_entry",
    "integrity_warnings",
    "list_entries",
    "mark_memory_scope",
    "memory_refs_for_target",
    "memory_tables_present",
    "relink_event",
    "search_entries",
    "validate_draft",
    "write_entries",
    "write_pending_mark_memory",
]
