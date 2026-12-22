"""Analysis workbench jobs: CLI-only analyses run from the console (plan P1 §3.1).

An analysis is a bounded job over a completed run (carving, VSC, NTFS
metadata, OCR batch, memory import, cross-case correlation). Each one lives
in ``<run output_dir>/analyses/<analysis_id>/``:

* ``analysis.json`` -- the AnalysisState, rewritten atomically (temp file +
  ``os.replace``) on every status change, at most once per second while
  progress moves, and on a heartbeat while a unit runs long. If file sharing
  blocks replacement at job completion, ``analysis.terminal.json`` stores
  the finished state atomically instead;
* ``rows.jsonl`` -- result rows ``{"artifact_type": "<kind>-row", "path"?,
  "details": {...}}`` appended as units finish, so a cancelled analysis keeps
  its partial rows; ``row_count`` only counts rows already flushed to disk;
* kind-specific files (manifests, extracted bytes).

There is no index file: each analysis is recovered from its own state files.
Every active state records its owner
(``_owner = {pid, boot_id, heartbeat_at}``). A ``queued``/``running`` state
whose owner process is gone, rebooted, or silent past
``HEARTBEAT_STALE_SECONDS`` is *served* as ``failed`` with ``RESTART_MESSAGE``;
reads never rewrite state files.

Execution uses one process-wide pool of ``ANALYSIS_MAX_WORKERS`` daemon
threads. Cancellation sets a ``threading.Event`` that kind runners check at
every unit boundary; the state keeps its status (with ``cancel_requested_at``)
until the runner stops and ``cancelled`` is written; a still-queued analysis is
taken off the queue and written ``cancelled`` at once. An app's shutdown cancels
the analyses that app submitted and drops its queued ones, which end
``cancelled`` (``AnalysisRunner.shutdown(owner=...)``); other apps sharing the
process-wide pool are not touched. Kind
runners (``analysis_kinds``) only call existing core functions.
"""

from __future__ import annotations

import os
import time

from fastapi import HTTPException

from ....core.local_paths import ANALYSIS_OUTPUT_ROOTS_ENV, ANALYSIS_ROOTS_ENV
from ....core.run.plan import boot_id, owner_record, pid_alive, utc_now
from .browse import browse_analysis_scope, browse_server_roots
from .context import AnalysisContext, AnalysisOwner, AnalysisSpec
from .path_policy import (
    _link_target,
    _root_forms,
    _under_any,
    confine_path,
    confine_run_roots,
    extra_analysis_roots,
    lexical_absolute_path,
    same_folder_spelling,
    under_configured_roots,
)
from .row_sources import AnalysisRowRef, analysis_row_ref, resolve_analysis_row_source
from .runner import (
    ANALYSIS_RUNNER,
    TERMINAL_HOOKS,
    AnalysisRunner,
    DaemonWorkerPool,
    analysis_payload,
    get_spec,
    read_analysis_row,
    read_analysis_rows,
)
from .scope import RunScope, run_scope
from .state import (
    ACTIVE_STATUSES,
    ALREADY_RUNNING_MESSAGE,
    ANALYSIS_ID_PATTERN,
    PROGRESS_WRITE_INTERVAL_SECONDS,
    RESTART_MESSAGE,
    ROWS_FILE_NAME,
    RUN_READY_STATUSES,
    RUNNING_PERCENT_CAP,
    TERMINAL_REPLACE_ATTEMPTS,
    AnalysisFailure,
    analyses_root,
    analysis_directory,
    atomic_write_json,
    public_state,
    write_terminal_json,
)
from .validation_errors import with_josa

__all__ = [
    "ACTIVE_STATUSES",
    "ALREADY_RUNNING_MESSAGE",
    "ANALYSIS_ID_PATTERN",
    "ANALYSIS_OUTPUT_ROOTS_ENV",
    "ANALYSIS_ROOTS_ENV",
    "ANALYSIS_RUNNER",
    "PROGRESS_WRITE_INTERVAL_SECONDS",
    "RESTART_MESSAGE",
    "ROWS_FILE_NAME",
    "RUNNING_PERCENT_CAP",
    "RUN_READY_STATUSES",
    "TERMINAL_HOOKS",
    "TERMINAL_REPLACE_ATTEMPTS",
    "AnalysisContext",
    "AnalysisFailure",
    "AnalysisOwner",
    "AnalysisRowRef",
    "AnalysisRunner",
    "AnalysisSpec",
    "DaemonWorkerPool",
    "HTTPException",
    "RunScope",
    "_link_target",
    "_root_forms",
    "_under_any",
    "analyses_root",
    "analysis_directory",
    "analysis_payload",
    "analysis_row_ref",
    "atomic_write_json",
    "boot_id",
    "browse_analysis_scope",
    "browse_server_roots",
    "confine_path",
    "confine_run_roots",
    "extra_analysis_roots",
    "get_spec",
    "lexical_absolute_path",
    "os",
    "owner_record",
    "pid_alive",
    "public_state",
    "read_analysis_row",
    "read_analysis_rows",
    "resolve_analysis_row_source",
    "run_scope",
    "same_folder_spelling",
    "time",
    "under_configured_roots",
    "utc_now",
    "with_josa",
    "write_terminal_json",
]
