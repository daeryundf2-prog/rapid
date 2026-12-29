"""Run plan: groups -> tasks, run-process ownership, and the run control file.

Plan P2 (``docs/plans/run-model-p2-2026-10-12.md`` §3.1-3.3), updated for the
R2/R3 providers. A run is planned as a fixed, ordered catalog of groups; a
group holds tasks (one per artifact provider kind or pipeline stage). The plan
lives in ``rapidtriage-run-progress.json`` (``plan`` block) while the run is
going and is written to ``rapidtriage-run-plan.json`` when the run ends.

Provider -> group mapping (every built-in collector kind has a domain group;
features added in R2/R3 ride inside their provider task):

* ``os-account``: ``windows-os-account``, ``windows-registry`` (registry depth
  keys, anti-forensics registry traces), ``windows-shellbags``
* ``execution``: ``windows-execution`` (PCA, BAM, Amcache), ``windows-prefetch``
  (prefetch decoding), ``recent-files``
* ``eventlog``: ``eventlog`` (channel counts)
* ``filesystem``: ``windows-filesystem`` (anti-forensics, $UsnJrnl/MFT
  inventory), ``windows-search-index``
* ``web``: ``browser`` (cache, WebCache, upload candidates, map-URL locations), ``p2p``
  (BitTorrent clients, ``.torrent``, eMule; R5 L3)
* ``messaging``: ``email`` (PST/ICS), ``kakaotalk-windows`` (messages and
  pictures), ``kakaotalk-macos``, ``windows-messenger``, ``mobile-export``
* ``cloud``: ``cloud-export``, ``cloud-sync``
* ``media-docs``: ``media-image``, ``generic-documents``, ``synthetic-media``
* ``remote-system``: ``windows-remote-access``, ``windows-system``
* ``memory``: ``memory-volatility``; ``mobile``: ``android-apk``;
  ``cross-platform``: ``linux-system``, ``linux-journald``, ``macos-system``, ``macos-knowledgec``, ``macos-unified-log``

Kinds outside the run profile (and plugin providers) are collected by the
manifest stage and are tasks of the ``manifest`` group. The stage groups
follow: ``docs``, ``files``, ``carve``, ``extract``, ``timeline``,
``indicators``, ``persist``, ``triage-flags``, ``derived`` and ``report``.

The control file ``rapidtriage-run-control.json`` carries requests from a
reader (web API, ``rapidtriage run-control``) to the run process, which
polls it once per second. Cancelling or skipping never deletes or rewrites
bytes already written.
"""

from __future__ import annotations

from .build import build_run_plan, plan_preview, validate_skip_targets
from .catalog import (
    CONTROL_ACTIONS,
    CONTROL_FILE_NAME,
    GROUP_CATALOG,
    HEARTBEAT_INTERVAL_SECONDS,
    HEARTBEAT_STALE_SECONDS,
    MEMORY_RESIDUE_TASK,
    MESSAGE_REPORT_STARTED,
    PLAN_FILE_NAME,
    PLAN_VERSION,
    PROVIDER_GROUPS,
    REASON_BEFORE_START,
    REASON_CANCEL_ALL,
    REASON_DAMAGED_IMAGE,
    REASON_EXAMINER,
    REASON_FILE_LIMIT,
    REASON_FINISH,
    REASON_FOLDER_INPUT,
    REASON_IMAGE_PARTS,
    REASON_INTERRUPTED,
    REASON_NO_FILES,
    REASON_NO_SPACE,
    REASON_OPTION_OFF,
    REASON_PRE_RUN,
    REASON_RUNNING_CANCEL,
    REASON_SOURCE_NOT_READ,
    REASON_UNREAD_PARTITION,
    STAGE_TASKS,
    TASK_STATUSES,
    TERMINAL_TASK_STATUSES,
    UNSKIPPABLE_GROUPS,
    ControlFileError,
    PlanTargetError,
    builtin_provider_kinds,
)
from .clock import parse_utc, utc_now
from .control import evaluate_control, report_started
from .control_file import (
    RunControlWatcher,
    append_control_request,
    control_file_lock,
    control_path,
    control_requester,
    read_control_requests,
)
from .owner import boot_id, orphan_reason, owner_record, pid_alive
from .status import (
    UNREAD_REASONS,
    derive_group_status,
    find_group,
    find_task,
    incomplete_run_failure,
    interrupted_plan_view,
    iter_tasks,
    lacks_evidence_only,
    plan_counts_brief,
    plan_outcome,
    read_in_part,
    recorded_plan_outcome,
    refresh_plan,
    settled_run_plan,
    summary_outcome,
    unfinished_tasks,
    unread_document_count,
)

__all__ = [
    "CONTROL_ACTIONS",
    "CONTROL_FILE_NAME",
    "GROUP_CATALOG",
    "HEARTBEAT_INTERVAL_SECONDS",
    "HEARTBEAT_STALE_SECONDS",
    "MEMORY_RESIDUE_TASK",
    "MESSAGE_REPORT_STARTED",
    "PLAN_FILE_NAME",
    "PLAN_VERSION",
    "PROVIDER_GROUPS",
    "REASON_BEFORE_START",
    "REASON_CANCEL_ALL",
    "REASON_DAMAGED_IMAGE",
    "REASON_EXAMINER",
    "REASON_FILE_LIMIT",
    "REASON_FINISH",
    "REASON_FOLDER_INPUT",
    "REASON_IMAGE_PARTS",
    "REASON_INTERRUPTED",
    "REASON_NO_FILES",
    "REASON_NO_SPACE",
    "REASON_OPTION_OFF",
    "REASON_PRE_RUN",
    "REASON_RUNNING_CANCEL",
    "REASON_SOURCE_NOT_READ",
    "REASON_UNREAD_PARTITION",
    "STAGE_TASKS",
    "TASK_STATUSES",
    "TERMINAL_TASK_STATUSES",
    "UNREAD_REASONS",
    "UNSKIPPABLE_GROUPS",
    "ControlFileError",
    "PlanTargetError",
    "RunControlWatcher",
    "append_control_request",
    "boot_id",
    "build_run_plan",
    "builtin_provider_kinds",
    "control_file_lock",
    "control_path",
    "control_requester",
    "derive_group_status",
    "evaluate_control",
    "find_group",
    "find_task",
    "incomplete_run_failure",
    "interrupted_plan_view",
    "iter_tasks",
    "lacks_evidence_only",
    "orphan_reason",
    "owner_record",
    "parse_utc",
    "pid_alive",
    "plan_counts_brief",
    "plan_outcome",
    "plan_preview",
    "read_control_requests",
    "read_in_part",
    "recorded_plan_outcome",
    "refresh_plan",
    "report_started",
    "settled_run_plan",
    "summary_outcome",
    "unfinished_tasks",
    "unread_document_count",
    "utc_now",
    "validate_skip_targets",
]
