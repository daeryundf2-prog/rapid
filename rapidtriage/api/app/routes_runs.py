"""Run lifecycle and run-output browsing API routes."""

from __future__ import annotations

import datetime as dt
import functools
import json
import logging
import re
import stat
import time
import zipfile
from array import array
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import (
    FileResponse,
    PlainTextResponse,
)
from starlette.concurrency import run_in_threadpool

from ...core import telemetry
from ...core.approved_inputs import FileIdentity, approve_path, same_directory
from ...core.artifact_profiles import payload_record_count
from ...core.browse import foreign_path_message
from ...core.case_db.run_locator import canonical_run_case
from ...core.case_db.search import case_search_hit_type
from ...core.columnar_store import query_columnar_artifact_records
from ...core.e01_lazy import ensure_lazy_trees_below
from ...core.eventlog_channels import ChannelFilter
from ...core.extract import DEFAULT_EXTRACT_MANIFEST_NAME, ExtractError, run_extract
from ...core.files import KNOWN_GOOD_FEED_FILE_SUFFIXES
from ...core.indicators import (
    IndicatorSummaryError,
    build_indicator_ti_enrichment_package,
)
from ...core.jobs import (
    ACTIVE_JOB_STATUSES,
    RunControlConflict,
    RunJob,
    RunJobStore,
    RunOutputDirBusy,
    RunRequest,
    default_run_output_dir,
    fresh_retry_output_dir,
    run_output_dir,
)
from ...core.rules import YARA_RULE_EXTS
from ...core.run.approved_image import image_input_paths
from ...core.run.plan import PlanTargetError, plan_counts_brief, validate_skip_targets
from ...core.visible_capabilities import build_visible_capability_response
from .analyses import (
    ANALYSIS_OUTPUT_ROOTS_ENV,
    ANALYSIS_ROOTS_ENV,
    confine_path,
    extra_analysis_roots,
    lexical_absolute_path,
    run_scope,
    same_folder_spelling,
)
from .analysis_kinds import cross_case_eligibility
from .artifact_family_chart import FamilySelection, count_artifact_families
from .artifact_filter import (
    FILES_COLLECTIONS,
    annotate_page_counts,
    field_matching_records,
    files_page_base,
    filter_across_kinds,
    filter_artifact_page,
    filter_files_by_category,
    normalize_channel_filter,
    parse_field_filters,
)
from .artifact_sort import SORT_ORDERS, paginate_sorted_artifact_output
from .case_workspace import (
    as_422,
    checked_local_path,
    checked_output_path,
    checked_run_summary_path,
)
from .dashboard import (
    build_run_briefing,
    build_run_dashboard,
    notes_output_dir,
    read_case_notes,
    write_case_notes,
)
from .evidence_sort import timeline_order
from .files_ntfs import join_files_page, ntfs_si_modified_resolver
from .fs_tree import (
    FS_INDEX_CACHE,
    build_fs_index,
    files_output_key,
    files_restriction,
    files_roots,
    parse_bool,
    parse_folder_path,
    parse_special,
    special_restriction,
    stable_files_payload,
)
from .helpers import (
    allowed_source_roots,
    default_case_path,
    direct_read_stats_payload,
    enrich_summary_counts,
    get_job,
    get_job_payload,
    get_named_output,
    get_output_path,
    read_run_artifacts_for_capabilities,
    run_not_finished_message,
    run_progress_payload,
    server_actor,
    validate_run_evidence_source,
)
from .json_rows import (
    PREFETCH_ROWS_MAX,
    JsonLayoutError,
    JsonRowIndex,
    LazyRows,
    PrefetchedRows,
    StaleIndexError,
    file_revision,
    large_output_index,
)
from .list_view import parse_view, project_artifact_row, project_page
from .models import (
    RunCaseNotesRequest,
    RunCreateRequest,
    RunExtractRequest,
    RunImportRequest,
    RunRetryRequest,
)
from .pagination import (
    DOCS_MATCHED_REQUIRES_ALL,
    docs_page,
    paginate_artifact_output,
    paginate_payload,
    with_record_index,
)
from .query_filters import strict_query_filters, with_applied_filters
from .row_conditions import (
    MATCH_CACHE,
    RowConditions,
    event_family,
    matched_indices,
    needs_ntfs_time,
    output_stamp,
    parse_row_conditions,
    rows_at,
    rows_page,
)
from .run_wait import RunWaits
from .runops import (
    build_run_output_preview,
    build_run_viewer_workflow_validation,
)
from .search_index_service import search_index_available
from .text_filter import (
    combine_predicates,
    file_row_extension,
    filter_indexed_rows,
    nfc_fold,
    parse_text_query_or_422,
    parse_type_values_or_422,
    row_matches_text,
)
from .timeline_hist import (
    MAX_FAMILY_ROWS,
    MAX_SOURCE_ROWS,
    build_timeline_histogram,
    histogram_page_rows,
)
from .tree import build_run_issues, build_run_tree, live_run_block
from .triage_flags import (
    FlagQuery,
    FlagsJoin,
    filter_files_rows,
    flag_rows_source,
    flags_join,
    is_flags_sort,
    kind_rows_for_flags,
    mark_flag_page,
    parse_flag_query,
)

LOGGER = logging.getLogger(__name__)
ACTIVE_RUN_STATUSES = frozenset({"queued", "running"})
# Runs whose list row carries ``progress`` (interrupted: the last plan state).
PROGRESS_RUN_STATUSES = frozenset({"queued", "running", "interrupted"})
CURRENT_TASKS_MAX = 3
FILTER_LIMIT_MESSAGE = "필터는 limit>0에서만 지원합니다"
EXTRACT_ZIP_MAX_BYTES = 2 * 1024 * 1024 * 1024
EXTRACT_NAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})
_FALSE_FLAGS = frozenset({"", "0", "false", "no", "off"})


def _flag_param(name: str, raw: str | None) -> bool:
    text = (raw or "").strip().lower()
    if text in _TRUE_FLAGS:
        return True
    if text in _FALSE_FLAGS:
        return False
    raise HTTPException(status_code=422, detail=f"{name} 값은 1 또는 0이어야 합니다")


def row_conditions_or_422(
    *,
    time_from: str | None,
    time_to: str | None,
    weekday: list[str],
    hours: str | None,
    offhours: str | None,
    tz: str | None,
    partial: str | None,
    content: list[str],
    geo: str | None = None,
    family: list[str] | None = None,
    error_prefix: str = "",
) -> RowConditions | None:
    """``from``/``to``/``weekday``/``hours``/``offhours``/``tz``/``partial``/``content``/``geo``/``family`` -> conditions (Korean 422)."""
    try:
        return parse_row_conditions(
            time_from=time_from,
            time_to=time_to,
            weekday=weekday,
            hours=hours,
            offhours=_flag_param("offhours", offhours),
            tz=tz,
            partial=_flag_param("partial", partial),
            content=content,
            geo=geo,
            family=family or (),
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"{error_prefix}{exc}")


GEO_ARTIFACTS_ONLY = (
    "geo(위치 상자) 조건은 아티팩트 목록(/artifacts)에서만 쓸 수 있습니다 — 파일·타임라인 행에는 좌표가 없습니다"
)


def reject_geo(geo: str | None) -> None:
    """``/files`` and ``/timeline`` take no ``geo`` (the console sends it to ``/artifacts`` only)."""
    if geo is not None and geo.strip():
        raise HTTPException(status_code=422, detail=GEO_ARTIFACTS_ONLY)


def _echo_conditions(page: dict[str, object], conditions: RowConditions | None) -> dict[str, object]:
    """Report the applied row conditions in a filtered page's ``pagination`` (``conditions``)."""
    pagination = page.get("pagination")
    if conditions is not None and isinstance(pagination, dict):
        pagination["conditions"] = conditions.describe()
    return page


def compact_run_progress(progress: Mapping[str, object] | None) -> dict[str, object] | None:
    """Stage, provider counts, and running provider kinds from run progress.

    Run plan (P2 §3.4): ``plan_counts`` (group/task totals and task counts by
    status), ``heartbeat_at``, ``live``/``stale`` and ``current`` (up to three
    running tasks with ``rows_so_far``).
    """
    if not isinstance(progress, Mapping):
        return None
    running = progress.get("running") if isinstance(progress.get("running"), list) else []
    plan = progress.get("plan") if isinstance(progress.get("plan"), Mapping) else None
    current: list[dict[str, object]] = []
    if plan is not None:
        for group in plan.get("groups") or []:
            for task in (group.get("tasks") or []) if isinstance(group, Mapping) else []:
                if isinstance(task, Mapping) and task.get("status") == "running" and len(current) < CURRENT_TASKS_MAX:
                    current.append(
                        {
                            "task": task.get("id"),
                            "label": task.get("label"),
                            "group": group.get("id"),
                            "group_label": group.get("label"),
                            "rows_so_far": int(task.get("rows_so_far") or 0),
                            "started_at": task.get("started_at"),
                        }
                    )
    return {
        "status": progress.get("status"),
        "stage": progress.get("stage"),
        "completed_count": progress.get("completed_count"),
        "total_count": progress.get("total_count"),
        "error_count": progress.get("error_count"),
        "running": [
            str(item.get("kind")) if isinstance(item, Mapping) else str(item)
            for item in running
        ],
        "updated_at": progress.get("updated_at"),
        "heartbeat_at": progress.get("heartbeat_at"),
        "live": bool(progress.get("live")),
        "stale": bool(progress.get("stale")),
        "plan_counts": plan_counts_brief(plan),
        "plan_outcome": plan.get("outcome") if plan is not None else None,
        "current": current,
    }


CAPABILITY_RESPONSE_CACHE_MAX_ENTRIES = 16
_CAPABILITY_RESPONSE_CACHE: dict[tuple[object, ...], dict[str, object]] = {}
# WHY: a timeline output of a full evidence image is larger than the parsed-output cache holds, so each
# histogram request parsed the whole file again. The answer is small and follows the file revision.
TIMELINE_HISTOGRAM_CACHE_MAX_ENTRIES = 32
_TIMELINE_HISTOGRAM_CACHE: dict[tuple[object, ...], dict[str, object]] = {}


def capability_response_cache_key(run_id: str, summary: Mapping[str, object]) -> tuple[object, ...]:
    """Run id plus (path, mtime_ns, size) of every artifacts output and the summary JSON."""
    outputs = summary.get("outputs") if isinstance(summary.get("outputs"), Mapping) else {}
    stamps: list[tuple[str, int, int]] = []
    for name in sorted(outputs):
        if not (str(name).startswith("artifacts_") or name == "summary"):
            continue
        path = Path(str(outputs[name]))
        try:
            stat = path.stat()
            stamps.append((str(path), stat.st_mtime_ns, stat.st_size))
        except OSError:
            stamps.append((str(path), -1, -1))
    return (run_id, tuple(stamps))


def _run_output_dir_or_none(summary: Mapping[str, object] | None) -> Path | None:
    if summary is None:
        return None
    try:
        return run_output_dir(summary)
    except RuntimeError:
        return None


def _attach_artifact_flags(response: dict[str, object], join: FlagsJoin) -> None:
    """``flags`` and ``hit_type`` on every row of every kind page, and the response's ``flags_join``.

    ``hit_type`` (D26 #5) names what the row is: a parsed record
    (``artifact-record``), a ``detection`` made from records, or a parser
    ``summary`` -- one EventLog record is not three hits."""
    pages = response.get("artifacts")
    if isinstance(pages, dict):
        for kind_name, page in pages.items():
            if isinstance(page, dict) and isinstance(page.get("artifacts"), list):
                page["artifacts"] = join.attach(page["artifacts"], str(kind_name))
                for row in page["artifacts"]:
                    if isinstance(row, dict):
                        row["hit_type"] = case_search_hit_type({"source": "artifacts", "kind": row.get("artifact_type")})
    response["flags_join"] = dict(join.info)


# Event-log record fields: they select event records. A detection made from a
# record carries the same fields but is a derived row; it is listed only when
# its artifact_type (``eventlog-detection``) is asked for (D26 #5).
EVENT_RECORD_FIELDS = frozenset({"event_id", "record_id", "evtx_record_state", "logon_type", "provider_name", "user_name"})
EVENT_RECORD_TYPES = frozenset({"eventlog-event"})


def record_timeline_entered(run_id: str, page: Mapping[str, object], latency_ms: int) -> None:
    """``timeline_entered`` of a first timeline page: event count bucket and server time only."""
    pagination = page.get("pagination") if isinstance(page.get("pagination"), Mapping) else {}
    count = pagination.get("matched", pagination.get("total"))
    if not isinstance(count, int):
        events = page.get("events")
        count = len(events) if isinstance(events, list) else None
    telemetry.record(
        "timeline_entered",
        {"event_count_bucket": telemetry.count_bucket(count), "latency_bucket": telemetry.latency_bucket(latency_ms)},
        run_id=run_id,
    )
def checked_run_output_dir(output_dir: str | None, *, root: str, mode: str, read_only: bool) -> str | None:
    """A run output folder inside ``RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS`` and outside the evidence roots (422 otherwise; R1·R10).

    ``None``/blank = the default folder next to (or inside) the evidence: with
    the list set, that default must lie inside it too (and not in an evidence
    root), so the examiner is told to pick an output folder instead of the run
    writing beside the evidence.
    """
    if output_dir and output_dir.strip():
        return checked_output_path(output_dir, label="출력 폴더")
    if extra_analysis_roots(ANALYSIS_OUTPUT_ROOTS_ENV):
        default = default_run_output_dir(Path(root).resolve(), mode, read_only=read_only)
        try:
            checked_output_path(str(default), label="기본 출력 폴더")
        except HTTPException as exc:
            raise HTTPException(
                status_code=422,
                detail=f"{exc.detail} — 출력 폴더(output_dir)를 {ANALYSIS_OUTPUT_ROOTS_ENV} 안으로 지정하세요",
            ) from exc
    return None


#: What a rule file may be named (``core.rules.detect_rule_format``: YARA-lite, JSON, YAML).
RULE_FILE_SUFFIXES = frozenset({".json", ".yaml", ".yml", *YARA_RULE_EXTS})
RUN_INPUT_FILE_SCOPE = f"처리 작업 증거 루트·출력 폴더 또는 서버 허용 루트({ANALYSIS_ROOTS_ENV}·{ANALYSIS_OUTPUT_ROOTS_ENV})"


def run_input_file_roots(
    root: str, output_dir: str | Path, *, approved_folders: Sequence[str] = ()
) -> list[Path]:
    """Where a run may read a file the request names (rule file, known-good feed).

    The run's own evidence root and output folder (both already checked against
    the server roots) plus every configured server root. The run's own folders
    are the floor, so a deployment that set no root list still confines these
    files: a feed's bytes are copied into the output folder that the output-file
    API serves (``archive_known_good_feeds``) and a rule file is read and
    parsed, so an unconfined path hands server files to whoever holds a token.
    """
    # Keep the approved canonical evidence path. Re-resolving it here could
    # add a different directory to the allowlist after capture_root checked it.
    outputs = extra_analysis_roots(ANALYSIS_OUTPUT_ROOTS_ENV)
    roots = [Path(root), *extra_analysis_roots(ANALYSIS_ROOTS_ENV), *outputs]
    for raw in (output_dir, *approved_folders):
        folder = Path(raw)
        try:
            resolved = (confine_path(str(folder), outputs, label="출력 폴더", scope=ANALYSIS_OUTPUT_ROOTS_ENV)
                        if outputs else folder.resolve())
        except HTTPException as exc:
            raise as_422(exc) from exc
        roots.extend((folder, resolved))
    return roots


def checked_run_input_file(
    raw: str, *, label: str, roots: list[Path], suffixes: frozenset[str] | set[str], allow_dir: bool = False,
    approved_inputs: dict[str, FileIdentity] | None = None,
) -> str:
    """A file a run reads: inside ``roots`` (422, like every other run path) and of a kind its reader supports (400).

    Returned in the spelling of the root it is in (``same_folder_spelling``), so a case or
    link variant of an allowed folder is stored as the path the check accepted."""
    try:
        lexical = str(same_folder_spelling(Path(lexical_absolute_path(raw, label=label)), roots))
        resolved = confine_path(lexical, roots, label=label, scope=RUN_INPUT_FILE_SCOPE)
    except HTTPException as exc:
        raise as_422(exc) from exc
    if approved_inputs is not None:
        # Resolve the trusted root spelling only (e.g. /var on macOS).
        # Every component below it, including the leaf, must be link-free.
        base = max((p for p in roots if Path(lexical).is_relative_to(p)), key=lambda p: len(p.parts))
        path = base.resolve() / Path(lexical).relative_to(base)
        try:
            if path != resolved:
                raise OSError(f"Link in approved input path: {lexical}")
            identity = approve_path(path)
            if not allow_dir and not stat.S_ISREG(identity[4]):
                raise OSError(f"Expected regular file: {path}")
        except OSError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        directory_allowed = allow_dir and stat.S_ISDIR(identity[4])
        lexical = str(path)
        approved_inputs[lexical] = identity
    else:
        directory_allowed = allow_dir and Path(lexical).is_dir()
    if not directory_allowed and Path(lexical).suffix.lower() not in suffixes:
        raise HTTPException(
            status_code=400,
            detail=f"{label} 파일 형식을 지원하지 않습니다({', '.join(sorted(suffixes))}): {lexical}",
        )
    return lexical


@dataclass
class RunInputApproval:
    root: str = ""
    identities: dict[str, FileIdentity] = field(default_factory=dict)

    def capture_root(self, checked_root: str) -> None:
        roots = extra_analysis_roots(ANALYSIS_ROOTS_ENV)
        try:
            path = (confine_path(checked_root, roots, label="처리 작업 증거", scope=ANALYSIS_ROOTS_ENV)
                    if roots else Path(checked_root).resolve())
            identity = approve_path(path)
            members = image_input_paths(path) if stat.S_ISREG(identity[4]) else [path]
            self.root = str(members[0])
            self.identities[self.root] = identity
            for member in members[1:]:
                if roots:
                    confine_path(str(member), roots, label="처리 작업 증거", scope=ANALYSIS_ROOTS_ENV)
                segment = approve_path(member)
                if not stat.S_ISREG(segment[4]):
                    raise OSError(f"Expected regular image segment: {member}")
                self.identities[str(member)] = segment
        except HTTPException as exc:
            raise as_422(exc) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=400, detail=f"경로가 없습니다: {exc.filename}") from exc
        except OSError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


def checked_run_inputs(
    root: str,
    rules: str | None,
    known_good_hash_feeds: Sequence[str],
    *,
    mode: str,
    read_only: bool,
    output_dir: str | None,
    approved_folders: Sequence[str] = (),
    approval: RunInputApproval | None = None,
) -> tuple[str, str | None, str | None, tuple[str, ...]]:
    """Every path a run request names: ``root``, output folder, rule file, known-good feeds (422/400; R1·R10).

    ``root`` follows ``RAPIDTRIAGE_ANALYSIS_ROOTS`` and the output folder
    ``RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS``; the rule file and the feeds must lie
    under the run's own root/output folder or a configured root
    (``run_input_file_roots``), which also holds with neither list set.
    """
    # A path from the other OS is named before the root list is consulted: "윈도우 경로입니다 …"
    # tells the examiner what to type, where a confinement 422 only says it is outside the roots.
    foreign = foreign_path_message(root)
    if foreign:
        raise HTTPException(status_code=400, detail=foreign)
    checked_root = checked_local_path(root, label="처리 작업 증거", confine_to_analysis_roots=True)
    checked_output = checked_run_output_dir(output_dir, root=checked_root, mode=mode, read_only=read_only)
    try:
        # Probing the root (is_file/resolve) raises EACCES on a folder the service account cannot
        # traverse: that is the examiner's path, a 400, not a crash report.
        own_output = checked_output or default_run_output_dir(
            Path(checked_root).resolve(), mode, read_only=read_only
        )
    except OSError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if approval is None:
        input_root = str(Path(checked_root).resolve())
    else:
        approval.capture_root(checked_root)
        input_root = approval.root
    file_roots = run_input_file_roots(input_root, own_output, approved_folders=approved_folders)
    if input_root != checked_root:
        file_roots.insert(0, Path(checked_root))
    checked_rules = (
        checked_run_input_file(
            rules, label="규칙 파일", roots=file_roots, suffixes=RULE_FILE_SUFFIXES,
            approved_inputs=approval.identities if approval else None,
        )
        if rules and rules.strip()
        else None
    )
    feeds = tuple(
        checked_run_input_file(
            path.strip(),
            label="known-good 해시 피드",
            roots=file_roots,
            suffixes=KNOWN_GOOD_FEED_FILE_SUFFIXES,
            allow_dir=True,
            approved_inputs=approval.identities if approval else None,
        )
        for path in known_good_hash_feeds
        if path.strip()
    )
    return checked_root, checked_output, checked_rules, feeds


def run_request_from_body(request: RunCreateRequest, *, root: str | None = None, output_dir: str | None = None) -> RunRequest:
    """``RunRequest`` for a ``POST /api/runs`` body (also case runs: ``root``/``output_dir`` overrides).

    Paths are confined to the server roots and to the run's own folders
    (``checked_run_inputs``; 422/400). ``skip_groups``/``skip_tasks`` are
    run-plan ids (400 with a Korean message for unknown or unskippable ids).
    """
    approval = RunInputApproval()
    root, output_dir, rules, known_good_hash_feeds = checked_run_inputs(
        root if root is not None else request.root,
        request.rules,
        request.known_good_hash_feeds,
        mode=request.mode,
        read_only=request.read_only,
        output_dir=output_dir if output_dir is not None else request.output_dir,
        approval=approval,
    )
    skip_groups: tuple[str, ...] = ()
    skip_tasks: tuple[str, ...] = ()
    if request.skip_groups or request.skip_tasks:
        try:
            groups, tasks = validate_skip_targets(request.mode, request.skip_groups, request.skip_tasks)
        except PlanTargetError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        skip_groups, skip_tasks = tuple(groups), tuple(tasks)
    return RunRequest(
        approved_inputs=approval.identities,
        approved_root=approval.root,
        root=root,
        mode=request.mode,
        output_dir=output_dir,
        input_kind=request.input_kind,
        rules=rules,
        dry_run=request.dry_run,
        read_only=request.read_only,
        max_extract_size_bytes=request.max_extract_size_bytes,
        max_file_count=request.max_file_count,
        memory_cap_bytes=request.memory_cap_bytes,
        e01_partition_start_sector=request.e01_partition_start_sector,
        overwrite=request.overwrite,
        resume=request.resume,
        extract=request.extract,
        known_good_hash_feeds=known_good_hash_feeds,
        media_hash_profile=request.media_hash_profile,
        hide_known_good=request.hide_known_good,
        known_good_max_hash_bytes=request.known_good_max_hash_bytes,
        skip_groups=skip_groups,
        skip_tasks=skip_tasks,
        memory_residue=request.memory_residue,
    )


def check_retry_paths(job: RunJob, *, resume: bool, lookup: Callable[[str], RunJob | None] | None = None) -> RunRequest:
    """A retry re-runs the stored request: its paths must still be inside the server roots.

    A run registered before the roots were set (``runs.json``) or imported is
    otherwise re-run against evidence or into a folder outside them. A retry
    copies the rule file and feeds unchanged while its output folder moves, so
    those stored paths may also lie in an output folder of a run earlier in the
    retry chain (``retry_of_run_id`` up to the first request, ``lookup`` finds
    each run): the folder that request approved them in. A folder counts only
    while it still passes the output-folder check, and only the stored paths are
    read from it.
    """
    request = job.request
    target = job.output_dir() if resume else fresh_retry_output_dir(job)
    approval = RunInputApproval()
    root, _, rules, feeds = checked_run_inputs(
        request.root,
        request.rules,
        request.known_good_hash_feeds,
        mode=request.mode,
        read_only=request.read_only,
        output_dir=str(target) if target is not None else None,
        approved_folders=retry_chain_output_folders(job, lookup),
        approval=approval,
    )
    if request.approved_inputs:
        for name in request.approved_inputs.keys() | approval.identities.keys():
            previous = request.approved_inputs.get(name)
            current = approval.identities.get(name)
            # A folder (the evidence root, a feed folder) stays the same folder while entries
            # come and go below it (run outputs, a .DS_Store); its members are captured anew.
            if previous and current and stat.S_ISDIR(previous[4]) and same_directory(previous, current):
                continue
            if previous != current:
                raise HTTPException(status_code=422, detail=f"Approved input changed before retry: {name}")
    return replace(request, root=root, rules=rules, known_good_hash_feeds=feeds,
                   approved_root=approval.root, approved_inputs=approval.identities)


def retry_chain_output_folders(job: RunJob, lookup: Callable[[str], RunJob | None] | None) -> tuple[str, ...]:
    """Output folders (as requested and as resolved) of ``job`` and every run it retries that still pass the output-folder check."""
    folders: list[str] = []
    seen: set[str] = set()
    current: RunJob | None = job
    while current is not None and current.run_id not in seen:
        seen.add(current.run_id)
        request = current.request
        resolved = current.output_dir()
        for candidate in (request.output_dir, str(resolved) if resolved is not None else None):
            if not candidate or candidate in folders:
                continue
            try:
                checked = checked_run_output_dir(
                    candidate, root=request.root, mode=request.mode, read_only=request.read_only
                )
            except HTTPException:
                continue
            if checked:
                folders.append(checked)
        current = lookup(current.retry_of_run_id) if lookup is not None and current.retry_of_run_id else None
    return tuple(folders)


def unknown_artifact_kinds(
    wanted: set[str],
    outputs: Mapping[str, object],
    live: Mapping[str, object] | None,
    *,
    plan_known: bool = False,
) -> list[str]:
    """Requested artifact kinds this run cannot serve (empty when every one is known).

    A finished run knows its kinds from the ``artifacts_<kind>`` outputs. A live run
    also has the plan's pending kinds (``live["pending_kinds"]``): a planned provider
    whose output has not appeared yet is not an unknown kind, and the same request
    succeeds once it finishes. While a live run has neither, the server cannot tell —
    an empty answer means "nothing contradicted this", never "the kind exists".
    """
    available = {name.removeprefix("artifacts_") for name in outputs if name.startswith("artifacts_")}
    if live is not None:
        available.update(str(item) for item in live.get("available_kinds") or [])
        available.update(str(item) for item in live.get("pending_kinds") or [])
        if not plan_known:
            # The plan has not been read, so the server holds part of the run's kind list: a
            # provider that has not written its output yet looks unknown. Say nothing rather
            # than answering 422 for a kind the run is going to produce.
            return []
    return sorted(wanted - available)


def build_runs_router(
    store: RunJobStore,
    run_waits: RunWaits,
) -> APIRouter:
    router = APIRouter()

    @router.post("/api/runs", status_code=202)
    async def create_run(request: RunCreateRequest) -> dict[str, Any]:
        def queue_run() -> str:
            run_request = run_request_from_body(request)
            validate_run_evidence_source(run_request.approved_root or run_request.root, run_request.approved_inputs)
            try:
                return store.submit(run_request, owner=server_actor()).run_id
            except RunOutputDirBusy as exc:
                raise HTTPException(status_code=409, detail=str(exc))

        run_id = await run_in_threadpool(queue_run)
        if request.wait:
            await run_waits.wait(store, run_id)
        # Read after the wait: a run that ended right after the cap is reported as ended (PR #89 review P3).
        payload = await run_in_threadpool(lambda: store.get(run_id).to_dict(include_summary=request.wait))
        if request.wait:
            payload["wait_timed_out"] = payload["status"] in ACTIVE_JOB_STATUSES
        return payload


    @router.post("/api/runs/import", status_code=201)
    def import_run(request: RunImportRequest) -> dict[str, Any]:
        # Output roots only: an imported run's folder is written to (extract,
        # notes, reports, analyses), so it may never be an evidence folder. The
        # summary file inside it is checked too and read bounded (audit 1129 #4).
        summary_path = checked_run_summary_path(request.output_dir, label="가져올 처리 작업 출력 폴더")
        try:
            job = store.import_completed_run(summary_path, owner=server_actor())
        except (FileNotFoundError, OSError, json.JSONDecodeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        # WHY: an imported run's on-demand E01 tree reads its evidence from the image only while a
        # provider serves it; server startup starts one per stored run, an import starts its own.
        output_dir = job.output_dir()
        if output_dir is not None and output_dir.is_dir():
            ensure_lazy_trees_below(output_dir)
        return job.to_dict(include_summary=True)


    @router.get("/api/runs")
    def list_runs() -> dict[str, Any]:
        runs = []
        for job in store.list():
            row = job.to_dict()
            # Cross-case dialog filter (plan P1 §3.2 cross-case): one stat, no DB open.
            row.update(cross_case_eligibility(job))
            row["search_index_available"] = search_index_available(job)
            if job.status in PROGRESS_RUN_STATUSES:
                # Compact live progress for the run card (full payload on
                # GET /api/runs/{run_id}); finished runs skip the file read.
                row["progress"] = compact_run_progress(run_progress_payload(job))
            direct_read = direct_read_stats_payload(job)
            if direct_read is not None:
                row["direct_read"] = direct_read
            runs.append(row)
        return {"runs": runs}


    @router.get("/api/runs/{run_id}")
    def get_run(run_id: str) -> dict[str, Any]:
        payload = get_job_payload(store, run_id, include_summary=True)
        # Live per-provider progress (rapidtriage-run-progress.json); null
        # until the run has written it.
        job = get_job(store, run_id)
        payload["progress"] = run_progress_payload(job)
        payload.update(cross_case_eligibility(job))
        payload["search_index_available"] = search_index_available(job)
        direct_read = direct_read_stats_payload(job)
        if direct_read is not None:
            payload["direct_read"] = direct_read
        return payload


    @router.delete("/api/runs/{run_id}", status_code=204)
    def delete_run(run_id: str) -> None:
        """Removes the run from the list (its folder stays); the store records who removed it.

        409 while the run is queued/running (its status and output folder claim stay)."""
        try:
            store.remove(run_id, actor=server_actor())
        except KeyError:
            raise HTTPException(status_code=404, detail="처리 작업을 찾을 수 없습니다")
        except RunControlConflict as exc:
            raise HTTPException(status_code=409, detail=str(exc))


    @router.post("/api/runs/{run_id}/cancel")
    def cancel_run(run_id: str) -> dict[str, Any]:
        """"모두 취소" (= ``plan/control`` ``cancel_all``); the response adds the current ``plan``."""
        try:
            payload = store.cancel(run_id, by=server_actor()).to_dict(include_summary=True)
        except KeyError:
            raise HTTPException(status_code=404, detail="처리 작업을 찾을 수 없습니다")
        except RunControlConflict as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        payload["plan"] = store.plan_view(run_id)
        return payload


    @router.post("/api/runs/{run_id}/retry", status_code=202)
    def retry_run(run_id: str, body: RunRetryRequest | None = None) -> dict[str, Any]:
        """Run a failed/cancelled/interrupted run again; ``{resume: true}`` = "이어서 실행" (completed tasks reused).

        A fresh retry writes a new output folder (``<folder>-retry-<id>`` next to an explicit one);
        409 (Korean) while another queued/running run writes into the target folder."""
        resume = bool(body.resume) if body is not None else False
        checked_request = check_retry_paths(
            get_job(store, run_id),
            resume=resume,
            lookup=lambda previous_id: next((item for item in store.list() if item.run_id == previous_id), None),
        )
        try:
            payload = store.retry(run_id, resume=resume, owner=server_actor(), checked_request=checked_request).to_dict(include_summary=True)
        except KeyError:
            raise HTTPException(status_code=404, detail="처리 작업을 찾을 수 없습니다")
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        payload["retry_mode"] = "resume" if resume else "fresh"
        return payload


    @router.get("/api/runs/{run_id}/summary")
    def get_run_summary(run_id: str) -> dict[str, object]:
        job = get_job(store, run_id)
        if job.summary is None:
            raise HTTPException(status_code=409, detail=run_not_finished_message(job))
        try:
            case_path = default_case_path(store, run_id)
        except HTTPException:
            case_path = None
        return enrich_summary_counts(job.summary, case_path=case_path)


    @router.get("/api/runs/{run_id}/capabilities")
    def get_run_capabilities(run_id: str) -> dict[str, object]:
        job = get_job(store, run_id)
        if job.summary is None:
            raise HTTPException(status_code=409, detail=run_not_finished_message(job))
        # Completed run outputs are immutable; reuse the response until any
        # artifacts output (or the summary) changes on disk.
        cache_key = capability_response_cache_key(run_id, job.summary)
        cached = _CAPABILITY_RESPONSE_CACHE.get(cache_key)
        if cached is not None:
            return cached
        response = build_visible_capability_response(
            run_summary=job.summary,
            artifacts=read_run_artifacts_for_capabilities(store, run_id, job.summary),
        )
        if len(_CAPABILITY_RESPONSE_CACHE) >= CAPABILITY_RESPONSE_CACHE_MAX_ENTRIES:
            _CAPABILITY_RESPONSE_CACHE.pop(next(iter(_CAPABILITY_RESPONSE_CACHE)))
        _CAPABILITY_RESPONSE_CACHE[cache_key] = response
        return response


    @router.get("/api/runs/{run_id}/viewer-workflow-validation")
    def get_run_viewer_workflow_validation(run_id: str) -> dict[str, object]:
        job = get_job(store, run_id)
        if job.summary is None:
            raise HTTPException(status_code=409, detail=run_not_finished_message(job))
        return build_run_viewer_workflow_validation(store, run_id, job.summary)


    @router.get("/api/runs/{run_id}/outputs/{output_name}")
    def get_run_output(run_id: str, output_name: str) -> dict[str, object]:
        try:
            return store.read_output(run_id, output_name)
        except KeyError:
            raise HTTPException(status_code=404, detail="처리 작업 출력을 찾을 수 없습니다")
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc))


    @router.get("/api/runs/{run_id}/outputs/{output_name}/preview")
    def preview_run_output(run_id: str, output_name: str) -> dict[str, object]:
        path = get_output_path(store, run_id, output_name)
        return build_run_output_preview(run_id=run_id, output_name=output_name, output_path=path)


    @router.get("/api/runs/{run_id}/output-files")
    def get_run_output_files(run_id: str) -> dict[str, object]:
        try:
            return {"files": store.output_files(run_id)}
        except KeyError:
            raise HTTPException(status_code=404, detail="처리 작업을 찾을 수 없습니다")
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc))


    @router.get("/api/runs/{run_id}/outputs/{output_name}/file")
    def download_run_output(run_id: str, output_name: str) -> FileResponse:
        path = get_output_path(store, run_id, output_name)
        return FileResponse(path, filename=path.name)


    @router.get("/api/runs/{run_id}/tree")
    def get_run_tree(run_id: str) -> dict[str, object]:
        return build_run_tree(store, run_id)


    @router.get("/api/runs/{run_id}/dashboard")
    def get_run_dashboard(run_id: str) -> dict[str, object]:
        """접수 dashboard: run profile keywords, evidence source + partitions, export history."""
        return build_run_dashboard(store, run_id, get_job(store, run_id))


    @router.get("/api/runs/{run_id}/briefing")
    def get_run_briefing(run_id: str) -> dict[str, object]:
        """접수 브리핑: 특이사항·처리 문제 집계를 한국어 한 줄씩 요약(새 파싱 없음)."""
        return build_run_briefing(store, run_id, get_job(store, run_id))


    @router.get("/api/runs/{run_id}/case-notes")
    def get_run_case_notes(run_id: str) -> dict[str, object]:
        job = get_job(store, run_id)
        return {"run_id": run_id, **read_case_notes(notes_output_dir(job))}


    @router.put("/api/runs/{run_id}/case-notes")
    def put_run_case_notes(run_id: str, request: RunCaseNotesRequest) -> dict[str, object]:
        job = get_job(store, run_id)
        try:
            saved = write_case_notes(
                notes_output_dir(job),
                examiner=request.examiner.strip(),
                summary=request.summary.strip(),
                updated_by=server_actor(),
            )
        except OSError as exc:
            raise HTTPException(status_code=500, detail=str(exc))
        return {"run_id": run_id, **saved}


    @router.get("/api/runs/{run_id}/issues")
    def get_run_issues(run_id: str) -> dict[str, object]:
        return build_run_issues(store, run_id)


    @router.get("/api/runs/{run_id}/timeline")
    def get_run_timeline(
        run_id: str,
        offset: int = Query(0, ge=0),
        limit: int = Query(0, ge=0, le=1000),
        cursor: str | None = Query(default=None),
        time_from: str | None = Query(default=None, alias="from"),
        time_to: str | None = Query(default=None, alias="to"),
        weekday: list[str] = Query(default=[]),
        hours: str | None = Query(default=None),
        offhours: str | None = Query(default=None),
        tz: str | None = Query(default=None),
        partial: str | None = Query(default=None),
        content: list[str] = Query(default=[]),
        geo: str | None = Query(default=None),
        family: list[str] = Query(default=[]),
        event_type: list[str] = Query(default=[]),
        q: str | None = Query(default=None),
        histogram_rows: bool = Query(default=False),
        applied_filters: dict[str, list[str]] = Depends(strict_query_filters),
        view: str | None = Query(default=None),
        sort: str | None = Query(default=None),
        order: str | None = Query(default=None),
        locate: int | None = Query(default=None, ge=0),
    ) -> dict[str, object]:
        """Paged timeline events.

        ``view=list`` returns the lean listing page (``list_view``: no report-grade page blocks).

        ``sort=timestamp`` (``order`` = ``asc`` | ``desc``, or a ``:asc``/``:desc`` suffix; needs
        ``limit > 0``) orders the whole timeline - after the row conditions, when given - in the
        console's own evidence-time order (``evidence_sort``: instants by UTC 100 ns ticks, then
        wall clocks of undetermined zone, then unparseable text, then events without a time;
        ``desc`` reverses it; ties keep record order). Rows carry ``record_index``; the page reports
        ``sort = {key, order, status: "ready", progress, position?}`` (``locate=<record_index>`` →
        ``position`` in the sorted, filtered order, ``null`` when filtered out). The order is cached
        per timeline revision. Another sort key or order is a Korean 422.

        Row conditions (plan r4 §2.3) as on ``GET /artifacts``: ``from``, ``to``, ``weekday``,
        ``hours``, ``offhours``, ``tz``, ``partial``, ``content`` (row time = the event's
        ``timestamp``; content by ``details.artifact_type`` and the referenced file's extension).
        With any of them (``limit > 0``) ``offset``/``limit`` count matches, every event carries
        ``record_index`` (its position in ``events``) and the page reports ``matched``,
        ``record_count`` and ``pagination.conditions``. A bad value is a Korean 422; so is ``geo``
        (events carry no coordinates). ``family`` (repeatable; timeline only) keeps the events of
        those families (``row_conditions.event_family``, the ``group=kind`` histogram keys: the
        console's 계열 개요 opens its busiest span with it). The matching positions are cached per
        (timeline revision, conditions) so later pages do not rescan the events
        (``row_conditions.MATCH_CACHE``).

        With ``histogram_rows=1`` (paged requests), a parallel list gives each row's UTC epoch
        second or exclusion reason and partial flag for charting grid-only predicates.

        An undeclared query parameter is a Korean 422 listing the supported ones (never
        ignored); every page echoes the filters it applied as ``applied_filters``.
        """
        started = time.perf_counter()

        list_view = parse_view(view)
        reject_geo(geo)
        conditions = row_conditions_or_422(
            time_from=time_from,
            time_to=time_to,
            weekday=weekday,
            hours=hours,
            offhours=offhours,
            tz=tz,
            partial=partial,
            content=content,
            family=family,
        )
        wanted_event_types = parse_type_values_or_422(event_type, param="event_type")
        text_tokens = parse_text_query_or_422(q)
        extra_filter = combine_predicates(
            (lambda row: nfc_fold(row.get("event_type")) in wanted_event_types) if wanted_event_types else None,
            (lambda row: row_matches_text(row, text_tokens, collection="timeline")) if text_tokens else None,
        )
        extra_key = (
            (tuple(sorted(wanted_event_types)) if wanted_event_types else None, text_tokens)
            if extra_filter is not None
            else None
        )
        sort_order = _timeline_sort_order(sort, order)

        def timeline_page(page: dict[str, object]) -> dict[str, object]:
            # The first page of a timeline view = the analyst entered the timeline.
            if offset == 0 and not cursor:
                record_timeline_entered(run_id, page, int((time.perf_counter() - started) * 1000))
            response = with_applied_filters(project_page(page, "events") if list_view else page, applied_filters)
            if histogram_rows:
                events = page.get("events")
                response["histogram_rows"] = histogram_page_rows(events if isinstance(events, list) else [], conditions)
            return response

        if histogram_rows and limit <= 0:
            raise HTTPException(status_code=400, detail=FILTER_LIMIT_MESSAGE)
        if conditions is None and extra_filter is None and sort_order is None:
            indexed = _indexed_page(run_id, "timeline", "events", offset=offset, limit=limit, cursor=cursor)
            page = indexed[0] if indexed is not None else None
            if page is None:
                page = paginate_payload(get_named_output(store, run_id, "timeline"), "events", offset=offset, limit=limit, cursor=cursor)
            return timeline_page(page)
        if limit <= 0:
            raise HTTPException(status_code=400, detail=FILTER_LIMIT_MESSAGE)
        timeline_path = get_output_path(store, run_id, "timeline")
        index = large_output_index(timeline_path)
        page: dict[str, object] | None = None
        if index is not None and index.count("events") is not None:
            # Large output: rows are read from the row index; a full pass streams it in chunks.
            try:
                page = _timeline_rows_page(
                    index.payload_with_placeholders(["events"]),
                    LazyRows(index, "events"),
                    ("timeline", run_id, index.stamp),
                    conditions,
                    sort_order,
                    offset=offset,
                    limit=limit,
                    locate=locate,
                    extra_filter=extra_filter,
                    extra_key=extra_key,
                )
            except StaleIndexError:
                LOGGER.info("timeline of run %s changed while read through its row index; parsing it whole", run_id)
        if page is None:
            stamp = output_stamp(timeline_path)
            head = get_named_output(store, run_id, "timeline")
            # Cache under the revision only when the payload read is that revision (not rewritten meanwhile).
            scope = ("timeline", run_id, stamp) if output_stamp(timeline_path) == stamp else None
            events = head.get("events") if isinstance(head.get("events"), list) else []
            page = _timeline_rows_page(
                head,
                events,
                scope,
                conditions,
                sort_order,
                offset=offset,
                limit=limit,
                locate=locate,
                extra_filter=extra_filter,
                extra_key=extra_key,
            )
        return timeline_page(page)


    def _timeline_rows_page(
        head: Mapping[str, object],
        events: Sequence[object],
        scope: tuple[object, ...] | None,
        conditions: RowConditions | None,
        sort_order: str | None,
        *,
        offset: int,
        limit: int,
        locate: int | None,
        extra_filter: Callable[[Mapping[str, object]], bool] | None = None,
        extra_key: tuple[object, ...] | None = None,
    ) -> dict[str, object]:
        """Filtered and/or sorted timeline page over ``events``; ``scope`` (run + timeline revision)
        prefixes the ``MATCH_CACHE`` keys (``None``: nothing is cached)."""

        def cache_key(*parts: object) -> tuple[object, ...] | None:
            return (*scope, *parts) if scope is not None else None

        def match(conds: RowConditions) -> array:
            # WHY: Drilldowns into different artifact families share the same timestamp scan.
            # The cached span is read in contiguous runs so indexed rows aren't decoded one at a time.
            base = conds.without_family()
            if conds.family is None or base is None:
                return matched_indices(events, conds.predicate("timeline"), cache_key(conds.cache_key()))
            family = conds.family
            # WHY: Paging one family keeps its timestamp span available for the next drilldown.
            MATCH_CACHE.touch(cache_key(base.cache_key()))
            return MATCH_CACHE.get_or_compute(
                cache_key(conds.cache_key()),
                lambda: (
                    index
                    for index, row in rows_at(events, match(base))
                    if isinstance(row, Mapping) and event_family(row) in family
                ),
            )

        matched = match(conditions) if conditions is not None else None
        if extra_filter is not None:
            if matched is None:
                matched = matched_indices(events, extra_filter, cache_key("extra", extra_key))
            else:
                base_key = conditions.cache_key() if conditions is not None else None
                matched = MATCH_CACHE.get_or_compute(
                    cache_key("extra", base_key, extra_key),
                    lambda: (
                        index
                        for index, row in rows_at(events, matched)
                        if isinstance(row, Mapping) and extra_filter(row)
                    ),
                )
        is_filtered = conditions is not None or extra_filter is not None
        if sort_order is None:
            positions: Sequence[int] = matched if matched is not None else range(len(events))
        else:
            ordered = MATCH_CACHE.get_or_compute(cache_key("order", sort_order), lambda: timeline_order(events, sort_order))
            if matched is None or not is_filtered:
                positions = ordered
            else:
                keep = set(matched)
                positions = MATCH_CACHE.get_or_compute(
                    cache_key("order", sort_order, conditions.cache_key() if conditions is not None else None, extra_key),
                    lambda: (item for item in ordered if item in keep),
                )
        rows, pagination = rows_page(
            events, positions, collection="events", offset=offset, limit=limit, filtered=is_filtered
        )
        if conditions is not None:
            pagination["conditions"] = conditions.describe()
        page = {key: value for key, value in head.items() if key != "events"}
        page["events"] = rows
        page["record_count"] = len(events)
        page["matched"] = pagination["matched"]
        page["pagination"] = pagination
        if sort_order is not None:
            sort_block: dict[str, object] = {"key": "timestamp", "order": sort_order, "status": "ready", "progress": 1}
            if locate is not None:
                sort_block["position"] = next((i for i, item in enumerate(positions) if item == locate), None)
            page["sort"] = sort_block
        return page


    def _timeline_sort_order(sort: str | None, order: str | None) -> str | None:
        """``asc`` / ``desc`` of a timeline ``sort=timestamp`` (``None`` without ``sort``); else a Korean 422."""
        key = (sort or "").strip()
        if not key:
            return None
        head, _, suffix = key.rpartition(":")
        if head and suffix.lower() in SORT_ORDERS:
            key, order = head, order or suffix
        if key != "timestamp":
            raise HTTPException(status_code=422, detail="타임라인은 시각(timestamp) 정렬만 지원합니다")
        value = (order or "asc").strip().lower()
        if value not in SORT_ORDERS:
            raise HTTPException(status_code=422, detail="정렬 방향(order)은 asc 또는 desc여야 합니다")
        return value


    def _indexed_page(
        run_id: str,
        output_name: str,
        collection: str,
        *,
        offset: int,
        limit: int,
        cursor: str | None,
        placeholders: Sequence[str] = (),
        base: Callable[[dict[str, object]], dict[str, object]] | None = None,
    ) -> tuple[dict[str, object], JsonRowIndex] | None:
        """Unfiltered page of ``collection`` read through the row index of a large output.

        ``None`` when the output is small enough for the parsed-output cache, has no index
        (``json_rows``) or ``limit`` asks for the whole payload: the caller pages the parsed
        payload. The page equals ``paginate_payload`` over the parsed payload (same key order).
        """
        if limit <= 0:
            return None
        try:
            index = large_output_index(get_output_path(store, run_id, output_name))
        except OSError:
            index = None
        total = index.count(collection) if index is not None else None
        if index is None or (total is None and collection in index.keys()):
            return None  # no index, or the collection is not an array: page the parsed payload
        try:
            payload = index.payload_with_placeholders([collection, *placeholders])
            page = paginate_payload(
                base(payload) if base is not None else payload,
                collection,
                offset=offset,
                limit=limit,
                cursor=cursor,
                row_window=(lambda start, count: index.rows(collection, start, start + count)) if total else (lambda _start, _count: []),
                window_total=total or 0,
            )
        except JsonLayoutError:
            LOGGER.info("row index of %s is stale; parsing the whole output", output_name)
            return None
        return page, index


    @router.get("/api/runs/{run_id}/timeline-histogram", dependencies=[Depends(strict_query_filters)])
    def get_run_timeline_histogram(
        run_id: str,
        time_from: str | None = Query(default=None, alias="from"),
        time_to: str | None = Query(default=None, alias="to"),
        instants: str | None = Query(default=None, pattern="^1$"),
        group: str = Query(default="source", pattern="^(source|kind)$"),
        weekday: list[str] = Query(default=[]),
        hours: str | None = Query(default=None),
        offhours: str | None = Query(default=None),
        tz: str | None = Query(default=None),
        partial: str | None = Query(default=None),
        content: list[str] = Query(default=[]),
        geo: str | None = Query(default=None),
        family: list[str] = Query(default=[]),
        view: str | None = Query(default=None),
    ) -> dict[str, object]:
        """Time buckets over timeline row conditions, grouped by source or event family.

        ``instants=1`` also reports excluded wall clocks as ``zone_undetermined_events``
        for the console's quick ranges and family overview.
        """
        parse_view(view)  # The histogram is already compact for view=list callers.
        reject_geo(geo)
        conditions = row_conditions_or_422(
            time_from=time_from,
            time_to=time_to,
            weekday=weekday,
            hours=hours,
            offhours=offhours,
            tz=tz,
            partial=partial,
            content=content,
            family=family,
            error_prefix="히스토그램 범위 시각 또는 행 조건 오류: ",
        )
        try:
            revision = file_revision(get_output_path(store, run_id, "timeline").stat())
        except OSError:
            revision = None
        cache_key = (
            run_id, revision, time_from, time_to, instants, group, tuple(weekday), hours, offhours, tz, partial,
            tuple(content), tuple(family),
        )
        cached = _TIMELINE_HISTOGRAM_CACHE.get(cache_key) if revision is not None else None
        if cached is not None:
            return cached
        payload = get_named_output(store, run_id, "timeline")
        histogram = build_timeline_histogram(
            payload,
            conditions=conditions,
            grid_scope=True,
            instants_only=instants == "1",
            group=group,
            max_source_rows=MAX_FAMILY_ROWS if group == "kind" else MAX_SOURCE_ROWS,
        )
        if revision is not None:
            if len(_TIMELINE_HISTOGRAM_CACHE) >= TIMELINE_HISTOGRAM_CACHE_MAX_ENTRIES:
                _TIMELINE_HISTOGRAM_CACHE.pop(next(iter(_TIMELINE_HISTOGRAM_CACHE)), None)
            _TIMELINE_HISTOGRAM_CACHE[cache_key] = histogram
        return histogram


    @router.get("/api/runs/{run_id}/indicators")
    def get_run_indicators(
        run_id: str,
        offset: int = Query(0, ge=0),
        limit: int = Query(0, ge=0, le=1000),
        cursor: str | None = Query(default=None),
        indicator_type: list[str] = Query(default=[], alias="type"),
        q: str | None = Query(default=None),
        view: str | None = Query(default=None),
        applied_filters: dict[str, list[str]] = Depends(strict_query_filters),
    ) -> dict[str, object]:
        """Paged indicators with optional server-side ``type`` and ``q`` filters."""
        list_view = parse_view(view)
        wanted_types = parse_type_values_or_422(indicator_type, param="type")
        text_tokens = parse_text_query_or_422(q)
        payload = get_named_output(store, run_id, "indicators")
        if wanted_types is None and text_tokens is None:
            page = paginate_payload(payload, "indicators", offset=offset, limit=limit, cursor=cursor)
            return with_applied_filters(project_page(page, "indicators") if list_view else page, applied_filters)
        if limit <= 0:
            raise HTTPException(status_code=400, detail=FILTER_LIMIT_MESSAGE)
        predicate = combine_predicates(
            (lambda row: nfc_fold(row.get("type")) in wanted_types) if wanted_types else None,
            (lambda row: row_matches_text(row, text_tokens, collection="indicators")) if text_tokens else None,
        )
        assert predicate is not None
        all_rows = payload.get("indicators") if isinstance(payload.get("indicators"), list) else []
        rows, pagination = filter_indexed_rows(
            all_rows, collection="indicators", predicate=predicate, offset=offset, limit=limit
        )
        page = {key: value for key, value in payload.items() if key != "indicators"}
        page["indicators"] = rows
        page["record_count"] = len(all_rows)
        page["matched"] = pagination["matched"]
        page["pagination"] = pagination
        return with_applied_filters(project_page(page, "indicators") if list_view else page, applied_filters)


    @router.get("/api/runs/{run_id}/indicators/ti-enrichment")
    def get_run_indicator_ti_enrichment(
        run_id: str,
        ti_feed: list[str] = Query(default=[]),
        include_unmatched: bool = Query(False),
        limit: int = Query(250, ge=1, le=1000),
    ) -> dict[str, object]:
        payload = get_named_output(store, run_id, "indicators")
        try:
            return build_indicator_ti_enrichment_package(
                payload,
                ti_feeds=[
                    Path(checked_local_path(path, label="TI 피드", confine_to_analysis_roots=True)).resolve()
                    for path in ti_feed
                ],
                include_unmatched=include_unmatched,
                limit=limit,
            )
        except IndicatorSummaryError as exc:
            raise HTTPException(status_code=400, detail=str(exc))


    @router.get("/api/runs/{run_id}/artifact-family-counts", dependencies=[Depends(strict_query_filters)])
    def get_artifact_family_counts(
        run_id: str,
        time_from: str | None = Query(default=None, alias="from"),
        time_to: str | None = Query(default=None, alias="to"),
        weekday: list[str] = Query(default=[]),
        hours: str | None = Query(default=None),
        offhours: str | None = Query(default=None),
        tz: str | None = Query(default=None),
        partial: str | None = Query(default=None),
        content: list[str] = Query(default=[]),
        geo: str | None = Query(default=None),
    ) -> dict[str, object]:
        """Count grid rows by parser catalog family in a completed run, before pagination."""
        job = get_job(store, run_id)
        if job.summary is None:
            raise HTTPException(status_code=409, detail=run_not_finished_message(job))
        outputs = job.summary.get("outputs")
        if not isinstance(outputs, dict):
            raise HTTPException(status_code=409, detail="처리 작업의 출력 목록을 찾을 수 없습니다")
        conditions = row_conditions_or_422(
            time_from=time_from, time_to=time_to, weekday=weekday, hours=hours,
            offhours=offhours, tz=tz, partial=partial, content=content, geo=geo,
        )
        return count_artifact_families(store, run_id, outputs, conditions.predicate("artifacts") if conditions else None)


    @router.get("/api/runs/{run_id}/artifacts")
    def get_run_artifacts(
        run_id: str,
        offset: int = Query(0, ge=0),
        limit: int = Query(0, ge=0, le=1000),
        cursor: str | None = Query(default=None),
        kind: list[str] = Query(default=[]),
        path_contains: str | None = Query(default=None),
        sort: str | None = Query(default=None),
        order: str | None = Query(default=None),
        locate: int | None = Query(default=None, ge=0),
        artifact_type: list[str] = Query(default=[]),
        catalog_family: list[str] = Query(default=[]),
        after: str | None = Query(default=None),
        flag: list[str] = Query(default=[]),
        flag_grade: str | None = Query(default=None),
        browser: list[str] = Query(default=[]),
        service: list[str] = Query(default=[]),
        event_id: list[str] = Query(default=[]),
        record_id: list[str] = Query(default=[]),
        evtx_record_state: list[str] = Query(default=[]),
        logon_type: list[str] = Query(default=[]),
        provider_name: list[str] = Query(default=[]),
        user_name: list[str] = Query(default=[]),
        channel: list[str] = Query(default=[]),
        channel_group: list[str] = Query(default=[]),
        time_from: str | None = Query(default=None, alias="from"),
        time_to: str | None = Query(default=None, alias="to"),
        weekday: list[str] = Query(default=[]),
        hours: str | None = Query(default=None),
        offhours: str | None = Query(default=None),
        tz: str | None = Query(default=None),
        partial: str | None = Query(default=None),
        content: list[str] = Query(default=[]),
        geo: str | None = Query(default=None),
        q: str | None = Query(default=None),
        applied_filters: dict[str, list[str]] = Depends(strict_query_filters),
        view: str | None = Query(default=None),
    ) -> dict[str, object]:
        """Page per-kind artifact rows; every row carries its JSONL ``record_index``.

        ``view=list`` (the console grid) returns lean kind pages (``list_view``): row
        ``details`` without the nested parser profiles / manifests (dropped keys in
        ``details_omitted``) and no report-grade page blocks. The same request without
        ``view`` (e.g. ``kind=<kind>&offset=<record_index>&limit=1``) gives the full row.

        Row conditions (plan r4 §2.3, ``row_conditions``): ``from``/``to`` (inclusive ISO-8601
        bounds on the row time; no offset = ``tz``), ``weekday`` (repeatable or comma-joined
        ``mon``..``sun``), ``hours`` (``HH-HH`` local window, wraps midnight: ``18-09``),
        ``offhours=1`` (업무 외 시간: ``hours`` default ``18-09`` OR ``weekday`` default
        ``sat,sun``), ``tz`` (``UTC`` | ``+09:00`` | IANA name; default UTC), ``partial=1`` (부분
        결과: parser error / truncation / decrypt failure / partial coverage rows), ``content``
        (repeatable: document, image, video, audio, archive, executable, database, mail) and
        ``geo=lat_min,lon_min,lat_max,lon_max`` (rows whose coordinates fall in the box). They
        AND with every other filter, need ``limit > 0``, compose like ``artifact_type``
        (streaming; across kinds when zero or several ``kind`` are given; with ``sort`` the sorted
        index is narrowed to the matching records) and are echoed as ``conditions`` in the
        pagination; a bad value is a 422 with a Korean message.

        ``browser`` / ``service`` (repeatable, exact, case-sensitive) keep only
        rows whose ``details.browser`` / ``details.service`` equals one of the
        values (``browser=ie-edge-legacy``: the WebCacheV01 rows;
        ``service=Slack``: one desktop messenger app). They compose with every
        other filter like ``artifact_type`` (``limit > 0``; an empty, over-long
        or control-character value is a 422 with a Korean message); the
        pagination reports ``fields``. ``/tree`` gives the matching counts
        (``field_type_counts``). The event-log record fields ``event_id``,
        ``record_id``, ``evtx_record_state`` (``live`` / ``slack-recovered``…),
        ``logon_type``, ``provider_name`` and ``user_name`` filter the same way
        (exact ``details.<field>``; rows without the field never match:
        ``kind=eventlog&event_id=1102`` keeps the 1102 event records only:
        without an ``artifact_type`` these fields imply
        ``artifact_type=eventlog-event`` (echoed in ``applied_filters``); the
        detections made from them are listed with
        ``artifact_type=eventlog-detection``). Every row carries ``hit_type``.

        A query parameter this route does not declare is a Korean 422 listing
        the supported ones (D26 #5: never ignored as if the rows were
        filtered); every response echoes the filters it applied as
        ``applied_filters`` (``{name: [values]}``, paging/sort parameters left out).

        ``channel`` (repeatable; plan r3-os-depth §3.2 O2) keeps only rows whose
        ``details.channel`` equals one of the values exactly (event-log
        channel names such as ``Security`` or
        ``Microsoft-Windows-PowerShell/Operational``; ``/tree`` lists them per
        channel group). It composes like ``artifact_type`` (streaming filter,
        ``limit > 0``, across kinds when zero or several ``kind`` are given;
        rows without a channel never match). An empty, over-long (> 256
        characters) or control-character value, or more than 256 values, is a
        422 with a Korean message. ``channel_group`` (repeatable) selects
        whole channel groups of ``core.eventlog_channels`` (``security``,
        ``system``, ``application``, ``powershell``, ``defender``,
        ``firewall``, ``task-scheduler``, ``storage``, ``user-pnp``,
        ``office-alerts``, ``rdp``, ``other``, ``none`` = no channel,
        ``services`` = System rows of the Service Control Manager); it is
        OR-ed with ``channel`` (unknown ids are a Korean 422).

        ``catalog_family`` (repeatable, OR) selects the same parser-type families as
        ``/artifact-family-counts``, including ``__unclassified__`` for missing or unmapped types.

        Different filter kinds (``artifact_type``, ``path_contains``,
        ``channel``/``channel_group``, ``browser``, ``service``, ``flag``) AND
        together; repeated values of one kind OR.

        특이사항 (plan viewer-families §3.1): every row carries ``flags`` (the
        newest completed ``triage-flags`` set; ``[]`` when none) and the
        response reports ``flags_join = {status: joined|no_source|too_large|
        skipped, source?, analysis_id?, generated_at?, catalog_version?,
        reason?}``. ``flag`` (repeatable rule id: any of) and ``flag_grade``
        (``A``/``B``/``C``: strongest flag at least that grade) filter
        server-side (``limit > 0``; unknown ids / grades are a 422, no flag set
        a 409); they compose with ``kind``, ``artifact_type``,
        ``path_contains`` and ``sort`` (zero or several kinds page across
        kinds like ``artifact_type``). ``sort=flags`` (one kind) orders A, B,
        C rows first (record order inside a grade) and then the unflagged rows.

        ``artifact_type`` (repeatable) keeps only rows of those types: a
        streaming filter (with ``limit > 0``) composable with ``kind``,
        ``sort`` and ``path_contains``; its pagination reports
        ``scanned``/``truncated`` like ``path_contains``. Every kind page
        reports ``record_count`` (unfiltered) and ``matched`` (filtered count,
        exact when the scan reached the end of the kind, else ``null``).

        With ``artifact_type`` and/or ``path_contains`` and zero or several
        ``kind`` (no ``sort``),
        ``offset``/``limit`` page the matches across kinds as one collection
        (kind order: as requested, else alphabetical), scanning at most
        ``CROSS_KIND_SCAN_CAP`` rows per request; the response adds
        ``cross_kind`` = ``{kinds, offset, limit, returned, order, record_count,
        matched, has_more, next_offset, next_after, scanned, truncated}`` and
        each kind page holds only its rows of that window. Pass
        ``after=<next_after>`` to continue behind the last consumed row.

        ``sort`` (``timestamp`` | ``details.<name>``, optionally suffixed
        ``:asc``/``:desc``; an explicit ``order`` wins over the suffix) sorts
        the whole kind through an in-memory index built in the background (see
        ``artifact_sort``); it requires exactly one ``kind``. ``order``
        without ``sort`` is ignored. ``locate=<record_index>`` adds
        ``sort.position`` (that record's 0-based position in the sorted order).
        """
        list_view = parse_view(view)
        job = get_job(store, run_id)
        live: dict[str, object] | None = None
        live_plan_known = False
        gave_up: set[str] = set()
        if job.summary is None:
            # Live browsing (plan P2 §3.4): the provider kinds finished so far.
            live = live_run_block(store, run_id, job)
            # The states come from the plan: their presence is how far the kind list is known.
            plan_states = live.pop("kind_states", None) or {}
            live_plan_known = bool(plan_states)
            # A provider the plan already gave up on will never write its output: its kind is
            # unknown now, exactly as it is once the run finishes without that output.
            gave_up = {
                name
                for name, state in plan_states.items()
                if str((state or {}).get("state") or "") in {"skipped", "cancelled"}
            }
            if not live["available_kinds"] and job.status not in ACTIVE_RUN_STATUSES:
                raise HTTPException(status_code=409, detail=run_not_finished_message(job))
            outputs = {name: str(path) for name, path in store.provisional_outputs(run_id).items()}
        else:
            outputs = job.summary.get("outputs")
        if not isinstance(outputs, dict):
            raise HTTPException(status_code=409, detail="run has no outputs")
        wanted_kinds = {item.strip() for item in kind if item.strip()}
        # An unknown kind is a 422, not an empty page: a typo or a stale link must not look like
        # "this run has no such data" (the other filters already answer a bad value this way).
        live_for_kinds = (
            {**live, "pending_kinds": [k for k in live.get("pending_kinds") or [] if k not in gave_up]}
            if live is not None and gave_up
            else live
        )
        unknown_kinds = unknown_artifact_kinds(
            wanted_kinds, outputs, live_for_kinds, plan_known=live is not None and live_plan_known
        )
        if unknown_kinds:
            raise HTTPException(
                status_code=422,
                detail=(
                    f"지원하지 않는 유형입니다: {', '.join(unknown_kinds)}"
                    " (/tree 또는 artifacts?limit=1 응답의 유형 목록을 확인하세요)"
                ),
            )
        wanted_types = frozenset(item.strip() for item in artifact_type if item.strip()) or None
        try:
            wanted_channels = normalize_channel_filter(channel, channel_group)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))
        needle = path_contains.strip() if path_contains and path_contains.strip() else None
        try:
            fields = parse_field_filters(
                {
                    "browser": browser,
                    "service": service,
                    "event_id": event_id,
                    "record_id": record_id,
                    "evtx_record_state": evtx_record_state,
                    "logon_type": logon_type,
                    "provider_name": provider_name,
                    "user_name": user_name,
                }
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))
        if wanted_types is None and fields and EVENT_RECORD_FIELDS & set(fields):
            wanted_types = EVENT_RECORD_TYPES
            applied_filters = {**applied_filters, "artifact_type": sorted(EVENT_RECORD_TYPES)}
        conditions = row_conditions_or_422(
            time_from=time_from,
            time_to=time_to,
            weekday=weekday,
            hours=hours,
            offhours=offhours,
            tz=tz,
            partial=partial,
            content=content,
            geo=geo,
        )
        if catalog_family:
            conditions = replace(conditions or RowConditions(), catalog_family=FamilySelection.parse(catalog_family))
        text_tokens = parse_text_query_or_422(q)
        text_pred = (lambda row: row_matches_text(row, text_tokens, collection="artifacts")) if text_tokens else None
        row_filter = combine_predicates(
            conditions.predicate("artifacts") if conditions is not None else None,
            text_pred,
        )
        sort_key = sort.strip() if sort and sort.strip() else None
        flag_sort = is_flags_sort(sort_key)
        flag_query = parse_flag_query(flag, flag_grade, sort_flags=flag_sort)
        if (wanted_types or wanted_channels or needle or flag_query.active or fields or conditions or text_tokens) and limit <= 0:
            raise HTTPException(status_code=400, detail=FILTER_LIMIT_MESSAGE)
        if flag_sort:
            if len(wanted_kinds) != 1:
                raise HTTPException(status_code=400, detail="특이사항 정렬(sort=flags)은 kind를 하나만 지정할 때 쓸 수 있습니다")
            sort_key = None
        sort_order = (order or "").strip().lower() or None
        join = flags_join(_run_output_dir_or_none(job.summary))
        if sort_key:
            head, _, suffix = sort_key.rpartition(":")
            if head and suffix.lower() in SORT_ORDERS:
                sort_key = head
                sort_order = sort_order or suffix.lower()
            if len(wanted_kinds) != 1:
                raise HTTPException(status_code=400, detail="sort requires exactly one kind")
            sort_order = sort_order or "asc"
            if sort_order not in SORT_ORDERS:
                raise HTTPException(status_code=400, detail="order must be asc or desc")
        if (wanted_types or wanted_channels or needle or flag_query.filtered or fields or conditions or text_tokens) and not sort_key and not flag_sort and len(wanted_kinds) != 1 and limit > 0:
            response = _artifacts_across_kinds(
                run_id,
                outputs,
                kinds=list(dict.fromkeys(item.strip() for item in kind if item.strip())),
                path_contains=needle,
                artifact_types=wanted_types,
                channels=wanted_channels,
                offset=offset,
                limit=limit,
                after=after,
                join=join,
                flag_query=flag_query,
                fields=fields,
                conditions=conditions,
                row_filter=row_filter,
            )
            _attach_artifact_flags(response, join)
            if live is not None:
                response["live"] = live
            response["applied_filters"] = applied_filters
            return _artifacts_list_view(response) if list_view else response
        artifacts = {}
        kind_payloads: dict[str, dict[str, object]] = {}
        for name in sorted(outputs):
            if name.startswith("artifacts_"):
                if wanted_kinds and name.removeprefix("artifacts_") not in wanted_kinds:
                    continue
                try:
                    artifact_payload = store.read_output(run_id, name)
                    kind_payloads[name.removeprefix("artifacts_")] = artifact_payload
                    if sort_key:
                        allowed_records: set[int] | None = (
                            set(join.require_index().matching(name.removeprefix("artifacts_"), flag_query.rule_ids, flag_query.grade))
                            if flag_query.filtered
                            else None
                        )
                        if fields or row_filter is not None:
                            # The sort index has no field filter / row conditions: narrow it to the matching records.
                            field_path = get_output_path(store, run_id, name)
                            records_path = artifact_payload.get("records_path")
                            field_key = (
                                (
                                    "artifacts-sort",
                                    run_id,
                                    name,
                                    output_stamp(field_path, records_path),
                                    repr(fields),
                                    conditions.cache_key() if conditions is not None else None,
                                    text_tokens,
                                )
                                if conditions is not None or text_tokens is not None
                                else None
                            )
                            by_field = set(
                                MATCH_CACHE.get_or_compute(
                                    field_key,
                                    functools.partial(
                                        field_matching_records,
                                        artifact_payload,
                                        payload_path=field_path,
                                        fields=fields,
                                        row_filter=row_filter,
                                    ),
                                )
                            )
                            allowed_records = by_field if allowed_records is None else allowed_records & by_field
                        sorted_page = paginate_sorted_artifact_output(
                            artifact_payload,
                            run_id=run_id,
                            kind=name.removeprefix("artifacts_"),
                            payload_path=get_output_path(store, run_id, name),
                            sort=sort_key,
                            order=sort_order or "asc",
                            offset=offset,
                            limit=limit,
                            cursor=cursor,
                            path_contains=needle,
                            locate=locate,
                            artifact_types=wanted_types,
                            channels=wanted_channels,
                            allowed_records=allowed_records,
                        )
                        if flag_query.filtered:
                            mark_flag_page(sorted_page, flag_query)
                        _echo_conditions(sorted_page, conditions)
                        artifacts[name.removeprefix("artifacts_")] = sorted_page
                        continue
                    if flag_query.active:
                        payload_path = get_output_path(store, run_id, name)
                        kind_page = filter_artifact_page(
                            artifact_payload,
                            payload_path=payload_path,
                            path_contains=needle,
                            offset=offset,
                            limit=limit,
                            artifact_types=wanted_types,
                            channels=wanted_channels,
                            fields=fields,
                            row_filter=row_filter,
                            rows_source=flag_rows_source(
                                artifact_payload,
                                payload_path,
                                kind=name.removeprefix("artifacts_"),
                                join=join,
                                query=flag_query,
                            ),
                        )
                        mark_flag_page(
                            kind_page,
                            flag_query,
                            record_count=payload_record_count(artifact_payload),
                            other_filters=bool(needle or wanted_types or wanted_channels or fields or conditions or text_tokens),
                        )
                        _echo_conditions(kind_page, conditions)
                        artifacts[name.removeprefix("artifacts_")] = kind_page
                        continue
                    if (needle or wanted_types or wanted_channels or fields or conditions or text_tokens) and limit > 0:
                        filter_path = get_output_path(store, run_id, name)
                        artifacts[name.removeprefix("artifacts_")] = _echo_conditions(
                            filter_artifact_page(
                                artifact_payload,
                                match_cache_key=(
                                    "artifact-filter",
                                    output_stamp(filter_path),  # kind_matches adds the JSONL file's revision
                                    needle,
                                    tuple(sorted(wanted_types or ())),
                                    repr(wanted_channels.describe()) if wanted_channels is not None else None,
                                    repr(fields),
                                    conditions.cache_key() if conditions is not None else None,
                                    text_tokens,
                                ),
                                payload_path=filter_path,
                                path_contains=needle,
                                offset=offset,
                                limit=limit,
                                artifact_types=wanted_types,
                                channels=wanted_channels,
                                fields=fields,
                                row_filter=row_filter,
                            ),
                            conditions,
                        )
                        continue
                    artifacts[name.removeprefix("artifacts_")] = paginate_artifact_output(
                        artifact_payload,
                        payload_path=get_output_path(store, run_id, name),
                        offset=offset,
                        limit=limit,
                        cursor=cursor,
                    )
                except RuntimeError as exc:
                    raise HTTPException(status_code=409, detail=str(exc))
                except PermissionError as exc:
                    raise HTTPException(status_code=403, detail=str(exc))
                except FileNotFoundError as exc:
                    raise HTTPException(status_code=404, detail=str(exc))
        filtered_pages = bool(needle or wanted_types or wanted_channels or flag_query.filtered or fields or conditions or text_tokens) and limit > 0
        for kind_name, page in artifacts.items():
            if isinstance(page, dict) and kind_name in kind_payloads:
                annotate_page_counts(page, kind_payloads[kind_name], filtered=filtered_pages)
        response: dict[str, object] = {"artifacts": artifacts, "applied_filters": applied_filters}
        _attach_artifact_flags(response, join)
        if live is not None:
            response["live"] = live
        if sort_key:
            statuses = [
                page["sort"].get("status")
                for page in artifacts.values()
                if isinstance(page, dict) and isinstance(page.get("sort"), dict)
            ]
            response["sort_supported"] = bool(statuses) and all(status != "unsupported" for status in statuses)
        return _artifacts_list_view(response) if list_view else response


    def _artifacts_list_view(response: dict[str, object]) -> dict[str, object]:
        pages = response.get("artifacts")
        if isinstance(pages, dict):
            response["artifacts"] = {
                kind: project_page(page, "artifacts", project_artifact_row) if isinstance(page, dict) else page
                for kind, page in pages.items()
            }
        return response


    def _artifacts_across_kinds(
        run_id: str,
        outputs: dict[str, object],
        *,
        kinds: list[str],
        path_contains: str | None,
        artifact_types: frozenset[str] | None,
        offset: int,
        limit: int,
        after: str | None,
        join: FlagsJoin,
        flag_query: FlagQuery,
        channels: ChannelFilter | None = None,
        fields: Mapping[str, frozenset[str]] | None = None,
        conditions: RowConditions | None = None,
        row_filter: Callable[[Mapping[str, object]], bool] | None = None,
    ) -> dict[str, object]:
        available = [name.removeprefix("artifacts_") for name in sorted(outputs) if name.startswith("artifacts_")]
        ordered = [item for item in kinds if item in available] if kinds else available
        sources = []
        for item in ordered:
            name = f"artifacts_{item}"
            try:
                sources.append((item, store.read_output(run_id, name), get_output_path(store, run_id, name)))
            except RuntimeError as exc:
                raise HTTPException(status_code=409, detail=str(exc))
            except PermissionError as exc:
                raise HTTPException(status_code=403, detail=str(exc))
            except FileNotFoundError as exc:
                raise HTTPException(status_code=404, detail=str(exc))
        try:
            return filter_across_kinds(
                sources,
                path_contains=path_contains,
                artifact_types=artifact_types,
                channels=channels,
                offset=offset,
                limit=limit,
                after=after,
                rows_for=kind_rows_for_flags(join, flag_query) if flag_query.filtered else None,
                extra={
                    **({"flags": flag_query.descriptor()} if flag_query.filtered else {}),
                    **({"conditions": conditions.describe()} if conditions is not None else {}),
                }
                or None,
                fields=fields,
                row_filter=row_filter if row_filter is not None else (conditions.predicate("artifacts") if conditions is not None else None),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))


    @router.post("/api/runs/{run_id}/extract")
    def extract_run_rows(run_id: str, request: RunExtractRequest) -> dict[str, Any]:
        job = get_job(store, run_id)
        if job.summary is None:
            raise HTTPException(status_code=409, detail=run_not_finished_message(job))
        roots = allowed_source_roots(job.summary)
        items: list[dict[str, object]] = []
        requested: dict[str, list[dict[str, str]]] = {}
        if sum(len(row.requested_records) for row in request.rows) > 10000:
            raise HTTPException(status_code=422, detail="선택 행은 한 번에 10,000개까지 가능합니다.")
        for row in request.rows:
            try:
                resolved = Path(row.path).expanduser().resolve()
            except OSError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
            if not any(resolved.is_relative_to(root) for root in roots):
                raise HTTPException(
                    status_code=403,
                    detail=f"path is outside the run's allowed source roots: {row.path}",
                )
            item: dict[str, object] = {"path": str(resolved)}
            if row.requested_records:
                requested.setdefault(str(resolved), []).extend(r.model_dump() for r in row.requested_records)
            if row.locator:
                item["locator"] = row.locator
            items.append(item)
        name = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%f")
        if request.output_name:
            if not EXTRACT_NAME_PATTERN.fullmatch(request.output_name):
                raise HTTPException(
                    status_code=400,
                    detail="output_name may only contain letters, digits, '.', '_' and '-'",
                )
            name = f"{request.output_name}-{name}"
        output_dir = run_output_dir(job.summary)
        target = output_dir / "extract" / name
        run_request = job.request
        try:
            manifest = run_extract(
                output_dir,
                target,
                payload={"command": "files", "candidates": items},
                read_only=bool(run_request and run_request.read_only),
                max_extract_size_bytes=int(run_request.max_extract_size_bytes) if run_request else 0,
                max_file_count=int(run_request.max_file_count) if run_request else 0,
            )
        except ExtractError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except OSError as exc:
            raise HTTPException(status_code=500, detail=str(exc))
        if requested:
            manifest["run_id"] = run_id
            manifest["case_id"] = canonical_run_case(job.summary, run_id)[1]
            manifest["requested_records_basis"] = "client selection, not verified source offsets; whole files"
            for entry in [*manifest["entries"], *manifest["skipped"]]:
                entry["requested_records"] = requested.get(entry["original_path"], [])
        # Who exported originals (the server's actor; GAP-5); the manifest is the export's record.
        manifest["requested_by"] = server_actor() or "local-user"
        (target / DEFAULT_EXTRACT_MANIFEST_NAME).write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        manifest["name"] = name
        manifest["download_url"] = f"/api/runs/{run_id}/extract/{name}/file"
        return manifest


    @router.get("/api/runs/{run_id}/extract/{name}/file")
    def download_run_extract(run_id: str, name: str) -> FileResponse:
        job = get_job(store, run_id)
        if job.summary is None:
            raise HTTPException(status_code=409, detail=run_not_finished_message(job))
        if name in {".", ".."} or not EXTRACT_NAME_PATTERN.fullmatch(name):
            raise HTTPException(status_code=400, detail="invalid extract name")
        base = run_output_dir(job.summary) / "extract"
        folder = base / name
        # Only an extract folder directly under ``<output>/extract`` (never the run output itself).
        if not folder.is_dir() or folder.is_symlink() or folder.resolve().parent != base.resolve():
            raise HTTPException(status_code=404, detail="extract not found")
        files = [p for p in sorted(folder.rglob("*")) if p.is_file() and not p.is_symlink()]
        if sum(p.stat().st_size for p in files) > EXTRACT_ZIP_MAX_BYTES:
            raise HTTPException(status_code=413, detail="extract is larger than the 2 GB zip limit")
        archive = base / f"{name}.zip"
        if not archive.is_file():
            with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
                for path in files:
                    bundle.write(path, path.relative_to(folder).as_posix())
        return FileResponse(archive, filename=archive.name, media_type="application/zip")


    @router.get("/api/runs/{run_id}/columnar-artifacts")
    def get_run_columnar_artifacts(
        run_id: str,
        offset: int = Query(0, ge=0),
        limit: int = Query(200, ge=1, le=1000),
        artifact_family: str | None = Query(default=None),
        artifact_type: str | None = Query(default=None),
        keyword: str | None = Query(default=None),
        applied_filters: dict[str, list[str]] = Depends(strict_query_filters),
    ) -> dict[str, object]:
        """Query the opt-in columnar sidecar Parquet with bounded pagination.

        Serves the run's ``columnar_artifacts`` output through DuckDB with
        parameterized family/type/keyword filters. When the sidecar was not
        produced (no ``--columnar-store``) the endpoint 404s on the missing
        output; when duckdb is not installed it returns 200 with
        ``status=skipped`` so callers fall back to the JSONL/JSON outputs.
        An undeclared query parameter is a Korean 422; ``applied_filters`` echoes the filters.
        """
        job = get_job(store, run_id)
        if job.summary is None:
            raise HTTPException(status_code=409, detail=run_not_finished_message(job))
        try:
            path = get_output_path(store, run_id, "columnar_artifacts")
        except HTTPException as exc:
            if exc.status_code == 404:
                raise HTTPException(
                    status_code=404,
                    detail=(
                        "run output not found: columnar_artifacts; "
                        "rerun 'rapidtriage run --columnar-store' to produce the sidecar"
                    ),
                ) from exc
            raise
        return with_applied_filters(
            query_columnar_artifact_records(
                parquet_path=path,
                offset=offset,
                limit=limit,
                artifact_family=artifact_family,
                artifact_type=artifact_type,
                keyword=keyword,
            ),
            applied_filters,
        )


    def _files_path_restriction(
        payload: Mapping[str, object],
        full_payload: Callable[[], Mapping[str, object]],
        key: tuple[object, ...] | None,
        collection: str,
        path_prefix: str | None,
        recursive: str | None,
        special: str | None,
    ) -> tuple[Sequence[int] | None, dict[str, object] | None]:
        """Row positions of the fs-tree folder / special node (``None`` = no such filter).

        ``payload`` needs only the output's top-level values; ``full_payload`` (with the rows)
        is read only when the fs-tree index of this files revision is not built yet."""
        wanted_special = parse_special(special)
        if path_prefix is None and wanted_special is None:
            if recursive is not None and recursive.strip():
                raise HTTPException(status_code=422, detail="recursive는 path_prefix와 함께 써야 합니다")
            return None, None
        deep = parse_bool(recursive, "recursive")
        restrict: Sequence[int] | None = None
        folder: str | None = None
        assert key is not None  # WHY: Folder row identity depends on the output revision in the scoped payload's key.
        index = FS_INDEX_CACHE.get_or_build(key, lambda: build_fs_index(key, full_payload()))
        if path_prefix is not None:
            parts = parse_folder_path(path_prefix, files_roots(payload))
            restrict = files_restriction(index, collection, parts, recursive=deep)
            folder = "/".join(parts)
        if wanted_special is not None:
            special_rows = special_restriction(index, collection, wanted_special)
            restrict = special_rows if restrict is None else sorted(set(restrict).intersection(special_rows))
        return restrict, {"path": folder, "recursive": deep, "special": wanted_special, "rows": len(restrict or [])}


    @router.get("/api/runs/{run_id}/files")
    def get_run_files(
        run_id: str,
        offset: int = Query(0, ge=0),
        limit: int = Query(0, ge=0, le=1000),
        cursor: str | None = Query(default=None),
        category: list[str] = Query(default=[]),
        scope: str = Query("candidates", pattern="^(candidates|inventory)$"),
        flag: list[str] = Query(default=[]),
        flag_grade: str | None = Query(default=None),
        sort: str | None = Query(default=None),
        path_prefix: str | None = Query(default=None),
        recursive: str | None = Query(default=None),
        special: str | None = Query(default=None),
        time_from: str | None = Query(default=None, alias="from"),
        time_to: str | None = Query(default=None, alias="to"),
        weekday: list[str] = Query(default=[]),
        hours: str | None = Query(default=None),
        offhours: str | None = Query(default=None),
        tz: str | None = Query(default=None),
        partial: str | None = Query(default=None),
        content: list[str] = Query(default=[]),
        geo: str | None = Query(default=None),
        extension: list[str] = Query(default=[]),
        q: str | None = Query(default=None),
        applied_filters: dict[str, list[str]] = Depends(strict_query_filters),
        view: str | None = Query(default=None),
    ) -> dict[str, object]:
        """Paged file rows joined with the newest ``ntfs-meta`` analysis.

        ``view=list`` (the console grid) returns the lean listing page (``list_view``): the
        rows and paging/join blocks without the output's duplicate / hash-cache /
        report-grade blocks (dropped keys in ``view_omitted``).

        파일 시스템 탐색기 (plan r4 §2.2): ``path_prefix`` = a folder of
        ``GET /fs-tree`` (relative to the volume root, ``/`` separators,
        ``""`` = root; same validation: Korean 422/403/404) keeps the rows
        directly in that folder, or the whole subtree with ``recursive=1``;
        ``matched`` then equals the folder's ``direct_file_count`` /
        ``file_count`` of ``/fs-tree`` for the same ``scope``. ``special`` =
        ``orphan`` | ``unallocated`` | ``slack`` keeps the rows of that fs-tree
        special node. Both need ``limit > 0``, compose with ``category`` and
        ``flag``/``sort=flags``, and the page reports ``path_filter = {path,
        recursive, special, rows}``.

        Row conditions (plan r4 §2.3) as on ``GET /artifacts``: ``from``, ``to``, ``weekday``,
        ``hours``, ``offhours``, ``tz``, ``partial``, ``content`` (``limit > 0``; compose with
        ``category``, ``flag``/``flag_grade``, ``sort=flags``). The row time is the 수정 time:
        ``fs_modified_at``, else for an acquisition copy the NTFS ``$SI`` modified time, looked up
        per row in the NTFS join index only while the predicate runs and only when the list has
        such rows and the join status is ``joined`` (an acquisition copy without the join has no
        time and never matches), else ``modified_at``. ``content`` maps to the scan categories
        (문서 documents · 이미지 images · 압축 archives · 실행 executables · DB databases · 메일
        emails; 영상/음성 by extension). ``geo`` is a Korean 422 (files carry no coordinates).
        The page reports ``pagination.conditions``.

        특이사항: rows carry ``flags`` (kind ``files:<scope>``) and the page
        reports ``flags_join`` like ``GET /artifacts``; ``flag``/``flag_grade``
        filter and ``sort=flags`` (the only sort here; others are a 422)
        orders A, B, C, unflagged (``limit > 0``; composes with ``category``).

        ``scope`` picks the files-output list: ``candidates`` (default; files
        of the selected categories) or ``inventory`` (every other scanned file,
        incl. ``other``, parser-quality r2). The page holds only that list,
        under its own key, and reports ``scope``, ``candidate_count`` and
        ``inventory_count`` (``null`` when the output has no inventory: run
        before r2 or inventory disabled; ``inventory_note`` then says so).

        Every row gains ``ntfs`` (``entry_number``, ``created_at``,
        ``accessed_at``, ``mft_modified_at``, ``in_use``) or ``null``,
        ``filesystem`` (``"NTFS"`` when joined) and ``source_image``; the page
        reports ``ntfs_join = {analysis_id|null, status: joined|no_analysis|
        no_volume_prefix|too_large|skipped, matched, total, analysis_total|null,
        volume_prefix|null, prefix_method|null, partition|null, reason?}``
        (``matched``/``total`` over this page's rows only; ``analysis_total`` =
        all rows of the joined analysis; ``partition`` = its partition start
        sector; ``reason`` = Korean explanation when not joined). The deletion
        state (``recovery.deletion_state`` of candidates, ``deletion_state`` of
        inventory rows) follows the row's final ``is_deleted``.

        ``category`` (repeatable) keeps rows whose ``categories`` list holds
        any of them (an inventory row without categories counts as
        ``other``); ``offset``/``limit`` then count matches and the page
        reports ``record_count``, ``matched``, ``scanned``, ``truncated``.
        Every row carries ``record_index``: its position in that list of the
        files output (locator ``/candidates/<n>`` or ``/inventory/<n>``),
        filtered or not.

        An undeclared query parameter is a Korean 422 listing the supported
        ones; every page echoes the filters it applied as ``applied_filters``.
        """
        list_view = parse_view(view)
        collection = scope
        wanted = frozenset(item.strip() for item in category if item.strip())
        sort_flags = is_flags_sort(sort)
        if sort and sort.strip() and not sort_flags:
            # Only sort=flags exists here; other values are ignored (as before this parameter existed).
            LOGGER.info("GET /files ignores unsupported sort=%r", sort[:64])
        flag_query = parse_flag_query(flag, flag_grade, sort_flags=sort_flags)
        reject_geo(geo)
        conditions = row_conditions_or_422(
            time_from=time_from,
            time_to=time_to,
            weekday=weekday,
            hours=hours,
            offhours=offhours,
            tz=tz,
            partial=partial,
            content=content,
        )
        wanted_ext = parse_type_values_or_422(extension, param="extension", normalize_ext=True)
        text_tokens = parse_text_query_or_422(q)
        # Same errors as reading the output (404 / 409 / 403), without parsing it.
        get_output_path(store, run_id, "files")
        join = flags_join(_run_output_dir_or_none(get_job(store, run_id).summary))
        unfiltered = not (
            flag_query.active
            or wanted
            or conditions is not None
            or wanted_ext is not None
            or text_tokens is not None
            or path_prefix is not None
            or special is not None
        )
        indexed = (
            _indexed_page(
                run_id,
                "files",
                collection,
                offset=offset,
                limit=limit,
                cursor=cursor,
                placeholders=FILES_COLLECTIONS,
                base=lambda payload: files_page_base(payload, collection),
            )
            if unfiltered and not (recursive and recursive.strip())
            else None
        )
        if indexed is not None:
            # Large output: the page came from the row index; the full lists stay unparsed.
            page, index = indexed
            try:
                return _files_page_tail(
                    run_id,
                    _files_record_index(page, collection, limit),
                    collection,
                    LazyRows(index, "candidates"),
                    LazyRows(index, "inventory") if index.count("inventory") is not None else None,
                    join,
                    list_view,
                    applied_filters,
                )
            except StaleIndexError:
                LOGGER.info("files of run %s changed while read through its row index; parsing them whole", run_id)

        def respond(use_index: bool) -> dict[str, object]:
            return _files_listing(
                run_id,
                collection=collection,
                wanted=wanted,
                flag_query=flag_query,
                conditions=conditions,
                wanted_ext=wanted_ext,
                text_tokens=text_tokens,
                path_prefix=path_prefix,
                recursive=recursive,
                special=special,
                offset=offset,
                limit=limit,
                cursor=cursor,
                join=join,
                list_view=list_view,
                applied_filters=applied_filters,
                use_index=use_index,
            )

        try:
            return respond(True)
        except StaleIndexError:
            LOGGER.info("files of run %s changed while read through its row index; parsing them whole", run_id)
            return respond(False)


    def _files_listing(
        run_id: str,
        *,
        collection: str,
        wanted: frozenset[str],
        flag_query: FlagQuery,
        conditions: RowConditions | None,
        wanted_ext: frozenset[str] | None,
        text_tokens: tuple[str, ...] | None,
        path_prefix: str | None,
        recursive: str | None,
        special: str | None,
        offset: int,
        limit: int,
        cursor: str | None,
        join: FlagsJoin,
        list_view: bool,
        applied_filters: dict[str, list[str]],
        use_index: bool,
    ) -> dict[str, object]:
        """A ``GET /files`` page other than the unfiltered row-index page; with ``use_index`` a
        folder / special node of a large output reads its rows through the row index (a row index
        gone stale meanwhile raises :class:`StaleIndexError`: the caller retries without it)."""
        # A folder / special node of a large output: its rows are read through the row index.
        big = (
            large_output_index(get_output_path(store, run_id, "files"))
            if use_index
            and limit > 0
            and conditions is None
            and wanted_ext is None
            and text_tokens is None
            and not flag_query.active
            and (path_prefix is not None or special is not None)
            else None
        )
        if big is not None and big.count(collection) is None:
            big = None
        key = None
        if big is not None:
            payload = big.payload_with_placeholders(FILES_COLLECTIONS)
            key = files_output_key(run_id, big.path, big.revision)
        elif path_prefix is not None or special is not None:
            key, payload = stable_files_payload(store, run_id)
        else:
            payload = get_named_output(store, run_id, "files")
        restrict, path_filter = _files_path_restriction(
            payload,
            (lambda: {**payload, **{name: LazyRows(big, name) for name in FILES_COLLECTIONS if big.count(name) is not None}})
            if big is not None
            else (lambda: payload),
            key,
            collection,
            path_prefix,
            recursive,
            special,
        )
        # WHY: The page offset applies directly to the ordered folder index only when no category or other filter needs to scan the selection.
        prefetch = restrict
        if big is not None and restrict is not None and not wanted:
            prefetch = restrict[offset : offset + limit]
        if big is not None and (prefetch is None or len(prefetch) > PREFETCH_ROWS_MAX):
            current, payload = stable_files_payload(store, run_id)
            if current != key:
                raise StaleIndexError("files changed while applying a folder filter")
            big = None
        if (flag_query.active or wanted or conditions is not None or wanted_ext is not None or text_tokens is not None or restrict is not None) and limit <= 0:
            raise HTTPException(status_code=400, detail=FILTER_LIMIT_MESSAGE)
        source_rows: list[object] | None = None
        cond_filter = None
        if conditions is not None:
            source_rows = payload.get(collection) if isinstance(payload.get(collection), list) else []
            ntfs_time = None
            if conditions.uses_time and any(needs_ntfs_time(row) for row in source_rows):
                # Acquisition copies take their time from the NTFS join: resolve it per row while
                # filtering (only when the join is "joined") instead of joining the whole list.
                try:
                    time_scope = run_scope(store, run_id, require_ready=False)
                except HTTPException:
                    time_scope = None
                ntfs_time = ntfs_si_modified_resolver(time_scope, source_rows) if time_scope is not None else None
            cond_filter = conditions.predicate("files", ntfs_time)
        row_filter = combine_predicates(
            cond_filter,
            (lambda row: file_row_extension(row) in wanted_ext) if wanted_ext else None,
            (lambda row: row_matches_text(row, text_tokens, collection="files")) if text_tokens else None,
        )
        if flag_query.active or restrict is not None:
            all_rows: Sequence[object] = (
                source_rows
                if source_rows is not None
                else PrefetchedRows(big, collection, prefetch or ())
                if big is not None
                else (payload.get(collection) if isinstance(payload.get(collection), list) else [])
            )
            page_rows, flag_pagination = filter_files_rows(
                all_rows,
                collection=collection,
                join=join,
                query=flag_query,
                categories=wanted or None,
                offset=offset,
                limit=limit,
                restrict=restrict,
                row_filter=row_filter,
            )
            page = files_page_base(payload, collection)
            page[collection] = page_rows
            page["record_count"] = len(all_rows)
            page["matched"] = flag_pagination["matched"]
            page["pagination"] = flag_pagination
            if flag_query.active:
                mark_flag_page(
                    page, flag_query, record_count=len(all_rows), other_filters=bool(wanted or conditions or row_filter) or restrict is not None
                )
            if path_filter is not None:
                page["path_filter"] = path_filter
            _echo_conditions(page, conditions)
        elif wanted or conditions is not None or row_filter is not None:
            page = _echo_conditions(
                filter_files_by_category(
                    payload, wanted, offset=offset, limit=limit, collection=collection, row_filter=row_filter, rows=source_rows
                ),
                conditions,
            )
        else:
            page = _files_record_index(
                paginate_payload(files_page_base(payload, collection), collection, offset=offset, limit=limit, cursor=cursor),
                collection,
                limit,
            )
        if big is not None:
            return _files_page_tail(
                run_id,
                page,
                collection,
                LazyRows(big, "candidates"),
                LazyRows(big, "inventory") if big.count("inventory") is not None else None,
                join,
                list_view,
                applied_filters,
            )
        return _files_page_tail(
            run_id,
            page,
            collection,
            payload.get("candidates") if isinstance(payload.get("candidates"), list) else [],
            payload.get("inventory") if isinstance(payload.get("inventory"), list) else None,
            join,
            list_view,
            applied_filters,
        )


    def _files_record_index(page: Mapping[str, object], collection: str, limit: int) -> dict[str, object]:
        """An unfiltered files page whose rows carry ``record_index`` (position in that list of
        rapidtriage-files.json, locator ``/<scope>/<n>``)."""
        page = dict(page)
        pagination = page.get("pagination") if limit > 0 and isinstance(page.get("pagination"), dict) else {}
        rows = page.get(collection) if isinstance(page.get(collection), list) else []
        page[collection] = with_record_index(rows, int(pagination.get("offset") or 0))
        return page


    def _files_page_tail(
        run_id: str,
        page: dict[str, object],
        collection: str,
        candidates: Sequence[object],
        inventory: Sequence[object] | None,
        join: FlagsJoin,
        list_view: bool,
        applied_filters: dict[str, list[str]],
    ) -> dict[str, object]:
        """Counts, NTFS join and flags of a ``GET /files`` page (``candidates``/``inventory`` = full lists)."""
        page["scope"] = collection
        page["candidate_count"] = len(candidates)
        page["inventory_count"] = len(inventory) if inventory is not None else None
        if inventory is None:
            page["inventory_note"] = (
                "이 처리 작업의 files 출력에 inventory가 없습니다(parser-quality r2 이전 처리 작업이거나 inventory 기록 비활성). "
                "선택 범주 밖 파일(기타 포함)은 후보 목록에 없습니다."
            )
        try:
            run = run_scope(store, run_id, require_ready=False)
        except HTTPException:
            run = None  # no usable output dir: serve the rows without the NTFS join
        # Volume-prefix detection samples the scope's own full list.
        joined = join_files_page(run, page, (inventory or []) if collection == "inventory" else candidates, collection=collection)
        if isinstance(joined.get(collection), list):
            joined[collection] = join.attach(joined[collection], f"files:{collection}")
        joined["flags_join"] = dict(join.info)
        joined["applied_filters"] = applied_filters
        return project_page(joined, collection) if list_view else joined


    @router.get("/api/runs/{run_id}/docs")
    def get_run_docs(
        run_id: str,
        offset: int = Query(0, ge=0),
        limit: int = Query(0, ge=0, le=1000),
        cursor: str | None = Query(default=None),
        all_candidates: bool = Query(default=False, alias="all"),
        matched: bool | None = Query(default=None),
        kind: list[str] = Query(default=[]),
        q: str | None = Query(default=None),
        applied_filters: dict[str, list[str]] = Depends(strict_query_filters),
    ) -> dict[str, object]:
        """Paged document listing.

        Default: pages ``results`` (the keyword hits), exactly the pre-r1
        contract, so shipped clients keep working. ``all=1`` pages
        ``candidates`` instead (every document the docs step saw, each with
        ``record_index``/``matched``/``text_status``…); with ``all=1``,
        ``matched=0``/``matched=1`` filter those candidates. ``matched=0``
        without ``all=1`` is a 400. Every page reports ``candidate_count``
        (all candidates) and ``matched_count`` (keyword hits). ``limit=0``
        returns the whole payload. An undeclared query parameter is a Korean
        422 listing the supported ones; ``applied_filters`` echoes the filters.
        """
        if matched is False and not all_candidates:
            raise HTTPException(status_code=400, detail=DOCS_MATCHED_REQUIRES_ALL)
        wanted_kinds = parse_type_values_or_422(kind, param="kind")
        text_tokens = parse_text_query_or_422(q)
        payload = get_named_output(store, run_id, "docs")
        if wanted_kinds is None and text_tokens is None:
            return with_applied_filters(
                docs_page(payload, all_candidates=all_candidates, matched=matched, offset=offset, limit=limit, cursor=cursor),
                applied_filters,
            )
        if limit <= 0:
            raise HTTPException(status_code=400, detail=FILTER_LIMIT_MESSAGE)
        base = docs_page(payload, all_candidates=all_candidates, matched=matched, offset=0, limit=0)
        collection = "candidates" if all_candidates else "results"
        omitted = ("results", "manifest") if all_candidates else ("candidates", "manifest")
        all_rows = base.get(collection) if isinstance(base.get(collection), list) else []
        predicate = combine_predicates(
            (lambda row: nfc_fold(row.get("kind")) in wanted_kinds) if wanted_kinds else None,
            (lambda row: row_matches_text(row, text_tokens, collection="docs")) if text_tokens else None,
        )
        assert predicate is not None
        rows, pagination = filter_indexed_rows(
            all_rows, collection=collection, predicate=predicate, offset=offset, limit=limit
        )
        page = {key: value for key, value in base.items() if key not in (*omitted, collection)}
        page[collection] = rows
        page["record_count"] = len(all_rows)
        page["matched"] = pagination["matched"]
        page["pagination"] = pagination
        page["omitted_fields"] = list(omitted)
        return with_applied_filters(page, applied_filters)


    @router.get("/api/runs/{run_id}/report", response_class=PlainTextResponse)
    def get_run_report(run_id: str) -> str:
        path = get_output_path(store, run_id, "report")
        return path.read_text(encoding="utf-8")

    return router
