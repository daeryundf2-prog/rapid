from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import mimetypes
import os
import sqlite3
import stat
import threading
import time
import uuid
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

from fastapi import HTTPException
from pydantic import BaseModel

from ...core.approved_inputs import FileIdentity
from ...core.archive_image import is_archive_image_path, missing_archive_image_tools
from ...core.browse import foreign_path_message
from ...core.case import (
    CaseBookmarkError,
    build_case_summary,
    load_case_payload,
)
from ...core.case_catalog import default_case_catalog_path
from ...core.compare import stable_payload_sha256  # noqa: F401 - re-exported
from ...core.crash import crash_log_dir, write_crash_report
from ...core.disk_image import is_raw_image_path, missing_raw_image_tools
from ...core.e01 import (
    is_e01_path,
    missing_e01_tools,
    sleuthkit_direct_e01_probe,
    sleuthkit_direct_fs_probe,
)
from ...core.evidence import identify_evidence
from ...core.file_lock import FileLockTimeout
from ...core.forensic_accuracy import build_accuracy_gate
from ...core.jobs import (
    UNCONFINED_IMPORT_MESSAGE,
    RunJob,
    RunJobStore,
    confined_run_output_dir,
    is_relative_to,
    is_unconfined_import,
    job_progress_view,
    run_output_dir,
)
from ...core.local_paths import CASE_DB_ROOTS_ENV, configured_root_entries
from ...core.run.approved_image import approved_image, check_approved_root
from ...core.run.plan import plan_counts_brief
from ...core.run.summary import derive_counts
from ...core.source_paths import (
    candidate_source_paths,
    source_path_resolution_diagnostics,
)
from ...core.source_reader import (
    SourceReadError,
    parse_archived_source_request,
)
from ...core.virtual_disk import is_virtual_disk_path, missing_virtual_disk_tools
from .constants import (
    LOCAL_API_HOSTS,
    SQLITE_HEADER,
    SQLITE_PREVIEW_EXTS,
)

LOGGER = logging.getLogger(__name__)


def truthy_env(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def request_host(value: str | None) -> str:
    if not value:
        return ""
    host = value.strip()
    if host.startswith("["):
        return host[1:].split("]", 1)[0].lower()
    return host.rsplit(":", 1)[0].lower()


def allowed_api_hosts() -> set[str]:
    extra = {
        item.strip().lower()
        for item in os.environ.get("RAPIDTRIAGE_ALLOWED_HOSTS", "").split(",")
        if item.strip()
    }
    return LOCAL_API_HOSTS | extra


#: Name of the per-user token (``RAPIDTRIAGE_TOKENS_FILE``) the current API request
#: authenticated with; set by the auth middleware for the request's lifetime.
REQUEST_TOKEN_ACTOR: ContextVar[str | None] = ContextVar("rapidtriage_request_token_actor", default=None)


def token_actor() -> str | None:
    """The current request's per-user token name (``None`` in single-token or no-auth mode)."""
    return REQUEST_TOKEN_ACTOR.get()


def server_actor() -> str | None:
    """Who the server says acts: the per-user token's name, else ``RAPIDTRIAGE_REVIEWER``."""
    return token_actor() or os.environ.get("RAPIDTRIAGE_REVIEWER", "").strip() or None


#: Author an internal caller already decided (the action API's ``actor_reviewer``) for the
#: endpoint it calls in-process; never set from a request body or header.
DECIDED_AUTHOR: ContextVar[str | None] = ContextVar("rapidtriage_decided_author", default=None)


@contextmanager
def decided_author(author: str) -> Iterator[None]:
    """Within the block :func:`resolve_request_reviewer` returns ``author`` as is."""
    reset = DECIDED_AUTHOR.set(author)
    try:
        yield
    finally:
        DECIDED_AUTHOR.reset(reset)


def resolve_request_reviewer(explicit: str | None) -> str | None:
    """Author recorded for a web write (review marks, tags, notes, baselines, case audit).

    An author decided in-process (:func:`decided_author`, e.g. ``agent:<name>@<person>``
    from the action API, itself derived from the server's actor) is recorded as is.
    Otherwise the server's actor (:func:`server_actor`) wins: a client-sent ``reviewer`` /
    ``actor`` name is only a display value then. Only when the server names nobody (single
    token, no ``RAPIDTRIAGE_REVIEWER``) the request's name is recorded; with neither the
    mark keeps the previous reviewer/empty behavior.
    """
    decided = DECIDED_AUTHOR.get()
    if decided:
        return decided
    actor = server_actor()
    if actor:
        return actor
    if explicit and explicit.strip():
        return explicit.strip()
    return None


def get_job(store: RunJobStore, run_id: str, *, allow_unconfined_import: bool = False) -> RunJob:
    """The registered run (404 when unknown).

    An imported run whose summary file was never recorded is refused here (403, the
    re-import message), so no route reads or writes the folder its summary declared;
    only the run's own record (``allow_unconfined_import``: detail payload) is answered.
    """
    try:
        job = store.get(run_id)
    except KeyError:
        raise HTTPException(status_code=404, detail="처리 작업을 찾을 수 없습니다")
    if not allow_unconfined_import and is_unconfined_import(job):
        raise HTTPException(status_code=403, detail=UNCONFINED_IMPORT_MESSAGE)
    return job


def job_output_dir(job: RunJob) -> Path | None:
    """Output directory a job writes to, also while it is still running.

    An imported run answers only its confined folder (``None`` when none can be shown, see
    :func:`run_output_dir_or_none`), never the folder its summary or request declared.
    """
    if job.origin == "imported" and job.summary is not None:
        return run_output_dir_or_none(job)
    return job.output_dir()


def served_run_output_dir(job: RunJob) -> Path:
    """:func:`confined_run_output_dir` for a route: 403 for an imported run whose summary file was never recorded.

    Every write into and listing of a finished run's output folder goes through this (or
    :func:`run_output_dir_or_none`), so no route writes where a legacy import's summary pointed.
    A summary without ``output_dir`` still raises ``RuntimeError``.
    """
    try:
        return confined_run_output_dir(job)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


def run_output_dir_or_none(job: RunJob) -> Path | None:
    """:func:`confined_run_output_dir`, or ``None`` without a summary, its ``output_dir`` or a confinable import folder."""
    if job.summary is None:
        return None
    try:
        return confined_run_output_dir(job)
    except (PermissionError, RuntimeError):
        return None


LAZY_TREE_STATS_FILE_NAME = "rapidtriage-lazy-tree-stats.json"
LAZY_TREE_STATS_FIELDS = ("placeholders", "files_read", "bytes_read", "read_errors", "short_reads")
_MAX_STATS_FILE_BYTES = 65_536


def _non_bool_int(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if value >= 0 else None


def direct_read_stats_payload(job: RunJob) -> dict[str, int] | None:
    """Aggregated on-demand image read statistics for a run, or ``None`` when absent."""
    output_dir = job_output_dir(job)
    if output_dir is None or not output_dir.is_dir():
        return None
    candidates: list[Path] = []
    direct = output_dir / LAZY_TREE_STATS_FILE_NAME
    if direct.is_file():
        candidates.append(direct)
    try:
        children = sorted(output_dir.iterdir(), key=lambda p: p.name)
    except OSError:
        children = []
    for child in children:
        if child.is_dir():
            nested = child / LAZY_TREE_STATS_FILE_NAME
            if nested.is_file():
                candidates.append(nested)
    if not candidates:
        return None
    totals = {field: 0 for field in LAZY_TREE_STATS_FIELDS}
    parsed_any = False
    for path in candidates:
        try:
            if path.stat().st_size > _MAX_STATS_FILE_BYTES:
                continue
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            continue
        if not isinstance(raw, dict):
            continue
        file_values = {field: _non_bool_int(raw.get(field)) for field in LAZY_TREE_STATS_FIELDS}
        if not any(v is not None for v in file_values.values()):
            continue
        parsed_any = True
        for field, val in file_values.items():
            if val is not None:
                totals[field] += val
    return totals if parsed_any else None


def run_progress_payload(job: RunJob) -> dict[str, object] | None:
    """``rapidtriage-run-progress.json`` of ``job`` as served (or ``None``).

    ``load_run_progress_view``: ``live``/``stale`` flags, ``_owner`` dropped,
    and a run whose process died is shown ``interrupted`` (file unchanged).
    A run whose folder a resumed retry took over gets a ``superseded_by`` stub; an
    imported run whose summary file was never recorded has none (its folder is unproven).
    """
    return None if is_unconfined_import(job) else job_progress_view(job)


def run_not_finished_message(job: RunJob) -> str:
    """409 detail of an output that needs a finished run (P2 §3.4 라이브 열람)."""
    if job.status not in {"queued", "running"}:
        return "완료된 처리 작업이 아닙니다"
    progress = run_progress_payload(job)
    brief = plan_counts_brief(progress.get("plan") if isinstance(progress, Mapping) else None)
    if not brief:
        return "처리 작업 마무리 후 사용할 수 있습니다"
    return f"처리 작업 마무리 후 사용할 수 있습니다 (진행: 그룹 {brief['groups_done']}/{brief['groups']})"


def _approved_image_blocker(path: Path, identities: Mapping[str, FileIdentity]) -> str:
    # The full evidence identification report hashes and inventories the path.
    # Submission needs only adapter/tool readiness. The one byte-dependent
    # capability probe (direct EWF support) reads the approved segments in place,
    # checked against their approved identities before and after.
    if is_e01_path(path):
        from ...core.e01_native import native_e01_available

        missing = missing_e01_tools()
        if not missing or native_e01_available():
            return ""
        if missing == ["ewfmount"]:
            with approved_image(path, identities) as image_path:
                if sleuthkit_direct_e01_probe(image_path) is not None or sleuthkit_direct_fs_probe(image_path) is not None:
                    return ""
    elif is_raw_image_path(path):
        missing = missing_raw_image_tools()
    elif is_archive_image_path(path):
        missing = missing_archive_image_tools(path.suffix)
    elif is_virtual_disk_path(path):
        missing = missing_virtual_disk_tools(path.suffix)
    else:
        return f"This evidence file cannot be scanned directly ({path.suffix})."
    return f"Missing image extraction tools: {', '.join(missing)}." if missing else ""


def validate_run_evidence_source(raw_root: str, approved_inputs: Mapping[str, FileIdentity] | None = None) -> None:
    foreign = foreign_path_message(raw_root)
    if foreign:
        raise HTTPException(status_code=400, detail=foreign)
    source = Path(raw_root).expanduser()
    if approved_inputs:
        try:
            expected = approved_inputs[str(source)]
            check_approved_root(source, expected)
            if stat.S_ISDIR(expected[4]):
                return
            blocker = _approved_image_blocker(source, approved_inputs)
        except OSError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if blocker:
            raise HTTPException(
                status_code=400,
                detail=f"{blocker} Mount or export the evidence first, then select the resulting folder. "
                       "Use Check evidence support for adapter details.",
            )
        return
    # Folders always run, so identifying one (a snapshot walk of the tree) would be discarded work.
    # ``is_dir()`` answers False for a missing or unreadable path, which the guard below reports.
    if source.is_dir():
        return
    try:
        if not source.exists():
            # Without this the run is queued and dies later inside the engine with a misleading
            # "[Errno 13] Permission denied" on the missing folder (remote check, 2026-11-28).
            # exists() itself raises on EACCES/EPERM, so it stays inside the OSError guard.
            raise HTTPException(status_code=400, detail=f"경로가 없습니다: {raw_root}")
        evidence = identify_evidence(source)
    except OSError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    result = evidence.to_dict()
    if source.is_file() and not bool(result.get("can_extract")):
        detail = str(result.get("message") or "This evidence file cannot be scanned directly.")
        raise HTTPException(
            status_code=400,
            detail=(
                f"{detail} Mount or export the evidence first, then select the resulting folder. "
                "Use Check evidence support for adapter details."
            ),
        )


def case_report_item_count(case_path: Path) -> int:
    try:
        payload = load_case_payload(case_path)
    except (CaseBookmarkError, FileNotFoundError, OSError, ValueError):
        return 0
    summary = payload.get("summary")
    if isinstance(summary, Mapping):
        return int(summary.get("report_item_count") or 0)
    bookmarks = payload.get("bookmarks")
    return int(build_case_summary(bookmarks).get("report_item_count") or 0) if isinstance(bookmarks, list) else 0


def enrich_summary_counts(summary: Mapping[str, object], case_path: Path | None = None) -> dict[str, object]:
    """Return the run summary with a canonical ``summary.counts`` block.

    Summaries written before the block existed are backfilled with the same
    formulas used at write time; ``review_items`` is refreshed from the case
    file because review state changes after a run completes.
    """
    payload = dict(summary)
    inner = payload.get("summary")
    inner = dict(inner) if isinstance(inner, Mapping) else {}
    raw_counts = inner.get("counts")
    counts = dict(raw_counts) if isinstance(raw_counts, Mapping) else derive_counts(payload)
    if case_path is not None:
        counts["review_items"] = case_report_item_count(case_path)
    inner["counts"] = counts
    payload["summary"] = inner
    return payload


def get_job_payload(store: RunJobStore, run_id: str, *, include_summary: bool) -> dict[str, object]:
    job = get_job(store, run_id, allow_unconfined_import=True)
    payload = job.to_dict(include_summary=include_summary)
    if include_summary and job.summary is not None:
        try:
            case_path = default_case_path(store, run_id)
        except HTTPException:
            case_path = None
        payload["summary"] = enrich_summary_counts(job.summary, case_path=case_path)
    return payload


def get_named_output(store: RunJobStore, run_id: str, output_name: str) -> dict[str, object]:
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


def read_run_artifacts_for_capabilities(
    store: RunJobStore,
    run_id: str,
    summary: Mapping[str, object],
) -> dict[str, object]:
    outputs = summary.get("outputs")
    if not isinstance(outputs, Mapping):
        return {}
    artifacts: dict[str, object] = {}
    for output_name in outputs:
        name = str(output_name)
        if not name.startswith("artifacts_"):
            continue
        try:
            artifacts[name.removeprefix("artifacts_")] = store.read_output(run_id, name)
        except (KeyError, RuntimeError, PermissionError, FileNotFoundError, OSError):
            artifacts[name.removeprefix("artifacts_")] = {
                "artifacts": [],
                "capability_load_error": True,
            }
    return artifacts


def get_output_path(store: RunJobStore, run_id: str, output_name: str) -> Path:
    try:
        return store.output_path(run_id, output_name)
    except KeyError:
        raise HTTPException(status_code=404, detail="처리 작업 출력을 찾을 수 없습니다")
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


SOURCE_NOT_FOUND_MESSAGE = "허용된 증거 루트에서 원본 파일을 찾을 수 없습니다"
SOURCE_OUTSIDE_MESSAGE = "원본 파일이 허용된 증거 루트 밖에 있습니다"


def resolve_allowed_source_file(
    store: RunJobStore,
    run_id: str,
    raw_path: str,
    *,
    allow_directory: bool = False,
    analysis_id: str | None = None,
    locator: str | None = None,
) -> Path:
    """The source file under the run's allowed roots (404/403 otherwise).

    ``allow_directory`` (source-metadata/source-preview) also accepts a
    directory, so a files-grid directory row gets a well-formed answer.
    ``analysis_id`` + ``locator`` (``/rows/<n>``) name an analysis result row:
    a path outside the run roots is then served only when it is that row's
    own path inside the analysis's validated input roots
    (``analyses.resolve_analysis_row_source``).
    """
    job = get_job(store, run_id)
    if job.summary is None:
        raise HTTPException(status_code=409, detail=run_not_finished_message(job))
    allowed_roots = allowed_source_roots(job.summary, job=job)
    candidates = candidate_source_paths(raw_path, allowed_roots)
    scoped_candidates = [candidate for candidate in candidates if any(is_relative_to(candidate, root) for root in allowed_roots)]
    for candidate in scoped_candidates:
        try:
            if candidate.is_file() or (allow_directory and candidate.is_dir()):
                return candidate
        except OSError:
            continue  # WHY: a recorded evidence name longer than this host's file system allows is a missing file here.
    if analysis_id:
        from .analyses import resolve_analysis_row_source

        return resolve_analysis_row_source(
            store, run_id, raw_path, analysis_id=analysis_id, locator=locator or "", allow_directory=allow_directory
        )
    withhold = server_roots_configured()
    diagnostics = source_path_resolution_diagnostics(raw_path, allowed_roots, withhold_outside_roots=withhold)
    if scoped_candidates:
        raise HTTPException(
            status_code=404,
            detail={
                "message": SOURCE_NOT_FOUND_MESSAGE,
                "source_path_resolution": diagnostics,
            },
        )
    candidate = candidates[0] if candidates else raw_path
    raise HTTPException(
        status_code=403,
        detail={
            "message": SOURCE_OUTSIDE_MESSAGE if withhold else f"{SOURCE_OUTSIDE_MESSAGE}: {candidate}",
            "source_path_resolution": diagnostics,
        },
    )


def server_roots_configured() -> bool:
    """Whether the operator set ``RAPIDTRIAGE_ANALYSIS_ROOTS`` or ``RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS``."""
    from .analyses import ANALYSIS_OUTPUT_ROOTS_ENV, extra_analysis_roots

    return bool(extra_analysis_roots() or extra_analysis_roots(ANALYSIS_OUTPUT_ROOTS_ENV))


def parse_source_preview_archive_request(raw_path: str) -> dict[str, str] | None:
    try:
        return parse_archived_source_request(raw_path)
    except SourceReadError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def allowed_source_roots(summary: dict[str, object], *, job: RunJob | None) -> list[Path]:
    """The run's own source roots, limited to the server roots when the operator set them (``confine_run_roots``).

    ``job`` is the registered run the summary belongs to (``None``: a summary read from a folder
    by path). A legacy import whose summary file was never recorded has no proven output folder
    (:func:`run_output_dir_or_none`), so it reads nothing.
    """
    from .analyses import confine_run_roots

    if job is not None and is_unconfined_import(job):
        return []

    ordered: list[tuple[Path, bool]] = []  # (root, is a run output root), in lookup order
    for key in ("root", "scan_scope_root", "output_dir"):
        value = summary.get(key)
        if isinstance(value, str) and value:
            ordered.append((Path(value).expanduser().resolve(), key == "output_dir"))
    source = summary.get("source")
    if isinstance(source, dict):
        for key in ("analysis_root", "stage_dir"):
            value = source.get(key)
            if isinstance(value, str) and value:
                ordered.append((Path(value).expanduser().resolve(), key == "stage_dir"))
    try:
        ordered.append((run_output_dir(summary), True))
    except RuntimeError:
        pass
    kept_inputs, kept_outputs = confine_run_roots(
        [root for root, is_output in ordered if not is_output], [root for root, is_output in ordered if is_output]
    )
    deduped: list[Path] = []
    for root, is_output in ordered:
        if root in (kept_outputs if is_output else kept_inputs) and root not in deduped:
            deduped.append(root)
    return deduped


def run_source_filter(summary: Mapping[str, object]) -> Callable[[str], bool] | None:
    """With server roots set: whether a path a run summary names lies under the run's allowed roots.

    Guards what a case-DB import opens on the summary's word (output files, docs
    candidates it extracts, files and the evidence source it hashes): a summary
    planted in an output folder must not pull server files outside the roots into
    the index. ``None`` (no filter) when neither server root list is set.
    """
    if not server_roots_configured():
        return None
    roots = allowed_source_roots(dict(summary), job=None)

    def allowed(raw: str) -> bool:
        try:
            resolved = Path(str(raw)).expanduser().resolve()
        except (OSError, RuntimeError, ValueError):
            return False
        return any(resolved == root or is_relative_to(resolved, root) for root in roots)

    return allowed


def summary_with_allowed_outputs(summary: Mapping[str, object], allowed: Callable[[str], bool] | None) -> dict[str, object]:
    """``summary`` whose ``outputs`` keep only the files ``allowed`` (:func:`run_source_filter`) accepts."""
    outputs = summary.get("outputs")
    if allowed is None or not isinstance(outputs, Mapping):
        return dict(summary)
    return {**summary, "outputs": {key: value for key, value in outputs.items() if value and allowed(str(value))}}


CASE_DB_SUFFIXES = (".db", ".sqlite", ".sqlite3")
CASE_CATALOG_SUFFIXES = (".json",)


def case_paths_home() -> Path:
    """``~/.rapidtriage/cases``: the server account's own case-DB/catalog folder.

    Only this folder: the rest of ``~/.rapidtriage`` (plugins, state) and the
    server's working directory (often the account's home) are never targets.
    """
    return (Path.home() / ".rapidtriage" / "cases").resolve()


def case_db_roots_from_env() -> set[Path]:
    """Extra case-DB roots from RAPIDTRIAGE_CASE_DB_ROOTS (os.pathsep list: colon on POSIX,
    semicolon on Windows), parsed like the server root lists: absolute local folders only."""
    return {Path(entry).resolve() for entry in configured_root_entries(CASE_DB_ROOTS_ENV)}


def allowed_case_db_roots(store: RunJobStore, extra_roots: Iterable[str | Path] = ()) -> set[Path]:
    """``~/.rapidtriage/cases``, RAPIDTRIAGE_CASE_DB_ROOTS, ``create_app(case_db_roots=)`` and run
    output folders (only those inside RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS when it is set)."""
    roots: set[Path] = {case_paths_home()}
    roots.update(case_db_roots_from_env())
    roots.update(Path(root).expanduser().resolve() for root in extra_roots)
    from .analyses import confine_run_roots

    run_outputs: list[Path] = []
    for job in store.list():
        output_dir = run_output_dir_or_none(job)
        if output_dir is not None:
            run_outputs.append(output_dir)
    roots.update(confine_run_roots((), run_outputs)[1])
    return roots


def case_db_path_restricted() -> bool:
    return not truthy_env("RAPIDTRIAGE_CASE_DB_UNRESTRICTED")


def _case_path_name_problem(name: str, kind: str) -> str | None:
    suffixes = CASE_CATALOG_SUFFIXES if kind == "case catalog" else CASE_DB_SUFFIXES
    if name.startswith(".") or not name.lower().endswith(suffixes):
        return f"{kind} file name must end in {'/'.join(suffixes)} and must not start with '.': {name!r}"
    return None


def _resolve_confined_case_path(
    store: RunJobStore,
    raw_path: str | Path,
    extra_roots: Iterable[str | Path],
    *,
    kind: str,
) -> Path:
    """403 unless the case DB/catalog path has an allowed file name, is outside every
    evidence root and (restricted mode) lies under :func:`allowed_case_db_roots`."""
    from .case_workspace import inside_evidence_roots

    try:
        lexical = Path(os.path.abspath(Path(raw_path).expanduser()))
        candidate = lexical.resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=403, detail=f"{kind} path cannot be resolved: {exc}") from exc
    for name in dict.fromkeys((lexical.name, candidate.name)):
        problem = _case_path_name_problem(name, kind)
        if problem is not None:
            raise HTTPException(status_code=403, detail=problem)
    if inside_evidence_roots(lexical) or inside_evidence_roots(candidate):
        raise HTTPException(
            status_code=403,
            detail=f"{kind} path is inside an evidence root (RAPIDTRIAGE_ANALYSIS_ROOTS): {candidate}; "
            "case databases and catalogs are never written into evidence",
        )
    if not case_db_path_restricted():
        return candidate
    if kind == "case catalog" and candidate == default_case_catalog_path().expanduser().resolve():
        return candidate  # the catalog the route uses when none is named
    roots = allowed_case_db_roots(store, extra_roots)
    if any(is_relative_to(candidate, root) for root in roots):
        return candidate
    raise HTTPException(
        status_code=403,
        detail=(
            f"{kind} path is outside allowed case-db roots: {candidate}; "
            "allowed roots are run output directories (inside RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS when set), "
            "~/.rapidtriage/cases, and RAPIDTRIAGE_CASE_DB_ROOTS entries "
            "(set RAPIDTRIAGE_CASE_DB_UNRESTRICTED=1 to disable this restriction)"
        ),
    )


def resolve_case_db_path(
    store: RunJobStore,
    raw_path: str | Path,
    extra_roots: Iterable[str | Path] = (),
) -> Path:
    return _resolve_confined_case_path(store, raw_path, extra_roots, kind="case database")


def resolve_case_catalog_path(
    store: RunJobStore,
    raw_path: str | Path,
    extra_roots: Iterable[str | Path] = (),
) -> Path:
    """Case catalogs share the case-db allowed roots: catalog JSON files are
    case-management state and there is no separate RAPIDTRIAGE_CATALOG_ROOTS
    env var — use RAPIDTRIAGE_CASE_DB_ROOTS for extra roots."""
    return _resolve_confined_case_path(store, raw_path, extra_roots, kind="case catalog")


def default_submission_manifest_path(store: RunJobStore, run_id: str) -> Path:
    return default_case_path(store, run_id).with_name("rapidtriage-submission-manifest.json")


def default_run_validation_package_path(store: RunJobStore, run_id: str) -> Path:
    return default_case_path(store, run_id).with_name("rapidforensic-run-validation-package.json")


def default_case_report_path(store: RunJobStore, run_id: str) -> Path:
    return default_case_path(store, run_id).with_name("rapidtriage-case-report.md")


def default_reviewer_bundle_dir_path(store: RunJobStore, run_id: str) -> Path:
    return default_case_path(store, run_id).with_name("rapidtriage-reviewer-bundle")


def default_artifact_export_path(store: RunJobStore, run_id: str) -> Path:
    return default_case_path(store, run_id).with_name("rapidtriage-artifact-export.xlsx")


def extract_tool_preflight(summary: Mapping[str, object]) -> list[object]:
    candidates: list[object] = []
    source = summary.get("source") if isinstance(summary.get("source"), Mapping) else {}
    for key in ("tool_preflight", "dependency_preflight"):
        value = source.get(key) or summary.get(key)
        if isinstance(value, list):
            candidates.extend(value)
    e01_metadata = source.get("e01_metadata") if isinstance(source.get("e01_metadata"), Mapping) else {}
    value = e01_metadata.get("tool_preflight")
    if isinstance(value, list):
        candidates.extend(value)
    return candidates


def extract_external_command_history(summary: Mapping[str, object]) -> list[object]:
    candidates: list[object] = []
    source = summary.get("source") if isinstance(summary.get("source"), Mapping) else {}
    workflow = source.get("workflow_status") if isinstance(source.get("workflow_status"), Mapping) else {}
    for container in (summary, source, workflow):
        value = container.get("command_history") if isinstance(container, Mapping) else None
        if isinstance(value, list):
            candidates.extend(value)
    return candidates


def model_to_dict(model: BaseModel) -> dict[str, object]:
    if hasattr(model, "model_dump"):
        return model.model_dump()
    return model.dict()


def preview_sandbox_core_accuracy_gates(
    *,
    source_path: Path,
    active_content_blocked: bool,
    max_chars: int,
    policy_profile: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
    validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = [
        "read-only bounded preview",
        "active content execution blocked",
        "external network access disabled",
        "preview caps recorded",
        "OS sandbox limitation warning",
        "preview sandbox policy profile emitted",
    ]
    if policy_profile and policy_profile.get("renderer_strategy"):
        satisfied.append("escaped bounded renderer strategy recorded")
    if policy_profile and policy_profile.get("source_path_sha256"):
        satisfied.append("preview policy row hashes emitted")
    validation_plan = validation_plan if isinstance(validation_plan, Mapping) else {}
    if validation_plan.get("validation_plan_sha256"):
        satisfied.append("preview sandbox report-grade validation plan emitted")
        satisfied.append("preview sandbox report-grade ready slots emitted")
    evidence_refs = [
        f"source_path:{source_path}",
        f"active_content_blocked:{active_content_blocked}",
        f"max_inline_text_chars:{max_chars}",
    ]
    if validation_plan.get("validation_plan_sha256"):
        evidence_refs.append(f"preview_sandbox_report_grade_validation_plan_sha256:{validation_plan.get('validation_plan_sha256')}")
        evidence_refs.append(f"preview_sandbox_report_grade_ready_slot_count:{validation_plan.get('ready_slot_count', 0)}")
        evidence_refs.append(f"preview_sandbox_report_grade_blocking_slot_count:{validation_plan.get('blocking_slot_count', 0)}")
    trusted_diff = trusted_diff if isinstance(trusted_diff, Mapping) else {}
    if trusted_diff.get("status") == "pass":
        satisfied.append("trusted preview sandbox/no-exec diff pass")
        evidence_refs.append(f"trusted_tool:{trusted_diff.get('trusted_tool', '')}")
    return [
        build_accuracy_gate(
            73,
            satisfied_checks=satisfied,
            evidence_refs=evidence_refs,
        )
    ]


def is_probably_binary(source_path: Path, *, sample_size: int = 4096) -> bool:
    try:
        with source_path.open("rb") as handle:
            sample = handle.read(sample_size)
    except OSError:
        return False
    if not sample:
        return False
    if b"\x00" in sample:
        return True
    control = sum(1 for byte in sample if byte < 9 or (13 < byte < 32))
    return control / len(sample) > 0.08


def is_sqlite_candidate(path: Path, suffix: str | None = None) -> bool:
    normalized_suffix = suffix if suffix is not None else path.suffix.lower()
    if normalized_suffix not in SQLITE_PREVIEW_EXTS:
        return False
    try:
        with path.open("rb") as handle:
            return handle.read(len(SQLITE_HEADER)) == SQLITE_HEADER
    except OSError:
        return False


def is_image_preview_candidate(path: Path) -> bool:
    mime_type = mimetypes.guess_type(path.name)[0] or ""
    return mime_type.startswith("image/")


def is_video_preview_candidate(path: Path) -> bool:
    """Whether a poster frame may be read from this file (the 썸네일 격자 shows films too)."""
    mime_type = mimetypes.guess_type(path.name)[0] or ""
    return mime_type.startswith("video/")


def stable_source_queue_id(path: Path) -> str:
    return hashlib.sha256(str(path.resolve()).encode("utf-8", errors="replace")).hexdigest()[:16]


def _hex_viewer_diff_key(row: Mapping[str, object]) -> str:
    return str(row.get("offset_hex") or row.get("offset") or "")


def _hex_viewer_diff_values(row: Mapping[str, object]) -> dict[str, object]:
    return {
        "offset": optional_int_for_api(row.get("offset")) or 0,
        "offset_hex": str(row.get("offset_hex") or ""),
        "hex": str(row.get("hex") or ""),
        "ascii": str(row.get("ascii") or ""),
    }


def _sqlite_viewer_diff_key(row: Mapping[str, object]) -> str:
    return str(row.get("name") or "")


def _sqlite_viewer_diff_values(row: Mapping[str, object]) -> dict[str, object]:
    columns = row.get("columns") if isinstance(row.get("columns"), Sequence) else []
    rows = row.get("rows") if isinstance(row.get("rows"), Sequence) else []
    return {
        "name": str(row.get("name") or ""),
        "row_count": optional_int_for_api(row.get("row_count")),
        "schema_sha256": hashlib.sha256(str(row.get("schema_sql") or "").encode("utf-8", errors="replace")).hexdigest(),
        "columns_sha256": stable_json_sha256(list(columns)),
        "sample_rows_sha256": stable_json_sha256(list(rows)),
    }


def _email_thread_diff_key(row: Mapping[str, object]) -> str:
    return str(row.get("thread_id") or row.get("subject") or "")


def _email_thread_diff_values(row: Mapping[str, object]) -> dict[str, object]:
    participants = row.get("participants") if isinstance(row.get("participants"), Sequence) else []
    order = row.get("message_order") if isinstance(row.get("message_order"), Sequence) else []
    return {
        "subject": str(row.get("subject") or ""),
        "message_count": optional_int_for_api(row.get("message_count")) or 0,
        "participants_sha256": stable_json_sha256(sorted(str(item) for item in participants)),
        "message_order_sha256": stable_json_sha256(list(order)),
        "attachment_count": optional_int_for_api(row.get("attachment_count")) or 0,
    }


def _media_transcript_diff_key(row: Mapping[str, object]) -> str:
    return str(row.get("path") or row.get("name") or "")


def _media_transcript_diff_values(row: Mapping[str, object]) -> dict[str, object]:
    cues = row.get("cues") if isinstance(row.get("cues"), Sequence) else []
    preview = str(row.get("preview") or "")
    return {
        "sha256": str(row.get("sha256") or ""),
        "cue_count": optional_int_for_api(row.get("cue_count")) or len(cues),
        "cues_sha256": stable_json_sha256(list(cues)),
        "preview_sha256": hashlib.sha256(preview.encode("utf-8", errors="replace")).hexdigest() if preview else "",
    }


def stable_json_sha256(value: object) -> str:
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def safe_read_text(source_path: Path, *, max_chars: int) -> str:
    try:
        with source_path.open("r", encoding="utf-8", errors="replace") as handle:
            return handle.read(max_chars)
    except OSError:
        return ""


def optional_int_for_api(value: object) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def compute_hashes_for_bytes(value: bytes) -> dict[str, str]:
    import hashlib

    return {
        "md5": hashlib.md5(value).hexdigest(),
        "sha1": hashlib.sha1(value).hexdigest(),
        "sha256": hashlib.sha256(value).hexdigest(),
    }


def dt_from_epoch(value: float) -> str:
    return dt.datetime.fromtimestamp(value, tz=dt.timezone.utc).isoformat()


def default_case_path(store: RunJobStore, run_id: str) -> Path:
    job = get_job(store, run_id)
    if job.summary is None:
        raise HTTPException(status_code=409, detail=run_not_finished_message(job))
    try:
        output_dir = served_run_output_dir(job)
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail="run summary does not include output_dir") from exc
    return output_dir / "rapidtriage-case.json"


# WHY: SQLite BUSY (5) and LOCKED (6) primary result codes: another writer held the case DB; the request can simply be retried.
_SQLITE_BUSY_CODES = frozenset({5, 6})
_SQLITE_BUSY_TEXT = ("database is locked", "database table is locked", "database is busy")
# WHY: one transient failure kind on one route is logged (with the error number the examiner sees for the verdict list) at most this often;
# the same real failure repeated within it reuses its crash report, so a burst cannot push older reports past the cap.
FAILURE_REPEAT_SECONDS = 60.0
_FAILURE_MEMORY_LIMIT = 256
_failure_lock = threading.Lock()
_transient_windows: dict[tuple[str, str], list] = {}
_recent_crash_reports: dict[tuple[str, str, str, str], tuple[float, str]] = {}


def transient_failure_kind(exc: BaseException) -> str | None:
    """``"sqlite-busy"`` / ``"lock-timeout"`` for a failure that clears once the other writer is done, else ``None``."""
    if isinstance(exc, FileLockTimeout):
        return "lock-timeout"
    if isinstance(exc, sqlite3.OperationalError):
        code = getattr(exc, "sqlite_errorcode", None)
        if (isinstance(code, int) and code & 0xFF in _SQLITE_BUSY_CODES) or any(
            text in str(exc).lower() for text in _SQLITE_BUSY_TEXT
        ):
            return "sqlite-busy"
    return None


def _transient_error_id(exc: BaseException, kind: str, route: str) -> str:
    """The error number of this route's current window of ``kind`` failures; the first one of a window is logged."""
    now = time.monotonic()
    with _failure_lock:
        window = _transient_windows.get((route, kind))
        if window is not None and now - window[0] < FAILURE_REPEAT_SECONDS:
            window[2] += 1
            return str(window[1])
        repeats = int(window[2]) if window is not None else 0
        error_id = f"busy-{uuid.uuid4().hex[:8]}"
        _transient_windows[(route, kind)] = [now, error_id, 0]
    LOGGER.warning(
        "%s on %s (error %s; %d more in the previous %.0f s window): %s",
        kind, route, error_id, repeats, FAILURE_REPEAT_SECONDS, exc,
    )
    return error_id


def failure_detail(exc: BaseException, message: str, *, route: str) -> str:
    """``message`` (Korean, for the examiner) plus an error number the server keeps ``exc`` under.

    WHY: the raw SQLite or OS error text (paths, SQL) is not an answer an examiner can act on. A real
    failure is kept in a local crash report under ``~/.rapidtriage/crash-reports``; a busy or locked
    case DB or a lock wait that timed out is transient, so it is logged (once per route and kind every
    :data:`FAILURE_REPEAT_SECONDS`) under a ``busy-…`` number instead of filling the crash reports.
    """
    kind = transient_failure_kind(exc)
    if kind is not None:
        return f"{message} 다른 작업이 쓰는 중이었습니다. 잠시 뒤 다시 시도하세요. (오류 번호 {_transient_error_id(exc, kind, route)})"
    key = (str(crash_log_dir()), route, type(exc).__name__, str(exc)[:200])
    now = time.monotonic()
    with _failure_lock:
        recent = _recent_crash_reports.get(key)
    if recent is not None and now - recent[0] < FAILURE_REPEAT_SECONDS:
        return f"{message} (오류 기록 {recent[1]})"
    try:
        crash_id = write_crash_report(exc, context={"component": "web-api", "route": route})["crash_id"]
    except Exception:  # WHY: the 503 still goes out when the crash report cannot be written; the log keeps the SQLite or OS error.
        LOGGER.exception("crash report for %s not written", route)
        return message
    with _failure_lock:
        if len(_recent_crash_reports) >= _FAILURE_MEMORY_LIMIT:
            _recent_crash_reports.clear()
        _recent_crash_reports[key] = (now, str(crash_id))
    return f"{message} (오류 기록 {crash_id})"


CASE_JSON_LINK_DETAIL = (
    "case.json이 심볼릭 링크(Windows에서는 재분석 지점)라 따라가 읽거나 쓰지 않았습니다. "
    "링크를 지우고 사례 폴더 안의 실제 파일로 두세요."
)
