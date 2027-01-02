from __future__ import annotations

import datetime as dt
import hashlib
import json
import mimetypes
import os
import stat
from collections.abc import Callable, Iterable, Iterator, Mapping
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
)
from ...core.collection_index import scratch_outside
from ...core.compare import stable_payload_sha256  # noqa: F401 - re-exported
from ...core.disk_image import (
    discover_split_image_parts,
    is_disc_image_path,
    is_raw_image_path,
    missing_raw_image_tools,
    native_raw_filesystems,
    raw_image_refusal,
)
from ...core.e01 import (
    is_e01_path,
    missing_e01_tools,
    sleuthkit_direct_e01_probe,
    sleuthkit_direct_fs_probe,
)
from ...core.e01_lazy import on_demand_problem, remember_evidence
from ...core.e01_native.media import later_part_refusal
from ...core.evidence import identify_evidence
from ...core.forensic_accuracy import build_accuracy_gate
from ...core.image_parts import EWF_HEADER_PROBLEM, ewf_header_number, raw_image_parts
from ...core.jobs import (
    UNCONFINED_IMPORT_MESSAGE,
    RunControlConflict,
    RunJob,
    RunJobStore,
    confined_run_output_dir,
    is_relative_to,
    is_unconfined_import,
    job_progress_view,
    run_output_dir,
)
from ...core.local_paths import (
    CASE_DB_ROOTS_ENV,
    configured_root_entries,
    lexically_within,
)
from ...core.moved_run import evidence_locator, moved_folder_note
from ...core.report_text import shown_run_messages
from ...core.review_submission import present_case
from ...core.run.approved_image import approved_image, check_approved_root
from ...core.run.plan import plan_counts_brief
from ...core.run.summary import derive_counts
from ...core.run_summary_file import RECEIVED_KEY, confined_place
from ...core.source_paths import (
    AmbiguousEvidencePathError,
    candidate_source_paths,
    expand_evidence_path,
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
)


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


# WHY: the evidence roots of a run differ per request: case grants (RAPIDTRIAGE_CASE_ACCESS_FILE) narrow them, set by the auth middleware.
CASE_GRANTS_APPLY: ContextVar[bool] = ContextVar("rapidtriage_case_grants_apply", default=False)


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


def get_job(
    store: RunJobStore, run_id: str, *, allow_unconfined_import: bool = False, allow_superseded: bool = False
) -> RunJob:
    """The registered run (404 when unknown).

    An imported run whose summary file was never recorded is refused here (403, the
    re-import message), so no route reads or writes the folder its summary declared;
    only the run's own record (``allow_unconfined_import``: detail payload) is answered.
    """
    try:
        job = store.get(run_id) if allow_unconfined_import or allow_superseded else store.get_for_outputs(run_id)
    except KeyError:
        raise HTTPException(status_code=404, detail="처리 작업을 찾을 수 없습니다")
    except RunControlConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if not allow_unconfined_import and is_unconfined_import(job):
        raise HTTPException(status_code=403, detail=UNCONFINED_IMPORT_MESSAGE)
    return job


def remember_source(job: RunJob) -> None:
    """Keep the evidence of a run from being written to. WHY: provenance: a summary can name files that the run took out itself as its source."""
    source, output_dir = str(job.request.approved_root or job.request.root), job_output_dir(job)
    if source and (output_dir is None or not lexically_within(source, str(output_dir))):
        remember_evidence(source)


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


@contextmanager
def viewer_scratch(store: RunJobStore, run_id: str) -> Iterator[None]:
    """Keep the private SQLite copies of one viewer request off the run's evidence root."""
    job = get_job(store, run_id)
    root = job.summary.get("root") if job.summary is not None else None
    if not isinstance(root, str) or not root:
        yield
        return
    with scratch_outside(Path(evidence_locator(job.summary)(root)), run_output_dir_or_none(job)):
        yield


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


def run_progress_payload(job: RunJob, store: RunJobStore | None = None) -> dict[str, object] | None:
    """``rapidtriage-run-progress.json`` of ``job`` as served (or ``None``).

    ``load_run_progress_view``: ``live``/``stale`` flags, ``_owner`` dropped,
    and a run whose process died is shown ``interrupted`` (file unchanged).
    A run whose folder a resumed retry took over gets a ``superseded_by`` stub, whose
    message needs ``store`` to know whether that retry is still in the list; an
    imported run whose summary file was never recorded has none (its folder is unproven).
    """
    if is_unconfined_import(job):
        return None
    return store.progress_view(job.run_id) if store is not None else job_progress_view(job)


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
    if is_e01_path(path):
        from ...core.e01_native import native_e01_available

        missing = missing_e01_tools()
        with approved_image(path, identities) as image_path:
            if not ewf_header_number(image_path, require_section=True):
                return EWF_HEADER_PROBLEM
            if not missing or native_e01_available():
                return ""
            if missing == ["ewfmount"]:
                if sleuthkit_direct_e01_probe(image_path) is not None or sleuthkit_direct_fs_probe(image_path) is not None:
                    return ""
    elif is_raw_image_path(path):
        missing = missing_raw_image_tools()
        with approved_image(path, identities) as image_path:
            parts = raw_image_parts(discover_split_image_parts(image_path))
            if refusal := raw_image_refusal(parts):
                return refusal
            if missing and native_raw_filesystems(parts.readable):
                return ""
    elif is_archive_image_path(path):
        missing = missing_archive_image_tools(path.suffix)
        if missing:
            with approved_image(path, identities) as image_path:
                if is_disc_image_path(image_path):
                    return ""
    elif is_virtual_disk_path(path):
        missing = missing_virtual_disk_tools(path.suffix)
    else:
        return later_part_refusal(path) or f"This evidence file cannot be scanned directly ({path.suffix})."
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


def case_report_item_count(case_path: Path, run_summary: Mapping[str, object]) -> int:
    try:
        payload = present_case(case_path, run_summary)
    except (CaseBookmarkError, FileNotFoundError, OSError, ValueError):
        return 0
    return int(payload["summary"].get("report_item_count") or 0)  # type: ignore[attr-defined]


def enrich_summary_counts(summary: Mapping[str, object], case_path: Path | None = None) -> dict[str, object]:
    """Return the run summary with a canonical ``summary.counts`` block.

    Summaries written before the block existed are backfilled with the same
    formulas used at write time; ``review_items`` is refreshed from the case
    file because review state changes after a run completes.
    """
    payload = shown_run_messages(summary)
    inner = payload.get("summary")
    inner = dict(inner) if isinstance(inner, Mapping) else {}
    raw_counts = inner.get("counts")
    counts = dict(raw_counts) if isinstance(raw_counts, Mapping) else derive_counts(payload)
    if case_path is not None:
        counts["review_items"] = case_report_item_count(case_path, summary)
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
    raw_path = full_evidence_path(job, raw_path)
    candidates = candidate_source_paths(evidence_locator(job.summary)(raw_path), allowed_roots)
    scoped_candidates = [candidate for candidate in candidates if any(is_relative_to(candidate, root) for root in allowed_roots)]
    for candidate in scoped_candidates:
        unreadable = on_demand_problem(candidate)
        if unreadable:
            raise HTTPException(status_code=404, detail={"message": unreadable})
        if candidate.is_file() or (allow_directory and candidate.is_dir()):
            return candidate
    if scoped_candidates and not analysis_id:
        from ...core.jobs.output_cache import open_file_revision
        from .recovered_paths import recovered_paths

        try:
            report = store.output_path(run_id, "files")
            copied = recovered_paths(report, open_file_revision(report)).get(raw_path)
        except (KeyError, OSError, ValueError):
            copied = None
        if copied:
            output = run_output_dir_or_none(job)
            copy = Path(evidence_locator(job.summary)(copied)).resolve()
            if output and is_relative_to(copy, output) and any(is_relative_to(copy, root) for root in allowed_roots) and copy.is_file():
                return copy
    if analysis_id:
        from .analyses import resolve_analysis_row_source

        return resolve_analysis_row_source(
            store, run_id, raw_path, analysis_id=analysis_id, locator=locator or "", allow_directory=allow_directory
        )
    withhold = server_roots_configured()
    diagnostics = source_path_resolution_diagnostics(raw_path, allowed_roots, withhold_outside_roots=withhold)
    moved_note = moved_folder_note(job.summary, raw_path)
    if scoped_candidates or moved_note:
        raise HTTPException(
            status_code=404,
            detail={
                "message": moved_note or SOURCE_NOT_FOUND_MESSAGE,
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


def full_evidence_path(job: RunJob, raw_path: str) -> str:
    """``raw_path`` with the run's evidence root when it is written from that root (a search index path); 409 when two roots hold it."""
    roots = allowed_source_roots(job.summary or {}, job=job, evidence_only=True)
    try:
        return expand_evidence_path(raw_path, roots, missing_under=roots[0] if roots else None)
    except AmbiguousEvidencePathError as exc:
        raise HTTPException(
            status_code=409, detail=f"같은 경로의 파일이 증거 폴더 두 곳에 있어 어느 원본인지 정할 수 없습니다: {raw_path}"
        ) from exc


def server_roots_configured() -> bool:
    """Whether the operator set ``RAPIDTRIAGE_ANALYSIS_ROOTS`` or ``RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS``."""
    from .analyses import ANALYSIS_OUTPUT_ROOTS_ENV, extra_analysis_roots

    return bool(extra_analysis_roots() or extra_analysis_roots(ANALYSIS_OUTPUT_ROOTS_ENV))


def parse_source_preview_archive_request(raw_path: str) -> dict[str, str] | None:
    try:
        return parse_archived_source_request(raw_path)
    except SourceReadError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def allowed_source_roots(summary: dict[str, object], *, job: RunJob | None, evidence_only: bool = False) -> list[Path]:
    """The run's own source roots, limited to the server roots when the operator set them (``confine_run_roots``).

    ``job`` is the registered run the summary belongs to (``None``: a summary read from a folder
    by path). A legacy import whose summary file was never recorded has no proven output folder
    (:func:`run_output_dir_or_none`), so it reads nothing. ``evidence_only`` leaves the run's own output folder out.
    Under case grants a root the summary names counts only inside the run's evidence or output folder: the
    case link vouches for those two, and a summary may name the evidence of another case.
    """
    from .analyses import confine_run_roots

    if job is not None and is_unconfined_import(job):
        return []

    ordered: list[tuple[Path, bool]] = []  # (root, is a run output root), in lookup order
    locate = evidence_locator(summary)

    def add(recorded: str, is_output: bool) -> None:
        here = locate(recorded)
        root = Path(here).expanduser().resolve()
        # WHY: a folder below the moved run is allowed as evidence for being in it; a link there must not lead out.
        if here == recorded or is_relative_to(root, run_output_dir(summary)):
            ordered.append((root, is_output))

    for key in ("root", "scan_scope_root") if evidence_only else ("root", "scan_scope_root", "output_dir"):
        value = summary.get(key)
        if isinstance(value, str) and value:
            add(value, key == "output_dir")
    source = summary.get("source")
    if isinstance(source, dict):
        for key in ("analysis_root", "stage_dir"):
            value = source.get(key)
            if isinstance(value, str) and value:
                add(value, key == "stage_dir")
    try:
        if not evidence_only:
            ordered.append((run_output_dir(summary), True))
    except RuntimeError:
        pass
    ordered = [item for item in ordered if confined_place(summary, item[0]) == item[0]]
    if job is not None and CASE_GRANTS_APPLY.get():
        linked = [Path(job.request.approved_root or job.request.root).expanduser().resolve(), run_output_dir_or_none(job)]
        ordered = [item for item in ordered if any(own is not None and is_relative_to(item[0], own) for own in linked)]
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
    the index. ``None`` (no filter) when neither server root list is set, but for a run that came from another PC.
    """
    if not server_roots_configured() and not summary.get(RECEIVED_KEY):
        return None
    roots = allowed_source_roots(dict(summary), job=None)
    locate = evidence_locator(summary)

    def allowed(raw: str) -> bool:
        try:
            resolved = Path(locate(str(raw))).resolve()
        except (OSError, RuntimeError, ValueError):
            return False
        return any(resolved == root or is_relative_to(resolved, root) for root in roots)

    return allowed


CASE_DB_SUFFIXES = (".db", ".sqlite", ".sqlite3")


def case_paths_home() -> Path:
    """``~/.rapidtriage/cases``: the server account's own case-DB folder.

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


def _case_db_name_problem(name: str) -> str | None:
    if name.startswith(".") or not name.lower().endswith(CASE_DB_SUFFIXES):
        return f"case database file name must end in {'/'.join(CASE_DB_SUFFIXES)} and must not start with '.': {name!r}"
    return None


def resolve_case_db_path(
    store: RunJobStore,
    raw_path: str | Path,
    extra_roots: Iterable[str | Path] = (),
) -> Path:
    """403 unless the case DB path has an allowed file name, is outside every
    evidence root and (restricted mode) lies under :func:`allowed_case_db_roots`."""
    from .case_workspace import inside_evidence_roots

    lexical = Path(os.path.abspath(Path(raw_path).expanduser()))
    candidate = lexical.resolve()
    for name in dict.fromkeys((lexical.name, candidate.name)):
        problem = _case_db_name_problem(name)
        if problem is not None:
            raise HTTPException(status_code=403, detail=problem)
    if inside_evidence_roots(lexical) or inside_evidence_roots(candidate):
        raise HTTPException(
            status_code=403,
            detail=f"case database path is inside an evidence root (RAPIDTRIAGE_ANALYSIS_ROOTS): {candidate}; "
            "case databases are never written into evidence",
        )
    if not case_db_path_restricted():
        return candidate
    roots = allowed_case_db_roots(store, extra_roots)
    if any(is_relative_to(candidate, root) for root in roots):
        return candidate
    raise HTTPException(
        status_code=403,
        detail=(
            f"case database path is outside allowed case-db roots: {candidate}; "
            "allowed roots are run output directories (inside RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS when set), "
            "~/.rapidtriage/cases, and RAPIDTRIAGE_CASE_DB_ROOTS entries "
            "(set RAPIDTRIAGE_CASE_DB_UNRESTRICTED=1 to disable this restriction)"
        ),
    )


def default_submission_manifest_path(store: RunJobStore, run_id: str) -> Path:
    return default_case_path(store, run_id).with_name("rapidtriage-submission-manifest.json")


def default_run_validation_package_path(store: RunJobStore, run_id: str) -> Path:
    return default_case_path(store, run_id).with_name("rapidforensic-run-validation-package.json")


def default_case_report_path(store: RunJobStore, run_id: str) -> Path:
    return default_case_path(store, run_id).with_name("rapidtriage-case-report.md")


def default_reviewer_bundle_dir_path(store: RunJobStore, run_id: str) -> Path:
    return default_case_path(store, run_id).with_name("rapidtriage-reviewer-bundle")


ARTIFACT_EXPORT_NAMES = frozenset(f"rapidtriage-artifact-export.{suffix}" for suffix in ("xlsx", "csv", "zip", "json"))


def default_artifact_export_path(store: RunJobStore, run_id: str) -> Path:
    """The whole export that is there now, as its hash list names it, else where the workbook goes."""
    from ...core.artifact_export import ARTIFACT_EXPORT_MANIFEST_NAME, listed_export

    workbook = default_case_path(store, run_id).with_name("rapidtriage-artifact-export.xlsx")
    listed = listed_export(workbook.with_name(ARTIFACT_EXPORT_MANIFEST_NAME))
    return workbook.with_name(listed) if listed in ARTIFACT_EXPORT_NAMES else workbook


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


def is_sqlite_candidate(path: Path) -> bool:
    # WHY: browsers and apps keep SQLite files without an extension (Chrome ``History``, ``Cookies``, ``Web Data``).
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


def read_json_object(path: Path) -> dict[str, object] | None:
    """The JSON object in ``path``; ``None`` when it is unreadable or not an object."""
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


def ascii_json_sha256(value: object) -> str:
    """SHA-256 of ``value`` as key-sorted ASCII JSON (the digest of the viewer manifests and plans)."""
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest()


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
