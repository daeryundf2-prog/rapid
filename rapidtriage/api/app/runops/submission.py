"""Run review payload, submission manifest, case report and their audit records."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path

from fastapi import HTTPException

from ....core.audit import audit_path_for, write_audit_record
from ....core.case import CaseBookmarkError, build_empty_case_payload, load_case_payload
from ....core.case_db.base import CaseDatabaseError
from ....core.case_db.case_memory import case_memory_markdown, case_memory_report
from ....core.case_db.intake import CaseIntake
from ....core.case_db.reading import CaseDatabaseUnreadableError
from ....core.case_db.run_locator import RunLocatorIndex, canonical_run_case
from ....core.case_report import (
    CASE_REPORT_EXPORTS,
    build_case_report_markdown,
    case_report_export_paths,
    template_items,
)
from ....core.jobs import RunJob, RunJobStore
from ....core.moved_run import evidence_locator
from ....core.report_run_record import load_run_audit
from ....core.reported_files import list_bytes, reported_files
from ....core.review_carryover import not_carried_by_replay
from ....core.review_submission import (
    review_mark_bookmarks,
    split_earlier,
    with_review_marks,
)
from ....core.source_handling import acquisition_records
from ....core.submission import (
    bookmarks_here,
    build_submission_manifest,
    case_identity,
    missing_submission_message,
)
from ..case_workspace import SNAPSHOT_FILE_NAME
from ..dashboard import apply_case_notes_to_report_metadata
from ..finished_runs import get_finished_job
from ..helpers import (
    allowed_source_roots,
    default_case_path,
    default_submission_manifest_path,
    full_evidence_path,
    get_job,
    model_to_dict,
    run_output_dir_or_none,
    served_run_output_dir,
)
from ..memory_sources import RunRows, check_source
from ..models import CaseReportCreateRequest
from ..previews import write_json_file


def load_case_payload_or_empty(case_path: Path) -> dict[str, object]:
    """Return the stored case payload, or an empty review payload when no
    bookmarks exist yet — a run-summary report/manifest is still valid."""
    if not case_path.is_file():
        return build_empty_case_payload(case_path, case_id=None, title=None)
    try:
        return load_case_payload(case_path)
    except CaseBookmarkError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


def unreadable_case_database(exc: CaseDatabaseUnreadableError) -> HTTPException:
    """The refusal of a submission whose marked items cannot be read."""
    return HTTPException(status_code=409, detail=f"{exc} 표시한 항목이 빠질 수 있어 제출물을 만들지 않았습니다.")


def load_run_review_payload(store: RunJobStore, run_id: str) -> dict[str, object]:
    """The run's review decisions as one case payload: the case-JSON bookmarks
    plus every active review mark of the run's canonical case DB (the V2
    review board); the ones on earlier results are in ``earlier_decisions`` — the payload every submission output reads, so the review
    counts, the manifest, the report and the bundle name the same items.
    409 when the case DB cannot be read."""
    job = get_finished_job(store, run_id)
    case_payload = load_case_payload_or_empty(default_case_path(store, run_id))
    for bookmark in case_payload.get("bookmarks") or []:
        snapshot = bookmark.get("snapshot") if isinstance(bookmark, dict) else None
        if isinstance(snapshot, dict) and isinstance(snapshot.get("path"), str):
            snapshot["path"] = full_evidence_path(job, snapshot["path"])
    database, case_id = canonical_run_case(job.summary, run_id)
    outputs = job.summary.get("outputs")
    try:
        marks = review_mark_bookmarks(
            database,
            case_id,
            outputs if isinstance(outputs, Mapping) else {},
            output_dir=served_run_output_dir(job),
        )
    except CaseDatabaseUnreadableError as exc:
        raise unreadable_case_database(exc) from exc
    payload = with_review_marks(case_payload, marks) if marks else case_payload
    payload = split_earlier(bookmarks_here(payload, evidence_locator(job.summary)))
    waiting = [*payload.get("earlier_decisions", []), *not_carried_by_replay(served_run_output_dir(job))]  # type: ignore[misc]
    return {**payload, "earlier_decisions": waiting} if waiting else payload


def build_run_submission_manifest(
    store: RunJobStore,
    run_id: str,
    *,
    include_all: bool,
    max_items: int,
    case_payload: Mapping[str, object] | None = None,
    case: LinkedCase | None = None,
) -> dict[str, object]:
    job = get_finished_job(store, run_id)
    try:
        return build_submission_manifest(
            case_payload if case_payload is not None else load_run_review_payload(store, run_id),
            allowed_roots=allowed_source_roots(job.summary, job=job),
            include_all=include_all,
            max_items=max_items,
            locate=evidence_locator(job.summary),
            case=case_identity(case.details, case.evidence) if case else None,
        )
    except OSError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@dataclass(frozen=True, slots=True)
class CaseReportDraft:
    """Case report markdown, the list of the original files beside it (XLSX) and how many marked review items it carries."""

    markdown: str
    file_list: bytes
    tagged_rows: int


@dataclass(frozen=True, slots=True)
class LinkedCase:
    """What the case of a run records for its report: the cover fields, the registered evidence and its acquisition."""

    details: Mapping[str, object] = field(default_factory=dict)
    evidence: Mapping[str, object] | None = None
    acquisitions: Sequence[Mapping[str, object]] = ()


def recorded_case(output_dir: Path) -> LinkedCase:
    """The case as the result folder records it: the only record of it on another computer."""
    try:
        snapshot = json.loads((output_dir / SNAPSHOT_FILE_NAME).read_text(encoding="utf-8"))
        case, evidence = snapshot["case"], snapshot["evidence"]
    except (OSError, ValueError, KeyError, TypeError):
        return LinkedCase()
    if not isinstance(case, Mapping) or not isinstance(evidence, Mapping):
        return LinkedCase()
    return LinkedCase(_case_details(case), evidence)


def case_of_run(store: RunJobStore, run_id: str, job: RunJob) -> LinkedCase:
    """The case a run belongs to now, as the report and the manifest name it; without the case list, as the result recorded it."""
    try:
        listed = _listed_case(store.case_intake(), run_id) if store.case_intake is not None else None  # type: ignore[arg-type]
    except (sqlite3.Error, OSError, CaseDatabaseError):
        # WHY: evidence: an export of the records does without the list of cases, which another program can hold or damage.
        listed = None
    return listed or recorded_case(served_run_output_dir(job))


def _case_details(case: Mapping[str, object]) -> dict[str, object]:
    details = {
        "case_number": case.get("case_number"),
        "case_name": case.get("name"),
        "investigator": case.get("examiner"),
        "requester": case.get("requester"),
        "organization": case.get("organization"),
    }
    return {key: value for key, value in details.items() if value}


def linked_case(intake: CaseIntake, run_id: str, summary: Mapping[str, object], output_dir: Path | None = None) -> LinkedCase:
    try:
        acquisitions = acquisition_records(*canonical_run_case(summary, run_id))
    except CaseDatabaseUnreadableError as exc:
        raise unreadable_case_database(exc) from exc
    listed = _listed_case(intake, run_id) or (recorded_case(output_dir) if output_dir else LinkedCase())
    return replace(listed, acquisitions=acquisitions)


def _listed_case(intake: CaseIntake, run_id: str) -> LinkedCase | None:
    """The case and the evidence of a run in the list of cases; ``None`` for a run that belongs to no case."""
    snapshot = intake.get_snapshot(run_id)
    if snapshot is None:
        return None
    case_id, citation = str(snapshot["case_id"]), str(snapshot["evidence_citation_id"] or "")
    case = intake.get_case(case_id)
    evidence = intake.get_evidence(case_id, citation) if citation else None
    return LinkedCase(_case_details(case), evidence)


def build_run_case_report(
    store: RunJobStore,
    run_id: str,
    request: CaseReportCreateRequest,
    intake: CaseIntake,
) -> CaseReportDraft:
    """Case report of the run's review payload.

    Refuses (409, Korean list of the items and reasons) while any report
    candidate cannot be carried: a report never leaves a marked item out.
    Empty request fields are filled from the linked case, then from the dashboard case notes."""
    from ..analyses import run_scope
    from .file_records import reported_file_rows

    job = get_finished_job(store, run_id)
    linked = linked_case(intake, run_id, job.summary, served_run_output_dir(job))
    case_path = default_case_path(store, run_id)
    case_payload = load_run_review_payload(store, run_id)
    manifest = build_run_submission_manifest(
        store,
        run_id,
        include_all=request.include_all,
        max_items=request.max_items,
        case_payload=case_payload,
        case=linked,
    )
    manifest_path = default_submission_manifest_path(store, run_id)
    write_json_file(manifest_path, manifest)
    write_submission_audit(
        store,
        run_id,
        manifest_path,
        include_all=request.include_all,
        max_items=request.max_items,
    )
    missing = missing_submission_message(manifest, received=bool(job.received_sha256))
    if missing:
        raise HTTPException(status_code=409, detail=missing)
    asked = {key: value for key, value in dict(model_to_dict(request)).items() if value}
    metadata = apply_case_notes_to_report_metadata({**linked.details, **asked}, case_path.parent)
    items = template_items(manifest, job.summary, metadata.get("template"))
    listed = reported_files(items, manifest, job.summary, reported_file_rows(run_scope(store, run_id)))
    file_list = list_bytes(listed, "xlsx", case_path.parent)
    markdown = build_case_report_markdown(
        run_summary=job.summary,
        case_payload=case_payload,
        submission_manifest=manifest,
        metadata=metadata,
        run_audit=load_run_audit(served_run_output_dir(job)),
        intake_evidence=linked.evidence,
        acquisitions=linked.acquisitions,
        items=items,
        attachment_hashes={CASE_REPORT_EXPORTS["xlsx"]: hashlib.sha256(file_list).hexdigest()},
    )
    if request.include_case_memory:
        markdown = markdown.rstrip("\n") + "\n\n" + run_case_memory_appendix(store, run_id, job.summary) + "\n"
    bookmarks = case_payload.get("bookmarks")
    return CaseReportDraft(markdown, file_list, len(bookmarks) if isinstance(bookmarks, list) else 0)


def run_case_memory_appendix(store: RunJobStore, run_id: str, summary: Mapping[str, object]) -> str:
    """The report's "분석 메모(참고)" appendix: who noted what when, facts apart from interpretation.

    Every cited row is read again from the run output (digest and current verdict); a changed
    row or verdict is listed as a warning. Read-only: no case DB yet means no notes."""
    database_path, case_id = canonical_run_case(summary, run_id)
    report: dict[str, object] = {"entries": [], "closed_counts": {}, "warnings": [], "rows_rechecked": True}
    if database_path.is_file():
        rows = RunRows(store, run_id, run_output_dir_or_none(get_job(store, run_id)))
        connection = sqlite3.connect(f"{database_path.as_uri()}?mode=ro", uri=True)
        try:
            connection.row_factory = sqlite3.Row
            outputs = summary.get("outputs")
            index = RunLocatorIndex(connection, case_id, outputs if isinstance(outputs, Mapping) else {}, output_dir=run_output_dir_or_none(get_job(store, run_id)))
            report = case_memory_report(connection, case_id, check_row=lambda source: check_source(rows, source), present=index.evidence_source_id, locate=index.locate)
        except sqlite3.Error as exc:
            raise HTTPException(status_code=400, detail=f"케이스 DB를 읽을 수 없습니다: {exc}") from exc
        finally:
            connection.close()
    return case_memory_markdown(report)


def run_review_input_files(store: RunJobStore, run_id: str) -> list[tuple[str, Path]]:
    """The review stores a submission reads: the case JSON and the run's case DB."""
    job = get_job(store, run_id)
    inputs = [("case-json", default_case_path(store, run_id))]
    if job.summary is not None:
        inputs.append(("case-db", canonical_run_case(job.summary, run_id)[0]))
    return inputs


def write_submission_audit(
    store: RunJobStore,
    run_id: str,
    manifest_path: Path,
    *,
    include_all: bool,
    max_items: int,
) -> None:
    write_audit_record(
        audit_path_for(manifest_path),
        command="submission-manifest",
        options={"include_all": include_all, "max_items": max_items},
        input_files=run_review_input_files(store, run_id),
        output_files=[("submission-manifest", manifest_path)],
    )


def write_case_report_audit(
    store: RunJobStore,
    run_id: str,
    report_path: Path,
    request: CaseReportCreateRequest,
    *,
    generated_by: str,
) -> None:
    """Audit record of the case report; ``generated_by`` is the server's actor (the request's
    ``investigator`` stays a display value beside it)."""
    manifest_path = default_submission_manifest_path(store, run_id)
    exports = case_report_export_paths(report_path)
    write_audit_record(
        audit_path_for(report_path),
        command="case-report",
        options={**model_to_dict(request), "generated_by": generated_by},
        input_files=[*run_review_input_files(store, run_id), ("submission-manifest", manifest_path)],
        output_files=[
            ("case-report", exports["md"]),
            ("case-report-html", exports["html"]),
            ("case-report-docx", exports["docx"]),
            ("case-report-pdf", exports["pdf"]),
            ("case-report-xlsx", exports["xlsx"]),
            ("case-report-export-manifest", exports["manifest"]),
        ],
    )
