"""The whole export of a run (XLSX, CSV or JSON) and its hash manifest."""

from __future__ import annotations

import datetime as dt
import sqlite3
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import closing, suppress
from functools import lru_cache
from typing import TYPE_CHECKING

from ....core.audit import audit_path_for, staged_files, write_audit_record
from ....core.evidence_display import EvidenceDisplay
from ....core.jobs import RunJob, RunJobStore
from ....core.report_evidence import (
    evidence_timezone,
    file_name,
    integrity_rows,
    source_parts,
)
from ....core.report_run_record import (
    HASH_STATUS_TEXT,
    UNKNOWN,
    load_run_audit,
)
from ....core.row_source_files import (
    hashes_in_record,
    row_file_info,
    row_label,
    row_path,
)
from ....core.source_file_info import COMPUTED_FIELDS, NOT_RECORDED, SOURCE_FILE_FIELDS
from ....core.submission import case_identity
from ..finished_runs import get_finished_job
from ..helpers import served_run_output_dir
from .submission import case_of_run

if TYPE_CHECKING:
    from .file_records import FileRecords

_FILE_INFO = "source_file."
_FILE_INFO_PAIRS = [(_FILE_INFO + key, header) for key, header in SOURCE_FILE_FIELDS.items() if key not in COMPUTED_FIELDS]


def _integrity_state(summary: Mapping[str, object], audit: Mapping[str, object] | None) -> str:
    """What the run recorded about the hash of the evidence (표지 sheet).

    A recorded hash is not called verified: no record here compares it with the acquisition hash.
    """
    parts = source_parts(summary, audit)
    if not parts:
        return "미확인"
    reasons = {
        str(part.get("path") or "").casefold(): HASH_STATUS_TEXT.get(str(part.get("hash_status")), UNKNOWN)
        for part in integrity_rows(summary)
    }
    listed = "; ".join(f"{file_name(path)} {digest or f'({reasons.get(path.casefold(), UNKNOWN)})'}" for path, _size, digest in parts)
    computed = sum(bool(digest) for _path, _size, digest in parts)
    return f"원본 SHA-256 기록 {computed}/{len(parts)}개 파일(취득 해시와의 대조 여부는 기록 없음): {listed}"


def run_export_cover(
    store: RunJobStore, run_id: str, job: RunJob, *, generated_by: str | None, total_rows: int, scope: str = "전체 아티팩트"
) -> dict[str, object]:
    """The cover of an export of rows of the run: which case and evidence, by whom, and what the run could not read."""
    from ....core.artifact_export import build_cover_fields
    from ....core.report_sections import lacking_evidence

    recorded = case_of_run(store, run_id, job)
    case = case_identity(recorded.details, recorded.evidence)
    cover = build_cover_fields(
        run_id=run_id,
        case_id=" ".join(filter(None, (case.get("case_number"), case.get("case_name")))) or str(job.summary.get("case_id") or run_id),
        generated_at=dt.datetime.now(dt.timezone.utc).isoformat(),
        generated_by=generated_by,
        total_rows=total_rows,
        time_zone_label=f"행마다 다를 수 있음, 증거의 시간대: {evidence_timezone(job.summary) or '증거에서 확인되지 않음'}",
        evidence_name=" ".join(filter(None, (case.get("evidence_number"), case.get("evidence_name")))) or EvidenceDisplay.for_run(job.summary).evidence,
        evidence_integrity_state=_integrity_state(job.summary, load_run_audit(served_run_output_dir(job))),
        scope=scope,
    )
    cover["증거에서 읽지 못한 자료"] = " / ".join(lacking_evidence(job.summary)) or "기록된 것 없음"
    return cover


def build_run_artifact_export(
    store: RunJobStore,
    run_id: str,
    *,
    generated_by: str | None,
    progress: Callable[[int], None] | None = None,
    format_name: str = "xlsx",
) -> dict[str, object]:
    """Export every artifact of the run with the information of its original file, plus a hash manifest.

    Reuses the run's own ``artifacts_<kind>`` outputs and their JSONL-backed row streams
    (``core.artifact_profiles.iter_artifact_output_rows``) so a run with hundreds of thousands
    of rows across many types never loads them all into memory at once — the same streaming
    reader the search/listing routes already use for one type at a time.
    """
    # WHY: provenance: SQLite deletes this unnamed database, which holds paths of the evidence, when it is closed.
    with closing(sqlite3.connect("")) as db:
        return _build(store, run_id, db, format_name, generated_by=generated_by, progress=progress or (lambda _rows: None))


def _with_file_info(pairs: Sequence[tuple[str, str]]) -> list[tuple[str, str]]:
    """``pairs`` with the columns of the original file; the place on this computer stays the last one."""
    place = [pair for pair in pairs if pair[0] == "path"]
    return [*(pair for pair in pairs if pair[0] != "path"), *_FILE_INFO_PAIRS, *place]


def _rows_with_files(
    rows: Iterator[tuple[int, dict[str, object], Mapping[str, object]]], kind: str, pairs: Sequence[tuple[str, str]], files: FileRecords
) -> Iterator[Mapping[str, object]]:
    """The rows of one output as the export shows them, each with the information of its original file."""
    from ....core.artifact_export import (
        rows_with_detail_columns,
        rows_with_evidence_paths,
    )

    current: dict[str, object] = {}

    @lru_cache(4096)
    def file_info(path: str, hashes: tuple[tuple[str, str], ...]) -> dict[str, object]:
        info = row_file_info(
            files.evidence, "artifacts", {}, path, "", files.of_path(path), recorded_hashes=dict(hashes), missing=files.missing if path else NOT_RECORDED
        )
        return {_FILE_INFO + key: value for key, value in info.items()}

    def records() -> Iterator[dict[str, object]]:
        for index, row, _varying in rows:
            current.update(file_info(row_path(row), tuple(hashes_in_record(row).items())))
            current[f"{_FILE_INFO}row_source"] = row_label("artifacts", kind, "artifacts", index)
            yield row

    for shown in rows_with_evidence_paths(rows_with_detail_columns(records(), pairs), files.evidence.display):
        yield {**shown, **current}


def _build(
    store: RunJobStore, run_id: str, db: sqlite3.Connection, format_name: str, *, generated_by: str | None, progress: Callable[[int], None]
) -> dict[str, object]:
    from ....core.artifact_export import (
        ARTIFACT_EXPORT_MANIFEST_NAME,
        ArtifactTypeSource,
        build_artifact_export_workbook,
        infer_header_pairs,
        with_evidence_paths,
        write_artifact_export_manifest,
    )
    from ....core.artifact_export_files import export_suffix, write_artifact_export
    from ....core.artifact_profiles import (
        MissingRecordsError,
        iter_artifact_output_row_views,
        iter_artifact_output_rows,
        payload_record_count,
        read_artifact_output_head,
        resolve_records_path,
    )
    from ....core.json_stream import JsonStreamError
    from ....core.report_sections import lacking_evidence
    from ....core.run_summary_file import OUTPUTS_LEFT_OUT
    from ..analyses import run_scope
    from ..helpers import default_artifact_export_path
    from .file_records import FileRecords

    job = get_finished_job(store, run_id)
    files = FileRecords(run_scope(store, run_id), db, lambda: progress(0))
    outputs = job.summary.get("outputs")
    outputs = outputs if isinstance(outputs, Mapping) else {}

    type_sources: list[ArtifactTypeSource] = []
    unread: list[str] = []
    total_rows = 0
    for output_name in (*(job.summary.get(OUTPUTS_LEFT_OUT) or ()), *outputs):  # type: ignore[misc]
        if not str(output_name).startswith("artifacts_"):
            continue
        kind = str(output_name).removeprefix("artifacts_")
        try:
            path = store.output_path(run_id, str(output_name))
        except PermissionError:
            unread.append(f"{kind}: 처리 작업 결과 폴더 밖의 파일이라 읽지 않음")
            continue
        except FileNotFoundError:
            unread.append(f"{kind}: 파일 없음")
            continue
        # WHY: legacy inline evidence can lack a row count and only later records may have
        # matched_rules or ioc_hits. Count the stream and keep just its keys before writing headers.
        fields: set[str] = set()
        detail_rows: Counter[str] = Counter()
        head: Mapping[str, object] = {}
        row_count = 0
        try:
            head = read_artifact_output_head(path)
            try:
                resolve_records_path(head, path)
            except PermissionError:
                unread.append(f"{kind}: 처리 작업 결과 폴더 밖의 행 파일이라 읽지 않음")
                continue
            for row_count, row in enumerate(iter_artifact_output_rows(path), start=1):
                if path_of_file := row_path(row):
                    files.want(path_of_file)
                details = row.get("details")
                if isinstance(details, Mapping):
                    detail_rows.update(details.keys())
                    row = {key: None for key in row if key != "details"}
                fields.update(row)
                if row_count % 5000 == 0:
                    progress(0)  # WHY: allow cancellation while scanning evidence before any rows are written.
            recorded = payload_record_count(head)
            if row_count < recorded:
                raise MissingRecordsError(path, row_count, recorded)
        except MissingRecordsError as exc:
            unread.append(f"{kind}: 기록된 {exc.recorded:,}행 중 {exc.given:,}행만 읽음")
        except (JsonStreamError, UnicodeDecodeError, OSError) as exc:
            # WHY: one damaged artifact output must not stop the export; the rows before the damage go in and the cover names the output.
            unread.append(f"{kind}: {row_count}행까지만 읽음 ({type(exc).__name__})")
        if not row_count:
            continue
        type_id = str(head.get("kind") or kind)
        header_pairs = with_evidence_paths(infer_header_pairs(dict.fromkeys(fields), detail_rows, recorded_times=job.file_times_recorded), extracted=bool(files.evidence.display.stage))
        shown = _rows_with_files(iter_artifact_output_row_views(path), kind, header_pairs, files)
        type_sources.append(ArtifactTypeSource(type_id, shown, row_count, _with_file_info(header_pairs)))
        total_rows += row_count

    files.find()
    cover = run_export_cover(store, run_id, job, generated_by=generated_by, total_rows=total_rows)
    cover["원본 파일의 해시"] = "처리할 때 기록한 값만 넣었으며 내보낼 때 다시 계산하지 않았습니다."
    cover["읽지 못한 산출물"] = "; ".join(unread) or "없음"
    previous = default_artifact_export_path(store, run_id)
    output_path = previous.with_suffix(export_suffix(format_name, type_sources, [*unread, *lacking_evidence(job.summary)]))
    manifest_path = output_path.with_name(ARTIFACT_EXPORT_MANIFEST_NAME)
    # WHY: a cancelled or failed export must leave the earlier evidence workbook with its own hash list.
    with staged_files([output_path, manifest_path]) as (staged_export, staged_manifest):
        if format_name == "xlsx":
            stats = build_artifact_export_workbook(staged_export, cover=cover, type_sources=type_sources, progress=progress)
        else:
            stats = write_artifact_export(staged_export, cover, type_sources, progress)
        write_artifact_export_manifest(staged_manifest, [staged_export])
        progress(total_rows)
    write_audit_record(
        audit_path_for(output_path),
        command="artifact-export",
        options={"generated_by": generated_by, "format": format_name},
        input_files=[],
        output_files=[(f"artifact-export-{format_name}", output_path), ("artifact-export-manifest", manifest_path)],
    )
    if previous != output_path:
        # WHY: provenance: the hash list names one export; the earlier one in another format is kept in the history folder.
        for path in (previous, audit_path_for(previous)):
            # WHY: provenance: another program can have it open; the hash list already names the new export.
            with suppress(OSError):
                path.unlink(missing_ok=True)
    return {
        "output": str(output_path),
        "manifest": str(manifest_path),
        "format": format_name,
        "generated_at": cover["내보낸 시각"],
        "generated_by": generated_by,
        "stats": stats,
        "unread_outputs": unread,
    }
