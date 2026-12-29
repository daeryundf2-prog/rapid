"""Build ``rapidtriage-search.db`` from a run's outputs (plan §3.0 "무엇을 text에 넣는가").

Every source row becomes one primary ``search_doc`` row addressed like the
review map (``collection``/``kind``/``locator``):

* artifacts ``artifacts_<kind>`` -> ``artifacts``/``<kind>``/``/artifacts/<n>``
  (``n`` = the JSONL record index every API reader uses);
* files candidates/inventory -> ``files``/``/candidates/<n>``, ``/inventory/<n>``;
* documents -> ``docs``/``/candidates/<n>``;
* indicator candidates -> ``indicators``/``/indicators/<n>``;
* analysis result rows -> ``analysis``/``<analysis_id>``/``/rows/<n>``.

A row with several evidence times (the timeline output's events of that
``source_record``) gets one extra row per further time: same locator and
columns, ``text`` NULL, ``group_id`` = the primary row (results collapse by it).

Rows are streamed (JSONL ``{``-lines numbered like ``api/app/jsonl_records``,
profile-expanded with ``expand_profile``); a full build writes
``rapidtriage-search.db.building`` and atomically replaces the index, so the
old index stays readable during the build. ``mode="incremental"`` replaces
only the rows of the given analyses in place.

Caps never cut silently: every value, list and row-text cut is counted in
``summary.skipped`` (``value-truncated``, ``list-truncated``,
``text-truncated``) and per field in ``summary.skipped_fields``, the row gets
``truncated = 1`` and ``summary.truncated_by_domain`` feeds the query
warning. Forensic payload fields (``PAYLOAD_KEYS``: ScriptBlockText,
CommandLine, url, …) are exempt from ``VALUE_MAX_CHARS`` up to the row cap.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import sqlite3
import time
import uuid
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path

from ..analysis_state import (
    STATE_FILE_NAME,
    TERMINAL_STATE_FILE_NAME,
    TERMINAL_STATUSES,
    read_analysis_state,
)
from ..artifact_profiles import read_artifact_output_head, resolve_records_path
from ..docs import OFFICE_SEARCH_TEXT_VERSION
from ..docs.formats import LISTED_DOC_EXTS
from ..evidence_text import json_text
from ..json_stream import JsonStreamError, iter_array_items
from ..moved_run import evidence_locator
from .build_inputs import (
    ANALYSIS_ID_RE,
    CANCEL_EVERY_ROWS,
    LEGACY_OFFICE_BODY_SKIP,
    LEGACY_OFFICE_BODY_UNEXTRACTED_SKIP,
    OUTSIDE_ROOTS_DOC_SKIP,
    OUTSIDE_ROOTS_OUTPUT_SKIP,
    SEARCH_INDEX_KIND,
    DocumentBodies,
    _legacy_empty_office_source,
    _requires_office_text_rebuild,
    _source_present,
    extract_document_body,
    imported_document_key,
    indexable_analyses,
    iter_jsonl_rows,
    load_timeline_times,
    run_outputs,
    source_signature,
    summary_sha256,
)
from .flatteners import (
    DOCUMENT_TIME_ORIGINS,
    flatten_doc,
    flatten_file,
    flatten_indicator,
)
from .row_values import BuildContext, _evidence_roots, target_path, ts_family
from .schema import (
    BUILDING_SUFFIX,
    FLATTEN_VERSION,
    INDEX_FILE_NAME,
    INDEX_VERSION,
    QUERY_BUDGET_SECONDS,
    QUERY_GRACE_SECONDS,
    create_indexes,
    create_schema,
    detect_tokenizer,
    media_missing_hash_counts,
    open_writable,
    read_meta,
    write_meta,
    zone_undetermined_count,
)
from .staleness import (
    drop_skipped_fields,
    index_meta,
    merge_skipped_fields,
    read_index_meta,
    skipped_fields_payload,
    stale_reasons,
    truncated_by_domain,
)
from .textutil import format_offset
from .writer import (
    BuildHooks,
    IndexWriter,
    _collect_doc_meta,
    _timeline_offset,
    _timeline_zone,
    _write_analysis,
    _write_kind,
    _zone_meta,
)

__all__ = [
    "SEARCH_INDEX_KIND",
    "SWAP_FAILED_STATUS",
    "BuildHooks",
    "IndexSwapFailed",
    "build_search_index",
    "extract_document_body",
    "index_meta",
    "iter_jsonl_rows",
    "read_index_meta",
    "stale_reasons",
    "target_path",
    "ts_family",
]

# Replacing the index waits for readers: a query holds the file at most budget + grace.
SWAP_WAIT_SECONDS = QUERY_BUDGET_SECONDS + QUERY_GRACE_SECONDS + 5.0


def default_domain_of(kind: str, artifact_type: str) -> str:
    from ..artifact_domains import artifact_type_domain

    return artifact_type_domain(kind, artifact_type)


def _recorded_document_times(files_path: Path | None, hooks: BuildHooks) -> dict[str, tuple[object, str]]:
    """The modification times of the document files as the file list gives them, by path."""
    times: dict[str, tuple[object, str]] = {}
    if files_path is None or not files_path.is_file():
        return times
    for scope in ("inventory", "candidates"):
        for index, row in enumerate(iter_array_items(files_path, scope)):
            if index % CANCEL_EVERY_ROWS == 0:
                hooks.check_cancel()
            path = str(row.get("path") or "") if isinstance(row, dict) else ""
            if path and row.get("fs_modified_at") and Path(path).suffix.lower() in LISTED_DOC_EXTS:
                times[path] = (row["fs_modified_at"], str(row.get("fs_timezone") or ""))
    return times


def _index_documents(
    writer: IndexWriter,
    ctx: BuildContext,
    docs_path: Path | None,
    files_path: Path | None,
    summary: Mapping[str, object],
    case_db: Path,
    hooks: BuildHooks,
    sources: dict[str, object],
    source_allowed: Callable[[str], bool] | None,
) -> None:
    """Index the document candidates with their case DB bodies, extracting a body the case DB cannot supply.

    A document outside the run's allowed roots is never opened: it keeps its case DB body, if any.
    """
    if docs_path is None:
        return
    if not docs_path.is_file():
        ctx.rows_not_read("docs", 1)
        return
    sources[str(docs_path)] = source_signature(docs_path)
    bodies = DocumentBodies(case_db, summary)
    locate = evidence_locator(summary)
    recorded: dict[str, tuple[object, str]] | None = None
    imported = -1  # WHY: the case DB import skips an invalid evidence row
    for index, row in enumerate(iter_array_items(docs_path, "candidates")):
        if index % CANCEL_EVERY_ROWS == 0:
            hooks.check_cancel()
        if not isinstance(row, dict):
            ctx.skipped["invalid-record"] += 1
            continue
        imported += 1
        path = str(row.get("path") or "")
        stored = bodies.get(json_text([index, path]), "file:" + path, imported_document_key(imported, Path(path).name))
        loaded = stored[:2] if stored is not None and not stored[2] else None
        kind = str(row.get("kind") or "")
        status = row.get("text_status")
        preview = row.get("extraction_method") == "hwp5-prvtext" and bool(row.get("text_length"))
        if loaded is None and (stored is not None or status == "ok" or preview
                               or ("text_warnings" not in row and _legacy_empty_office_source(path, kind, status, summary))):
            admitted = source_allowed is None or source_allowed(path)
            if not admitted:
                ctx.skipped[OUTSIDE_ROOTS_DOC_SKIP] += 1
            loaded = extract_document_body(locate(path), kind) if admitted else None
            if stored is not None and (loaded is None or not loaded[0].strip()):
                # WHY: the case DB still holds the pre-revision Office body of evidence that cannot be re-extracted; index it and disclose the legacy text through summary.skipped and stale_reasons.
                loaded = stored[:2]
                ctx.skipped[LEGACY_OFFICE_BODY_UNEXTRACTED_SKIP if not admitted or _source_present(locate(path)) else LEGACY_OFFICE_BODY_SKIP] += 1
            elif loaded is None and admitted:
                ctx.skipped["doc-body-unavailable"] += 1
        body, body_cut = loaded if loaded is not None else (None, False)
        if recorded is None and row.get("modified_at_origin") not in DOCUMENT_TIME_ORIGINS:
            recorded = _recorded_document_times(files_path, hooks)
        writer.add(flatten_doc(ctx, index, row, body, body_cut=body_cut, recorded=recorded.get(path) if recorded else None))
    bodies.close()


def _index_files(
    writer: IndexWriter, ctx: BuildContext, files_path: Path | None, hooks: BuildHooks, sources: dict[str, object]
) -> None:
    if files_path is None:
        return
    if not files_path.is_file():
        ctx.rows_not_read("files", 1)
        return
    sources[str(files_path)] = source_signature(files_path)
    for scope in ("candidates", "inventory"):
        for index, row in enumerate(iter_array_items(files_path, scope)):
            if index % CANCEL_EVERY_ROWS == 0:
                hooks.check_cancel()
            if isinstance(row, dict):
                writer.add(flatten_file(ctx, scope, index, row))


def _index_indicators(
    writer: IndexWriter, ctx: BuildContext, indicators_path: Path | None, hooks: BuildHooks, sources: dict[str, object]
) -> None:
    if indicators_path is None:
        return
    if not indicators_path.is_file():
        ctx.rows_not_read("indicators", 1)
        return
    sources[str(indicators_path)] = source_signature(indicators_path)
    for index, row in enumerate(iter_array_items(indicators_path, "indicators")):
        if index % CANCEL_EVERY_ROWS == 0:
            hooks.check_cancel()
        if isinstance(row, dict):
            writer.add(flatten_indicator(ctx, index, row))


def _allowed_outputs(
    outputs: Mapping[str, Path], source_allowed: Callable[[str], bool], skipped: Counter[str]
) -> dict[str, Path]:
    """The outputs under the run's allowed roots, artifact outputs only when their record stream is too."""
    allowed: dict[str, Path] = {}
    for name, path in outputs.items():
        admitted = source_allowed(str(path))
        if admitted and name.startswith("artifacts_"):
            try:
                records = resolve_records_path(read_artifact_output_head(path), path)
                admitted = records is None or source_allowed(str(records))
            except PermissionError:
                admitted = False
            except (JsonStreamError, OSError, ValueError):
                pass
        if admitted:
            allowed[name] = path
        else:
            skipped[OUTSIDE_ROOTS_OUTPUT_SKIP] += 1
    return allowed


def build_search_index(
    output_dir: Path,
    summary: Mapping[str, object],
    *,
    run_id: str = "",
    index_path: Path | None = None,
    mode: str = "full",
    analysis_ids: Iterable[str] | None = None,
    hooks: BuildHooks | None = None,
    domain_of: Callable[[str, str], str] | None = None,
    case_db: Path | None = None,
    load_state: Callable[[Path, str], Mapping[str, object] | None] | None = None,
    source_allowed: Callable[[str], bool] | None = None,
) -> dict[str, object]:
    """Build (``full``) or update (``incremental``) the index; return the build summary.

    ``summary`` is the run summary (its ``outputs`` name the files read). ``source_allowed(path)``
    (API builds under server roots) gates every file read on the summary's word: outputs and documents.
    Re-raises what ``hooks.check_cancel`` raises (the analysis runner's
    ``AnalysisCancelled``); a cancelled full build removes its ``.building`` file.
    """
    hooks = hooks or BuildHooks()
    started = time.monotonic()
    output_dir = Path(output_dir)
    target = Path(index_path) if index_path is not None else output_dir / INDEX_FILE_NAME
    if mode == "incremental":
        meta = (index_meta(target) or {}) if target.is_file() else {}
        if (meta.get("index_version") != INDEX_VERSION or meta.get("flatten_version") != FLATTEN_VERSION
                or _requires_office_text_rebuild(meta, summary)):
            mode = "full"  # WHY: existing document evidence can't be refreshed by analysis-only updates.
        else:
            return _build_incremental(
                output_dir, summary, target, list(analysis_ids or []), hooks, domain_of or default_domain_of, started, load_state,
            )
    if mode != "full":
        raise ValueError(f"unknown search index build mode: {mode}")
    skipped: Counter[str] = Counter()
    outputs = _allowed_outputs(run_outputs(summary), source_allowed or (lambda _path: True), skipped)
    run_dir = output_dir.expanduser().resolve()
    for name, path in outputs.items():
        # WHY: an imported copy of a run still names the original's outputs; indexing them would attribute another evidence run's rows to this one.
        if not path.expanduser().resolve().is_relative_to(run_dir):
            raise ValueError(f"처리 작업 출력 {name}이(가) 처리 작업 폴더 밖에 있어 색인하지 않았습니다: {path}")
    tokenizer = detect_tokenizer()
    building = target.with_name(target.name + BUILDING_SUFFIX)
    target.parent.mkdir(parents=True, exist_ok=True)
    building.unlink(missing_ok=True)
    kinds = sorted(name for name in outputs if name.startswith("artifacts_"))
    analyses = indexable_analyses(output_dir, load_state)
    units = 1 + 1 + 1 + len(kinds) + 1 + len(analyses)  # timeline, docs, files, kinds, indicators, analyses
    hooks.set_total(units)
    timeline_path = outputs.get("timeline")
    unlisted: set[str] = set()
    timeline = load_timeline_times(timeline_path, hooks.check_cancel, skipped, unlisted)
    hooks.advance("타임라인 시각을 읽었습니다")
    ctx = BuildContext(output_dir=output_dir, roots=_evidence_roots(summary), domain_of=domain_of or default_domain_of, timeline=timeline, unlisted_paths=unlisted, skipped=skipped)
    sources: dict[str, object] = {}
    if timeline_path is not None and timeline_path.is_file():
        sources[str(timeline_path)] = source_signature(timeline_path)
    elif timeline_path is not None:
        ctx.rows_not_read("timeline", 1)
    connection = open_writable(building, bulk=True)
    try:
        create_schema(connection, tokenizer, with_indexes=False)
        writer = IndexWriter(connection, ctx)
        connection.execute("BEGIN")
        # documents first (index order = relevance order): bodies from the case DB.
        _collect_doc_meta(ctx, outputs.get("artifacts_generic-documents"), hooks)
        _index_documents(writer, ctx, outputs.get("docs"), outputs.get("files"), summary, case_db if case_db is not None else output_dir / "rapidtriage-case.db", hooks, sources, source_allowed)
        hooks.advance("문서를 색인했습니다")
        _index_files(writer, ctx, outputs.get("files"), hooks, sources)
        hooks.advance("파일 목록을 색인했습니다")
        for name in kinds:
            kind = name.removeprefix("artifacts_")
            _write_kind(writer, ctx, kind, outputs[name], hooks, sources)
            writer.flush()
            hooks.advance(f"{kind} 아티팩트를 색인했습니다")
        _index_indicators(writer, ctx, outputs.get("indicators"), hooks, sources)
        hooks.advance("지표 후보를 색인했습니다")
        indexed: list[dict[str, object]] = []
        for analysis in analyses:
            indexed.append(_index_analysis(writer, ctx, analysis, hooks))
            hooks.advance(f"분석 {analysis['analysis_id']} 결과를 색인했습니다")
        writer.flush()
        hooks.check_cancel()
        create_indexes(connection)
        connection.execute("INSERT INTO search_text(search_text) VALUES ('rebuild')")
        tz = ctx.tz_offset if ctx.tz_offset is not None else _timeline_offset(timeline_path)
        build_id = uuid.uuid4().hex[:16]
        built_at = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        build_summary: dict[str, object] = {
            "doc_count": writer.doc_count,
            "merged_timeline_sources": True,
            "media_missing_hash_counts": media_missing_hash_counts(connection),
            "zone_undetermined_count": zone_undetermined_count(connection),
            "row_count": writer.row_count,
            "by_domain": dict(sorted(writer.by_domain.items())),
            "text_bytes": writer.text_bytes,
            "skipped": dict(ctx.skipped),
            "skipped_fields": skipped_fields_payload(ctx.skipped_fields),
            "truncated_by_domain": truncated_by_domain(connection),
            "shared_values": ctx.shared_values,
            "tokenizer": tokenizer,
        }
        write_meta(
            connection,
            {
                "index_version": INDEX_VERSION,
                "flatten_version": FLATTEN_VERSION,
                "office_text_revision": OFFICE_SEARCH_TEXT_VERSION,
                "build_id": build_id,
                "built_at": built_at,
                "run_id": run_id,
                "output_dir": str(output_dir),
                "source_summary_sha256": summary_sha256(summary),
                "sources": sources,
                "tz": format_offset(tz) if tz is not None else "",
                **_zone_meta(ctx.zone_fields, _timeline_zone(timeline_path), tz),
                "tz_source": "registry" if ctx.tz_offset is not None else ("timeline" if tz is not None else ""),
                "tokenizer": tokenizer,
                "analyses_indexed": indexed,
                "summary": build_summary,
            },
        )
        connection.commit()
        connection.execute("ANALYZE")
        connection.execute("PRAGMA journal_mode = DELETE")
        connection.commit()
    except BaseException:
        connection.close()
        building.unlink(missing_ok=True)
        raise
    connection.close()
    build_summary.update({"elapsed_s": round(time.monotonic() - started, 3), "build_id": build_id, "mode": "full"})
    try:
        replace_index(building, target)
    except OSError as exc:
        # The old index stays (readers keep working); the new one is dropped, never left half-swapped.
        building.unlink(missing_ok=True)
        reason = f"새 색인으로 바꾸지 못했습니다(읽는 중인 검색이 {SWAP_WAIT_SECONDS:g}초 넘게 색인을 붙잡고 있음: {exc.__class__.__name__}). 이전 색인을 그대로 씁니다"
        build_summary.update({"status": SWAP_FAILED_STATUS, "swap_error": reason})
        raise IndexSwapFailed(reason, build_summary) from exc
    build_summary.update({"db_bytes": target.stat().st_size, "status": "ready"})
    return build_summary


SWAP_FAILED_STATUS = "build-failed-swap"


class IndexSwapFailed(RuntimeError):
    """The new index could not replace the old one (readers held it past ``SWAP_WAIT_SECONDS``)."""

    def __init__(self, reason: str, summary: dict[str, object]) -> None:
        super().__init__(reason)
        self.reason = reason
        self.summary = summary


def replace_index(building: Path, target: Path, *, wait_seconds: float | None = None) -> None:
    """``os.replace`` with retries and backoff (Windows refuses while a reader holds the old file).

    Waits up to ``wait_seconds`` (default ``SWAP_WAIT_SECONDS`` = query budget + grace + 5 s:
    a reader opens the index per query and lets go within that); the last error is raised.
    """
    limit = SWAP_WAIT_SECONDS if wait_seconds is None else wait_seconds
    deadline = time.monotonic() + limit
    delay = 0.05
    while True:
        try:
            os.replace(building, target)
            return
        except PermissionError:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            time.sleep(min(delay, remaining))
            delay = min(delay * 2, 1.0)


def _terminal_checkpoint_unread(output_dir: Path, analysis_id: str) -> bool:
    """A terminal checkpoint is on disk, but reading the analysis still yields only progress."""
    # WHY: a Windows sharing lock can hide analysis.terminal.json for a moment. The progress checkpoint
    # then served as an interrupted failure holds fewer evidence rows than the finished analysis.
    directory = Path(output_dir) / "analyses" / analysis_id
    if not (directory / TERMINAL_STATE_FILE_NAME).is_file():
        return False
    state = read_analysis_state(directory / STATE_FILE_NAME)
    return not isinstance(state, Mapping) or state.get("status") not in TERMINAL_STATUSES


def _index_analysis(writer: IndexWriter, ctx: BuildContext, analysis: Mapping[str, object], hooks: BuildHooks) -> dict[str, object]:
    """Write one analysis's rows; its ``analyses_indexed`` entry, with the cuts of its own rows when it has any."""
    totals, total_fields = ctx.skipped, ctx.skipped_fields
    ctx.skipped, ctx.skipped_fields = Counter(), {}
    entry: dict[str, object] = {**analysis, "doc_count": _write_analysis(writer, ctx, analysis, hooks)}
    if ctx.skipped:
        entry.update(skipped=dict(ctx.skipped), skipped_fields=skipped_fields_payload(ctx.skipped_fields))
    totals.update(ctx.skipped)
    for reason, counter in ctx.skipped_fields.items():
        total_fields.setdefault(reason, Counter()).update(counter)
    ctx.skipped, ctx.skipped_fields = totals, total_fields
    return entry


def _delete_analysis_rows(connection: sqlite3.Connection, analysis_id: str) -> None:
    """Remove one analysis's rows from the documents, the full-text index, the fields and the hashes."""
    removed = connection.execute(
        "SELECT doc_id, text FROM search_doc WHERE analysis_id = ? AND text IS NOT NULL", (analysis_id,)
    ).fetchall()
    connection.executemany(
        "INSERT INTO search_text(search_text, rowid, text) VALUES ('delete', ?, ?)", [(item[0], item[1]) for item in removed]
    )
    connection.execute("DELETE FROM search_field WHERE doc_id IN (SELECT doc_id FROM search_doc WHERE analysis_id = ?)", (analysis_id,))
    connection.execute("DELETE FROM search_hash WHERE doc_id IN (SELECT doc_id FROM search_doc WHERE analysis_id = ?)", (analysis_id,))
    connection.execute("DELETE FROM search_doc WHERE analysis_id = ?", (analysis_id,))


def _build_incremental(
    output_dir: Path,
    summary: Mapping[str, object],
    target: Path,
    analysis_ids: list[str],
    hooks: BuildHooks,
    domain_of: Callable[[str, str], str],
    started: float,
    load_state: Callable[[Path, str], Mapping[str, object] | None] | None,
) -> dict[str, object]:
    """Replace the rows of ``analysis_ids`` (every indexable analysis when empty) in place.

    An analysis counts as in the full build and :func:`stale_reasons`: its state as ``load_state``
    serves it. It keeps its earlier rows, listed as unrefreshed, while it is still active or while
    its terminal checkpoint exists but cannot be read.
    """
    # WHY: a restart serves an orphaned running analysis as failed with its flushed evidence rows, which
    # review, scan search and the full build already use; reading only the raw checkpoint here left the
    # index stale until a full rebuild.
    requested = [analysis_id for analysis_id in analysis_ids if ANALYSIS_ID_RE.fullmatch(analysis_id)]
    served = {
        item["analysis_id"]: item
        for item in indexable_analyses(output_dir, load_state, analysis_ids=requested if analysis_ids else None)
    }
    if not analysis_ids:
        requested = list(served)
    available = {
        analysis_id: item for analysis_id, item in served.items() if not _terminal_checkpoint_unread(output_dir, analysis_id)
    }
    wanted = [analysis_id for analysis_id in requested if analysis_id in available]
    unrefreshed = [analysis_id for analysis_id in requested if analysis_id not in available]
    hooks.set_total(len(requested))
    for analysis_id in unrefreshed:
        hooks.check_cancel()
        hooks.advance(f"분석 {analysis_id}의 종료 상태를 확인할 수 없어 이전 색인을 유지했습니다")
    connection = open_writable(target, bulk=False)
    try:
        meta = read_meta(connection)
        ctx = BuildContext(output_dir=output_dir, roots=_evidence_roots(summary), domain_of=domain_of, timeline={})
        row = connection.execute("SELECT COALESCE(MAX(doc_id), 0) FROM search_doc").fetchone()
        writer = IndexWriter(connection, ctx, next_id=int(row[0]) + 1, fts_inline=True)
        try:
            indexed = json.loads(meta.get("analyses_indexed") or "[]")
        except ValueError:
            indexed = []
        indexed = [item for item in indexed if isinstance(item, dict)]
        replaced = [item for item in indexed if item.get("analysis_id") in wanted]
        indexed = [item for item in indexed if item.get("analysis_id") not in wanted]
        connection.execute("BEGIN IMMEDIATE")
        for analysis_id in wanted:
            hooks.check_cancel()
            _delete_analysis_rows(connection, analysis_id)
            analysis = available[analysis_id]
            indexed.append(_index_analysis(writer, ctx, analysis, hooks))
            writer.flush()
            hooks.advance(f"분석 {analysis_id} 결과를 색인했습니다")
        counts = Counter({str(domain): int(count) for domain, count in connection.execute("SELECT domain, COUNT(*) FROM search_doc WHERE doc_id = group_id GROUP BY domain")})
        try:
            previous = json.loads(meta.get("summary") or "{}")
        except ValueError:
            previous = {}
        previous = previous if isinstance(previous, dict) else {}
        skipped = Counter({str(key): int(value) for key, value in (previous.get("skipped") or {}).items() if isinstance(value, int)})
        skipped.update(ctx.skipped)
        skipped_fields = merge_skipped_fields(previous.get("skipped_fields"), ctx.skipped_fields)
        for item in replaced:
            skipped -= Counter(item.get("skipped") or {})
            skipped_fields = drop_skipped_fields(skipped_fields, item.get("skipped_fields") or {})
        build_summary = {
            **previous,
            "doc_count": sum(counts.values()),
            "by_domain": dict(sorted(counts.items())),
            "skipped": dict(skipped),
            "skipped_fields": skipped_fields,
            "truncated_by_domain": truncated_by_domain(connection),
            "zone_undetermined_count": zone_undetermined_count(connection),
            "tokenizer": meta.get("tokenizer") or "",
        }
        build_summary["row_count"] = int(connection.execute("SELECT COUNT(*) FROM search_doc").fetchone()[0])
        generation = uuid.uuid4().hex[:16]
        write_meta(
            connection,
            {
                "analyses_indexed": indexed,
                "summary": build_summary,
                "updated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                "generation": generation,
            },
        )
        connection.commit()
    except BaseException:
        connection.rollback()
        connection.close()
        raise
    connection.close()
    build_summary.update(
        {
            "db_bytes": target.stat().st_size,
            "elapsed_s": round(time.monotonic() - started, 3),
            "build_id": meta.get("build_id") or "",
            "generation": generation,
            "mode": "incremental",
            "analysis_ids": wanted,
            "unrefreshed_analysis_ids": unrefreshed,
        }
    )
    return build_summary
