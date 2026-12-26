"""Run pipeline ``persist`` step: build the run-local case DB search index.

The persist step imports the run's outputs into ``<output_dir>/rapidtriage-case.db``
(SQLite FTS5) with ``CaseDatabase.import_run_output`` so unified search can use
the index instead of rescanning every output (see core/search_fts.py). Inputs
are streamed (artifact JSONL rows, timeline events, candidate arrays) and the
documents' text comes from the docs stage's spool, so the step neither holds
outputs in memory nor extracts documents a second time.
"""

from __future__ import annotations

import datetime as dt
import gc
import itertools
import json
import re
import sqlite3
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import AbstractContextManager, nullcontext
from pathlib import Path
from typing import TYPE_CHECKING

from ..case_db.base import CaseDatabaseError, now_iso
from ..case_db.database import CaseDatabase, iter_output_member
from ..case_db.decision_proofs import read_before_import
from ..case_db.import_evidence import EvidenceFiles, ImportEvidence, RunEvidence
from ..case_db.output_contents import output_contents
from ..case_db.parallel_fts import parallel_index_workers
from ..case_db.row_links import carry_decisions
from ..case_db.run_attribution import (
    RUN_CASE_DB_NAME,
    RUN_IMPORTED_ACTION,
    RUN_OUTPUTS_MOVED_ACTION,
    attributed_evidence_source_id,
    outputs_moved,
    recorded_output_contents,
    run_import_attribution,
)
from ..case_db.run_search_rows import (
    index_run_rows,
    run_rows_digest,
    upgrade_run_import,
)
from ..case_db.superseded import record_superseded_rows
from ..docs import extract_document_text
from ..docs.archive_members import ContainerDocuments
from ..evidence_text import json_text
from ..provider_progress import CountMessage
from ..run_summary_file import RUN_SUMMARY_NAME, read_run_summary_bytes

if TYPE_CHECKING:
    from ..review_carryover.resume_bookmarks import SavedBookmarks

CASE_DB_FILE_NAME = RUN_CASE_DB_NAME
DOCS_TEXT_SPOOL_NAME = "rapidtriage-docs-text.tmp.jsonl"
SEARCH_BACKEND_FTS = "fts"
SEARCH_BACKEND_SCAN = "scan"
_SQLITE_SIDECAR_SUFFIXES = ("", "-wal", "-shm", "-journal")
# Import phases of ``CaseDatabase.import_run_output`` as shown on the persist task.
IMPORT_PHASE_LABELS = {
    "files": "파일 목록",
    "docs": "문서 본문",
    "artifacts": "아티팩트",
    "indicators": "지표",
    "timeline": "타임라인 이벤트",
}


def case_db_import_reporter(
    on_progress: Callable[[int, str], None], expected_rows: Mapping[str, int]
) -> Callable[[str, int], None]:
    """``(phase, rows)`` import callbacks -> ``(rows imported so far in all phases, Korean message)``."""
    done: dict[str, int] = {}

    def report(phase: str, rows: int) -> None:
        done[phase] = rows
        label = IMPORT_PHASE_LABELS.get(phase, phase)
        message = CountMessage(f"케이스 DB 적재 중 · {label}", rows, expected_rows.get(phase), unit="건")
        on_progress(sum(done.values()), message)

    return report


class DocumentTextSpool:
    """Append-only JSONL spool of ``(path, text, extraction_error)`` rows.

    The docs stage writes one line per candidate (via ``run_docs_search``'s
    ``text_sink``); the persist step streams it back in the same order.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self._handle = None
        self.count = 0

    def __enter__(self) -> DocumentTextSpool:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._handle = self.path.open("w", encoding="utf-8", errors="backslashreplace", newline="\n")
        return self

    def __exit__(self, *_exc: object) -> None:
        if self._handle is not None:
            self._handle.close()
            self._handle = None

    def write(self, path: str, text: str, extraction_error: str) -> None:
        if self._handle is None:
            return
        self._handle.write(json.dumps([path, text, extraction_error], ensure_ascii=False))
        self._handle.write("\n")
        self.count += 1


def iter_document_text_spool(path: Path) -> Iterator[tuple[str, str, str | None]]:
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            doc_path, text, error = json.loads(line)
            yield str(doc_path), str(text), (str(error) if error else None)


def _previous_document_texts(connection: sqlite3.Connection, case_id: str, source_id: int) -> sqlite3.Cursor:
    return connection.execute(
        """
        SELECT f.path, d.field_name, d.body, COALESCE(e.error, '') AS error
        FROM indexed_document AS d
        LEFT JOIN file_record AS f ON f.id = d.file_record_id AND f.evidence_source_id = d.evidence_source_id
        LEFT JOIN (
            SELECT target_id, MAX(error) AS error FROM audit_event
            WHERE case_id = ? AND action = 'document-text-extraction' AND target_type = 'indexed_document'
            GROUP BY target_id
        ) AS e ON e.target_id = CAST(d.id AS TEXT)
        WHERE d.evidence_source_id = ? AND d.source_type = 'document' ORDER BY d.id
        """, (case_id, source_id),
    )


def _resume_document_texts(
    outputs: Mapping[str, object], stored: Iterator[sqlite3.Row] | None,
) -> Iterator[tuple[str, str, str]]:
    """Recover the prior indexed text of a reused document or extract its current candidate."""
    archives = ContainerDocuments()
    for row in iter_output_member(outputs, "docs", "candidates"):
        if not isinstance(row, Mapping):
            continue
        source = str(row.get("path") or "")
        kind = str(row.get("kind") or "")
        previous = next(stored, None) if stored is not None else None
        if previous is not None and previous["path"] == source and previous["field_name"] == kind:
            yield source, previous["body"], previous["error"]
            continue
        try:
            result = extract_document_text(Path(source), kind, archives=archives)
        except Exception as exc:
            yield source, "", f"{type(exc).__name__}: {exc}"
        else:
            yield source, result.text, result.not_indexed


def remove_case_db_files(db_path: Path) -> None:
    for suffix in _SQLITE_SIDECAR_SUFFIXES:
        candidate = db_path.with_name(db_path.name + suffix)
        try:
            candidate.unlink()
        except FileNotFoundError:
            continue


def run_case_id(output_dir: Path) -> str:
    """Deterministic case id for a run-local case DB (from the output dir name).

    One ``run-`` prefix only: ``run-subset7`` stays ``run-subset7`` (it was
    ``run-run-subset7``). :func:`legacy_run_case_ids` lists the older form so
    readers can still find a DB built before the change.
    """
    slug = re.sub(r"[^a-z0-9]+", "-", output_dir.name.lower()).strip("-")
    if not slug or slug == "run":
        return "run"
    return slug if slug.startswith("run-") else f"run-{slug}"


def legacy_run_case_ids(output_dir: Path) -> list[str]:
    slug = re.sub(r"[^a-z0-9]+", "-", output_dir.name.lower()).strip("-")
    legacy = f"run-{slug}" if slug else "run"
    return [legacy] if legacy != run_case_id(output_dir) else []


def _same_indexed_rows(connection: sqlite3.Connection, previous: int, current: int) -> bool:
    """Compare the ordered import and its links, independent of citation allocation and import time."""
    tables = ("evidence_source", "file_record", "artifact", "indexed_document", "event")
    foreign_tables = {"parent_id": "file_record", "file_record_id": "file_record", "artifact_id": "artifact"}
    generated = {"citation_id", "evidence_source_id", "added_at", "indexed_at"}
    offsets = [{}, {}]
    for table in tables:
        scope = "id" if table == "evidence_source" else "evidence_source_id"
        for values, source_id in zip(offsets, (previous, current)):
            values["source"] = source_id
            values[table] = connection.execute(
                f"SELECT MIN(id) FROM {table} WHERE {scope} = ?", (source_id,)
            ).fetchone()[0]
        fields = []
        for column in connection.execute(f"PRAGMA table_info({table})"):
            name = column["name"]
            if name in generated or (table == "artifact" and name == "created_at"):
                continue
            relative_to = table if name == "id" else foreign_tables.get(name)
            quoted = '"' + name.replace('"', '""') + '"'
            fields.append(f"{quoted} - :{relative_to}" if relative_to else quoted)
        rows = f"SELECT {', '.join(fields)} FROM {table} WHERE {scope} = :source ORDER BY id"
        old, new = (connection.execute(rows, values) for values in offsets)
        if any(a != b for a, b in itertools.zip_longest(old, new)):
            return False
    return True


def _last_completed_source(
    connection: sqlite3.Connection, summary: Mapping[str, object], case_id: str,
) -> int | None:
    latest = connection.execute("SELECT MAX(id) FROM evidence_source WHERE case_id = ?", (case_id,)).fetchone()[0]
    if latest is None or attributed_evidence_source_id(connection, summary, case_id=case_id) != latest:
        return None
    receipt = connection.execute(
        "SELECT params_json FROM audit_event WHERE case_id = ? AND action = ? ORDER BY id DESC LIMIT 1",
        (case_id, RUN_IMPORTED_ACTION),
    ).fetchone()
    if receipt is None:
        return None
    try:
        params = json.loads(receipt[0])
    except (ValueError, TypeError):
        return None
    if not isinstance(params, Mapping) or params.get("evidence_source_id", latest) != latest:
        return None
    return latest


def run_before_resume(output_dir: Path) -> dict[str, object]:
    """What the summary the resumed run has not replaced yet names: the run's case, and the folder it was made in when that was moved."""
    try:
        summary = json.loads(read_run_summary_bytes(output_dir / RUN_SUMMARY_NAME))
    except (OSError, ValueError):
        return {}
    if not isinstance(summary, dict):
        return {}
    known: dict[str, object] = {}
    persisted = summary.get("case_db")
    if isinstance(persisted, dict) and persisted.get("case_id"):
        known["case_db"] = {"case_id": persisted["case_id"]}
    for made_in in (summary.get("recorded_output_dir"), summary.get("output_dir")):
        if isinstance(made_in, str) and made_in and made_in != str(output_dir):
            return {**known, "recorded_output_dir": made_in}
    return known


def _relink_bookmarks(
    connection: sqlite3.Connection, output_dir: Path, outputs: Mapping[str, object], case_id: str,
    earlier: int, current: int, history: ImportEvidence, saved: SavedBookmarks, add_audit_event: Callable[..., str],
) -> dict[str, object]:
    from ..review_carryover.resume_bookmarks import carry_bookmarks

    return carry_bookmarks(
        connection, output_dir, outputs, case_id, previous=earlier, current=current, history=history, saved=saved, add_audit_event=add_audit_event,
    )


def build_run_case_db(
    output_dir: Path,
    outputs: Mapping[str, object],
    *,
    root: str,
    run_id: str = "",
    evidence: RunEvidence | None = None,
    evidence_before: tuple[RunEvidence, ...] = (),
    evidence_files: EvidenceFiles | None = None,
    while_reading: AbstractContextManager[object] | None = None,
    docs_reused: bool = False,
    source: Mapping[str, object] | None = None,
    docs_text_spool: Path | None = None,
    on_progress: Callable[[int, str], None] | None = None,
    expected_rows: Mapping[str, int] | None = None,
    saved_bookmarks: SavedBookmarks | None = None,
) -> dict[str, object]:
    """(Re)build ``<output_dir>/rapidtriage-case.db`` from the run outputs.

    ``on_progress(rows, message)`` follows the import (rows across all tables);
    ``expected_rows`` names the rows of each phase (``IMPORT_PHASE_LABELS``) where known.
    ``evidence`` is what this run read, ``evidence_before`` what the folder said of earlier runs before this one wrote there.
    ``evidence_files`` are the files read for the decisions so far; the others are read ``while_reading``, before the import begins.
    ``saved_bookmarks``: what the bookmarks were on before this run replaced its outputs.

    Returns a persist record: ``status`` (``completed``/``failed``), timing,
    row counts and, on failure, the error text. Never raises for import
    errors: a failed index leaves the run usable with the scan backend.
    """
    # WHY: run_case reads the import receipts through this module, so a module-level import is an ImportError.
    from ..case_db.run_case import run_case_in
    from ..review_carryover.resume_bookmarks import SavedBookmarks

    db_path = output_dir / CASE_DB_FILE_NAME
    started_at = time.time()
    record: dict[str, object] = {
        "path": str(db_path),
        "started_at": _iso(started_at),
        "case_id": run_case_id(output_dir),
        "document_text_source": "docs-stage-spool" if docs_text_spool and docs_text_spool.is_file() else "re-extract",
    }
    saved_bookmarks = saved_bookmarks or SavedBookmarks()
    if saved_bookmarks.unchecked:
        record["bookmarks_unchecked"] = list(saved_bookmarks.unchecked)
    summary = {
        "root": root,
        "output_dir": str(output_dir),
        "source": dict(source or {}),
        "outputs": {key: str(value) for key, value in outputs.items()},
    }
    document_texts = None
    document_text_bytes = docs_text_spool.stat().st_size if docs_text_spool and docs_text_spool.is_file() else 0
    # The import allocates millions of short-lived rows; in a run process
    # holding large live object graphs every cyclic-GC pass walks all of them
    # (refcounting still frees the rows), so the collector is paused for the
    # import and restored afterwards.
    gc_was_enabled = gc.isenabled()
    gc.disable()
    created = failed = False
    try:
        try:
            db_path.touch(exist_ok=False)
            created = True
        except FileExistsError:
            pass
        database = CaseDatabase(db_path, bulk_load=created)
        evidence_files = evidence_files or EvidenceFiles()
        if not created:
            with while_reading or nullcontext():
                read_before_import(output_dir, evidence, evidence_files)
        with database.atomic_run_import() as (importer, connection):
            before = {**summary, **run_before_resume(output_dir)}
            case_id = run_case_in(connection, before, run_id, new_case=run_case_id(output_dir)).case_id
            record["case_id"] = case_id
            history = ImportEvidence(connection, case_id, evidence, evidence_before, evidence_files)
            # WHY: evidence: the verdicts are on the rows of the last import; a run in between that wrote no import says nothing about them.
            previous = latest if history.same(latest := _last_completed_source(connection, before, case_id)) else None
            earlier = attributed_evidence_source_id(connection, before, case_id=case_id)
            if earlier is not None:
                history.keep_proofs(earlier)
            if previous is not None:
                try:
                    record["search_index_upgraded"] = upgrade_run_import(connection, previous, outputs)
                except CaseDatabaseError:
                    # WHY: outputs made anew hold other evidence rows, so the earlier import cannot be completed from them.
                    pass
            connection.execute("SAVEPOINT run_import")
            if docs_text_spool is not None:
                if docs_text_spool.is_file():
                    document_texts = iter_document_text_spool(docs_text_spool)
                else:
                    stored = _previous_document_texts(connection, case_id, previous) if docs_reused and previous is not None else None
                    if stored is not None:
                        record["document_text_source"] = "previous-index-with-extraction-fallback"
                    document_texts = _resume_document_texts(outputs, stored)
            result = importer.import_run_output(
                summary,
                case_id=case_id,
                new_case_name=f"RapidTriage run {output_dir.name}",
                document_texts=document_texts,
                hash_files=False,
                evidence=evidence,
                evidence_before=evidence_before,
                evidence_files=evidence_files,
                document_index_workers=parallel_index_workers(document_text_bytes),
                on_progress=case_db_import_reporter(on_progress, expected_rows or {}) if on_progress is not None else None,
            )
            current = connection.execute("SELECT MAX(id) FROM evidence_source WHERE case_id = ?", (case_id,)).fetchone()[0]
            if previous is not None and _same_indexed_rows(connection, previous, current):
                # WHY: Keep the original row identity of every verdict when the imported evidence is identical.
                same_rows = run_rows_digest(connection, previous) == run_rows_digest(connection, current)
                connection.execute("ROLLBACK TO run_import")
                if not same_rows:
                    index_run_rows(connection, previous, outputs)
                record["reused"] = True
                contents = output_contents(outputs)
                # WHY: provenance: the files were written anew with the same rows; the receipt has to name them for the next verdict.
                if outputs_moved(connection, previous, outputs) or recorded_output_contents(connection).get(previous) != contents:
                    importer.add_audit_event(
                        case_id=case_id, action=RUN_OUTPUTS_MOVED_ACTION, target_type="evidence_source", target_id=str(previous),
                        params_json=json_text(run_import_attribution(previous, outputs, contents), sort_keys=True),
                    )
            if not record.get("reused") and (same := record_superseded_rows(connection, case_id, current)):
                record["same_rows_of_earlier_imports"] = same
            if earlier is not None:
                kept = previous if record.get("reused") else current
                if marks := carry_decisions(connection, case_id, previous if record.get("reused") else earlier, kept, history=history, linked_at=now_iso()):
                    record["review_marks"] = marks
                    importer.add_audit_event(
                        case_id=case_id, action="review.rows-linked", target_type="evidence_source", target_id=str(kept),
                        params_json=json_text({"previous_evidence_source_id": earlier, "same_evidence": history.same(earlier, kept), **marks}, sort_keys=True),
                        result="partial" if marks["not_linked"] or marks.get("unproven") else "ok",
                    )
                # WHY: the case JSON is written before the import commits. After a stop in between, the next resume
                # finds the bookmarks on the right rows by their digests; the other order would lose the old rows' positions.
                record.update(
                    _relink_bookmarks(
                        connection, output_dir, outputs, case_id, earlier, kept, history,
                        saved_bookmarks, importer.add_audit_event,
                    )
                )
            connection.execute("RELEASE run_import")
    except Exception as exc:  # persist failure must not fail the run
        failed = True
        record.update(
            {
                "status": "failed",
                "search_backend": SEARCH_BACKEND_SCAN,
                "error": f"{type(exc).__name__}: {exc}",
                "previous_database_kept": not created,
            }
        )
    else:
        counts = result.get("summary") if isinstance(result.get("summary"), Mapping) else {}
        record.update(
            {
                "status": "completed",
                "search_backend": SEARCH_BACKEND_FTS,
                "counts": dict(counts),
                "size_bytes": db_path.stat().st_size if db_path.is_file() else 0,
                **{key: result[key] for key in ("unread_outputs", "search_index_error") if key in result},
            }
        )
    finally:
        if gc_was_enabled:
            gc.enable()
        if document_texts is not None:
            document_texts.close()  # releases the spool handle (Windows unlink)
        if docs_text_spool is not None:
            try:
                docs_text_spool.unlink(missing_ok=True)
            except OSError:
                pass
    if failed and created:
        # WHY: a cursor held by the traceback keeps the SQLite file open, and Windows then refuses to delete it.
        gc.collect()
        try:
            remove_case_db_files(db_path)
        except OSError as exc:
            record["error"] = f"{record['error']}; the unfinished database could not be deleted: {exc}"
    completed_at = time.time()
    record["completed_at"] = _iso(completed_at)
    record["elapsed_seconds"] = round(completed_at - started_at, 3)
    return record


def skipped_case_db_record(reason: str) -> dict[str, object]:
    return {"status": "skipped", "search_backend": SEARCH_BACKEND_SCAN, "reason": reason}


def _iso(epoch: float) -> str:
    return dt.datetime.fromtimestamp(epoch, dt.timezone.utc).isoformat()
