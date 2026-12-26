"""Run, VSC-compare and worker-JSONL imports of the case database."""

from __future__ import annotations

import contextlib
import itertools
import os
import sqlite3
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import nullcontext
from pathlib import Path
from typing import TYPE_CHECKING

from ...artifact_store import read_jsonl_artifacts, validate_artifact_record
from ...docs import OFFICE_SEARCH_TEXT_KINDS, OFFICE_SEARCH_TEXT_VERSION
from ...docs.archive_members import split_member_path
from ...evidence_text import json_text
from ...local_paths import names_remote_or_device
from ...moved_run import evidence_locator
from ...recovery import (
    is_deleted_candidate_kind,
    is_recovered_candidate_kind,
    recovery_record_from_payload,
)
from ...run_summary_file import recorded_outputs
from ...search import load_run_summary
from ...textnorm import normalize_nfc
from ..audit_events import insert_audit_event
from ..base import (
    CaseDatabaseError,
    now_iso,
)
from ..bulk_import import (
    artifact_output_bytes,
    bulk_import_run_artifacts,
    bulk_import_run_events,
    iter_artifact_views,
)
from ..carry_messages import carry_over_messages
from ..citations import CitationAllocator, next_citation_id_for_connection
from ..fts import (
    batched_fts_rows,
    sync_fts_row_nfc,
)
from ..given_case_id import stored_case_id
from ..helpers import (
    artifact_details,
    artifact_summary,
    artifact_title,
    hash_existing_file,
    indexed_artifact_data,
    indicator_artifact_row,
    ioc_scanner_artifact_row,
    normalize_path_for_db,
    optional_float,
    optional_int,
    path_size,
    read_json_path,
    read_output,
    vsc_artifact_row,
    worker_artifact_row,
    worker_record_index_text,
)
from ..import_evidence import (
    DECISION_HASH_BYTES,
    EvidenceFiles,
    ImportEvidence,
    RunEvidence,
    evidence_before_run,
    finished_run_evidence,
    keep_copy_times,
    keep_file_proofs,
    row_copy_time,
)
from ..output_contents import built_from_present_outputs, output_contents
from ..parallel_fts import ParallelTextIndex, parallel_index_workers
from ..row_links import carry_decisions, check_earlier_links, link_marked_rows
from ..run_attribution import (
    RUN_CASE_DB_NAME,
    RUN_IMPORTED_ACTION,
    RUN_OUTPUTS_MOVED_ACTION,
    earlier_imports,
    import_receipt,
    recorded_output_contents,
    run_import_attribution,
    run_is_imported,
    stopped_run_imports,
)
from ..run_search_rows import (
    all_or_nothing,
    confirm_imported_rows,
    index_run_rows,
)
from ..schema import (
    apply_schema,
    artifact_fts_is_external,
    assert_supported_existing_schema_version,
    document_index_tables,
    insert_document_trigram_row,
)
from ..superseded import record_superseded_rows
from .evidence_reads import EvidenceReader
from .run_rows import (
    file_record_mime_type,
    file_record_times,
    iter_output_member,
    recorded_candidate_hashes,
    sync_artifact_fts_nfc,
)

if TYPE_CHECKING:
    from ...review_carryover.resume_bookmarks import SavedBookmarks

# Rows between two ``import_run_output`` progress callbacks of one phase.
IMPORT_PROGRESS_INTERVAL = 1000

ImportProgress = Callable[[str, int], None]
"""``(phase, rows imported in that phase)``; phase is files/docs/artifacts/indicators/timeline."""


# Distinct unresolved paths remembered by ``_file_id_for`` per import.
RESOLVED_PATH_CACHE_LIMIT = 200_000


SourceFacts = tuple[int | None, dict[str, str]]
"""Size and digests of an import's evidence source file."""


def _source_facts(
    summary: Mapping[str, object],
    *,
    hash_source: bool = True,
    source_allowed: Callable[[str], bool] | None = None,
) -> SourceFacts:
    source = summary.get("source")
    path = str((source if isinstance(source, Mapping) else {}).get("source_path") or summary.get("root") or "")
    if not path or (source_allowed is not None and not source_allowed(path)):
        return None, {}
    return path_size(path), hash_existing_file(path) if hash_source else {}


def _insert_artifact(
    connection: sqlite3.Connection,
    citation_id: str,
    case_id: str,
    evidence_source_id: int,
    artifact: Mapping[str, object],
    *,
    artifact_type: str,
    parser_name: str,
    parser_version: str,
    confidence: float | None = None,
    search_rows: list[tuple[object, ...]] | None = None,
) -> tuple[int, str]:
    """Store one whole artifact row with its search index row; returns ``(artifact id, title)``.

    ``search_rows`` (:func:`batched_fts_rows`) takes the index row instead."""
    title = artifact_title(artifact)
    summary = artifact_summary(artifact)
    data_json = json_text(artifact, sort_keys=True)
    cursor = connection.execute(
        """
        INSERT INTO artifact (
            citation_id, case_id, evidence_source_id, artifact_type, parser_name,
            parser_version, title, summary, data_json, confidence, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            citation_id,
            case_id,
            evidence_source_id,
            artifact_type,
            parser_name,
            parser_version,
            title,
            summary,
            data_json,
            confidence,
            now_iso(),
        ),
    )
    artifact_id = int(cursor.lastrowid)
    if search_rows is not None:
        search_rows.append((artifact_id, normalize_nfc(title), normalize_nfc(summary), normalize_nfc(data_json)))
    else:
        sync_artifact_fts_nfc(connection, artifact_id, title, summary, data_json)
    return artifact_id, title


class RunImports:
    """The import methods of ``CaseDatabase``, which provides ``connect``, ``create_case`` and ``add_audit_event``."""

    def _report_import(self, phase: str, count: int, *, force: bool = False) -> None:
        if self._import_progress is not None and (force or count % IMPORT_PROGRESS_INTERVAL == 0):
            self._import_progress(phase, count)

    @contextlib.contextmanager
    def _one_transaction(self) -> Iterator[RunImports]:
        """The importer of one import: all of its rows with their audit record, or none after a failure."""
        if self._import_connection is not None:
            yield self
            return
        with self.atomic_run_import() as (importer, _connection):
            yield importer

    def _stored_case_id(self, given: str, name: str | None) -> str:
        with self.connect(preserve_journal_mode=True) as connection:
            apply_schema(connection, compressed_artifacts=self.bulk_load)
            return stored_case_id(connection, given, name)

    def import_run_output(
        self,
        run_summary: Mapping[str, object] | Path,
        *,
        case_id: str,
        case_name: str | None = None,
        new_case_name: str | None = None,
        document_texts: Iterable[tuple[str, str, str | None]] | None = None,
        hash_files: bool = True,
        on_progress: ImportProgress | None = None,
        source_allowed: Callable[[str], bool] | None = None,
        api_run_id: str | None = None,
        actor: str = "local-user",
        evidence: RunEvidence | None = None,
        evidence_before: tuple[RunEvidence, ...] = (),
        evidence_files: EvidenceFiles | None = None,
        document_index_workers: int = 1,
        only_once: bool = False,
    ) -> dict[str, object]:
        """Import a run's outputs (files, docs, artifacts, indicators, timeline) in one transaction.

        A ``case_id`` that is stored like the one of another case is refused (:func:`stored_case_id`).
        ``new_case_name`` names a case this import makes when no ``case_name`` was given.

        ``on_progress(phase, rows)`` is called as each phase starts and every
        ``IMPORT_PROGRESS_INTERVAL`` rows (the run's persist step takes minutes).

        Large outputs are streamed (artifact JSONL, timeline events), so
        memory stays bounded. ``document_texts`` optionally supplies the
        ``(path, text, extraction_error)`` already extracted by the run's docs
        stage, in docs-candidate order, instead of extracting every document
        again. ``hash_files=False`` skips re-hashing the evidence source and
        every file candidate (hashes the run already recorded are kept); the
        run pipeline's persist step uses it so a 100+ GB image is not read
        again just to build the search index. What has to be read from the
        evidence is read before the write lock on the case is taken
        (``evidence_reads``). ``actor`` is recorded on the
        ``run.imported`` audit event (the web server passes its actor).

        ``source_allowed(path)`` (API imports under server roots) gates every
        evidence path the summary names: a refused path is never opened, so it is
        neither hashed (recorded hashes only) nor text-extracted.

        ``document_index_workers`` above 1 tokenizes the documents of a DB that
        holds none yet on that many connections (see ``parallel_fts``).

        ``evidence`` is what the run read; it is recorded, so that a later import can tell whether it read the same.
        ``evidence_before`` is what the folder said of earlier runs before this one wrote there; ``only_once`` reads it.
        ``evidence_files`` are the files the caller read before it took the write lock.

        ``only_once`` adds nothing when the case already holds this run (another request
        may have finished the import meanwhile); the result is then ``{"already_imported": True}``.
        """
        summary = load_run_summary(run_summary)
        outputs = summary.get("outputs")
        if not isinstance(outputs, Mapping):
            raise CaseDatabaseError("run summary does not include outputs")
        if self._import_connection is None and self.path.is_file():
            # WHY: provenance: a SQLite file of the evidence given by mistake must not get the tables of a case.
            assert_supported_existing_schema_version(self.path)
            stored_id = self._stored_case_id(case_id, case_name)
            if only_once and self._confirm_earlier_import(stored_id, summary, api_run_id, actor):
                return {"case_id": stored_id, "already_imported": True}
        folder = Path(str(summary.get("output_dir") or "")).expanduser()
        before = evidence_before_run(folder) if only_once and summary.get("output_dir") else evidence_before
        evidence = evidence or (finished_run_evidence(before) if only_once else None)
        # WHY: import order: the bookmark check reads the import receipts through this package, so a module-level import is an ImportError.
        from ...review_carryover.resume_bookmarks import bookmarks_before_run
        from ..decision_proofs import keep_decision_proofs, read_before_import

        own = only_once and bool(summary.get("output_dir")) and self.path.resolve() == folder.resolve() / RUN_CASE_DB_NAME
        files = evidence_files or EvidenceFiles(evidence_locator(summary), source_allowed, limit=DECISION_HASH_BYTES)
        proofs_missing = keep_decision_proofs(folder.resolve(), before, files) if own else ""
        saved = bookmarks_before_run(folder.resolve()) if own else None
        if saved is not None and proofs_missing:
            saved = saved._replace(unchecked=(*saved.unchecked, proofs_missing))
        if own:
            read_before_import(folder.resolve(), evidence, files)
        # WHY: hashing an evidence image takes hours; it is done before the write lock on the case is taken.
        source_facts = _source_facts(summary, hash_source=hash_files, source_allowed=source_allowed)
        reader = EvidenceReader(evidence_locator(summary), source_allowed)
        try:
            if self._import_connection is None:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                reader.read_ahead(outputs, self.path, hash_files=hash_files, texts=document_texts is None)
            with self._one_transaction() as importer:
                importer._evidence_before, importer._evidence_files = before, files
                stored_id = importer._stored_case_id(case_id, case_name)
                earlier: list[int] = []
                if only_once:
                    with importer.connect() as connection:
                        if run_is_imported(connection, stored_id, summary, api_run_id=api_run_id):
                            return {"case_id": stored_id, "already_imported": True}
                        earlier = earlier_imports(connection, stored_id, summary, api_run_id=api_run_id)
                result = importer._import_run_rows(
                    summary,
                    outputs,
                    source_facts,
                    reader,
                    case_id=stored_id,
                    given_case_id=case_id,
                    case_name=case_name or new_case_name,
                    document_texts=document_texts,
                    hash_files=hash_files,
                    on_progress=on_progress,
                    api_run_id=api_run_id,
                    actor=actor,
                    evidence=evidence,
                    document_index_workers=document_index_workers,
                )
                if not earlier:
                    return result
                followed = importer._follow_earlier_import(
                    stored_id, earlier[-1], folder.resolve(), outputs, evidence=evidence, saved=saved, actor=actor
                )
                messages = carry_over_messages(followed)
                return {**result, **followed, **({"messages": messages} if messages else {})}
        finally:
            reader.close()

    def check_earlier_links(self, summary: Mapping[str, object], case_id: str, *, actor: str) -> dict[str, object]:
        """Compare the rows an earlier version linked with the rows the decisions were made on; what was undone or is not confirmed."""
        before = evidence_before_run(Path(str(summary.get("output_dir") or "")).expanduser()) if summary.get("output_dir") else ()
        with self.write_transaction() as connection:
            history = ImportEvidence(connection, case_id, finished_run_evidence(before), before)
            found = check_earlier_links(connection, case_id, history, checked_at=now_iso())
        if not any(found.values()):
            return {}
        marks = {"linked": 0, **found}
        self.add_audit_event(
            case_id=case_id, action="review.rows-linked", target_type="case", target_id=case_id, actor=actor,
            params_json=json_text(marks, sort_keys=True), result="partial",
        )
        return {"review_marks": marks, "messages": carry_over_messages({"review_marks": marks})}

    def _confirm_earlier_import(self, case_id: str, summary: Mapping[str, object], api_run_id: str | None, actor: str) -> bool:
        """Record what an import without content marks read, when the run's own records prove that the outputs are still those."""
        with self.connect() as connection:
            earlier = earlier_imports(connection, case_id, summary, api_run_id=api_run_id)
            if not earlier or earlier[-1] in recorded_output_contents(connection):
                return False
            receipt = import_receipt(connection, case_id, earlier[-1])
        outputs = summary["outputs"]
        if receipt is None:
            return False
        if not built_from_present_outputs(summary, case_id, *receipt):
            with self.write_transaction() as connection:
                if not confirm_imported_rows(connection, earlier[-1], outputs, receipt[1]):
                    return False
        self.add_audit_event(
            case_id=case_id, action=RUN_OUTPUTS_MOVED_ACTION, target_type="evidence_source", target_id=str(earlier[-1]), actor=actor,
            params_json=json_text(run_import_attribution(earlier[-1], outputs, output_contents(outputs)), sort_keys=True),
        )
        return True

    def _follow_earlier_import(
        self, case_id: str, earlier: int, output_dir: Path, outputs: Mapping[str, object], *,
        evidence: RunEvidence | None, saved: SavedBookmarks | None, actor: str,
    ) -> dict[str, object]:
        """Let the verdicts, notes and bookmarks made on the earlier import of this folder name the same records of this one; list the others."""
        with self.connect() as connection:
            current = int(connection.execute("SELECT MAX(id) FROM evidence_source WHERE case_id = ?", (case_id,)).fetchone()[0])
            history = ImportEvidence(connection, case_id, evidence, self._evidence_before, self._evidence_files)
            history.keep_proofs(earlier)
            same = history.same(earlier, current)
            marks = carry_decisions(connection, case_id, earlier, current, history=history, linked_at=now_iso())
            superseded = record_superseded_rows(connection, case_id, current)
        result: dict[str, object] = {"same_rows_of_earlier_imports": superseded} if superseded else {}
        if marks:
            result["review_marks"] = marks
            self.add_audit_event(
                case_id=case_id, action="review.rows-linked", target_type="evidence_source", target_id=str(current), actor=actor,
                params_json=json_text({"previous_evidence_source_id": earlier, "same_evidence": same, **marks}, sort_keys=True),
                result="partial" if marks["not_linked"] or marks.get("unproven") else "ok",
            )
        if unread := self._evidence_files.unread:
            result["unread_files"] = sorted(unread.values())
        if saved is not None:
            from ...review_carryover.resume_bookmarks import carry_bookmarks

            with self.connect() as connection:
                history = ImportEvidence(connection, case_id, evidence, self._evidence_before, self._evidence_files)
                result.update(
                    carry_bookmarks(
                        connection, output_dir, outputs, case_id, previous=earlier, current=current, history=history, saved=saved,
                        add_audit_event=self.add_audit_event, actor=actor,
                    )
                )
        return result

    def _import_run_rows(
        self,
        summary: Mapping[str, object],
        outputs: Mapping[str, object],
        source_facts: SourceFacts,
        reader: EvidenceReader,
        *,
        case_id: str,
        given_case_id: str,
        case_name: str | None,
        document_texts: Iterable[tuple[str, str, str | None]] | None,
        hash_files: bool,
        on_progress: ImportProgress | None,
        api_run_id: str | None,
        actor: str,
        evidence: RunEvidence | None,
        document_index_workers: int,
    ) -> dict[str, object]:
        source = summary.get("source")
        source_payload = source if isinstance(source, Mapping) else {}
        root = Path(str(summary.get("root") or source_payload.get("analysis_root") or "")).expanduser()
        case_root = root.resolve() if str(root) else None

        with self.connect() as connection:
            case_row = connection.execute("SELECT case_id FROM case_record WHERE case_id = ?", (case_id,)).fetchone()
        if case_row is None:
            self.create_case(case_id=given_case_id, name=case_name, case_root=case_root)

        contents = output_contents(outputs)
        with self.connect() as connection:
            stopped = stopped_run_imports(connection, case_id)
        evidence_source_id = self._insert_evidence_source(case_id, summary, source_facts)
        # Parser-quality r1: rows link to each other (file_record <- artifact /
        # indexed_document / event, artifact <- event) through these maps.
        self._file_ids = {}
        self._resolved_path_keys = {}
        self._artifact_ids = {}
        self._hash_record_count = 0
        self._unread_outputs = set()
        self._import_progress = on_progress
        counts = {
            "evidence_source_count": 1,
            "file_record_count": self._import_files(
                case_id, evidence_source_id, outputs, hash_files=hash_files, reader=reader
            ),
            "indexed_document_count": self._import_docs(
                case_id, evidence_source_id, outputs, document_texts=document_texts, reader=reader,
                index_workers=document_index_workers,
            ),
            "artifact_count": self._import_artifacts(case_id, evidence_source_id, outputs),
            "indicator_count": self._import_indicators(case_id, evidence_source_id, outputs),
            "event_count": self._import_timeline(case_id, evidence_source_id, outputs),
        }
        index_error = ""
        with self.connect() as connection:
            try:
                with all_or_nothing(connection):
                    index_run_rows(connection, evidence_source_id, outputs)
            except CaseDatabaseError as exc:
                # WHY: the evidence rows are in; a search index that cannot be made must not cost the case its database.
                index_error = str(exc)
            if evidence is not None:
                keep_file_proofs(connection, evidence_source_id, evidence)
        counts["hash_record_count"] = self._hash_record_count
        counts.update(getattr(self, "_indicator_disclosure", {}) or {})
        counts["artifact_table_row_count"] = int(counts["artifact_count"]) + int(counts["indicator_count"])
        counts.update(self._link_counts(evidence_source_id))
        if output_contents(outputs) != contents:
            raise CaseDatabaseError("가져오는 동안 처리 결과 파일이 바뀌어 가져오지 않았습니다. 처리가 끝난 뒤 다시 시도하세요.")
        attribution = run_import_attribution(evidence_source_id, recorded_outputs(summary), contents)
        if api_run_id is not None:
            attribution["api_run_id"] = api_run_id
        # WHY: an output the import could not read leaves evidence rows out of the case; the result and the audit event name it.
        unread = {"unread_outputs": sorted(self._unread_outputs)} if self._unread_outputs else {}
        if index_error:
            unread["search_index_error"] = index_error
        audit_id = self.add_audit_event(
            case_id=case_id,
            action=RUN_IMPORTED_ACTION,
            result="partial" if unread else "ok",
            target_type="run-summary",
            target_id=recorded_outputs(summary).get("summary", ""),
            actor=actor,
            params_json=json_text(
                {
                    "counts": counts,
                    **unread,
                    **attribution,
                    **({"input_fingerprint": evidence.digest} if evidence is not None else {}),
                },
                sort_keys=True,
            ),
        )
        completed = self._complete_stopped_imports(case_id, stopped, evidence_source_id, evidence, actor=actor) if stopped else {}
        return {
            "case_id": case_id,
            "audit_citation_id": audit_id,
            "summary": counts,
            **unread,
            **completed,
        }

    def _complete_stopped_imports(self, case_id: str, stopped: list[int], current: int, evidence: RunEvidence | None, *, actor: str) -> dict[str, object]:
        """Let the verdicts made on a stopped import of the same evidence name the rows of this whole one."""
        with self.connect() as connection:
            path = "SELECT original_path, staged_path FROM evidence_source WHERE id = ?"
            now = tuple(connection.execute(path, (current,)).fetchone())
            replaced = [source for source in stopped if tuple(connection.execute(path, (source,)).fetchone()) == now]
            history = ImportEvidence(connection, case_id, evidence, self._evidence_before, self._evidence_files)
            marks = []
            for source in replaced:
                history.keep_proofs(source)
                marks.append(link_marked_rows(connection, case_id, source, current, history=history, linked_at=now_iso()))
        if not replaced:
            return {}
        result = {"replaced_stopped_imports": replaced, "review_marks": marks}
        self.add_audit_event(
            case_id=case_id, action="run.stopped-import-replaced", target_type="evidence_source", target_id=str(current),
            actor=actor, params_json=json_text(result, sort_keys=True),
            result="partial" if any(item["not_linked"] for item in marks) else "ok",
        )
        return result

    def import_vsc_compare(
        self,
        vsc_compare_json: Mapping[str, object] | Path,
        *,
        case_id: str,
        case_name: str | None = None,
    ) -> dict[str, object]:
        payload = read_json_path(vsc_compare_json) if isinstance(vsc_compare_json, Path) else dict(vsc_compare_json)
        if str(payload.get("tool") or "") != "rapidtriage-vsc-compare":
            raise CaseDatabaseError("VSC compare JSON must come from rapidtriage vsc-compare")
        current_root = Path(str(payload.get("current_root") or "")).expanduser()
        case_root = current_root.resolve() if str(current_root) else None
        if self._import_connection is None:
            with self._one_transaction() as importer:
                return importer.import_vsc_compare(vsc_compare_json, case_id=case_id, case_name=case_name)

        normalized_case_id = self._stored_case_id(case_id, case_name)
        with self.connect() as connection:
            case_row = connection.execute("SELECT case_id FROM case_record WHERE case_id = ?", (normalized_case_id,)).fetchone()
        if case_row is None:
            self.create_case(case_id=case_id, name=case_name, case_root=case_root)

        source_payload = {
            "source": {
                "source_path": str(vsc_compare_json) if isinstance(vsc_compare_json, Path) else str(payload.get("current_root") or ""),
                "analysis_root": str(payload.get("current_root") or ""),
                "type": "vsc-compare",
            },
            "mode": "vsc-compare",
            "root": str(payload.get("current_root") or ""),
        }
        evidence_source_id = self._insert_evidence_source(normalized_case_id, source_payload, _source_facts(source_payload))
        artifact_count = self._import_vsc_artifacts(normalized_case_id, evidence_source_id, payload)
        audit_id = self.add_audit_event(
            case_id=normalized_case_id,
            action="vsc-compare.imported",
            target_type="vsc-compare",
            target_id=str(vsc_compare_json) if isinstance(vsc_compare_json, Path) else "",
            params_json=json_text({"artifact_count": artifact_count}, sort_keys=True),
        )
        return {
            "case_id": normalized_case_id,
            "audit_citation_id": audit_id,
            "summary": {
                "evidence_source_count": 1,
                "artifact_count": artifact_count,
            },
        }

    def import_worker_jsonl(
        self,
        worker_jsonl: Path,
        *,
        case_id: str,
        case_name: str | None = None,
    ) -> dict[str, object]:
        jsonl_path = worker_jsonl.expanduser().resolve()
        if self._import_connection is None:
            with self._one_transaction() as importer:
                return importer.import_worker_jsonl(worker_jsonl, case_id=case_id, case_name=case_name)
        normalized_case_id = self._stored_case_id(case_id, case_name)
        with self.connect() as connection:
            case_row = connection.execute(
                "SELECT case_id FROM case_record WHERE case_id = ?",
                (normalized_case_id,),
            ).fetchone()
        if case_row is None:
            self.create_case(case_id=case_id, name=case_name, case_root=jsonl_path.parent)

        source_payload = {
            "source": {
                "source_path": str(jsonl_path),
                "analysis_root": str(jsonl_path.parent),
                "type": "worker-jsonl",
            },
            "mode": "worker-jsonl",
            "root": str(jsonl_path.parent),
        }
        evidence_source_id = self._insert_evidence_source(normalized_case_id, source_payload, _source_facts(source_payload))
        counts = self._import_worker_jsonl_records(normalized_case_id, evidence_source_id, jsonl_path)
        audit_id = self.add_audit_event(
            case_id=normalized_case_id,
            action="worker-jsonl.imported",
            target_type="worker-jsonl",
            target_id=str(jsonl_path),
            params_json=json_text({"counts": counts}, sort_keys=True),
        )
        return {
            "case_id": normalized_case_id,
            "audit_citation_id": audit_id,
            "summary": {
                "evidence_source_count": 1,
                **counts,
            },
        }

    def _insert_evidence_source(
        self,
        case_id: str,
        summary: Mapping[str, object],
        facts: SourceFacts = (None, {}),
    ) -> int:
        source = summary.get("source")
        source_payload = source if isinstance(source, Mapping) else {}
        source_path = str(source_payload.get("source_path") or summary.get("root") or "")
        analysis_root = str(source_payload.get("analysis_root") or summary.get("root") or "")
        timestamp = now_iso()
        size, hashes = facts
        with self.connect() as connection:
            citation_id = next_citation_id_for_connection(connection, case_id, "evidence")
            cursor = connection.execute(
                """
                INSERT INTO evidence_source (
                    citation_id, case_id, display_name, source_type, original_path, staged_path,
                    size_bytes, hash_md5, hash_sha1, hash_sha256, detected_format,
                    adapter_name, adapter_version, status, added_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    citation_id,
                    case_id,
                    Path(source_path).name if source_path else str(summary.get("mode") or "run-output"),
                    str(source_payload.get("type") or "run-output"),
                    source_path,
                    analysis_root,
                    size,
                    hashes.get("md5"),
                    hashes.get("sha1"),
                    hashes.get("sha256"),
                    str(source_payload.get("type") or ""),
                    "run-output-import",
                    "1",
                    "imported",
                    timestamp,
                ),
            )
            return int(cursor.lastrowid)

    def _import_files(
        self,
        case_id: str,
        evidence_source_id: int,
        outputs: Mapping[str, object],
        *,
        hash_files: bool = True,
        reader: EvidenceReader | None = None,
    ) -> int:
        reader = reader or EvidenceReader(str, None)
        # Candidates first, then the lightweight inventory of every other
        # scanned file (parser-quality r2): events/artifacts link to both;
        # inventory rows are never hashed here (only recorded hashes).
        rows = itertools.chain(
            ((row, False) for row in iter_output_member(outputs, "files", "candidates", on_unread=self._unread_outputs.add)),
            ((row, True) for row in iter_output_member(outputs, "files", "inventory", on_unread=self._unread_outputs.add)),
        )
        count = 0
        copy_times: list[tuple[int, int]] = []
        self._report_import("files", 0, force=True)
        with (
            self.connect() as connection,
            CitationAllocator(connection, case_id, "file") as citations,
            CitationAllocator(connection, case_id, "hash") as hash_citations,
            batched_fts_rows(connection, "file_record") as search_rows,
        ):
            for row, inventory_only in rows:
                if not isinstance(row, Mapping):
                    continue
                path = str(row.get("path") or "")
                if inventory_only and normalize_path_for_db(path) in self._file_ids:
                    continue
                rehash = hash_files and not inventory_only and reader.allowed(path)
                hashes = reader.hashes(path) if rehash else recorded_candidate_hashes(row)
                recovery = recovery_record_from_payload(row)
                candidate_kind = str(recovery.get("candidate_kind") or "")
                times = file_record_times(row)
                deleted = row.get("is_deleted") is True or is_deleted_candidate_kind(candidate_kind)
                cursor = connection.execute(
                    """
                    INSERT INTO file_record (
                        citation_id, case_id, evidence_source_id, path, normalized_path, extension,
                        mime_type, size_bytes, created_at, modified_at, accessed_at, changed_at,
                        hash_md5, hash_sha1, hash_sha256, is_deleted, is_recovered, source_offset
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        citations.next(),
                        case_id,
                        evidence_source_id,
                        path,
                        normalize_path_for_db(path),
                        str(row.get("extension") or ""),
                        file_record_mime_type(row),
                        optional_int(row.get("size")),
                        times["created_at"],
                        times["modified_at"],
                        times["accessed_at"],
                        times["changed_at"],
                        hashes.get("md5"),
                        hashes.get("sha1"),
                        hashes.get("sha256"),
                        1 if deleted else 0,
                        1 if is_recovered_candidate_kind(candidate_kind) else 0,
                        optional_int(recovery.get("source_offset")),
                    ),
                )
                file_id = int(cursor.lastrowid)
                if (copied := row_copy_time(row)) is not None:
                    copy_times.append((file_id, copied))
                    if len(copy_times) >= IMPORT_PROGRESS_INTERVAL:
                        keep_copy_times(connection, copy_times)
                        copy_times.clear()
                self._file_ids.setdefault(normalize_path_for_db(path), file_id)
                for algorithm, value in hashes.items():
                    connection.execute(
                        """
                        INSERT INTO hash_record (
                            citation_id, case_id, target_type, target_id, hash_scope, algorithm, value, calculated_at
                        )
                        VALUES (?, ?, 'file_record', ?, 'file-content', ?, ?, ?)
                        """,
                        (
                            hash_citations.next(),
                            case_id,
                            str(file_id),
                            algorithm,
                            value,
                            now_iso(),
                        ),
                    )
                    self._hash_record_count += 1
                extension = str(row.get("extension") or "")
                recorded = " ".join(hashes.get(name) or "" for name in ("md5", "sha1", "sha256")).strip(" ")
                search_rows.append((file_id, normalize_nfc(path), normalize_nfc(extension), recorded))
                count += 1
                self._report_import("files", count)
            keep_copy_times(connection, copy_times)
        return count

    def _parallel_document_index(
        self, connection: sqlite3.Connection, workers: int
    ) -> ParallelTextIndex | nullcontext[None]:
        if workers < 2 or connection.execute("SELECT 1 FROM indexed_document LIMIT 1").fetchone() is not None:
            return nullcontext()
        return ParallelTextIndex(
            connection,
            document_index_tables(connection),
            scratch=self.path.with_name(f"{self.path.name}.documents"),
            workers=workers,
        )

    def _import_docs(
        self,
        case_id: str,
        evidence_source_id: int,
        outputs: Mapping[str, object],
        *,
        document_texts: Iterable[tuple[str, str, str | None]] | None = None,
        reader: EvidenceReader | None = None,
        index_workers: int = 1,
    ) -> int:
        reader = reader or EvidenceReader(str, None)
        rows = iter_output_member(outputs, "docs", "candidates", on_unread=self._unread_outputs.add)
        read_ahead = reader.texts() if document_texts is None else None
        texts = iter(document_texts) if document_texts is not None else read_ahead
        count = 0
        office_text_imported = False
        self._report_import("docs", 0, force=True)
        with (
            contextlib.closing(read_ahead) if read_ahead is not None else nullcontext(),
            self.connect() as connection,
            CitationAllocator(connection, case_id, "indexed_document") as citations,
            self._parallel_document_index(connection, index_workers) as parallel_index,
        ):
            for row in rows:
                if not isinstance(row, Mapping):
                    continue
                source = str(row.get("path") or "")
                path = Path(source)
                kind = str(row.get("kind") or "")
                supplied = next(texts, None) if texts is not None else None
                in_step = supplied is not None and supplied[0] == source
                if supplied is not None and not in_step:
                    texts = None  # out of step: extract the rest directly
                if in_step and reader.text_is_current(source):
                    body, extraction_error = supplied[1], supplied[2]
                else:
                    body, extraction_error = reader.extract(source, kind)
                # indexed_document is the content table of indexed_document_fts
                # (external content): store NFC so the index, snippet() and
                # 'rebuild' all see the same composed text (NFD Korean names).
                body = normalize_nfc(body)
                if body and kind in OFFICE_SEARCH_TEXT_KINDS:
                    office_text_imported = True
                title = normalize_nfc(path.name)
                cursor = connection.execute(
                    """
                    INSERT INTO indexed_document (
                        citation_id, case_id, evidence_source_id, file_record_id, source_type, field_name,
                        title, body, language, indexed_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        citations.next(),
                        case_id,
                        evidence_source_id,
                        self._document_file_id(connection, case_id, evidence_source_id, source, row),
                        "document",
                        kind,
                        title,
                        body,
                        "",
                        now_iso(),
                    ),
                )
                if parallel_index is not None:
                    parallel_index.add([(int(cursor.lastrowid), title, body)])
                else:
                    connection.execute(
                        "INSERT INTO indexed_document_fts(rowid, title, body) VALUES (?, ?, ?)",
                        (int(cursor.lastrowid), title, body),
                    )
                    insert_document_trigram_row(connection, int(cursor.lastrowid), title, body)
                if extraction_error:
                    insert_audit_event(
                        connection,
                        citation_id=next_citation_id_for_connection(connection, case_id, "audit"),
                        case_id=case_id,
                        actor="case-db-import",
                        action="document-text-extraction",
                        target_type="indexed_document",
                        target_id=str(cursor.lastrowid),
                        timestamp=now_iso(),
                        params_json=json_text({"path": str(path), "kind": kind}, sort_keys=True),
                        result="failed",
                        error=extraction_error,
                    )
                count += 1
                self._report_import("docs", count)
            if parallel_index is not None:
                parallel_index.finish()
            if office_text_imported:
                connection.execute(
                    "INSERT INTO schema_info (key, value) VALUES (?, ?)",
                    (f"office_text_revision:{evidence_source_id}", OFFICE_SEARCH_TEXT_VERSION),
                )
        return count

    def _document_file_id(
        self, connection: sqlite3.Connection, case_id: str, evidence_source_id: int, source: str, row: Mapping[str, object]
    ) -> int | None:
        """The file record of a document; a ZIP member has none in the file scan, so it gets its own here."""
        if split_member_path(source) is None:
            return self._file_id_for(source)
        normalized = normalize_path_for_db(source)
        known = self._file_ids.get(normalized)
        if known is not None:
            return known
        cursor = connection.execute(
            """
            INSERT INTO file_record (
                citation_id, case_id, evidence_source_id, path, normalized_path, extension, size_bytes, is_deleted, is_recovered
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0)
            """,
            (
                next_citation_id_for_connection(connection, case_id, "file"),
                case_id,
                evidence_source_id,
                source,
                normalized,
                f".{row.get('kind') or ''}",
                optional_int(row.get("size")),
            ),
        )
        file_id = int(cursor.lastrowid)
        self._file_ids[normalized] = file_id
        sync_fts_row_nfc(connection, "file_record_fts", file_id, {"path": source, "extension": f".{row.get('kind') or ''}"})
        return file_id

    def _parallel_artifact_index(
        self, connection: sqlite3.Connection, outputs: Mapping[str, object]
    ) -> ParallelTextIndex | nullcontext[None]:
        workers = parallel_index_workers(artifact_output_bytes(outputs))
        if workers < 2 or connection.execute("SELECT 1 FROM artifact LIMIT 1").fetchone() is not None:
            return nullcontext()
        return ParallelTextIndex(
            connection, ("artifact_fts",), scratch=self.path.with_name(f"{self.path.name}.artifacts"), workers=workers
        )

    def _import_artifacts(self, case_id: str, evidence_source_id: int, outputs: Mapping[str, object]) -> int:
        count = 0
        self._report_import("artifacts", 0, force=True)
        with self.connect() as connection, CitationAllocator(connection, case_id, "artifact") as citations:
            if artifact_fts_is_external(connection):
                # Compressed layout (fresh run-persist DB): batched load.
                with self._parallel_artifact_index(connection, outputs) as parallel_index:
                    return bulk_import_run_artifacts(
                        connection,
                        citations,
                        case_id=case_id,
                        evidence_source_id=evidence_source_id,
                        outputs=outputs,
                        file_id_for=self._file_id_for,
                        artifact_ids=self._artifact_ids,
                        on_unread=self._unread_outputs.add,
                        parallel_index=parallel_index,
                        on_rows=lambda rows: self._report_import("artifacts", rows, force=True),
                    )
            with contextlib.closing(iter_artifact_views(outputs, self._unread_outputs.add)) as views:
                for name, row_index, row, varying_row in views:
                    artifact_type = str(row.get("artifact_type") or name.removeprefix("artifacts_"))
                    details = artifact_details(row)
                    title = artifact_title(row)
                    summary = artifact_summary(row)
                    # Store/index what varies per row (per-type boilerplate stays
                    # in the output's artifact_type_profiles) plus a locator back
                    # to the run output row (``/artifacts/<row_index>``).
                    stored = indexed_artifact_data(row, varying_row, {"output_name": name, "row_index": row_index})
                    data_json = json_text(stored, sort_keys=True, default=str)
                    cursor = connection.execute(
                        """
                        INSERT INTO artifact (
                            citation_id, case_id, evidence_source_id, file_record_id, artifact_type, parser_name,
                            parser_version, title, summary, data_json, confidence, created_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            citations.next(),
                            case_id,
                            evidence_source_id,
                            self._file_id_for(str(row.get("path") or details.get("source_path") or "")),
                            artifact_type,
                            str(details.get("parser") or row.get("provider") or name),
                            str(details.get("parser_version") or ""),
                            title,
                            summary,
                            data_json,
                            None,
                            now_iso(),
                        ),
                    )
                    sync_artifact_fts_nfc(connection, int(cursor.lastrowid), title, summary, data_json)
                    self._artifact_ids[(name, int(row_index))] = int(cursor.lastrowid)
                    count += 1
                    self._report_import("artifacts", count)
        return count

    def _file_id_for(self, path: str) -> int | None:
        if not path:
            return None
        found = self._file_ids.get(normalize_path_for_db(path))
        if found is not None:
            return found
        # Files rows carry resolved paths; an event/artifact path may still use
        # an unresolved alias (macOS /var -> /private/var, Windows 8.3 short
        # names such as RUNNER~1). Resolve once per distinct path.
        resolved = self._resolved_path_keys.get(path)
        if resolved is None:
            try:
                # WHY: an event path is evidence text and is compared by its spelling, not looked up on this computer.
                resolved = "" if names_remote_or_device(path) else normalize_path_for_db(os.path.realpath(path))
            except (OSError, ValueError):
                resolved = ""
            if len(self._resolved_path_keys) < RESOLVED_PATH_CACHE_LIMIT:
                self._resolved_path_keys[path] = resolved
        return self._file_ids.get(resolved) if resolved else None

    def _link_counts(self, evidence_source_id: int) -> dict[str, int]:
        with self.connect() as connection:
            def count(sql: str) -> int:
                row = connection.execute(sql, (evidence_source_id,)).fetchone()
                return int(row[0]) if row else 0

            return {
                "event_with_artifact_id_count": count("SELECT count(*) FROM event WHERE evidence_source_id = ? AND artifact_id IS NOT NULL"),
                "event_with_file_record_id_count": count("SELECT count(*) FROM event WHERE evidence_source_id = ? AND file_record_id IS NOT NULL"),
                "artifact_with_file_record_id_count": count("SELECT count(*) FROM artifact WHERE evidence_source_id = ? AND file_record_id IS NOT NULL"),
                "indexed_document_with_file_record_id_count": count(
                    "SELECT count(*) FROM indexed_document WHERE evidence_source_id = ? AND file_record_id IS NOT NULL"
                ),
            }

    def _import_timeline(self, case_id: str, evidence_source_id: int, outputs: Mapping[str, object]) -> int:
        rows = iter_output_member(outputs, "timeline", "events", on_unread=self._unread_outputs.add)
        count = 0
        self._report_import("timeline", 0, force=True)
        with self.connect() as connection, CitationAllocator(connection, case_id, "event") as citations:
            if self.bulk_load:
                return bulk_import_run_events(
                    connection,
                    citations,
                    case_id=case_id,
                    evidence_source_id=evidence_source_id,
                    rows=rows,
                    file_id_for=self._file_id_for,
                    artifact_ids=self._artifact_ids,
                    on_rows=lambda done: self._report_import("timeline", done, force=True),
                )
            for row in rows:
                if not isinstance(row, Mapping):
                    continue
                timestamp = str(row.get("timestamp") or "")
                if not timestamp:
                    continue
                details = row.get("details") if isinstance(row.get("details"), Mapping) else {}
                source_record = details.get("source_record") if isinstance(details.get("source_record"), Mapping) else {}
                artifact_id = None
                if source_record.get("output") and source_record.get("row_index") is not None:
                    artifact_id = self._artifact_ids.get(
                        (str(source_record.get("output")), int(source_record.get("row_index") or 0))
                    )
                event_path = str(row.get("path") or "")
                file_record_id = self._file_id_for(event_path) or self._file_id_for(
                    str(details.get("target_path") or details.get("source_path") or "")
                )
                cursor = connection.execute(
                    """
                    INSERT INTO event (
                        citation_id, case_id, evidence_source_id, artifact_id, file_record_id, event_type, timestamp,
                        timestamp_kind, timezone, action, target, description, source, confidence
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        citations.next(),
                        case_id,
                        evidence_source_id,
                        artifact_id,
                        file_record_id,
                        str(row.get("event_type") or ""),
                        timestamp,
                        str(row.get("timestamp_kind") or ""),
                        str(row.get("timezone") or ""),
                        str(row.get("event_type") or ""),
                        str(row.get("path") or ""),
                        str(row.get("summary") or ""),
                        str(row.get("source") or ""),
                        None,
                    ),
                )
                sync_fts_row_nfc(
                    connection,
                    "event_fts",
                    int(cursor.lastrowid),
                    {
                        "event_type": str(row.get("event_type") or ""),
                        "target": str(row.get("path") or ""),
                        "description": str(row.get("summary") or ""),
                        "source": str(row.get("source") or ""),
                    },
                )
                count += 1
                self._report_import("timeline", count)
        return count

    def _import_indicators(self, case_id: str, evidence_source_id: int, outputs: Mapping[str, object]) -> int:
        self._report_import("indicators", 0, force=True)
        payload = read_output(outputs, "indicators")
        if outputs.get("indicators") and not payload:
            self._unread_outputs.add("indicators")
        indicator_rows = payload.get("indicators") if isinstance(payload, Mapping) else None
        scanner_rows = payload.get("ioc_scanner_hits") if isinstance(payload, Mapping) else None
        indicator_summary = payload.get("summary") if isinstance(payload, Mapping) and isinstance(payload.get("summary"), Mapping) else {}
        # Reconciles the DB artifact table with the run summary counts
        # (indicator rows live in ``artifact`` next to parser rows).
        self._indicator_disclosure = {
            "indicator_row_count": len(indicator_rows) if isinstance(indicator_rows, list) else 0,
            "ioc_scanner_row_count": len(scanner_rows) if isinstance(scanner_rows, list) else 0,
            "indicator_total_before_cap": int(indicator_summary.get("total_before_cap") or 0),
        }
        if not isinstance(indicator_rows, list) and not isinstance(scanner_rows, list):
            return 0
        count = 0
        with (
            self.connect() as connection,
            CitationAllocator(connection, case_id, "artifact") as citations,
            batched_fts_rows(connection, "artifact") as search_rows,
        ):
            for rows, to_artifact, default_type in (
                (indicator_rows, indicator_artifact_row, "indicator"),
                (scanner_rows, ioc_scanner_artifact_row, "indicator-ioc-scanner-hit"),
            ):
                for index, row in enumerate(rows if isinstance(rows, list) else []):
                    if not isinstance(row, Mapping):
                        continue
                    artifact = to_artifact(row, index=index)
                    details = artifact_details(artifact)
                    _insert_artifact(
                        connection,
                        citations.next(),
                        case_id,
                        evidence_source_id,
                        artifact,
                        artifact_type=str(artifact.get("artifact_type") or default_type),
                        parser_name=str(details.get("parser") or "rapidtriage-indicators"),
                        parser_version=str(details.get("parser_version") or "1"),
                        search_rows=search_rows,
                    )
                    count += 1
        return count

    def _import_vsc_artifacts(self, case_id: str, evidence_source_id: int, payload: Mapping[str, object]) -> int:
        comparisons = payload.get("comparisons")
        if not isinstance(comparisons, list):
            return 0
        count = 0
        with self.connect() as connection:
            for comparison in comparisons:
                if not isinstance(comparison, Mapping):
                    continue
                snapshot_label = str(comparison.get("snapshot_label") or "")
                snapshot_root = str(comparison.get("snapshot_root") or "")
                records = comparison.get("records")
                if not isinstance(records, list):
                    continue
                for index, record in enumerate(records):
                    if not isinstance(record, Mapping):
                        continue
                    artifact = vsc_artifact_row(record, snapshot_label=snapshot_label, snapshot_root=snapshot_root, index=index)
                    details = artifact_details(artifact)
                    _insert_artifact(
                        connection,
                        next_citation_id_for_connection(connection, case_id, "artifact"),
                        case_id,
                        evidence_source_id,
                        artifact,
                        artifact_type=str(artifact.get("artifact_type") or "vsc-change"),
                        parser_name=str(details.get("parser") or "rapidtriage-vsc-compare"),
                        parser_version=str(details.get("parser_version") or "1"),
                    )
                    count += 1
        return count

    def _import_worker_jsonl_records(self, case_id: str, evidence_source_id: int, jsonl_path: Path) -> dict[str, int]:
        artifact_count = 0
        indexed_document_count = 0
        rejected_count = 0
        with self.connect() as connection:
            for index, record in enumerate(read_jsonl_artifacts(jsonl_path), start=1):
                validation_errors = validate_artifact_record(record)
                if validation_errors:
                    rejected_count += 1
                    continue
                artifact = worker_artifact_row(record, source_jsonl=str(jsonl_path), index=index)
                artifact_id, title = _insert_artifact(
                    connection,
                    next_citation_id_for_connection(connection, case_id, "artifact"),
                    case_id,
                    evidence_source_id,
                    artifact,
                    artifact_type=str(artifact.get("artifact_type") or "worker-artifact"),
                    parser_name=str(record.get("parser") or "rapid-worker"),
                    parser_version=str(record.get("parser_version") or ""),
                    confidence=optional_float(record.get("confidence")),
                )
                index_body = normalize_nfc(worker_record_index_text(artifact))
                doc_cursor = connection.execute(
                    """
                    INSERT INTO indexed_document (
                        citation_id, case_id, evidence_source_id, artifact_id, source_type,
                        field_name, title, body, language, indexed_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        next_citation_id_for_connection(connection, case_id, "indexed_document"),
                        case_id,
                        evidence_source_id,
                        artifact_id,
                        "worker-artifact",
                        str(record.get("artifact_type") or ""),
                        normalize_nfc(title),
                        index_body,
                        "",
                        now_iso(),
                    ),
                )
                connection.execute(
                    "INSERT INTO indexed_document_fts(rowid, title, body) VALUES (?, ?, ?)",
                    (int(doc_cursor.lastrowid), normalize_nfc(title), index_body),
                )
                insert_document_trigram_row(connection, int(doc_cursor.lastrowid), normalize_nfc(title), index_body)
                artifact_count += 1
                indexed_document_count += 1
        return {
            "artifact_count": artifact_count,
            "indexed_document_count": indexed_document_count,
            "rejected_count": rejected_count,
        }
