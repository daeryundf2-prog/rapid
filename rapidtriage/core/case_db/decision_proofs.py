"""The digests of the files that verdicts, notes and bookmarks are on, kept while those files are still the imported ones."""

from __future__ import annotations

import contextlib
import json
import sqlite3
from collections.abc import Iterable, Iterator, Mapping
from contextlib import closing
from pathlib import Path

from ..run_summary_file import (
    RUN_SUMMARY_NAME,
    localize_run_outputs,
    read_run_summary_bytes,
)
from .helpers import normalize_path_for_db
from .import_evidence import (
    EvidenceFiles,
    ImportEvidence,
    RunEvidence,
    keep_copy_times,
    keep_known_digests,
    read_files_to_compare,
    read_imported_files,
    row_copy_time,
)
from .row_links import RowLinks, describes_file, named_targets
from .run_attribution import RUN_CASE_DB_NAME, import_of_present_outputs


def keep_decision_proofs(output_dir: Path, before: tuple[RunEvidence, ...], files: EvidenceFiles) -> str:
    """Before outputs are replaced or imported again: keep what tells the files of the last import from later ones; the fault, if any.

    A fault never stops the run; a decision whose file cannot be compared later is reported then."""
    database = output_dir / RUN_CASE_DB_NAME
    if not database.is_file():
        return ""
    # WHY: import order: both modules read the evidence rows through this package, so a module-level import is an ImportError.
    from ..review_carryover.resume_bookmarks import keep_bookmark_digests
    from .run_case import run_case_in

    try:
        summary = json.loads(read_run_summary_bytes(output_dir / RUN_SUMMARY_NAME))
        localize_run_outputs(summary, output_dir.resolve())
        summary["output_dir"] = str(output_dir)
        with closing(sqlite3.connect(database)) as connection, connection:
            connection.row_factory = sqlite3.Row
            case_id = run_case_in(connection, summary, "", new_case="").case_id
            present = import_of_present_outputs(connection, case_id, summary["outputs"], output_dir)
            if present.source_id is None:
                return ""
            history = ImportEvidence(connection, case_id, None, before, files)
            history.keep_proofs(present.source_id)
            imported = {name: path for name, path in summary["outputs"].items() if name not in present.replaced}
            if "files" in imported:
                keep_copy_times(connection, _copy_times(connection, present.source_id, summary["outputs"]))
            # WHY: provenance: a run without an import can have read other content of the same size and time; its files prove nothing
            # about the evidence the decisions were made on.
            if history.of_last_run(present.source_id):
                connection.commit()
                bookmarked = keep_bookmark_digests(output_dir, imported, files)
                if "files" in imported:
                    keep_known_digests(connection, case_id, present.source_id, bookmarked)
                read_imported_files(connection, _decided_files(connection, named_targets(connection, case_id), present.source_id), files)
    except Exception as exc:
        return f"판정과 북마크가 있는 파일의 해시: {type(exc).__name__}: {exc}"
    return ""


def read_before_import(output_dir: Path, present: RunEvidence | None, files: EvidenceFiles) -> None:
    """Read the present files that the import compares with the digests of earlier decisions; without them they are not confirmed."""
    from ..review_carryover.resume_bookmarks import files_of_bookmarks

    database = output_dir / RUN_CASE_DB_NAME
    if database.is_file():
        with contextlib.suppress(sqlite3.Error), closing(sqlite3.connect(database)) as connection:
            connection.row_factory = sqlite3.Row
            targets = [target for case in connection.execute("SELECT case_id FROM case_record").fetchall() for target in named_targets(connection, str(case[0]))]
            read_files_to_compare(connection, present, files, _decided_files(connection, targets, None), files_of_bookmarks(output_dir))


def hash_decided_files(connection: sqlite3.Connection, targets: Iterable[tuple[str, str]], files: EvidenceFiles) -> None:
    """Keep the digests of the files that new decisions are on."""
    read_imported_files(connection, _decided_files(connection, targets, None), files)


def _decided_files(connection: sqlite3.Connection, targets: Iterable[tuple[str, str]], source_id: int | None) -> Iterator[int]:
    """The file records that decisions on these rows depend on, of import ``source_id`` where one is given."""
    links, seen = RowLinks(connection), set()
    columns = {"file_record": "id", "indexed_document": "file_record_id", "artifact": "file_record_id"}
    for target_type, target_id in targets:
        if target_type not in columns or not target_id.isdigit():
            continue
        row_id = int(links.current(target_type, target_id))
        row = connection.execute(f"SELECT {columns[target_type]}, evidence_source_id FROM {target_type} WHERE id = ?", (row_id,)).fetchone()
        if row is None or row[0] is None or row[0] in seen or (source_id is not None and row[1] != source_id):
            continue
        if target_type != "artifact" or describes_file(connection, row_id):
            seen.add(row[0])
            yield int(row[0])


def _copy_times(connection: sqlite3.Connection, source_id: int, outputs: Mapping[str, object]) -> Iterator[tuple[int, int]]:
    """The modification times that the file list an import read still names, for an import that did not keep them."""
    from .database import iter_output_member

    missing = {
        str(row[0]): int(row[1])
        for row in connection.execute(
            "SELECT normalized_path, id FROM file_record WHERE evidence_source_id = ? AND is_deleted = 0 "
            "AND id NOT IN (SELECT file_record_id FROM file_record_proof WHERE copy_modified IS NOT NULL)", (source_id,),
        )
    }
    for member in ("candidates", "inventory") if missing else ():
        for row in iter_output_member(outputs, "files", member):
            if isinstance(row, Mapping) and (copied := row_copy_time(row)) is not None:
                file_id = missing.get(normalize_path_for_db(str(row.get("path") or "")))
                if file_id is not None:
                    yield file_id, copied
