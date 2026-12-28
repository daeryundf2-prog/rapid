"""Routes about one row or export: mark history, export numbers and files with the same content."""

from __future__ import annotations

import sqlite3
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Response

from ....core.case_db import memory_refs_for_target, review_mark_history_entries
from ....core.case_db.helpers import normalize_path_for_db
from ....core.case_db.run_locator import RunLocatorIndex, canonical_run_case
from ....core.evidence_text import stored_path
from ....core.jobs import RunJobStore
from ....core.submission import case_identity
from ..evidence_response import EvidencePath
from ..finished_runs import get_finished_job
from ..helpers import get_output_path, run_output_dir_or_none, served_run_output_dir
from ..runops.submission import recorded_case
from ..tree import read_output_key

RELATED_MEDIA_PATH_LIMIT = 20


def review_history(
    store: RunJobStore,
    run_id: str,
    *,
    collection: str | None,
    kind: str | None,
    locator: str | None,
    target_type: str | None,
    target_id: str | None,
) -> dict[str, object]:
    """Mark history of the row named by its run-output locator or its case-DB target."""
    job = get_finished_job(store, run_id)
    database_path, case_id = canonical_run_case(job.summary, run_id)
    payload: dict[str, object] = {"command": "case-db.review-history", "run_id": run_id, "case_id": case_id, "entries": [], "entry_count": 0}
    if not database_path.is_file():
        return payload
    try:
        connection = sqlite3.connect(f"{database_path.as_uri()}?mode=ro", uri=True)
    except sqlite3.Error as exc:
        raise HTTPException(status_code=400, detail=f"케이스 DB를 열 수 없습니다: {exc}") from exc
    connection.row_factory = sqlite3.Row
    try:
        if not (target_type and target_id):
            if not (collection and locator):
                raise HTTPException(status_code=422, detail="collection·locator 또는 target_type·target_id가 필요합니다")
            outputs = job.summary.get("outputs")
            output_dir = run_output_dir_or_none(job)
            index = RunLocatorIndex(connection, case_id, outputs if isinstance(outputs, dict) else {}, output_dir=output_dir)
            hit = index.resolve(collection, locator, kind or "")
            if hit is None:
                return payload
            target_type, target_id = hit
        payload["target_type"], payload["target_id"] = target_type, target_id
        entries = review_mark_history_entries(connection, case_id, target_type, target_id)
        # WHY: the case-memory notes that cite the row at a verdict version: "이 표시의 근거 결정 MEM-n".
        refs = memory_refs_for_target(connection, case_id, target_type, target_id)
        for entry in entries:
            entry["memory_refs"] = refs.get(int(entry["version"]), [])  # type: ignore[call-overload]
        payload["entries"] = entries
        payload["entry_count"] = connection.execute(
            "SELECT COUNT(*) FROM review_mark_history WHERE case_id = ? AND target_type = ? AND target_id = ?",
            (case_id, target_type, target_id),
        ).fetchone()[0]
    except sqlite3.Error as exc:
        raise HTTPException(status_code=500, detail="케이스 DB에서 검토 이력을 읽을 수 없습니다.") from exc
    finally:
        connection.close()
    return payload


def read_export_context(store: RunJobStore, run_id: str) -> dict[str, object]:
    """Case and evidence numbers from the run's case DB, when it exists."""
    job = get_finished_job(store, run_id)
    database_path, case_id = canonical_run_case(job.summary, run_id)
    # WHY: provenance: the result's own database numbers its evidence itself; the examiner's numbers are in the record of the case.
    linked = recorded_case(served_run_output_dir(job))
    registered = case_identity(linked.details, linked.evidence)
    payload: dict[str, object] = {
        "command": "run.export-context",
        "run_id": run_id,
        "case_id": case_id,
        "case_number": registered.get("case_number"),
        "evidence_number": registered.get("evidence_number"),
        "evidence_name": registered.get("evidence_name"),
    }
    if not database_path.is_file():
        return payload
    try:
        connection = sqlite3.connect(f"{database_path.as_uri()}?mode=ro", uri=True)
        connection.row_factory = sqlite3.Row
        try:
            case_columns = {str(row[1]) for row in connection.execute("PRAGMA table_info(case_record)")}
            if "case_number" in case_columns:
                row = connection.execute("SELECT case_number FROM case_record WHERE case_id = ?", (case_id,)).fetchone()
                payload["case_number"] = str(row[0]) if row is not None and row[0] else payload["case_number"]
            evidence_columns = {str(row[1]) for row in connection.execute("PRAGMA table_info(evidence_source)")}
            # Prefer the examiner-entered evidence number (case intake); fall back to the
            # citation id for run-imported DBs where that column is empty.
            number = (
                "COALESCE(NULLIF(evidence_number, ''), citation_id)"
                if "evidence_number" in evidence_columns
                else "citation_id"
            )
            row = connection.execute(
                f"SELECT {number} AS number, display_name FROM evidence_source WHERE case_id = ? ORDER BY id DESC LIMIT 1",
                (case_id,),
            ).fetchone()
            if row is not None and not payload["evidence_number"]:
                payload["evidence_number"] = str(row["number"] or "") or None
                payload["evidence_name"] = str(row["display_name"] or "") or None
        finally:
            connection.close()
    except sqlite3.Error as exc:
        payload["error"] = str(exc)
    return payload


def files_with_same_content(store: RunJobStore, run_id: str, path: str) -> dict[str, object]:
    """Files sharing ``path``'s hash: case DB rows, else the files output's duplicate groups."""
    job = get_finished_job(store, run_id)
    database_path, case_id = canonical_run_case(job.summary, run_id)
    payload: dict[str, object] = {"command": "run.related-media", "run_id": run_id, "path": path, "count": 0, "paths": [], "source": "none"}
    normalized = normalize_path_for_db(path)
    if database_path.is_file():
        try:
            connection = sqlite3.connect(f"{database_path.as_uri()}?mode=ro", uri=True)
            try:
                row = connection.execute(
                    "SELECT id, hash_sha256, hash_md5 FROM file_record WHERE case_id = ? AND normalized_path = ? "
                    "AND (COALESCE(hash_sha256, '') != '' OR COALESCE(hash_md5, '') != '') ORDER BY id LIMIT 1",
                    (case_id, normalized),
                ).fetchone()
                if row is not None:
                    column, value = ("hash_sha256", row[1]) if row[1] else ("hash_md5", row[2])
                    others = connection.execute(
                        f"SELECT DISTINCT path, normalized_path FROM file_record WHERE case_id = ? AND lower({column}) = lower(?) "
                        "AND normalized_path != ? ORDER BY path",
                        (case_id, value, normalized),
                    ).fetchall()
                    payload.update(
                        count=len(others),
                        paths=[stored_path(str(item[0]), str(item[1])) for item in others[:RELATED_MEDIA_PATH_LIMIT]],
                        source="case-db",
                        hash_algorithm=column.removeprefix("hash_"),
                        hash=str(value).lower(),
                    )
                    return payload
            finally:
                connection.close()
        except sqlite3.Error:
            pass
    try:
        groups = read_output_key(get_output_path(store, run_id, "files"), "duplicate_content_groups")
    except HTTPException:
        groups = None
    for group in groups if isinstance(groups, list) else []:
        paths = [str(item) for item in group.get("paths") or []] if isinstance(group, dict) else []
        if normalized in {normalize_path_for_db(item) for item in paths}:
            others = [item for item in paths if normalize_path_for_db(item) != normalized]
            payload.update(
                count=max(int(group.get("file_count") or len(paths)) - 1, 0),
                paths=others[:RELATED_MEDIA_PATH_LIMIT],
                source="duplicate_content_groups",
                hash_algorithm="sha256",
                hash=str(group.get("sha256") or ""),
            )
            break
    return payload


def register_row_context_routes(router: APIRouter, store: RunJobStore) -> None:
    """Review history, export context and related files of a run's rows."""

    @router.get("/api/runs/{run_id}/review-history")
    def run_review_history(
        run_id: str,
        collection: str | None = Query(None),
        kind: str | None = Query(None),
        locator: str | None = Query(None),
        target_type: str | None = Query(None),
        target_id: str | None = Query(None),
    ) -> dict[str, object]:
        """Change history of one row's mark (newest first): author, time, note and tags before/after."""
        return review_history(
            store,
            run_id,
            collection=collection,
            kind=kind,
            locator=locator,
            target_type=target_type,
            target_id=target_id,
        )

    @router.get("/api/runs/{run_id}/export-permission", status_code=204, response_class=Response)
    def export_permission(run_id: str) -> Response:
        """The shared case policy checks this route before the console downloads a CSV."""
        return Response(status_code=204, headers={"Cache-Control": "private, no-store"})

    @router.get("/api/runs/{run_id}/export-context")
    def export_context(run_id: str) -> dict[str, object]:
        """Case/evidence numbers for the grid CSV's fixed trailing columns (read-only).

        ``case_number``: ``case_record.case_number`` when the case DB has it (케이스 만들기, E1),
        else null. ``evidence_number``: the newest evidence source's ``evidence_number`` when
        present, else its case-DB citation id (``<prefix>-EVID-<n>``).
        """
        return read_export_context(store, run_id)

    @router.get("/api/runs/{run_id}/related-media")
    def related_media(run_id: str, path: Annotated[EvidencePath, Query(min_length=1)]) -> dict[str, object]:
        """Other files with the same content hash as ``path`` ("관련 미디어 n")."""
        return files_with_same_content(store, run_id, path)
