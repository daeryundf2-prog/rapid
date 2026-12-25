"""``cross-case``: indicators and contact values shared between run case databases."""

from __future__ import annotations

import sqlite3
from collections import Counter
from collections.abc import Mapping
from pathlib import Path

from fastapi import HTTPException
from pydantic import Field

from ....core.shared_contacts import CONTACT_KINDS, SAME_VALUE_NOTE
from ..analyses import (
    AnalysisContext,
    AnalysisFailure,
    RunScope,
    atomic_write_json,
    run_scope,
)
from .base import _Options

# --- cross-case -------------------------------------------------------------------------


FILE_KINDS = frozenset({"md5", "sha1", "sha256", "path"})
INDICATOR_KINDS = (*sorted(FILE_KINDS), "artifact", *CONTACT_KINDS)
CONTACT_OCCURRENCE_FIELDS = ("evidence", "artifact_type", "field", "stored_value", "matched_by")


class CrossCaseOptions(_Options):
    case_ids: list[str] = Field(..., min_length=1, max_length=20)
    max_shared: int = Field(500, ge=1, le=5000)


def cross_case_eligibility(job) -> dict[str, object]:
    """Run-list fields for the cross-case dialog (no DB is opened; one ``stat``).

    ``case_db_available``: the run's canonical case DB file exists.
    ``cross_case_eligible``: the run can be picked as a ``case_ids`` entry
    (completed/failed, summary with output dir, case DB present); otherwise
    ``cross_case_ineligible_reason`` says why in Korean (else ``None``).
    """
    from ....core.jobs import confined_run_output_dir
    from ....core.run.persist import CASE_DB_FILE_NAME
    from ..analyses import RUN_READY_STATUSES

    available = False
    reason: str | None = None
    if job.summary is None:
        reason = "처리 작업 요약이 없어 비교할 수 없습니다"
    else:
        try:
            output_dir = confined_run_output_dir(job)
        except PermissionError as exc:
            reason = str(exc)
        except RuntimeError:
            reason = "처리 작업 요약에 출력 디렉터리가 없어 비교할 수 없습니다"
        else:
            try:
                available = (Path(output_dir).expanduser() / CASE_DB_FILE_NAME).is_file()
            except OSError:
                available = False
            if not available:
                reason = "케이스 DB(rapidtriage-case.db)가 없어 비교할 수 없습니다"
    if job.status not in RUN_READY_STATUSES:
        reason = "완료되거나 실패한 처리 작업만 비교할 수 있습니다"
    return {
        "case_db_available": available,
        "cross_case_eligible": reason is None,
        "cross_case_ineligible_reason": reason,
    }


def _run_case_database(store, run_id: str) -> Path:
    from ....core.case_db.run_locator import canonical_run_case

    try:
        scope = run_scope(store, run_id)
    except HTTPException as exc:
        if exc.status_code == 404:
            raise HTTPException(status_code=400, detail=f"케이스(처리 작업)를 찾을 수 없습니다: {run_id}") from exc
        raise HTTPException(status_code=400, detail=f"케이스(처리 작업)가 완료되지 않았습니다: {run_id}") from exc
    database, _case_id = canonical_run_case(scope.summary, run_id)
    if not database.is_file():
        raise HTTPException(status_code=400, detail=f"케이스 DB가 없습니다: {run_id} ({database})")
    return database


class _OccurrenceLocator:
    """Case-DB occurrence (database, case scope, citation id) -> run-output row ``{collection, kind, locator}``.

    Uses the review-map resolver (``RunLocatorIndex.locate``) of the run that
    owns the database, so a cross-case row links straight to the other
    case's files/artifacts row. One read-only connection per database.
    """

    def __init__(self, store, databases: Mapping[str, str]) -> None:
        self.store = store
        self.databases = databases
        self._connections: dict[str, sqlite3.Connection] = {}
        self._indexes: dict[tuple[str, str], object] = {}

    def _index(self, database: str, case_scope: str):
        from ....core.case_db.run_locator import RunLocatorIndex

        key = (database, case_scope)
        if key in self._indexes:
            return self._indexes[key]
        index = None
        run_id = self.databases.get(database)
        try:
            scope = run_scope(self.store, run_id) if run_id else None
            if scope is not None:
                connection = self._connections.get(database)
                if connection is None:
                    connection = sqlite3.connect(f"{Path(database).as_uri()}?mode=ro", uri=True)
                    self._connections[database] = connection
                outputs = scope.summary.get("outputs")
                index = RunLocatorIndex(
                    connection, case_scope, outputs if isinstance(outputs, Mapping) else {}, output_dir=scope.output_dir
                )
        except (HTTPException, sqlite3.Error, OSError, ValueError):
            index = None
        self._indexes[key] = index
        return index

    def locate(self, database: str, case_scope: str, citation_id: str, table: str) -> dict[str, str] | None:
        index = self._index(database, case_scope)
        if index is None or not citation_id:
            return None
        try:
            row = index.connection.execute(  # type: ignore[attr-defined]
                f"SELECT id FROM {table} WHERE citation_id = ? AND case_id = ?", (citation_id, case_scope)
            ).fetchone()
            if row is None:
                return None
            return index.locate(table, str(row[0]))  # type: ignore[attr-defined]
        except sqlite3.Error:
            return None

    def close(self) -> None:
        for connection in self._connections.values():
            connection.close()
        self._connections.clear()


def prepare_cross_case(options: CrossCaseOptions, scope: RunScope) -> dict[str, object]:
    case_ids = [item.strip() for item in options.case_ids if item.strip() and item.strip() != scope.run_id]
    if not case_ids:
        raise HTTPException(status_code=400, detail="비교할 다른 케이스를 하나 이상 선택하세요")
    for run_id in [scope.run_id, *case_ids]:
        _run_case_database(scope.store, run_id)
    return {"case_ids": list(dict.fromkeys(case_ids)), "max_shared": options.max_shared}


def run_cross_case(ctx: AnalysisContext) -> None:
    from ....core.cross_case import CrossCaseError, correlate_case_databases

    options: CrossCaseOptions = ctx.options  # type: ignore[assignment]
    run_ids = [ctx.scope.run_id, *options.case_ids]
    databases = {str(_run_case_database(ctx.scope.store, run_id).resolve()): run_id for run_id in run_ids}
    pair_count = len(databases) * (len(databases) - 1) // 2
    ctx.set_total(pair_count, unit="케이스 쌍", message=f"케이스 {len(databases)}개 비교 중")
    try:
        report = correlate_case_databases(
            [Path(path) for path in databases], max_shared=options.max_shared, check_cancel=ctx.check_cancel
        )
    except (CrossCaseError, OSError) as exc:
        raise AnalysisFailure(f"교차 케이스 비교 실패: {exc}") from exc
    ctx.check_cancel()

    def cases(occurrences: list[Mapping[str, object]]) -> list[str]:
        return sorted({databases.get(str(Path(str(o.get("database"))).resolve()), str(o.get("scope"))) for o in occurrences})

    locator = _OccurrenceLocator(ctx.scope.store, databases)

    def occurrence_rows(occurrences: list[Mapping[str, object]], kind: str) -> list[dict[str, object]]:
        table = "file_record" if kind in FILE_KINDS else "artifact"
        rows: list[dict[str, object]] = []
        for o in occurrences[:20]:
            database = str(Path(str(o.get("database"))).resolve())
            run_id = databases.get(database, "")
            rows.append(
                {
                    "case_id": run_id,
                    # The run to open for this occurrence (same value as case_id, explicit for links).
                    "run_id": run_id or None,
                    "case_scope": o.get("case_id"),
                    "citation_id": o.get("citation_id"),
                    "path": o.get("path"),
                    **{name: o[name] for name in CONTACT_OCCURRENCE_FIELDS if o.get(name) and kind in CONTACT_KINDS},
                    # Row of that run's output (review-map shape) or None when the case DB row
                    # has no run-output locator (e.g. imported from elsewhere).
                    "target": locator.locate(database, str(o.get("case_id") or ""), str(o.get("citation_id") or ""), table),
                }
            )
        return rows

    indicator_counts: Counter[str] = Counter()
    groups = (
        ("shared_hashes", lambda e: (str(e.get("value")), str(e.get("algorithm")))),
        ("shared_paths", lambda e: (str(e.get("normalized_path")), "path")),
        ("shared_artifact_identifiers", lambda e: (f"{e.get('artifact_type')}: {e.get('title')}", "artifact")),
        ("shared_contacts", lambda e: (str(e.get("value")), str(e.get("kind")))),
    )
    try:
        for name, describe in groups:
            for entry in report.get(name) or []:
                ctx.check_cancel()
                indicator, kind = describe(entry)
                indicator_counts[kind] += 1
                occurrences = [o for o in entry.get("occurrences") or [] if isinstance(o, Mapping)]
                ctx.write_row(
                    ctx.row(
                        {
                            "indicator": indicator,
                            "kind": kind,
                            "cases": cases(occurrences),
                            "first_seen": None,
                            "last_seen": None,
                            "occurrence_count": entry.get("occurrence_count"),
                            "scope_count": entry.get("scope_count"),
                            "occurrences": occurrence_rows(occurrences, kind),
                            **(
                                {"common": entry["common"], "evidence_count": entry["evidence_count"], "meaning": SAME_VALUE_NOTE}
                                if kind in CONTACT_KINDS
                                else {}
                            ),
                        }
                    )
                )
    finally:
        locator.close()
    ctx.advance(pair_count)
    atomic_write_json(ctx.directory / "cross-case-correlation.json", report)
    ctx.summary.update(
        {
            "case_ids": run_ids,
            **(report.get("summary") or {}),
            "indicator_counts": dict(indicator_counts),
            "shared_contacts_coverage": report.get("shared_contacts_coverage"),
            "report_hash": report.get("report_hash"),
            "limitation": "케이스 DB에는 지표 시각이 없어 first_seen/last_seen은 비어 있습니다.",
        }
    )
