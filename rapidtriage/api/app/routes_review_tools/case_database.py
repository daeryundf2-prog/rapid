"""The case database a review-tool request names, and its errors."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

from fastapi import HTTPException

from ....core.case_db import (
    CaseDatabase,
    CaseDatabaseError,
    ReviewToolError,
    apply_schema,
)
from ....core.case_db.run_locator import canonical_run_case
from ....core.jobs import RunJobStore
from ..finished_runs import get_finished_job


def review_tool_http_error(exc: CaseDatabaseError) -> HTTPException:
    status = exc.status if isinstance(exc, ReviewToolError) else 400
    message = str(exc)
    if message.startswith("case not found:"):
        status, message = 404, f"케이스를 찾을 수 없습니다: {message.split(':', 1)[1].strip()}"
    return HTTPException(status_code=status, detail=message)


@contextmanager
def _connection(database: CaseDatabase, case_id: str, *, write: bool = False) -> Iterator[sqlite3.Connection]:
    """``write=True``: write lock before the first read (read-modify-write of marks, R4)."""
    try:
        with database.write_transaction() if write else database.connect() as connection:
            if not write:
                apply_schema(connection)
            if connection.execute("SELECT 1 FROM case_record WHERE case_id = ?", (case_id,)).fetchone() is None:
                raise HTTPException(status_code=404, detail=f"케이스를 찾을 수 없습니다: {case_id}")
            yield connection
    except CaseDatabaseError as exc:
        raise review_tool_http_error(exc) from exc


def missing_case_database() -> HTTPException:
    return HTTPException(status_code=409, detail="케이스 DB 파일을 찾을 수 없습니다. 경로를 확인하세요.")


def case_database_lookup(
    store: RunJobStore,
    open_request_case_database: Callable[[str | Path], CaseDatabase],
    resolve_request_case_db_path: Callable[[str | Path], Path] | None,
) -> Callable[..., CaseDatabase | None]:
    """``lookup(case_id, run_id, database, must_exist=True)``: the case DB a request names, never created here."""

    def existing_database(raw_path: str) -> CaseDatabase:
        """The case DB at an explicit ``database`` path; 409 (nothing created) when there is no file."""
        if resolve_request_case_db_path is not None:
            path = resolve_request_case_db_path(raw_path)
            if not path.is_file():
                raise missing_case_database()
            return open_request_case_database(path)
        return open_request_case_database(raw_path)

    def lookup(case_id: str, run_id: str | None, database: str | None, *, must_exist: bool = True) -> CaseDatabase | None:
        if run_id:
            job = get_finished_job(store, run_id)
            path, canonical = canonical_run_case(job.summary, run_id)
            if case_id != canonical:
                raise HTTPException(status_code=404, detail=f"이 처리 작업의 케이스가 아닙니다: {case_id} (처리 작업의 케이스: {canonical})")
            if not path.is_file():
                if must_exist:
                    raise HTTPException(
                        status_code=409, detail="케이스 DB가 아직 없습니다. 먼저 케이스 DB를 준비하세요 (검토 표시 한 번이면 준비됩니다)."
                    )
                return None
            return open_request_case_database(path)
        if database:
            return existing_database(database)
        raise HTTPException(status_code=422, detail="run_id 또는 database가 필요합니다")

    return lookup
