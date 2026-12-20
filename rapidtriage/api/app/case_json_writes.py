"""What every router that writes ``rapidtriage-case.json`` shares: the write lock and the recorded actor.

WHY: the bookmark routes (``routes_reports``) and the bulk report-inclusion routes (``routes_case_db``)
both load, change and save the same file; neither router imports the other for it.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path

from fastapi import HTTPException

from ...core.case_json_store import locked_case_json
from .helpers import failure_detail, resolve_request_reviewer


@contextmanager
def case_json_write_lock(case_path: Path) -> Iterator[None]:
    """Hold the case JSON's write lock (shared with the CLI and other server processes) for one write.

    WHY: two examiners, or a console and a CLI ``case`` command, editing at once must never drop each
    other's verdict change. A lock that is not free within its timeout, or a pending write a crash
    left that cannot be settled, is a 503 and nothing was written.
    """
    with ExitStack() as stack:
        try:
            stack.enter_context(locked_case_json(case_path))
        except OSError as exc:
            raise HTTPException(
                status_code=503,
                detail=failure_detail(
                    exc, "case.json 쓰기 잠금을 얻지 못해 아무것도 바꾸지 않았습니다.", route="case-json-lock"
                ),
            ) from exc
        yield


def recorded_actor() -> str:
    """Who a report, bundle or bookmark write is recorded under (the server's actor, GAP-5)."""
    return resolve_request_reviewer(None) or "local-user"
