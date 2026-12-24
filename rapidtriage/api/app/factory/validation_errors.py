"""Korean answers to request bodies that fail validation."""

from __future__ import annotations

import re

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from ....core.case_db.base import CaseDatabaseBusy, CaseDatabaseError
from ..routes_analyses import korean_body_errors
from ..routes_cases import CASE_FIELD_LABELS

CASE_DATABASE_BUSY = (
    "다른 작업이 이 케이스 DB에 쓰고 있어 저장하지 못했습니다(처리 결과를 케이스 DB에 넣는 중일 수 있습니다). "
    "이번 변경은 저장되지 않았으니, 그 작업이 끝난 뒤 다시 저장하세요."
)
ANALYSIS_POST_PATH = re.compile(r"/api/runs/[^/]+/analyses")
# Review-tool bodies (AXIOM E3) also get Korean 422 messages, the tag batch included.
REVIEW_TOOL_BODY_PATH = re.compile(r"/api/cases/[^/]+/tags(/[^/]+)?|/api/case-db/review-batch")
REVIEW_BATCH_FIELD_LABELS = {
    "database": "케이스 DB(database)",
    "case_id": "케이스(case_id)",
    "targets": "대상(targets)",
    "run_id": "처리 작업(run_id)",
    "tag_ids": "태그(tag_ids)",
    "remove_tag_ids": "뺄 태그(remove_tag_ids)",
    "propagate_by_hash": "같은 해시 전파(propagate_by_hash)",
    "assignee": "담당자(assignee)",
    "priority": "우선순위(priority)",
    "due_at": "기한(due_at)",
    "status": "상태(status)",
    "tags": "태그 이름(tags)",
    "add_tags": "더할 태그 이름(add_tags)",
    "note": "메모(note)",
    "reviewer": "검토자(reviewer)",
    "name": "이름(name)",
    "color_token": "색(color_token)",
    "shortcut": "단축키(shortcut)",
    "description": "설명(description)",
}
ACTION_BODY_PATH = re.compile(r"/api/runs/[^/]+/actions/(select|mark)")
# Case intake routes (AXIOM adoption E1): every validation error in Korean.
CASE_INTAKE_PATH = re.compile(r"/api/cases(/.*)?|/api/runs/[^/]+/(problems|processing-snapshot)")


def _without_surrogates(value: object) -> object:
    """``value`` with lone surrogates backslash-escaped so the JSON response can be encoded."""
    if isinstance(value, str):
        return value.encode("utf-8", "backslashreplace").decode("utf-8")
    if isinstance(value, list):
        return [_without_surrogates(item) for item in value]
    if isinstance(value, dict):
        return {str(_without_surrogates(key)): _without_surrogates(item) for key, item in value.items()}
    return value


def _install_validation_errors(api: FastAPI) -> None:
    """Korean 422 bodies on the analysis, action, review-tool and case intake routes."""

    @api.exception_handler(CaseDatabaseError)
    async def case_database_refusal(request: Request, exc: CaseDatabaseError):
        """A case DB that cannot be opened (newer version, failed upgrade) is an answer, not a crash."""
        return JSONResponse(status_code=422, content={"detail": str(exc)})

    @api.exception_handler(CaseDatabaseBusy)
    async def case_database_busy(request: Request, exc: CaseDatabaseBusy):
        return JSONResponse(status_code=503, content={"detail": CASE_DATABASE_BUSY}, headers={"Retry-After": "30"})

    @api.exception_handler(RequestValidationError)
    async def korean_analysis_body_errors(request: Request, exc: RequestValidationError):
        """Malformed ``POST /analyses`` and action bodies get Korean 422 messages; other routes keep FastAPI's."""
        if REVIEW_TOOL_BODY_PATH.fullmatch(request.url.path):
            return JSONResponse(status_code=422, content={"detail": korean_body_errors(exc.errors(), REVIEW_BATCH_FIELD_LABELS)})
        if request.method == "POST" and (
            ANALYSIS_POST_PATH.fullmatch(request.url.path) or ACTION_BODY_PATH.fullmatch(request.url.path)
        ):
            return JSONResponse(status_code=422, content={"detail": korean_body_errors(exc.errors())})
        if CASE_INTAKE_PATH.fullmatch(request.url.path):
            return JSONResponse(
                status_code=422, content={"detail": korean_body_errors(exc.errors(), CASE_FIELD_LABELS)}
            )
        try:
            return await request_validation_exception_handler(request, exc)
        except UnicodeEncodeError:
            # A lone surrogate in the body (valid JSON escape, invalid text) must stay a 422, not a 500.
            return JSONResponse(status_code=422, content={"detail": _without_surrogates(jsonable_encoder(exc.errors()))})
