"""Case tag routes."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

from ....core.case_db import (
    CaseDatabase,
    CaseDatabaseError,
    create_case_tag,
    delete_case_tag,
    list_case_tags,
    update_case_tag,
)
from ....core.case_db.review_schema import COLOR_TOKEN_LABELS, COLOR_TOKENS
from ..helpers import resolve_request_reviewer
from .case_database import _connection, review_tool_http_error


class CaseTagCreateRequest(BaseModel):
    name: Any = None
    color_token: Any = None
    shortcut: Any = None
    description: Any = ""
    created_by: str | None = None


class CaseTagUpdateRequest(BaseModel):
    """Only the fields present in the body change; ``shortcut: null`` clears the key."""

    name: Any = None
    color_token: Any = None
    shortcut: Any = None
    description: Any = None
    actor: str | None = None


def register_tag_routes(router: APIRouter, case_database: Callable[..., CaseDatabase | None]) -> None:
    """Review tags of a case."""

    @router.get("/api/cases/{case_id}/tags")
    def list_tags(
        case_id: str,
        run_id: str | None = Query(None),
        database: str | None = Query(None),
        include_deleted: bool = Query(False),
    ) -> dict[str, object]:
        """Tags of the case with live mark counts; ``exists: false`` before the run has a case DB."""
        opened = case_database(case_id, run_id, database, must_exist=False)
        payload: dict[str, object] = {
            "command": "case.tags",
            "case_id": case_id,
            "exists": opened is not None,
            "color_tokens": [{"token": token, "label": COLOR_TOKEN_LABELS[token]} for token in COLOR_TOKENS],
            "tags": [],
        }
        if opened is None:
            return payload
        with _connection(opened, case_id) as connection:
            payload["tags"] = list_case_tags(connection, case_id, include_deleted=include_deleted)
        payload["database"] = str(opened.path)
        return payload

    @router.post("/api/cases/{case_id}/tags", status_code=201)
    def create_tag(
        case_id: str,
        request: CaseTagCreateRequest,
        run_id: str | None = Query(None),
        database: str | None = Query(None),
    ) -> dict[str, object]:
        opened = case_database(case_id, run_id, database)
        assert opened is not None
        with _connection(opened, case_id) as connection:
            try:
                tag = create_case_tag(
                    connection,
                    case_id,
                    name=request.name,
                    color_token=request.color_token,
                    shortcut=request.shortcut,
                    description=request.description,
                    actor=resolve_request_reviewer(request.created_by) or "local-user",
                )
            except CaseDatabaseError as exc:
                raise review_tool_http_error(exc) from exc
        return {"command": "case.tags.create", "tag": tag}

    @router.patch("/api/cases/{case_id}/tags/{tag_id}")
    def update_tag(
        case_id: str,
        tag_id: int,
        request: CaseTagUpdateRequest,
        run_id: str | None = Query(None),
        database: str | None = Query(None),
    ) -> dict[str, object]:
        opened = case_database(case_id, run_id, database)
        assert opened is not None
        fields = {key: getattr(request, key) for key in ("name", "color_token", "shortcut", "description") if key in request.model_fields_set}
        if not fields:
            raise HTTPException(status_code=422, detail="바꿀 항목(name, color_token, shortcut, description)이 없습니다")
        with _connection(opened, case_id) as connection:
            try:
                tag = update_case_tag(
                    connection, case_id, tag_id, actor=resolve_request_reviewer(request.actor) or "local-user", **fields
                )
            except CaseDatabaseError as exc:
                raise review_tool_http_error(exc) from exc
        return {"command": "case.tags.update", "tag": tag}

    @router.delete("/api/cases/{case_id}/tags/{tag_id}")
    def delete_tag(
        case_id: str,
        tag_id: int,
        run_id: str | None = Query(None),
        database: str | None = Query(None),
        actor: str | None = Query(None),
    ) -> dict[str, object]:
        """Soft delete: the tag keeps its row (``deleted_at``), leaves every mark and frees its key."""
        opened = case_database(case_id, run_id, database)
        assert opened is not None
        # Write lock before reading the marks that carry the tag: a concurrent add_tags is not overwritten.
        with _connection(opened, case_id, write=True) as connection:
            try:
                tag = delete_case_tag(connection, case_id, tag_id, actor=resolve_request_reviewer(actor) or "local-user")
            except CaseDatabaseError as exc:
                raise review_tool_http_error(exc) from exc
        return {"command": "case.tags.delete", "tag": tag, "removed_from_marks": tag.get("removed_from_marks", 0)}
