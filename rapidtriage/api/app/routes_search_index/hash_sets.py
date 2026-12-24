"""Hash set routes and the upload forms they accept."""

from __future__ import annotations

import email.policy
import json

from fastapi import APIRouter, HTTPException, Query, Request
from starlette.concurrency import run_in_threadpool

from ....core.search_index.hashsets import (
    LABELS,
    MAX_UPLOAD_BYTES,
    HashSetError,
    create_hash_set,
    delete_hash_set,
    list_hash_sets,
    read_hash_set,
)
from ..helpers import resolve_request_reviewer
from .bodies import HashSetJsonBody


def _parse_multipart(body: bytes, content_type: str) -> dict[str, tuple[bytes, str]]:
    """``multipart/form-data`` -> ``{field: (bytes, filename)}`` (stdlib email parser)."""
    message = email.parser.BytesParser(policy=email.policy.HTTP).parsebytes(
        b"Content-Type: " + content_type.encode("latin-1") + b"\r\nMIME-Version: 1.0\r\n\r\n" + body
    )
    fields: dict[str, tuple[bytes, str]] = {}
    if not message.is_multipart():
        raise HTTPException(status_code=400, detail="multipart 본문을 해석할 수 없습니다")
    for part in message.iter_parts():
        name = part.get_param("name", header="content-disposition")
        if not name:
            continue
        payload = part.get_payload(decode=True) or b""
        fields[str(name)] = (payload, str(part.get_filename() or ""))
    return fields


async def _read_upload(request: Request) -> bytes:
    """The request body; 413 as soon as its declared or received size is over the upload limit."""
    declared = request.headers.get("content-length")
    if declared and declared.isascii() and declared.isdigit() and int(declared) > MAX_UPLOAD_BYTES + 64 * 1024:
        raise HTTPException(status_code=413, detail="해시 세트 파일이 너무 큽니다(최대 50 MB)")
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > MAX_UPLOAD_BYTES + 64 * 1024:
            raise HTTPException(status_code=413, detail="해시 세트 파일이 너무 큽니다(최대 50 MB)")
        chunks.append(chunk)
    return b"".join(chunks)


def _upload_fields(
    raw: bytes, content_type: str, name: str | None, label: str, filename: str
) -> tuple[str | None, str, str, bytes]:
    """``(name, label, filename, data)`` of a JSON, multipart or raw body; the query values fill the gaps."""
    if content_type.startswith("application/json"):
        try:
            body = HashSetJsonBody.model_validate(json.loads(raw.decode("utf-8")))
        except (ValueError, UnicodeDecodeError) as exc:
            raise HTTPException(status_code=400, detail=f"요청 본문이 올바른 해시 세트 JSON이 아닙니다: {exc}") from exc
        return body.name, body.label, body.filename, body.lines.encode("utf-8", "surrogatepass")
    if content_type.startswith("multipart/form-data"):
        fields = _parse_multipart(raw, content_type)
        if "file" not in fields:
            raise HTTPException(status_code=400, detail="multipart 본문에 file 항목이 없습니다")
        data, filename = fields["file"]
        name = (fields.get("name", (b"", ""))[0].decode("utf-8", "replace").strip() or name or filename or "").strip()
        label = fields.get("label", (label.encode("utf-8", "surrogatepass"), ""))[0].decode("utf-8", "replace").strip() or label
        return name, label, filename, data
    return name, label, filename, raw


async def store_uploaded_hash_set(
    request: Request, name: str | None, label: str, filename: str
) -> dict[str, object]:
    """Read the upload in any of its accepted forms and store it as a hash set."""
    raw = await _read_upload(request)
    name, label, filename, data = _upload_fields(raw, request.headers.get("content-type", ""), name, label, filename)
    uploaded_by = resolve_request_reviewer(None) or "local-user"
    try:
        return await run_in_threadpool(
            create_hash_set, name=name or filename or "", label=label, data=data, filename=filename, uploaded_by=uploaded_by
        )
    except HashSetError as exc:
        raise HTTPException(status_code=exc.status, detail=str(exc)) from exc


def register_hash_set_routes(router: APIRouter) -> None:
    """Hash sets."""

    @router.get("/api/hash-sets")
    def get_hash_sets() -> dict[str, object]:
        return {"hash_sets": list_hash_sets()}

    @router.get("/api/hash-sets/{hash_set_id}")
    def get_hash_set(hash_set_id: str) -> dict[str, object]:
        try:
            return read_hash_set(hash_set_id)
        except HashSetError as exc:
            raise HTTPException(status_code=exc.status, detail=str(exc)) from exc

    @router.delete("/api/hash-sets/{hash_set_id}", status_code=204)
    def remove_hash_set(hash_set_id: str) -> None:
        try:
            delete_hash_set(hash_set_id, deleted_by=resolve_request_reviewer(None) or "local-user")
        except HashSetError as exc:
            raise HTTPException(status_code=exc.status, detail=str(exc)) from exc

    @router.post(
        "/api/hash-sets",
        status_code=201,
        openapi_extra={
            "requestBody": {
                "content": {
                    "application/json": {"schema": HashSetJsonBody.model_json_schema()},
                    "multipart/form-data": {"schema": {"type": "object", "properties": {"file": {"type": "string", "format": "binary"}, "name": {"type": "string"}, "label": {"type": "string", "enum": list(LABELS)}}}},
                    "text/plain": {"schema": {"type": "string"}},
                    "text/csv": {"schema": {"type": "string"}},
                }
            }
        },
    )
    async def upload_hash_set(
        request: Request,
        name: str | None = Query(default=None, max_length=200),
        label: str = Query(default="custom", max_length=16),
        filename: str = Query(default="", max_length=200),
    ) -> dict[str, object]:
        """``{name, label, lines}`` JSON, ``multipart/form-data`` (``file`` + ``name``/``label``) or a raw text/CSV body (``?name=&label=&filename=``); <= 50 MB."""
        return await store_uploaded_hash_set(request, name, label, filename)
