r"""Evidence paths and texts that are not valid Unicode in requests and answers (rule: :mod:`rapidtriage.core.evidence_text`).

An answer holds the JSON escape ``\ud800``. A URL cannot hold it and pydantic refuses it in a ``str`` field, so a request sends
such a path as its JSON string (:func:`path_argument`), which :data:`EvidencePath` reads.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from functools import wraps
from typing import Annotated

from fastapi import FastAPI
from fastapi._compat import ModelField
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import JSONResponse
from pydantic import AfterValidator
from pydantic_core import PydanticSerializationError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.requests import Request
from starlette.responses import Response

from ...core.evidence_text import JSON_ERRORS, is_invalid_unicode, path_from_argument

EvidencePath = Annotated[str, AfterValidator(path_from_argument)]


class EvidenceJSONResponse(JSONResponse):
    def render(self, content: object) -> bytes:
        return json.dumps(content, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8", JSON_ERRORS)


def _escaping(serialize_json: Callable[..., bytes]) -> Callable[..., bytes]:
    @wraps(serialize_json)
    def serialize(field: ModelField, value: object, **options: object) -> bytes:
        try:
            return serialize_json(field, value, **options)
        except PydanticSerializationError:
            text = json.dumps(field.serialize(value, mode="json", **options), ensure_ascii=False, separators=(",", ":"))
            if not is_invalid_unicode(text):
                raise
            return text.encode("utf-8", JSON_ERRORS)

    return serialize


# WHY: an evidence path can hold a lone surrogate. FastAPI serializes each route's ModelField with pydantic's strict
# UTF-8 encoder, and a custom response class would leave that encoder (six times slower).
if hasattr(ModelField, "serialize_json"):
    ModelField.serialize_json = _escaping(ModelField.serialize_json)
    DEFAULT_RESPONSE: dict[str, type[JSONResponse]] = {}
else:
    DEFAULT_RESPONSE = {"default_response_class": EvidenceJSONResponse}


def install_evidence_errors(api: FastAPI) -> None:
    @api.exception_handler(StarletteHTTPException)
    async def evidence_http_error(request: Request, exc: StarletteHTTPException) -> Response:
        """FastAPI's own answer; a refused path in ``detail`` may hold a lone surrogate."""
        if exc.status_code in {204, 205, 304}:
            return await http_exception_handler(request, exc)
        return EvidenceJSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=getattr(exc, "headers", None))
