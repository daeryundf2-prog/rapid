"""Request authentication: host, origin and token checks and the request's actor."""

from __future__ import annotations

import hashlib
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from ....core import telemetry
from ....core.app_log import log_failure
from ....core.crash import new_crash_id, write_crash_report
from ....core.failures import explain_failure
from ....core.user_tokens import (
    TOKENS_FILE_ENV,
    TokenFileWatch,
    configured_tokens_file,
    header_unsendable_token,
)
from ..constants import MUTATING_METHODS
from ..download_log import DownloadLog, RefusedTokens
from ..helpers import (
    CASE_GRANTS_APPLY,
    REQUEST_TOKEN_ACTOR,
    allowed_api_hosts,
    request_host,
    server_actor,
    truthy_env,
)
from .middleware import routed_path


@dataclass(frozen=True)
class ApiAuth:
    """How requests are authenticated: one shared token, per-user tokens, or (both unset) not at all."""

    expected_token: str = field(repr=False)
    user_tokens: TokenFileWatch | None

    @property
    def required(self) -> bool:
        return bool(self.expected_token) or self.user_tokens is not None


def _resolve_auth(auth_token: str | None, require_auth: bool | None, tokens_file: str | Path | None) -> ApiAuth:
    """The authentication of the arguments and environment; conflicting settings refuse to start."""
    auth_disabled = truthy_env("RAPIDTRIAGE_DISABLE_AUTH") or require_auth is False
    if auth_disabled and (auth_token or os.environ.get("RAPIDTRIAGE_AUTH_TOKEN")):
        raise RuntimeError(
            "conflicting authentication settings: RAPIDTRIAGE_DISABLE_AUTH/require_auth=False "
            "cannot be combined with an explicit auth token; refusing to weaken authentication silently"
        )
    configured_token = auth_token or os.environ.get("RAPIDTRIAGE_AUTH_TOKEN") or ""
    if configured_token and header_unsendable_token(configured_token):
        raise RuntimeError(
            "RAPIDTRIAGE_AUTH_TOKEN has surrounding spaces or control characters; an HTTP header cannot carry "
            "them, so no request could ever match it"
        )
    # Per-user tokens (RAPIDTRIAGE_TOKENS_FILE): the token names the request's actor. A shared
    # token next to them would let anyone act unattributed, and no-auth would ignore them.
    # The file is re-read when it changes (a bad edit keeps the last good set).
    tokens_path = configured_tokens_file(tokens_file)
    user_tokens = TokenFileWatch(tokens_path) if tokens_path is not None else None
    if user_tokens is not None and (auth_disabled or configured_token):
        raise RuntimeError(
            f"conflicting authentication settings: {TOKENS_FILE_ENV} cannot be combined with a single "
            "auth token or RAPIDTRIAGE_DISABLE_AUTH; use one per-user token per person"
        )
    expected_token = "" if auth_disabled or user_tokens is not None else configured_token or secrets.token_urlsafe(32)
    return ApiAuth(expected_token, user_tokens)


def _refused_host_or_origin(request: Request) -> JSONResponse | None:
    """403 for an API request whose host, or a write's origin, is not one this server answers for."""
    host = request_host(request.headers.get("host"))
    allowed_hosts = allowed_api_hosts()
    if host not in allowed_hosts:
        return JSONResponse(status_code=403, content={"detail": "RapidTriage API host is not allowed"})
    origin = request.headers.get("origin")
    if origin and request.method.upper() in MUTATING_METHODS:
        origin_host = request_host(origin.split("//", 1)[-1])
        if origin_host and origin_host not in allowed_hosts:
            return JSONResponse(status_code=403, content={"detail": "RapidTriage API origin is not allowed"})
    return None


def _internal_error(request: Request, exc: Exception) -> JSONResponse:
    """500 with the Korean cause, next action and error number, whether or not the crash report can be saved."""
    crash_id = new_crash_id()
    log_failure(exc, f"{crash_id}: {request.method} {request.url.path}")
    try:
        write_crash_report(
            exc,
            crash_id=crash_id,
            context={"component": "web-api", "method": request.method, "path": request.url.path},
        )
    except Exception as report_error:
        log_failure(report_error, f"{crash_id}: the crash report could not be saved")
        saved = False
    else:
        saved = True
    failure = explain_failure(exc)
    note = "" if saved else " 오류 보고서는 저장하지 못했습니다."
    return JSONResponse(
        status_code=500,
        content={
            "detail": f"{failure['cause']} {failure['action']}{note} (오류 번호: {crash_id})",
            "failure": failure,
            "crash_id": crash_id,
            "crash_report_saved": saved,
        },
    )


def _install_auth(api: FastAPI, auth: ApiAuth, downloads: DownloadLog, *, case_grants: bool) -> None:
    """Host, origin and token checks, the request's actor, and a crash report for an unhandled error.

    ``case_grants``: API answers depend on the caller, so no cache may keep them. ``downloads`` records
    each file handed to a per-user token.
    """
    refused_tokens = RefusedTokens()
    user_tokens = auth.user_tokens
    # Header values arrive as latin-1 text: ``encode("latin-1")`` gives back the bytes sent, so a
    # non-ASCII header is a 401, not a TypeError in compare_digest (audit GAP-7). Fixed-length
    # digests, as for per-user tokens.
    expected_digest = hashlib.sha256(auth.expected_token.encode("utf-8", "surrogateescape")).digest()
    # The API schema and its docs pages need the token too when auth is on (audit GAP-8).
    schema_paths = frozenset(
        path for path in (api.openapi_url, api.docs_url, api.swagger_ui_oauth2_redirect_url, api.redoc_url) if path
    )

    @api.middleware("http")
    async def require_auth_token(request: Request, call_next):
        # Console session of this request: the telemetry events it records carry it (F2 funnel).
        telemetry.SESSION_ID.set(request.headers.get("X-RapidTriage-Session"))
        try:
            path = routed_path(request)
            if path.startswith("/api"):
                refused = _refused_host_or_origin(request)
                if refused is not None:
                    return refused
            token_name: str | None = None
            if auth.required and (path.startswith("/api") or path in schema_paths):
                if "token" in request.query_params:
                    return JSONResponse(
                        status_code=401,
                        content={"detail": "query token authentication is disabled; use X-RapidTriage-Token header"},
                    )
                supplied = request.headers.get("X-RapidTriage-Token")
                if user_tokens is not None:
                    # WHY: header text is latin-1 per the HTTP specification; its raw bytes are what the client
                    # sent, so a non-ASCII token is compared byte for byte like the single token below.
                    token_name = user_tokens.actor_for(supplied.encode("latin-1")) if supplied is not None else None
                    authorized = token_name is not None
                else:
                    authorized = supplied is not None and secrets.compare_digest(
                        hashlib.sha256(supplied.encode("latin-1")).digest(), expected_digest
                    )
                if not authorized:
                    if supplied is not None:
                        refused_tokens.note(request.client.host if request.client else "")
                    return JSONResponse(status_code=401, content={"detail": "missing or invalid RapidTriage auth token"})
            # Who acts is the server's call (per-user token, else RAPIDTRIAGE_REVIEWER); every
            # write path reads it through helpers.resolve_request_reviewer / server_actor.
            actor_reset = REQUEST_TOKEN_ACTOR.set(token_name)
            grants_reset = CASE_GRANTS_APPLY.set(case_grants)
            try:
                request.state.actor = server_actor()
                request.state.token_actor = token_name
                response = await call_next(request)
                if case_grants and path.startswith("/api/"):
                    response.headers["Cache-Control"] = "private, no-store"
                if token_name is not None and downloads.covers(request, response.status_code):
                    await run_in_threadpool(downloads.record, request, response.status_code, token_name)
                return response
            finally:
                CASE_GRANTS_APPLY.reset(grants_reset)
                REQUEST_TOKEN_ACTOR.reset(actor_reset)
        except Exception as exc:
            return _internal_error(request, exc)
