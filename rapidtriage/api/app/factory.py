from __future__ import annotations

import asyncio
import base64
import functools
import gzip
import hashlib
import itertools
import mimetypes
import os
import re
import secrets
import time
from collections.abc import AsyncIterator, Callable, Iterable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path

from fastapi import Depends, FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from ...core import telemetry
from ...core.case_access_policy import CASE_ACCESS_ENV
from ...core.case_db import CaseDatabase, open_case_database
from ...core.crash import write_crash_report
from ...core.e01_lazy import ensure_lazy_trees_below
from ...core.jobs import RunJobStore, default_job_store
from ...core.user_tokens import (
    TOKENS_FILE_ENV,
    TokenFileWatch,
    configured_tokens_file,
    header_unsendable_token,
)
from .analyses import ANALYSIS_RUNNER, TERMINAL_HOOKS, AnalysisOwner
from .body_limit import HASH_SET_UPLOAD_MAX_BYTES, RequestBodyLimit, max_body_bytes
from .case_access import case_access_dependency
from .case_workspace import CaseWorkspace, run_output_write_problem
from .constants import MUTATING_METHODS
from .helpers import (
    REQUEST_TOKEN_ACTOR,
    allowed_api_hosts,
    job_output_dir,
    request_host,
    resolve_case_catalog_path,
    resolve_case_db_path,
    server_actor,
    token_actor,
    truthy_env,
)
from .routes_actions import build_actions_router
from .routes_analyses import build_analyses_router, korean_body_errors
from .routes_case_db import build_case_db_router
from .routes_cases import CASE_FIELD_LABELS, build_cases_router
from .routes_derived import build_derived_router
from .routes_explorers import build_explorers_router
from .routes_flags import build_flags_router
from .routes_installed_programs import build_installed_programs_router
from .routes_ioc import build_ioc_router
from .routes_media import build_media_router
from .routes_memory import build_memory_router
from .routes_meta import build_meta_router
from .routes_reports import build_reports_router
from .routes_review_tools import build_review_tools_router
from .routes_run_plan import build_run_plan_router
from .routes_runs import build_runs_router
from .routes_search import build_search_router
from .routes_search_index import build_search_index_router
from .routes_telemetry import build_telemetry_router
from .routes_user_activity import build_user_activity_router
from .run_wait import RunWaits, chain_stop_signals
from .search_index_service import (
    auto_build_on_completion,
    auto_incremental_after_analysis,
)

# Console pages are revalidated on every load: index.html names the hashed bundle, and a page
# kept by heuristic caching (ETag/Last-Modified only) kept loading the previous build after an
# update. The hashed assets themselves stay cacheable.
HTML_CACHE_CONTROL = "no-cache"
WEB_STATIC_DIR = Path(__file__).resolve().parents[2] / "web" / "static"


# Text assets (the console bundle: ~1.8 MB of JS raw, ~0.5 MB gzipped) go out gzip-encoded when
# the client accepts it. Compressed bodies are cached per file version; the file set is the fixed
# bundle, so the cache stays small.
COMPRESSIBLE_TYPES = ("text/", "application/javascript", "application/json", "image/svg+xml")
COMPRESS_MIN_BYTES = 1024


def accepts_gzip(accept_encoding: str) -> bool:
    for part in accept_encoding.split(","):
        coding, _, params = part.strip().partition(";")
        if coding.strip().lower() not in ("gzip", "*"):
            continue
        quality = params.strip().lower()
        if quality.startswith("q="):
            try:
                return float(quality[2:]) > 0
            except ValueError:
                return False
        return True
    return False


@functools.lru_cache(maxsize=256)
def _gzipped(path: str, mtime_ns: int, size: int) -> bytes:
    del mtime_ns, size  # cache key only: a rebuilt file gets a new entry
    return gzip.compress(Path(path).read_bytes(), compresslevel=6, mtime=0)


# WHY: each directive names what the bundle loads: hashed assets and fonts from the server,
# evidence images/media/PDFs as blob: URLs (small SVGs and CSS icons as data: URLs), the PDF in a
# blob: iframe, and no workers. Styles come only from the bundle's stylesheets; React and the
# panel library set styles through the CSSOM, which per the CSP specification style-src does not
# govern. frame-ancestors is 'self', not 'none': per the CSP specification a blob: document
# inherits its creator's policy, and public Safari reports say Safari then enforces that inherited
# frame-ancestors on the blob: PDF iframe, so 'none' renders the evidence PDF preview blank (not
# reproduced in Safari here). Every other response keeps frame-ancestors 'none'.
CONSOLE_CSP_DIRECTIVES = (
    "default-src 'self'",
    "script-src 'self'{script_hashes}",
    "style-src 'self'",
    "img-src 'self' data: blob:",
    "media-src 'self' blob:",
    "font-src 'self' data:",
    "connect-src 'self'",
    "frame-src blob:",
    "worker-src 'none'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'self'",
)
# WHY: matches the console's frame-ancestors 'self' for browsers that read only X-Frame-Options
# (the CSP specification has frame-ancestors take precedence where both are present).
CONSOLE_FRAME_OPTIONS = "SAMEORIGIN"
_INLINE_SCRIPT = re.compile(rb"<script\b([^>]*)>(.*?)</script\s*>", re.IGNORECASE | re.DOTALL)
_SRC_ATTRIBUTE = re.compile(rb"(?:^|\s)src\s*=", re.IGNORECASE)


@functools.lru_cache(maxsize=8)
def _console_csp(path: str, mtime_ns: int, size: int) -> str:
    del mtime_ns, size
    hashes = []
    for match in _INLINE_SCRIPT.finditer(Path(path).read_bytes()):
        if _SRC_ATTRIBUTE.search(match.group(1)):
            continue
        # WHY: per the HTML and CSP specifications the hash covers the script text after the
        # parser turns CR LF / CR into LF, so a CRLF checkout must hash the same bytes.
        body = match.group(2).replace(b"\r\n", b"\n").replace(b"\r", b"\n")
        hashes.append(f" 'sha256-{base64.b64encode(hashlib.sha256(body).digest()).decode('ascii')}'")
    return "; ".join(CONSOLE_CSP_DIRECTIVES).replace("{script_hashes}", "".join(hashes))


def console_content_security_policy(page: Path) -> str:
    """The CSP for a console HTML page: its inline scripts admitted by hash, read from the page served."""
    stat = page.stat()
    return _console_csp(str(page), stat.st_mtime_ns, stat.st_size)


class ConsoleStaticFiles(StaticFiles):
    """StaticFiles that marks HTML ``Cache-Control: no-cache`` and gzips text assets."""

    async def get_response(self, path: str, scope):  # type: ignore[no-untyped-def]
        response = await super().get_response(path, scope)
        if response.headers.get("content-type", "").startswith("text/html"):
            response.headers["Cache-Control"] = HTML_CACHE_CONTROL
        return response

    def file_response(self, full_path, stat_result, scope, status_code=200):  # type: ignore[no-untyped-def]
        response = super().file_response(full_path, stat_result, scope, status_code)
        # From the path, as FileResponse does: a 304 carries no Content-Type but still needs Vary.
        content_type = mimetypes.guess_type(str(full_path))[0] or ""
        if content_type == "text/html":
            # WHY: a 304 updates the cached response's headers (HTTP caching specification), so it
            # must carry the page's policy too, not the frame-ancestors-only default.
            response.headers["Content-Security-Policy"] = console_content_security_policy(Path(full_path))
            response.headers["X-Frame-Options"] = CONSOLE_FRAME_OPTIONS
        if not content_type.startswith(COMPRESSIBLE_TYPES):
            return response
        response.headers["Vary"] = "Accept-Encoding"
        request_headers = Headers(scope=scope)
        if (
            not isinstance(response, FileResponse)
            or status_code != 200
            or stat_result.st_size < COMPRESS_MIN_BYTES
            or "range" in request_headers
            or not accepts_gzip(request_headers.get("accept-encoding", ""))
        ):
            return response
        headers = {
            key: value
            for key, value in response.headers.items()
            if key not in ("content-length", "accept-ranges", "etag")
        }
        headers["Content-Encoding"] = "gzip"
        # Weak: the gzip body is another representation, but If-None-Match (W/ stripped by
        # StaticFiles) still revalidates it against the file's ETag.
        headers["ETag"] = f'W/{response.headers["etag"]}'
        body = _gzipped(str(full_path), stat_result.st_mtime_ns, stat_result.st_size)
        return Response(body, status_code=status_code, headers=headers)


# WHY: console HTML pages set their own full policy (console_content_security_policy) and
# X-Frame-Options (CONSOLE_FRAME_OPTIONS), which the setdefault below keeps; every other response
# (JSON, assets, downloaded evidence bytes) runs no page script, so it only needs framing denied,
# per the CSP specification.
SECURITY_HEADERS = (
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("X-Frame-Options", "DENY"),
    ("Content-Security-Policy", "frame-ancestors 'none'"),
)


class SecurityHeaders:
    """Add ``SECURITY_HEADERS`` to every HTTP response that does not set them itself."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                # WHY: the ASGI specification makes "headers" optional in http.response.start.
                message.setdefault("headers", [])
                headers = MutableHeaders(scope=message)
                for name, value in SECURITY_HEADERS:
                    headers.setdefault(name, value)
            await send(message)

        await self.app(scope, receive, send_with_headers)


# WHY: event:api.latency's schema (approved-p0.json, H-B6) wants a route_group, not the request
# path; this is a coarse grouping of the route files under rapidtriage/api/app/routes_*.py --
# approximate on purpose (the proposal's own route_group list is itself a rough bucketing).
# "telemetry" is excluded entirely below to avoid a feedback loop (telemetry recording its own
# write latency).
_ROUTE_GROUP_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"/api/runs/[^/]+/analyses(/.*)?|/api/analyses(/.*)?"), "analyses"),
    (re.compile(r"/api/(search|search-index)(/.*)?"), "search"),
    (re.compile(r"/api/(case-db|media|ioc|installed-programs|explorers|memory)(/.*)?"), "source"),
    (re.compile(r"/api/reports(/.*)?"), "reports"),
    (re.compile(r"/api/(review-tools|flags|user-activity)(/.*)?"), "review"),
    (re.compile(r"/api/cases(/.*)?"), "cases"),
    (re.compile(r"/api/runs(/.*)?"), "runs"),
)
# WHY: a grid scroll fires many /api requests a second; the proposal asks for a sampled/rate-
# limited record rather than one row per request, not a change to this event's schema. A fixed
# 1-in-N counter (not randomness) keeps the first request of every app instance always recorded
# and the choice reproducible in tests; N=5 keeps the local log small while still giving every
# route_group samples within a session.
API_LATENCY_SAMPLE_EVERY = 5


def _route_group(path: str) -> str:
    for pattern, group in _ROUTE_GROUP_PATTERNS:
        if pattern.fullmatch(path):
            return group
    return "other"


ANALYSIS_POST_PATH = re.compile(r"/api/runs/[^/]+/analyses")
# Review-tool bodies (AXIOM E3) also get Korean 422 messages, the tag batch included.
REVIEW_TOOL_BODY_PATH = re.compile(r"/api/cases/[^/]+/(tags(/[^/]+)?|histogram-baselines)|/api/case-db/review-batch")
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
# Case intake routes (AXIOM adoption E1): every validation error in Korean.
CASE_INTAKE_PATH = re.compile(r"/api/cases(/.*)?|/api/runs/[^/]+/(problems|processing-snapshot)")
# Mutating run sub-routes write into the run's output folder (extract, notes,
# reports, bookmarks, analyses, search history...). Cancelling only stops work;
# retry checks its own paths (``check_retry_paths``).
RUN_WRITE_PATH = re.compile(r"/api/runs/(?P<run_id>[^/]+)/(?P<rest>.+)")
RUN_WRITE_EXEMPT = re.compile(r"cancel|retry|analyses/[^/]+/cancel")
# GET run sub-routes that also write into the run's output folder: deliverables
# (and their audit records) regenerated on download, the extract zip. The
# thumbnail cache is skipped instead (``routes_media``).
RUN_GET_WRITE = re.compile(
    r"submission-manifest(/file)?|validation-package(/file)?|case-report/file(/[^/]+)?|reviewer-bundle/file|extract/[^/]+/file"
)


def _without_surrogates(value: object) -> object:
    """``value`` with lone surrogates backslash-escaped so the JSON response can be encoded."""
    if isinstance(value, str):
        return value.encode("utf-8", "backslashreplace").decode("utf-8")
    if isinstance(value, list):
        return [_without_surrogates(item) for item in value]
    if isinstance(value, dict):
        return {str(_without_surrogates(key)): _without_surrogates(item) for key, item in value.items()}
    return value


def _lifespan(
    store: RunJobStore, analysis_owner: AnalysisOwner, run_waits: RunWaits
) -> Callable[[FastAPI], AbstractAsyncContextManager[None]]:
    """The app's startup and shutdown work."""

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        # SIGTERM / Ctrl-C answers the waiting ``wait: true`` requests at once (the signal
        # handler only schedules the release on this loop), so the server stops in seconds.
        loop = asyncio.get_running_loop()
        restore_signals = chain_stop_signals(lambda: loop.call_soon_threadsafe(run_waits.release_all))
        # WHY: on-demand E01 trees read evidence from the image only while a provider serves them; restart one per earlier run.
        for job in store.list():
            output_dir = job_output_dir(job)
            if output_dir is not None and output_dir.is_dir():
                ensure_lazy_trees_below(output_dir)
        try:
            yield
        finally:
            restore_signals()
        # Shutdown: queued runs never start (interrupted); cancel this app's running analyses at
        # their next unit, drop its queued ones.
        store.interrupt_queued()
        ANALYSIS_RUNNER.shutdown(owner=analysis_owner)

    return lifespan


def _install_validation_errors(api: FastAPI) -> None:
    """Korean 422 bodies on the analysis, review-tool and case intake routes."""

    @api.exception_handler(RequestValidationError)
    async def korean_analysis_body_errors(request: Request, exc: RequestValidationError):
        """Malformed ``POST /analyses`` bodies get Korean 422 messages; other routes keep FastAPI's."""
        if REVIEW_TOOL_BODY_PATH.fullmatch(request.url.path):
            return JSONResponse(status_code=422, content={"detail": korean_body_errors(exc.errors(), REVIEW_BATCH_FIELD_LABELS)})
        if request.method == "POST" and ANALYSIS_POST_PATH.fullmatch(request.url.path):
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


def _install_run_write_guard(api: FastAPI, store: RunJobStore) -> None:
    @api.middleware("http")
    async def refuse_run_writes_outside_output_roots(request: Request, call_next):
        """403 for a write into a run output folder outside the output roots or inside an evidence root.

        Runs registered before the server roots were set, or imported from an
        evidence folder, otherwise keep writing into the evidence (review F2), also
        through the GET routes that regenerate a file (#91 re-review B4).
        Registered before the auth middleware, so it runs after it.
        """
        match = RUN_WRITE_PATH.fullmatch(request.url.path)
        method = request.method.upper()
        if match is not None and (
            (method in MUTATING_METHODS and not RUN_WRITE_EXEMPT.fullmatch(match["rest"]))
            or (method in {"GET", "HEAD"} and RUN_GET_WRITE.fullmatch(match["rest"]))
        ):
            try:
                output_dir = store.get(match["run_id"]).output_dir()
            except KeyError:
                output_dir = None  # the route answers 404
            problem = run_output_write_problem(output_dir) if output_dir is not None else None
            if problem is not None:
                return JSONResponse(status_code=403, content={"detail": problem})
        return await call_next(request)


def _install_latency_telemetry(api: FastAPI) -> None:
    # WHY: api_latency's sampling counter (its schema stays untouched by this) must not leak
    # across apps, so it is per-app-instance; otherwise two apps in one test process, or a
    # restarted app, would share a counter.
    api.state.api_latency_sample_counter = itertools.count()

    @api.middleware("http")
    async def record_api_latency(request: Request, call_next):
        """``api_latency`` for a sampled fraction of ``/api/*`` requests (never ``/api/telemetry/*``,
        never the request path itself): route group, latency bucket, status class (H-B6)."""
        path = request.url.path
        if not path.startswith("/api") or path.startswith("/api/telemetry"):
            return await call_next(request)
        if next(api.state.api_latency_sample_counter) % API_LATENCY_SAMPLE_EVERY != 0:
            return await call_next(request)
        started = time.monotonic()
        response = await call_next(request)
        telemetry.record(
            "api_latency",
            {
                "route_group": _route_group(path),
                "latency_bucket": telemetry.latency_bucket((time.monotonic() - started) * 1000),
                "status_class": f"{response.status_code // 100}xx",
            },
        )
        return response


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


def _install_auth(api: FastAPI, auth: ApiAuth, *, private_responses: bool) -> None:
    """Host, origin and token checks, the request's actor, and a crash report for an unhandled error.

    ``private_responses``: API answers depend on the caller, so no cache may keep them.
    """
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
            if request.url.path.startswith("/api"):
                refused = _refused_host_or_origin(request)
                if refused is not None:
                    return refused
            token_name: str | None = None
            path = request.url.path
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
                    return JSONResponse(status_code=401, content={"detail": "missing or invalid RapidTriage auth token"})
            # Who acts is the server's call (per-user token, else RAPIDTRIAGE_REVIEWER); every
            # write path reads it through helpers.resolve_request_reviewer / server_actor.
            actor_reset = REQUEST_TOKEN_ACTOR.set(token_name)
            try:
                request.state.actor = server_actor()
                request.state.token_actor = token_name
                response = await call_next(request)
                if private_responses and path.startswith("/api/"):
                    response.headers["Cache-Control"] = "private, no-store"
                return response
            finally:
                REQUEST_TOKEN_ACTOR.reset(actor_reset)
        except Exception as exc:
            report = write_crash_report(
                exc,
                context={
                    "component": "web-api",
                    "method": request.method,
                    "path": request.url.path,
                },
            )
            return JSONResponse(
                status_code=500,
                content={
                    "detail": "internal RapidTriage error; local crash report written",
                    "crash_id": report["crash_id"],
                },
            )


def _include_routers(
    api: FastAPI,
    store: RunJobStore,
    *,
    case_workspace: CaseWorkspace,
    analysis_owner: AnalysisOwner,
    run_waits: RunWaits,
    case_db_roots: frozenset[str | Path],
) -> None:
    def open_request_case_database(raw_path: str | Path) -> CaseDatabase:
        return open_case_database(resolve_case_db_path(store, raw_path, case_db_roots))

    def resolve_request_catalog_path(raw_path: str | Path) -> Path:
        return resolve_case_catalog_path(store, raw_path, case_db_roots)

    api.include_router(build_meta_router(store))
    case_db_router = build_case_db_router(store, open_request_case_database, resolve_request_catalog_path)
    api.include_router(case_db_router)
    api.include_router(build_actions_router(store, case_db_router))
    api.include_router(build_memory_router(store, case_db_router, case_workspace))
    api.include_router(build_runs_router(store, run_waits))
    api.include_router(build_run_plan_router(store))
    api.include_router(build_cases_router(store, case_workspace, run_waits))
    api.include_router(build_flags_router(store))
    api.include_router(build_derived_router(store))
    api.include_router(build_user_activity_router(store))
    api.include_router(build_installed_programs_router(store))
    api.include_router(build_explorers_router(store))
    api.include_router(build_analyses_router(store, owner=analysis_owner))
    api.include_router(build_ioc_router(store))
    api.include_router(build_media_router(store))
    api.include_router(build_search_router(store))
    api.include_router(build_search_index_router(store, owner=analysis_owner))
    api.include_router(build_reports_router(store, owner=analysis_owner))
    api.include_router(build_telemetry_router(store))
    api.include_router(
        build_review_tools_router(
            store,
            open_request_case_database,
            lambda raw_path: resolve_case_db_path(store, raw_path, case_db_roots),
        )
    )


def _register_whoami(api: FastAPI, *, per_user_tokens: bool) -> None:
    @api.get("/api/whoami")
    def whoami() -> dict[str, object]:
        """The name this server records for the caller's writes (never the token).

        ``source``: ``token`` (per-user token), ``env`` (``RAPIDTRIAGE_REVIEWER``) or ``None``
        when the server names nobody (writes then fall back to the request's name or ``local-user``).
        """
        actor = server_actor()
        source = "token" if token_actor() else "env" if actor else None
        return {"actor": actor, "source": source, "per_user_tokens": per_user_tokens}


def _mount_console(api: FastAPI) -> None:
    """Serve the built console at ``/v2`` and ``/`` when it is there."""
    v2_dir = WEB_STATIC_DIR / "v2"
    if v2_dir.is_dir():
        api.mount("/v2", ConsoleStaticFiles(directory=v2_dir, html=True), name="rapidtriage-v2")

        @api.get("/", include_in_schema=False)
        def index() -> FileResponse:
            page = v2_dir / "index.html"
            return FileResponse(
                page,
                headers={
                    "Cache-Control": HTML_CACHE_CONTROL,
                    "Content-Security-Policy": console_content_security_policy(page),
                    "X-Frame-Options": CONSOLE_FRAME_OPTIONS,
                },
            )

        @api.get("/favicon.ico", include_in_schema=False)
        def favicon() -> FileResponse:
            return FileResponse(WEB_STATIC_DIR / "favicon.svg", media_type="image/svg+xml")


def create_app(
    job_store: RunJobStore | None = None,
    auth_token: str | None = None,
    require_auth: bool | None = None,
    case_db_roots: Iterable[str | Path] | None = None,
    auto_search_index: bool = False,
    cases_db_path: str | Path | None = None,
    tokens_file: str | Path | None = None,
) -> FastAPI:
    store = job_store or default_job_store
    # Workspace case DB (cases, evidence, notes, processing snapshots); opened on first use.
    case_workspace = CaseWorkspace(store, Path(cases_db_path) if cases_db_path else None)
    # Identifies this app's analyses in the process-wide runner.
    analysis_owner = AnalysisOwner(auto_search_index=auto_search_index)
    run_waits = RunWaits()
    # WHY: FastAPI's native OpenTelemetry logs exception messages and tracebacks (evidence paths)
    # and FASTAPI_OTEL_AUTO_CONFIGURE=true would add OTLP exporters; explicit off overrides both.
    api = FastAPI(
        title="rapidtriage local API",
        version="0.2.0",
        lifespan=_lifespan(store, analysis_owner, run_waits),
        telemetry={"tracing": False, "metrics": False, "logs": False, "operation_spans": False, "auto_configure": False},
    )
    api.state.analysis_owner = analysis_owner
    api.state.run_waits = run_waits
    api.state.case_workspace = case_workspace
    if auto_search_index:
        # WHY: a finished analysis's persisted checkpoint contributes its confirmed evidence rows.
        store.set_completion_hook(
            "search-index", lambda run_store, job: auto_build_on_completion(run_store, job, owner=analysis_owner)
        )
        if auto_incremental_after_analysis not in TERMINAL_HOOKS:
            TERMINAL_HOOKS.append(auto_incremental_after_analysis)

    _install_validation_errors(api)
    auth = _resolve_auth(auth_token, require_auth, tokens_file)
    case_access_path = os.environ.get(CASE_ACCESS_ENV)
    if case_access_path and auth.user_tokens is None:
        raise RuntimeError(f"{CASE_ACCESS_ENV} requires per-user tokens")
    if case_access_path:
        api.router.dependencies.append(Depends(case_access_dependency(Path(case_access_path).expanduser(), case_workspace, store)))
    api.state.auth_required = auth.required
    api.state.auth_token = auth.expected_token
    api.state.case_db_roots = frozenset(case_db_roots or ())

    _install_run_write_guard(api, store)
    _install_latency_telemetry(api)
    _install_auth(api, auth, private_responses=bool(case_access_path))
    # Outermost: 413 for an oversized body, by Content-Length before auth or any route reads it,
    # else once the bytes read pass the cap (audit GAP-6).
    api.add_middleware(RequestBodyLimit, max_bytes=max_body_bytes(), upload_max_bytes=HASH_SET_UPLOAD_MAX_BYTES)
    # WHY: added last, it wraps the 413 too, so no response leaves without the header that
    # stops a browser sniffing its bytes as HTML.
    api.add_middleware(SecurityHeaders)

    _include_routers(
        api,
        store,
        case_workspace=case_workspace,
        analysis_owner=analysis_owner,
        run_waits=run_waits,
        case_db_roots=api.state.case_db_roots,
    )
    _register_whoami(api, per_user_tokens=auth.user_tokens is not None)
    _mount_console(api)
    return api


app = create_app()
