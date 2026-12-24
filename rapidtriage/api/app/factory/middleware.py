"""Security headers, the run write guard and sampled latency telemetry."""

from __future__ import annotations

import itertools
import re
import time
from collections.abc import Awaitable, Callable

from fastapi import FastAPI, Request
from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from ....core import telemetry
from ....core.jobs import RunJobStore
from ..case_workspace import refuse_unwritable_run_output
from ..constants import MUTATING_METHODS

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


def routed_path(request: Request) -> str:
    """The path the router matches, for every access decision.

    ``request.url`` is rebuilt from the client's Host header, so it can name another path. The trailing
    line break goes because a route pattern's ``$`` also matches before it.
    """
    return str(request.scope["path"]).removesuffix("\n")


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


# Mutating run sub-routes write into the run's output folder (extract, notes,
# reports, bookmarks, analyses, search history...). Cancelling only stops work;
# retry checks its own paths (``check_retry_paths``).
RUN_WRITE_PATH = re.compile(r"/api/runs/(?P<run_id>[^/]+)/(?P<rest>.+)", re.DOTALL)
# WHY: term counts, hash lookups and row selection only read the search index and timeline artifact;
# a mark writes only when it is applied, and checks the output folder itself then (``routes_actions``).
RUN_WRITE_EXEMPT = re.compile(r"cancel|retry|analyses/[^/]+/cancel|search/count|search/hashes|actions/select|actions/mark")
# GET run sub-routes that also write into the run's output folder: deliverables
# (and their audit records) regenerated on download, the extract zip. The
# thumbnail cache is skipped instead (``routes_media``).
RUN_GET_WRITE = re.compile(
    r"submission-manifest(/file)?|validation-package(/file)?|case-report/file(/[^/]+)?|reviewer-bundle/file|extract/[^/]+/file"
)


def run_write_guard(store: RunJobStore) -> Callable[[Request], Awaitable[None]]:
    """App dependency: 403 for a write into a run output folder outside the output roots or inside an evidence root.

    Runs registered before the server roots were set, or imported from an
    evidence folder, otherwise keep writing into the evidence (review F2), also
    through the GET routes that regenerate a file (#91 re-review B4).
    Added after the case access dependency, so a caller without a grant on the run
    gets the same denial as for any other run, never the run's output folder.
    """

    async def refuse_run_writes_outside_output_roots(request: Request) -> None:
        match = RUN_WRITE_PATH.fullmatch(routed_path(request))
        method = request.method.upper()
        if match is not None and (
            (method in MUTATING_METHODS and not RUN_WRITE_EXEMPT.fullmatch(match["rest"]))
            or (method in {"GET", "HEAD"} and RUN_GET_WRITE.fullmatch(match["rest"]))
        ):
            refuse_unwritable_run_output(store, match["run_id"])

    return refuse_run_writes_outside_output_roots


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
