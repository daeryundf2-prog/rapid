"""Who took which file out of the server, and tokens it refused.

With per-user tokens every file handed out (evidence originals, extracts, reports, workbooks, output
files) leaves a record in ``evidence-downloads.jsonl`` beside ``runs.json``: when, who, which run,
which route and which file. The log is append-only and readable by the server's account only.
"""

from __future__ import annotations

import logging
import threading
import time
from collections import OrderedDict
from pathlib import Path

from fastapi import Request

from ...core.app_log import log_failure
from ...core.jobs.jsonl_log import append_jsonl
from ...core.jobs.steps import now_iso
from .case_access import RUN_DOWNLOADS

LOGGER = logging.getLogger(__name__)
DOWNLOAD_LOG_NAME = "evidence-downloads.jsonl"
# WHY: a player asks for one film in many byte ranges, so one person's repeats of a file within this time are one record.
REPEAT_SECONDS = 60.0
REPEATS_KEPT = 1024
# WHY: these query values choose one file inside the evidence file that ``path`` names, or the byte range of it
# taken. ``within`` repeats: the attachment numbers that lead to an attached mail.
_PART_DEFAULTS = {
    "/api/runs/{run_id}/source-email-attachment": {
        "message_index": "1", "attachment_index": "1", "within": "", "include_content": "false", "download": "false",
    },
    "/api/runs/{run_id}/source-hex-range": {"offset": "0", "length": "256"},
}
# WHY: this route names no file in its path or query, so the record names the run output artifact it hands out.
_ROUTE_FILES = {"/api/runs/{run_id}/report": "report"}
# WHY: the app log is bounded in bytes; one refused-token line in this time cannot push older lines out of it.
REFUSED_LOG_SECONDS = 60.0


class DownloadLog:
    """The download records of one app; without a run list file (``state_path`` ``None``) nothing is kept."""

    def __init__(self, state_path: Path | None) -> None:
        self._path = state_path.with_name(DOWNLOAD_LOG_NAME) if state_path is not None else None
        self._lock = threading.Lock()
        self._recent: OrderedDict[tuple[object, ...], float] = OrderedDict()

    def covers(self, request: Request, status_code: int) -> bool:
        """Whether this answer handed a file out (204: the console may now write its own CSV)."""
        route = getattr(request.scope.get("route"), "path_format", "")
        return self._path is not None and route in RUN_DOWNLOADS and status_code in (200, 204, 206)

    def record(self, request: Request, status_code: int, actor: str) -> None:
        """Append one record; a log that cannot be written is reported in the app log and never stops the answer."""
        assert self._path is not None
        params, route = request.path_params, request.scope["route"].path_format
        taken = {
            "actor": actor,
            "run_id": params.get("run_id"),
            "route": route,
            "file": request.query_params.get("path") or params.get("output_name") or params.get("name")
            or params.get("format_name") or _ROUTE_FILES.get(route),
            **{
                name: ",".join(request.query_params.getlist(name)) or default
                for name, default in _PART_DEFAULTS.get(route, {}).items()
            },
        }
        key = tuple(taken.values())
        with self._lock:
            now = time.monotonic()
            if now - self._recent.get(key, -REPEAT_SECONDS) < REPEAT_SECONDS:
                return
            try:
                append_jsonl(self._path, [{"at": now_iso(), **taken, "status": status_code}])
            except OSError as exc:
                log_failure(exc, f"download by {actor} could not be recorded in {self._path}")
                return
            self._recent[key] = now
            self._recent.move_to_end(key)
            while len(self._recent) > REPEATS_KEPT:
                self._recent.popitem(last=False)


class RefusedTokens:
    """Counts requests with a wrong token and logs them, never the token."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._count = 0
        self._logged_at: float | None = None

    def note(self, client: str) -> None:
        with self._lock:
            self._count += 1
            now = time.monotonic()
            if self._logged_at is not None and now - self._logged_at < REFUSED_LOG_SECONDS:
                return
            count, self._count, self._logged_at = self._count, 0, now
        LOGGER.warning("refused %d API requests with a wrong token, the last from %s", count, client or "unknown")
