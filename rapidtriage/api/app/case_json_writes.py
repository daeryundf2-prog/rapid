"""What every router that writes ``rapidtriage-case.json`` shares: one write lock and the recorded actor.

WHY: the bookmark routes (``routes_reports``) and the bulk report-inclusion routes (``routes_case_db``)
both load, change and save the same file; neither router imports the other for it.
"""

from __future__ import annotations

import threading

from .helpers import resolve_request_reviewer

# WHY: bookmark writes load, change and save ``rapidtriage-case.json`` one at a time, so two
# examiners editing at once never drop each other's verdict change (one server process).
CASE_JSON_WRITE_LOCK = threading.Lock()


def recorded_actor() -> str:
    """Who a report, bundle or bookmark write is recorded under (the server's actor, GAP-5)."""
    return resolve_request_reviewer(None) or "local-user"
