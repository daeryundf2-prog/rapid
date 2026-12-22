"""Search index API (plan search-2026-10-13 §3.2, S1 endpoints).

* ``GET  /api/runs/{run}/search/index``         -- status ``none|building|ready|stale``
* ``POST /api/runs/{run}/search/index/build``   -- 202 AnalysisState (kind ``search-index``)
* ``POST /api/runs/{run}/search/query``         -- one result page (§3.2 response shape)
* ``POST /api/runs/{run}/search/count``         -- per-term totals (budgeted, resumable by ``offset``)
* ``POST /api/runs/{run}/search/hashes``        -- hash list / hash set lookup
* ``GET|POST|PUT|DELETE /api/runs/{run}/search/saved[/{id}]`` -- saved searches (case DB)
* ``GET  /api/runs/{run}/search/history``       -- ``<run>/search/history.sqlite`` (last 500)
* ``GET|POST|DELETE /api/hash-sets[/{id}]``     -- hash-set store

Queries (meta read, staleness, the query itself) run in a worker thread; a
watcher sets the engine's cancel event when the client disconnects (checked
by the SQLite progress handler) or the request task is cancelled. The run's
query slot is held until that worker really ends and released in its
``finally``. History and saved-search counts are written by a background
thread, never on the event loop.
"""

from __future__ import annotations

from .router import build_search_index_router
from .worker import run_cancellable

__all__ = [
    "build_search_index_router",
    "run_cancellable",
]
