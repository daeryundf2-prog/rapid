"""Query execution over ``rapidtriage-search.db`` (plan §3.2 ``search/query``).

The parsed query compiles to one parameterised SQL predicate over
``search_doc d`` in two shapes:

* **set mode** (whole index): keyword terms are ``d.group_id IN (<FTS LIKE
  candidates>)`` (the trigram index serves them), field terms are
  ``IN``-subqueries on ``search_field``/``search_hash``, time windows use the
  ``ts`` index and never touch FTS;
* **row mode** (a known small candidate set): the same terms as correlated
  ``EXISTS`` checks on the row, so no subquery is materialised.

Regular expressions never run inside SQLite: a cooperative pre-pass matches
the FTS (or scan) candidates in Python with :class:`.regex_guard.GuardedRegex`
(64 KB per row -- a longer row without a match there is reported as partly
checked --, bounded windows, a per-row time limit, a budget check every
``REGEX_CHECK_ROWS`` rows) into ``temp.rx_<n>`` tables that the predicate
reads; the match spans are reused for the snippet.

Execution:

* **first page** (``sort=relevance`` without ``aggregates``): keyset over the
  full-text index's own order (``rowid > :after ORDER BY rowid LIMIT n``) of
  the most useful top-level keyword, each chunk checked with the row-mode
  predicate; queries without such a keyword stream the set-mode predicate in
  ``doc_id`` order. Either stops as soon as ``limit + 1`` rows are found.
* **aggregates** (``aggregates=true`` -- the default -- or a time/path sort):
  the predicate runs **once** (``INSERT INTO temp.m SELECT …``); total,
  facets, histogram, gaps and the page all read ``temp.m``.

A progress handler stops any statement when the wall-clock budget runs out or
the client went away (``cancel_event``); the response then carries
``truncated`` + ``truncated_reason``. SQLite/limit errors become 400s with a
Korean message, never 500s.
"""

from __future__ import annotations

from .aggregates import MAX_BUCKETS
from .budget import DEFAULT_BUDGET_SECONDS, Budget
from .compiler import Compiler, SearchOptions
from .execution import (
    PAGE_MAX,
    QueryRequest,
    run_count,
    run_hashes,
    run_query,
    stale_index_warnings,
)
from .pages import CURSOR_VERSION, query_hash
from .session import PROGRESS_OPCODES
from .sql_functions import sx_near, sx_word

__all__ = [
    "CURSOR_VERSION",
    "DEFAULT_BUDGET_SECONDS",
    "MAX_BUCKETS",
    "PAGE_MAX",
    "PROGRESS_OPCODES",
    "Budget",
    "Compiler",
    "QueryRequest",
    "SearchOptions",
    "query_hash",
    "run_count",
    "run_hashes",
    "run_query",
    "stale_index_warnings",
    "sx_near",
    "sx_word",
]
