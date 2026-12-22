"""Review-tool API (AXIOM adoption E3, plan §3.3).

* ``GET/POST /api/cases/{case_id}/tags``, ``PATCH/DELETE /api/cases/{case_id}/tags/{tag_id}``
  -- user/system review tags (colour token, shortcut 1-9, description, author).
* ``GET/POST /api/cases/{case_id}/histogram-baselines`` -- saved category counts.
* ``GET /api/runs/{run_id}/histogram?compare=<baseline_id>`` -- the run's category
  counts (files, documents, timeline, indicators, artifact kinds) with a baseline's
  counts and deltas.
* ``GET /api/runs/{run_id}/review-history`` -- a row's mark history (author, time,
  note/tags before and after).
* ``GET /api/runs/{run_id}/related-media?path=`` -- other files with the same content
  hash (case DB file rows, else the files output's ``duplicate_content_groups``).

The ``/api/cases/{case_id}`` routes find the case DB through ``run_id`` (the run's
canonical case DB, see ``run_locator.canonical_run_case``) or an explicit
``database`` path (checked like every other case-DB route). An explicit ``database``
must name an existing file (404 otherwise): these routes never create a case DB. Tag batches with
hash propagation extend ``POST /api/case-db/review-batch`` (``tag_ids``,
``remove_tag_ids``, ``propagate_by_hash``; routes_case_db.py).
"""

from __future__ import annotations

from .router import build_review_tools_router
from .tag_batch import apply_review_tag_batch, check_tag_batch_fields

__all__ = [
    "apply_review_tag_batch",
    "build_review_tools_router",
    "check_tag_batch_fields",
]
