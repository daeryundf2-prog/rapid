"""The router of the search index routes."""

from __future__ import annotations

from fastapi import APIRouter

from ....core.jobs import RunJobStore
from .hash_sets import register_hash_set_routes
from .queries import register_index_routes, register_query_routes
from .saved_searches import register_saved_search_routes


def build_search_index_router(store: RunJobStore, *, owner: object | None = None) -> APIRouter:
    router = APIRouter()
    register_index_routes(router, store, owner)
    register_query_routes(router, store)
    register_saved_search_routes(router, store)
    register_hash_set_routes(router)
    return router
