"""특이사항 (triage flags) catalogue route (plan viewer-families §3.1)."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from ...core.triage_rules import CatalogError, load_catalog


def build_flags_router() -> APIRouter:
    router = APIRouter()

    @router.get("/api/meta/families")
    def get_families() -> dict[str, object]:
        """The triage catalogue: ``{version, families: [{id, label, types, kinds?, prefixes?, suffixes?,
        core_columns, aux_columns, rules, sources?}], rules: [{id, family, grade, label_ko, rationale_ko,
        false_positive_ko, sources, version, status, params}]}``; columns are ``{key, label, format?,
        ts_kind?, width?, aliases?}``."""
        try:
            return load_catalog().payload()
        except CatalogError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    return router
