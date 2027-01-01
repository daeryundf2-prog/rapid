"""Strict query parameters of the run list endpoints (D26 practitioner review #5).

FastAPI drops query parameters a route does not declare, so ``GET /artifacts?event_idx=1102``
answered 200 with the unfiltered rows as if they had been filtered. :func:`strict_query_filters`
(a route dependency) answers such a request with a Korean 422 that lists the supported
parameters, and returns the filters the route applies; the route echoes them as
``applied_filters``. A filter sent without a value is refused the same way: dropping it would
answer with every row.
"""

from __future__ import annotations

from typing import get_origin

from fastapi import HTTPException, Request
from fastapi.dependencies.models import Dependant

#: Paging / ordering / page-shape parameters: accepted where declared, never echoed as filters.
PAGING_PARAMETERS = frozenset({"offset", "limit", "cursor", "after", "locate", "sort", "order", "view", "histogram_rows"})

# WHY: the evidence path of the top folder is the empty text.
BLANK_IS_A_VALUE = frozenset({"path_prefix"})


def _query_names(dependant: Dependant) -> list[str]:
    names = [str(field.alias) for field in dependant.query_params]
    for sub in dependant.dependencies:
        names.extend(_query_names(sub))
    return names


def _repeatable(dependant: Dependant) -> set[str]:
    names = {
        str(field.alias) for field in dependant.query_params
        if get_origin(getattr(field.field_info, "annotation", None)) in (list, set, tuple)
        or isinstance(field.default, (list, set, tuple))
    }
    for sub in dependant.dependencies:
        names.update(_repeatable(sub))
    return names


def _supported_names(route: object) -> tuple[str, ...]:
    """Declared query parameter names (aliases) of ``route``'s endpoint and its dependencies."""
    dependant = getattr(route, "dependant", None)
    return tuple(dict.fromkeys(_query_names(dependant))) if isinstance(dependant, Dependant) else ()


def strict_query_filters(request: Request) -> dict[str, list[str]]:
    """Reject undeclared query parameters and filters without a value (Korean 422); return ``{name: [values]}``.

    Paging/ordering parameters, and the blank ones among several values of a filter, are left out.
    """
    route = request.scope.get("route")
    if route is None:
        return {}
    supported = _supported_names(route)
    present = list(dict.fromkeys(request.query_params.keys()))
    unknown = [name for name in present if name not in supported]
    if unknown:
        filters = [name for name in supported if name not in PAGING_PARAMETERS]
        paging = [name for name in supported if name in PAGING_PARAMETERS]
        raise HTTPException(
            status_code=422,
            detail={
                "message": (
                    f"지원하지 않는 조회 조건입니다: {', '.join(unknown)}. "
                    f"이 목록에서 쓸 수 있는 조건: {', '.join(filters) or '없음'}"
                    + (f" (페이지·정렬: {', '.join(paging)})" if paging else "")
                ),
                "unsupported_filters": unknown,
                "supported_filters": filters,
                "paging_parameters": paging,
            },
        )
    applied: dict[str, list[str]] = {}
    for name in present:
        if name in PAGING_PARAMETERS:
            continue
        raw = request.query_params.getlist(name)
        if len(raw) > 1 and name not in _repeatable(route.dependant):
            raise HTTPException(status_code=422, detail=f"조회 조건 {name}은 한 번만 지정할 수 있습니다")
        values = [value.strip() for value in raw if value.strip()]
        if not values and name in BLANK_IS_A_VALUE:
            continue
        if not values:
            raise HTTPException(
                status_code=422, detail=f"조회 조건 {name}의 값이 비어 있습니다. 값을 지정하거나, 전체를 보려면 조건을 빼세요"
            )
        applied[name] = values
    return applied


def with_applied_filters(page: dict[str, object], applied: dict[str, list[str]]) -> dict[str, object]:
    """``page`` plus ``applied_filters`` (a shallow copy: ``page`` may be a cached output payload)."""
    return {**page, "applied_filters": applied}
