"""Row condition query parameters shared by the timeline, artifact and file rows."""

from __future__ import annotations

from fastapi import HTTPException

from ..row_conditions import RowConditions, parse_row_conditions

_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})
_FALSE_FLAGS = frozenset({"", "0", "false", "no", "off"})


def _flag_param(name: str, raw: str | None) -> bool:
    text = (raw or "").strip().lower()
    if text in _TRUE_FLAGS:
        return True
    if text in _FALSE_FLAGS:
        return False
    raise HTTPException(status_code=422, detail=f"{name} 값은 1 또는 0이어야 합니다")


def row_conditions_or_422(
    *,
    time_from: str | None,
    time_to: str | None,
    weekday: list[str],
    hours: str | None,
    offhours: str | None,
    tz: str | None,
    partial: str | None,
    content: list[str],
    geo: str | None = None,
    family: list[str] | None = None,
    error_prefix: str = "",
) -> RowConditions | None:
    """``from``/``to``/``weekday``/``hours``/``offhours``/``tz``/``partial``/``content``/``geo``/``family`` -> conditions (Korean 422)."""
    try:
        return parse_row_conditions(
            time_from=time_from,
            time_to=time_to,
            weekday=weekday,
            hours=hours,
            offhours=_flag_param("offhours", offhours),
            tz=tz,
            partial=_flag_param("partial", partial),
            content=content,
            geo=geo,
            family=family or (),
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"{error_prefix}{exc}")


GEO_ARTIFACTS_ONLY = (
    "geo(위치 상자) 조건은 아티팩트 목록(/artifacts)에서만 쓸 수 있습니다 — 파일·타임라인 행에는 좌표가 없습니다"
)


def reject_geo(geo: str | None) -> None:
    """``/files`` and ``/timeline`` take no ``geo`` (the console sends it to ``/artifacts`` only)."""
    if geo is not None and geo.strip():
        raise HTTPException(status_code=422, detail=GEO_ARTIFACTS_ONLY)


def _echo_conditions(page: dict[str, object], conditions: RowConditions | None) -> dict[str, object]:
    """Report the applied row conditions in a filtered page's ``pagination`` (``conditions``)."""
    pagination = page.get("pagination")
    if conditions is not None and isinstance(pagination, dict):
        pagination["conditions"] = conditions.describe()
    return page
