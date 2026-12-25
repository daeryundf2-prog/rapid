"""Action API v1: selections the console and an external agent share (docs/ai-action-api.md).

A *selection* names a set of run rows in one of three ways -- explicit row locators, a
timeline window/text filter, or the rows *related* to an anchor row (same time window, same
path, same file name). :func:`resolve_selection` turns it into review-batch targets
(``{collection, kind, locator}``) plus the timeline rows behind them, and :func:`profile`
summarises those rows (counts by source / event type, time span, top paths) so a caller can
analyse a selection before it marks anything. Nothing here writes; ``routes_actions`` marks.
"""

from __future__ import annotations

import datetime as dt
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

from ...core.case_db.run_locator import parse_ordinal
from ...core.textnorm import normalize_search_text
from ...core.timeline import event_types
from .routes_runs import row_conditions_or_422
from .row_conditions import row_reading

API_VERSION = "1"
# Same ceiling as hash propagation (routes_review_tools): above it nothing is applied.
MAX_TARGETS = 10_000
EVENTS_PREFIX = "/events/"


class ActionBody(BaseModel):
    """A request part that refuses a key it does not know: a mistyped condition must not widen the selection."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class RowTarget(ActionBody):
    collection: str = Field(..., min_length=1)
    kind: str = ""
    locator: str = Field(..., min_length=1)


class TimelineSelection(ActionBody):
    time_from: str | None = Field(default=None, alias="from")
    time_to: str | None = Field(default=None, alias="to")
    contains: str | None = None
    event_types: list[str] = Field(default_factory=list)


class RelatedSelection(ActionBody):
    relation: Literal["time_window", "same_path", "same_name"]
    anchor: RowTarget | None = None
    at: str | None = None
    path: str | None = None
    window_s: int = Field(300, ge=1, le=7 * 86400)


class ActionSelection(ActionBody):
    rows: list[RowTarget] | None = Field(default=None, min_length=1, max_length=MAX_TARGETS)
    timeline: TimelineSelection | None = None
    related: RelatedSelection | None = None


@dataclass(frozen=True)
class Resolved:
    targets: list[dict[str, str]]
    # (record index, event) of every timeline row in the selection, in timeline order.
    events: list[tuple[int, Mapping[str, object]]]
    # WHY: timeline rows whose timestamp has no known zone, and only that zone decides about the time condition.
    time_undecided: int = 0


def event_index(target: RowTarget) -> int | None:
    """``/events/<n>`` of a timeline target; ``None`` for any other row."""
    if target.collection != "timeline" or not target.locator.startswith(EVENTS_PREFIX):
        return None
    return parse_ordinal(target.locator[len(EVENTS_PREFIX) :])


def _norm_path(value: object) -> str:
    return normalize_search_text(str(value or "")).replace("/", "\\").rstrip("\\")


def _name_of(value: object) -> str:
    return _norm_path(value).rsplit("\\", 1)[-1]


def _parse_iso(value: str) -> dt.datetime | None:
    try:
        return dt.datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None


def _refuse_blank_conditions(selection: TimelineSelection) -> None:
    """422 for a condition that was sent but holds nothing: dropping it would select the whole timeline."""
    blank = []
    for name, value in selection.model_dump(by_alias=True, exclude_unset=True, exclude_none=True).items():
        items = value if isinstance(value, list) else [value]
        if not items or any(not item.strip() for item in items):
            blank.append(name)
    if blank:
        raise HTTPException(
            status_code=422,
            detail=f"timeline 조건 값이 비어 있습니다: {', '.join(blank)}. 조건을 쓰지 않으려면 그 칸을 빼세요.",
        )


def _timeline_predicate(selection: TimelineSelection) -> Callable[[Mapping[str, object]], bool | None]:
    conditions = row_conditions_or_422(
        time_from=selection.time_from,
        time_to=selection.time_to,
        weekday=[],
        hours=None,
        offhours=None,
        tz=None,
        partial=None,
        content=[],
    )
    in_time = conditions.predicate("timeline") if conditions is not None else None
    needle = normalize_search_text((selection.contains or "").strip())
    types = {item.strip() for item in selection.event_types}

    def keep(event: Mapping[str, object]) -> bool | None:
        if types and types.isdisjoint(event_types(event)):
            return False
        if needle and not any(needle in normalize_search_text(str(event.get(key) or "")) for key in ("summary", "path", "event_type")):
            return False
        return in_time is None or in_time(event)

    return keep


def _anchor_event(related: RelatedSelection, events: Sequence[object]) -> Mapping[str, object]:
    if related.anchor is None:
        return {}
    index = event_index(related.anchor)
    if index is None:
        raise HTTPException(
            status_code=422,
            detail="기준 행(anchor)은 타임라인 행(/events/<번호>)이어야 합니다. 다른 행은 at(시각)이나 path(경로)를 함께 보내세요.",
        )
    if index >= len(events) or not isinstance(events[index], Mapping):
        raise HTTPException(status_code=404, detail=f"타임라인에 기준 행이 없습니다: {related.anchor.locator}")
    return events[index]


def _records_a_day(event: Mapping[str, object]) -> bool:
    """The event's time is a recorded day; the midnight the timeline keeps for it is no instant."""
    details = event.get("details")
    return isinstance(details, Mapping) and details.get("time_precision") == "date"


def _anchor_time(related: RelatedSelection, anchor: Mapping[str, object]) -> dt.datetime:
    """The instant the window lies around; 422 without one. A clock whose zone nobody stated is no instant:
    read as UTC it would pick the rows of another hour."""
    if related.at:
        at = _parse_iso(related.at)
        zone_unknown = at is not None and at.tzinfo is None
    else:
        at, zone_unknown = row_reading(anchor, "timeline")
        if _records_a_day(anchor):
            raise HTTPException(
                status_code=422,
                detail="기준 행에는 날짜만 있고 시각이 없어 앞뒤 행을 고르지 않았습니다. 시각이 있는 행을 기준으로 고르세요.",
            )
    if at is None:
        raise HTTPException(status_code=422, detail="기준 시각을 알 수 없습니다. at에 ISO 시각을 보내거나 시각이 있는 기준 행을 고르세요.")
    if zone_unknown:
        raise HTTPException(
            status_code=422,
            detail=(
                "기준 시각의 시간대를 알 수 없어 앞뒤 행을 고르지 않았습니다. "
                "시간대를 확인해 at에 2026-04-18T14:00:00+09:00처럼 오프셋을 붙여 보내거나, 시간대가 있는 행을 기준으로 고르세요."
            ),
        )
    return at


def _related_predicate(
    related: RelatedSelection, events: Sequence[object]
) -> Callable[[Mapping[str, object]], bool | None]:
    anchor = _anchor_event(related, events)
    match related.relation:
        case "time_window":
            at = _anchor_time(related, anchor)
            window = dt.timedelta(seconds=related.window_s)
            inside = _timeline_predicate(
                TimelineSelection(time_from=(at - window).isoformat(), time_to=(at + window).isoformat())
            )
            # WHY: evidence time: a time range includes the days it overlaps, but nothing says that a recorded day is minutes from the anchor.
            return lambda event: not _records_a_day(event) and inside(event)
        case "same_path" | "same_name":
            key = _norm_path if related.relation == "same_path" else _name_of
            wanted = key(related.path or anchor.get("path"))
            if not wanted:
                raise HTTPException(status_code=422, detail="기준 경로를 알 수 없습니다. path를 보내거나 경로가 있는 기준 행을 고르세요.")
            return lambda event: key(event.get("path")) == wanted


def resolve_selection(selection: ActionSelection, load_events: Callable[[], Sequence[object]]) -> Resolved:
    """Targets and timeline rows of ``selection`` (exactly one form; Korean 422 otherwise)."""
    forms = [name for name in ("rows", "timeline", "related") if getattr(selection, name) is not None]
    if len(forms) != 1:
        raise HTTPException(status_code=422, detail="selection에는 rows, timeline, related 중 하나만 보내세요.")
    if selection.rows is not None:
        targets = [row.model_dump() for row in selection.rows]
        indexes: list[int] = []
        for row in selection.rows:
            index = event_index(row)
            if index is not None:
                indexes.append(index)
            elif row.collection == "timeline":
                raise HTTPException(
                    status_code=422,
                    detail=f"타임라인 행 로케이터는 /events/<번호>(ASCII 숫자) 형식이어야 합니다: {row.locator[:80]}",
                )
        if not indexes:
            return Resolved(targets, [])
        events = load_events()
        picked = [(i, events[i]) for i in sorted(set(indexes)) if i < len(events) and isinstance(events[i], Mapping)]
        return Resolved(targets, picked)
    if selection.timeline is not None:
        _refuse_blank_conditions(selection.timeline)
    events = load_events()
    if selection.timeline is not None:
        return _timeline_rows(events, _timeline_predicate(selection.timeline))
    if selection.related is not None:
        return _timeline_rows(events, _related_predicate(selection.related, events))
    raise AssertionError("unreachable: exactly one selection form is set")


def _timeline_rows(events: Sequence[object], keep: Callable[[Mapping[str, object]], bool | None]) -> Resolved:
    picked: list[tuple[int, Mapping[str, object]]] = []
    undecided = 0
    for i, event in enumerate(events):
        verdict = keep(event) if isinstance(event, Mapping) else False
        undecided += verdict is None
        if verdict:
            picked.append((i, event))
    targets = [{"collection": "timeline", "kind": "", "locator": f"{EVENTS_PREFIX}{i}"} for i, _ in picked]
    return Resolved(targets, picked, undecided)


def profile(resolved: Resolved, *, sample: int) -> dict[str, object]:
    """What the selection holds: counts, time span, top values and a few sample rows."""
    rows = [event for _, event in resolved.events]
    readings = (row_reading(event, "timeline") for event in rows if not _records_a_day(event))
    instants = sorted(moment for moment, zone_unknown in readings if moment is not None and not zone_unknown)
    return {
        "total": len(resolved.targets),
        "limit": MAX_TARGETS,
        "over_limit": len(resolved.targets) > MAX_TARGETS,
        "by_collection": dict(Counter(target["collection"] for target in resolved.targets)),
        "timeline_rows": len(rows),
        **({"time_undecided_rows": resolved.time_undecided} if resolved.time_undecided else {}),
        "time_range": {"first": instants[0].isoformat(), "last": instants[-1].isoformat()} if instants else None,
        "by_source": dict(Counter(str(event.get("source") or "") for event in rows).most_common(10)),
        "by_event_type": dict(Counter(str(event.get("event_type") or "") for event in rows).most_common(10)),
        "top_paths": [
            {"path": path, "count": count}
            for path, count in Counter(str(event.get("path") or "") for event in rows if event.get("path")).most_common(5)
        ],
        "sample": [
            {
                "locator": f"{EVENTS_PREFIX}{index}",
                "timestamp": event.get("timestamp"),
                "event_type": event.get("event_type"),
                "summary": event.get("summary"),
            }
            for index, event in resolved.events[:sample]
        ],
    }
