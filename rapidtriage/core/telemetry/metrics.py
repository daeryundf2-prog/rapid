"""The 13 approved P0 metrics, computed from the local event log (numbers only).

Formulas follow the product proposal (``metric:*`` items). A metric whose
inputs are P1 events that this build does not record reports
``"not_collected"`` for that part instead of a number.
"""

from __future__ import annotations

import datetime as dt
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence

from .schema import LATENCY_BUCKETS
from .stats import (
    Event,
    bucket_summary,
    by_name,
    case_key,
    int_prop,
    iso_week,
    latency_summary,
    prop,
    quantile,
    ratio,
    run_cases,
    run_key,
    ts_of,
)

NOT_COLLECTED = "not_collected"
# WHY: metric:report-taken's schema (approved-p0.json) is a download within this many days of its
# report; a download outside this window, or before the report, does not count as taken.
REPORT_TAKEN_WINDOW_DAYS = 14
# WHY: metric:screen-p95's schema (approved-p0.json) only has a latency_bucket, not a number, so
# this ordinal rank is what a quantile is taken over instead.
_LATENCY_RANK = {bucket: rank for rank, bucket in enumerate(LATENCY_BUCKETS)}


def _ms_between(later: Event, earlier: Event) -> float:
    return (ts_of(later) - ts_of(earlier)).total_seconds() * 1000


def weekly_reported_cases(events: Sequence[Event], cases: Mapping) -> dict[str, object]:
    weeks: dict[str, set] = defaultdict(set)
    for event in by_name(events, "case_report_created"):
        key = case_key(event, cases)
        if key is not None and prop(event, "status") == "ok":
            weeks[iso_week(event)].add(key)
    return {"by_week": {week: len(keys) for week, keys in sorted(weeks.items())}}


def time_to_value(events: Sequence[Event], cases: Mapping) -> dict[str, object]:
    created: dict = {}
    reported: dict = {}
    for event in events:
        key = case_key(event, cases)
        if key is None:
            continue
        if event.get("event") == "case_created":
            created.setdefault(key, event)
        elif event.get("event") == "case_report_created" and prop(event, "status") == "ok":
            reported.setdefault(key, event)
    spans = [_ms_between(reported[key], created[key]) for key in created.keys() & reported.keys()]
    return {"n": len(spans), "median_ms": quantile(spans, 0.5)}


def time_to_first_review(events: Sequence[Event]) -> dict[str, object]:
    first: dict = {}
    for event in by_name(events, "review_stage_entered"):
        value = int_prop(event, "ms_since_run_finished")
        key = run_key(event)
        if value is not None and key is not None:
            first.setdefault(key, value)
    values = list(first.values())
    return {"n": len(values), "median_ms": quantile(values, 0.5)}


def time_to_first_tag(events: Sequence[Event]) -> dict[str, object]:
    finished: dict = {}
    spans: list[float] = []
    for event in events:
        key = run_key(event)
        if key is None:
            continue
        if event.get("event") in ("run_started", "run_failed"):
            finished.pop(key, None)
        elif event.get("event") == "run_finished":
            finished[key] = event
        elif event.get("event") == "review_tag_applied" and prop(event, "is_first_in_run") is True and key in finished:
            spans.append(_ms_between(event, finished[key]))
    return {"n": len(spans), "median_ms": quantile(spans, 0.5)}


def first_result_time(events: Sequence[Event]) -> dict[str, object]:
    groups: dict[str, list[float]] = defaultdict(list)
    loaded = by_name(events, "grid_loaded")
    for event in loaded:
        latency = int_prop(event, "latency_ms")
        if latency is not None:
            groups[f"{prop(event, 'surface')}|{prop(event, 'row_count_bucket')}"].append(latency)
    grid = [value for values in groups.values() for value in values]
    # WHY: infra:latency-bucket changed this event's schema from a raw latency_ms to
    # latency_bucket, so this reads the bucket now, not a raw millisecond count.
    timeline = [str(v) for e in by_name(events, "timeline_entered") if (v := prop(e, "latency_bucket")) is not None]
    return {
        "grid": latency_summary(grid),
        "grid_by_surface_rows": {key: latency_summary(values) for key, values in sorted(groups.items())},
        "timeline": bucket_summary(timeline),
        "viewer": NOT_COLLECTED,
    }


def search_latency(events: Sequence[Event]) -> dict[str, object]:
    """p50/p95 of ``search_results_returned.latency_ms`` by backend and the script of its query,
    with each group's zero-result and truncation rates (H3)."""
    script_of_last: dict = {}
    groups: dict[str, list[Event]] = defaultdict(list)
    for event in by_name(events, "search_submitted", "search_results_returned"):
        key = (event.get("install_hid"), event.get("session_id"), event.get("run_hid"))
        if event.get("event") == "search_submitted":
            script_of_last[key] = prop(event, "script")
        else:
            groups[f"{prop(event, 'backend')}|{script_of_last.get(key, 'unknown')}"].append(event)

    def summary(results: Sequence[Event]) -> dict[str, object]:
        # WHY: infra:latency-bucket changed this event's schema from latency_ms to latency_bucket,
        # so this reads the bucket, not a raw millisecond count.
        buckets = [str(value) for event in results if (value := prop(event, "latency_bucket")) is not None]
        return {
            **bucket_summary(buckets),
            "zero_result_rate": ratio(sum(1 for e in results if prop(e, "zero_result") is True), len(results)),
            "truncated_rate": ratio(sum(1 for e in results if prop(e, "truncated") is True), len(results)),
        }

    every = [event for results in groups.values() for event in results]
    return {"overall": summary(every), "by_backend_script": {key: summary(value) for key, value in sorted(groups.items())}}


def full_scope_share(events: Sequence[Event]) -> dict[str, object]:
    sorts = by_name(events, "grid_sorted")
    loaded = by_name(events, "grid_loaded")
    return {
        "sort_server_share": ratio(sum(1 for e in sorts if prop(e, "scope") == "server"), len(sorts)),
        "sort_count": len(sorts),
        "filter_server_share": NOT_COLLECTED,
        "total_known_share": ratio(sum(1 for e in loaded if prop(e, "total_known") is True), len(loaded)),
    }


def truncation_rate(events: Sequence[Event]) -> dict[str, object]:
    def avg(name: str) -> tuple[int, int]:
        rows = by_name(events, name)
        return sum(1 for e in rows if prop(e, "truncated") is True), len(rows)

    search, grid = avg("search_results_returned"), avg("grid_loaded")
    return {
        "search": ratio(*search),
        "grid": ratio(*grid),
        "combined": ratio(search[0] + grid[0], search[1] + grid[1]),
    }


def time_to_triage(events: Sequence[Event]) -> dict[str, object]:
    input_kind: dict = {}
    durations: dict[str, list[float]] = defaultdict(list)
    run_total = 0
    for event in by_name(events, "run_started", "run_finished", "run_failed"):
        key = run_key(event)
        if event["event"] == "run_started":
            if key is not None:
                input_kind[key] = prop(event, "input_kind")
            continue
        kind = input_kind.pop(key, "unknown")
        value = int_prop(event, "duration_ms")
        if event["event"] == "run_finished" and value is not None:
            durations[str(kind)].append(value)
            run_total += value
    stage_ms: Counter[str] = Counter()
    for event in by_name(events, "run_stage_completed"):
        stage_ms[str(prop(event, "stage"))] += int_prop(event, "duration_ms") or 0
    every = [value for values in durations.values() for value in values]
    return {
        "median_ms": quantile(every, 0.5),
        "p90_ms": quantile(every, 0.9),
        "by_input_kind": {k: {"n": len(v), "median_ms": quantile(v, 0.5), "p90_ms": quantile(v, 0.9)} for k, v in sorted(durations.items())},
        "by_size_bucket": NOT_COLLECTED,
        "stage_share": {stage: ratio(ms, run_total) for stage, ms in stage_ms.most_common()},
    }


def run_success(events: Sequence[Event]) -> dict[str, object]:
    finished = by_name(events, "run_finished")
    failed = by_name(events, "run_failed")
    completed = sum(1 for e in finished if prop(e, "status") == "completed")
    partial = sum(1 for e in finished if (int_prop(e, "partial_task_count") or 0) > 0)
    return {
        "success_rate": ratio(completed, len(finished) + len(failed)),
        "partial_rate": ratio(partial, len(finished)),
        "runs": len(finished) + len(failed),
    }


def parser_error_rate(events: Sequence[Event]) -> dict[str, object]:
    errors: Counter[str] = Counter()
    providers: Counter[str] = Counter()
    for event in by_name(events, "provider_finished"):
        kind = str(prop(event, "provider_kind"))
        providers[kind] += 1
        errors[kind] += int_prop(event, "parser_error_count") or 0
    return {
        "overall": ratio(sum(errors.values()), sum(providers.values())),
        "by_provider_kind": {kind: ratio(errors[kind], providers[kind]) for kind, _ in errors.most_common()},
    }


def crash_rate(events: Sequence[Event]) -> dict[str, object]:
    crashes = Counter(str(e.get("app_version")) for e in by_name(events, "crash_reported"))
    sessions = Counter(str(e.get("app_version")) for e in by_name(events, "app_session_started"))
    return {
        "overall": ratio(sum(crashes.values()), sum(sessions.values())),
        "by_app_version": {version: ratio(crashes[version], sessions[version]) for version in sorted(crashes | sessions)},
    }


def active_installs(events: Sequence[Event], cases: Mapping) -> dict[str, object]:
    installs: dict[str, set] = defaultdict(set)
    new_cases: dict[str, set] = defaultdict(set)
    for event in by_name(events, "app_session_started"):
        installs[iso_week(event)].add(event.get("install_hid"))
    for event in by_name(events, "case_created"):
        key = case_key(event, cases)
        if key is not None:
            new_cases[iso_week(event)].add(key)
    return {
        "by_week": {
            week: {"installs": len(installs[week]), "cases_per_install": ratio(len(new_cases[week]), len(installs[week]))}
            for week in sorted(installs.keys() | new_cases.keys())
        }
    }


def time_to_result(events: Sequence[Event]) -> dict[str, object]:
    """median(run_finished.ts - run_started.ts), overall and split by run_resources.source_disk
    and e01_extract_finished.engine (metric:ttr, H-B1)."""
    active: dict[tuple[object, object], dict[str, Event]] = {}
    spans: list[float] = []
    by_disk: dict[str, list[float]] = defaultdict(list)
    by_engine: dict[str, list[float]] = defaultdict(list)
    for event in events:
        key = run_key(event)
        if key is None:
            continue
        name = event.get("event")
        if name == "run_started":
            active[key] = {"start": event}
        elif key in active:
            if name in ("run_resources", "e01_extract_finished"):
                active[key].setdefault(name, event)
            elif name == "run_failed":
                del active[key]
            elif name == "run_finished":
                attempt = active.pop(key)
                span = _ms_between(event, attempt["start"])
                spans.append(span)
                disk = prop(attempt.get("run_resources", {}), "source_disk")
                engine = prop(attempt.get("e01_extract_finished", {}), "engine")
                by_disk[str(disk or "unknown")].append(span)
                by_engine[str(engine or "none")].append(span)
    if not spans:
        return {"n": 0, "median_ms": NOT_COLLECTED, "by_source_disk": {}, "by_engine": {}}
    return {
        "n": len(spans),
        "median_ms": quantile(spans, 0.5),
        "by_source_disk": {k: {"n": len(v), "median_ms": quantile(v, 0.5)} for k, v in sorted(by_disk.items())},
        "by_engine": {k: {"n": len(v), "median_ms": quantile(v, 0.5)} for k, v in sorted(by_engine.items())},
    }


def confirm_rate(events: Sequence[Event]) -> dict[str, object]:
    """Share of finished runs where ``intake_card_opened`` (unanalyzed/problems) happened at or
    before the run's first tag or report (metric:confirm-rate, H-B2)."""
    finished_runs = {key for key in (run_key(e) for e in by_name(events, "run_finished")) if key is not None}
    first_confirm: dict[tuple[object, object], object] = {}
    first_gate: dict[tuple[object, object], object] = {}
    for event in events:
        key = run_key(event)
        if key is None:
            continue
        name = event.get("event")
        if name == "intake_card_opened" and prop(event, "card") in ("unanalyzed", "problems"):
            moment = ts_of(event)
            if key not in first_confirm or moment < first_confirm[key]:
                first_confirm[key] = moment
        elif name in ("review_tag_applied", "case_report_created"):
            moment = ts_of(event)
            if key not in first_gate or moment < first_gate[key]:
                first_gate[key] = moment
    confirmed = sum(
        1
        for key in finished_runs
        if key in first_confirm and (key not in first_gate or first_confirm[key] <= first_gate[key])
    )
    return {"n": len(finished_runs), "confirmed": confirmed, "share": ratio(confirmed, len(finished_runs))}


def report_taken(events: Sequence[Event], cases: Mapping) -> dict[str, object]:
    """Share of ok case reports with an ``output_downloaded`` (source=report) at or after the
    report, within :data:`REPORT_TAKEN_WINDOW_DAYS` days (metric:report-taken, H-B4)."""
    window = dt.timedelta(days=REPORT_TAKEN_WINDOW_DAYS)
    reported: dict[tuple[object, object], object] = {}
    for event in by_name(events, "case_report_created"):
        if prop(event, "status") != "ok":
            continue
        key = case_key(event, cases)
        if key is not None:
            reported.setdefault(key, ts_of(event))
    downloads: dict[tuple[object, object], list[object]] = defaultdict(list)
    for event in by_name(events, "output_downloaded"):
        if prop(event, "source") != "report":
            continue
        key = case_key(event, cases)
        if key is not None:
            downloads[key].append(ts_of(event))
    taken = sum(
        1
        for key, reported_at in reported.items()
        if any(reported_at <= moment and moment - reported_at <= window for moment in downloads.get(key, ()))
    )
    return {"n": len(reported), "taken": taken, "share": ratio(taken, len(reported))}


def screen_p95(events: Sequence[Event]) -> dict[str, object]:
    """Per ``api_latency.route_group``, the bucket holding the 95th percentile of sampled
    requests and the sample count (metric:screen-p95, H-B6)."""
    by_group: dict[str, list[int]] = defaultdict(list)
    for event in by_name(events, "api_latency"):
        rank = _LATENCY_RANK.get(str(prop(event, "latency_bucket")))
        if rank is not None:
            by_group[str(prop(event, "route_group"))].append(rank)
    result: dict[str, object] = {}
    for group, ranks in sorted(by_group.items()):
        p95_rank = quantile(ranks, 0.95)
        result[group] = {
            "n": len(ranks),
            "p95_bucket": LATENCY_BUCKETS[round(p95_rank)] if p95_rank is not None else NOT_COLLECTED,
        }
    return result


def hypothesis_b1(ttr: Mapping[str, object]) -> dict[str, object]:
    """H-B1: an HDD source run's TTR median vs. an SSD run's (confirm: ratio >= 1.3)."""
    by_disk = ttr.get("by_source_disk")
    hdd = by_disk.get("hdd", {}).get("median_ms") if isinstance(by_disk, Mapping) else None
    ssd = by_disk.get("ssd", {}).get("median_ms") if isinstance(by_disk, Mapping) else None
    if not hdd or not ssd:
        return {"hdd_vs_ssd_ratio": NOT_COLLECTED}
    return {"hdd_vs_ssd_ratio": hdd / ssd, "hdd_median_ms": hdd, "ssd_median_ms": ssd}


def hypothesis_b2(events: Sequence[Event], cases: Mapping) -> dict[str, object]:
    """H-B2: time from case_created to an ok report, for cases whose run had a confirm card
    (unanalyzed/problems) opened, vs. cases that never opened one."""
    confirmed_runs = {
        key for key in (run_key(e) for e in by_name(events, "intake_card_opened")
                        if prop(e, "card") in ("unanalyzed", "problems")) if key is not None
    }
    confirmed_cases = {
        key for e in events if run_key(e) in confirmed_runs and (key := case_key(e, cases)) is not None
    }
    created: dict[tuple[object, object], Event] = {}
    reported: dict[tuple[object, object], Event] = {}
    for event in events:
        key = case_key(event, cases)
        if key is None:
            continue
        if event.get("event") == "case_created":
            created.setdefault(key, event)
        elif event.get("event") == "case_report_created" and prop(event, "status") == "ok":
            reported.setdefault(key, event)
    common = created.keys() & reported.keys()

    def group(keys: set) -> dict[str, object]:
        spans = [_ms_between(reported[key], created[key]) for key in keys]
        return {"n": len(spans), "median_ms": quantile(spans, 0.5) if spans else NOT_COLLECTED}

    return {
        "with_confirm_card": group({key for key in common if key in confirmed_cases}),
        "without_confirm_card": group({key for key in common if key not in confirmed_cases}),
    }


def hypothesis_b6(events: Sequence[Event]) -> dict[str, object]:
    """H-B6: review_tag_applied rate of sessions with any slow (>=2s) api_latency bucket vs.
    sessions with none."""
    slow_buckets = {"2-10s", "10-60s", "60s+"}
    session_slow: dict[object, bool] = {}
    for event in by_name(events, "api_latency"):
        session = event.get("session_id")
        if not session:
            continue
        if prop(event, "latency_bucket") in slow_buckets:
            session_slow[session] = True
        else:
            session_slow.setdefault(session, False)
    tagged_sessions = {e.get("session_id") for e in by_name(events, "review_tag_applied") if e.get("session_id")}

    def group(sessions: list) -> dict[str, object]:
        return {"n": len(sessions), "tag_rate": ratio(sum(1 for s in sessions if s in tagged_sessions), len(sessions))}

    return {
        "slow_sessions": group([s for s, is_slow in session_slow.items() if is_slow]),
        "fast_sessions": group([s for s, is_slow in session_slow.items() if not is_slow]),
    }


def compute_hypotheses(events: Sequence[Event], cases: Mapping, ttr: Mapping[str, object]) -> dict[str, object]:
    return {
        "H-B1": hypothesis_b1(ttr),
        "H-B2": hypothesis_b2(events, cases),
        "H-B4": report_taken(events, cases),
        "H-B6": hypothesis_b6(events),
    }


def compute_metrics(events: Sequence[Event]) -> dict[str, object]:
    cases = run_cases(events)
    return {
        "wrc": weekly_reported_cases(events, cases),
        "ttv": time_to_value(events, cases),
        "ttfr": time_to_first_review(events),
        "ttft": time_to_first_tag(events),
        "first_result": first_result_time(events),
        "search_latency": search_latency(events),
        "full_scope_share": full_scope_share(events),
        "truncation_rate": truncation_rate(events),
        "time_to_triage": time_to_triage(events),
        "run_success": run_success(events),
        "parser_error_rate": parser_error_rate(events),
        "crash_rate": crash_rate(events),
        "active_installs": active_installs(events, cases),
        "ttr": time_to_result(events),
        "confirm_rate": confirm_rate(events),
        "report_taken": report_taken(events, cases),
        "screen_p95": screen_p95(events),
    }
