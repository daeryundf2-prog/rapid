"""Timeline payload of a run."""

from __future__ import annotations

import datetime as dt
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..artifact_profiles import resolve_records_path
from ..artifacts import SUPPORTED_ARTIFACT_KINDS, run_artifact_collection
from ..docs import scan_document_candidates
from ..files import run_files_scan
from ..input_root import resolve_input_root
from ..local_paths import output_conflicts
from ..provider_progress import stage_cancelled
from ..rules import RuleSet, StreamingTimelineAnnotator
from .artifact_events import iter_artifact_events
from .builder import TimelineBuilder, event_types
from .field_map import BUILD_STAMP_NOTE
from .file_events import (
    FileDate,
    ListedMftRecords,
    extract_docs_events,
    extract_document_candidate_events,
    iter_file_events,
)
from .inputs import TimelineError, load_input_payload, normalize_input_paths
from .spool import EventSpool
from .stats import TimelineStats
from .times import _is_zone_undetermined, has_day_precision
from .timezones import TimeBasisCounts, build_timezone_disclosure


def run_timeline(
    *,
    root: Path | None = None,
    input_kind: str | None = None,
    files_inputs: Sequence[Path] | None = None,
    docs_inputs: Sequence[Path] | None = None,
    artifacts_inputs: Sequence[Path] | None = None,
    rule_set: RuleSet | None = None,
    input_payloads: Mapping[str, Mapping[str, object]] | None = None,
    reference_time: dt.datetime | None = None,
    spool: EventSpool | None = None,
    output_paths: Sequence[Path] = (),
    record_inputs: list[Path] | None = None,
) -> dict[str, object]:
    """Build the timeline payload.

    ``reference_time`` (the start of the run) bounds the plausible range at
    reference + 1 day instead of the time the timeline is made.

    With a ``spool`` the events stay in it (``payload["events"]`` is the spool,
    open until the caller closes it) instead of a list.

    When the run stage is cancelled, the payload holds the events collected so
    far and ``summary.unread_input_count`` the artifact inputs not opened.
    """
    input_root = resolve_input_root(root or Path.cwd(), kind=input_kind)
    normalized_files = normalize_input_paths(files_inputs)
    normalized_docs = normalize_input_paths(docs_inputs)
    normalized_artifacts = normalize_input_paths(artifacts_inputs)
    inputs = [*normalized_files, *normalized_docs, *normalized_artifacts]
    if rule_set is not None and rule_set.path:
        inputs.append(Path(rule_set.path))
    for index, target in enumerate(output_paths):
        protected = [*inputs, *output_paths[:index]]
        if target.exists() and (root is not None or not (normalized_files and normalized_docs and normalized_artifacts)):
            protected.append(input_root.root_path)
        if output_conflicts(target, protected):
            raise TimelineError(f"timeline output overlaps an input or another output, or has other hard links: {target}")

    if root is None and not normalized_files and not normalized_docs and not normalized_artifacts:
        raise TimelineError("timeline requires a ROOT or at least one --files, --docs, or --artifacts input")

    stats = TimelineStats(now=reference_time, reference_basis="run-start")
    store = EventSpool() if spool is None else spool
    builder = TimelineBuilder(stats, store)
    file_times: dict[str, str | FileDate] = {}
    deleted_files: dict[str, str] = {}
    mft_records = ListedMftRecords()
    file_time_origin = ""
    if normalized_files:
        for input_path in normalized_files:
            payload = load_input_payload(input_path, expected_command="files", input_payloads=input_payloads)
            file_time_origin = file_time_origin or str(_summary(payload).get("time_origin") or "")
            builder.extend(iter_file_events(
                payload, input_path, stats=stats, file_times=file_times, deleted_files=deleted_files, mft_records=mft_records
            ))
    else:
        payload = run_files_scan(input_root, rule_set=rule_set)
        file_time_origin = str(_summary(payload).get("time_origin") or "")
        builder.extend(iter_file_events(
            payload, Path("generated:files"), stats=stats, file_times=file_times, deleted_files=deleted_files, mft_records=mft_records
        ))

    if normalized_docs:
        for input_path in normalized_docs:
            payload = load_input_payload(input_path, expected_command="docs", input_payloads=input_payloads)
            builder.extend(extract_docs_events(payload, input_path, file_times=file_times, deleted_files=deleted_files))
    else:
        builder.extend(
            extract_document_candidate_events(scan_document_candidates(input_root), Path("generated:docs"), file_times=file_times, deleted_files=deleted_files)
        )

    unread_inputs = 0
    if normalized_artifacts:
        for input_path in normalized_artifacts:
            if stage_cancelled():
                unread_inputs += 1
                continue
            payload = load_input_payload(input_path, expected_command="artifacts", input_payloads=input_payloads)
            if (output_paths or record_inputs is not None) and (records := resolve_records_path(payload, input_path)) is not None:
                if any(output_conflicts(target, [records]) for target in output_paths):
                    raise TimelineError(f"timeline output overlaps artifact records: {records}")
                if record_inputs is not None:
                    record_inputs.append(records)
            builder.extend(iter_artifact_events(payload, input_path, stats=stats, mft_records=mft_records))
    else:
        for kind in SUPPORTED_ARTIFACT_KINDS:
            payload = run_artifact_collection(input_root, kind=kind, rule_set=rule_set)
            builder.extend(iter_artifact_events(payload, Path(f"generated:artifacts:{kind}"), stats=stats, mft_records=mft_records))

    event_type_counts: Counter[str] = Counter()
    merged_type_counts: Counter[str] = Counter()
    source_counts: Counter[str] = Counter()
    kind_counts: Counter[str] = Counter()
    basis = TimeBasisCounts()
    earliest = latest = None
    for event in store:
        event_type_counts[str(event["event_type"])] += 1
        merged_type_counts.update(event_types(event)[1:])
        source_counts[str(event["source"])] += 1
        kind_counts[str(event.get("timestamp_kind") or "")] += 1
        basis.add(event)
        # WHY: wall clocks of undetermined zone sort after every UTC instant (event_sort_key), so the evidence
        # time range is read from the instants alone; the wall-clock span is disclosed under ``timezone``.
        if not _is_zone_undetermined(event) and not has_day_precision(event):
            latest = str(event["timestamp"])
            earliest = latest if earliest is None else earliest

    payload = {
        "command": "timeline",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "root": str(input_root.root_path),
        "inputs": {
            "files": [str(path) for path in normalized_files],
            "docs": [str(path) for path in normalized_docs],
            "artifacts": [str(path) for path in normalized_artifacts],
        },
        "summary": {
            "input_file_count": len(normalized_files) + len(normalized_docs) + len(normalized_artifacts),
            "event_count": len(store),
            "source_counts": dict(source_counts),
            "event_type_counts": dict(event_type_counts),
            "merged_event_type_counts": dict(merged_type_counts),
            "timestamp_kind_counts": dict(kind_counts),
            "earliest_event_at": earliest,
            "latest_event_at": latest,
            "timezone": build_timezone_disclosure(stats.evidence_timezone, basis),
            "file_time_origin": file_time_origin or "unknown",
            "time_policy": {
                "event_sources": "아티팩트 내부 시각(TIMELINE_FIELD_MAP)과 파일시스템 fs_* 시각만 사용",
                "acquisition_copy_times": "취득 사본의 호스트 시각(source_file_*·사본 stat)은 이벤트로 쓰지 않음",
                "dedupe_key": (
                    "(source record, 시각 기준, timestamp): 같은 레코드·같은 시각의 라벨 변형은 labels[]로 한 이벤트. "
                    "오프셋 없는 현지 벽시계 시각은 숫자가 같아도 UTC 시각과 합치지 않음"
                ),
                "key_level_times": "ShimCache/UserAssist/BAM 키 LastWrite는 키당 한 이벤트",
                "inventory_key_times": (
                    "Amcache 인벤토리(드라이버·장치·바로 가기·DeviceCensus) 하위 키 LastWrite는 인벤토리 재작성 시각이므로 "
                    "하이브·섹션당 한 이벤트(가장 많은 키가 가진 시각)로 묶고 키별 시각 분포는 details에 둠"
                ),
                "aggregate_rows": "행별 아티팩트 시각을 복사한 집계 행(browser-history-downloads, logon-session 등)은 이벤트로 쓰지 않음",
                "build_stamps": BUILD_STAMP_NOTE,
                "local_unknown": (
                    "timezone=local-unknown 시각은 오프셋 없이(+00:00 미부착) 원문 벽시계 시각으로 저장. 원문에 오프셋도 "
                    "시간대 표기도 없는 시각도 같음(details.timezone_declared=false). UTC 시각들 뒤에 벽시계 시각끼리 정렬하고 "
                    "earliest/latest_event_at 범위에 넣지 않음"
                ),
            },
            **stats.as_dict(),
        },
        "events": store,
    }
    if unread_inputs:
        payload["summary"]["unread_input_count"] = unread_inputs
    if rule_set is not None:
        annotator = StreamingTimelineAnnotator(rule_set)
        store.update_each(annotator.annotate)
        annotator.apply(payload)
    if spool is None:
        payload["events"] = list(store)
        store.close()
    return payload


def _summary(payload: Mapping[str, object]) -> Mapping[str, object]:
    summary = payload.get("summary")
    return summary if isinstance(summary, Mapping) else {}
