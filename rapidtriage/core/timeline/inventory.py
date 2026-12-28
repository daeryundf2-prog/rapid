"""One event per inventory section for key times that a rewrite sets in bulk."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping

from .context import _short
from .stats import TimelineStats
from .times import _second_key

MAX_SUMMARY_LENGTH = 240


class _InventoryGroup:
    __slots__ = ("event_type", "field_path", "first_value", "kind", "provider", "sample_key", "source_record", "times", "timestamp_kind", "timezone")

    def __init__(
        self,
        *,
        event_type: str,
        timestamp_kind: str,
        field_path: str,
        timezone: str,
        kind: str,
        provider: str,
    ) -> None:
        self.event_type = event_type
        self.timestamp_kind = timestamp_kind
        self.field_path = field_path
        self.timezone = timezone
        self.kind = kind
        self.provider = provider
        self.source_record: dict[str, dict[str, object]] = {}
        self.times: Counter[str] = Counter()
        self.first_value: dict[str, str] = {}
        self.sample_key: dict[str, str] = {}


class InventoryKeyTimes:
    """One event per (hive, section, artifact type) for ``scope="inventory"``
    key times: the instant most keys share (the inventory rewrite; ties go to
    the latest), with the per-key time distribution in ``details``."""

    MAX_LISTED_TIMES = 10

    def __init__(self) -> None:
        self._groups: dict[tuple[str, str, str], _InventoryGroup] = {}

    def add(
        self,
        *,
        artifact_type: str,
        details: Mapping[str, object],
        detail_event: Mapping[str, object],
        timestamp: str,
        timezone: str,
        kind: str,
        provider: str,
        source_record: Mapping[str, object],
    ) -> None:
        source_path = str(details.get("source_path") or "")
        section = str(details.get("section") or artifact_type)
        key = (source_path, section, artifact_type)
        group = self._groups.get(key)
        if group is None:
            group = _InventoryGroup(
                event_type=str(detail_event["event_type"]),
                timestamp_kind=str(detail_event["timestamp_kind"]),
                field_path=str(detail_event["field_path"]),
                timezone=timezone,
                kind=kind,
                provider=provider,
            )
            self._groups[key] = group
        second = _second_key(timestamp)
        group.times[second] += 1
        group.source_record.setdefault(second, dict(source_record))
        group.first_value.setdefault(second, timestamp)
        group.sample_key.setdefault(second, str(details.get("key_name") or details.get("key_path") or ""))

    def events(self, stats: TimelineStats | None) -> list[dict[str, object]]:
        output: list[dict[str, object]] = []
        for (source_path, section, artifact_type), group in self._groups.items():
            times = group.times
            first_value = group.first_value
            sample_key = group.sample_key
            dominant = max(times.items(), key=lambda item: (item[1], item[0]))[0]
            key_count = sum(times.values())
            event_type = group.event_type
            if stats is not None and key_count > 1:
                stats.key_level_collapsed[event_type] += key_count - 1
            ordered = sorted(times)
            listed = sorted(times.most_common(self.MAX_LISTED_TIMES), key=lambda item: item[0])
            output.append(
                {
                    "timestamp": first_value[dominant],
                    "timestamp_kind": group.timestamp_kind,
                    "timezone": group.timezone,
                    "source": "artifacts",
                    "event_type": event_type,
                    "path": source_path,
                    "summary": _short(
                        f"{artifact_type}: {section} 인벤토리 키 {key_count}개 최종 수정(대표 시각, 서로 다른 시각 {len(times)}개)",
                        MAX_SUMMARY_LENGTH,
                    ),
                    "details": {
                        "kind": group.kind,
                        "provider": group.provider,
                        "artifact_type": artifact_type,
                        "field_path": group.field_path,
                        "source_record": group.source_record[dominant],
                        "scope": "inventory",
                        "section": section,
                        "source_path": source_path,
                        "key_count": key_count,
                        "keys_at_timestamp": times[dominant],
                        "distinct_key_times": len(times),
                        "key_time_min": first_value[ordered[0]],
                        "key_time_max": first_value[ordered[-1]],
                        "key_times": [
                            {"timestamp": first_value[second], "key_count": count, "sample_key": _short(sample_key[second], 160)}
                            for second, count in listed
                        ],
                        "key_times_truncated": len(times) > self.MAX_LISTED_TIMES,
                        "note": "인벤토리 하위 키 LastWrite(재작성 시각): 설치·연결·실행 시각 아님",
                    },
                }
            )
        return output
