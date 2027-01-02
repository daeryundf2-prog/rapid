"""Evidence time zone detection and time-basis disclosure."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping

from .times import _is_wall_clock, _is_zone_undetermined, has_day_precision

# --- timezone disclosure -----------------------------------------------------

TIMEZONE_KEYS: tuple[str, ...] = (
    "evidence_timezone",
    "time_zone_key_name",
    "timezone_key_name",
    "time_zone_name",
    "timezone_name",
    "standard_name",
    "timezone",
    "time_zone",
)
TIMEZONE_BIAS_KEYS: tuple[str, ...] = ("bias_minutes", "active_time_bias_minutes", "utc_offset_minutes", "bias")


def detect_evidence_timezone(artifact_type: str, details: Mapping[str, object]) -> dict[str, object] | None:
    """Evidence time zone from a registry/system summary row (W2 TimeZoneInformation)."""
    if not (artifact_type.startswith(("registry", "windows-system", "windows-timezone", "windows-os")) or "timezone" in artifact_type):
        return None
    structured = details.get("timezone")
    if isinstance(structured, Mapping) and structured:
        # registry-summary.details.timezone (W2): {utc_offset, bias, key_name, label}
        name = structured.get("key_name") or structured.get("time_zone_key_name") or structured.get("label") or structured.get("standard_name")
        bias = structured.get("bias") if isinstance(structured.get("bias"), int) else structured.get("bias_minutes")
        return {
            "name": name,
            "label": structured.get("label"),
            "utc_offset": structured.get("utc_offset"),
            "bias_minutes": bias,
            "artifact_type": artifact_type,
            "source_path": details.get("source_path"),
        }
    candidates: list[Mapping[str, object]] = [details]
    for key in ("time_zone_information", "timezone_information", "timezone_info"):
        nested = details.get(key)
        if isinstance(nested, Mapping):
            candidates.insert(0, nested)
    for mapping in candidates:
        name = next((mapping.get(key) for key in TIMEZONE_KEYS if isinstance(mapping.get(key), str) and mapping.get(key)), None)
        if name:
            bias = next((mapping.get(key) for key in TIMEZONE_BIAS_KEYS if isinstance(mapping.get(key), int)), None)
            utc_offset = mapping.get("utc_offset") if isinstance(mapping.get("utc_offset"), str) else None
            return {
                "name": name,
                "utc_offset": utc_offset or None,
                "bias_minutes": bias,
                "artifact_type": artifact_type,
                "source_path": details.get("source_path"),
            }
    return None


def build_timezone_disclosure(evidence_timezone: Mapping[str, object] | None, basis: TimeBasisCounts) -> dict[str, object]:
    """Time-basis disclosure of the counted events: instants with a known offset are
    stored as UTC, offset-free local wall clocks as their original text."""
    counts = basis.as_dict()
    utc = int(counts["utc_event_count"])
    wall = int(counts["local_wall_clock_event_count"])
    if basis.days and not (utc or wall):
        storage, display = "date-only", "calendar date"
    elif not wall:
        storage, display = "UTC", "UTC (ISO 8601 +00:00)"
    elif utc:
        storage, display = "UTC+local-wall-clock", "UTC (ISO 8601 +00:00) and offset-free local wall clock (ISO 8601 without offset)"
    else:
        storage, display = "local-wall-clock", "offset-free local wall clock (ISO 8601 without offset)"
    note = "오프셋이 확인된 시각은 UTC ISO 8601(+00:00)로 정규화해 저장합니다."
    if basis.days:
        if utc or wall:
            storage += "+date-only"
            display += " and calendar date"
        note += f" 날짜만 있는 {basis.days}건은 기록된 날짜를 유지하며 시각 범위에서 뺍니다."
    if wall:
        labels = ", ".join(f"timezone={label} {count}건" for label, count in counts["local_wall_clock_by_timezone"].items())
        note += (
            f" 시간대 미확정 현지 벽시계 시각 {wall}건({labels})은 오프셋 없이 원문 그대로 저장하며 UTC 아님: "
            "원본(EXIF·ZIP DOS 시각 등)이 지역 시각이라 UTC 변환이 검증되지 않았습니다."
        )
    if basis.undeclared:
        note += f" 그중 {basis.undeclared}건은 원문에 오프셋도 시간대 표기도 없어 UTC로 간주하지 않았습니다."
    if basis.undetermined_range:
        note += " 정렬은 UTC 시각 뒤에 벽시계 시각끼리 따로 하며, 범위 판정에 UTC 시각처럼 쓰지 않습니다."
    return {
        "storage": storage,
        "display": display,
        **counts,
        "undeclared_zone_event_count": basis.undeclared,
        "local_wall_clock_earliest": basis.undetermined_range[0] if basis.undetermined_range else None,
        "local_wall_clock_latest": basis.undetermined_range[1] if basis.undetermined_range else None,
        "evidence_timezone": dict(evidence_timezone) if evidence_timezone else None,
        "evidence_timezone_status": "registry-reported" if evidence_timezone else "not-reported",
        "note": note,
    }


class TimeBasisCounts:
    """Events by stored time basis: UTC instants (text with an offset) and
    offset-free wall clocks per ``timezone`` label, added in time order."""

    def __init__(self) -> None:
        self.utc = 0
        self.days = 0
        self.wall: Counter[str] = Counter()
        self.undeclared = 0
        self.undetermined_range: tuple[str, str] | None = None

    def add(self, event: Mapping[str, object]) -> None:
        if has_day_precision(event):
            self.days += 1
            return
        if not _is_wall_clock(event):
            self.utc += 1
            return
        self.wall[str(event.get("timezone") or "")] += 1
        if _is_zone_undetermined(event):
            text = str(event["timestamp"])
            self.undetermined_range = (self.undetermined_range[0] if self.undetermined_range else text, text)
            details = event.get("details")
            if isinstance(details, Mapping) and details.get("timezone_declared") is False:
                self.undeclared += 1

    def as_dict(self) -> dict[str, object]:
        return {
            "utc_event_count": self.utc,
            **({"date_only_event_count": self.days} if self.days else {}),
            "local_wall_clock_event_count": sum(self.wall.values()),
            "local_wall_clock_by_timezone": dict(sorted(self.wall.items())),
        }


def time_basis_header(basis: TimeBasisCounts) -> str:
    """The report's storage line, counted from the rows it introduces."""
    counts = basis.as_dict()
    utc = int(counts["utc_event_count"])
    wall = int(counts["local_wall_clock_event_count"])
    if not utc and not wall and not basis.days:
        return "- 저장 시간대: 이벤트 없음 (오프셋이 확인된 시각은 UTC ISO 8601 +00:00로 정규화)"
    parts = []
    if basis.days:
        parts.append(f"날짜만 기록된 이벤트 {basis.days}건")
    if utc:
        parts.append(f"오프셋이 확인된 시각은 UTC ISO 8601(+00:00) {utc}건")
    if wall:
        parts.append(f"시간대 미확정 오프셋 없는 현지 벽시계 시각 {wall}건은 원문 그대로(UTC 아님, 행마다 timezone 표시)")
    label = "UTC" if utc else "현지 벽시계" if wall else "날짜"
    if sum(bool(n) for n in (utc, wall, basis.days)) > 1:
        label = "혼합"
    return f"- 저장 시간대: {label} — " + "; ".join(parts)
