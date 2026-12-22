"""TimeZoneInformation rows from SYSTEM hives and .reg exports."""

from __future__ import annotations

import re
import struct
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ....core.models import ArtifactRecord
from ..registry_depth import iter_export_keys, read_export_lines
from .constants import PARSER_VERSION, PROVIDER_NAME
from .hive_rows import NativeHiveRowContext
from .values import registry_int, registry_signed_dword, registry_text

TIMEZONE_EXPORT_KEY_PATTERN = re.compile(
    r"\\(?P<control_set>ControlSet\d{3}|CurrentControlSet)\\Control\\TimeZoneInformation$", re.IGNORECASE
)
TIME_ZONE_KO_LABELS = {
    "Korea Standard Time": "대한민국 표준시(KST)",
    "Tokyo Standard Time": "일본 표준시(JST)",
    "China Standard Time": "중국 표준시(CST)",
    "UTC": "협정 세계시(UTC)",
    "Pacific Standard Time": "미국 태평양 표준시",
}


def timezone_records(context: NativeHiveRowContext, ccs: str) -> Iterable[ArtifactRecord]:
    hive = context.hive
    relative = f"{ccs}\\Control\\TimeZoneInformation"
    key = hive.open_key(relative)
    if key is None:
        return
    fields = timezone_fields(hive.values_dict(key))
    yield context.row(
        "windows-timezone",
        label="시간대 설정",
        relative_key=relative,
        key=key,
        fields=fields,
        raw_preview=timezone_preview(fields),
    )


def timezone_fields(values: Mapping[str, object]) -> dict[str, object]:
    """Report fields of a ``TimeZoneInformation`` key (native hive or ``.reg`` export values)."""
    bias = registry_signed_dword(values.get("Bias"))
    active_bias = registry_signed_dword(values.get("ActiveTimeBias"))
    effective_bias = active_bias if active_bias is not None else bias
    offset_minutes = -effective_bias if effective_bias is not None else None
    utc_offset = ""
    if offset_minutes is not None:
        sign = "+" if offset_minutes >= 0 else "-"
        utc_offset = f"{sign}{abs(offset_minutes) // 60:02d}:{abs(offset_minutes) % 60:02d}"
    key_name = registry_text(values.get("TimeZoneKeyName"))
    return {
        "time_zone_key_name": key_name,
        "time_zone_label_ko": TIME_ZONE_KO_LABELS.get(key_name, key_name),
        "standard_name": registry_text(values.get("StandardName")),
        "daylight_name": registry_text(values.get("DaylightName")),
        "bias_minutes": bias,
        "active_time_bias_minutes": active_bias,
        "standard_bias_minutes": registry_signed_dword(values.get("StandardBias")),
        "daylight_bias_minutes": registry_signed_dword(values.get("DaylightBias")),
        "standard_start": timezone_transition_rule(values.get("StandardStart")),
        "daylight_start": timezone_transition_rule(values.get("DaylightStart")),
        "dynamic_daylight_time_disabled": registry_int(values.get("DynamicDaylightTimeDisabled")),
        "utc_offset": utc_offset,
        "utc_offset_minutes": offset_minutes,
        "bias_semantics": "Bias = UTC − 현지시각(분). UTC 오프셋은 −ActiveTimeBias(없으면 −Bias)",
    }


def timezone_transition_rule(raw: object) -> dict[str, object] | None:
    """``StandardStart``/``DaylightStart`` TIME_FIELDS as a DST transition rule; ``None`` = no DST.

    The kernel stores the fields of RTL_TIME_ZONE_INFORMATION (year, month, day, hour, minute, second,
    milliseconds, weekday), not the SYSTEMTIME of the ``TZI`` values. With ``year`` 0 the rule recurs
    yearly and ``day`` is the week of the month (5 = last).
    """
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 16:
        return None
    year, month, day, hour, minute, _second, _milliseconds, day_of_week = struct.unpack_from("<8H", raw)
    if not 1 <= month <= 12:
        return None
    return {
        "year": year,
        "month": month,
        "day_of_week": day_of_week,
        "day": day,
        "day_semantics": "week-of-month (5 = last)" if year == 0 else "day-of-month",
        "hour": hour,
        "minute": minute,
    }


def timezone_preview(fields: Mapping[str, object]) -> str:
    utc_offset = fields.get("utc_offset")
    return f"시간대: {fields.get('time_zone_key_name')}" + (f" (UTC{utc_offset})" if utc_offset else "")


def export_timezone_records(
    path: Path, source_hashes: Mapping[str, str], *, lines: Sequence[str] | None = None
) -> Iterable[ArtifactRecord]:
    """``windows-timezone`` row of a ``.reg`` export of ``TimeZoneInformation``.

    A live acquisition without administrator rights has no SYSTEM hive copy, only
    ``reg export HKLM\\SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation``. One row per export:
    ``CurrentControlSet``, else the control set named by ``Select\\Current``, else the first one.
    """
    keys: dict[str, tuple[str, str, dict[str, object], int]] = {}
    current = None
    for key, values, line in iter_export_keys(read_export_lines(path) if lines is None else lines):
        if key.casefold().endswith("\\system\\select") and isinstance(values.get("Current"), int):
            current = values["Current"]
        match = TIMEZONE_EXPORT_KEY_PATTERN.search(key)
        if match:
            control_set = match.group("control_set")
            keys.setdefault(control_set.casefold(), (key, control_set, values, line))
    if not keys:
        return
    preferred = ("currentcontrolset", f"controlset{current:03d}" if isinstance(current, int) else "")
    chosen = next((name for name in preferred if name in keys), next(iter(keys)))
    key, control_set, values, line = keys[chosen]
    fields = timezone_fields(values)
    if not fields["time_zone_key_name"] and fields["utc_offset_minutes"] is None:
        return
    resolved = str(path.resolve())
    yield ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="windows-timezone",
        path=resolved,
        supported=True,
        details={
            "parser": "windows-registry-reg-export",
            "parser_version": PARSER_VERSION,
            "coverage_status": "mapped-reg-export",
            "reportability": "review",
            "label": "시간대 설정",
            "source_path": resolved,
            "source_format": "reg",
            "source_hashes": dict(source_hashes),
            "source_offset": line,
            "source_offset_unit": "line",
            "hive_hint": key.split("\\", 1)[0],
            "key_path": key,
            "key": key,
            "key_last_written_at": "",
            "control_set": control_set,
            **fields,
            "timestamp": "",
            "timestamp_label": "",
            "risk_flags": [],
            "risk_score": 0,
            "raw_preview": timezone_preview(fields),
        },
    )
