"""Artifact rows of .reg export keys."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import file_hashes
from ..registry_depth import (
    SECRET_PLACEHOLDER,
    decode_export_value,
    is_secret_value,
    iter_logical_lines,
    read_export_snapshot,
    unescape_reg_string,
)
from .analyst_review import registry_analyst_review_profile
from .citations import registry_record_source_viewer_locator
from .constants import PARSER_VERSION, PROVIDER_NAME
from .indicators import (
    executable_hint,
    registry_risk_flags,
    run_command_value,
    suspicious_value_flags,
)
from .user_activity import (
    build_normalized_user_activity_rows,
    classify_user_activity_key,
    decode_user_activity_values,
    registry_user_activity_profile,
    user_activity_risk_flags,
)
from .values import clean_reg_value, registry_filetime_from_bytes

REGISTRY_EXPORT_PATTERN = re.compile(r"^\[(?P<key>.+)]$")
REGISTRY_VALUE_PATTERN = re.compile(r'^(?P<name>@|"(?:[^"\\]|\\.)+")=(?P<value>.*)$')


def collect_reg_export(
    path: Path, *, lines: Sequence[str] | None = None, source_hashes: Mapping[str, str] | None = None
) -> Iterable[ArtifactRecord]:
    # Same decoding as the depth rows: UTF-16 only with a BOM or the UTF-16 NUL pattern, then
    # UTF-8, then CP949 (an even-length ANSI export is no longer misread as UTF-16).
    if lines is None or source_hashes is None:
        snapshot = read_export_snapshot(path, PROVIDER_NAME)
        if isinstance(snapshot, ArtifactRecord):
            yield snapshot
            return
        lines, source_hashes = snapshot
    if not lines:
        return

    ansi = next((line.strip() for line in lines if line.strip()), "") == "REGEDIT4"
    url_times: dict[str, dict[str, str | None]] = {}
    if any(line.strip().casefold().endswith("\\typedurlstime]") for line in lines):
        seen: set[tuple[str, str]] = set()
        for key, data, _ in _export_sections(lines):
            key = key.casefold()
            if key.startswith("-") or not key.endswith(("\\typedurls", "\\typedurlstime")):
                continue
            times = url_times.setdefault(key.removesuffix("time"), {})
            for name, literal in data.items():
                if literal.strip() == "-":
                    continue
                name = name.casefold()
                if (key, name) in seen:
                    times[name] = None
                elif key.endswith("time") and times.get(name, "") is not None:
                    times[name] = registry_filetime_from_bytes(decode_export_value(literal, ansi=ansi))
                seen.add((key, name))
    for key, values, oversized in _export_sections(lines):
        yield from _export_key_records(path, key, values, source_hashes, oversized, url_times.get(key.casefold()), ansi=ansi)


def _export_sections(lines: Sequence[str]) -> Iterable[tuple[str, dict[str, str], int]]:
    current_key = ""
    values: dict[str, str] = {}
    oversized = 0
    for _number, stripped in iter_logical_lines(lines):
        if stripped is None:
            oversized += 1
            continue
        key_match = REGISTRY_EXPORT_PATTERN.match(stripped)
        if key_match:
            if current_key:
                yield current_key, values, oversized
            current_key = key_match.group("key")
            values, oversized = {}, 0
            continue
        value_match = REGISTRY_VALUE_PATTERN.match(stripped)
        if current_key and value_match:
            raw_name = value_match.group("name")
            name = "(default)" if raw_name == "@" else unescape_reg_string(raw_name[1:-1])
            if name in values and current_key.casefold().endswith(("\\typedurls", "\\typedurlstime")):
                yield current_key, values, oversized
                values, oversized = {}, 0
            values[name] = value_match.group("value")
    if current_key:
        yield current_key, values, oversized


def _export_key_records(
    path: Path, key: str, values: dict[str, str], source_hashes: Mapping[str, str], oversized: int, times: Mapping[str, str | None] | None,
    *, ansi: bool,
) -> Iterable[ArtifactRecord]:
    """The key row and, for a user activity key, its activity row; dropped oversized values are counted."""
    record = build_registry_record(path, key, values, source_hashes, ansi=ansi)
    active = record.details["values"]
    if record.artifact_type == "registry-run-key":
        active = {item["value_name"]: active[item["value_name"]] for item in record.details["persistence_values"]}
    records = [record]
    if not record.details.get("run_metadata_only") and (active or not record.details.get("deleted_value_names")):
        records.append(build_registry_user_activity_from_reg(path, key, active, source_hashes, times=times, ansi=ansi))
    for record in records:
        if record is not None:
            if oversized:
                record.details["oversized_value_count"] = oversized
            yield record


def build_registry_record(
    path: Path,
    key: str,
    values: dict[str, str],
    source_hashes: Mapping[str, str] | None = None,
    *,
    ansi: bool = False,
) -> ArtifactRecord:
    resolved_hashes = dict(source_hashes or file_hashes(path))
    deleted = [name for name, literal in values.items() if literal.strip() == "-"]
    if key.startswith("-"):
        values = {}
    elif deleted:
        values = {name: raw for name, raw in values.items() if raw.strip() != "-"}
    # R5 L2: PuTTY/WinSCP password values of a .reg export are never copied.
    values = {name: SECRET_PLACEHOLDER if is_secret_value(key, name) else value for name, value in values.items()}
    lowered_key = key.lower()
    artifact_type = "registry-key"
    if "usb" in lowered_key or "usbstor" in lowered_key:
        artifact_type = "registry-usb"
    activity = classify_user_activity_key(key)
    persistence_values = []
    run = activity and activity["category"] == "persistence"
    if run:
        suffix = activity["matched_pattern"]
        root = key.replace("/", "\\").rstrip("\\").casefold().endswith(suffix)
        commands = {name: raw for name, raw in values.items() if run_command_value(suffix, root, name)}
        if commands or not (values or deleted):
            artifact_type = "registry-run-key"
            persistence_values = registry_persistence_values(commands, ansi=ansi)
    usb_device = registry_usb_device(key, values) if artifact_type == "registry-usb" else {}
    risk_flags = registry_risk_flags(key, values, run_key=artifact_type == "registry-run-key")
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type=artifact_type,
        path=str(path.resolve()),
        supported=True,
        details={
            "parser": "windows-registry-reg-export",
            **({"persistence_kind": key.rstrip("\\").rsplit("\\", 1)[-1]} if persistence_values else {}),
            "parser_version": PARSER_VERSION,
            "coverage_status": "mapped",
            "reportability": "triage",
            "source_path": str(path.resolve()),
            "source_format": "reg",
            "source_hashes": resolved_hashes,
            "source_viewer_locator": registry_record_source_viewer_locator(
                source_path=str(path.resolve()),
                source_hashes=resolved_hashes,
                hive_name="",
                hive_hint=key.split("\\", 1)[0],
                key_path=key,
                cell_offset=0,
                allocation_status="exported-reg-key",
                transaction_log_evidence={},
            ),
            "key": key,
            "hive_hint": key.split("\\", 1)[0],
            "value_count": len(values),
            "value_names": sorted(values),
            "values": dict(sorted(values.items())),
            "persistence_values": persistence_values,
            **({"run_metadata_only": True} if run and artifact_type != "registry-run-key" else {}),
            **({"deleted_value_names": deleted} if deleted else {}),
            **({"key_deletion": True} if key.startswith("-") else {}),
            "usb_device": usb_device,
            "risk_flags": risk_flags,
            "risk_score": min(100, len(risk_flags) * 20 + (30 if persistence_values else 0)),
            "raw_preview": f"[{key}]",
        },
    )


def build_registry_user_activity_from_reg(
    path: Path,
    key: str,
    values: Mapping[str, str],
    source_hashes: Mapping[str, str],
    *,
    times: Mapping[str, str | None] | None = None,
    ansi: bool = False,
) -> ArtifactRecord | None:
    classification = classify_user_activity_key(key)
    if classification is None:
        return None
    decoded_values = decode_user_activity_values(key, values, ansi=ansi)
    if times:
        for name, item in decoded_values.items():
            timestamp = times.get(name.casefold(), "")
            if timestamp is None:
                item["note"] = "Repeated URL or time value in the export. No unique timestamp."
            elif timestamp:
                item["timestamp"] = timestamp
    normalized_rows = build_normalized_user_activity_rows(
        key=key,
        classification=classification,
        decoded_values=decoded_values,
        source_format="reg",
    )
    risk_flags = user_activity_risk_flags(classification["category"], key, decoded_values)
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="registry-user-activity",
        path=str(path.resolve()),
        supported=True,
        details={
            "parser": "windows-registry-user-hive-activity",
            "parser_version": PARSER_VERSION,
            "coverage_status": "mapped-reg-export",
            "reportability": "review",
            "source_path": str(path.resolve()),
            "source_format": "reg",
            "source_hashes": dict(source_hashes),
            "hive_hint": key.split("\\", 1)[0],
            "user_hive_scope": "exported-user-hive" if key.upper().startswith("HKEY_CURRENT_USER") else "registry-export",
            "user_activity_category": classification["category"],
            "activity_label": classification["label"],
            "key": key,
            "value_count": len(values),
            "value_names": sorted(values),
            "decoded_values": decoded_values,
            "normalized_activity_rows": normalized_rows,
            "normalized_activity_row_count": len(normalized_rows),
            "registry_user_activity_profile": registry_user_activity_profile(
                source_format="reg",
                key=key,
                classification=classification,
                decoded_values=decoded_values,
                normalized_rows=normalized_rows,
                metadata={"source_hashes": dict(source_hashes), "regf_valid": True},
            ),
            "registry_analyst_review_profile": registry_analyst_review_profile(
                artifact_type="registry-user-activity",
                category=classification["category"],
                source_format="reg",
                hive_hint=key.split("\\", 1)[0],
                key_path=key,
                decoded_values=decoded_values,
                normalized_rows=normalized_rows,
                risk_flags=risk_flags,
                validation_required=False,
            ),
            "parser_confidence": 0.86,
            "evidence_strength": "registry-export-key",
            "risk_flags": risk_flags,
            "risk_score": min(100, 20 + len(risk_flags) * 20),
            "validation_required": False,
            "validation_guidance": "Registry export keys preserve explicit paths and values, but report-grade user activity should still be cross-checked against source hive hashes and collection context.",
            "raw_preview": f"[{key}]",
        },
    )


def registry_persistence_values(values: Mapping[str, str], *, ansi: bool = False) -> list[dict[str, object]]:
    entries: list[dict[str, object]] = []
    for name, raw_value in sorted(values.items()):
        command = clean_reg_value(raw_value, ansi=ansi)
        entries.append(
            {
                "value_name": name,
                "command": command,
                "executable_hint": executable_hint(command),
                "risk_flags": suspicious_value_flags(command),
            }
        )
    return entries


def registry_usb_device(key: str, values: Mapping[str, str]) -> dict[str, object]:
    values = {name.casefold(): value for name, value in values.items()}
    parts = [part for part in key.split("\\") if part]
    try:
        usbstor_index = next(index for index, part in enumerate(parts) if part.upper() == "USBSTOR")
    except StopIteration:
        usbstor_index = -1
    device_class = parts[usbstor_index + 1] if usbstor_index >= 0 and len(parts) > usbstor_index + 1 else ""
    serial = parts[usbstor_index + 2] if usbstor_index >= 0 and len(parts) > usbstor_index + 2 else ""
    return {
        "device_class": device_class,
        "serial_hint": serial,
        "friendly_name": clean_reg_value(values.get("friendlyname", "")),
        "parent_id_prefix": clean_reg_value(values.get("parentidprefix", "")),
    }
