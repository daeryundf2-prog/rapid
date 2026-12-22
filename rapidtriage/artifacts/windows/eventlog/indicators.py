"""Fields and pivots promoted from decoded BinXML and recovered strings."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from .constants import NATIVE_EVTX_BINXML_STATUS
from .values import channel_hint_from_path, first_matching_string


def native_evtx_indicators(strings: Sequence[str], path: Path) -> dict[str, object]:
    provider = first_matching_string(strings, "Microsoft-Windows-")
    channel = first_native_channel(strings) or channel_hint_from_path(path)
    command = first_command_string(strings)
    process_path = first_process_path(strings)
    ip_addresses = sorted(set(iter_ip_addresses(strings)))
    users = sorted(set(iter_user_candidates(strings)))
    urls = sorted(set(iter_url_candidates(strings)))
    paths = sorted(set(iter_path_candidates(strings)))
    # Identity/process/command values guessed from raw strings are kept only
    # as labelled ``*_candidate`` pivots; decoded BinXML fields replace them
    # (``merge_native_evtx_promoted_fields``) and nothing promotes a guess.
    return {
        "provider_name": provider,
        "channel": channel,
        "channel_hint_source": "record-string" if first_native_channel(strings) else "filename",
        "computer": first_matching_string(strings, "WIN-", ".local"),
        "command_line_candidate": command,
        "process_name_candidate": process_path,
        "source_ip_candidate": ip_addresses[0] if ip_addresses else "",
        "ip_addresses": ip_addresses[:20],
        "user_name_candidate": users[0] if users else "",
        "user_candidates": users[:20],
        "candidate_label": "string-scan-guess-not-identity",
        "candidate_label_ko": "문자열 추정값(신원·프로세스 필드로 쓰지 않음)",
        "url_candidates": urls[:20],
        "path_candidates": paths[:20],
        "string_count": len(strings),
    }


def native_evtx_parameter_candidates(
    indicators: Mapping[str, object],
    binxml: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    fields = (
        ("ProviderName", indicators.get("provider_name")),
        ("Channel", indicators.get("channel")),
        ("Computer", indicators.get("computer")),
        ("CommandLine", indicators.get("command_line") or indicators.get("command_line_candidate")),
        ("ProcessName", indicators.get("process_name") or indicators.get("process_name_candidate")),
        ("SourceIp", indicators.get("source_ip") or indicators.get("source_ip_candidate")),
        ("TargetUserName", indicators.get("user_name") or indicators.get("user_name_candidate")),
    )
    candidates = [
        {"name": name, "value": str(value), "confidence": "string-pivot"}
        for name, value in fields
        if value
    ]
    binxml_fields = binxml.get("value_fields", []) if isinstance(binxml, Mapping) else []
    if isinstance(binxml_fields, list):
        for item in binxml_fields:
            if not isinstance(item, Mapping):
                continue
            text = str(item.get("text") or "").strip()
            if not text:
                continue
            name = str(item.get("element_path") or item.get("element") or "BinXmlValue")
            candidates.append({"name": name, "value": text, "confidence": "binxml-value-text"})
    for value in indicators.get("url_candidates", []) if isinstance(indicators.get("url_candidates"), list) else []:
        candidates.append({"name": "Url", "value": str(value), "confidence": "string-pivot"})
    for value in indicators.get("path_candidates", []) if isinstance(indicators.get("path_candidates"), list) else []:
        candidates.append({"name": "Path", "value": str(value), "confidence": "string-pivot"})
    return candidates[:50]


def native_evtx_field_fidelity(binxml_status: str) -> str:
    if binxml_status == "template-substituted-partial":
        return "partial-binxml-template-substitution"
    if binxml_status != NATIVE_EVTX_BINXML_STATUS:
        return "partial-binxml-token-scan"
    return "partial-string-pivot"


def native_evtx_promoted_fields(binxml: Mapping[str, object]) -> dict[str, object]:
    value_fields = binxml.get("value_fields", []) if isinstance(binxml, Mapping) else []
    system_fields: dict[str, str] = {}
    event_data_fields: dict[str, str] = {}
    user_data_fields: dict[str, str] = {}
    flat_fields: dict[str, str] = {}
    event_data_sequence: list[dict[str, object]] = []
    event_data_values_by_name: dict[str, list[str]] = {}
    pending_event_data_name = ""
    event_data_index = 0

    if not isinstance(value_fields, list):
        value_fields = []

    for item in value_fields:
        if not isinstance(item, Mapping):
            continue
        path = str(item.get("element_path") or "").strip()
        text = str(item.get("text") or "").strip()
        if not path or not text:
            continue

        if path.startswith("Event/System/"):
            key = native_evtx_system_field_name(path.removeprefix("Event/System/"))
            if key:
                system_fields.setdefault(key, text)
            continue

        if path == "Event/EventData/Data/@Name":
            pending_event_data_name = text
            continue

        if path == "Event/EventData/Data":
            key = pending_event_data_name or f"Data{event_data_index}"
            event_data_index += 1
            pending_event_data_name = ""
            event_data_fields.setdefault(key, text)
            event_data_sequence.append(
                {
                    "index": event_data_index - 1,
                    "name": key,
                    "value": text,
                    "path": path,
                    "value_type": str(item.get("value_type") or ""),
                    "confidence": str(item.get("confidence") or ""),
                }
            )
            values = event_data_values_by_name.setdefault(key, [])
            if text not in values:
                values.append(text)
            continue

        if path.startswith("Event/EventData/"):
            key = native_evtx_leaf_field_name(path.removeprefix("Event/EventData/"))
            if key:
                event_data_fields.setdefault(key, text)
                event_data_sequence.append(
                    {
                        "index": event_data_index,
                        "name": key,
                        "value": text,
                        "path": path,
                        "value_type": str(item.get("value_type") or ""),
                        "confidence": str(item.get("confidence") or ""),
                    }
                )
                event_data_index += 1
                values = event_data_values_by_name.setdefault(key, [])
                if text not in values:
                    values.append(text)
            continue

        if path.startswith("Event/UserData/"):
            key = native_evtx_leaf_field_name(path.removeprefix("Event/UserData/"))
            if key:
                user_data_fields.setdefault(f"UserData.{key}", text)

    for key, value in system_fields.items():
        flat_fields.setdefault(key, value)
    for key, value in event_data_fields.items():
        flat_fields.setdefault(key, value)
    for key, value in user_data_fields.items():
        flat_fields.setdefault(key, value)

    return {
        "system_fields": system_fields,
        "event_data_fields": event_data_fields,
        "event_data_sequence": event_data_sequence[:200],
        "event_data_values_by_name": event_data_values_by_name,
        "user_data_fields": user_data_fields,
        "flat_fields": flat_fields,
    }


def native_evtx_system_field_name(path_suffix: str) -> str:
    normalized = path_suffix.strip("/")
    if not normalized or normalized.startswith("@"):
        return ""
    aliases = {
        "ProviderName": "ProviderName",
        "Provider/Name": "ProviderName",
        "Provider/@Name": "ProviderName",
        "EventID": "EventID",
        "EventID/Qualifiers": "EventIDQualifiers",
        "EventID/@Qualifiers": "EventIDQualifiers",
        "Version": "Version",
        "Level": "Level",
        "Task": "Task",
        "Opcode": "Opcode",
        "Keywords": "Keywords",
        "TimeCreated/SystemTime": "TimeCreated",
        "TimeCreated/@SystemTime": "TimeCreated",
        "EventRecordID": "EventRecordID",
        "Correlation/ActivityID": "CorrelationActivityID",
        "Correlation/@ActivityID": "CorrelationActivityID",
        "Correlation/RelatedActivityID": "CorrelationRelatedActivityID",
        "Correlation/@RelatedActivityID": "CorrelationRelatedActivityID",
        "Execution/ProcessID": "ProcessID",
        "Execution/@ProcessID": "ProcessID",
        "Execution/ThreadID": "ThreadID",
        "Execution/@ThreadID": "ThreadID",
        "Channel": "Channel",
        "Computer": "Computer",
        "Security/UserID": "UserID",
        "Security/@UserID": "UserID",
    }
    return aliases.get(normalized, normalized.split("/")[-1])


def native_evtx_leaf_field_name(path_suffix: str) -> str:
    normalized = path_suffix.strip("/")
    if not normalized or normalized.endswith("/@Name") or "/@" in normalized:
        return ""
    return normalized.rsplit("/", 1)[-1]


def merge_native_evtx_promoted_fields(
    indicators: Mapping[str, object],
    promoted: Mapping[str, object],
) -> dict[str, object]:
    output = dict(indicators)
    system = promoted.get("system_fields") if isinstance(promoted, Mapping) else {}
    event_data = promoted.get("event_data_fields") if isinstance(promoted, Mapping) else {}
    if not isinstance(system, Mapping):
        system = {}
    if not isinstance(event_data, Mapping):
        event_data = {}

    native_evtx_prefer(output, "provider_name", system.get("ProviderName"))
    native_evtx_prefer(output, "channel", system.get("Channel"))
    native_evtx_prefer(output, "computer", system.get("Computer"))
    native_evtx_prefer(output, "command_line", first_promoted_value(event_data, "CommandLine", "ProcessCommandLine", "ScriptBlockText"))
    native_evtx_prefer(output, "process_name", first_promoted_value(event_data, "NewProcessName", "ProcessName", "Image"))
    native_evtx_prefer(output, "source_ip", first_promoted_value(event_data, "IpAddress", "SourceAddress", "SourceIp", "SourceNetworkAddress"))
    native_evtx_prefer(output, "user_name", first_promoted_value(event_data, "TargetUserName", "SubjectUserName", "User"))
    output["promoted_system_field_count"] = len(system)
    output["promoted_event_data_field_count"] = len(event_data)
    return output


def first_promoted_value(fields: Mapping[str, object], *keys: str) -> str:
    for key in keys:
        value = str(fields.get(key) or "").strip()
        if value:
            return value
    return ""


def native_evtx_prefer(target: dict[str, object], key: str, value: object) -> None:
    text = str(value or "").strip()
    if text:
        target[key] = text


def native_evtx_message_preview(indicators: Mapping[str, object], strings: Sequence[str]) -> str:
    parts: list[str] = []
    labels = (
        ("provider", indicators.get("provider_name")),
        ("channel", indicators.get("channel")),
        ("computer", indicators.get("computer")),
        ("command", indicators.get("command_line")),
        ("process", indicators.get("process_name")),
        ("source_ip", indicators.get("source_ip")),
        ("user", indicators.get("user_name")),
    )
    for label, value in labels:
        text = str(value or "").strip()
        if text:
            parts.append(f"{label}={text}")
    seen = {part.split("=", 1)[-1] for part in parts}
    for value in strings:
        text = str(value or "").strip()
        if text and text not in seen:
            parts.append(text)
            seen.add(text)
        if len(parts) >= 20:
            break
    return " | ".join(parts)[:2000]


def first_native_channel(strings: Sequence[str]) -> str:
    for value in strings:
        lowered = value.lower()
        if "/operational" in lowered or "/admin" in lowered or "/debug" in lowered:
            return value
    for value in strings:
        if value in {"Security", "System", "Application", "Setup"}:
            return value
    return ""


_COMMAND_STRING_PATTERNS = (
    r"\bpowershell(?:\.exe)?\s+",
    r"\bpwsh(?:\.exe)?\s+",
    r"\bcmd\.exe\s+",
    r"\bwscript(?:\.exe)?\s+",
    r"\bcscript(?:\.exe)?\s+",
    r"\brundll32(?:\.exe)?\s+",
    r"\bregsvr32(?:\.exe)?\s+",
    r"\bmshta(?:\.exe)?\s+",
    r"\bwevtutil(?:\.exe)?\s+",
    r"\bvssadmin(?:\.exe)?\s+",
    r"\bwmic(?:\.exe)?\s+",
)
# One alternation is equivalent to trying each pattern with re.search.
_COMMAND_STRING_RE = re.compile("|".join(_COMMAND_STRING_PATTERNS))


def first_command_string(strings: Sequence[str]) -> str:
    for value in strings:
        if _COMMAND_STRING_RE.search(value.lower()):
            return value
    return ""


def first_process_path(strings: Sequence[str]) -> str:
    for value in strings:
        lowered = value.lower()
        if lowered.endswith(".exe") or "\\system32\\" in lowered or "\\syswow64\\" in lowered:
            return value
    return ""


def iter_ip_addresses(strings: Sequence[str]) -> Iterable[str]:
    for value in strings:
        for match in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", value):
            parts = [int(part) for part in match.split(".") if part.isdigit()]
            if len(parts) == 4 and all(0 <= part <= 255 for part in parts):
                yield match


def iter_user_candidates(strings: Sequence[str]) -> Iterable[str]:
    for value in strings:
        if re.fullmatch(r"[A-Za-z0-9._$-]{3,64}", value) and not value.lower().endswith((".exe", ".dll")):
            if not value.lower().startswith(("microsoft-", "windows", "system32")):
                yield value
        domain_user = re.search(r"\b[A-Za-z0-9_.-]+\\[A-Za-z0-9._$-]{2,64}\b", value)
        if domain_user:
            yield domain_user.group(0)


def iter_url_candidates(strings: Sequence[str]) -> Iterable[str]:
    for value in strings:
        for match in re.findall(r"https?://[^\s\"'<>]+", value):
            yield match.rstrip(".,;)")


def iter_path_candidates(strings: Sequence[str]) -> Iterable[str]:
    for value in strings:
        if re.search(r"[A-Za-z]:\\", value) or value.startswith("\\\\"):
            yield value


def native_evtx_confidence(details: Mapping[str, object]) -> float:
    score = 0.55
    if details.get("record_id"):
        score += 0.05
    if details.get("timestamp"):
        score += 0.05
    if details.get("provider_name"):
        score += 0.05
    if details.get("channel"):
        score += 0.05
    integrity = details.get("evtx_record_integrity") if isinstance(details.get("evtx_record_integrity"), Mapping) else {}
    if integrity.get("declared_size_valid"):
        score += 0.05
    if integrity.get("trailing_size_valid"):
        score += 0.05
    if details.get("command_line") or details.get("source_ip") or details.get("user_name"):
        score += 0.05
    if details.get("evtx_binxml_status") in {"basic-rendered", "partial-tokenized"}:
        score += 0.05
    if details.get("evtx_binxml_status") == "decoded":
        score += 0.1
    recovery = details.get("evtx_recovery_context") if isinstance(details.get("evtx_recovery_context"), Mapping) else {}
    if recovery.get("status") in {"slack-or-deleted-record-candidate", "corrupt-record-candidate"}:
        score = min(score, float(recovery.get("confidence") or 0.6))
    return min(0.82, round(score, 2))
