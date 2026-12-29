"""User-activity classification and normalization of exported registry values."""

from __future__ import annotations

import hashlib
import re
import struct
from collections.abc import Mapping, Sequence

from ....core.report_grade import as_mapping
from ..._shared import parse_hex_bytes
from .indicators import RUN_KEY_SUFFIXES, executable_hint, suspicious_value_flags
from .values import clean_reg_value, decode_registry_sz, extract_utf16le_strings

USER_ACTIVITY_KEY_PATTERNS: tuple[tuple[str, str, str], ...] = (
    ("userassist", "execution", "UserAssist execution/activity"),
    ("typedurls", "browser-typed-url", "Typed browser URL"),
    ("typedpaths", "typed-path", "Typed Explorer path"),
    ("recentdocs", "recent-document", "RecentDocs MRU"),
    ("\\currentversion\\run", "persistence", "CurrentVersion Run persistence"),
    ("\\currentversion\\runonce", "persistence", "CurrentVersion RunOnce persistence"),
    ("\\currentversion\\runonceex", "persistence", "CurrentVersion RunOnceEx persistence"),
    ("\\currentversion\\runservices", "persistence", "CurrentVersion RunServices persistence"),
    ("\\currentversion\\runservicesonce", "persistence", "CurrentVersion RunServicesOnce persistence"),
    ("\\policies\\explorer\\run", "persistence", "Explorer policy Run persistence"),
    ("\\explorer\\comdlg32\\opensavepidlmru", "file-dialog-mru", "OpenSavePidlMRU file dialog history"),
    ("\\explorer\\comdlg32\\lastvisitedpidlmru", "file-dialog-mru", "LastVisitedPidlMRU file dialog history"),
    ("\\explorer\\runmru", "run-dialog-mru", "Run dialog MRU"),
    ("\\explorer\\recentdocs", "recent-document", "Explorer RecentDocs"),
    ("\\shell\\muicache", "muicache", "MUICache application display cache"),
    ("clipboard", "clipboard-history", "Clipboard history/settings"),
    ("\\shell\\bagmru", "shellbag", "ShellBags BagMRU"),
    ("\\shell\\bags", "shellbag", "ShellBags Bags"),
    ("mountpoints2", "mounted-device", "MountPoints2 device history"),
    ("\\network\\", "network-share", "Mapped network share"),
)
# WHY: artifact type: mapped drives are <user hive>\Network\<letter>; HKLM\...\Control\Network lists adapters.
USER_NETWORK_KEY = re.compile(r"(?:hkey_current_user|hkcu|(?:hkey_users|hku)\\[^\\]+)\\network\\")
MRU_LIST_NAMES = frozenset({"mrulist", "mrulistex"})
ROT13_TRANS = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm",
)


def _names_run_key(key: str, pattern: str) -> bool:
    # WHY: format: RunOnceEx keeps its commands one level down, in numbered sections.
    parent = key.rpartition("\\")[0]
    location = parent if pattern.endswith("\\runonceex") and parent.endswith(pattern) else key
    if not location.endswith(pattern):
        return False
    # WHY: evidence: a hive of another machine is exported under the name it was loaded with (HKLM\OFFLINE\Microsoft\Windows\...).
    return location.endswith(tuple("\\" + suffix.casefold() for suffix in RUN_KEY_SUFFIXES))


def classify_user_activity_key(value: str) -> dict[str, str] | None:
    if value.startswith("-"):
        return None
    lowered = value.lower()
    normalized = lowered.replace("/", "\\")
    for pattern, category, label in USER_ACTIVITY_KEY_PATTERNS:
        if pattern in {"typedurls", "typedpaths"} and normalized.rstrip("\\").rpartition("\\")[2] != pattern:
            continue
        if category == "persistence" and not _names_run_key(normalized.rstrip("\\"), pattern):
            continue
        if pattern in normalized and (category != "network-share" or USER_NETWORK_KEY.match(normalized)):
            return {"category": category, "label": label, "matched_pattern": pattern}
    return None


def decode_user_activity_values(key: str, values: Mapping[str, str], *, ansi: bool = False) -> dict[str, object]:
    decoded: dict[str, object] = {}
    lowered_key = key.lower()
    # WHY: evidence: the value names of a Run key are free text, so "MRUList" there is a command like any other.
    commands = (classify_user_activity_key(key) or {}).get("category") == "persistence"
    positions = {} if commands else export_mru_positions(lowered_key, values)
    for name, raw_value in sorted(values.items()):
        if not commands and name.casefold() in MRU_LIST_NAMES:
            continue
        cleaned = clean_reg_value(raw_value, ansi=ansi)
        payload_bytes = reg_export_hex_to_bytes(cleaned)
        payload_strings = extract_utf16le_strings(payload_bytes)[:8] if payload_bytes else []
        item: dict[str, object] = {
            "raw": cleaned,
            "value_name": name,
            "mru_position": positions.get(name.casefold()),
        }
        if payload_bytes:
            item["binary_payload"] = {
                "byte_count": len(payload_bytes),
                "sha256": hashlib.sha256(payload_bytes).hexdigest(),
                "utf16le_strings": payload_strings,
                "decode_status": "bounded-payload-hash-and-string-scan",
            }
        if "userassist" in lowered_key:
            item["decoded_name"] = decode_rot13_registry_value_name(name)
            item["activity_value"] = item["decoded_name"]
            item["note"] = "UserAssist value names are ROT13 encoded; binary counters require a dedicated parser for run counts and timestamps."
        elif "typedurls" in lowered_key or "typedpaths" in lowered_key:
            item["typed_value"] = cleaned
            item["activity_value"] = cleaned
        elif "runmru" in lowered_key:
            item["command"] = cleaned.removesuffix("\\1")
            item["activity_value"] = item["command"]
        elif "run" in lowered_key:
            item["command"] = cleaned
            item["executable_hint"] = executable_hint(cleaned)
            item["activity_value"] = cleaned
        elif "recentdocs" in lowered_key:
            item["recent_document_hint"] = decode_registry_sz(payload_bytes) or cleaned
            item["activity_value"] = item["recent_document_hint"]
        elif "opensavepidlmru" in lowered_key or "lastvisitedpidlmru" in lowered_key:
            item["file_dialog_hint"] = payload_strings[0] if payload_strings else cleaned
            item["activity_value"] = item["file_dialog_hint"]
        elif "muicache" in lowered_key:
            item["application_path_hint"] = name
            item["application_display_name_hint"] = cleaned
            item["activity_value"] = f"{name} -> {cleaned}" if cleaned else name
            item["note"] = "MUICache is an application display cache and is not standalone proof of execution."
        elif "clipboard" in lowered_key:
            item["clipboard_value_preview"] = payload_strings[0] if payload_strings else cleaned[:240]
            item["activity_value"] = item["clipboard_value_preview"]
            item["sensitive_content_warning"] = True
            item["note"] = "Clipboard-related values may contain sensitive content or sync settings; review authority and minimize disclosure."
        elif "mountpoints2" in lowered_key:
            item["mount_point_hint"] = name.strip("#")
            item["activity_value"] = item["mount_point_hint"]
        elif "\\network\\" in lowered_key:
            item["drive_letter"] = key.rstrip("\\").rsplit("\\", 1)[-1]
            item["network_share_hint"] = item["drive_letter"]
            item["activity_value"] = cleaned
        else:
            item["value"] = cleaned
            item["activity_value"] = cleaned
        decoded[name] = item
    return decoded


def build_normalized_user_activity_rows(
    *,
    key: str,
    classification: Mapping[str, str],
    decoded_values: Mapping[str, object],
    source_format: str,
) -> list[dict[str, object]]:
    category = str(classification.get("category") or "")
    label = str(classification.get("label") or "")
    if not decoded_values:
        return [
            {
                "activity_family": category,
                "activity_label": label,
                "key": key,
                "value_name": "",
                "display_value": key,
                "source_format": source_format,
                "confidence": 0.52 if source_format == "registry-hive" else 0.7,
                "reportability": "triage-pivot",
                "normalization_status": "key-or-string-only",
                "citation": {"registry_key": key, "value_name": ""},
            }
        ]
    rows: list[dict[str, object]] = []
    for value_name, raw_item in sorted(decoded_values.items()):
        item = raw_item if isinstance(raw_item, Mapping) else {"activity_value": str(raw_item)}
        display_value = str(
            item.get("activity_value")
            or item.get("typed_value")
            or item.get("command")
            or item.get("recent_document_hint")
            or item.get("file_dialog_hint")
            or item.get("value")
            or item.get("raw")
            or ""
        )
        payload = as_mapping(item.get("binary_payload"))
        rows.append(
            {
                "activity_family": category,
                "activity_label": label,
                "key": key,
                "value_name": str(value_name),
                "display_value": display_value,
                **({"timestamp": item["timestamp"], "timestamp_label": "typed_url_time"} if item.get("timestamp") else {}),
                "source_format": source_format,
                "mru_position": item.get("mru_position"),
                "binary_payload_sha256": str(payload.get("sha256") or ""),
                "binary_payload_byte_count": int(payload.get("byte_count") or 0),
                "confidence": 0.86 if source_format == "reg" else 0.52,
                "reportability": "review-pivot" if source_format == "reg" else "triage-pivot",
                "normalization_status": "value-normalized",
                "citation": {"registry_key": key, "value_name": str(value_name)},
            }
        )
    return rows


def registry_user_activity_profile(
    *,
    source_format: str,
    key: str,
    classification: Mapping[str, str],
    decoded_values: Mapping[str, object],
    normalized_rows: Sequence[Mapping[str, object]] | None = None,
    metadata: Mapping[str, object],
) -> dict[str, object]:
    category = str(classification.get("category") or "")
    decoded_count = len(decoded_values)
    normalized_rows = list(normalized_rows or [])
    reg_export = source_format == "reg"
    regf_valid = bool(metadata.get("regf_valid", reg_export))
    source_hashes = as_mapping(metadata.get("source_hashes"))
    return {
        "profile_version": "registry-user-activity-normalization-v1",
        "commercial_batch_id": "commercial-uplift-011-015",
        "item_number": 11,
        "target_artifacts": [
            "UserAssist",
            "RecentDocs",
            "RunMRU",
            "TypedURLs",
            "TypedPaths",
            "OpenSavePidlMRU",
            "LastVisitedPidlMRU",
            "MUICache",
            "Clipboard",
            "ShellBags",
            "MountPoints2",
            "Network",
            "ComDlg32",
        ],
        "activity_category": category,
        "activity_label": str(classification.get("label") or ""),
        "matched_pattern": str(classification.get("matched_pattern") or ""),
        "source_format": source_format,
        "current_decode_level": "normalized-values" if reg_export else "native-hive-string-pivot",
        "decoded_value_count": decoded_count,
        "normalized_activity_row_count": len(normalized_rows),
        "normalized_activity_schema": {
            "fields": [
                "activity_family",
                "activity_label",
                "key",
                "value_name",
                "display_value",
                "mru_position",
                "binary_payload_sha256",
                "citation",
            ],
            "safe_for_search_index": True,
            "binary_payload_policy": "hash-and-bounded-string-scan-only",
        },
        "target_artifact_coverage": user_activity_target_coverage(category, key, decoded_values),
        "source_integrity": {
            "source_sha256": source_hashes.get("sha256", ""),
            "regf_valid": regf_valid,
            "key_or_string_present": bool(key),
        },
        "reportability_decision": {
            "decision": "review-grade-user-activity-pivot" if reg_export else "do-not-report-as-final-user-activity",
            "allowed_use": "searchable-user-activity-row",
            "validation_required": not reg_export,
            "required_before_report": [
                "replay NTUSER.DAT/UsrClass.dat LOG transaction files when present",
                "decode binary UserAssist/ShellBag/MRU payloads with source offsets",
                "cross-check timestamps and user attribution against profile path and account SID",
                "diff critical rows against RECmd/ShellBagsExplorer/UserAssist parser output",
            ],
        },
        "large_data_controls": {
            "normalized_row_is_small": True,
            "raw_binary_payloads_are_not_expanded": True,
            "safe_for_case_db_indexing": True,
        },
        "analyst_wording": (
            "Registry export row normalized into a user activity artifact."
            if reg_export
            else "Hive string pivot only; treat as a lead until a native key/value parser confirms the path and values."
        ),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "native-user-hive-binary-payload-decode-required",
            "ntuser-usrclass-transaction-log-replay-required",
            "trusted-user-activity-parser-diff-required",
        ],
    }


def decode_rot13_registry_value_name(value: str) -> str:
    return value.translate(ROT13_TRANS)


def reg_export_hex_to_bytes(value: str) -> bytes:
    """Octets of a ``hex:`` literal, ``b""`` for another literal and when one of them is damaged."""
    kind, _, body = value.strip().partition(":")
    return parse_hex_bytes(body) if kind.lower().startswith("hex") else b""


def export_mru_positions(lowered_key: str, values: Mapping[str, str]) -> dict[str, int]:
    """Position (0 = most recent) by case-folded value name of an exported MRU key.

    ``MRUListEx`` lists numbered values as DWORDs and ``MRUList`` lettered ones, most recent first; TypedURLs
    and TypedPaths number their values from ``url1``. Elsewhere a number in a name is a slot, not an order.
    """
    if "typedurls" in lowered_key or "typedpaths" in lowered_key:
        matches = (re.fullmatch(r"url(\d+)", name.casefold()) for name in values)
        return {match[0]: int(match[1]) - 1 for match in matches if match and int(match[1])}
    lists = {name.casefold(): value for name, value in values.items() if name.casefold() in MRU_LIST_NAMES}
    positions: dict[str, int] = {}
    if "mrulistex" in lists:
        raw = reg_export_hex_to_bytes(lists["mrulistex"])
        for (item,) in struct.iter_unpack("<I", raw[: len(raw) - len(raw) % 4]):
            if item == 0xFFFFFFFF:
                break
            positions.setdefault(str(item), len(positions))
    elif "mrulist" in lists:
        for letter in clean_reg_value(lists["mrulist"]).casefold():
            positions.setdefault(letter, len(positions))
    return positions


def user_activity_target_coverage(
    category: str,
    key: str,
    decoded_values: Mapping[str, object],
) -> dict[str, object]:
    lowered_key = key.lower()
    value_text = " ".join(str(item) for item in decoded_values.values()).lower()
    combined = f"{lowered_key} {value_text}"
    targets = {
        "UserAssist": category == "execution" or "userassist" in combined,
        "RecentDocs": category == "recent-document" or "recentdocs" in combined,
        "RunMRU": category == "run-dialog-mru" or "runmru" in combined,
        "TypedURLs": category == "browser-typed-url" or "typedurls" in combined,
        "TypedPaths": category == "typed-path" or "typedpaths" in combined,
        "OpenSavePidlMRU": category == "file-dialog-mru" or "opensavepidlmru" in combined,
        "LastVisitedPidlMRU": category == "file-dialog-mru" or "lastvisitedpidlmru" in combined,
        "MUICache": category == "muicache" or "muicache" in combined,
        "Clipboard": category == "clipboard-history" or "clipboard" in combined,
        "ShellBags": category == "shellbag" or "bagmru" in combined or "\\bags" in combined,
        "MountPoints2": category == "mounted-device" or "mountpoints2" in combined,
        "Network": category == "network-share",
        "ComDlg32": "comdlg32" in combined,
    }
    return {
        "matched_targets": [name for name, matched in targets.items() if matched],
        "missing_in_this_row": [name for name, matched in targets.items() if not matched],
        "coverage_note": "Coverage is row-local; full case coverage is summarized by registry-summary user_activity_entries.",
    }


def user_activity_risk_flags(category: object, key: str, decoded_values: Mapping[str, object]) -> list[str]:
    flags = [f"user-activity:{category}"] if category else []
    lowered = " ".join([key, " ".join(str(value) for value in decoded_values.values())]).lower()
    if category == "persistence":
        flags.append("user-hive-persistence")
    if category in {"browser-typed-url", "typed-path", "recent-document", "file-dialog-mru", "run-dialog-mru", "muicache", "clipboard-history"}:
        flags.append("user-interaction-history")
    if category == "clipboard-history":
        flags.append("sensitive-content-review")
    if category == "shellbag":
        flags.append("folder-view-history")
    if category == "mounted-device":
        flags.append("mounted-device-history")
    flags.extend(suspicious_value_flags(lowered))
    return sorted(set(flags))
