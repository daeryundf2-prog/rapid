"""Microsoft Defender policy exports and support logs."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from pathlib import Path

from ....core.audit import compute_sha256
from ....core.files.recorded_times import file_modified
from ....core.models import ArtifactRecord
from ..._places import EvidencePlaces
from ..._walk import sorted_evidence_files
from ..registry_depth import unescape_reg_string
from .constants import (
    PROVIDER_NAME,
    SYSTEM_NATIVE_CAPABILITIES,
    SYSTEM_REPORT_GRADE_BLOCKERS,
)
from .manifest import with_system_deep_parser_manifest
from .review import (
    system_core_accuracy_gates,
    system_forensic_review,
    system_report_grade_assessment,
    system_review_fields,
    system_validation_matrix,
)
from .values import read_bounded_text, read_lines, source_details, unique_preserve_order

DEFENDER_SUPPORT_ROOT = ("ProgramData", "Microsoft", "Windows Defender", "Support")
DEFENDER_POLICY_SCAN_LIMIT = 1024 * 1024
DEFENDER_POLICY_SUFFIXES = {".reg", ".txt", ".csv"}
DEFENDER_POLICY_PATH_TERMS = (
    "windows defender",
    "mppreference",
    "mpcmdrun",
)
DEFENDER_PROTECTION_DISABLE_NAMES = {
    "disableantispyware",
    "disableantivirus",
    "disablerealtimemonitoring",
    "disablebehaviormonitoring",
    "disableioavprotection",
    "disableonaccessprotection",
    "disablescriptscanning",
    "disableblockatfirstseen",
    "disablearchivescanning",
}
DEFENDER_EXCLUSION_NAMES = {
    "exclusionpath",
    "exclusionprocess",
    "exclusionextension",
    "exclusionipaddress",
    "exclusions_paths",
    "exclusions_processes",
    "exclusions_extensions",
    "exclusions_ipaddresses",
}
DEFENDER_REG_VALUE_RE = re.compile(r'^\s*"(?P<name>[^"]+)"\s*=\s*(?P<value>.+?)\s*$')
DEFENDER_PREFERENCE_VALUE_RE = re.compile(
    r"^\s*(?P<name>Exclusion(?:Path|Process|Extension|IpAddress)|Disable[A-Za-z0-9]+|TamperProtection|PUAProtection)\s*[:=]\s*(?P<value>.+?)\s*$",
    re.IGNORECASE,
)


def _names_defender(place: str) -> bool:
    return any(term in place for term in DEFENDER_POLICY_PATH_TERMS)


def collect_defender_policy_artifacts(root: Path, notes: list[str] | None = None) -> Iterable[ArtifactRecord]:
    place = EvidencePlaces(root, DEFENDER_POLICY_PATH_TERMS, "Defender 정책으로")
    for path in sorted_evidence_files(root):
        if path.suffix.lower() not in DEFENDER_POLICY_SUFFIXES:
            continue
        if not _names_defender(place(path)):
            place.leave_out(path, lambda whole, path=path: _names_defender(whole) and defender_policy_profile(read_bounded_text(path, limit=DEFENDER_POLICY_SCAN_LIMIT))["policy_entries"])
            continue
        text = read_bounded_text(path, limit=DEFENDER_POLICY_SCAN_LIMIT)
        truncated = path.stat().st_size > DEFENDER_POLICY_SCAN_LIMIT
        if truncated and not text.endswith(("\n", "\r")):
            text = text[:max(text.rfind("\n"), text.rfind("\r")) + 1]
        profile = defender_policy_profile(text)
        if not profile["policy_entries"] and not (truncated and "mppreference" in path.name.lower()):
            continue
        stat_result = path.stat()
        source_hashes = {"sha256": compute_sha256(path)}
        risk_flags = defender_policy_risk_flags(profile)
        validation_checks = {
            "policy_source_readable": True,
            "policy_entries_present": True,
            "exclusion_or_disabled_control_present": bool(
                profile["exclusion_entries"] or profile["disabled_protection_entries"]
            ),
            "defender_eventlog_correlated": False,
            "mpcmdrun_history_correlated": False,
            "registry_hive_transaction_replayed": False,
        }
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="defender-policy-artifact",
            path=str(path.resolve()),
            supported=True,
            details=with_system_deep_parser_manifest("defender", {
                **source_details(path, "defender-policy-export"),
                "coverage_status": "defender-policy-tamper-pivot",
                "reportability": "triage",
                "parser_confidence": profile["parser_confidence"],
                "validation_required": True,
                "validation_guidance": (
                    "Defender policy/exclusion values are normalized from registry or MpPreference-style exports. "
                    "Correlate with Defender EVTX 5007, MPLog, registry transaction logs, process creation, and "
                    "authorized admin change records before report-grade tampering conclusions."
                ),
                "defender_policy_profile": profile,
                "scan_truncated": stat_result.st_size > DEFENDER_POLICY_SCAN_LIMIT,
                "policy_entries": profile["policy_entries"],
                "exclusion_entries": profile["exclusion_entries"],
                "disabled_protection_entries": profile["disabled_protection_entries"],
                "tamper_entries": profile["tamper_entries"],
                "risk_flags": risk_flags,
                "risk_score": min(100, 25 + len(risk_flags) * 15),
                "validation_checks": validation_checks,
                "core_accuracy_gates": system_core_accuracy_gates(
                    "defender",
                    {
                        "source_path": str(path.resolve()),
                        "source_hashes": source_hashes,
                        "validation_checks": validation_checks,
                        "interesting_entries": [
                            entry["name"] for entry in profile["policy_entries"][:25]
                        ],
                    },
                ),
                "system_validation_matrix": system_validation_matrix("defender", validation_checks),
                "system_report_grade_assessment": system_report_grade_assessment("defender", validation_checks),
                "system_native_capabilities": dict(SYSTEM_NATIVE_CAPABILITIES),
                "forensic_review": system_forensic_review(
                    "defender",
                    [
                        f"policy_entry_count={profile['policy_entry_count']}",
                        f"exclusion_count={profile['exclusion_entry_count']}",
                        f"disabled_control_count={profile['disabled_protection_entry_count']}",
                    ],
                    validation_checks,
                ),
                "commercial_grade_ready": False,
                "commercial_grade_blockers": [
                    "defender-event-policy-and-quarantine-correlation-required",
                    "registry-transaction-replay-required",
                    "administrator-change-attribution-required",
                ],
                **file_modified(path, stat_result).fields("modified_at", "timestamp"),
                "timestamp_source": "defender_policy_source_modified_at",
                "source_hashes": source_hashes,
                "raw_preview": text[:600],
            }),
        )
    place.tell(notes)


def defender_policy_profile(text: str) -> dict[str, object]:
    entries: list[dict[str, object]] = []
    current_key = ""
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            # WHY: Scripts and preferences also contain bracketed lines. The registry export format requires the hive name.
            if "\\" in stripped or stripped[1:].upper().startswith("HK"):
                current_key = stripped.strip("[]")
            continue
        entry = defender_policy_entry_from_reg_line(stripped, current_key)
        if entry is None and not current_key:
            entry = defender_policy_entry_from_preference_line(stripped)
        if entry is not None:
            entries.append({**entry, "line_number": number})
    exclusions = [entry for entry in entries if entry["category"] == "exclusion"]
    disabled_controls = [entry for entry in entries if entry["category"] == "protection-disabled"]
    tamper_entries = [entry for entry in entries if entry["category"] == "tamper-protection"]
    return {
        "profile_version": "defender-policy-profile-v1",
        "policy_entry_count": len(entries),
        "exclusion_entry_count": len(exclusions),
        "disabled_protection_entry_count": len(disabled_controls),
        "entries_truncated": len(entries) > 200 or len(exclusions) > 80 or len(disabled_controls) > 80 or len(tamper_entries) > 40,
        "policy_entries": entries[:200],
        "exclusion_entries": exclusions[:80],
        "disabled_protection_entries": disabled_controls[:80],
        "tamper_entries": tamper_entries[:40],
        "values_are_candidates": True,
        "parser_confidence": "high" if disabled_controls or exclusions else ("medium" if entries else "none"),
        "validation_required": True,
        "validation_guidance": (
            "Registry/MpPreference policy values are candidates for Defender tampering or administrative change. "
            "Report only after correlating Event ID 5007, registry transaction timing, process/user attribution, "
            "and sanctioned policy baselines."
        ),
    }


def defender_policy_entry_from_reg_line(line: str, current_key: str) -> dict[str, object] | None:
    match = DEFENDER_REG_VALUE_RE.match(line)
    if not match:
        return None
    key_lower = current_key.lower()
    name = unescape_reg_string(match.group("name").strip())
    # WHY: The export format gives an offline SOFTWARE hive its mount name.
    if not re.search(r"^[^\\]+\\[^\\]+\\(?:policies\\)?microsoft\\windows defender(?:\\|$)", key_lower):
        return None
    value = parse_defender_policy_value(match.group("value").strip())
    category = defender_policy_category(name, current_key, value)
    return {
        "name": name,
        "value": value,
        "raw_value": match.group("value").strip(),
        "key_path": current_key,
        "category": category,
        "source_format": "reg-export",
        "high_risk": category in {"exclusion", "protection-disabled", "tamper-protection"},
    }


def defender_policy_entry_from_preference_line(line: str) -> dict[str, object] | None:
    match = DEFENDER_PREFERENCE_VALUE_RE.match(line)
    if not match:
        return None
    name = match.group("name").strip()
    value = parse_defender_policy_value(match.group("value").strip())
    category = defender_policy_category(name, "", value)
    return {
        "name": name,
        "value": value,
        "raw_value": match.group("value").strip(),
        "key_path": "",
        "category": category,
        "source_format": "mppreference-export",
        "high_risk": category in {"exclusion", "protection-disabled", "tamper-protection"},
    }


def parse_defender_policy_value(raw_value: str) -> object:
    value = raw_value.strip().rstrip(",")
    lower = value.lower()
    if re.fullmatch(r"hex\(4\):\s*(?:[0-9a-f]{2},\s*){3}[0-9a-f]{2}", lower):
        return int.from_bytes(bytes.fromhex(lower.partition(":")[2].replace(",", " ")), "little")
    if lower.startswith("dword:"):
        try:
            return int(lower.split(":", 1)[1], 16)
        except ValueError:
            return value
    if value.startswith('"') and value.endswith('"'):
        return unescape_reg_string(value[1:-1])
    return value


def defender_policy_category(name: str, key_path: str, value: object) -> str:
    lower_name = name.lower()
    lower_key = key_path.lower()
    truthy = value in {1, "1", "True", "true", "Enabled", "enabled"}
    if value == "-":
        return "value-deletion"
    if lower_name in DEFENDER_EXCLUSION_NAMES and str(value).strip() in {"{}", "[]", ""}:
        return "empty-list"
    if lower_name in DEFENDER_EXCLUSION_NAMES or "exclusions" in lower_key:
        return "exclusion"
    if lower_name in DEFENDER_PROTECTION_DISABLE_NAMES and truthy:
        return "protection-disabled"
    if "tamper" in lower_name:
        return "tamper-protection"
    if lower_name.startswith("disable"):
        return "protection-setting"
    return "policy-setting"


def defender_policy_risk_flags(profile: Mapping[str, object]) -> list[str]:
    flags = ["defender-policy-pivot"]
    if profile.get("exclusion_entries"):
        flags.append("defender-exclusion-candidate")
    if profile.get("disabled_protection_entries"):
        flags.append("defender-protection-disabled-candidate")
    if profile.get("tamper_entries"):
        flags.append("defender-tamper-setting-candidate")
    return unique_preserve_order(flags)


DEFENDER_INTERESTING_EXCERPT_LIMIT = 25


def collect_defender_support(root: Path) -> Iterable[ArtifactRecord]:
    support_root = root.joinpath(*DEFENDER_SUPPORT_ROOT)
    if not support_root.is_dir():
        return
    for path in sorted(support_root.glob("MPLog*.log"), key=lambda item: item.name.lower()):
        if not path.is_file():
            continue
        # Every line is counted: the summary counts cover the whole log. Only the
        # quoted excerpt list is bounded, and that bound is stated in the row.
        lines = read_lines(path, limit=None)
        entries = [
            (i, line)
            for i, line in enumerate(lines, 1)
            if any(token in line.lower() for token in ("threat", "malware", "quarantine", "exclusion", "remediation"))
        ]
        all_interesting = [line for _, line in entries]
        interesting = all_interesting[:DEFENDER_INTERESTING_EXCERPT_LIMIT]
        stat_result = path.stat()
        source_hashes = {"sha256": compute_sha256(path)}
        validation_checks = {
            "log_readable": True,
            "interesting_entries_present": bool(interesting),
            "threat_or_quarantine_terms_present": any(
                any(token in line.lower() for token in ("threat", "malware", "quarantine"))
                for line in all_interesting
            ),
            "defender_eventlog_correlated": False,
            "mpcmdrun_history_correlated": False,
            "signature_version_validated": False,
        }
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="defender-support-log",
            path=str(path.resolve()),
            supported=True,
            details=with_system_deep_parser_manifest("defender", {
                **source_details(path, "text-log"),
                "entry_count": len(lines),
                "interesting_entry_count": len(all_interesting),
                "interesting_entries": interesting,
                "interesting_line_numbers": [i for i, _ in entries[:len(interesting)]],
                "interesting_entries_limit": DEFENDER_INTERESTING_EXCERPT_LIMIT,
                "interesting_entries_truncated": len(all_interesting) > len(interesting),
                "coverage_status": "defender-mplog-triage",
                "reportability": "triage",
                "parser_confidence": "medium",
                "validation_required": True,
                **system_review_fields(
                    "defender",
                    path,
                    source_hashes,
                    validation_checks,
                    gate_evidence={"interesting_entries": interesting},
                    primary_evidence=[f"entry_count={len(lines)}", f"interesting_entry_count={len(all_interesting)}"],
                ),
                "commercial_grade_ready": False,
                "commercial_grade_blockers": SYSTEM_REPORT_GRADE_BLOCKERS,
                **file_modified(path, stat_result).fields("modified_at"),
                "timestamp": "",
                "timestamp_source": "",
                "source_hashes": source_hashes,
                "raw_preview": "\n".join(lines[:5]),
            }),
        )
