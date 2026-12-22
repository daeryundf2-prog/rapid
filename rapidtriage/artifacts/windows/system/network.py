"""Windows hosts file, firewall log and WLAN profile artifacts."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Iterable, Mapping
from pathlib import Path

from ....core.audit import compute_sha256
from ....core.models import ArtifactRecord
from ....core.safe_xml import UnsafeXmlError, safe_xml_parse
from ..._shared import hashed_source_or_refusal
from ..._walk import sorted_evidence_files
from ..common import isoformat_from_timestamp
from .constants import (
    PROVIDER_NAME,
    SYSTEM_NATIVE_CAPABILITIES,
    SYSTEM_REPORT_GRADE_BLOCKERS,
)
from .manifest import with_system_deep_parser_manifest
from .review import (
    system_commercial_uplift_evidence,
    system_core_accuracy_gates,
    system_forensic_review,
    system_report_grade_assessment,
    system_validation_matrix,
)
from .values import (
    decode_text_auto,
    first_text,
    local_name,
    preview_text,
    read_lines,
    source_details,
    unique_preserve_order,
)

WIFI_PROFILE_ROOT_MARKER = "programdata/microsoft/wlansvc/profiles/interfaces"
FIREWALL_LOG_PATHS = (
    ("Windows", "System32", "LogFiles", "Firewall", "pfirewall.log"),
    ("Windows", "System32", "LogFiles", "Firewall", "pfirewall.log.old"),
)
# hosts 와 그 곁의 이름 해석 설정 파일. 경로는 윈도우가 고정으로 쓰는 자리다.
HOSTS_FILE_PATHS = (
    ("Windows", "System32", "drivers", "etc", "hosts"),
    ("Windows", "System32", "drivers", "etc", "hosts.ics"),
)
HOSTS_MAX_LINES = 5000
HOSTS_MAX_BYTES = 4 * 1024 * 1024
HOSTS_MAX_ENTRIES = 1000
HOSTS_MAX_NAMES_PER_LINE = 20


def collect_hosts_file(root: Path) -> Iterable[ArtifactRecord]:
    """``drivers\\etc\\hosts`` 의 항목 한 줄에 한 행.

    이름 해석을 가로채는 가장 단순한 수단이다. 악성코드는 보안 제품 도메인을 127.0.0.1 로
    묶고, 사내 유출 사건에서는 외부 호스트를 사설 IP 로 돌린다. 파일은 디스크에 그대로
    남는데 지금까지 어느 수집기도 읽지 않았다.

    기본 윈도우 hosts 는 주석뿐이므로 **항목이 하나라도 있으면 그 자체가 단서**다. 그 사실을
    행에 적는다 — 판정은 하지 않는다.
    """
    for parts in HOSTS_FILE_PATHS:
        path = root.joinpath(*parts)
        if not path.is_file():
            continue
        try:
            stat_result = path.stat()
        except OSError:
            continue
        snapshot = hashed_source_or_refusal(
            PROVIDER_NAME, path, algorithms=("sha256",), retain=HOSTS_MAX_BYTES
        )
        if isinstance(snapshot, ArtifactRecord):
            yield snapshot
            continue
        source_hashes, source_size = snapshot.hashes, snapshot.size
        byte_truncated = source_size > HOSTS_MAX_BYTES
        text = decode_text_auto(snapshot.read())
        lines = text.splitlines()
        if byte_truncated and not text.endswith(("\n", "\r")):
            # WHY: the retained byte cap cut the last kept hosts line short.
            lines = lines[:-1]
        entries: list[dict[str, object]] = []
        comment_lines = 0
        unparsed_lines = 0
        for index, line in enumerate(lines[:HOSTS_MAX_LINES]):
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("#"):
                comment_lines += 1
                continue
            parts = stripped.split("#", 1)[0].split()
            if len(parts) < 2:
                unparsed_lines += 1
                continue
            address, *names = parts
            entries.append(
                {
                    "line_number": index + 1,
                    "address": address,
                    "host_names": names[:HOSTS_MAX_NAMES_PER_LINE],
                    "host_name": names[0],
                    "redirect_kind": hosts_redirect_kind(address),
                    "raw_line": stripped[:300],
                }
            )
            if len(entries) >= HOSTS_MAX_ENTRIES:
                break
        source = source_details(path, "hosts-file")
        for entry in entries:
            yield ArtifactRecord(
                provider=PROVIDER_NAME,
                artifact_type="hosts-entry",
                path=str(path.resolve()),
                supported=True,
                details={
                    **source,
                    "coverage_status": "parsed",
                    "reportability": "triage",
                    "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
                    "timestamp_label": "modified",
                    "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
                    "source_size": source_size,
                    "source_hashes": source_hashes,
                    **entry,
                    "risk_flags": hosts_risk_flags(str(entry["address"]), entry["host_names"]),
                    "validation_guidance": (
                        "hosts 항목은 이름 해석을 바꾼다는 사실만 말한다. 누가 언제 넣었는지는 "
                        "파일 시각·$MFT·$UsnJrnl 과 대조해야 한다."
                    ),
                },
            )
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="hosts-file",
            path=str(path.resolve()),
            supported=True,
            details={
                **source,
                "coverage_status": "parsed",
                "reportability": "triage",
                "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp_label": "modified",
                "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
                "source_size": source_size,
                "source_hashes": source_hashes,
                "entry_count": len(entries),
                "comment_line_count": comment_lines,
                "unparsed_line_count": unparsed_lines,
                "scan_truncated": len(entries) >= HOSTS_MAX_ENTRIES or byte_truncated,
                # 기본 윈도우 hosts 는 주석만 있다: 항목이 있다는 것 자체가 볼 거리다.
                "has_entries": bool(entries),
                "risk_flags": ["hosts-entries-present"] if entries else [],
                "validation_guidance": (
                    "기본 hosts 는 주석뿐이다. 항목이 있으면 누가 언제 넣었는지 파일 시각과 "
                    "$MFT·$UsnJrnl 로 확인한다."
                ),
            },
        )


def hosts_redirect_kind(address: str) -> str:
    """항목이 어디로 보내는지 — 차단인지 다른 호스트로 돌리는지."""
    value = address.strip().lower()
    if value in {"127.0.0.1", "::1", "0.0.0.0", "0:0:0:0:0:0:0:1"}:
        return "loopback-or-null"
    if value.startswith(("10.", "192.168.", "169.254.")) or any(
        value.startswith(f"172.{octet}.") for octet in range(16, 32)
    ):
        return "private-address"
    return "routable-address"


def hosts_risk_flags(address: str, names: object) -> list[str]:
    flags = ["hosts-entry"]
    kind = hosts_redirect_kind(address)
    if kind == "loopback-or-null":
        flags.append("hosts-blocks-name")
    elif kind == "routable-address":
        # 바깥 주소로 돌리는 항목은 가로채기 후보다.
        flags.append("hosts-redirects-to-routable-address")
    listed = names if isinstance(names, list) else []
    if any(str(name).lower().startswith(("localhost", "::1")) for name in listed):
        flags.append("hosts-default-localhost-entry")
    return sorted(set(flags))


def collect_wifi_profile_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    for path in sorted_evidence_files(root):
        if path.suffix.lower() != ".xml":
            continue
        normalized = str(path).lower().replace("\\", "/")
        if WIFI_PROFILE_ROOT_MARKER not in normalized and "wlan" not in path.name.lower():
            continue
        profile = parse_wifi_profile(path)
        if not profile:
            continue
        stat_result = path.stat()
        review_profile = wifi_profile_review_profile(path, profile)
        validation_checks = {
            "profile_xml_parsed": True,
            "ssid_or_profile_name_present": bool(profile.get("ssid") or profile.get("profile_name")),
            "security_fields_present": bool(profile.get("authentication") or profile.get("encryption")),
            "credential_material_redacted": bool(review_profile.get("credential_material_redacted")),
            "connection_time_from_eventlog_correlated": False,
        }
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="wifi-profile",
            path=str(path.resolve()),
            supported=True,
            details={
                **source_details(path, "wlan-profile-xml"),
                "source_hashes": {"sha256": compute_sha256(path)},
                "size": stat_result.st_size,
                "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp_source": "wlan_profile_modified_at",
                "coverage_status": "wlan-profile-xml-normalized",
                "reportability": "triage",
                **profile,
                "wifi_profile_review_profile": review_profile,
                "risk_flags": wifi_profile_risk_flags(profile, review_profile),
                "parser_confidence": "high"
                if review_profile.get("security_level")
                else ("medium" if validation_checks["ssid_or_profile_name_present"] else "low"),
                "validation_required": True,
                "validation_checks": validation_checks,
                "validation_guidance": (
                    "WLAN profile XML shows configured networks and security settings. Correlate with WLAN-AutoConfig "
                    "EVTX/ETL and registry/network list artifacts before claiming connection time or physical presence."
                ),
                "commercial_grade_ready": False,
                "commercial_grade_blockers": [
                    "wlan-eventlog-connection-correlation-required",
                    "networklist-registry-correlation-required",
                    "trusted-wifi-profile-diff-required",
                ],
            },
        )


def parse_wifi_profile(path: Path) -> dict[str, object]:
    try:
        tree = safe_xml_parse(path)
    except (ET.ParseError, UnsafeXmlError, OSError):
        return {}
    root = tree.getroot()
    if local_name(root.tag).lower() != "wlanprofile" and not any(local_name(element.tag).lower() == "ssidconfig" for element in root.iter()):
        return {}
    profile_name = first_text(root, "name")
    ssid = wifi_ssid_name(root) or profile_name
    key_material = first_text(root, "keyMaterial")
    non_broadcast = first_text(root, "nonBroadcast")
    return {
        "profile_name": profile_name,
        "ssid": ssid,
        "ssid_hex": first_text(root, "hex"),
        "connection_type": first_text(root, "connectionType"),
        "connection_mode": first_text(root, "connectionMode"),
        "authentication": first_text(root, "authentication"),
        "encryption": first_text(root, "encryption"),
        "use_one_x": first_text(root, "useOneX"),
        "protected": first_text(root, "protected"),
        "hidden_network": str(non_broadcast).lower() == "true",
        "key_material_present": bool(key_material),
        "key_material_length": len(key_material) if key_material else 0,
        "key_material_redacted": bool(key_material),
        "mac_randomization": {
            "enabled": first_text(root, "enableRandomization"),
            "randomization_seed": first_text(root, "randomizationSeed"),
        },
    }


def wifi_ssid_name(root: ET.Element) -> str:
    for element in root.iter():
        if local_name(element.tag).lower() != "ssid":
            continue
        for child in list(element):
            if local_name(child.tag).lower() == "name" and child.text:
                return child.text.strip()
    return ""


def wifi_profile_review_profile(path: Path, profile: Mapping[str, object]) -> dict[str, object]:
    auth = str(profile.get("authentication") or "").lower()
    encryption = str(profile.get("encryption") or "").lower()
    if auth in {"open", "none"} or encryption in {"none", "wep"}:
        security_level = "weak-or-open"
    elif "wpa3" in auth or "wpa2" in auth or "wpa" in auth:
        security_level = "secured"
    elif auth:
        security_level = "configured"
    else:
        security_level = ""
    interface_guid = ""
    for part in path.parts:
        if part.startswith("{") and part.endswith("}"):
            interface_guid = part
            break
    key_present = bool(profile.get("key_material_present"))
    return {
        "profile_version": "wifi-profile-review-profile-v1",
        "interface_guid": interface_guid,
        "security_level": security_level,
        "credential_material_present": key_present,
        "credential_material_redacted": key_present,
        "credential_material_length": int(profile.get("key_material_length") or 0),
        "enterprise_authentication_candidate": bool(profile.get("use_one_x")) or "802.1x" in auth or "eap" in auth,
        "hidden_network": bool(profile.get("hidden_network")),
        "auto_connect": str(profile.get("connection_mode") or "").lower() == "auto",
        "mac_randomization_enabled": str((profile.get("mac_randomization") or {}).get("enabled") if isinstance(profile.get("mac_randomization"), Mapping) else "").lower() == "true",
        "correlation_targets": ["WLAN-AutoConfig EVTX", "NetworkList registry", "SRUM network rows", "DNS cache", "browser/network artifacts"],
        "reportability_warning": "Profile configuration is not proof of actual connection time without WLAN event/log correlation.",
    }


def wifi_profile_risk_flags(profile: Mapping[str, object], review_profile: Mapping[str, object] | None = None) -> list[str]:
    flags = ["wifi-profile"]
    review_profile = review_profile or {}
    authentication = str(profile.get("authentication") or "").lower()
    encryption = str(profile.get("encryption") or "").lower()
    if authentication in {"open", "none"} or encryption in {"none", "wep"}:
        flags.append("weak-or-open-wifi-profile")
    if review_profile.get("enterprise_authentication_candidate"):
        flags.append("wifi-enterprise-profile")
    elif authentication:
        flags.append("wifi-personal-or-shared-profile")
    if review_profile.get("credential_material_present"):
        flags.append("wifi-credential-material-present-redacted")
    if review_profile.get("hidden_network"):
        flags.append("hidden-wifi-profile")
    if str((profile.get("mac_randomization") or {}).get("enabled") if isinstance(profile.get("mac_randomization"), Mapping) else "").lower() == "true":
        flags.append("wifi-mac-randomization-enabled")
    return unique_preserve_order(flags)


def collect_firewall_logs(root: Path) -> Iterable[ArtifactRecord]:
    for parts in FIREWALL_LOG_PATHS:
        path = root.joinpath(*parts)
        if not path.is_file():
            continue
        rows = parse_firewall_log(path)
        stat_result = path.stat()
        validation_checks = {
            "w3c_fields_present": bool(rows),
            "blocked_entries_present": any(row.get("action", "").upper() == "DROP" for row in rows),
            "allowed_entries_present": any(row.get("action", "").upper() == "ALLOW" for row in rows),
            "firewall_rule_store_correlated": False,
            "firewall_policy_export_validated": False,
        }
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="firewall-log",
            path=str(path.resolve()),
            supported=True,
            details=with_system_deep_parser_manifest("firewall", {
                **source_details(path, "w3c-log"),
                "entry_count": len(rows),
                "blocked_count": sum(1 for row in rows if row.get("action", "").upper() == "DROP"),
                "sample_entries": rows[:20],
                "coverage_status": "firewall-w3c-log-normalized",
                "reportability": "triage",
                "parser_confidence": "medium" if rows else "low",
                "validation_required": True,
                "validation_checks": validation_checks,
                "core_accuracy_gates": system_core_accuracy_gates(
                    "firewall",
                    {
                        "source_path": str(path.resolve()),
                        "source_hashes": {"sha256": compute_sha256(path)},
                        "validation_checks": validation_checks,
                        "sample_entries": rows[:20],
                    },
                ),
                "system_validation_matrix": system_validation_matrix("firewall", validation_checks),
                "system_report_grade_assessment": system_report_grade_assessment("firewall", validation_checks),
                "system_native_capabilities": dict(SYSTEM_NATIVE_CAPABILITIES),
                "commercial_uplift_evidence": system_commercial_uplift_evidence(
                    "firewall",
                    {
                        "source_path": str(path.resolve()),
                        "source_hashes": {"sha256": compute_sha256(path)},
                        "artifact_type": "firewall-log",
                        "system_validation_matrix": system_validation_matrix("firewall", validation_checks),
                        "system_report_grade_assessment": system_report_grade_assessment("firewall", validation_checks),
                    },
                ),
                "forensic_review": system_forensic_review(
                    "firewall",
                    [
                        f"entry_count={len(rows)}",
                        f"blocked_count={sum(1 for row in rows if row.get('action', '').upper() == 'DROP')}",
                    ],
                    validation_checks,
                ),
                "commercial_grade_ready": False,
                "commercial_grade_blockers": SYSTEM_REPORT_GRADE_BLOCKERS,
                "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp_source": "firewall_log_modified_at",
                "source_hashes": {"sha256": compute_sha256(path)},
                "raw_preview": preview_text(path),
            }),
        )


def parse_firewall_log(path: Path) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    fields: list[str] = []
    for line in read_lines(path, limit=500):
        if line.startswith("#Fields:"):
            fields = line.removeprefix("#Fields:").strip().split()
            continue
        if not line or line.startswith("#") or not fields:
            continue
        values = line.split()
        rows.append(dict(zip(fields, values)))
    return rows
