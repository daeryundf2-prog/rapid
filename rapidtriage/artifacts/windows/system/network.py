"""Windows hosts file, firewall log and WLAN profile artifacts."""

from __future__ import annotations

import ipaddress
import re
import xml.etree.ElementTree as ET
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ....core.audit import compute_sha256
from ....core.files.recorded_times import file_modified
from ....core.models import ArtifactRecord
from ....core.safe_xml import UnsafeXmlError, safe_xml_parse
from ..._shared import (
    hashed_source_or_refusal,
    local_name,
    mapping_field,
    unreadable_source_record,
)
from ..._walk import sorted_evidence_files
from .constants import (
    PROVIDER_NAME,
    SYSTEM_REPORT_GRADE_BLOCKERS,
)
from .manifest import with_system_deep_parser_manifest
from .review import (
    system_review_fields,
)
from .values import (
    decode_text_auto,
    preview_text,
    source_details,
    unique_preserve_order,
)

WIFI_PROFILE_ROOT_MARKER = "programdata/microsoft/wlansvc/profiles/interfaces"
FIREWALL_LOG_PATHS = (
    ("Windows", "System32", "LogFiles", "Firewall", "pfirewall.log"),
    ("Windows", "System32", "LogFiles", "Firewall", "pfirewall.log.old"),
)
FIREWALL_SAMPLE_LIMIT = 20
# hosts 와 그 곁의 이름 해석 설정 파일. 경로는 윈도우가 고정으로 쓰는 자리다.
HOSTS_FILE_PATHS = (
    ("Windows", "System32", "drivers", "etc", "hosts"),
    ("Windows", "System32", "drivers", "etc", "hosts.ics"),
)
HOSTS_MAX_BYTES = 4 * 1024 * 1024
HOSTS_MAX_ENTRIES = 1000
HOSTS_MAX_NAMES_PER_LINE = 20
# WHY: RFC 1918, RFC 3927, RFC 4193 and RFC 4291; is_private would also take documentation and other special ranges.
HOSTS_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10")
)


def collect_hosts_file(root: Path) -> Iterable[ArtifactRecord]:
    """``drivers\\etc\\hosts`` 의 항목 한 줄에 한 행.

    이름 해석을 가로채는 가장 단순한 수단이다. 악성코드는 보안 제품 도메인을 127.0.0.1 로
    묶고, 사내 유출 사건에서는 외부 호스트를 사설 IP 로 돌린다. 파일은 디스크에 그대로
    남는데 지금까지 어느 수집기도 읽지 않았다.

    기본 윈도우 hosts 는 주석뿐이므로 **항목이 하나라도 있으면 그 자체가 단서**다. 그 사실을
    행에 적는다 — 판정은 하지 않는다.
    """
    paths = [root]
    for component in HOSTS_FILE_PATHS[0][:-1]:
        paths = [entry for directory in paths for entry in directory.iterdir()
                 if entry.name.casefold() == component.casefold() and not entry.is_symlink() and entry.is_dir()]
    wanted = {parts[-1].casefold() for parts in HOSTS_FILE_PATHS}
    for path in sorted(entry for directory in paths for entry in directory.iterdir() if entry.name.casefold() in wanted):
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
        lines = re.split(r"\r\n?|\n", text)
        if byte_truncated and not text.endswith(("\n", "\r")):
            # WHY: the retained byte cap cut the last kept hosts line short.
            lines = lines[:-1]
        entries, comment_lines, unparsed_lines = parse_hosts_lines(lines)
        valid_count = sum(entry["redirect_kind"] != "unrecognized-address" for entry in entries)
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
                    **file_modified(path, stat_result).fields("timestamp"),
                    "timestamp_label": "modified",
                    **file_modified(path, stat_result).fields("modified_at"),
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
                **file_modified(path, stat_result).fields("timestamp"),
                "timestamp_label": "modified",
                **file_modified(path, stat_result).fields("modified_at"),
                "source_size": source_size,
                "source_hashes": source_hashes,
                "entry_count": valid_count,
                "comment_line_count": comment_lines,
                "unparsed_line_count": unparsed_lines,
                "scan_truncated": len(entries) >= HOSTS_MAX_ENTRIES or byte_truncated,
                # 기본 윈도우 hosts 는 주석만 있다: 항목이 있다는 것 자체가 볼 거리다.
                "has_entries": bool(valid_count),
                "risk_flags": ["hosts-entries-present"] if valid_count else [],
                "validation_guidance": (
                    "기본 hosts 는 주석뿐이다. 항목이 있으면 누가 언제 넣었는지 파일 시각과 "
                    "$MFT·$UsnJrnl 로 확인한다."
                ),
            },
        )


def parse_hosts_lines(lines: Sequence[str]) -> tuple[list[dict[str, object]], int, int]:
    """Entries, comment line count and unparsed line count; reading stops at ``HOSTS_MAX_ENTRIES``."""
    entries: list[dict[str, object]] = []
    comment_lines = 0
    unparsed_lines = 0
    for line_number, line in enumerate(lines, start=1):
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
        if hosts_redirect_kind(address) == "unrecognized-address":
            unparsed_lines += 1
        entries.append(
            {
                "line_number": line_number,
                "address": address,
                "host_names": names,
                "host_name": names[0],
                "redirect_kind": hosts_redirect_kind(address),
                "raw_line": stripped[:300],
            }
        )
        if len(entries) >= HOSTS_MAX_ENTRIES:
            break
    return entries, comment_lines, unparsed_lines


def hosts_redirect_kind(address: str) -> str:
    """항목이 어디로 보내는지 — 차단인지 다른 호스트로 돌리는지."""
    try:
        parsed = ipaddress.ip_address(address.strip())
    except ValueError:
        return "unrecognized-address"
    if parsed == ipaddress.IPv4Address("255.255.255.255") or parsed.is_multicast:
        return "broadcast-or-multicast"
    if parsed.is_loopback or parsed.is_unspecified:
        return "loopback-or-null"
    if any(parsed in network for network in HOSTS_PRIVATE_NETWORKS):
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
    if address in {"127.0.0.1", "::1"} and any(str(name).lower() == "localhost" for name in listed):
        flags.append("hosts-default-localhost-entry")
    return sorted(set(flags))


def collect_wifi_profile_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    for path in sorted_evidence_files(root):
        if path.suffix.lower() != ".xml":
            continue
        normalized = str(path).lower().replace("\\", "/")
        if WIFI_PROFILE_ROOT_MARKER not in normalized and "wlan" not in path.name.lower():
            continue
        try:
            profile = parse_wifi_profile(path)
        except (ET.ParseError, UnsafeXmlError, LookupError, ValueError, OSError) as exc:
            yield unreadable_source_record(PROVIDER_NAME, path, OSError(f"WLAN XML: {type(exc).__name__}"))
            continue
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
                **file_modified(path, stat_result).fields("modified_at", "timestamp"),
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
    tree = safe_xml_parse(path)
    root = tree.getroot()
    if local_name(root.tag) != "WLANProfile":
        return {}
    namespace = root.tag.removesuffix("WLANProfile")

    def text(path: str) -> str:
        return (root.findtext("/".join(namespace + part for part in path.split("/"))) or "").strip()

    networks = []
    for config in root.findall(namespace + "SSIDConfig"):
        for item in config.findall(namespace + "SSID"):
            name = item.findtext(namespace + "name") or ""
            raw = (item.findtext(namespace + "hex") or "").strip()
            decoded = ""
            if raw:
                try:
                    decoded = bytes.fromhex(raw).decode("utf-8")
                except ValueError:
                    pass
            networks.append({"name": name, "hex": raw, "ssid": decoded or name,
                             "needs_review": bool(raw and (not decoded or (name and name != decoded)))})
    first = networks[0] if networks else {}
    key_material = text("MSM/security/sharedKey/keyMaterial")
    auth = "MSM/security/authEncryption/"
    connection_type = text("connectionType")
    non_broadcast = text("SSIDConfig/nonBroadcast") or text("nonBroadcast")
    return {
        "profile_name": text("name"),
        "ssid": first.get("ssid", ""),
        "ssid_hex": first.get("hex", ""),
        "ssids": networks,
        "connection_type": connection_type,
        "connection_mode": text("connectionMode") or ("auto" if connection_type == "ESS" else ""),
        "authentication": text(auth + "authentication"),
        "encryption": text(auth + "encryption"),
        "use_one_x": text(auth + "useOneX"),
        "protected": text("MSM/security/sharedKey/protected"),
        "hidden_network": non_broadcast.lower() in {"true", "1"},
        "key_material_present": bool(key_material),
        "key_material_length": len(key_material),
        "key_material_redacted": bool(key_material),
        "mac_randomization": {
            "enabled": root.findtext("{*}MacRandomization/{*}enableRandomization") or "",
            "randomization_seed": root.findtext("{*}MacRandomization/{*}randomizationSeed") or "",
        },
    }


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
    part = path.parent.name
    if path.parent.parent.name.casefold() == "interfaces" and part.startswith("{") and part.endswith("}"):
        interface_guid = part
    key_present = bool(profile.get("key_material_present"))
    one_x_enabled = str(profile.get("use_one_x") or "").lower() in {"true", "1"}
    return {
        "profile_version": "wifi-profile-review-profile-v1",
        "interface_guid": interface_guid,
        "security_level": security_level,
        "credential_material_present": key_present,
        "credential_material_redacted": key_present,
        "credential_material_length": int(profile.get("key_material_length") or 0),
        "enterprise_authentication_candidate": one_x_enabled or "802.1x" in auth or "eap" in auth,
        "hidden_network": bool(profile.get("hidden_network")),
        "auto_connect": str(profile.get("connection_mode") or "").lower() == "auto",
        "mac_randomization_enabled": str(mapping_field(profile, "mac_randomization").get("enabled")).strip().lower() in {"true", "1"},
        "correlation_targets": ["WLAN-AutoConfig EVTX", "NetworkList registry", "SRUM network rows", "DNS cache", "browser/network artifacts"],
        "reportability_warning": "Profile configuration is not proof of actual connection time without WLAN event/log correlation.",
    }


def wifi_profile_risk_flags(profile: Mapping[str, object], review_profile: Mapping[str, object]) -> list[str]:
    flags = ["wifi-profile"]
    if review_profile.get("security_level") == "weak-or-open":
        flags.append("weak-or-open-wifi-profile")
    if review_profile.get("enterprise_authentication_candidate"):
        flags.append("wifi-enterprise-profile")
    elif str(profile.get("authentication") or "").lower() not in {"", "open", "none"}:
        flags.append("wifi-personal-or-shared-profile")
    if review_profile.get("credential_material_present"):
        flags.append("wifi-credential-material-present-redacted")
    if review_profile.get("hidden_network"):
        flags.append("hidden-wifi-profile")
    if review_profile.get("mac_randomization_enabled"):
        flags.append("wifi-mac-randomization-enabled")
    return unique_preserve_order(flags)


def collect_firewall_logs(root: Path) -> Iterable[ArtifactRecord]:
    folder = root.joinpath(*FIREWALL_LOG_PATHS[0][:-1])
    if not folder.is_dir():
        return
    for path in sorted(folder.iterdir()):
        if not path.name.lower().endswith((".log", ".log.old")) or not path.is_file():
            continue
        try:
            initial = path.stat()
            invalid = 0
            samples: list[dict[str, str]] = []
            entry_count = blocked_count = allowed_count = 0
            for row in parse_firewall_log(path):
                if "parse_error" in row:
                    invalid += 1
                    continue
                entry_count += 1
                action = row.get("action", "").upper()
                blocked_count += action == "DROP"
                allowed_count += action == "ALLOW"
                if len(samples) < FIREWALL_SAMPLE_LIMIT:
                    samples.append(row)
            stat_result = path.stat()
            source_hashes = {"sha256": compute_sha256(path)}
            current = path.stat()
            if (initial.st_ino, initial.st_size, initial.st_mtime_ns, initial.st_ctime_ns) != (
                current.st_ino, current.st_size, current.st_mtime_ns, current.st_ctime_ns
            ):
                raise OSError("firewall log changed while reading")
            validation_checks = {
                "w3c_fields_present": bool(entry_count),
                "blocked_entries_present": bool(blocked_count),
                "allowed_entries_present": bool(allowed_count),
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
                    "entry_count": entry_count,
                    "unparsed_line_count": invalid,
                    "collection_status": "unreadable-partial" if invalid else "completed",
                    "blocked_count": blocked_count,
                    "sample_entries": samples,
                    "coverage_status": "firewall-w3c-log-normalized",
                    "reportability": "triage",
                    "parser_confidence": "medium" if entry_count else "low",
                    "validation_required": True,
                    **system_review_fields(
                        "firewall",
                        path,
                        source_hashes,
                        validation_checks,
                        gate_evidence={"sample_entries": samples},
                        primary_evidence=[f"entry_count={entry_count}", f"blocked_count={blocked_count}"],
                    ),
                    "commercial_grade_ready": False,
                    "commercial_grade_blockers": SYSTEM_REPORT_GRADE_BLOCKERS,
                    **file_modified(path, stat_result).fields("modified_at"),
                    "timestamp": "",
                    "timestamp_source": "",
                    "source_hashes": source_hashes,
                    "raw_preview": preview_text(path),
                }),
            )
        except OSError as exc:
            yield unreadable_source_record(PROVIDER_NAME, path, exc)


def parse_firewall_log(path: Path) -> Iterable[dict[str, str]]:
    """Every entry of a W3C firewall log, one at a time (the log can hold hundreds of thousands)."""
    time_format = ""
    fields: list[str] = []
    with path.open("rb") as stream:
        for number, raw in enumerate(stream, 1):
            line = raw.decode("utf-8-sig", errors="replace").strip()
            if line.lower().startswith("#version:"):
                time_format = ""
            if line.lower().startswith("#time format:"):
                time_format = line.partition(":")[2].strip()
                continue
            if line.lower().startswith("#fields:"):
                fields = line.partition(":")[2].lower().split()
                continue
            if not line or line.startswith("#"):
                continue
            values = line.split()
            # WHY: After an upgrade Windows may append the pid field under a header in the older log format.
            if not 0 < len(fields) <= len(values) or len(set(fields)) != len(fields) or "action" not in fields:
                yield {"parse_error": "missing or inconsistent #Fields", "line_number": str(number)}
                continue
            entry = {**dict(zip(fields, values, strict=False)), "line_number": str(number)}
            if time_format:
                entry["time_format"] = time_format
            yield entry
