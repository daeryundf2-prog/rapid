"""USB device installs recorded in setupapi.dev.log."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ....core.audit import compute_sha256
from ....core.files.recorded_times import file_modified
from ....core.filetime import UNDECLARED_WALL_CLOCK_TIMEZONE
from ....core.models import ArtifactRecord
from ....core.unread_evidence import note_zeroed_start
from ..._shared import mapping_field
from ..._walk import sorted_evidence_files
from .constants import PROVIDER_NAME
from .values import source_details

# Listed SetupAPI devices/entries per row; totals are always counted in full.
SETUPAPI_DEVICE_SAMPLE_LIMIT = 100
# Quotes and apostrophes delimit device strings in SetupAPI bodies
# (``Parameter = "USB\VID_...\SERIAL"``); they are never part of the ID.
USB_DEVICE_RE = re.compile(r"""(?i)(USBSTOR\\[^\s\]"']+|USB\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}[^\s\]"']*)""")
USB_VID_PID_RE = re.compile(r"(?i)VID_([0-9A-F]{4})&PID_([0-9A-F]{4})")
SETUPAPI_TIMESTAMP_RE = re.compile(r"(?P<date>\d{4}[/-]\d{2}[/-]\d{2})\s+(?P<time>\d{2}:\d{2}:\d{2}(?:\.\d+)?)")
# WHY: format: Windows renames a grown setupapi.dev.log to setupapi.dev.YYYYMMDD_HHMMSS.log and starts a new one; the
# first install of a device can sit only in such an archived log.
SETUPAPI_LOG_NAME_RE = re.compile(r"(?i)^setupapi\.dev(?:\.\d{8}_\d{6})?\.log$")


def collect_setupapi_usb_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    folders: dict[Path, list[tuple[Path, list[dict[str, object]]]]] = {}
    for path in sorted_evidence_files(root):
        if not SETUPAPI_LOG_NAME_RE.match(path.name):
            continue
        note_zeroed_start(path)
        stat_result = path.stat()
        scanned = [0]
        entries = parse_setupapi_usb_entries(path, scanned)
        scanned_bytes = scanned[0]
        if not entries:
            continue
        device_ids = sorted({str(entry["device_id"]) for entry in entries if entry.get("device_id")})
        usb_review_profile = setupapi_usb_review_profile(entries)
        validation_checks = {
            "setupapi_log_readable": True,
            "usb_device_ids_present": bool(device_ids),
            "install_context_lines_present": bool(entries),
            "device_profile_built": bool(usb_review_profile.get("device_count")),
            "registry_usbstor_mounteddevices_correlated": False,
        }
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="usb-setupapi-device-install-candidate",
            path=str(path.resolve()),
            supported=True,
            details={
                **source_details(path, "setupapi-dev-log"),
                "source_hashes": {"sha256": compute_sha256(path)},
                "size": stat_result.st_size,
                **file_modified(path, stat_result).fields("modified_at"),
                "timestamp_timezone": "UTC",
                **(
                    {"timestamp": entries[0]["timestamp_hint"], "timestamp_timezone": UNDECLARED_WALL_CLOCK_TIMEZONE}
                    if entries[0].get("timestamp_hint")
                    else file_modified(path, stat_result).fields("timestamp")
                ),
                "timestamp_source": "setupapi_context_timestamp" if entries[0].get("timestamp_hint") else "setupapi_log_modified_at",
                "coverage_status": "setupapi-usb-full-log-scan",
                # The window is the whole log, read line by line; a short
                # read (I/O error) is the only way bytes stay unscanned.
                "scan_window_bytes": scanned_bytes,
                "scan_truncated": scanned_bytes < stat_result.st_size,
                "unscanned_bytes": max(0, stat_result.st_size - scanned_bytes),
                "reportability": "triage",
                "device_id_candidates": device_ids[:SETUPAPI_DEVICE_SAMPLE_LIMIT],
                "device_id_count": len(device_ids),
                "usb_device_review_profile": usb_review_profile,
                "install_entries": entries[:SETUPAPI_DEVICE_SAMPLE_LIMIT],
                "install_entry_count": len(entries),
                "risk_flags": setupapi_usb_risk_flags(usb_review_profile),
                "parser_confidence": "high"
                if usb_review_profile.get("serial_number_count")
                else ("medium" if device_ids else "low"),
                "validation_required": True,
                "validation_checks": validation_checks,
                "validation_guidance": (
                    "SetupAPI USB rows identify install-context device IDs. Correlate with USBSTOR, Enum USB, "
                    "MountedDevices, and MFT/USN for first/last connection and drive-letter conclusions."
                ),
                "commercial_grade_ready": False,
                "commercial_grade_blockers": [
                    "usbstor-enum-mounteddevices-correlation-required",
                    "first-last-connect-timestamp-validation-required",
                    "trusted-usb-forensics-diff-required",
                ],
            },
        )
        folders.setdefault(path.parent, []).append((path, entries))
    # WHY: one row per device, beside the log-level summaries above. The registry row
    # (`windows-usb-device`) is keyed on the serial; a single summary row full of nested
    # profiles could not sit next to it, so SetupAPI's own view of a device never joined the
    # USB family. These rows carry the family's own keys (serial_number · vid · pid · vendor ·
    # product · first/last install context), so the grid, the USB family and 통합 보기's
    # device table tie all three artifact sources together by serial. The current and archived logs of
    # one INF folder describe one machine, so a device's first and last install span all of them.
    for logs in folders.values():
        yield from setupapi_usb_device_rows(setupapi_folder_devices(logs))


def parse_setupapi_usb_entries(path: Path, scanned: list[int] | None = None) -> list[dict[str, object]]:
    """Return USB device mentions with the start time of their own SetupAPI section.

    A section runs from its ``>>>  [header]`` through ``<<<  Section end``. The
    ``Section start`` timestamp follows the header, so entries are dated when the
    section closes; a timestamp never carries over into the next section, and a
    section without a start line leaves its entries undated.

    The whole log is read line by line: a device installed after any fixed
    prefix of a long-lived log is still found. ``scanned[0]``, when given,
    receives the number of bytes read.
    """
    if scanned is None:
        scanned = [0]
    entries: list[dict[str, object]] = []
    section: dict[str, object] | None = None
    pending_start = ""

    def close_section() -> None:
        nonlocal section
        if section is None:
            return
        for entry in section["entries"]:
            entry["timestamp_hint"] = section["start"]
            entry["section_start"] = section["start"]
            entry["section_end"] = section["end"]
            entry["section_header_line_number"] = section["header_line_number"]
            entry["timestamp_source"] = "setupapi-section-start" if section["start"] else "setupapi-section-start-missing"
        section = None

    for line_number, line in enumerate(iter_setupapi_lines(path, scanned), start=1):
        stripped = line.strip()
        timestamp_match = SETUPAPI_TIMESTAMP_RE.search(line)
        timestamp = (
            f"{timestamp_match.group('date').replace('/', '-')}T{timestamp_match.group('time')}"
            if timestamp_match
            else ""
        )
        lowered = stripped.lower()
        if stripped.startswith(">>>") and stripped[3:].lstrip().startswith("["):
            close_section()
            section = {"start": pending_start, "end": "", "header_line_number": line_number, "entries": []}
            pending_start = ""
        elif lowered.startswith(">>>") and "section start" in lowered and timestamp:
            if section is not None and not section["start"]:
                section["start"] = timestamp
            else:
                close_section()
                pending_start = timestamp
        elif lowered.startswith("<<<") and "section end" in lowered:
            if section is not None:
                section["end"] = timestamp
            pending_start = ""
        elif lowered.startswith("<<<") and "exit status" in lowered:
            if section is not None:
                for item in section["entries"]:
                    item["exit_status"] = stripped
            close_section()
        device_id = device_instance_id(line)
        if not device_id:
            continue
        entry: dict[str, object] = {
            "line_number": line_number,
            "device_id": device_id,
            "device_profile": parse_usb_device_id(device_id),
            "timestamp_hint": "",
            "section_start": "",
            "section_end": "",
            "section_header_line_number": None,
            "timestamp_source": "outside-setupapi-section",
            "context": stripped[:400],
        }
        entries.append(entry)
        if section is not None:
            section["entries"].append(entry)
    close_section()
    return entries


def device_instance_id(line: str) -> str:
    """The first USB device instance ID (``enumerator\\device\\instance``) of a SetupAPI line, or ``""``."""
    # WHY: format: SetupAPI also lists the hardware and compatible IDs it searched for (usbstor\gendisk,
    # usb\vid_0781&pid_5567&rev_0100); they have two parts, name a driver match rather than one device, and carry
    # no serial.
    for match in USB_DEVICE_RE.finditer(line):
        device_id = match.group(0).rstrip(".,);]")
        if len([part for part in device_id.split("\\") if part]) >= 3:
            return device_id
    return ""


def iter_setupapi_lines(path: Path, scanned: list[int]) -> Iterable[str]:
    """Decoded lines of a SetupAPI log; ``scanned[0]`` accumulates bytes read."""
    try:
        with path.open("rb") as handle:
            for index, raw in enumerate(handle):
                scanned[0] += len(raw)
                if index == 0:
                    raw = raw.removeprefix(b"\xef\xbb\xbf")
                yield from raw.decode("utf-8", errors="replace").splitlines()
    except OSError:
        return


def parse_usb_device_id(device_id: str) -> dict[str, object]:
    normalized = device_id.strip().strip("[]").rstrip(".,);]")
    parts = [part for part in normalized.split("\\") if part]
    lower = normalized.lower()
    vid_pid_match = USB_VID_PID_RE.search(normalized)
    serial_number = parts[-1] if len(parts) >= 3 else ""
    profile: dict[str, object] = {
        "profile_version": "usb-device-id-profile-v1",
        "normalized_device_id": normalized,
        "device_family": parts[0] if parts else "",
        "device_class": "usb-storage" if lower.startswith("usbstor\\") else "usb-device",
        "vendor_id": vid_pid_match.group(1).upper() if vid_pid_match else "",
        "product_id": vid_pid_match.group(2).upper() if vid_pid_match else "",
        "serial_number_candidate": serial_number,
        "serial_number_hash": hashlib.sha256(serial_number.encode("utf-8", errors="replace")).hexdigest()
        if serial_number
        else "",
        "contains_vid_pid": bool(vid_pid_match),
        "contains_storage_hint": lower.startswith("usbstor\\") or "disk&ven_" in lower,
    }
    if lower.startswith("usbstor\\") and len(parts) >= 2:
        profile.update(parse_usbstor_descriptor(parts[1]))
    return profile


def parse_usbstor_descriptor(descriptor: str) -> dict[str, object]:
    values: dict[str, str] = {}
    for token in descriptor.split("&"):
        if "_" not in token:
            continue
        key, value = token.split("_", 1)
        values[key.lower()] = value.replace("_", " ").strip()
    return {
        "storage_vendor": values.get("ven", ""),
        "storage_product": values.get("prod", ""),
        "storage_revision": values.get("rev", ""),
    }


def setupapi_device_profiles(entries: Sequence[Mapping[str, object]]) -> dict[str, dict[str, object]]:
    """One profile per device of ``entries``, keyed by the case-folded device ID."""
    device_profiles: dict[str, dict[str, object]] = {}
    for entry in entries:
        timestamp = str(entry.get("timestamp_hint") or "")
        status = str(entry.get("exit_status") or "").lower()
        if status and "0x00000000" not in status and "success" not in status:
            timestamp = ""
        profile = mapping_field(entry, "device_profile")
        device_id = str(entry.get("device_id") or profile.get("normalized_device_id") or "")
        if not device_id:
            continue
        # Windows device instance IDs are case-insensitive: one device logged
        # as ``USB\VID_..`` and ``usb\vid_..`` is still one device. Every
        # spelling is kept as written; the first one names the device.
        existing = device_profiles.setdefault(
            device_id.casefold(),
            {
                **profile,
                "device_id": device_id,
                "device_id_spellings": [],
                "first_timestamp_hint": timestamp,
                "last_timestamp_hint": timestamp,
                "line_numbers": [],
                "install_context_count": 0,
            },
        )
        if device_id not in existing["device_id_spellings"]:
            existing["device_id_spellings"].append(device_id)
        existing["install_context_count"] = int(existing.get("install_context_count") or 0) + 1
        if isinstance(existing.get("line_numbers"), list):
            existing["line_numbers"].append(entry.get("line_number"))
        if timestamp:
            if not existing.get("first_timestamp_hint") or timestamp < str(existing.get("first_timestamp_hint")):
                existing["first_timestamp_hint"] = timestamp
            if not existing.get("last_timestamp_hint") or timestamp > str(existing.get("last_timestamp_hint")):
                existing["last_timestamp_hint"] = timestamp
    return device_profiles


def setupapi_usb_review_profile(entries: Sequence[Mapping[str, object]]) -> dict[str, object]:
    timestamps = [str(entry.get("timestamp_hint")) for entry in entries if entry.get("timestamp_hint")]
    device_profiles = setupapi_device_profiles(entries)
    # Totals cover every device read; only the listed sample stops at 100.
    all_devices = sorted(device_profiles.values(), key=lambda item: str(item.get("device_id") or "").lower())
    devices = all_devices[:SETUPAPI_DEVICE_SAMPLE_LIMIT]
    serial_count = sum(1 for device in all_devices if device.get("serial_number_candidate"))
    storage_count = sum(1 for device in all_devices if device.get("contains_storage_hint"))
    return {
        "profile_version": "setupapi-usb-review-profile-v1",
        "device_count": len(all_devices),
        "devices_listed": len(devices),
        "devices_truncated": len(all_devices) > len(devices),
        "storage_device_count": storage_count,
        "serial_number_count": serial_count,
        "first_timestamp_hint": min(timestamps) if timestamps else "",
        "last_timestamp_hint": max(timestamps) if timestamps else "",
        "devices": devices,
        "correlation_targets": ["USBSTOR", "Enum\\\\USB", "MountedDevices", "setupapi.dev.log", "$MFT", "$UsnJrnl"],
        "reportability_warning": "SetupAPI proves install-context evidence only; drive-letter and first/last use require registry and timeline correlation.",
    }


def setupapi_folder_devices(
    logs: Sequence[tuple[Path, Sequence[Mapping[str, object]]]],
) -> list[tuple[Path, dict[str, object]]]:
    """Each device of the SetupAPI logs of one INF folder, with first and last install over all of them.

    A device is paired with the log that holds its first install; its line numbers are that log's.
    Only the first ``SETUPAPI_DEVICE_SAMPLE_LIMIT`` devices by ID are returned.
    """
    merged: dict[str, tuple[Path, dict[str, object]]] = {}
    for path, entries in logs:
        for key, device in setupapi_device_profiles(entries).items():
            device["setupapi_logs"] = [path.name]
            if key not in merged:
                merged[key] = (path, device)
                continue
            home, current = merged[key]
            current["setupapi_logs"].append(path.name)
            current["install_context_count"] = int(current["install_context_count"]) + int(
                device["install_context_count"]
            )
            for spelling in device["device_id_spellings"]:
                if spelling not in current["device_id_spellings"]:
                    current["device_id_spellings"].append(spelling)
            first, last = str(device["first_timestamp_hint"]), str(device["last_timestamp_hint"])
            if first and (not current["first_timestamp_hint"] or first < str(current["first_timestamp_hint"])):
                current["first_timestamp_hint"] = first
                current["line_numbers"] = device["line_numbers"]
                home = path
            if last and (not current["last_timestamp_hint"] or last > str(current["last_timestamp_hint"])):
                current["last_timestamp_hint"] = last
            merged[key] = (home, current)
    devices = sorted(merged.values(), key=lambda item: str(item[1].get("device_id") or "").lower())
    return devices[:SETUPAPI_DEVICE_SAMPLE_LIMIT]


def setupapi_usb_device_rows(devices: Sequence[tuple[Path, Mapping[str, object]]]) -> Iterable[ArtifactRecord]:
    """One ``usb-setupapi-device`` row per device SetupAPI installed, in the USB family's own keys.

    The summary rows keep the log-level numbers and the whole profiles; these rows are what the
    examiner reads next to the registry's ``windows-usb-device``. Each row points at the log that
    holds the device's first install.
    """
    for path, device in devices:
        serial = str(device.get("serial_number_candidate") or "")
        device_id = str(device.get("device_id") or device.get("normalized_device_id") or "")
        first = str(device.get("first_timestamp_hint") or "")
        last = str(device.get("last_timestamp_hint") or "")
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="usb-setupapi-device",
            path=str(path.resolve()),
            supported=True,
            details={
                **source_details(path, "setupapi-dev-log"),
                "reportability": "triage",
                "coverage_status": "parsed",
                # The USB family reads these keys, so this row sits beside the registry's.
                "serial_number": serial,
                "vid": str(device.get("vendor_id") or ""),
                "pid": str(device.get("product_id") or ""),
                "vendor": str(device.get("storage_vendor") or ""),
                "product": str(device.get("storage_product") or ""),
                "revision": str(device.get("storage_revision") or ""),
                "device_type": str(device.get("device_class") or ""),
                "usb_instance_id": device_id,
                # SetupAPI records an install context, never a connection: the first one is the
                # first time Windows set the device up on this machine.
                "first_install_at": first,
                "install_at": last,
                "timestamp": first or last,
                "timestamp_timezone": UNDECLARED_WALL_CLOCK_TIMEZONE if first or last else "",
                "install_context_count": int(device.get("install_context_count") or 0),
                "setupapi_line_numbers": [
                    line for line in (device.get("line_numbers") or []) if isinstance(line, int)
                ][:20],
                "device_id_spellings": device.get("device_id_spellings") or [],
                "setupapi_logs": device.get("setupapi_logs") or [path.name],
                "evidence_source": "setupapi.dev.log",
                "risk_flags": ["setupapi-usb-device-install"]
                + (["usb-storage-device-candidate"] if device.get("contains_storage_hint") else [])
                + ([] if serial else ["usb-serial-not-in-device-id"]),
                "validation_required": True,
                "validation_guidance": (
                    "SetupAPI 는 설치 맥락만 증명한다. 드라이브 문자와 최초·최종 연결은 "
                    "USBSTOR·Enum\\USB·MountedDevices 와 대조해야 한다."
                ),
            },
        )


def setupapi_usb_risk_flags(profile: Mapping[str, object]) -> list[str]:
    flags = ["setupapi-usb-device-install"]
    if int(profile.get("device_count") or 0) > 1:
        flags.append("multiple-usb-device-candidates")
    if int(profile.get("storage_device_count") or 0) > 0:
        flags.append("usb-storage-device-candidate")
    if int(profile.get("serial_number_count") or 0) > 0:
        flags.append("usb-serial-number-candidate")
    return flags
