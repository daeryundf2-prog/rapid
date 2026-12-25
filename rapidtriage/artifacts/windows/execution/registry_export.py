"""Execution records from .reg exports."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import normalize_key, parse_hex_bytes
from ..._walk import iter_evidence_paths
from ..registry.values import filetime_to_iso_ticks
from ..registry_depth import decode_export_bytes
from ..row_values import first_value
from .amcache_evidence import (
    amcache_entry_evidence,
    amcache_schema_version_profile,
)
from .amcache_rows import amcache_file_id_sha1
from .bam_dam_evidence import (
    bam_dam_entry_evidence,
)
from .constants import (
    EXECUTION_KEYWORDS,
    PARSER_VERSION,
    PROVIDER_NAME,
    REGISTRY_EXPORT_EXT,
    USERASSIST_EXECUTION_CAVEAT,
)
from .shimcache_evidence import (
    shimcache_entry_evidence,
    shimcache_layout_profile,
)
from .userassist import (
    build_userassist_schema_entry_record,
    decode_userassist_name,
    userassist_reg_export_rows,
)
from .validation import (
    execution_risk_flags,
    execution_validation_checks,
)
from .values import (
    display_name_for_execution_key,
    execution_device_path,
    first_hash_value,
    looks_like_executable_path,
    parse_timestamp_value,
    without_userassist_event,
)


def collect_execution_reg_exports(root: Path) -> Iterable[ArtifactRecord]:
    for path in sorted(iter_evidence_paths(root, f"*{REGISTRY_EXPORT_EXT}"), key=lambda item: str(item).lower()):
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        text = decode_export_bytes(raw)
        if not any(token.lower() in text.lower() for tokens in EXECUTION_KEYWORDS.values() for token in tokens):
            continue
        yield from reg_export_records(path, {"sha256": hashlib.sha256(raw).hexdigest()}, text)


def reg_export_records(path: Path, source_hashes: Mapping[str, str], text: str) -> Iterable[ArtifactRecord]:
    """Execution rows of every key in the decoded .reg ``text``, all citing ``source_hashes``."""
    current_key = ""
    values: dict[str, str] = {}
    pending = ""
    for line in [*text.splitlines(), ""]:
        stripped = line.strip()
        # regedit wraps long hex values over "\"-terminated continuation lines; join them so
        # multi-line binary values (UserAssist 72-byte records, BAM FILETIMEs) are not truncated.
        if pending:
            if stripped and not stripped.startswith("["):
                stripped = pending + stripped
                pending = ""
            else:
                # A cut-off export: keep the octets read so far and handle this line normally.
                name, value = parse_reg_value(pending)
                pending = ""
                if current_key and name:
                    values[name] = value
        if stripped.endswith("\\") and "=" in stripped and not stripped.startswith("["):
            pending = stripped[:-1]
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            if current_key:
                yield from build_execution_registry_key_records(path, source_hashes, current_key, values)
            current_key = stripped.strip("[]")
            values = {}
            continue
        name, value = parse_reg_value(stripped)
        if current_key and name:
            values[name] = value
    if current_key:
        yield from build_execution_registry_key_records(path, source_hashes, current_key, values)


def build_execution_registry_key_records(
    path: Path, source_hashes: Mapping[str, str], key: str, values: Mapping[str, str]
) -> Iterable[ArtifactRecord]:
    programs = [name for name in values if name.lower() not in BAM_METADATA_NAMES] if execution_key_type(key)[0] == "bam-entry" else []
    if programs:
        metadata = {name: value for name, value in values.items() if name.lower() in BAM_METADATA_NAMES}
        for index, name in enumerate(programs):
            row_values = {name: values[name], **metadata}
            yield build_execution_registry_record(path, source_hashes, key, row_values, program=name, index=index)
        return
    record = build_execution_registry_record(path, source_hashes, key, values)
    if record is not None:
        yield record
    parts = key.split("\\")
    if len(parts) < 3 or parts[-1].casefold() != "count" or parts[-3].casefold() != "userassist":
        return
    for index, row in enumerate(userassist_reg_export_rows(parts[-2], values)):
        yield build_userassist_schema_entry_record(
            path,
            source_hashes,
            row,
            index,
            source_format="reg-export-userassist-decode",
            source_key=key,
        )


BAM_METADATA_NAMES = frozenset({"@", "version", "sequencenumber"})

# WHY: .reg evidence rows share one schema: all three families in this order, blank where the key is another's.
REG_EXPORT_FAMILY_FIELDS = (
    "amcache_evidence",
    "amcache_schema_version_profile",
    "shimcache_evidence",
    "shimcache_layout_profile",
    "bam_dam_evidence",
)


def execution_key_type(key: str) -> tuple[str, str]:
    """``(artifact type, evidence strength)`` of an exported registry key, blank for other keys."""
    lowered_key = key.lower()

    def names(family: str) -> bool:
        return any(token.lower() in lowered_key for token in EXECUTION_KEYWORDS[family])

    if names("amcache"):
        return "amcache-entry", "program-presence-or-execution"
    if names("shimcache"):
        return "shimcache-entry", "program-presence-not-proof-of-execution"
    if "userassist" in lowered_key:
        return "userassist-entry", "user-execution-indicator"
    if names("bam"):
        return "bam-entry", "execution-indicator"
    return "", ""


def reg_export_family_fields(
    artifact_type: str,
    key: str,
    *,
    executable_path: str,
    timestamp: str,
    timestamp_source: str,
    user_sid: str,
    execution_fields: Mapping[str, object],
    decoded_values: Mapping[str, str],
) -> dict[str, object]:
    """``REG_EXPORT_FAMILY_FIELDS`` of a .reg row, filled for the family of ``artifact_type``."""
    fields: dict[str, object] = {name: {} for name in REG_EXPORT_FAMILY_FIELDS}
    entry = {"executable_path": executable_path, "timestamp_source": timestamp_source, "decoded_values": decoded_values}
    if artifact_type == "amcache-entry":
        entry.update(source_format="reg", source_key=key, execution_fields=execution_fields)
        fields["amcache_evidence"] = amcache_entry_evidence(**entry, timestamp=timestamp)
        fields["amcache_schema_version_profile"] = amcache_schema_version_profile(**entry, row_cluster_evidence={})
    elif artifact_type == "shimcache-entry":
        fields["shimcache_evidence"] = shimcache_entry_evidence(**entry, key=key, timestamp=timestamp)
        fields["shimcache_layout_profile"] = shimcache_layout_profile(
            **entry,
            timestamp=timestamp,
            source_format="reg",
            source_key=key,
            source_offset=0,
            cache_order=None,
            nearby_metadata_candidates=[],
        )
    elif artifact_type == "bam-entry":
        fields["bam_dam_evidence"] = bam_dam_entry_evidence(**entry, key=key, user_sid=user_sid, timestamp=timestamp)
    return fields


def build_execution_registry_record(
    path: Path, source_hashes: Mapping[str, str], key: str, values: Mapping[str, str], *, program: str = "", index: int = 0
) -> ArtifactRecord | None:
    """Row of an exported key, or of the BAM/DAM value named ``program`` in it."""
    artifact_type, evidence_strength = execution_key_type(key)
    if not artifact_type:
        return None
    decoded_values = (
        {decode_userassist_name(name): value for name, value in values.items()}
        if "userassist" in key.lower()
        else dict(values)
    )
    source_path = str(path.resolve())
    execution_fields = extract_execution_fields(artifact_type, key, decoded_values)
    executable_path = program or str(execution_fields.get("executable_path") or "") or extract_executable_path(key, decoded_values)
    if artifact_type == "userassist-entry":
        executable_path = without_userassist_event(executable_path)
    device_path = execution_device_path(executable_path)
    if program:
        timestamp = bam_value_timestamp(values[program])
        timestamp_source = "bam_value_filetime" if timestamp else ""
    else:
        timestamp, timestamp_source = extract_execution_timestamp(decoded_values)
    user_sid = user_sid_from_key(key)
    identity = {name: execution_fields.get(name, "") for name in ("program_name", "publisher", "sha1")}
    metadata = execution_artifact_metadata(artifact_type)
    risk_flags = execution_risk_flags(artifact_type, executable_path, decoded_values)
    validation_checks = execution_validation_checks(artifact_type, executable_path, timestamp, decoded_values)
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type=artifact_type,
        path=source_path,
        supported=True,
        details={
            "parser": "windows-execution-reg-export",
            "parser_version": PARSER_VERSION,
            "coverage_status": "mapped",
            "reportability": "triage",
            "source_path": source_path,
            "source_format": "reg",
            "source_hashes": source_hashes,
            "key": key,
            "hive_hint": key.split("\\", 1)[0],
            "executable_path": executable_path,
            "device_path": device_path,
            "user_sid": user_sid,
            "timestamp": timestamp,
            "timestamp_source": timestamp_source,
            **identity,
            "file_description": execution_fields.get("file_description", ""),
            "product_name": execution_fields.get("product_name", ""),
            **reg_export_family_fields(
                artifact_type,
                key,
                executable_path=executable_path,
                timestamp=timestamp,
                timestamp_source=timestamp_source,
                user_sid=user_sid,
                execution_fields=execution_fields,
                decoded_values=decoded_values,
            ),
            "evidence_strength": evidence_strength,
            "parser_confidence": metadata["parser_confidence"],
            "validation_required": metadata["validation_required"],
            "validation_guidance": metadata["validation_guidance"],
            "validation_checks": validation_checks,
            "artifact_family": metadata["artifact_family"],
            "execution_caveat": metadata["execution_caveat"],
            "values": dict(sorted(decoded_values.items())),
            "risk_flags": risk_flags,
            "risk_score": min(100, len(risk_flags) * 25),
            "raw_preview": f"[{key}]",
        },
    )


def execution_artifact_metadata(artifact_type: str) -> dict[str, object]:
    if artifact_type == "amcache-entry":
        return {
            "artifact_family": "amcache",
            "parser_confidence": 0.82,
            "validation_required": True,
            "validation_guidance": "Amcache indicates program presence/install/execution-related metadata depending on source fields; validate timestamps and hashes with a dedicated parser.",
            "execution_caveat": "Amcache is not always direct proof of execution.",
        }
    if artifact_type == "shimcache-entry":
        return {
            "artifact_family": "shimcache",
            "parser_confidence": 0.78,
            "validation_required": True,
            "validation_guidance": "ShimCache/AppCompatCache is useful for program presence/order and sometimes timestamps, but it is not direct proof of execution.",
            "execution_caveat": "Presence in ShimCache is not proof the executable ran.",
        }
    if artifact_type == "bam-entry":
        return {
            "artifact_family": "bam-dam",
            "parser_confidence": 0.86,
            "validation_required": False,
            "validation_guidance": "BAM/DAM values commonly indicate recent execution by user SID; correlate with Prefetch, SRUM, UserAssist, and event logs.",
            "execution_caveat": "BAM/DAM should be correlated with other execution artifacts for final conclusions.",
        }
    return {
        "artifact_family": artifact_type,
        "parser_confidence": 0.74,
        "validation_required": False,
        "validation_guidance": "",
        "execution_caveat": USERASSIST_EXECUTION_CAVEAT,
    }


def extract_execution_fields(artifact_type: str, key: str, values: Mapping[str, str]) -> dict[str, object]:
    lowered = {normalize_key(name): value for name, value in values.items()}
    if artifact_type == "amcache-entry":
        return {
            "executable_path": str(
                first_value(lowered, "lowercaselongpath", "path", "fullpath", "filepath", "filename") or ""
            ),
            "program_name": str(first_value(lowered, "name", "programname", "filename") or display_name_for_execution_key(key)),
            "publisher": str(first_value(lowered, "publisher", "companyname", "company") or ""),
            "sha1": amcache_file_id_sha1(str(lowered.get("fileid") or "")) or first_hash_value(values, 40),
            "file_description": str(first_value(lowered, "filedescription", "description") or ""),
            "product_name": str(first_value(lowered, "productname", "product") or ""),
        }
    if artifact_type == "shimcache-entry":
        return {
            "executable_path": extract_executable_path(key, values),
            "program_name": display_name_for_execution_key(extract_executable_path(key, values) or key),
            "publisher": "",
            "sha1": "",
            "file_description": "",
            "product_name": "",
        }
    return {"executable_path": extract_executable_path(key, values)}


def user_sid_from_key(key: str) -> str:
    match = re.search(r"S-\d(?:-\d+)+", key)
    return match.group(0) if match else ""


def parse_reg_value(line: str) -> tuple[str, str]:
    if line.startswith('"'):
        # Quoted value name: regedit escapes \ and " ("C:\\Users\\...", "say \"hi\""), and the
        # name itself may contain "=". Other backslashes stay literal (hand-written exports).
        chars: list[str] = []
        index = 1
        while index < len(line) and line[index] != '"':
            if line[index] == "\\" and line[index + 1 : index + 2] in ("\\", '"'):
                index += 1
            chars.append(line[index])
            index += 1
        rest = line[index + 1 :].lstrip()
        if index >= len(line) or not rest.startswith("="):
            return "", ""
        name, raw_value = "".join(chars), rest[1:]
    else:
        if "=" not in line:
            return "", ""
        raw_name, raw_value = line.split("=", 1)
        name = raw_name.strip()
    value = raw_value.strip()
    if value.startswith('"') and value.endswith('"'):
        # WHY: .reg format: string data is escaped like the value names above.
        value = re.sub(r'\\([\\"])', r"\1", value[1:-1])
    elif value.lower().startswith("hex(b):"):
        parsed_time = parse_timestamp_value(value)
        value = parsed_time or value
    elif value.lower().startswith("hex:"):
        octets = value.split(":", 1)[1]
        # WHY: Damaged octets are evidence: they stay as written instead of becoming an empty value.
        value = parse_hex_bytes(octets).hex() or (value if octets.strip() else "")
    elif value.lower().startswith("dword:"):
        try:
            value = str(int(value.split(":", 1)[1], 16))
        except ValueError:
            pass
    return name, value


def extract_executable_path(key: str, values: Mapping[str, str]) -> str:
    for name, value in values.items():
        lowered = name.lower()
        if lowered in {"path", "fullpath", "filename", "name"} and value:
            return value
        if looks_like_executable_path(name):
            return name
        if looks_like_executable_path(value):
            return value
    tail = key.rsplit("\\", 1)[-1]
    return tail if looks_like_executable_path(tail) else ""


def bam_value_timestamp(value: str) -> str:
    """Last-run time of a BAM/DAM value: the FILETIME in the first 8 of its REG_BINARY octets, as in a SYSTEM hive."""
    if re.fullmatch(r"(?:[0-9a-f]{2}){8,}", value):
        return filetime_to_iso_ticks(int.from_bytes(bytes.fromhex(value[:16]), "little"))
    return parse_timestamp_value(value)


def extract_execution_timestamp(values: Mapping[str, str]) -> tuple[str, str]:
    for name, value in values.items():
        lowered_name = name.lower()
        if "time" not in lowered_name and "last" not in lowered_name and "date" not in lowered_name:
            continue
        parsed = parse_timestamp_value(value)
        if parsed:
            return parsed, lowered_name
    return "", ""
