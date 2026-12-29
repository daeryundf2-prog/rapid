"""Execution records from .reg exports."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import normalize_key, parse_hex_bytes
from ..common import build_forensic_review, registry_export_paths
from ..registry.values import filetime_to_iso_ticks
from ..registry_depth import decode_export_bytes
from ..row_values import first_value
from .amcache_evidence import (
    amcache_entry_evidence,
    amcache_report_citation_manifest,
    amcache_row_manifest,
    amcache_schema_profile,
    amcache_schema_version_profile,
)
from .amcache_rows import amcache_schema_row_fields
from .bam_dam_evidence import (
    bam_dam_decode_profile,
    bam_dam_entry_evidence,
    bam_dam_report_citation_manifest,
    bam_dam_row_manifest,
)
from .constants import (
    EXECUTION_KEYWORDS,
    EXECUTION_NATIVE_CAPABILITIES,
    PARSER_VERSION,
    PROVIDER_NAME,
)
from .review import (
    execution_analyst_review_profile,
    execution_commercial_uplift_evidence,
    execution_core_accuracy_gates,
)
from .shimcache_evidence import (
    shimcache_entry_evidence,
    shimcache_execution_caveat_profile,
    shimcache_layout_profile,
    shimcache_report_citation_manifest,
    shimcache_row_manifest,
)
from .userassist import (
    USERASSIST_PATH,
    build_userassist_schema_entry_record,
    decode_userassist_name,
    userassist_reg_export_rows,
)
from .validation import (
    execution_gap_ids,
    execution_report_grade_assessment,
    execution_review_goal,
    execution_risk_flags,
    execution_validation_checks,
    execution_validation_matrix,
)
from .values import (
    RegistryBinary,
    RegistryQword,
    display_name_for_execution_key,
    execution_device_path,
    looks_like_executable_path,
    parse_timestamp_value,
    without_userassist_event,
)


def collect_execution_reg_exports(root: Path) -> Iterable[ArtifactRecord]:
    for path in registry_export_paths(root):
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        text = decode_export_bytes(raw)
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
            if stripped and not stripped.startswith(("[", '"', "@=")) and "=" not in stripped:
                stripped = pending + stripped
                pending = ""
            else:
                # A cut-off export: keep the octets read so far and handle this line normally.
                name, value = parse_reg_value(pending + "\\")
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
    if key.startswith("-"):
        return
    kind = execution_key_type(key)
    programs = [name for name in values if name.lower() not in BAM_METADATA_NAMES] if kind[0] == "bam-entry" else []
    if programs:
        metadata = {name: value for name, value in values.items() if name.lower() in BAM_METADATA_NAMES}
        for index, name in enumerate(programs):
            row_values = {name: values[name], **metadata}
            yield build_execution_registry_record(path, source_hashes, key, row_values, program=name, index=index, kind=kind)
        return
    parts = key.rsplit("\\", 3)
    rows = []
    if len(parts) >= 3 and parts[-3].casefold() == "userassist" and parts[-1].casefold() == "count":
        guid = parts[-2]
        if not kind[0]:
            parent = parts[0].rsplit("\\", 1)[-1].casefold()
            if parent != "explorer" or not USERASSIST_GUID.fullmatch(guid):
                return
        rows = userassist_reg_export_rows(guid, values)
        if not kind[0] and any(row["layout"] != "unrecognized" for row in rows):
            kind = USERASSIST_TYPE
    if not kind[0]:
        return
    yield build_execution_registry_record(path, source_hashes, key, values, kind=kind)
    for index, row in enumerate(rows):
        yield build_userassist_schema_entry_record(
            path,
            source_hashes,
            row,
            index,
            source_format="reg-export-userassist-decode",
            source_key=key,
            user_sid=user_sid_from_key(key),
        )


BAM_METADATA_NAMES = frozenset({"@", "version", "sequencenumber"})

# WHY: .reg evidence rows share one schema: all three families in this order, blank where the key is another's.
REG_EXPORT_FAMILY_FIELDS = (
    "amcache_evidence",
    "amcache_schema_profile",
    "amcache_schema_version_profile",
    "amcache_row_manifest",
    "amcache_row_manifest_hash",
    "amcache_report_citation_manifest",
    "shimcache_evidence",
    "shimcache_layout_profile",
    "shimcache_row_manifest",
    "shimcache_row_manifest_hash",
    "shimcache_execution_caveat_profile",
    "shimcache_report_citation_manifest",
    "bam_dam_evidence",
    "bam_dam_decode_profile",
    "bam_dam_row_manifest",
    "bam_dam_row_manifest_hash",
    "bam_dam_report_citation_manifest",
)


USERASSIST_GUID = re.compile(r"\{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}", re.IGNORECASE)
USERASSIST_TYPE = ("userassist-entry", "user-execution-indicator")


def execution_key_type(key: str) -> tuple[str, str]:
    """``(artifact type, evidence strength)`` of an exported registry key, blank for other keys."""
    lowered_key = key.lower()

    def names(family: str) -> bool:
        return any(token.lower() in lowered_key for token in EXECUTION_KEYWORDS[family])

    if names("amcache"):
        return "amcache-entry", "program-presence-or-execution"
    if names("shimcache"):
        return "shimcache-entry", "program-presence-not-proof-of-execution"
    # WHY: The export format puts the mount name in place of "Software" when only that part of a user hive was mounted.
    if USERASSIST_PATH.removeprefix("software") + "\\" in f"\\{lowered_key}\\":
        return USERASSIST_TYPE
    # WHY: The export format uses the mount name of an offline SYSTEM hive, such as HKLM\OFFLINE_SYSTEM.
    if re.search(r"(?:^|\\)(?:currentcontrolset|controlset\d+)\\services\\(?:bam|dam)\\(?:state\\)?usersettings\\s-1(?:-\d+)+$", lowered_key):
        return "bam-entry", "execution-indicator"
    return "", ""


def amcache_reg_export_fields(
    citation: Mapping[str, object],
    execution_fields: Mapping[str, object],
    decoded_values: Mapping[str, str],
    validation_checks: Mapping[str, object],
) -> dict[str, object]:
    """Amcache details of a .reg row; ``citation`` holds the row identity its manifests share."""
    sha1 = str(execution_fields.get("sha1") or "")
    entry = {name: citation[name] for name in ("source_format", "source_key", "executable_path", "timestamp_source")}
    schema_version = amcache_schema_version_profile(
        **entry,
        execution_fields=execution_fields,
        decoded_values=decoded_values,
        row_cluster_evidence={},
    )
    manifest = amcache_row_manifest(**citation, sha1_candidates=[sha1], schema_version_profile=schema_version)
    return {
        "amcache_evidence": amcache_entry_evidence(
            **entry,
            execution_fields=execution_fields,
            timestamp=citation["timestamp"],
            decoded_values=decoded_values,
        ),
        "amcache_schema_profile": amcache_schema_profile(
            source_format=citation["source_format"],
            timestamp_source=citation["timestamp_source"],
            validation_checks=validation_checks,
            report_grade=citation["report_grade"],
            executable_path=citation["executable_path"],
            sha1=sha1,
        ),
        "amcache_schema_version_profile": schema_version,
        "amcache_row_manifest": manifest,
        "amcache_row_manifest_hash": manifest["manifest_sha256"],
        "amcache_report_citation_manifest": amcache_report_citation_manifest(**citation, sha1_candidates=[sha1]),
    }


def shimcache_reg_export_fields(
    citation: Mapping[str, object],
    decoded_values: Mapping[str, str],
    validation_checks: Mapping[str, object],
) -> dict[str, object]:
    """ShimCache details of a .reg row; ``citation`` holds the row identity its manifests share."""
    entry = {name: citation[name] for name in ("executable_path", "timestamp", "timestamp_source")}
    layout_profile = shimcache_layout_profile(
        **entry,
        source_format=citation["source_format"],
        source_key=citation["source_key"],
        source_offset=citation["source_offset"],
        cache_order=None,
        nearby_metadata_candidates=[],
        decoded_values=decoded_values,
    )
    manifest = shimcache_row_manifest(**citation, cache_order=None, layout_profile=layout_profile)
    return {
        "shimcache_evidence": shimcache_entry_evidence(**entry, key=citation["source_key"], decoded_values=decoded_values),
        "shimcache_layout_profile": layout_profile,
        "shimcache_row_manifest": manifest,
        "shimcache_row_manifest_hash": manifest["manifest_sha256"],
        "shimcache_execution_caveat_profile": shimcache_execution_caveat_profile(
            validation_checks=validation_checks,
            report_grade=citation["report_grade"],
            executable_path=citation["executable_path"],
            timestamp=citation["timestamp"],
        ),
        "shimcache_report_citation_manifest": shimcache_report_citation_manifest(**citation, cache_order=None),
    }


def bam_dam_reg_export_fields(
    citation: Mapping[str, object],
    user_sid: str,
    decoded_values: Mapping[str, str],
    validation_checks: Mapping[str, object],
) -> dict[str, object]:
    """BAM/DAM details of a .reg row; ``citation`` holds the row identity its manifests share."""
    entry = {name: citation[name] for name in ("executable_path", "timestamp", "timestamp_source")}
    decode_profile = bam_dam_decode_profile(
        **entry,
        user_sid=user_sid,
        validation_checks=validation_checks,
        report_grade=citation["report_grade"],
    )
    manifest = bam_dam_row_manifest(**citation, user_sid=user_sid, decode_profile=decode_profile)
    return {
        "bam_dam_evidence": bam_dam_entry_evidence(
            **entry, key=citation["source_key"], user_sid=user_sid, decoded_values=decoded_values
        ),
        "bam_dam_decode_profile": decode_profile,
        "bam_dam_row_manifest": manifest,
        "bam_dam_row_manifest_hash": manifest["manifest_sha256"],
        "bam_dam_report_citation_manifest": bam_dam_report_citation_manifest(**citation, user_sid=user_sid),
    }


def build_execution_registry_record(
    path: Path, source_hashes: Mapping[str, str], key: str, values: Mapping[str, str], *,
    program: str = "", index: int = 0, kind: tuple[str, str] | None = None,
) -> ArtifactRecord | None:
    """Row of an exported key, or of the BAM/DAM value named ``program`` in it."""
    artifact_type, evidence_strength = kind or execution_key_type(key)
    if key.startswith("-") or not artifact_type:
        return None
    decoded_values = (
        {decode_userassist_name(name): value for name, value in values.items()}
        if "userassist" in key.lower()
        else dict(values)
    )
    source_path = str(path.resolve())
    execution_fields = extract_execution_fields(artifact_type, key, decoded_values)
    executable_path = program or str(execution_fields.get("executable_path") or "") or extract_executable_path(key, decoded_values)
    if artifact_type == "amcache-entry":
        executable_path = str(execution_fields.get("executable_path") or "")
    if artifact_type == "userassist-entry":
        executable_path = without_userassist_event(executable_path)
    device_path = execution_device_path(executable_path)
    if program:
        timestamp = bam_value_timestamp(values[program])
        timestamp_source = "bam_value_filetime" if timestamp else ""
        if not timestamp and parse_timestamp_value(values[program]) and not isinstance(values[program], (RegistryBinary, RegistryQword)):
            timestamp_source = "unverified-text"
    else:
        timestamp, timestamp_source = extract_execution_timestamp(decoded_values)
    user_sid = user_sid_from_key(key)
    identity = {name: execution_fields.get(name, "") for name in ("program_name", "publisher", "sha1")}
    if artifact_type == "amcache-entry":
        identity.update({name: execution_fields[name] for name in ("program_id", "version", "sha1_note", "size_bytes")})
    metadata = execution_artifact_metadata(artifact_type)
    risk_flags = execution_risk_flags(artifact_type, executable_path, decoded_values)
    validation_checks = execution_validation_checks(artifact_type, executable_path, timestamp, decoded_values)
    validation_matrix = execution_validation_matrix(validation_checks)
    gap_ids = execution_gap_ids(artifact_type)
    report_grade = execution_report_grade_assessment(
        validation_matrix,
        validation_required=bool(metadata["validation_required"]),
        gap_ids=gap_ids,
        extra_blockers=[str(item) for item in metadata.get("commercial_grade_blockers", [])],
    )
    citation = {
        "source_path": source_path,
        "source_hashes": source_hashes,
        "source_format": "reg",
        "source_key": key,
        "source_index": index,
        "executable_path": executable_path,
        "timestamp": timestamp,
        "timestamp_source": timestamp_source,
        "source_offset": 0,
        "row_cluster_evidence": {},
        "report_grade": report_grade,
    }
    family_fields: dict[str, object] = {
        name: "" if name.endswith("_hash") else {} for name in REG_EXPORT_FAMILY_FIELDS
    }
    if artifact_type == "amcache-entry":
        family_fields.update(amcache_reg_export_fields(citation, execution_fields, decoded_values, validation_checks))
    elif artifact_type == "shimcache-entry":
        family_fields.update(shimcache_reg_export_fields(citation, decoded_values, validation_checks))
    elif artifact_type == "bam-entry":
        family_fields.update(bam_dam_reg_export_fields(citation, user_sid, decoded_values, validation_checks))
    manifest_hashes = {name: value for name, value in family_fields.items() if name.endswith("_hash")}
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
            **family_fields,
            "evidence_strength": evidence_strength,
            "parser_confidence": metadata["parser_confidence"],
            "validation_required": metadata["validation_required"],
            "validation_guidance": metadata.get("validation_guidance", ""),
            "validation_checks": validation_checks,
            "execution_validation_matrix": validation_matrix,
            "execution_report_grade_assessment": report_grade,
            "core_accuracy_gates": execution_core_accuracy_gates(
                artifact_type,
                {
                    "source_path": source_path,
                    "source_hashes": source_hashes,
                    "source_key": key,
                    "source_index": index,
                    "source_format": "reg",
                    "executable_path": executable_path,
                    "device_path": device_path,
                    "user_sid": user_sid,
                    "timestamp": timestamp,
                    "timestamp_source": timestamp_source,
                    **identity,
                    **manifest_hashes,
                    "validation_checks": validation_checks,
                    "decoded_values": decoded_values,
                },
            ),
            "commercial_uplift_evidence": execution_commercial_uplift_evidence(
                artifact_type,
                {
                    "source_path": source_path,
                    "source_hashes": source_hashes,
                    "source_key": key,
                    "source_index": index,
                    "source_format": "reg",
                    **manifest_hashes,
                    "execution_validation_matrix": validation_matrix,
                    "execution_report_grade_assessment": report_grade,
                },
            ),
            "execution_analyst_review_profile": execution_analyst_review_profile(
                artifact_type=artifact_type,
                source_format="reg",
                validation_checks=validation_checks,
                report_grade=report_grade,
                risk_flags=risk_flags,
                evidence_fields={
                    "executable_path": executable_path,
                    "device_path": device_path,
                    "user_sid": user_sid,
                    "timestamp": timestamp,
                    **identity,
                    "source_key": key,
                    "decoded_values": decoded_values,
                },
            ),
            "execution_native_capabilities": EXECUTION_NATIVE_CAPABILITIES,
            "forensic_review": build_forensic_review(
                gap_id=gap_ids[0],
                artifact_goal=execution_review_goal(artifact_type),
                primary_evidence=[
                    f"path={executable_path}" if executable_path else "",
                    f"timestamp={timestamp}" if timestamp else "",
                    f"user_sid={user_sid}" if user_sid else "",
                    f"hash={identity['sha1']}" if identity["sha1"] else "",
                ],
                validation_required=bool(metadata["validation_required"]),
                report_grade_assessment=report_grade,
                commercial_grade_ready=bool(metadata.get("commercial_grade_ready", False)),
                caveats=[str(metadata.get("execution_caveat") or "")],
            ),
            "commercial_grade_ready": metadata.get("commercial_grade_ready", False),
            "commercial_grade_blockers": report_grade["blockers"],
            "artifact_family": metadata["artifact_family"],
            "execution_caveat": metadata.get("execution_caveat", ""),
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
            "commercial_grade_ready": False,
            "commercial_grade_blockers": ["native-amcache-schema-decoding-required", "timestamp-semantic-validation-required"],
        }
    if artifact_type == "shimcache-entry":
        return {
            "artifact_family": "shimcache",
            "parser_confidence": 0.78,
            "validation_required": True,
            "validation_guidance": "ShimCache/AppCompatCache is useful for program presence/order and sometimes timestamps, but it is not direct proof of execution.",
            "execution_caveat": "Presence in ShimCache is not proof the executable ran.",
            "commercial_grade_ready": False,
            "commercial_grade_blockers": ["native-appcompatcache-layout-decoding-required", "os-version-specific-validation-required"],
        }
    if artifact_type == "bam-entry":
        return {
            "artifact_family": "bam-dam",
            "parser_confidence": 0.86,
            "validation_required": False,
            "validation_guidance": "BAM/DAM values commonly indicate recent execution by user SID; correlate with Prefetch, SRUM, UserAssist, and event logs.",
            "execution_caveat": "BAM/DAM should be correlated with other execution artifacts for final conclusions.",
            "commercial_grade_ready": False,
            "commercial_grade_blockers": ["native-system-hive-bam-decoding-required", "broad-windows-version-validation-required"],
        }
    return {"artifact_family": artifact_type, "parser_confidence": 0.74, "validation_required": False}


def extract_execution_fields(artifact_type: str, key: str, values: Mapping[str, str]) -> dict[str, object]:
    lowered = {normalize_key(name): value for name, value in values.items()}
    if artifact_type == "amcache-entry":
        parts = key.split("\\")
        section = next((parts[i + 1] for i, part in enumerate(parts[:-1]) if part.casefold() == "root"), "")
        sections = ("File", "Programs", "InventoryApplicationFile")
        section = next((name for name in sections if name.casefold() == section.casefold()), section)
        fields = amcache_schema_row_fields({
            "section": section,
            "key_name": "" if parts[-2:-1] and parts[-2].casefold() == "root" else parts[-1],
            "values": {
                **lowered,
                "FileId": first_value(lowered, "fileid", "sha1"),
                "Size": lowered.get("size"),
                "Name": first_value(lowered, "name", "programname", "filename"),
                "Publisher": first_value(lowered, "publisher", "companyname", "company"),
                "LowerCaseLongPath": first_value(lowered, "lowercaselongpath", "path", "fullpath", "filepath", "filename"),
                "Version": first_value(lowered, "productversion", "version"),
                "ProgramId": lowered.get("programid"),
            },
        })
        return {
            **fields,
            "program_name": fields["program_name"] or display_name_for_execution_key(key),
            "file_description": str(first_value(lowered, "filedescription", "description") or ""),
            "product_name": fields["product_name"] or str(first_value(lowered, "productname", "product") or ""),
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
    match = re.search(r"(?:^|\\)(S-1(?:-\d+)+)(?=\\|$)", key, re.IGNORECASE)
    return match.group(1) if match else ""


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
    if value == "-":
        return "", ""
    if value.startswith('"') and value.endswith('"'):
        # WHY: .reg format: string data is escaped like the value names above.
        value = re.sub(r'\\([\\"])', r"\1", value[1:-1])
    elif value.lower().startswith("hex(b):"):
        raw = parse_hex_bytes(value.split(":", 1)[1])
        if len(raw) == 8:
            value = RegistryQword(int.from_bytes(raw, "little"))
    elif value.lower().startswith("hex:"):
        octets = value.split(":", 1)[1]
        # WHY: Damaged octets are evidence: they stay as written instead of becoming an empty value.
        if octets.rstrip().endswith("\\"):
            return name, value
        raw = parse_hex_bytes(octets)
        value = RegistryBinary(raw.hex()) if raw or not octets.strip() else value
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
    if isinstance(value, RegistryQword):
        return filetime_to_iso_ticks(value)
    if isinstance(value, RegistryBinary) and len(value) >= 16:
        return filetime_to_iso_ticks(int.from_bytes(bytes.fromhex(value[:16]), "little"))
    # WHY: Eight complete bytes preserve the FILETIME even in a cut value.
    cut = re.match(r"hex:\s*((?:[0-9a-f]{2},\s*){8})", value, re.IGNORECASE)
    if cut:
        return filetime_to_iso_ticks(int.from_bytes(bytes.fromhex(cut[1].replace(",", " ")), "little"))
    return ""


def extract_execution_timestamp(values: Mapping[str, str]) -> tuple[str, str]:
    for name, value in values.items():
        lowered_name = name.lower()
        if "time" not in lowered_name and "last" not in lowered_name and "date" not in lowered_name:
            continue
        parsed = parse_timestamp_value(value)
        if parsed:
            return parsed, lowered_name
    return "", ""
