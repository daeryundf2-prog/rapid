"""Scan $MFT bytes into FILE record headers with fixups and attribute-list resolution."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence

from ..._shared import mapping_field
from .constants import MFT_RECORD_SCAN_LIMIT
from .mft_attributes import mft_data_size, parse_mft_attributes
from .mft_paths import same_mft_generation
from .mft_timestamps import mft_timestamp_validation
from .values import (
    extract_path_candidates,
    extract_utf16_strings,
    int_from,
    mapping_items,
)

MFT_RECORD_SIZES = (1024, 2048, 4096)


def mft_volume_record_size(blob: bytes) -> int | None:
    """Infer the MFT record size from records whose own geometry agrees.

    A record votes for its allocated length only when that length is a
    plausible record size, the whole record lies inside the blob, its offset
    is slot-aligned and (for NTFS 3.1 headers) the header record number
    equals the slot that length implies. One damaged record (truncated tail,
    rewritten length) therefore cannot redefine the slot stride.
    """
    votes: dict[int, int] = {}
    offset = 0
    seen = 0
    while seen < 5000:
        offset = blob.find(b"FILE", offset)
        if offset < 0:
            break
        if offset + 48 <= len(blob):
            seen += 1
            allocated = int_from(blob, offset + 0x1C, 4)
            if allocated in MFT_RECORD_SIZES and offset % allocated == 0 and offset + allocated <= len(blob):
                header = int_from(blob, offset + 0x2C, 4) if int_from(blob, offset + 0x04, 2) >= 0x30 else None
                if header is None or header == offset // allocated:
                    votes[allocated] = votes.get(allocated, 0) + 1
        offset += 4
    if not votes:
        return None
    return max(votes, key=lambda size: (votes[size], size))


def unreadable_mft_slots(blob: bytes, record_size: int) -> int:
    """Records of ``blob`` that are in use for something but have no ``FILE`` signature (``BAAD``, damage)."""
    signatures = (blob[offset : offset + 4] for offset in range(0, len(blob) - record_size + 1, record_size))
    return sum(signature not in (b"FILE", b"\x00\x00\x00\x00") for signature in signatures)


def repaired_mft_blob(blob: bytes, records: Sequence[Mapping[str, object]]) -> bytes:
    """``blob`` with the last two bytes of every 512-byte block of its ``records`` restored."""
    repaired = bytearray(blob)
    for record in records:
        if mapping_field(record, "usa_fixup_application").get("applied"):
            offset = int(record["record_offset"])
            end = min(len(blob), offset + int(record["record_size_used_for_slot"]))
            repaired[offset:end] = apply_mft_update_sequence_fixup(blob[offset:end])[0]
    return bytes(repaired)


def _owns_its_slot(record: Mapping[str, object]) -> bool:
    size = int(record["record_size_used_for_slot"])
    return (
        record["record_geometry_status"] == "consistent"
        and size in MFT_RECORD_SIZES
        and int(record["record_offset"]) % size == 0
    )


def parse_mft_record_headers(blob: bytes) -> list[dict[str, object]]:
    records: list[dict[str, object]] = []
    volume_record_size = mft_volume_record_size(blob)
    offset = 0
    while len(records) < MFT_RECORD_SCAN_LIMIT:
        offset = blob.find(b"FILE", offset)
        if offset < 0:
            break
        if offset + 48 <= len(blob):
            record = _parse_mft_record(blob, offset, volume_record_size)
            records.append(record)
            if _owns_its_slot(record):
                # WHY: Record format: "FILE" inside an intact record is content (a resident text) or slack, not a record.
                offset += int(record["record_size_used_for_slot"])
                continue
        offset += 4
    return enrich_mft_records_with_attribute_list_resolution(records)


def _mft_record_slot(
    blob: bytes, offset: int, allocated_size: int, volume_record_size: int | None
) -> tuple[int, str, list[str]]:
    """``(record size of the slot stride, its source, geometry issues)`` of the FILE record at ``offset``."""
    geometry_issues: list[str] = []
    if volume_record_size is not None:
        record_size = volume_record_size
        record_number_source = "record-offset-divided-by-volume-record-size"
        if allocated_size != volume_record_size:
            geometry_issues.append(
                f"allocated-size-{allocated_size}-disagrees-with-volume-record-size-{volume_record_size}"
            )
        if offset % volume_record_size:
            geometry_issues.append("record-offset-not-slot-aligned")
    else:
        # No intact record anywhere fixes the stride independently,
        # so the slot can only come from this record's own length.
        # A plausible length is still the stride when the tail is
        # clipped (a 4 KiB record missing its last byte stays in
        # slot 3 rather than becoming 1 KiB slot 12), but such a
        # record is never trusted for file-reference links below.
        own_geometry_ok = 48 <= allocated_size <= 4096 and offset + allocated_size <= len(blob)
        plausible_size = allocated_size in MFT_RECORD_SIZES
        record_size = allocated_size if own_geometry_ok or plausible_size else 1024
        record_number_source = "record-offset-divided-by-record-size"
        if not 48 <= allocated_size <= 4096:
            geometry_issues.append(f"allocated-size-invalid-{allocated_size}")
    if offset + record_size > len(blob):
        geometry_issues.append(f"record-truncated-{len(blob) - offset}-of-{record_size}-bytes")
    return record_size, record_number_source, geometry_issues


def _parse_mft_record(blob: bytes, offset: int, volume_record_size: int | None) -> dict[str, object]:
    flags = int_from(blob, offset + 0x16, 2)
    allocated_size = int_from(blob, offset + 0x1C, 4)
    record_size, record_number_source, geometry_issues = _mft_record_slot(
        blob, offset, allocated_size, volume_record_size
    )
    record_blob = blob[offset : min(len(blob), offset + record_size)]
    first_attribute_offset = int_from(blob, offset + 0x14, 2)
    used_size = int_from(blob, offset + 0x18, 4)
    sequence_validation = validate_mft_update_sequence(record_blob)
    repaired_record_blob, usa_fixup_application = apply_mft_update_sequence_fixup(record_blob)
    path_candidates = extract_path_candidates(extract_utf16_strings(repaired_record_blob))
    attributes = parse_mft_attributes(repaired_record_blob, first_attribute_offset, used_size)
    timestamp_validation = mft_timestamp_validation(attributes)
    validation_warnings = mft_validation_warnings(
        record_blob=repaired_record_blob,
        first_attribute_offset=first_attribute_offset,
        used_size=used_size,
        allocated_size=allocated_size,
        sequence_validation=sequence_validation,
        attributes=attributes,
        timestamp_validation=timestamp_validation,
    ) + geometry_issues
    validation_status = "valid" if not validation_warnings else "valid-with-warnings"
    # The slot index follows the volume record size inferred from
    # records whose geometry agrees (1 KiB or 4 KiB), not a fixed
    # 1 KiB stride or the damaged record's own length. NTFS 3.1
    # headers (update sequence array at 0x30 or later) also carry the
    # record number at 0x2C; a disagreement is reported rather than
    # silently resolved.
    record_number = offset // record_size
    header_record_number = (
        int_from(blob, offset + 0x2C, 4) if int_from(blob, offset + 0x04, 2) >= 0x30 else None
    )
    # The slot is trusted for file-reference links only when the
    # geometry and an NTFS 3.1 header (if present) name the same slot.
    # A damaged record keeps a trustworthy number only when the
    # volume geometry places it on a slot boundary and its own header
    # names the same slot. Without a volume stride the record's own
    # length is the only geometry, so it is trusted only when it is
    # intact and its header names the same slot.
    header_agrees = header_record_number == record_number
    if volume_record_size is not None:
        record_number_trusted = (header_record_number is None or header_agrees) and (
            not geometry_issues or (offset % volume_record_size == 0 and header_agrees)
        )
    else:
        record_number_trusted = not geometry_issues and header_agrees
    return {
        "record_offset": offset,
        "record_number_candidate": record_number,
        "record_number_source": record_number_source,
        "record_number_trusted": record_number_trusted,
        "record_geometry_status": "damaged" if geometry_issues else "consistent",
        "record_geometry_issues": geometry_issues,
        "record_size_used_for_slot": record_size,
        "record_number_header": header_record_number,
        "record_number_header_mismatch": header_record_number is not None and not header_agrees,
        "sequence_number": int_from(blob, offset + 0x10, 2),
        "hard_link_count": int_from(blob, offset + 0x12, 2),
        "first_attribute_offset": first_attribute_offset,
        "flags": flags,
        "in_use": bool(flags & 0x01),
        "directory": bool(flags & 0x02),
        "used_size": used_size,
        "allocated_size": allocated_size,
        "base_file_reference": int_from(blob, offset + 0x20, 8),
        "sequence_validation": sequence_validation,
        "usa_fixup_application": usa_fixup_application,
        "attribute_count": len(attributes["attributes"]),
        "attribute_types": attributes["attribute_types"],
        "attributes": attributes["attributes"],
        "attribute_list_entries": attributes["attribute_list_entries"],
        "standard_information": attributes["standard_information"],
        "file_name_entries": attributes["file_name_entries"],
        "data_attributes": attributes["data_attributes"],
        "timestamp_validation": timestamp_validation,
        "validation_status": validation_status,
        "validation_warnings": validation_warnings,
        "validation_checks": {
            "magic_valid": record_blob[:4] == b"FILE",
            "sequence_fixup_valid": sequence_validation.get("status") == "valid",
            "usa_fixup_applied": bool(usa_fixup_application.get("applied")),
            "has_standard_information_attribute": bool(attributes["standard_information"]),
            "has_file_name_attribute": bool(attributes["file_name_entries"]),
            "has_data_attribute": bool(attributes["data_attributes"]),
            "has_attribute_list_attribute": bool(attributes["attribute_list_entries"])
            or "$ATTRIBUTE_LIST" in attributes["attribute_types"],
            "has_nonresident_data_attribute": any(
                item.get("resident") is False for item in attributes["data_attributes"]
            ),
            "has_nonresident_runlist_preview": any(
                bool(item.get("runlist_preview")) for item in attributes["data_attributes"]
            ),
            "has_decoded_nonresident_runlist": any(
                str(item.get("runlist_decode_status") or "").startswith("decoded-preview")
                for item in attributes["data_attributes"]
            ),
            "attribute_end_marker_seen": bool(attributes["end_marker_seen"]),
            "timestamp_fields_present": bool(timestamp_validation.get("timestamp_count")),
        },
        "parser_confidence": mft_parser_confidence(validation_status, attributes, sequence_validation),
        "path_candidates": path_candidates[:10],
    }


def _resolve_attribute_list_entry(
    entry: Mapping[str, object], records_by_number: Mapping[int, Mapping[str, object]]
) -> dict[str, object]:
    """Match one ATTRIBUTE_LIST entry with its extension record; an unresolved one carries a ``blocker``."""
    reference = mapping_field(entry, "extension_reference_decoded")
    try:
        extension_record_number = int(reference.get("record_number"))
    except (TypeError, ValueError):
        extension_record_number = -1
    try:
        extension_sequence = int(reference.get("sequence_number"))
    except (TypeError, ValueError):
        extension_sequence = -1
    extension_record = records_by_number.get(extension_record_number)
    resolution_entry = {
        "entry_index": entry.get("entry_index", ""),
        "attribute_type": entry.get("attribute_type", ""),
        "attribute_type_name": str(entry.get("attribute_type_name") or ""),
        "attribute_id": entry.get("attribute_id", ""),
        "lowest_vcn": entry.get("lowest_vcn", 0),
        "extension_record_number": extension_record_number,
        "extension_sequence_number": extension_sequence,
    }
    if not extension_record:
        return {
            **resolution_entry,
            "resolution_status": "extension-record-outside-bounded-scan",
            "blocker": "mft-attribute-list-extension-record-outside-bounded-scan",
        }

    actual_sequence = int(extension_record.get("sequence_number") or 0)
    if extension_sequence >= 0 and actual_sequence != extension_sequence:
        return {
            **resolution_entry,
            "extension_record_offset": extension_record.get("record_offset", ""),
            "actual_sequence_number": actual_sequence,
            "resolution_status": "extension-record-sequence-mismatch",
            "blocker": "mft-attribute-list-extension-record-sequence-mismatch",
        }
    matching_attributes = [
        item
        for item in mapping_items(extension_record, "attributes")
        if item.get("attribute_type") == entry.get("attribute_type") and item.get("attribute_id") == entry.get("attribute_id")
    ]
    if not matching_attributes:
        return {
            **resolution_entry,
            "extension_record_offset": extension_record.get("record_offset", ""),
            "actual_sequence_number": actual_sequence,
            "resolution_status": "extension-record-attribute-not-found",
            "blocker": "mft-attribute-list-extension-record-attribute-not-found",
        }
    return {
        **resolution_entry,
        "extension_record_offset": extension_record.get("record_offset", ""),
        "actual_sequence_number": actual_sequence,
        "sequence_matches": True,
        "matching_attribute_count": len(matching_attributes),
        "matching_attribute_ids": [item.get("attribute_id", "") for item in matching_attributes[:10]],
        "extension_attribute_types": list(extension_record.get("attribute_types") or [])[:25],
        "resolution_status": "resolved-bounded-scan",
    }


def _extension_data_size(
    record: Mapping[str, object],
    resolved_entries: Sequence[Mapping[str, object]],
    records_by_number: Mapping[int, Mapping[str, object]],
) -> int | None:
    """Size of the unnamed ``$DATA`` whose first extent is in an extension record of ``record``."""
    for entry in resolved_entries:
        extension = records_by_number[int(entry["extension_record_number"])]
        base = int(extension.get("base_file_reference") or 0)
        if (
            entry["attribute_type"] != 0x80
            or base & 0xFFFF_FFFF_FFFF != record.get("record_number_candidate")
            or not same_mft_generation(base >> 48, int(record.get("sequence_number") or 0), record.get("in_use"))
        ):
            continue
        size = mft_data_size(extension)
        if size is not None:
            return size
    return None


def enrich_mft_records_with_attribute_list_resolution(
    records: Sequence[Mapping[str, object]],
) -> list[dict[str, object]]:
    """Resolve ATTRIBUTE_LIST entries when extension records are inside the bounded scan window."""

    mutable_records = [dict(record) for record in records]
    records_by_number: dict[int, Mapping[str, object]] = {}
    for record in mutable_records:
        record_number = record.get("record_number_candidate")
        if isinstance(record_number, int) and record_number >= 0:
            records_by_number[record_number] = record

    for record in mutable_records:
        entries = mapping_items(record, "attribute_list_entries")
        present = "$ATTRIBUTE_LIST" in list(record.get("attribute_types") or []) or bool(entries)
        validation_checks = dict(record.get("validation_checks") or {})
        validation_checks["attribute_list_entries_present"] = bool(entries)
        validation_checks["attribute_list_bounded_resolution_attempted"] = bool(entries)

        if not entries:
            blockers = [] if not present else ["mft-attribute-list-value-not-in-record"]
            record["attribute_list_resolution"] = {
                "profile_version": "mft-attribute-list-bounded-resolution-v1",
                "present": present,
                "entry_count": 0,
                "resolved_entry_count": 0,
                "unresolved_entry_count": 0,
                "resolution_status": "attribute-list-entries-not-read" if present else "not-present-in-record",
                "bounded_scan_record_count": len(records_by_number),
                "resolved_entries": [],
                "unresolved_entries": [],
                "commercial_grade_ready": False,
                "trusted_diff_required": present,
                "blockers": blockers,
            }
            validation_checks["attribute_list_bounded_resolution_complete"] = False
            validation_checks["attribute_list_unresolved_extension_records"] = present
            record["validation_checks"] = validation_checks
            continue

        resolved_entries: list[dict[str, object]] = []
        unresolved_entries: list[dict[str, object]] = []
        for entry in entries:
            resolution = _resolve_attribute_list_entry(entry, records_by_number)
            (unresolved_entries if "blocker" in resolution else resolved_entries).append(resolution)
        if mft_data_size(record) is None:
            size = _extension_data_size(record, resolved_entries, records_by_number)
            if size is not None:
                record["extension_data_size"] = size

        if len(resolved_entries) == len(entries):
            status = "all-resolved-bounded-scan"
        elif resolved_entries:
            status = "partial-bounded-resolution"
        else:
            status = "no-extension-records-in-bounded-scan"
        blockers = {
            "mft-attribute-list-trusted-diff-required",
            "mft-full-volume-attribute-list-resolution-required",
        }
        blockers.update(str(item.get("blocker")) for item in unresolved_entries if item.get("blocker"))
        record["attribute_list_resolution"] = {
            "profile_version": "mft-attribute-list-bounded-resolution-v1",
            "present": True,
            "entry_count": len(entries),
            "resolved_entry_count": len(resolved_entries),
            "unresolved_entry_count": len(unresolved_entries),
            "resolution_status": status,
            "bounded_scan_record_count": len(records_by_number),
            "resolved_entries": resolved_entries[:25],
            "unresolved_entries": unresolved_entries[:25],
            "commercial_grade_ready": False,
            "trusted_diff_required": True,
            "blockers": sorted(blockers),
        }
        validation_checks["attribute_list_bounded_resolution_complete"] = len(unresolved_entries) == 0
        validation_checks["attribute_list_unresolved_extension_records"] = bool(unresolved_entries)
        record["validation_checks"] = validation_checks
    return mutable_records


def validate_mft_update_sequence(record_blob: bytes, *, sector_size: int = 512) -> dict[str, object]:
    usa_offset = int_from(record_blob, 0x04, 2)
    usa_count = int_from(record_blob, 0x06, 2)
    warnings: list[str] = []
    if not usa_offset or not usa_count:
        return {
            "status": "missing",
            "warnings": ["missing-update-sequence-array"],
            "update_sequence_offset": usa_offset,
            "update_sequence_count": usa_count,
        }
    if usa_offset + usa_count * 2 > len(record_blob):
        return {
            "status": "invalid",
            "warnings": ["update-sequence-array-out-of-bounds"],
            "update_sequence_offset": usa_offset,
            "update_sequence_count": usa_count,
        }
    sector_count = len(record_blob) // sector_size
    if sector_count and usa_count != sector_count + 1:
        warnings.append("update-sequence-count-sector-mismatch")
    update_sequence_number = record_blob[usa_offset : usa_offset + 2]
    repaired_trailers = 0
    for sector_index in range(1, usa_count):
        trailer_offset = sector_index * sector_size - 2
        if trailer_offset + 2 > len(record_blob):
            warnings.append(f"sector-trailer-out-of-bounds:{sector_index}")
            continue
        if record_blob[trailer_offset : trailer_offset + 2] != update_sequence_number:
            warnings.append(f"sector-trailer-update-sequence-mismatch:{sector_index}")
            continue
        repaired_trailers += 1
    return {
        "status": "valid" if not warnings else "valid-with-warnings",
        "warnings": warnings,
        "update_sequence_offset": usa_offset,
        "update_sequence_count": usa_count,
        "update_sequence_number": update_sequence_number.hex(),
        "sector_size": sector_size,
        "sector_count": sector_count,
        "repaired_sector_trailer_count": repaired_trailers,
    }


def apply_mft_update_sequence_fixup(
    record_blob: bytes,
    *,
    sector_size: int = 512,
) -> tuple[bytes, dict[str, object]]:
    """Restore NTFS FILE record sector trailers before attribute parsing."""

    usa_offset = int_from(record_blob, 0x04, 2)
    usa_count = int_from(record_blob, 0x06, 2)
    profile: dict[str, object] = {
        "profile_version": "mft-usa-fixup-application-v1",
        "status": "not-applied",
        "applied": False,
        "sector_size": sector_size,
        "sector_count": len(record_blob) // sector_size if sector_size else 0,
        "update_sequence_offset": usa_offset,
        "update_sequence_count": usa_count,
        "update_sequence_number": "",
        "restored_sector_trailer_count": 0,
        "record_sha256_before": hashlib.sha256(record_blob).hexdigest() if record_blob else "",
        "record_sha256_after": "",
        "warnings": [],
    }
    warnings: list[str] = []
    if not usa_offset or not usa_count:
        warnings.append("missing-update-sequence-array")
    if sector_size <= 0:
        warnings.append("invalid-sector-size")
    if usa_offset + usa_count * 2 > len(record_blob):
        warnings.append("update-sequence-array-out-of-bounds")
    sector_count = int(profile["sector_count"])
    if sector_count <= 0:
        warnings.append("record-smaller-than-sector")
    if usa_count != sector_count + 1:
        warnings.append("update-sequence-count-sector-mismatch")
    if warnings:
        profile["status"] = "not-applied-invalid-usa"
        profile["warnings"] = warnings
        profile["record_sha256_after"] = profile["record_sha256_before"]
        return record_blob, profile

    update_sequence_number = record_blob[usa_offset : usa_offset + 2]
    profile["update_sequence_number"] = update_sequence_number.hex()
    replacement_values = [
        record_blob[usa_offset + 2 + index * 2 : usa_offset + 4 + index * 2]
        for index in range(usa_count - 1)
    ]
    repaired = bytearray(record_blob)
    restored = 0
    for sector_index, replacement in enumerate(replacement_values, start=1):
        trailer_offset = sector_index * sector_size - 2
        if trailer_offset + 2 > len(record_blob):
            warnings.append(f"sector-trailer-out-of-bounds:{sector_index}")
            break
        if record_blob[trailer_offset : trailer_offset + 2] != update_sequence_number:
            warnings.append(f"sector-trailer-update-sequence-mismatch:{sector_index}")
            break
        repaired[trailer_offset : trailer_offset + 2] = replacement
        restored += 1

    if warnings:
        profile["status"] = "not-applied-trailer-mismatch"
        profile["warnings"] = warnings
        profile["record_sha256_after"] = profile["record_sha256_before"]
        return record_blob, profile

    repaired_blob = bytes(repaired)
    profile["status"] = "applied"
    profile["applied"] = True
    profile["restored_sector_trailer_count"] = restored
    profile["record_sha256_after"] = hashlib.sha256(repaired_blob).hexdigest()
    profile["warnings"] = []
    return repaired_blob, profile


def mft_validation_warnings(
    *,
    record_blob: bytes,
    first_attribute_offset: int,
    used_size: int,
    allocated_size: int,
    sequence_validation: Mapping[str, object],
    attributes: Mapping[str, object],
    timestamp_validation: Mapping[str, object],
) -> list[str]:
    warnings: list[str] = []
    if record_blob[:4] != b"FILE":
        warnings.append("invalid-file-record-magic")
    if first_attribute_offset < 0x30 or first_attribute_offset >= len(record_blob):
        warnings.append("first-attribute-offset-out-of-range")
    if first_attribute_offset % 8:
        warnings.append("first-attribute-offset-not-8-byte-aligned")
    if used_size and allocated_size and used_size > allocated_size:
        warnings.append("used-size-exceeds-allocated-size")
    if sequence_validation.get("status") != "valid":
        warnings.extend(str(item) for item in sequence_validation.get("warnings") or ["sequence-validation-not-valid"])
    if not attributes.get("end_marker_seen"):
        warnings.append("attribute-end-marker-not-seen")
    warnings.extend(str(item) for item in attributes.get("warnings") or [])
    if not attributes.get("standard_information"):
        warnings.append("missing-standard-information-attribute")
    if not attributes.get("file_name_entries"):
        warnings.append("missing-file-name-attribute")
    if timestamp_validation.get("status") != "valid":
        warnings.extend(str(item) for item in timestamp_validation.get("invalid_sources") or ["timestamp-validation-not-valid"])
    return warnings


def mft_parser_confidence(
    validation_status: str,
    attributes: Mapping[str, object],
    sequence_validation: Mapping[str, object],
) -> float:
    confidence = 0.55
    if attributes.get("standard_information"):
        confidence += 0.1
    if attributes.get("file_name_entries"):
        confidence += 0.1
    if attributes.get("data_attributes"):
        confidence += 0.05
    if sequence_validation.get("status") == "valid":
        confidence += 0.1
    if validation_status == "valid":
        confidence += 0.05
    return min(confidence, 0.9)
