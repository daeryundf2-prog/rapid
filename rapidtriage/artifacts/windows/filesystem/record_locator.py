"""Where the source file holds an NTFS row, for the source viewer."""

from __future__ import annotations

from collections.abc import Mapping

from ..._shared import mapping_field, stable_json_sha256


def ntfs_record_source_viewer_locator(family: str, details: Mapping[str, object]) -> dict[str, object]:
    source_hashes = mapping_field(details, "source_hashes")
    base_payload: dict[str, object] = {
        "profile_version": "ntfs-record-source-viewer-locator-v1",
        "artifact_family": family,
        "source_path": str(details.get("source_path") or ""),
        "source_format": str(details.get("source_format") or ""),
        "source_sha256": str(source_hashes.get("sha256") or ""),
        "source_index": details.get("source_index", ""),
        "file_path": str(details.get("file_path") or ""),
        "timestamp": str(details.get("timestamp") or ""),
        "validation_warnings": list(details.get("validation_warnings") or []),
    }
    payload = {**base_payload, **(_mft_record_locator(details) if family == "mft" else _usn_record_locator(details))}
    payload["locator_sha256"] = stable_json_sha256(payload)
    return payload


def _mft_record_locator(details: Mapping[str, object]) -> dict[str, object]:
    path_profile = mapping_field(details, "mft_path_reconstruction_profile")
    parent_decoded = mapping_field(details, "parent_reference_decoded")
    return {
        "viewer": "ntfs-mft-record",
        "record_locator_type": "mft-file-record",
        "record_number": str(details.get("record_number") or ""),
        "frn": str(int(details.get("sequence_number") or 0) << 48 | int(details.get("record_number") or 0)),
        "frn_record_number": details.get("record_number", ""),
        "parent_frn": str(details.get("parent_reference") or ""),
        "parent_frn_record_number": parent_decoded.get("record_number", ""),
        "parent_sequence": parent_decoded.get("sequence_number", ""),
        "sequence": details.get("sequence_number", ""),
        "usn": "",
        "reason_flags": [],
        "record_offset": details.get("record_offset", ""),
        "record_cursor": "",
        "next_record_cursor": "",
        "path_confidence": str(path_profile.get("source_mode") or ""),
        "path_candidate": str(path_profile.get("best_available_path") or details.get("file_path") or ""),
        "source_citation": (
            f"$MFT record {details.get('record_number', '')} "
            f"seq {details.get('sequence_number', '')} "
            f"offset {details.get('record_offset', '')} "
            f"path {details.get('file_path', '')}"
        ).strip(),
        "viewer_actions": [
            {
                "label": "Open raw MFT record",
                "viewer": "hex",
                "byte_offset": details.get("record_offset", ""),
            },
            {
                "label": "Inspect decoded MFT attributes",
                "viewer": "mft-attributes",
                "record_number": str(details.get("record_number") or ""),
            },
        ],
    }


def _usn_record_locator(details: Mapping[str, object]) -> dict[str, object]:
    file_ref_decoded = mapping_field(details, "file_reference_number_decoded")
    parent_ref_decoded = mapping_field(details, "parent_file_reference_number_decoded")
    bounded_path = mapping_field(details, "usn_bounded_mft_path")
    return {
        "viewer": "ntfs-usn-record",
        "record_locator_type": "usn-change-record",
        "record_number": str(details.get("record_number") or ""),
        "frn": str(details.get("file_reference_number") or ""),
        "frn_record_number": file_ref_decoded.get("record_number", ""),
        "parent_frn": str(details.get("parent_reference") or ""),
        "parent_frn_record_number": parent_ref_decoded.get("record_number", ""),
        "parent_sequence": parent_ref_decoded.get("sequence_number", ""),
        "sequence": file_ref_decoded.get("sequence_number", ""),
        "usn": details.get("usn", ""),
        "reason_flags": list(details.get("reason_flags") or []),
        "record_offset": details.get("record_offset", ""),
        "record_cursor": details.get("record_cursor", ""),
        "next_record_cursor": details.get("next_record_cursor", ""),
        "path_confidence": str(bounded_path.get("status") or "usn-file-name-only"),
        "path_candidate": str(bounded_path.get("path_candidate") or details.get("file_path") or ""),
        "source_citation": (
            f"USN {details.get('usn', '')} "
            f"FRN {details.get('file_reference_number', '')} "
            f"parent {details.get('parent_reference', '')} "
            f"cursor {details.get('record_cursor', '')} "
            f"reason {','.join(str(item) for item in details.get('reason_flags') or [])} "
            f"path {details.get('file_path', '')}"
        ).strip(),
        "viewer_actions": [
            {
                "label": "Open raw USN record",
                "viewer": "hex",
                "byte_offset": details.get("record_cursor", ""),
            },
            {
                "label": "Inspect reason and FRN decode",
                "viewer": "usn-record",
                "usn": details.get("usn", ""),
            },
        ],
    }
