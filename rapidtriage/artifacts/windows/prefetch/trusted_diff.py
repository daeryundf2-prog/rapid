"""Prefetch comparison against trusted tool rows."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from .constants import PREFETCH_TRUSTED_TOOLS
from .values import (
    first_alias,
    first_present,
    normalized_diff_list,
    normalized_diff_value,
    normalized_int_text,
)


def build_prefetch_trusted_diff(
    rapid_rows: Sequence[Mapping[str, object]],
    trusted_rows: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    rapid_index = index_prefetch_rows(rapid_rows)
    trusted_index = index_prefetch_rows(trusted_rows)
    acquisition_identity = reconcile_prefetch_acquisition_identity(rapid_index, trusted_index)
    payload = build_prefetch_diff_payload(rapid_index, trusted_index, trusted_tool=trusted_tool)
    payload["acquisition_identity"] = acquisition_identity
    if acquisition_identity["ambiguous_unresolved_count"] and payload["status"] == "pass":
        # Same executable/hash read from several acquisitions, and the rows name no source to
        # tell them apart: a pass would rest on an unverified pairing (D19-2).
        payload["status"] = "acquisition-identity-unresolved"
        payload["commercial_grade_evidence"] = False
        payload["reportability_decision"] = {
            "decision": "do-not-use-prefetch-output-as-final",
            "blockers": ["prefetch-acquisition-identity-required"],
        }
    return payload


def index_prefetch_rows(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    """Index rows by executable + Prefetch hash without collapsing acquisitions.

    Two acquisitions of the same Prefetch file share executable and hash, so every row is
    kept: repeated keys are numbered (``#2``, ``#3``) after ordering by run count and source
    SHA-256/path, so one acquisition's row cannot stand in for another's and the comparison
    counts multiplicity regardless of input order.
    """
    grouped: dict[str, list[dict[str, str]]] = {}
    for row in rows:
        payload = prefetch_diff_row_payload(row)
        version_metadata = (
            payload.get("prefetch_version_metadata")
            if isinstance(payload.get("prefetch_version_metadata"), Mapping)
            else {}
        )
        compression = (
            payload.get("prefetch_compression")
            if isinstance(payload.get("prefetch_compression"), Mapping)
            else {}
        )
        section_profile = (
            payload.get("prefetch_section_bounds_profile")
            if isinstance(payload.get("prefetch_section_bounds_profile"), Mapping)
            else {}
        )
        executable = normalized_diff_value(
            first_alias(payload, "executable_hint", "executable", "filename", "application_name", "executable_name")
        )
        pf_hash = normalized_diff_value(first_alias(payload, "prefetch_hash", "hash", "prefetchhash"))
        key = "|".join(item for item in (executable, pf_hash) if item)
        if not key:
            continue
        source_hashes = payload.get("source_hashes") if isinstance(payload.get("source_hashes"), Mapping) else {}
        grouped.setdefault(key, []).append({
            "executable": executable,
            "prefetch_hash": pf_hash,
            "run_count": normalized_int_text(first_alias(payload, "run_count", "runcount")),
            "last_run": normalized_diff_value(first_alias(payload, "last_run_at", "last_run", "lastrun")),
            "last_run_times": normalized_diff_list(first_alias(payload, "last_run_times", "previous_run_times", "run_times")),
            "prefetch_version": normalized_int_text(first_alias(payload, "prefetch_version", "version")),
            "layout_name": normalized_diff_value(
                first_present(
                    first_alias(payload, "layout_name", "prefetch_layout"),
                    first_alias(version_metadata, "layout_name", "prefetch_layout"),
                )
            ),
            "declared_file_size": normalized_int_text(first_alias(payload, "declared_file_size", "filesize", "file_size")),
            "referenced_path": normalized_diff_list(
                first_alias(payload, "referenced_path", "referenced_paths", "file_name", "files_loaded", "path")
            ),
            "volume_device_path": normalized_diff_list(
                first_alias(payload, "volume_device_path", "volume_candidates", "volume_paths", "volumedevicepath")
            ),
            "file_reference": normalized_diff_list(
                first_alias(payload, "file_reference", "file_reference_candidates", "mft_reference", "filemetrics")
            ),
            "compression_format": normalized_diff_value(
                first_present(
                    first_alias(payload, "compression_format", "prefetch_compression_format"),
                    first_alias(compression, "format", "compression_format"),
                )
            ),
            "compression_status": normalized_diff_value(
                first_present(
                    first_alias(payload, "decompression_status", "compression_status"),
                    first_alias(compression, "decompression_status", "compression_status"),
                )
            ),
            "section_bounds_status": normalized_diff_value(
                first_present(
                    first_alias(payload, "section_bounds_status", "prefetch_section_bounds_status"),
                    first_alias(section_profile, "bounds_status", "section_bounds_status"),
                )
            ),
            "section_profile_hash": normalized_diff_value(
                first_present(
                    first_alias(payload, "section_profile_hash", "prefetch_section_profile_hash"),
                    first_alias(section_profile, "section_profile_hash"),
                )
            ),
            "source_sha256": normalized_diff_value(
                first_present(first_alias(payload, "source_sha256", "sha256"), first_alias(source_hashes, "sha256"))
            ),
            "source_path": normalized_diff_value(
                first_alias(payload, "source_path", "source_filename", "source_file")
            ),
        })
    indexed: dict[str, dict[str, str]] = {}
    for key, entries in grouped.items():
        entries.sort(
            key=lambda item: (len(item["run_count"]), item["run_count"], item["source_sha256"], item["source_path"])
        )
        for count, entry in enumerate(entries, start=1):
            entry["acquisition_group_size"] = str(len(entries))
            indexed[key if count == 1 else f"{key}#{count}"] = entry
    return indexed


def reconcile_prefetch_acquisition_identity(
    rapid_index: Mapping[str, dict[str, str]],
    trusted_index: Mapping[str, dict[str, str]],
) -> dict[str, object]:
    """Compare each matched row's acquisition by SHA-256 when both sides name one (a relocated
    copy of the same bytes still matches), else by source path. Rows where either side names
    neither are identity-unresolved; when their executable/hash occurs more than once on either
    side the pairing itself is ambiguous and is counted separately."""
    by_sha256 = by_path = unresolved = ambiguous = 0
    for key in set(rapid_index) & set(trusted_index):
        rapid, trusted = rapid_index[key], trusted_index[key]
        group_size = max(int(rapid["acquisition_group_size"]), int(trusted["acquisition_group_size"]))
        if rapid["source_sha256"] and trusted["source_sha256"]:
            rapid["source_path"] = trusted["source_path"] = ""
            by_sha256 += 1
            continue
        rapid["source_sha256"] = trusted["source_sha256"] = ""
        if rapid["source_path"] and trusted["source_path"]:
            by_path += 1
            continue
        unresolved += 1
        if group_size > 1:
            ambiguous += 1
    for index in (rapid_index, trusted_index):
        for entry in index.values():
            entry.pop("acquisition_group_size", None)
    return {
        "compared_by_sha256": by_sha256,
        "compared_by_source_path": by_path,
        "unresolved_count": unresolved,
        "ambiguous_unresolved_count": ambiguous,
        "status": "acquisition-identity-unresolved" if unresolved else "acquisition-identity-compared",
    }


def prefetch_diff_row_payload(row: Mapping[str, object]) -> Mapping[str, object]:
    details = row.get("details")
    if not isinstance(details, Mapping):
        return row
    payload = dict(details)
    for key, value in row.items():
        if key == "details":
            continue
        payload.setdefault(key, value)
    return payload


def build_prefetch_diff_payload(
    rapid_index: Mapping[str, Mapping[str, str]],
    trusted_index: Mapping[str, Mapping[str, str]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    recognized = trusted_tool.strip().lower().replace(" ", "") in {
        item.replace(" ", "").lower() for item in PREFETCH_TRUSTED_TOOLS
    }
    common = sorted(set(rapid_index) & set(trusted_index))
    missing = sorted(set(rapid_index) - set(trusted_index))
    extra = sorted(set(trusted_index) - set(rapid_index))
    mismatches: list[dict[str, object]] = []
    for key in common:
        for field, rapid_value in rapid_index[key].items():
            trusted_value = trusted_index[key].get(field, "")
            if rapid_value and trusted_value and rapid_value != trusted_value:
                mismatches.append({"prefetch_key": key, "field": field, "rapid_value": rapid_value, "trusted_value": trusted_value})
                break
    status = "pass" if recognized and common and not missing and not extra and not mismatches else "diffs-present"
    return {
        "mode": "prefetch-trusted-parser-diff-v1",
        "status": status,
        "trusted_tool": trusted_tool,
        "trusted_tool_recognized": recognized,
        "rapid_indexed_count": len(rapid_index),
        "trusted_indexed_count": len(trusted_index),
        "matched_count": len(common) - len(mismatches),
        "mismatch_count": len(mismatches),
        "missing_in_trusted_count": len(missing),
        "extra_in_trusted_count": len(extra),
        "mismatches": mismatches[:25],
        "missing_in_trusted_sample": missing[:25],
        "extra_in_trusted_sample": extra[:25],
        "commercial_grade_evidence": status == "pass",
        "reportability_decision": {
            "decision": "trusted-diff-passed" if status == "pass" else "do-not-use-prefetch-output-as-final",
            "blockers": [] if status == "pass" else ["prefetch-trusted-parser-diff-required"],
        },
    }
