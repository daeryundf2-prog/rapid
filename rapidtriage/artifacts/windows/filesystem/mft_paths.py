"""Rebuild file paths from $MFT records inside the bounded scan."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from ..._shared import mapping_field
from .values import count_values, mapping_items


def same_mft_generation(referenced: int, sequence: int, in_use: object) -> bool:
    """Whether a file reference with sequence number ``referenced`` names the file whose record has ``sequence``."""
    # WHY: Record format: the sequence number is incremented when a record is freed, so a free record is one ahead of
    # the references to the file it last held.
    return sequence == referenced or (in_use is False and sequence == referenced + 1)


def nearest_mft_path_cache(
    path: Path,
    caches_by_volume: Mapping[Path, Mapping[int, Mapping[str, object]]],
) -> Mapping[int, Mapping[str, object]]:
    resolved = path.resolve()
    best_root: Path | None = None
    best_cache: Mapping[int, Mapping[str, object]] = {}
    for volume_root, cache in caches_by_volume.items():
        try:
            resolved.relative_to(volume_root)
        except ValueError:
            continue
        if best_root is None or len(str(volume_root)) > len(str(best_root)):
            best_root = volume_root
            best_cache = cache
    return best_cache


def build_mft_bounded_path_cache(records: Sequence[Mapping[str, object]]) -> dict[int, dict[str, object]]:
    nodes: dict[int, dict[str, object]] = {}
    extension_names: dict[int, list[Mapping[str, object]]] = {}
    for record in records:
        # WHY: Record format: a full record moves whole attributes, $FILE_NAME too, to extension records that name
        # their base record (number and sequence number) in the header.
        if record.get("base_file_reference"):
            base = int(record["base_file_reference"])
            extension_names.setdefault(base, []).extend(mapping_items(record, "file_name_entries"))
    for record in records:
        # A slot number derived from damaged geometry (truncated record, bad
        # allocated length) may name another file's slot; such a record must
        # never become a path-cache node that file references can link to.
        if record.get("record_number_trusted") is False:
            continue
        record_number = int(record.get("record_number_candidate") or 0)
        if record_number < 0:
            continue
        sequence = int(record.get("sequence_number") or 0)
        generation = sequence - 1 if record.get("in_use") is False else sequence
        moved = extension_names.get(generation << 48 | record_number) or []
        file_name_entry = mft_preferred_file_name_entry({"file_name_entries": [*mapping_items(record, "file_name_entries"), *moved]})
        parent_reference = mapping_field(file_name_entry, "parent_reference")
        name = str(file_name_entry.get("file_name") or "")
        nodes[record_number] = {
            "record_number": record_number,
            "sequence_number": sequence,
            "name": name,
            "parent_record_number": parent_reference.get("record_number", ""),
            "parent_sequence_number": parent_reference.get("sequence_number", ""),
            "namespace": str(file_name_entry.get("namespace") or ""),
            "directory": bool(record.get("directory")),
            "in_use": bool(record.get("in_use")),
        }

    cache: dict[int, dict[str, object]] = {}
    for record_number in sorted(nodes):
        cache[record_number] = resolve_mft_bounded_path(record_number, nodes)
    return cache


def mft_bounded_path_cache_profile(
    mft_path_cache: Mapping[int, Mapping[str, object]],
) -> dict[str, object]:
    entries = [entry for entry in mft_path_cache.values() if isinstance(entry, Mapping)]
    complete_entries = [entry for entry in entries if bool(entry.get("complete_within_bounded_scan"))]
    partial_entries = [entry for entry in entries if not bool(entry.get("complete_within_bounded_scan"))]
    warning_count = sum(len(entry.get("warnings") or []) for entry in entries)
    max_depth = max((int(entry.get("depth") or 0) for entry in entries), default=0)
    return {
        "profile_version": "mft-bounded-path-cache-profile-v1",
        "cache_entry_count": len(entries),
        "complete_path_count": len(complete_entries),
        "partial_path_count": len(partial_entries),
        "complete_path_ratio": round(len(complete_entries) / len(entries), 6) if entries else 0,
        "status_counts": count_values(str(entry.get("status") or "unknown") for entry in entries),
        "warning_count": warning_count,
        "max_chain_depth": max_depth,
        "sample_complete_paths": [
            str(entry.get("path") or "")
            for entry in complete_entries[:10]
            if entry.get("path")
        ],
        "sample_partial_paths": [
            {
                "record_number": entry.get("record_number", ""),
                "path": str(entry.get("path") or ""),
                "status": str(entry.get("status") or ""),
                "warnings": list(entry.get("warnings") or [])[:3],
            }
            for entry in partial_entries[:10]
        ],
        "commercial_grade_ready": False,
        "reportability": "bounded-mft-path-cache-quality-profile",
        "blockers": [
            "mft-full-volume-parent-cache-required",
            "mft-hardlink-namespace-selection-validation-required",
            "mft-trusted-path-diff-required",
        ],
    }


def mft_preferred_file_name_entry(record: Mapping[str, object]) -> dict[str, object]:
    entries = mapping_items(record, "file_name_entries")
    if not entries:
        return {}
    namespace_rank = {"WIN32": 0, "WIN32_AND_DOS": 1, "POSIX": 2, "DOS": 3}
    return dict(
        sorted(
            entries,
            key=lambda item: (
                namespace_rank.get(str(item.get("namespace") or ""), 9),
                len(str(item.get("file_name") or "")),
            ),
        )[0]
    )


def mft_own_path_string(record: Mapping[str, object]) -> str:
    """The first path text in the record whose last part is one of the record's ``$FILE_NAME`` names, else ``""``.

    Any other path text belongs to what the file says (a shortcut target, a resident document), not to the file.
    """
    names = {str(entry.get("file_name") or "").casefold() for entry in mapping_items(record, "file_name_entries")} - {""}
    paths = (str(item) for item in record.get("path_candidates") or [])
    return next((path for path in paths if path.replace("/", "\\").rsplit("\\", 1)[-1].casefold() in names), "")


def resolve_mft_bounded_path(record_number: int, nodes: Mapping[int, Mapping[str, object]]) -> dict[str, object]:
    chain: list[Mapping[str, object]] = []
    visited: set[int] = set()
    current = record_number
    status = "reconstructed-bounded-parent-cache"
    warnings: list[str] = []
    max_depth = 128
    while len(chain) < max_depth:
        if current in visited:
            status = "partial-cycle-detected"
            warnings.append(f"cycle-at-record:{current}")
            break
        node = nodes.get(current)
        if not node:
            status = "partial-parent-outside-bounded-scan"
            warnings.append(f"missing-record:{current}")
            break
        visited.add(current)
        chain.append(node)
        parent_value = node.get("parent_record_number")
        parent_number = int(parent_value) if isinstance(parent_value, int) or str(parent_value).isdigit() else -1
        if parent_number < 0:
            status = "partial-parent-reference-missing"
            break
        if parent_number == current:
            break
        parent_node = nodes.get(parent_number)
        if not parent_node:
            status = "partial-parent-outside-bounded-scan"
            warnings.append(f"parent-not-in-cache:{parent_number}")
            break
        expected_sequence = node.get("parent_sequence_number")
        actual_sequence = parent_node.get("sequence_number")
        if expected_sequence not in ("", None) and not same_mft_generation(
            int(expected_sequence or 0), int(actual_sequence or 0), parent_node.get("in_use")
        ):
            status = "partial-parent-sequence-mismatch"
            warnings.append(f"parent-sequence-mismatch:{parent_number}")
            break
        current = parent_number
    else:
        status = "partial-depth-limit-reached"
        warnings.append(f"depth-limit:{max_depth}")

    ordered = list(reversed(chain))
    parts = [str(item.get("name") or "") for item in ordered if str(item.get("name") or "") not in {"", "."}]
    # WHY: Record format: the root directory is a file named "." whose parent is itself.
    path = "\\" + "\\".join(parts) if parts or any(item.get("name") == "." for item in chain) else ""
    return {
        "profile_version": "mft-bounded-parent-path-v1",
        "status": status,
        "path": path,
        "record_number": record_number,
        "depth": len(chain),
        "complete_within_bounded_scan": status == "reconstructed-bounded-parent-cache",
        "chain": [
            {
                "record_number": item.get("record_number", ""),
                "sequence_number": item.get("sequence_number", ""),
                "in_use": item.get("in_use"),
                "name": item.get("name", ""),
                "namespace": item.get("namespace", ""),
                "parent_record_number": item.get("parent_record_number", ""),
                "parent_sequence_number": item.get("parent_sequence_number", ""),
            }
            for item in chain
        ],
        "warnings": warnings,
        "reportability": "bounded-scan-path-candidate",
        "commercial_grade_ready": False,
        "blockers": [
            "mft-full-volume-parent-cache-required",
            "mft-hardlink-namespace-selection-validation-required",
            "mft-trusted-path-diff-required",
        ],
    }


def mft_path_reconstruction_profile(
    record: Mapping[str, object],
    file_path: str,
    bounded_parent_path: Mapping[str, object] | None = None,
) -> dict[str, object]:
    file_name_entries = mapping_items(record, "file_name_entries")
    primary = mft_preferred_file_name_entry(record)
    parent_reference = mapping_field(primary, "parent_reference")
    path_candidates = [str(item) for item in record.get("path_candidates") or [] if item]
    best_name = str(primary.get("file_name") or file_path or "")
    bounded_path = bounded_parent_path if isinstance(bounded_parent_path, Mapping) else {}
    has_full_path_string = bool(mft_own_path_string(record))
    confidence = (
        "bounded-scan-parent-cache"
        if bounded_path.get("complete_within_bounded_scan")
        else "full-path-string-candidate"
        if has_full_path_string
        else "filename-plus-parent-reference-only"
    )
    return {
        "profile_version": "mft-path-reconstruction-v1",
        "record_number": record.get("record_number_candidate", ""),
        "sequence_number": record.get("sequence_number", 0),
        "best_available_path": str(bounded_path.get("path") or file_path or best_name),
        "best_file_name": best_name,
        "path_candidates": path_candidates[:10],
        "file_name_entry_count": len(file_name_entries),
        "parent_reference_decoded": dict(parent_reference),
        "parent_record_number": parent_reference.get("record_number", ""),
        "parent_sequence_number": parent_reference.get("sequence_number", ""),
        "source_mode": confidence,
        "full_volume_path_cache_used": False,
        "bounded_parent_cache_used": bool(bounded_path),
        "bounded_parent_path": dict(bounded_path),
        "commercial_grade_ready": False,
        "blockers": [
            "mft-full-volume-parent-cache-required",
            "mft-hardlink-and-namespace-selection-validation-required",
            "mft-trusted-path-diff-required",
        ],
        "safe_report_wording": (
            "Path candidate reconstructed from records available within the bounded native $MFT scan; validate against a full-volume path cache before report-grade use."
            if bounded_path.get("complete_within_bounded_scan")
            else
            "Full path candidate recovered from record-local strings; validate with full-volume MFT path cache."
            if has_full_path_string
            else "Filename and parent FRN decoded from $FILE_NAME; full path not reconstructed from a volume-wide cache."
        ),
    }
