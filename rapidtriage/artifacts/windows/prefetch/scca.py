"""SCCA structure decoding."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path, PureWindowsPath

from ....core.artifact_profiles import cap_list_field
from ....core.filetime import filetime_to_iso_7
from ..._shared import filetime_to_iso, read_u16, read_u32, read_u64, stable_json_sha256
from .constants import (
    MAX_CANDIDATES,
    MAX_FILE_REFERENCE_CANDIDATES,
    MAX_PREFETCH_DIRECTORY_STRINGS,
    MAX_PREFETCH_FILE_BYTES,
    MAX_PREFETCH_SCAN_BYTES,
    MAX_PREFETCH_VOLUMES,
    MAX_REASONABLE_RUN_COUNT,
    MAX_REFERENCED_FILES,
    MAX_REFERENCED_PATHS,
    PARSER_VERSION,
    PREFETCH_FILE_INFORMATION_END,
    PREFETCH_FILE_METRICS_ENTRY_SIZE,
    PREFETCH_HEADER_SIZE,
    PREFETCH_SECTION_ENTRY_SIZE_HINTS,
    PREFETCH_SECTION_FIELD_OFFSETS,
    PREFETCH_TRACE_CHAIN_ENTRY_SIZE,
    PREFETCH_V30_RUN_COUNT_BY_METRICS_OFFSET,
    PREFETCH_VERSION_LAYOUTS,
    PREFETCH_VOLUME_ENTRY_SIZE,
)
from .mam import MAM_RUN_BUDGET, MamRunBudget, decompress_mam_prefetch
from .review import prefetch_validation_checks
from .values import (
    extract_utf16le_strings,
    prefetch_executable_entry,
    prefetch_header_full,
)


def prefetch_header_hints(path: Path, budget: MamRunBudget = MAM_RUN_BUDGET) -> dict[str, object]:
    try:
        if path.stat().st_size > MAX_PREFETCH_FILE_BYTES:
            return {"binary_format_detected": False, "prefetch_size_exceeded": True}
        blob = path.read_bytes()
    except OSError:
        return {"binary_format_detected": False}
    return prefetch_blob_hints(blob, budget)


def prefetch_run_hints(decoded: Mapping[str, object]) -> dict[str, object]:
    """Run count, run times and the numbered ``run_time_<n>`` fields of the file row."""
    # WHY: the artifact has one element per slot, ``""`` for a slot without a readable time: only slot 1 is the last run.
    run_times = list(decoded["run_times"])
    run_times_100ns = list(decoded["run_times_100ns"])
    filetimes = list(decoded["run_filetimes"])
    hints: dict[str, object] = {
        "run_count": decoded["run_count"],
        "run_count_offset": decoded["run_count_offset"],
        "run_count_layout_rule": decoded["run_count_layout_rule"],
        "run_count_cross_check": decoded["run_count_cross_check"],
        "file_information_layout": decoded["file_information_layout"],
        "last_run_times": run_times,
        "last_run_times_100ns": run_times_100ns,
        "last_run_filetimes": filetimes,
        "last_run_at": run_times[0] if run_times else "",
        "last_run_at_100ns": run_times_100ns[0] if run_times_100ns else "",
    }
    if not all(run_times):
        hints["last_run_time_slot_status"] = [
            "decoded" if text else "unreadable" if raw else "empty" for text, raw in zip(run_times, filetimes)
        ]
    for index, value in enumerate(run_times[:8], start=1):
        if not value:
            continue
        hints[f"run_time_{index}"] = value
        hints[f"run_time_{index}_100ns"] = run_times_100ns[index - 1]
    return hints


def prefetch_referenced_files(file_metrics: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    """The ``referenced_files`` list of the file row."""
    # Decoded file-metrics entries in load order (path, MFT reference, flags,
    # trace-chain span, offset of the name in the decompressed SCCA stream).
    return [
        {
            "path": item["path"],
            "load_order_index": item["index"],
            **({"mft_entry": item["mft_entry"], "mft_sequence": item["mft_sequence"]} if "mft_entry" in item else {}),
            "flags": item["flags"],
            "trace_chain_count": item["trace_chain_count"],
            "source_offset": item["source_offset"],
        }
        for item in file_metrics
    ]


def prefetch_blob_hints(blob: bytes, budget: MamRunBudget = MAM_RUN_BUDGET) -> dict[str, object]:
    """Header hints decoded from the bytes of one ``.pf`` read (at most ``MAX_PREFETCH_FILE_BYTES``)."""
    compression_probe = prefetch_compression_probe(blob)
    decompressed, decompression = decompress_mam_prefetch(blob, budget)
    parse_blob = decompressed or blob
    header = parse_blob[:4096]
    is_scca = len(header) >= 8 and header[4:8] == b"SCCA"
    prefetch_version = int.from_bytes(header[:4], "little") if is_scca else 0
    version_metadata = prefetch_version_metadata(prefetch_version)
    section_bounds_profile = prefetch_section_bounds_profile(
        parse_blob, version_metadata, compression_probe, decompressed=bool(decompressed)
    )
    hints: dict[str, object] = {
        "binary_format_detected": is_scca,
        "prefetch_parse_status": "parsed-common-header" if version_metadata["supported_common_layout"] else "inventory-only",
        "prefetch_version": prefetch_version,
        "prefetch_version_metadata": version_metadata,
        "declared_file_size": 0,
        "header_executable_name": "",
        "run_count": None,
        "last_run_at": "",
        "last_run_times": [],
        "last_run_times_100ns": [],
        "referenced_paths": [],
        "referenced_path_count": 0,
        "volume_candidates": [],
        "volume_candidate_count": 0,
        "file_reference_candidates": [],
        "file_reference_candidate_count": 0,
        "prefetch_compression": compression_probe,
        "prefetch_decompression": decompression,
        "prefetch_section_bounds_profile": section_bounds_profile,
        "prefetch_validation_checks": prefetch_validation_checks(
            is_scca=is_scca,
            prefetch_version=prefetch_version,
            blob_size=len(parse_blob),
            declared_file_size=0,
            run_count=0,
            run_times=[],
            referenced_paths=[],
            volume_candidates=[],
            compression_probe=compression_probe,
            section_bounds_profile=section_bounds_profile,
        ),
        "parser_confidence": "medium" if is_scca else "low",
    }
    if not is_scca:
        return hints
    required_bytes, required_basis = prefetch_required_structure(parse_blob, prefetch_version)
    if len(parse_blob) < required_bytes:
        # Cut before the header/file information end: nothing below may be marked decoded, and the
        # file name alone is no execution evidence (it becomes an incomplete-input diagnostic row).
        hints["binary_format_detected"] = False
        hints["prefetch_parse_status"] = "incomplete-input"
        hints["parser_confidence"] = "low"
        hints["prefetch_incomplete_input"] = {
            "scca_signature_detected": True,
            "prefetch_version": prefetch_version,
            "required_bytes": required_bytes,
            "available_bytes": len(parse_blob),
            "required_structure": required_basis,
            "space": "decompressed-scca" if decompressed else "file",
            **prefetch_partial_fields(parse_blob, prefetch_version),
        }
        return hints
    hints["declared_file_size"] = read_u32(parse_blob, 0x0C)
    if len(parse_blob) < hints["declared_file_size"]:
        hints.update(prefetch_incomplete=True, available_bytes=len(parse_blob))
    decoded = decode_scca_structure(parse_blob, prefetch_version)
    version_metadata = dict(version_metadata)
    if decoded["run_count_offset"] is not None:
        version_metadata["run_count_offset"] = decoded["run_count_offset"]
        version_metadata["run_count_offset_hex"] = hex(int(decoded["run_count_offset"]))
    hints["prefetch_version_metadata"] = version_metadata
    hints.update(prefetch_run_hints(decoded))
    hints["header_executable_name"] = decoded["header_executable_name"]
    hints["header_executable_name_may_be_truncated"] = decoded["header_executable_name_may_be_truncated"]
    hints["header_prefetch_hash"] = decoded["header_prefetch_hash"]
    referenced_paths = list(decoded["referenced_paths"])
    hints["referenced_path_source"] = decoded["referenced_path_source"]
    hints["file_metrics_count"] = decoded["file_metrics_count"]
    hints["file_metrics_decoded_count"] = decoded["file_metrics_decoded_count"]
    if decoded.get("file_metric_errors"):
        hints["file_metric_errors"] = decoded["file_metric_errors"]
    hints["trace_chain_count"] = decoded["trace_chain_count"]
    hints["trace_chain_status"] = decoded["trace_chain_status"]
    hints["referenced_files"] = prefetch_referenced_files(decoded["file_metrics"])
    hints["referenced_file_count"] = len(hints["referenced_files"])
    # The executable's own entry is picked from *all* decoded paths before the inline list is
    # capped (a PF can reference far more than MAX_REFERENCED_FILES files).
    hints["executable_reference_path"] = prefetch_executable_entry(decoded["header_executable_name"], referenced_paths)
    cap_list_field(hints, "referenced_files", MAX_REFERENCED_FILES)
    # The row's own record starts at the SCCA header (offset 0 of the file, or
    # of the decompressed stream for MAM files: see source_offset_space).
    hints["source_offset"] = 0
    hints["source_offset_space"] = "decompressed-scca" if decompressed else "file"
    if decoded["volumes"]:
        volume_candidates = prefetch_volume_candidates_from_table(decoded["volumes"], referenced_paths)
    else:
        volume_candidates = prefetch_volume_candidates(referenced_paths)
    hints["volumes"] = decoded["volumes"]
    hints["volume_count"] = len(decoded["volumes"])
    hints["volume_information_status"] = decoded["volume_information_status"]
    file_reference_candidates = prefetch_file_reference_candidates(referenced_paths, decoded["file_metrics"])
    # Every referenced path becomes its own ``prefetch-reference`` row (no cap);
    # only the inline list on the file row is capped and disclosed.
    hints["referenced_paths_all"] = referenced_paths
    if decoded["referenced_path_source"] == "file-metrics-filename-strings":
        hints["referenced_source_offsets_all"] = [int(item["source_offset"]) for item in decoded["file_metrics"]]
        hints["referenced_metric_indexes_all"] = [int(item["index"]) for item in decoded["file_metrics"]]
    hints["referenced_paths"] = list(referenced_paths)
    cap_list_field(hints, "referenced_paths", MAX_REFERENCED_PATHS)
    hints["referenced_path_count"] = len(referenced_paths)
    hints["volume_candidates"] = volume_candidates[:MAX_CANDIDATES]
    hints["volume_candidate_count"] = len(volume_candidates)
    hints["file_reference_candidates"] = list(file_reference_candidates)
    cap_list_field(hints, "file_reference_candidates", MAX_FILE_REFERENCE_CANDIDATES)
    hints["file_reference_candidate_count"] = len(file_reference_candidates)
    hints["prefetch_decode_coverage"] = {
        "file_information": "decoded" if decoded["run_count_offset"] is not None else "unsupported-version",
        "file_metrics": "decoded" if decoded["file_metrics_decoded_count"] else "not-decoded",
        "filename_strings": decoded["referenced_path_source"],
        "volume_information": decoded["volume_information_status"],
        "trace_chains": decoded["trace_chain_status"],
    }
    checks = prefetch_validation_checks(
        is_scca=is_scca,
        prefetch_version=prefetch_version,
        blob_size=len(parse_blob),
        declared_file_size=int(hints["declared_file_size"]),
        run_count=int(hints["run_count"] or 0),
        run_times=[value for value in hints["last_run_times"] if value],
        referenced_paths=referenced_paths,
        volume_candidates=volume_candidates,
        compression_probe=compression_probe,
        section_bounds_profile=section_bounds_profile,
    )
    checks["run_count_consistent_with_run_times"] = bool(decoded["run_count_cross_check"].get("consistent"))
    checks["compressed_prefetch_decompressed"] = bool(decompressed)
    checks["full_file_metrics_decoded"] = bool(
        decoded["file_metrics_count"] and decoded["file_metrics_decoded_count"] == decoded["file_metrics_count"]
    )
    checks["last_run_times_parseable"] = "unreadable" not in hints.get("last_run_time_slot_status", ())
    checks["full_volume_table_decoded"] = decoded["volume_information_status"] == "decoded" and all(
        volume["directory_table_status"] in ("decoded", "not-declared")
        and not volume["directory_strings_truncated"]
        and "file_reference_status" not in volume
        for volume in decoded["volumes"]
    )
    checks["trace_chains_counted"] = decoded["trace_chain_status"] == "counted"
    hints["prefetch_validation_checks"] = checks
    hints["parser_confidence"] = "medium" if version_metadata["supported_common_layout"] else "low"
    return hints


def prefetch_required_structure(blob: bytes, version: int) -> tuple[int, str]:
    """Bytes a ``version`` SCCA stream must hold before any field is decoded, and why.

    Unknown versions need the common header only (they are inventoried, not decoded). v30/31
    take their file information end from the recognised metrics-array offset (212/216/224-byte
    variants) and otherwise the 224-byte default whose run count is read at 0xD0.
    """
    end = PREFETCH_FILE_INFORMATION_END.get(version)
    if end is None:
        return PREFETCH_HEADER_SIZE, "file-header"
    if version in (30, 31):
        metrics_offset = read_u32(blob, 0x54)
        if metrics_offset in PREFETCH_V30_RUN_COUNT_BY_METRICS_OFFSET:
            end = metrics_offset
    return end, f"file-header+v{version}-file-information-{end - PREFETCH_HEADER_SIZE}-bytes"


def prefetch_partial_fields(blob: bytes, version: int) -> dict[str, object]:
    """Header and run fields of a cut stream: those whose bytes are all there, with offset, and the names of the others."""
    spans = [("header_executable_name", 0x10, 60), ("header_prefetch_hash", 0x4C, 4)]
    if layout := PREFETCH_VERSION_LAYOUTS.get(version):
        # WHY: Record format: Windows 10 moved the run count; only the file metrics offset tells where it is.
        count_offset = PREFETCH_V30_RUN_COUNT_BY_METRICS_OFFSET.get(read_u32(blob, 0x54)) if version in (30, 31) else layout["run_count_offset"]
        spans.append(("run_count", int(count_offset or len(blob)), 4))
        spans += [(f"run_time_{slot + 1}", int(layout["last_run_time_offset"]) + slot * 8, 8) for slot in range(int(layout["last_run_time_slots"]))]
    observed: list[dict[str, object]] = []
    missing: list[str] = []
    for name, offset, size in spans:
        if offset + size > len(blob):
            missing.append(name)
        elif name == "header_executable_name":
            observed.append({"field": name, "offset": offset, "value": _header_name(blob)})
        elif name == "header_prefetch_hash":
            observed.append({"field": name, "offset": offset, "value": f"{read_u32(blob, offset):08X}"})
        elif name == "run_count":
            observed.append({"field": name, "offset": offset, "value": read_u32(blob, offset)})
        elif filetime := read_u64(blob, offset):
            observed.append({"field": name, "offset": offset, "value": filetime_to_iso(filetime), "filetime": filetime})
    return {"observed_fields": observed, "missing_fields": missing}


def _header_name(blob: bytes) -> str:
    return blob[0x10:0x4C].decode("utf-16le", errors="replace").split("\x00", 1)[0]


def decode_run_times(filetimes: Sequence[int]) -> tuple[list[str], list[str]]:
    """ISO text of each run FILETIME at both precisions, ``""`` for one that is no time."""
    # Microsecond ISO text plus the 7-digit sibling of the same slot: two runs 600 ns apart
    # keep distinct times through the timeline (D19-8).
    run_times: list[str] = []
    run_times_100ns: list[str] = []
    for value in filetimes:
        text = filetime_to_iso(value)
        run_times.append(text)
        run_times_100ns.append((filetime_to_iso_7(value) or "") if text else "")
    return run_times, run_times_100ns


def decode_run_count(
    blob: bytes, version: int, layout: Mapping[str, object], metrics_offset: int, run_time_count: int
) -> dict[str, object]:
    """Run count, the offset rule that selected it and its cross-check against the run times."""
    layout_known = True
    if version in (30, 31):
        selected = PREFETCH_V30_RUN_COUNT_BY_METRICS_OFFSET.get(metrics_offset)
        if selected is None:
            selected = 0xD0
            rule = f"v{version}-metrics-offset-0x{metrics_offset:x}-unrecognized-default-0xd0"
            info_layout = f"v{version}-unrecognized"
            layout_known = False
        else:
            rule = f"v{version}-metrics-offset-0x{metrics_offset:x}-run-count-0x{selected:x}"
            info_layout = f"v{version}-file-information-{metrics_offset - 0x54}-bytes"
        alternate = 0xC8 if selected == 0xD0 else 0xD0
    else:
        selected = int(layout["run_count_offset"])
        rule = f"v{version}-fixed-0x{selected:x}"
        info_layout = str(layout["layout_name"])
        alternate = None
    run_slots = int(layout["last_run_time_slots"])

    def consistent_with_run_times(count: int) -> bool:
        return count >= run_time_count and (run_time_count == run_slots or count == run_time_count)

    run_count = read_u32(blob, selected)
    cross_check: dict[str, object] = {
        "nonzero_run_time_count": run_time_count,
        "run_time_slots": run_slots,
        "selected_offset_hex": hex(selected),
        "selected_value": run_count,
    }
    consistent = consistent_with_run_times(run_count)
    if alternate is not None:
        alternate_value = read_u32(blob, alternate)
        cross_check["alternate_offset_hex"] = hex(alternate)
        cross_check["alternate_value"] = alternate_value
        # WHY: in a recognized format the other offset is another field (often the constant 3), never the run count.
        if (
            not layout_known
            and not consistent
            and consistent_with_run_times(alternate_value)
            and 0 < alternate_value <= MAX_REASONABLE_RUN_COUNT
        ):
            cross_check["switched_to_alternate"] = True
            rule = f"{rule}-cross-check-switched-0x{alternate:x}"
            selected, run_count, consistent = alternate, alternate_value, True
    cross_check["consistent"] = consistent
    return {
        "run_count": run_count,
        "run_count_offset": selected,
        "run_count_layout_rule": rule,
        "run_count_cross_check": cross_check,
        "file_information_layout": info_layout,
    }


def decode_file_metrics(
    blob: bytes, version: int, metrics_offset: int, metrics_count: int, filename_offset: int, filename_section: bytes,
    errors: list[dict[str, object]],
) -> list[dict[str, object]]:
    """File-metrics entries in load order; each names its string inside the filename section."""
    entry_size = PREFETCH_FILE_METRICS_ENTRY_SIZE.get(version, 0)
    metrics: list[dict[str, object]] = []
    if not (
        filename_section
        and entry_size
        and metrics_offset
        and metrics_count
        and metrics_offset + metrics_count * entry_size <= len(blob)
    ):
        return metrics
    name_field = 8 if version == 17 else 12
    for index in range(metrics_count):
        base = metrics_offset + index * entry_size
        name_offset = read_u32(blob, base + name_field)
        name_chars = read_u32(blob, base + name_field + 4)
        issue = ""
        end = name_offset + name_chars * 2
        path = ""
        if not name_chars or name_offset % 2 or end > len(filename_section):
            issue = "invalid-name-range"
        else:
            raw = filename_section[name_offset:end]
            path = raw.decode("utf-16le", errors="replace")
            if "\x00" in path:
                issue = "embedded-nul"
            elif path.encode("utf-16le") != raw:
                issue = "invalid-utf16"
        if issue:
            errors.append({"index": index, "source_offset": filename_offset + name_offset, "name_units": name_chars, "issue": issue})
            # WHY: evidence: NTFS allows a lone surrogate in a name, so that file was still loaded; U+FFFD marks the unit.
            if issue != "invalid-utf16":
                continue
        entry: dict[str, object] = {
            "index": index,
            "path": path,
            "flags": read_u32(blob, base + name_field + 8),
            "trace_chain_start": read_u32(blob, base),
            "trace_chain_count": read_u32(blob, base + 4),
            # Offset of the UTF-16 name inside the (decompressed) SCCA stream.
            "source_offset": filename_offset + name_offset,
        }
        if version != 17:
            reference = read_u64(blob, base + 24)
            if reference:
                entry["mft_entry"] = reference & 0xFFFFFFFFFFFF
                entry["mft_sequence"] = reference >> 48
        metrics.append(entry)
    return metrics


def decode_volume_information(blob: bytes, version: int) -> dict[str, object]:
    """Volume records and the status of their section (only the keys that apply)."""
    volume_offset = read_u32(blob, 0x6C)
    volume_count = read_u32(blob, 0x70)
    volume_size = read_u32(blob, 0x74)
    if not volume_count:
        return {"volume_information_status": "not-declared"}
    volume_entry_size = PREFETCH_VOLUME_ENTRY_SIZE.get(version, 0)
    if not (volume_offset and volume_entry_size):
        return {}
    section_end = volume_offset + volume_size
    if not volume_size or section_end > len(blob):
        # The volume section must declare its size and lie inside the file.
        return {"volume_information_status": "declared-out-of-bounds"}
    if volume_count > MAX_PREFETCH_VOLUMES:
        return {"volume_information_status": "declared-count-implausible", "volume_declared_count": volume_count}
    if volume_offset + volume_count * volume_entry_size > section_end:
        return {"volume_information_status": "declared-out-of-bounds"}
    claimed: list[tuple[int, int]] = []
    volumes = [
        decode_prefetch_volume(blob, volume_offset, index, volume_entry_size, section_end, claimed)
        for index in range(volume_count)
    ]
    return {"volumes": volumes, "volume_information_status": "decoded"}


def decode_scca_structure(blob: bytes, version: int) -> dict[str, object]:
    layout = PREFETCH_VERSION_LAYOUTS.get(version) or {}
    metrics_offset = read_u32(blob, 0x54)
    metrics_count = read_u32(blob, 0x58)
    trace_offset = read_u32(blob, 0x5C)
    trace_count = read_u32(blob, 0x60)
    filename_offset = read_u32(blob, 0x64)
    filename_size = read_u32(blob, 0x68)

    header_name = _header_name(blob)
    result: dict[str, object] = {
        "header_executable_name": header_name,
        "header_executable_name_may_be_truncated": prefetch_header_full(header_name),
        "header_prefetch_hash": f"{read_u32(blob, 0x4C):08X}" if len(blob) >= 0x50 else "",
        "run_count": None,
        "run_count_offset": None,
        "run_count_layout_rule": "unsupported-version",
        "run_count_cross_check": {},
        "file_information_layout": "",
        "run_times": [],
        "run_times_100ns": [],
        "run_filetimes": [],
        "file_metrics": [],
        "file_metrics_count": metrics_count,
        "file_metrics_decoded_count": 0,
        "referenced_paths": [],
        "referenced_path_source": "not-decoded",
        "volumes": [],
        "volume_information_status": "not-decoded",
        "trace_chain_count": trace_count,
        "trace_chain_offset": trace_offset,
        "trace_chain_status": "not-decoded",
    }
    if not layout:
        return result
    result["trace_chain_status"] = prefetch_trace_chain_status(blob, version, trace_offset, trace_count)

    run_slots = int(layout["last_run_time_slots"])
    run_time_offset = int(layout["last_run_time_offset"])
    filetimes = [read_u64(blob, run_time_offset + index * 8) for index in range(run_slots)]
    used_filetimes = [value for value in filetimes if value]
    while filetimes and not filetimes[-1]:
        filetimes.pop()
    result["run_filetimes"] = filetimes
    result["run_times"], result["run_times_100ns"] = decode_run_times(filetimes)
    result.update(decode_run_count(blob, version, layout, metrics_offset, len(used_filetimes)))

    # Filename strings, in file-metrics (load) order. Each metrics entry names
    # its string by (offset, character count) inside the filename section.
    filename_section = b""
    if filename_offset and filename_size and filename_offset + filename_size <= len(blob):
        filename_section = blob[filename_offset : filename_offset + filename_size]
    errors: list[dict[str, object]] = []
    metrics = decode_file_metrics(blob, version, metrics_offset, metrics_count, filename_offset, filename_section, errors)
    if errors:
        result["file_metric_errors"] = errors
    if metrics:
        result["file_metrics"] = metrics
        result["file_metrics_decoded_count"] = len(metrics)
        result["referenced_paths"] = [str(item["path"]) for item in metrics]
        result["referenced_path_source"] = "file-metrics-filename-strings"
    elif filename_section:
        names = [item for item in filename_section.decode("utf-16le", errors="replace").split("\x00") if item]
        result["referenced_paths"] = names[:metrics_count] if metrics_count else names
        result["referenced_path_source"] = "filename-strings-section"
    else:
        strings = extract_utf16le_strings(blob[: min(len(blob), MAX_PREFETCH_SCAN_BYTES)])
        result["referenced_paths"] = referenced_prefetch_paths(strings)
        result["referenced_path_source"] = "utf16-string-scan-fallback"

    result.update(decode_volume_information(blob, version))
    return result


def prefetch_trace_chain_status(blob: bytes, version: int, offset: int, count: int) -> str:
    """Bounds check of the trace-chain array (entries are counted, not interpreted)."""
    if not count:
        return "not-declared"
    entry_size = PREFETCH_TRACE_CHAIN_ENTRY_SIZE.get(version, 0)
    if not entry_size or not offset or offset + count * entry_size > len(blob):
        return "declared-out-of-bounds"
    return "counted"


def decode_prefetch_volume(
    blob: bytes,
    section_offset: int,
    index: int,
    entry_size: int,
    section_end: int,
    claimed: list[tuple[int, int]] | None = None,
) -> dict[str, object]:
    """One volume entry. At most :data:`MAX_PREFETCH_DIRECTORY_STRINGS` directory strings are
    decoded (``directory_strings_truncated``); a directory table overlapping one already decoded
    for another volume of the same file is not decoded again (``directory_table_status``)."""
    base = section_offset + index * entry_size
    device_offset = read_u32(blob, base)
    device_chars = read_u32(blob, base + 4)
    created = read_u64(blob, base + 8)
    serial = read_u32(blob, base + 16)
    file_reference_offset = read_u32(blob, base + 20)
    file_reference_size = read_u32(blob, base + 24)
    directory_offset = read_u32(blob, base + 28)
    directory_count = read_u32(blob, base + 32)
    device_start = section_offset + device_offset
    device_path = ""
    if device_chars and device_start + device_chars * 2 <= section_end:
        device_path = blob[device_start : device_start + device_chars * 2].decode("utf-16le", errors="replace")
    directories: list[str] = []
    partial: dict[str, object] = {}
    cursor = section_offset + directory_offset
    table_start = cursor
    table_status = "decoded" if directory_offset and directory_count else "not-declared"
    if claimed is not None and directory_offset and any(start <= cursor < end for start, end in claimed):
        table_status = "overlapping-table-rejected"
    elif directory_offset:
        table_unread_offset = None
        for _ in range(min(directory_count, MAX_PREFETCH_DIRECTORY_STRINGS)):
            length = read_u16(blob, cursor) if cursor + 2 <= section_end else 0
            if cursor + 2 + length * 2 > section_end:
                table_unread_offset = cursor
                break
            cursor += 2
            directories.append(blob[cursor : cursor + length * 2].decode("utf-16le", errors="replace"))
            cursor += (length + 1) * 2
        if claimed is not None and cursor > table_start:
            claimed.append((table_start, cursor))
        if table_unread_offset is not None:
            table_status = "partial"
            partial["directory_table_unread_offset"] = table_unread_offset
    file_reference_count: int | None = 0
    if file_reference_offset and file_reference_size >= 8:
        if section_offset + file_reference_offset + file_reference_size <= section_end:
            file_reference_count = read_u32(blob, section_offset + file_reference_offset + 4)
        else:
            file_reference_count = None
            partial["file_reference_status"] = "declared-out-of-bounds"
    return {
        "volume_index": index,
        "volume_device_path": device_path,
        "volume_serial_number": f"{serial:08X}",
        "volume_created_at": filetime_to_iso(created),
        "volume_created_filetime": created,
        "directory_string_count": directory_count,
        "directory_strings_decoded": len(directories),
        "directory_strings": directories,
        "directory_strings_truncated": directory_count > MAX_PREFETCH_DIRECTORY_STRINGS and table_status == "decoded",
        "directory_table_status": table_status,
        "file_reference_count": file_reference_count,
        **partial,
        "source": "volume_information_section",
        "source_offset": base,
    }


def prefetch_volume_candidates_from_table(
    volumes: Sequence[Mapping[str, object]], referenced_paths: Sequence[str]
) -> list[dict[str, object]]:
    candidates = []
    for volume in volumes:
        device_path = str(volume.get("volume_device_path") or "")
        # WHY: the separator keeps evidence paths of ``HarddiskVolume10`` out of the files of ``HarddiskVolume1``.
        prefix = device_path.upper().rstrip("\\") + "\\"
        samples = [path for path in referenced_paths if len(prefix) > 1 and (path.upper() + "\\").startswith(prefix)]
        candidates.append(
            {
                "volume_device_path": device_path,
                "volume_serial_number": volume.get("volume_serial_number", ""),
                "volume_created_at": volume.get("volume_created_at", ""),
                "source": "volume_information_section",
                "confidence": "decoded",
                "referenced_path_count": len(samples),
                "sample_referenced_paths": samples[:5],
            }
        )
    return candidates


def prefetch_compression_probe(blob: bytes) -> dict[str, object]:
    magic = blob[:4]
    detected = magic[:3] == b"MAM"
    declared_uncompressed_size = int.from_bytes(blob[4:8], "little") if detected and len(blob) >= 8 else 0
    return {
        "detected": detected,
        "format": "windows-prefetch-mam" if detected else "plain-or-unknown",
        "magic_hex": magic.hex(),
        "declared_uncompressed_size": declared_uncompressed_size,
        "decompression_status": "native-pure-python-attempt" if detected else "not-needed",
        "reportability": "native-pure-python-decompression" if detected else "normal-scca-path",
    }


def prefetch_version_metadata(prefetch_version: int) -> dict[str, object]:
    layout = PREFETCH_VERSION_LAYOUTS.get(prefetch_version)
    if not layout:
        return {
            "supported_common_layout": False,
            "version": prefetch_version,
            "layout_name": "unsupported-or-unidentified",
            "windows_family": "",
            "run_count_offset": None,
            "run_count_offset_hex": "",
            "last_run_time_offset": None,
            "last_run_time_offset_hex": "",
            "last_run_time_slots": 0,
            "signature": "SCCA",
            "section_field_offsets": {},
        }
    run_count_offset = int(layout["run_count_offset"])
    last_run_time_offset = int(layout["last_run_time_offset"])
    return {
        "supported_common_layout": True,
        "version": prefetch_version,
        "layout_name": layout["layout_name"],
        "windows_family": layout["windows_family"],
        "run_count_offset": run_count_offset,
        "run_count_offset_hex": hex(run_count_offset),
        "last_run_time_offset": last_run_time_offset,
        "last_run_time_offset_hex": hex(last_run_time_offset),
        "last_run_time_slots": layout["last_run_time_slots"],
        "signature": "SCCA",
        "section_field_offsets": dict(PREFETCH_SECTION_FIELD_OFFSETS),
    }


def prefetch_section_bounds_profile(
    blob: bytes,
    version_metadata: Mapping[str, object],
    compression_probe: Mapping[str, object],
    decompressed: bool = False,
) -> dict[str, object]:
    version = int(version_metadata.get("version") or 0)
    supported = bool(version_metadata.get("supported_common_layout"))
    declared_file_size = read_u32(blob, 0x0C) if len(blob) >= 0x10 else 0
    profile: dict[str, object] = {
        "profile_version": "prefetch-section-bounds-profile-v1",
        "parser_version": PARSER_VERSION,
        "prefetch_version": version,
        "layout_name": str(version_metadata.get("layout_name") or ""),
        "actual_file_size": len(blob),
        "declared_file_size": declared_file_size,
        "compressed_prefetch_detected": bool(compression_probe.get("detected")),
        "decompressed_for_analysis": decompressed,
        "bounds_status": "unsupported-layout",
        "section_count_declared": 0,
        "declared_sections_within_file": False,
        "sections": [],
        "decode_boundary": (
            "file metrics, filename strings and volume records are decoded natively (not corpus-validated); trace chains are counted only"
        ),
    }
    if compression_probe.get("detected") and not decompressed:
        profile["bounds_status"] = "compressed-not-decompressed"
        profile["section_profile_hash"] = stable_json_sha256(profile)
        return profile
    if not supported:
        profile["section_profile_hash"] = stable_json_sha256(profile)
        return profile

    sections: list[dict[str, object]] = []
    for section_name, offset_fields in PREFETCH_SECTION_FIELD_OFFSETS.items():
        offset_value = read_u32(blob, int(offset_fields["offset"]))
        count_value = read_u32(blob, int(offset_fields["count"])) if "count" in offset_fields else 0
        size_value = read_u32(blob, int(offset_fields["size"])) if "size" in offset_fields else 0
        entry_size = int(PREFETCH_SECTION_ENTRY_SIZE_HINTS.get(section_name, {}).get(version, 0))
        derived_size = size_value or (count_value * entry_size if count_value and entry_size else 0)
        end_offset = offset_value + derived_size if offset_value and derived_size else 0
        declared = bool(offset_value or count_value or size_value)
        within_file = bool(declared and offset_value > 0 and end_offset > offset_value and end_offset <= len(blob))
        if within_file:
            bounds_status = "bounded-locator"
        elif declared:
            bounds_status = "declared-out-of-bounds-or-size-missing"
        else:
            bounds_status = "not-declared"
        sections.append(
            {
                "section": section_name,
                "offset": offset_value,
                "offset_hex": hex(offset_value) if offset_value else "",
                "count": count_value,
                "declared_size": size_value,
                "entry_size_assumption": entry_size,
                "derived_size": derived_size,
                "end_offset": end_offset,
                "within_file": within_file,
                "bounds_status": bounds_status,
                "decode_status": "counted-only" if section_name == "trace_chains" else "decoded-natively",
            }
        )
    declared_sections = [section for section in sections if section["bounds_status"] != "not-declared"]
    profile["sections"] = sections
    profile["section_count_declared"] = len(declared_sections)
    profile["declared_sections_within_file"] = bool(declared_sections) and all(
        bool(section["within_file"]) for section in declared_sections
    )
    profile["bounds_status"] = (
        "declared-sections-bounded"
        if profile["declared_sections_within_file"]
        else "section-locators-recorded"
    )
    profile["section_profile_hash"] = stable_json_sha256(profile)
    return profile


def referenced_prefetch_paths(strings: list[str]) -> list[str]:
    paths = []
    for item in strings:
        text = item.strip()
        lowered = text.lower()
        if "\\" not in text:
            continue
        if lowered.endswith(".exe") and ":" not in text and not text.startswith("\\"):
            continue
        paths.append(text)
    return paths


def prefetch_volume_candidates(referenced_paths: list[str]) -> list[dict[str, object]]:
    candidates: dict[str, dict[str, object]] = {}
    for path in referenced_paths:
        device_path = prefetch_volume_device_path(path)
        if not device_path:
            continue
        item = candidates.setdefault(
            device_path.upper(),
            {
                "volume_device_path": device_path,
                "source": "referenced_path_prefix",
                "confidence": "candidate",
                "referenced_path_count": 0,
                "sample_referenced_paths": [],
            },
        )
        item["referenced_path_count"] = int(item["referenced_path_count"]) + 1
        samples = item["sample_referenced_paths"]
        if isinstance(samples, list) and len(samples) < 5:
            samples.append(path)
    return list(candidates.values())


def prefetch_file_reference_candidates(
    referenced_paths: list[str], file_metrics: Sequence[Mapping[str, object]] = ()
) -> list[dict[str, object]]:
    metrics_by_index = list(file_metrics)
    candidates = []
    for index, path in enumerate(referenced_paths):
        windows_path = PureWindowsPath(path)
        candidate: dict[str, object] = {
            "candidate_index": index,
            "referenced_path": path,
            "referenced_file_name": windows_path.name,
            "referenced_extension": windows_path.suffix.lower(),
            "volume_device_path": prefetch_volume_device_path(path),
            "source": "file_metrics_entry" if metrics_by_index else "filename_string",
            "confidence": "decoded" if metrics_by_index else "candidate",
        }
        if index < len(metrics_by_index):
            metric = metrics_by_index[index]
            if "mft_entry" in metric:
                candidate["mft_entry"] = metric["mft_entry"]
                candidate["mft_sequence"] = metric["mft_sequence"]
        candidates.append(candidate)
    return candidates


def prefetch_volume_device_path(path: str) -> str:
    upper_path = path.upper()
    marker = "\\DEVICE\\HARDDISKVOLUME"
    if marker in upper_path:
        start = upper_path.index(marker)
        end = path.find("\\", start + len(marker))
        return path[start:] if end == -1 else path[start:end]
    volume_marker = "\\VOLUME{"
    if volume_marker in upper_path:
        start = upper_path.index(volume_marker)
        end = path.find("\\", start + len(volume_marker))
        return path[start:] if end == -1 else path[start:end]
    return ""
