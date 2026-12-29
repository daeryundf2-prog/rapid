"""Jump List container parsing: destinations, details and per-entry payloads."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path, PureWindowsPath

from ....core.appid import appid_candidates, appid_folder_matches
from ..._shared import file_hashes
from ..common import build_forensic_review
from .cfb import CFB_SIGNATURE, is_empty_compound_file, parse_ole_compound_streams
from .constants import (
    JUMPLIST_CAPABILITIES,
    MAX_JUMPLIST_INLINE_DESTINATIONS,
    MAX_OLE_STREAMS,
)
from .destlist import (
    enrich_destinations_with_destlist_candidates,
    parse_destlist_metadata,
    unique_stream_starts,
)
from .jumplist_review import (
    jumplist_analyst_review_profile,
    jumplist_commercial_blockers,
    jumplist_commercial_uplift_evidence,
    jumplist_core_accuracy_gates,
    jumplist_destlist_depth_manifest,
    jumplist_evidence,
    jumplist_parser_confidence,
    jumplist_validation_checks,
)
from .lnk import lnk_structural_length, parse_lnk_metadata_from_bytes
from .report_grade import recent_report_grade_assessment, recent_validation_matrix
from .values import extract_windows_paths, find_lnk_offsets, sha256_bytes

# WHY: evidence attribution: every key ``appid_resolution_fields`` can set; entry rows copy them from their container.
APPID_RESOLUTION_KEYS = (
    "application_name",
    "application_path",
    "application_path_candidate",
    "application_path_status",
    "application_name_status",
    "application_name_basis",
)


def appid_resolution_fields(
    application_id_hash: str, appid_index: Mapping[str, str] | None
) -> dict[str, object]:
    """AppID 를 증거 속 실행 파일 경로와 맞춘 결과.

    맞으면 앱 이름과 경로, 그리고 **무엇을 근거로 그렇게 말하는지**를 같이 낸다. 못 맞추면
    이름을 비우고 왜 비었는지 적는다. AppID 는 해시라 역산이 안 되므로, 증거에서 그 실행
    파일을 보지 못했으면 말할 수 있는 것이 없다.
    """
    appid = application_id_hash.strip().lower()
    target = (appid_index or {}).get(appid, "")
    if not target:
        return {
            "application_name": "",
            "application_path": "",
            "application_name_status": "appid-not-matched-in-evidence",
            "application_name_basis": "",
        }
    # WHY: evidence claim: the name matches either way, but a hash made with the GUID of another folder does not show
    # that the program ran from the path seen in the evidence.
    folder_confirmed = any(
        candidate == appid and appid_folder_matches(target, hashed) for candidate, hashed in appid_candidates(target)
    )
    return {
        "application_name": target.replace("/", "\\").rsplit("\\", 1)[-1],
        "application_path": target if folder_confirmed else "",
        **(
            {}
            if folder_confirmed
            else {"application_path_candidate": target, "application_path_status": "folder-not-confirmed-by-appid"}
        ),
        "application_name_status": "matched",
        # 이름의 출처를 행이 직접 말한다: 외운 표가 아니라 계산 결과다.
        "application_name_basis": "crc64-appid-of-shortcut-target",
    }


def jump_list_metadata(
    path: Path, artifact_type: str, appid_index: Mapping[str, str] | None = None
) -> dict[str, object]:
    try:
        data = path.read_bytes()
    except OSError:
        return {"jump_list_parse_status": "read-error"}
    is_ole = data.startswith(CFB_SIGNATURE)
    ole_streams = parse_ole_compound_streams(data) if is_ole else []
    destinations = extract_jumplist_destinations(data, ole_streams)
    destlist_metadata = parse_destlist_metadata(ole_streams)
    destlist_entries_all = list(destlist_metadata.pop("destlist_entries_all", None) or [])
    enrich_destinations_with_destlist_candidates(destinations, destlist_entries_all)
    embedded_paths = sorted(
        {
            item
            for item in [
                *extract_windows_paths(data),
                *(embedded_path for destination in destinations for embedded_path in destination.get("embedded_paths", [])),
                *(str(destination.get("target_path") or "") for destination in destinations),
            ]
            if item
        }
    )
    stream_summaries = [
        {
            "index": int(stream["index"]),
            "name": str(stream["name"]),
            "path": str(stream["path"]),
            "size": int(stream["size"]),
            "start_sector": int(stream["start_sector"]),
            "sha256": str(stream.get("sha256") or ""),
            "sha256_scope": str(stream.get("sha256_scope") or ""),
            "hashed_bytes": int(stream.get("hashed_bytes") or 0),
            "parsed_bytes": int(stream.get("parsed_bytes") or 0),
            **({"readable_prefix_sha256": stream["readable_prefix_sha256"]} if "readable_prefix_sha256" in stream else {}),
        }
        for stream in ole_streams[:MAX_OLE_STREAMS]
    ]
    stream_summaries_truncated = len(ole_streams) > MAX_OLE_STREAMS
    validation_checks = jumplist_validation_checks(data, ole_streams, destinations, destlist_metadata)
    validation_matrix = recent_validation_matrix(validation_checks)
    report_grade = recent_report_grade_assessment(
        validation_matrix,
        validation_required=True,
        gap_ids=["#14"],
        blockers=jumplist_commercial_blockers(destlist_metadata),
    )
    evidence = jumplist_evidence(path, artifact_type, data, stream_summaries, destinations, destlist_metadata)
    source_path = str(path.resolve())
    source_hashes = file_hashes(path)
    application_id_hash = path.stem.split(".", 1)[0]
    core_accuracy_gates = jumplist_core_accuracy_gates(
        {
            "source_path": source_path,
            "source_hashes": source_hashes,
            "application_id_hash": application_id_hash,
            "ole_streams": stream_summaries,
            "destinations": destinations,
            "destlist_metadata": destlist_metadata,
            "validation_checks": validation_checks,
        }
    )
    # WHY: format: an automatic list is a compound file; a custom one starts with the 32-bit version 2 and ends with this signature.
    known_start = is_ole if artifact_type == "jumplist-automatic" else data.startswith(b"\x02\x00\x00\x00")
    if is_ole:
        incomplete = not (ole_streams or is_empty_compound_file(data)) or bool(destlist_metadata.get("destlist_unparsed_entry_count")) or any(
            stream.get("sha256_scope") == "readable-prefix-only" for stream in ole_streams
        )
    else:
        incomplete = not data.endswith(b"\xab\xfb\xbf\xba")
    details = {
        **({"jumplist_incomplete": True} if known_start and incomplete else {}),
        "jump_list_parse_status": "damaged-header" if data and not known_start else "parsed-ole-stream-lnk" if ole_streams and destinations else "parsed-embedded-lnk" if destinations else "inventory",
        "coverage_status": "native-destlist-candidate" if destlist_metadata.get("destlist_parse_status") == "parsed-candidate" else "mapped",
        "reportability": "triage",
        "parser_confidence": jumplist_parser_confidence(destinations, destlist_metadata),
        "evidence_strength": "jumplist-destination-candidate" if destinations else "jumplist-container-presence",
        "commercial_grade_ready": False,
        "source_path": source_path,
        "source_hashes": source_hashes,
        "artifact_type": artifact_type,
        "container_hint": "ole-compound-file" if is_ole else "custom-binary",
        "jumplist_kind": "automatic" if artifact_type == "jumplist-automatic" else "custom",
        "application_id_hash": application_id_hash,
        # 증거에서 본 실행 파일 경로를 CRC-64 로 해싱해 맞춘 결과. 못 맞추면 빈 값이고
        # application_name_status 가 그 사실을 적는다 — 이름을 지어내지 않는다.
        **appid_resolution_fields(application_id_hash, appid_index),
        "ole_parse_status": "parsed" if ole_streams else "not-ole" if not is_ole else "no-streams",
        **_unread_jumplist_fields(artifact_type, data, bool(ole_streams or destinations)),
        "ole_stream_count": len(ole_streams),
        "ole_streams": stream_summaries,
        "ole_streams_truncated": stream_summaries_truncated,
        "embedded_paths": embedded_paths,
        "destination_count": len(destinations),
        "destination_stream_count": len({str(destination.get("stream_path") or "") for destination in destinations if destination.get("stream_path")}),
        "destinations": destinations[:MAX_JUMPLIST_INLINE_DESTINATIONS],
        "destinations_truncated": len(destinations) > MAX_JUMPLIST_INLINE_DESTINATIONS,
        "destinations_total": len(destinations),
        "jumplist_evidence": evidence,
        "validation_checks": validation_checks,
        "core_accuracy_gates": core_accuracy_gates,
        "recent_validation_matrix": validation_matrix,
        "recent_report_grade_assessment": report_grade,
        "recent_native_capabilities": JUMPLIST_CAPABILITIES,
        "commercial_uplift_evidence": jumplist_commercial_uplift_evidence(
            {
                "source_path": source_path,
                "source_hashes": source_hashes,
                "artifact_type": artifact_type,
                "application_id_hash": application_id_hash,
                "recent_validation_matrix": validation_matrix,
                "recent_report_grade_assessment": report_grade,
                "destination_count": len(destinations),
                "ole_stream_count": len(ole_streams),
                "destlist_parse_status": destlist_metadata.get("destlist_parse_status", ""),
            }
        ),
        "forensic_review": build_forensic_review(
            gap_id="#14",
            artifact_goal="JumpList DestList and embedded LNK destination evidence",
            primary_evidence=[
                f"app_id_hash={application_id_hash}",
                f"destinations={len(destinations)}",
                f"streams={len(ole_streams)}",
                f"destlist={destlist_metadata.get('destlist_parse_status', '')}",
            ],
            validation_required=True,
            report_grade_assessment=report_grade,
            commercial_grade_ready=False,
            caveats=[
                "DestList fields are candidate-level and OS-version validation is incomplete.",
                "Deleted JumpList entry recovery is not report-grade.",
            ],
        ),
        "validation_guidance": (
            "Jump List rows recover OLE stream provenance, embedded Shell Link destinations, and bounded DestList metadata candidates. "
            "Validate OS-version-specific DestList field semantics, deleted entries, and account context with a dedicated Jump List parser before final testimony."
        ),
        "commercial_grade_blockers": report_grade["blockers"],
        **destlist_metadata,
        "note": "OLE Jump List streams are traversed when recoverable; DestList rows are exposed as metadata candidates and embedded Shell Link/path extraction is provided for triage search.",
    }
    entries = jumplist_entry_payloads(artifact_type, destlist_entries_all, destinations)
    if any(entry.get("destlist_path_conflict") for entry in entries):
        details["destlist_entry_coverage"] = "path-conflict"
    details["jumplist_analyst_review_profile"] = jumplist_analyst_review_profile(details)
    details["jumplist_destlist_depth_manifest"] = jumplist_destlist_depth_manifest(details)
    details["jumplist_destlist_depth_manifest_hash"] = details["jumplist_destlist_depth_manifest"]["manifest_sha256"]
    details["_jumplist_entries"] = entries
    return details


# (source key, row key) pairs for ``jumplist-entry`` rows.
JUMPLIST_ENTRY_DESTLIST_FIELDS = (
    ("entry_number", "destlist_entry_number"),
    ("lnk_stream_name", "lnk_stream_name"),
    ("lnk_stream_present", "lnk_stream_present"),
    ("destlist_version", "destlist_version"),
    ("layout_status", "destlist_layout_status"),
    ("entry_offset", "destlist_entry_offset"),
    ("path", "destlist_path"),
    ("path_status", "destlist_path_status"),
    ("path_raw_hex", "destlist_path_raw_hex"),
    ("hostname", "destlist_hostname"),
    ("hostname_encoding", "destlist_hostname_encoding"),
    ("hostname_raw_hex", "destlist_hostname_raw_hex"),
    ("last_modified_at", "destlist_last_modified_at"),
    ("last_modified_filetime", "destlist_last_modified_filetime"),
    ("last_modified_at_100ns", "destlist_last_modified_at_100ns"),
    ("pin_status", "destlist_pin_status"),
    ("pinned", "destlist_pinned"),
    ("access_count", "destlist_access_count"),
    ("access_count_float_v1", "destlist_access_count_float_v1"),
    ("volume_droid", "destlist_volume_droid"),
    ("file_droid", "destlist_file_droid"),
    ("birth_volume_droid", "destlist_birth_volume_droid"),
    ("birth_file_droid", "destlist_birth_file_droid"),
    ("file_droid_mac_address", "destlist_file_droid_mac_address"),
    ("file_droid_timestamp", "destlist_file_droid_timestamp"),
    ("checksum_hex", "destlist_checksum_hex"),
    ("entry_sha256", "destlist_entry_sha256"),
)
JUMPLIST_ENTRY_LNK_FIELDS = (
    ("target_path", "target_path"),
    ("target_is_directory", "target_is_directory"),
    ("target_created_at", "target_created_at"),
    ("target_accessed_at", "target_accessed_at"),
    ("target_modified_at", "target_modified_at"),
    ("target_created_at_100ns", "target_created_at_100ns"),
    ("target_accessed_at_100ns", "target_accessed_at_100ns"),
    ("target_modified_at_100ns", "target_modified_at_100ns"),
    ("target_created_at_filetime", "target_created_at_filetime"),
    ("target_accessed_at_filetime", "target_accessed_at_filetime"),
    ("target_modified_at_filetime", "target_modified_at_filetime"),
    ("target_file_size", "target_file_size"),
    ("working_dir", "working_dir"),
    ("command_line_arguments", "command_line_arguments"),
    ("volume_serial_number", "volume_serial_number"),
    ("drive_type_name", "drive_type_name"),
    ("volume_label", "volume_label"),
    ("net_name", "net_name"),
    ("tracker_machine_id", "tracker_machine_id"),
    ("has_tracker_data", "has_tracker_data"),
    ("stream_name", "lnk_stream_name"),
    ("stream_sha256", "lnk_stream_sha256"),
    ("lnk_offset", "lnk_offset"),
    ("lnk_size", "lnk_size"),
    ("lnk_sha256", "lnk_sha256"),
)


def _names_another_file(recorded: str, linked: str) -> bool:
    """Whether two absolute paths cannot be spellings of one file.

    WHY: evidence: one file is written ``Z:\\a.txt`` through a mapped drive and ``\\\\server\\share\\a.txt`` in the link, with a
    ``\\\\?\\`` prefix, or with an 8.3 name; none of these sets the shortcut and the DestList entry apart.
    """
    first, second = (
        PureWindowsPath(re.sub(r"\A\\\\\?\\(UNC\\)?", lambda match: "\\\\" if match[1] else "", text, flags=re.IGNORECASE))
        for text in (recorded, linked)
    )
    if not (first.is_absolute() and second.is_absolute()):
        return False
    left, right = first.parts[1:], second.parts[1:]
    if first.drive.startswith("\\\\") == second.drive.startswith("\\\\"):
        if first.drive.lower() != second.drive.lower() or len(left) != len(right):
            return True
    else:
        mapped, shared = (right, left) if first.drive.startswith("\\\\") else (left, right)
        if len(mapped) > len(shared):
            return True
        left, right = mapped, shared[len(shared) - len(mapped) :]
    return any(
        one != other and not _short_name_of(one, other) and not _short_name_of(other, one)
        for one, other in zip((part.lower() for part in left), (part.lower() for part in right))
    )


def _short_name_of(short: str, name: str) -> bool:
    return bool(re.fullmatch(r"[^~.]{1,6}~\d+(?:\.[^.]{0,3})?", short)) and name.startswith(short[0])


def jumplist_entry_payloads(
    artifact_type: str,
    destlist_entries: Sequence[Mapping[str, object]],
    destinations: Sequence[Mapping[str, object]],
) -> list[dict[str, object]]:
    """One payload per DestList entry (joined to its LNK stream by entry
    number = hex stream name), plus LNK streams without a DestList entry and
    custom-destination LNKs. No cap: every entry becomes a ``jumplist-entry`` row."""
    starts = unique_stream_starts(destinations)
    # WHY: Duplicate DestList numbers leave the shortcut timestamp ambiguous.
    owners = Counter(str(entry.get("lnk_stream_name") or "").casefold() for entry in destlist_entries if entry.get("layout_status") is not None)
    joined: set[int] = set()
    payloads: list[dict[str, object]] = []
    for entry in destlist_entries:
        if entry.get("layout_status") is None:
            continue  # legacy heuristic candidates are not emitted as rows
        payload: dict[str, object] = {"destlist_entry_present": True}
        payload.update({target: entry.get(source) for source, target in JUMPLIST_ENTRY_DESTLIST_FIELDS if source in entry})
        stream_name = str(entry.get("lnk_stream_name") or "").casefold()
        if stream_name in starts and owners[stream_name] == 1:
            index = starts[stream_name]
            joined.add(index)
            destination = destinations[index]
            payload.update({target: destination.get(source) for source, target in JUMPLIST_ENTRY_LNK_FIELDS})
            if _names_another_file(str(payload.get("destlist_path") or ""), str(payload.get("target_path") or "")):
                payload["destlist_path_conflict"] = True
        payload["timestamp"] = str(entry.get("last_modified_at") or "")
        # The DestList FILETIME to the tick (row time sort, timeline order).
        payload["timestamp_100ns"] = str(entry.get("last_modified_at_100ns") or "")
        payload["timestamp_filetime"] = entry.get("last_modified_filetime") or 0
        payload["timestamp_source"] = "destlist_entry_last_modified" if payload["timestamp"] else "missing_destlist_time"
        payload["timestamp_kind"] = "last-access"
        payloads.append(payload)
    for index, destination in enumerate(destinations):
        if index in joined:
            continue
        payload = {"destlist_entry_present": False}
        payload.update({target: destination.get(source) for source, target in JUMPLIST_ENTRY_LNK_FIELDS})
        payload["timestamp"] = ""
        payload["timestamp_source"] = "none-lnk-target-times-are-target-file-metadata"
        payload["timestamp_kind"] = ""
        payloads.append(payload)
    return payloads


# WHY: format: a .customDestinations-ms file starts with the version 2 as 32 bits; one without entries is still whole.
_CUSTOM_VERSION = b"\x02\x00\x00\x00"


def _unread_jumplist_fields(artifact_type: str, data: bytes, found: bool) -> dict[str, object]:
    """The parser error of a Jump List file whose container could not be read."""
    if found or (artifact_type == "jumplist-custom" and data.startswith(_CUSTOM_VERSION)):
        return {}
    return {
        "parser_error": True,
        "error_type": "jumplist-not-read",
        "error": "점프 목록 파일을 읽지 못했습니다: 비어 있거나 손상됐습니다.",
    }


def extract_jumplist_destinations(
    data: bytes,
    ole_streams: Sequence[dict[str, object]] | None = None,
) -> list[dict[str, object]]:
    destinations: list[dict[str, object]] = []
    if ole_streams:
        for stream in ole_streams:
            stream_data = stream.get("data")
            if not isinstance(stream_data, bytes):
                continue
            append_lnk_destinations(destinations, stream_data, stream=stream)
    if not ole_streams or not destinations:
        append_lnk_destinations(destinations, data)
    return destinations


def append_lnk_destinations(
    destinations: list[dict[str, object]],
    data: bytes,
    stream: dict[str, object] | None = None,
) -> None:
    seen = {
        (
            str(destination.get("stream_path") or ""),
            int(destination.get("lnk_offset") or 0),
            str(destination.get("target_path") or ""),
        )
        for destination in destinations
    }
    offsets = list(find_lnk_offsets(data))
    for position, offset in enumerate(offsets):
        # Parse only this link's own bytes: a shell-namespace link without a file path must not
        # pick up the next link's path strings from the rest of the container (D19-1). A link
        # whose structure does not terminate is read up to the next link header instead.
        tail = data[offset:]
        length = lnk_structural_length(tail)
        if length is None:
            length = (offsets[position + 1] if position + 1 < len(offsets) else len(data)) - offset
        metadata = parse_lnk_metadata_from_bytes(tail[:length])
        if metadata.get("lnk_parse_status") != "parsed":
            continue
        target_path = str(metadata.get("target_path") or "")
        embedded_paths = [str(value) for value in metadata.get("embedded_paths", []) if value]
        stream_path = str(stream.get("path") or "") if stream else ""
        dedupe_key = (stream_path, offset, target_path)
        if dedupe_key in seen:
            continue
        destination = {
            "index": len(destinations),
            "lnk_offset": offset,
            "lnk_size": length,
            "target_path": target_path,
            "target_is_directory": metadata.get("target_is_directory"),
            "embedded_paths": embedded_paths,
            **({"lnk_incomplete": True, "link_info": metadata["link_info"]} if metadata.get("lnk_incomplete") else {}),
            "target_created_at": metadata.get("target_created_at", ""),
            "target_accessed_at": metadata.get("target_accessed_at", ""),
            "target_modified_at": metadata.get("target_modified_at", ""),
            **{
                f"target_{name}_at_{suffix}": metadata.get(f"target_{name}_at_{suffix}", default)
                for name in ("created", "accessed", "modified")
                for suffix, default in (("100ns", ""), ("filetime", 0))
            },
            "working_dir": metadata.get("working_dir", ""),
            "command_line_arguments": metadata.get("command_line_arguments", ""),
            "link_flag_names": metadata.get("link_flag_names", []),
            "has_tracker_data": bool(metadata.get("tracker_data")),
            "extra_data_block_count": len(metadata.get("extra_data_blocks", [])),
            "target_file_size": metadata.get("target_file_size", 0),
            "volume_serial_number": metadata.get("volume_serial_number", ""),
            "drive_type_name": metadata.get("drive_type_name", ""),
            "volume_label": metadata.get("volume_label", ""),
            "net_name": metadata.get("net_name", ""),
            "tracker_machine_id": metadata.get("tracker_machine_id", ""),
        }
        if stream:
            destination.update(
                {
                    "stream_name": str(stream.get("name") or ""),
                    "stream_path": stream_path,
                    "stream_size": int(stream.get("size") or 0),
                    "stream_index": int(stream.get("index") or 0),
                    "stream_start_sector": int(stream.get("start_sector") or 0),
                    "stream_sha256": str(stream.get("sha256") or ""),
                }
            )
        else:
            # WHY: no stream was read: the digest is of the link itself, ``lnk_size`` bytes at ``lnk_offset`` of the file.
            destination.update(
                {"stream_name": "container-scan", "stream_path": "", "stream_sha256": "", "lnk_sha256": sha256_bytes(tail[:length])}
            )
        destinations.append(destination)
        seen.add(dedupe_key)
