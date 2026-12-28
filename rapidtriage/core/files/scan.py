"""The files stage: walk the scan root and build its payload."""

from __future__ import annotations

import datetime as dt
import json
import os
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from functools import partial
from pathlib import Path
from typing import Any, NamedTuple

from .. import collection_index
from ..extraction_failures import (
    CONTENT_LOST_STATUSES,
    CONTENT_REUSED,
    DELETED_SWEEP_DIR,
    NATIVE_ADS_SOURCE_ID,
    PATH_COMPLETE,
    ZERO_BYTE_SOURCE_ID,
    SidecarFile,
    extraction_stage_for_root,
    is_extraction_root,
    iso_to_epoch,
    iter_extraction_sidecar_files,
    iter_fat_entries,
    load_deleted_listing,
    load_extraction_inode_index,
    load_fat_listing,
    load_incomplete_copy_index,
    normalize_relative_key,
    open_existing_listing,
)
from ..extraction_failures.stage_files import RAW_IMAGE_STAGE_STATUS_NAME
from ..hash_cache import (
    HASH_CACHE_GAP_ID,
    build_hash_cache_manifest,
    hash_cache_assessment,
)
from ..input_root import InputRoot, resolve_input_root
from ..json_stream import RowSpool, update_rows
from ..models import FileCandidate
from ..provider_progress import stage_tick
from ..read_ahead import read_ahead
from ..recovery import count_candidate_kinds
from ..rules import RuleSet, annotate_files_payload
from .candidates import (
    TIME_ORIGIN_ACQUISITION_COPY,
    apply_deleted_file,
    apply_existing_file,
    apply_fat_entry,
    apply_incomplete_copy,
    apply_listing_times,
    build_fat_lost_candidate,
    build_file_candidate,
    build_sidecar_file_candidate,
    build_unwritten_deleted_candidate,
    file_inventory_record,
    file_time_origin_for_input_kind,
    load_listing_time_index,
    mark_unlisted_deleted_file,
    sync_deletion_state,
)
from .categories import (
    _KNOWN_CATEGORY_EXTENSIONS,
    ALL_FILE_CATEGORIES,
    MAGIC_PROBE_EXTENSIONS,
    OTHER_CATEGORY,
    FileClassification,
    classify_file_categories,
)
from .deleted_rows import deleted_positions
from .duplicate_groups import (
    DEDUPLICATE_CONTENT_GAP_ID,
    build_duplicate_content_groups,
    duplicate_hash_targets,
)
from .duplicate_report import (
    build_duplicate_content_manifest,
    duplicate_detection_assessment,
)
from .known_good import (
    DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES,
    DENISTING_GAP_ID,
    apply_known_good_hash_profile,
    load_known_good_hash_feeds,
)
from .output_dirs import EXCLUSION_TOOL_OUTPUT_DIR, is_tool_output_dir
from .scan_filters import (
    normalize_categories,
    normalize_extensions,
    normalize_text_filters,
    normalized_name_mismatch,
    normalized_path_mismatch,
    parse_modified_bound,
)
from .signatures import (
    SIGNATURE_MISMATCH_GAP_ID,
    SignatureScan,
    apply_file_signature_profile,
    scan_file_head,
)
from .text_duplicates import (
    build_fuzzy_text_duplicate_groups,
    fuzzy_text_size_and_extension_match,
)

EXCLUSION_CATEGORY_NOT_SELECTED = "category-not-selected"
MAX_UNREAD_PATHS = 200
EXCLUSION_FILE_UNREADABLE = "file-unreadable"
INVENTORY_NOTE = (
    "선택되지 않은 범주(기타 포함)의 파일도 경로·크기·시각·범주·속성만 inventory에 기록합니다 "
    "(해시·내용 스캔은 선택 범주만). 케이스 DB file_record와 이벤트·아티팩트 연결에 쓰입니다."
)


def run_files_scan(
    root: InputRoot | Path,
    *,
    input_kind: str | None = None,
    categories: Sequence[str] | None = None,
    name_contains: Sequence[str] | None = None,
    path_contains: Sequence[str] | None = None,
    extensions: Sequence[str] | None = None,
    modified_after: str | None = None,
    modified_before: str | None = None,
    limit: int = 0,
    rule_set: RuleSet | None = None,
    known_good_hash_feeds: Sequence[str | Path] | None = None,
    known_good_feed_records: Sequence[Mapping[str, object]] | None = None,
    hide_known_good: bool = False,
    known_good_max_hash_bytes: int = DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES,
    inventory_all_files: bool = False,
    keep_deleted_files: bool = False,
    report_root: Path | None = None,
    inventory_spool: RowSpool | None = None,
) -> dict[str, object]:
    """Scan files; ``inventory_all_files`` also records every non-candidate
    file in ``inventory`` (lightweight rows for the case DB file_record);
    ``keep_deleted_files`` lets deleted files through ``path_contains``.
    ``report_root``: the evidence folder ``root`` is a copy of; paths are judged and reported there.
    With an ``inventory_spool`` those rows stay in it instead of a list
    (``payload["inventory"]`` is the spool)."""
    input_root = resolve_input_root(root, kind=input_kind)
    selected_categories = normalize_categories(categories)
    normalized_name_filters = normalize_text_filters(name_contains)
    normalized_path_filters = normalize_text_filters(path_contains)
    normalized_extensions = normalize_extensions(extensions)
    modified_after_dt = parse_modified_bound(modified_after)
    modified_before_dt = parse_modified_bound(modified_before)

    time_origin = file_time_origin_for_input_kind(input_root.kind)
    exclusions: dict[str, object] = {}
    inventory: list[dict[str, object]] | RowSpool | None = None
    if inventory_all_files:
        inventory = [] if inventory_spool is None else inventory_spool
    # WHY: one open per file: with no collection index and no known-good feed (which
    # hashes every candidate through the ordinary cached path), the head bytes the
    # category magic probe reads also settle the signature check for the ambiguous or
    # unknown extensions that reach the probe; a known extension keeps base's
    # signature-only read (review P2-2). A feed argument alone keeps the read-per-file
    # code, so a configured feed never sees a changed pass.
    single_open_scan = (
        collection_index.index_for(input_root.root_path) is None
        and not known_good_hash_feeds
        and not known_good_feed_records
    )
    signature_sink: dict[str, SignatureScan] | None = {} if single_open_scan else None
    candidates, scanned_files = scan_file_candidates(
        input_root.root_path,
        categories=selected_categories,
        name_contains=normalized_name_filters,
        path_contains=normalized_path_filters,
        extensions=normalized_extensions,
        modified_after=modified_after_dt,
        modified_before=modified_before_dt,
        limit=limit,
        time_origin=time_origin,
        exclusions=exclusions,
        inventory=inventory,
        signature_sink=signature_sink,
        keep_deleted_files=keep_deleted_files,
        report_root=report_root,
    )

    known_good_index = load_known_good_hash_feeds(known_good_hash_feeds or [], archived=known_good_feed_records)
    known_good_result = apply_known_good_hash_profile(
        candidates,
        known_good_index=known_good_index,
        hide_known_good=hide_known_good,
        max_hash_bytes=known_good_max_hash_bytes,
    )
    visible_candidates = known_good_result["visible_candidates"]
    candidate_payloads = known_good_result["candidate_payloads"]
    known_good_profile = known_good_result["profile"]
    # WHY: one open per file: with no collection index and no known-good feed already
    # hashing every candidate, the signature pass reads each byte of the files duplicate
    # detection would hash and records those digests, so the second open disappears.
    combined_hashes = (
        collection_index.index_for(input_root.root_path) is None
        and not known_good_profile.get("configured")
    )
    computed_hashes: dict[str, dict[str, str]] = {}
    computed_stats: dict[str, os.stat_result] = {}
    signature_result = apply_file_signature_profile(
        visible_candidates,
        candidate_payloads,
        inventory=inventory,
        hash_targets=duplicate_hash_targets(visible_candidates) if combined_hashes else None,
        hashes_out=computed_hashes if combined_hashes else None,
        hash_stats_out=computed_stats if combined_hashes else None,
        precomputed=signature_sink,
    )
    signature_profile = signature_result["profile"]

    duplicates = _find_duplicates(
        visible_candidates,
        candidate_payloads,
        exclusions,
        report_root=report_root,
        hashes=computed_hashes if combined_hashes else None,
        hash_stats=computed_stats if combined_hashes else None,
    )
    _add_unopened_files(exclusions, signature_result["unopened_paths"])
    change_check_complete = True
    if collection_index.index_for(input_root.root_path) is not None:
        change_check_complete = _mark_changed_rows(candidate_payloads, inventory)
    time_provenance = build_file_time_provenance(visible_candidates, time_origin=time_origin, input_kind=input_root.kind)
    duplicate_content_manifest = build_duplicate_content_manifest(
        duplicates.groups,
        fuzzy_text_groups=duplicates.text_groups,
        fuzzy_profile=duplicates.text_stats,
    )
    hash_cache_manifest = build_hash_cache_manifest(scope=input_root.root_path.resolve())
    hash_cache_profile = hash_cache_assessment(cache_manifest=hash_cache_manifest)
    duplicate_assessment = duplicate_detection_assessment(
        duplicates.groups,
        duplicate_manifest=duplicate_content_manifest,
        fuzzy_text_groups=duplicates.text_groups,
    )
    payload = {
        "command": "files",
        "root": str(input_root.root_path),
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "filters": {
            "categories": list(selected_categories),
            "name_contains": normalized_name_filters,
            "path_contains": normalized_path_filters,
            **({"keep_deleted_files": True} if keep_deleted_files else {}),
            "extensions": normalized_extensions,
            "modified_after": modified_after_dt.isoformat() if modified_after_dt else None,
            "modified_before": modified_before_dt.isoformat() if modified_before_dt else None,
            "limit": limit,
            "known_good_hash_feeds": [str(path) for path in known_good_index["feed_paths"]],
            "hide_known_good": hide_known_good,
            "known_good_max_hash_bytes": known_good_max_hash_bytes,
        },
        "summary": _files_summary(
            visible_candidates,
            candidate_payloads,
            scanned_file_count=scanned_files,
            raw_candidate_count=len(candidates),
            selected_categories=selected_categories,
            time_origin=time_origin,
            exclusions=exclusions,
            inventory=inventory,
            known_good_feed_count=len(known_good_index["feed_paths"]),
            known_good_profile=known_good_profile,
            signature_profile=signature_profile,
            duplicates=duplicates,
        ),
        "time_provenance": time_provenance,
        "file_exclusions": exclusions,
        "known_good_suppression_profile": known_good_profile,
        "known_good_suppressed_candidates": known_good_result["suppressed_candidates"],
        "file_signature_profile": signature_profile,
        "signature_mismatch_candidates": signature_result["mismatch_candidates"],
        "hash_cache_manifest": hash_cache_manifest,
        "hash_cache_assessment": hash_cache_profile,
        "duplicate_content_manifest": duplicate_content_manifest,
        "duplicate_detection_assessment": duplicate_assessment,
        # WHY: the #77 gate must be the assessment's own (with its validation plan hash and ready-slot evidence),
        # the same gate incremental.py swaps in on resume, so a fresh and a resumed scan report one gate.
        "core_accuracy_gates": [
            *hash_cache_profile["core_accuracy_gates"],
            *duplicate_assessment["core_accuracy_gates"],
        ],
        "duplicate_content_groups": duplicates.groups,
        "fuzzy_text_duplicate_groups": duplicates.text_groups,
        "candidates": candidate_payloads,
    }
    if not change_check_complete:
        payload["summary"]["change_check_complete"] = False
    if inventory is not None:
        payload["inventory"] = inventory
    if rule_set is not None:
        annotate_files_payload(payload, rule_set)
    return payload


class _Duplicates(NamedTuple):
    """Hash-identical and near-duplicate text groups with the coverage of each comparison."""

    groups: list[dict[str, object]]
    stats: dict[str, object]
    text_groups: list[dict[str, object]]
    text_stats: dict[str, object]


def _find_duplicates(
    visible_candidates: Sequence[FileCandidate],
    candidate_payloads: Sequence[dict[str, object]],
    exclusions: Mapping[str, object],
    *,
    report_root: Path | None,
    hashes: dict[str, dict[str, str]] | None,
    hash_stats: dict[str, os.stat_result] | None,
) -> _Duplicates:
    """Group the candidates and record their hashes and text eligibility on the payload rows."""
    duplicate_stats: dict[str, object] = {}
    fuzzy_stats: dict[str, object] = {}
    hashes_by_path: dict[str, dict[str, str]] = {}
    duplicate_groups = build_duplicate_content_groups(
        visible_candidates, stats=duplicate_stats, hashes_by_path=hashes_by_path, report_root=report_root,
        precomputed_hashes=hashes,
        precomputed_stats=hash_stats,
    )
    # Hashes computed for duplicate detection are recorded on the candidate
    # (case DB file_record/hash_record use them; nothing is hashed twice).
    for candidate, candidate_payload in zip(visible_candidates, candidate_payloads):
        file_hashes = hashes_by_path.get(candidate.path)
        if file_hashes and not candidate_payload.get("hashes"):
            candidate_payload["hashes"] = dict(file_hashes)
            candidate_payload["hash_scope"] = "file-content"
    # WHY: On resume, a reused row whose bytes were unread or skipped at the cap could still match new text.
    text_status: dict[str, str] = {}
    fuzzy_text_groups = build_fuzzy_text_duplicate_groups(
        visible_candidates, stats=fuzzy_stats, text_status=text_status, report_root=report_root,
    )
    for row in candidate_payloads:
        row["fuzzy_text_eligibility"] = text_status.get(row["path"], "ineligible")
    fuzzy_stats["collection_limit_excluded_file_count"] = exclusions["reasons"].get("limit", 0)
    fuzzy_stats["collection_limit_unexamined_text_file_count"] = exclusions["limit_text_file_count"]
    if exclusions["limit_text_file_count"]:
        fuzzy_stats["truncated"] = True
        fuzzy_stats["truncation_reasons"].append("collection_limit")
    return _Duplicates(duplicate_groups, duplicate_stats, fuzzy_text_groups, fuzzy_stats)


def _files_summary(
    visible_candidates: Sequence[FileCandidate],
    candidate_payloads: Sequence[dict[str, object]],
    *,
    scanned_file_count: int,
    raw_candidate_count: int,
    selected_categories: Sequence[str],
    time_origin: str,
    exclusions: Mapping[str, object],
    inventory: list[dict[str, object]] | RowSpool | None,
    known_good_feed_count: int,
    known_good_profile: Mapping[str, object],
    signature_profile: Mapping[str, object],
    duplicates: _Duplicates,
) -> dict[str, object]:
    category_counts = {category: 0 for category in selected_categories}
    for candidate in visible_candidates:
        for category in candidate.categories:
            category_counts[category] = category_counts.get(category, 0) + 1

    inventory_categories: Counter[str] = Counter()

    def counted_inventory() -> Iterator[dict[str, object]]:
        for record in inventory or ():
            inventory_categories.update(record.get("categories") or [OTHER_CATEGORY])
            yield record

    # WHY: the rows of a large scan are parsed from their spool file again (every byte) on every pass, so both counts share one.
    deleted = deleted_positions({"candidates": candidate_payloads, "inventory": counted_inventory()})
    # Only filesystem times describe the evidence; acquisition-copy host
    # times are summarized separately (source_file_mtime range).
    modified_values = [candidate.fs_modified_at for candidate in visible_candidates if candidate.fs_modified_at]
    copy_mtime_values = [candidate.source_file_mtime for candidate in visible_candidates if candidate.source_file_mtime]
    return {
        "scanned_file_count": scanned_file_count,
        "candidate_count": len(visible_candidates),
        "raw_candidate_count": raw_candidate_count,
        "category_counts": category_counts,
        "newest_modified_at": max(modified_values) if modified_values else None,
        "oldest_modified_at": min(modified_values) if modified_values else None,
        "time_origin": time_origin,
        "source_file_mtime_range": {
            "oldest": min(copy_mtime_values) if copy_mtime_values else None,
            "newest": max(copy_mtime_values) if copy_mtime_values else None,
        },
        "excluded_file_count": int(exclusions.get("total") or 0),
        "exclusion_reason_counts": dict(exclusions.get("reasons") or {}),
        **({"unread_paths": exclusions["unread_paths"]} if exclusions.get("unread_paths") else {}),
        "excluded_category_counts": dict(exclusions.get("category_not_selected") or {}),
        "limit_reached": bool(exclusions.get("limit_reached")),
        "attribute_counts": dict(Counter(name for candidate in visible_candidates for name in candidate.attributes)),
        "deleted_flag_counts": {
            "deleted": sum(1 for candidate in visible_candidates if candidate.is_deleted is True),
            "allocated": sum(1 for candidate in visible_candidates if candidate.is_deleted is False),
            "unknown": sum(1 for candidate in visible_candidates if candidate.is_deleted is None),
        },
        "deleted_file_count": sum(map(len, deleted.values())),
        "duplicate_hash_profile": duplicates.stats,
        "duplicate_groups_truncated": bool(duplicates.stats.get("truncated")),
        "fuzzy_text_duplicate_profile": duplicates.text_stats,
        "fuzzy_text_duplicates_truncated": bool(duplicates.text_stats.get("truncated")),
        "mismatch_candidates_truncated": bool(signature_profile.get("mismatch_candidates_truncated")),
        "duplicate_group_count": len(duplicates.groups),
        "duplicate_file_count": sum(int(group["file_count"]) for group in duplicates.groups),
        "fuzzy_text_duplicate_group_count": len(duplicates.text_groups),
        "fuzzy_text_duplicate_file_count": sum(int(group["file_count"]) for group in duplicates.text_groups),
        "known_good_feed_count": known_good_feed_count,
        "known_good_hash_count": known_good_profile["known_good_hash_count"],
        "known_good_match_count": known_good_profile["match_count"],
        "known_good_suppressed_count": known_good_profile["suppressed_count"],
        "known_good_hash_skipped_large_count": known_good_profile["skipped_large_count"],
        "known_good_nsrl_rds_feed_count": known_good_profile["nsrl_rds_feed_count"],
        "known_good_nsrl_rds_row_count": known_good_profile["nsrl_rds_row_count"],
        "candidate_kind_counts": count_candidate_kinds(candidate_payloads),
        "signature_checked_count": signature_profile["checked_count"],
        "signature_mismatch_count": signature_profile["mismatch_count"],
        "signature_unrecognized_known_extension_count": signature_profile["unrecognized_known_extension_count"],
        "signature_population": signature_profile.get("population"),
        "hashed_candidate_count": sum(1 for item in candidate_payloads if item.get("hashes")),
        "inventory_count": len(inventory) if inventory is not None else None,
        "inventory_category_counts": dict(inventory_categories) if inventory is not None else None,
        "inventory_note": INVENTORY_NOTE if inventory is not None else None,
        "commercial_gap_ids": [
            HASH_CACHE_GAP_ID,
            DEDUPLICATE_CONTENT_GAP_ID,
            DENISTING_GAP_ID,
            SIGNATURE_MISMATCH_GAP_ID,
        ],
    }


def _add_unopened_files(exclusions: dict[str, Any], unopened: Sequence[str]) -> None:
    """Count and name the listed files whose content did not open, beside the folders the walk could not open."""
    if unopened:
        exclusions["reasons"][EXCLUSION_FILE_UNREADABLE] = len(unopened)
        exclusions["unread_paths"] = [*exclusions.get("unread_paths", ()), *unopened][:MAX_UNREAD_PATHS]


def _mark_changed_rows(candidates: list[dict[str, object]], inventory: list[dict[str, object]] | RowSpool | None) -> bool:
    """Withdraw the signature and hashes of every row whose file changed since it was listed.

    ``False`` when a cancelled stage left rows unchecked."""
    checked = 0
    complete = True

    def check(rows: Iterable[dict[str, object]]) -> Iterator[dict[str, object]]:
        nonlocal checked, complete
        for row in rows:
            complete = complete and not stage_tick("변경된 파일 확인 중 · 파일", checked)
            reason = collection_index.collection_error_for(Path(row["path"])) if complete else None
            checked += 1
            if reason:
                row["collection_error"] = reason
                row["file_signature"] = {"status": "read-error", "error": "changed during collection"}
                row.pop("hashes", None)
                row.pop("hash_scope", None)
            yield row

    update_rows(candidates, check)
    if inventory is not None:
        update_rows(inventory, check)
    return complete


def build_file_time_provenance(
    candidates: Sequence[FileCandidate],
    *,
    time_origin: str,
    input_kind: str,
) -> dict[str, object]:
    """Disclosure block: where ``modified_at`` / ``fs_*`` / ``source_file_*`` come from."""
    origin_counts = Counter(candidate.modified_at_origin or "unknown" for candidate in candidates)
    with_fs = sum(1 for candidate in candidates if candidate.fs_modified_at)
    if time_origin == TIME_ORIGIN_ACQUISITION_COPY:
        note = (
            "증거가 추출 사본(폴더 입력)이므로 호스트 파일 시각은 취득·복사 시각입니다. "
            "source_file_mtime/ctime/atime에만 기록하고 타임라인 이벤트로 쓰지 않습니다. "
            "원본 파일시스템 시각은 fs_* 필드(이미지 목록·NTFS 메타 분석이 제공할 때)에만 있습니다."
        )
    else:
        note = "라이브/마운트 파일시스템의 stat 시각을 fs_* 필드로 기록합니다."
    return {
        "input_kind": input_kind,
        "time_origin": time_origin,
        "modified_at_origin_counts": dict(sorted(origin_counts.items())),
        "fs_time_candidate_count": with_fs,
        "timeline_uses": "fs_* only",
        "timezone": "UTC",
        "note": note,
    }


def scan_file_candidates(
    root: Path,
    *,
    categories: Sequence[str],
    name_contains: Sequence[str],
    path_contains: Sequence[str],
    extensions: Sequence[str],
    modified_after: dt.datetime | None,
    modified_before: dt.datetime | None,
    limit: int,
    time_origin: str = TIME_ORIGIN_ACQUISITION_COPY,
    exclusions: dict[str, object] | None = None,
    inventory: list[dict[str, object]] | RowSpool | None = None,
    signature_sink: dict[str, SignatureScan] | None = None,
    keep_deleted_files: bool = False,
    report_root: Path | None = None,
) -> tuple[list[FileCandidate], int]:
    """Walk ``root`` and return profile-matched candidates plus the scanned count.

    ``exclusions`` (optional, filled in place) receives the disclosure of
    every scanned file that did not become a candidate:
    ``{"total": n, "reasons": {reason: n}, "category_not_selected": {category: n}}``.
    ``inventory`` (optional list, filled in place) receives a lightweight
    record (path, size, times, all categories incl. ``other``, attributes,
    deletion state) for every scanned file that is not a candidate.
    ``signature_sink`` (optional dict, filled in place) receives the
    :class:`SignatureScan` :func:`scan_file_head` settled for every candidate and
    inventory row whose extension needs the category probe, so the signature pass
    does not read that head again.
    """
    walk = _CandidateWalk(
        root,
        categories=categories,
        name_contains=name_contains,
        path_contains=path_contains,
        extensions=extensions,
        modified_after=modified_after,
        modified_before=modified_before,
        limit=limit,
        time_origin=time_origin,
        inventory=inventory,
        signature_sink=signature_sink,
        keep_deleted_files=keep_deleted_files,
        report_root=report_root,
    )
    try:
        walk.scan_tree()
    finally:
        walk.existing_listing.close()
    if walk.extraction_stage is not None:
        walk.add_sidecar_files()
    walk.add_lost_fat_files()
    walk.add_unwritten_deleted_files()
    walk.candidates.sort(key=lambda item: (-item.modified_epoch, item.path))
    if exclusions is not None:
        exclusions.clear()
        exclusions.update(walk.exclusions())
    return walk.candidates, walk.scanned_files


class _ListedFile(NamedTuple):
    path: Path
    stat: os.stat_result
    key: str
    """``normalize_relative_key`` of the path below the extraction root."""
    root: Path


class _CandidateWalk:
    """One walk of the scan root: its candidates and the count of every file left out."""

    def __init__(
        self,
        root: Path,
        *,
        categories: Sequence[str],
        name_contains: Sequence[str],
        path_contains: Sequence[str],
        extensions: Sequence[str],
        modified_after: dt.datetime | None,
        modified_before: dt.datetime | None,
        limit: int,
        time_origin: str,
        inventory: list[dict[str, object]] | RowSpool | None,
        signature_sink: dict[str, SignatureScan] | None,
        keep_deleted_files: bool,
        report_root: Path | None,
    ) -> None:
        self.root = root
        self.categories = categories
        self.selected = set(categories)
        self.name_contains = name_contains
        self.path_contains = path_contains
        self.extensions = extensions
        self.modified_after = modified_after
        self.modified_before = modified_before
        self.limit = limit
        self.time_origin = time_origin
        self.inventory = inventory
        self.signature_sink = signature_sink
        self.keep_deleted_files = keep_deleted_files
        self.report_root = report_root
        self.signature_outcomes: dict[str, SignatureScan] = {}
        self.candidates: list[FileCandidate] = []
        self.scanned_files = 0
        self.limit_reached = False
        self.limit_text_file_count = 0
        self.reason_counts: Counter[str] = Counter()
        self.not_selected_counts: Counter[str] = Counter()
        self.unread_paths: list[str] = []
        # E01 extraction roots carry sidecars (inode map, long-path/zero-byte/ADS
        # recoveries) written by the extraction gap stage; plain folders do not.
        # WHY: a run profile can list one folder of the extracted evidence tree; the logs name files from its root.
        inside = is_extraction_root(root.parent)
        tree = self.tree_root = root.parent if inside else root
        self.prefix = f"{root.name}/" if inside else ""
        self.key_prefix = f"{normalize_relative_key(root.name)}/" if inside else ""
        self.extraction_stage = extraction_stage_for_root(tree)
        extracted = self.extraction_stage is not None
        self.inode_index = load_extraction_inode_index(tree) if extracted else {}
        self.listing_times = load_listing_time_index(tree) if extracted else {}
        self.incomplete_copies = load_incomplete_copy_index(tree) if extracted else {}
        self.fat_rows = load_fat_listing(tree)
        self.deleted_listing = load_deleted_listing(tree)
        self.existing_listing = open_existing_listing(tree)
        # WHY: a folder of the evidence can have the name of the tool's own deleted-file folder.
        self.has_sweep_folder = extracted or bool(self.fat_rows or self.deleted_listing.source or self.existing_listing) or (
            is_extraction_root(tree) and (tree.parent / RAW_IMAGE_STAGE_STATUS_NAME).is_file()
        )
        self.on_disk_keys: set[str] | None = (
            set() if extracted or self.fat_rows or self.deleted_listing.source else None
        )

    def scan_tree(self) -> None:
        """Visit every file below the root, skipping the tool's own output folders."""
        # WHY: past the limit a file is only counted; evidence bytes read ahead of it would be read for nothing.
        classified = (
            read_ahead(self._tree_files(), self._classify)
            if self.signature_sink is not None and not self.limit
            else ((file, None) for file in self._tree_files())
        )
        for file, classification in classified:
            self._visit_file(file, classification)

    def _tree_files(self) -> Iterator[_ListedFile]:
        root_text = str(self.root)
        pending = [self.root]
        while pending:
            current = pending.pop()
            try:
                with collection_index.scandir(current) as entries:
                    for entry in entries:
                        if stage_tick("파일 목록 만드는 중 · 파일", self.scanned_files):
                            return
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                if is_tool_output_dir(Path(entry.path)):
                                    self.reason_counts[EXCLUSION_TOOL_OUTPUT_DIR] += 1
                                    continue
                                pending.append(Path(entry.path))
                                continue
                            if not entry.is_file(follow_symlinks=False):
                                continue
                            entry_stat = entry.stat(follow_symlinks=False)
                        except (FileNotFoundError, PermissionError, OSError):
                            self.reason_counts["stat-error"] += 1
                            self._add_unread(entry.path)
                            continue
                        self.scanned_files += 1
                        key = ""
                        if self.on_disk_keys is not None:
                            key = self.key_prefix + normalize_relative_key(entry.path[len(root_text) :])
                            self.on_disk_keys.add(key)
                        yield _ListedFile(Path(entry.path), entry_stat, key, self.root)
            except OSError:
                # WHY: an evidence folder past the path limit (ENAMETOOLONG) or on a failing medium is one unread folder, not the end of the run.
                self.reason_counts["directory-unreadable"] += 1
                self._add_unread(current)
                continue
        if self.prefix and self.on_disk_keys is not None:
            yield from self._deleted_files_of_folder(self.on_disk_keys)

    def _deleted_files_of_folder(self, on_disk_keys: set[str]) -> Iterator[_ListedFile]:
        """The deleted files that were in the listed folder; their copies are in a folder beside it."""
        for rows in (self.deleted_listing.rows, self.fat_rows):
            for key, line in rows.items():
                if not key.startswith(f"{DELETED_SWEEP_DIR}/") or key in on_disk_keys:
                    continue
                row = json.loads(line)
                if not self._was_in_scope(row):
                    continue
                if stage_tick("파일 목록 만드는 중 · 파일", self.scanned_files):
                    return
                path = self.tree_root / str(row["output_path"])
                try:
                    status = path.stat()
                except OSError:
                    continue
                self.scanned_files += 1
                on_disk_keys.add(key)
                yield _ListedFile(path, status, key, self.tree_root)

    def _was_in_scope(self, row: Mapping[str, object]) -> bool:
        """Whether a deleted file was below the scan root, or could have been: its folder is not known any more."""
        unknown = row.get("path_state", PATH_COMPLETE) != PATH_COMPLETE or bool(row.get("orphan"))
        return unknown or normalize_relative_key(str(row["source_path"])).startswith(self.key_prefix)

    def add_sidecar_files(self) -> None:
        """Add the files the extraction recovered or listed outside the tree."""
        on_disk_inodes = {self.inode_index[key] for key in self.on_disk_keys or () if key in self.inode_index}
        for sidecar in iter_extraction_sidecar_files(self.tree_root):
            if stage_tick("파일 목록 만드는 중 · 파일", self.scanned_files):
                return
            if not normalize_relative_key(sidecar.relative_path).startswith(self.key_prefix):
                continue
            if sidecar.source_id == ZERO_BYTE_SOURCE_ID:
                # Prefer inode identity; fall back to case-insensitive relative path
                # because listing names are code-page decoded and may be lossy.
                if sidecar.inode is not None and sidecar.inode in on_disk_inodes:
                    continue
                if normalize_relative_key(sidecar.relative_path) in (self.on_disk_keys or ()):
                    continue
            self._add_listed_file(Path(sidecar.relative_path), sidecar.size, partial(self._sidecar_candidate, sidecar))

    def _sidecar_candidate(self, sidecar: SidecarFile, categories: Sequence[str]) -> FileCandidate | None:
        candidate = build_sidecar_file_candidate(self.tree_root, sidecar, categories)
        if candidate is not None:
            candidate.relative_path = candidate.relative_path[len(self.prefix) :]
        if candidate is not None and sidecar.source_id == NATIVE_ADS_SOURCE_ID:
            candidate.is_deleted = False
            sync_deletion_state(candidate)
        elif candidate is not None and candidate.is_deleted is None and sidecar.inode is not None:
            listing = self.listing_times.get(sidecar.inode)
            if listing and isinstance(listing.get("deleted"), bool):
                candidate.is_deleted = bool(listing["deleted"])
                sync_deletion_state(candidate)
        return candidate

    def add_lost_fat_files(self) -> None:
        """Add the deleted FAT/exFAT files whose content could not be recovered."""
        for row in iter_fat_entries(self.tree_root):
            if row["status"] not in CONTENT_LOST_STATUSES or not self._was_in_scope(row):
                continue
            if stage_tick("파일 목록 만드는 중 · 파일", self.scanned_files):
                return
            self._add_listed_file(
                Path(str(row["source_path"])), int(str(row["size"])), partial(build_fat_lost_candidate, self.tree_root, row)
            )

    def add_unwritten_deleted_files(self) -> None:
        """Add the deleted files the log names that are not in the tree."""
        if self.on_disk_keys is None:
            return
        for key, line in self.deleted_listing.rows.items():
            if key in self.on_disk_keys:
                continue
            if stage_tick("파일 목록 만드는 중 · 파일", self.scanned_files):
                return
            row = self._deleted_row(line)
            if not self._was_in_scope(row):
                continue
            self._add_listed_file(
                Path(row["source_path"]),
                int(row["size"] or 0),
                partial(build_unwritten_deleted_candidate, self.tree_root, row, self.deleted_listing.source),
            )

    def _deleted_row(self, line: str) -> dict[str, Any]:
        """The log row of a deleted file, with the times and zone an ``fls`` extraction read from the volume itself."""
        row = json.loads(line)
        # WHY: a record another file uses now has that file's times, not those of the deleted evidence file.
        own = not self.deleted_listing.covers_volume and row["content"] != CONTENT_REUSED
        times = self.listing_times.get(row["record"]) if own else None
        if times:
            row.update(
                created=times["crtime"],
                modified=times["mtime"],
                changed=times["ctime"],
                accessed=times["atime"],
                timezone=times.get("timezone"),
            )
        return row

    def _add_listed_file(self, path: Path, size: int, build: Callable[[Sequence[str]], FileCandidate | None]) -> None:
        """Add a file known from a listing only: a candidate, an inventory row or a counted exclusion."""
        if self.limit_reached:
            self._count_limit_exclusion(path, size, partial(build, self.categories))
            return
        candidate = build(self.categories)
        reason = EXCLUSION_CATEGORY_NOT_SELECTED if candidate is None else self._filter_reason(candidate)
        if reason is not None:
            self.reason_counts[reason] += 1
            if self.inventory is None:
                return
            candidate = build(ALL_FILE_CATEGORIES)
        if candidate is None:
            return
        if reason is not None and self.inventory is not None:
            self.inventory.append(file_inventory_record(candidate, reason=reason))
            if reason == EXCLUSION_CATEGORY_NOT_SELECTED:
                self.not_selected_counts.update(candidate.categories)
            return
        self._add_candidate(candidate)

    def _add_unread(self, path: str | Path) -> None:
        if len(self.unread_paths) < MAX_UNREAD_PATHS:
            self.unread_paths.append(str(path))

    def exclusions(self) -> dict[str, object]:
        """The disclosure of every scanned file that did not become a candidate."""
        reason_counts = self.reason_counts
        return {
            "total": sum(count for reason, count in reason_counts.items() if reason not in {"stat-error", "directory-unreadable", EXCLUSION_TOOL_OUTPUT_DIR}),
            "reasons": dict(sorted(reason_counts.items())),
            "category_not_selected": dict(sorted(self.not_selected_counts.items())),
            "selected_categories": list(self.categories),
            "limit_reached": self.limit_reached,
            "limit_text_file_count": self.limit_text_file_count,
            **({"unread_paths": self.unread_paths} if self.unread_paths else {}),
        }

    def _visit_file(
        self, file: _ListedFile, classified: tuple[FileClassification, SignatureScan | None] | None
    ) -> None:
        if self.limit_reached:
            self._count_limit_exclusion(
                file.path, file.stat.st_size, partial(self._recorded_candidate, file, self.categories, None)
            )
            return
        classification, scan = classified or self._classify(file)
        candidate = self._recorded_candidate(file, self.categories, classification)
        if candidate is None:
            self.reason_counts[EXCLUSION_CATEGORY_NOT_SELECTED] += 1
            for category in classification[0]:
                if category not in self.selected:
                    self.not_selected_counts[category] += 1
            self._add_inventory(file, classification, EXCLUSION_CATEGORY_NOT_SELECTED, scan)
            return
        if self.signature_sink is not None and scan is not None:
            self.signature_sink[candidate.path] = scan
        reason = self._filter_reason(candidate)
        if reason is not None:
            self.reason_counts[reason] += 1
            self._add_inventory(file, classification, reason, scan)
            return
        self._add_candidate(candidate)

    def _recorded_candidate(
        self, file: _ListedFile, categories: Sequence[str], classification: FileClassification | None
    ) -> FileCandidate | None:
        """The candidate of a file with what the extraction recorded about it."""
        candidate = build_file_candidate(
            file.path, file.stat, categories, root=file.root, time_origin=self.time_origin, classification=classification
        )
        if candidate is None:
            return None
        inode = self.inode_index.get(file.key)
        if inode is not None:
            candidate.recovery["mft_ref"] = inode
            listing = self.listing_times.get(inode)
            if listing:
                apply_listing_times(candidate, listing)
        self._apply_entry_log(candidate, file.key)
        incomplete = self.incomplete_copies.get(file.key)
        if incomplete is not None:
            apply_incomplete_copy(candidate, incomplete)
        return candidate

    def _apply_entry_log(self, candidate: FileCandidate, key: str) -> None:
        """What the extraction recorded about this file: whether it was deleted, and its original path and times."""
        fat_line = self.fat_rows.get(key)
        deleted_line = self.deleted_listing.rows.get(key)
        if fat_line is not None:
            apply_fat_entry(candidate, json.loads(fat_line))
        elif deleted_line is not None:
            apply_deleted_file(candidate, self._deleted_row(deleted_line), self.deleted_listing.source, written=True)
        elif key.startswith(f"{DELETED_SWEEP_DIR}/") and self.has_sweep_folder:
            mark_unlisted_deleted_file(candidate)
        elif (existing := self.existing_listing.find(self.prefix + candidate.relative_path)) is not None:
            apply_existing_file(candidate, existing)
        elif self.deleted_listing.covers_volume:
            candidate.is_deleted = False
            sync_deletion_state(candidate)

    def _classify(self, file: _ListedFile) -> tuple[FileClassification, SignatureScan | None]:
        """The file's categories, and its signature outcome when its head was read for them."""
        path = file.path
        if self.signature_sink is not None:
            extension = path.suffix.lower()
            # WHY: the walk reads a head only where the category probe needs one. A known
            # extension keeps base's opens -- the signature pass reads it as before -- so an
            # inventory-off run never opens a file base left closed, and a duplicate hash
            # target is not opened once in the walk and once for its digests (review P2-2).
            if extension in MAGIC_PROBE_EXTENSIONS or extension not in _KNOWN_CATEGORY_EXTENSIONS:
                magic_id, scan = scan_file_head(path, path.name, extension)
                scan = self.signature_outcomes.setdefault(repr(scan), scan)
                return classify_file_categories(
                    path, root=file.root, magic_probe=lambda _path, _extension: magic_id
                ), scan
        return classify_file_categories(path, root=file.root), None

    def _filter_reason(self, candidate: FileCandidate) -> str | None:
        kept = self.keep_deleted_files and candidate.is_deleted is True
        path = candidate.path
        if self.report_root is not None and candidate.relative_path:
            path = str(self.report_root / candidate.relative_path)
        if not kept and normalized_path_mismatch(path, self.path_contains):
            return "path-filter"
        if normalized_name_mismatch(candidate.name, self.name_contains):
            return "name-filter"
        if self.extensions and candidate.extension not in self.extensions:
            return "extension-filter"
        # Date filters use the filesystem time when one is known; an
        # acquisition copy's host time is the copy time.
        if self.modified_after and _compare_modified(candidate, self.modified_after) < 0:
            return "modified-filter"
        if self.modified_before and _compare_modified(candidate, self.modified_before) > 0:
            return "modified-filter"
        return None

    def _add_candidate(self, candidate: FileCandidate) -> None:
        self.candidates.append(candidate)
        if self.limit and len(self.candidates) >= self.limit:
            self.limit_reached = True

    def _add_inventory(
        self, file: _ListedFile, classification: FileClassification, reason: str, scan: SignatureScan | None
    ) -> None:
        if self.inventory is None:
            return
        record = self._recorded_candidate(file, list(classification[0]) or [OTHER_CATEGORY], classification)
        if record is None:
            return
        if self.signature_sink is not None and scan is not None:
            self.signature_sink[record.path] = scan
        self.inventory.append(file_inventory_record(record, reason=reason))

    def _count_limit_exclusion(self, path: Path, size: int, build: Callable[[], FileCandidate | None]) -> None:
        self.reason_counts["limit"] += 1
        if fuzzy_text_size_and_extension_match(path.suffix.lower(), size):
            candidate = build()
            if candidate is not None and self._filter_reason(candidate) is None:
                self.limit_text_file_count += 1


def _compare_modified(candidate: FileCandidate, bound: dt.datetime) -> int:
    # A naive bound or an undetermined file time only supports wall-clock comparison.
    if bound.tzinfo is not None:
        text = candidate.fs_modified_at
        moment = dt.datetime.fromisoformat(text) if text else None
        if moment is not None and moment.tzinfo is not None:
            return (moment > bound) - (moment < bound)
        if not text or not candidate.fs_timezone:
            epoch = iso_to_epoch(text) if text else candidate.modified_epoch
            return (epoch > bound.timestamp()) - (epoch < bound.timestamp())
    wall = _filter_time(candidate)
    local = bound.replace(tzinfo=None)
    return (wall > local) - (wall < local)


def _filter_time(candidate: FileCandidate) -> dt.datetime:
    """The modification time to compare with the date bounds, on the analyst's wall clock."""
    if not candidate.fs_modified_at:
        return _naive_local_datetime(candidate.modified_epoch)
    if candidate.fs_timezone:
        parsed = dt.datetime.fromisoformat(candidate.fs_modified_at)
        # WHY: exFAT records a UTC-offset bit per timestamp, so a wall-clock zone label can sit
        # beside an offset-bearing modified time; compare that one by its instant, never as aware.
        return parsed if parsed.tzinfo is None else _naive_local_datetime(parsed.timestamp())
    return _naive_local_datetime(iso_to_epoch(candidate.fs_modified_at))


def _naive_local_datetime(epoch: float) -> dt.datetime:
    # --modified-after/--modified-before bounds are the analyst's local wall
    # clock (parse_modified_bound); this comparison value is never written out.
    try:
        return dt.datetime.fromtimestamp(epoch)  # noqa: DTZ006
    except (OverflowError, OSError, ValueError):
        return dt.datetime.fromtimestamp(0)  # noqa: DTZ006
