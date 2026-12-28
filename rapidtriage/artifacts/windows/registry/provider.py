"""Registry collection: .reg exports and full native hive walks."""

from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from itertools import chain
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._coverage import cut_source_rows
from ..._shared import (
    hashed_source_or_refusal,
    stable_json_sha256_lossy,
    unreadable_source_record,
)
from ..._walk import iter_evidence_paths
from ..registry_depth import (
    DepthStats,
    export_depth_records,
    hive_depth_records,
    hive_secret_strings,
    read_export_snapshot,
)
from ..registry_engine import registry_engine_row_fields
from .constants import (
    MAX_COMPONENTS_RECOVERY_CELLS,
    MAX_HIVE_STRING_SCAN_BYTES,
    MAX_HIVE_STRINGS,
    PROVIDER_NAME,
)
from .hive import (
    NativeRegistryHive,
    iter_registry_free_cell_candidates,
    native_parent_key_candidates,
    parse_registry_hive_header,
)
from .hive_rows import (
    IN_LOG,
    NativeHiveRowContext,
    build_native_key_tree_record,
    build_registry_hive_record,
    build_registry_hive_strings_record,
    damaged_hive_text,
    hive_state,
    incomplete_hive_text,
    registry_hive_completeness,
    registry_hive_coverage,
)
from .mounts import (
    RegistryCollectionContext,
    candidate_registry_hive_paths,
    registry_hive_mount,
)
from .ntuser_hive import ntuser_hive_records
from .recovery import _RegistryRecoveryIndex, deleted_secret_value_strings
from .recovery_records import (
    build_registry_deleted_cell_record,
    build_registry_key_recovery_records,
    build_registry_value_recovery_records,
)
from .reg_export import collect_reg_export
from .software_hive import software_hive_records
from .summary import build_registry_summary, registry_summary_input
from .system_hive import system_hive_records
from .timezone import export_timezone_records
from .transaction_logs import (
    registry_transaction_disclosure,
    registry_transaction_log_evidence,
    registry_transaction_replay_validation_profile,
)


class WindowsRegistryProvider:
    collector_kind = "windows-registry"
    name = PROVIDER_NAME
    description = "Windows Registry hives (native full walk) and .reg exports"
    target_platform = "windows"

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        summary_records: list[ArtifactRecord] = []
        key_tree_counts: Counter[str] = Counter()
        export_depth: list[dict[str, object]] = []
        one_shot: list[ArtifactRecord] = []
        for path in sorted(iter_evidence_paths(root, "*.reg"), key=lambda item: str(item).lower()):
            if not path.is_file():
                continue
            snapshot = read_export_snapshot(path, self.name)
            if isinstance(snapshot, ArtifactRecord):
                yield snapshot
                continue
            lines, source_hashes = snapshot
            for record in collect_reg_export(path, lines=lines, source_hashes=source_hashes):
                # WHY: Earlier citations depend on the order of the existing Run artifacts.
                if str(record.details.get("persistence_kind", "")).casefold() == "runonce":
                    one_shot.append(record)
                    continue
                summary_records.append(record)
                yield record
            depth_stats = DepthStats()
            for record in chain(
                export_depth_records(path, source_hashes, depth_stats, lines=lines),
                export_timezone_records(path, source_hashes, lines=lines),
            ):
                summary_records.append(record)
                yield record
            # WHY: a .reg export has no hive row to carry native_walk.registry_depth, so its row caps, key budget,
            # oversized values and decoder errors are disclosed on the summary artifact instead of being dropped.
            export_depth.append({"source_path": str(path.resolve()), **depth_stats.summary()})
        summary_records.extend(one_shot)
        yield from one_shot
        context = RegistryCollectionContext(root)
        for path in candidate_registry_hive_paths(root):
            for record in collect_registry_hive(path, context=context):
                if record.artifact_type == "registry-key-tree-node":
                    key_tree_counts[str(record.details.get("hive_mount") or record.path)] += 1
                else:
                    summary_records.append(registry_summary_input(record))
                yield record
        summary = build_registry_summary(
            root, summary_records, key_tree_counts=key_tree_counts, export_depth=export_depth
        )
        if summary is not None:
            yield summary


def collect_registry_hive(
    path: Path,
    *,
    context: RegistryCollectionContext | None = None,
    include_key_tree: bool = True,
) -> Iterable[ArtifactRecord]:
    """Full native walk of one hive: key tree rows, typed plugin rows, free-cell candidates, inventory."""
    try:
        stat_result = path.stat()
    except OSError as exc:
        yield unreadable_source_record(PROVIDER_NAME, path, exc)
        return
    hive = NativeRegistryHive.open(path)
    if hive is None:
        source = hashed_source_or_refusal(PROVIDER_NAME, path, algorithms=("sha256",), retain=4096)
        if isinstance(source, ArtifactRecord):
            yield source
            return
        metadata = parse_registry_hive_header(source.read())
        metadata["transaction_log_evidence"] = registry_transaction_log_evidence(path, hive_metadata=metadata)
        yield build_registry_hive_record(path, stat_result.st_size, metadata, source.hashes)
        if stat_result.st_size:
            yield from cut_source_rows(PROVIDER_NAME, path, damaged_hive_text(path))
        return
    try:
        source_hashes = {"sha256": hashlib.sha256(hive._data).hexdigest()}
        metadata: dict[str, object] = dict(hive.header)
        transaction_log_evidence = registry_transaction_log_evidence(path, hive_metadata=metadata)
        replay_validation_profile = registry_transaction_replay_validation_profile(metadata, transaction_log_evidence)
        transaction_log_evidence["replay_validation_profile"] = replay_validation_profile
        transaction_log_evidence["replay_validation_profile_hash"] = stable_json_sha256_lossy(replay_validation_profile)
        metadata["transaction_log_evidence"] = transaction_log_evidence
        disclosure = registry_transaction_disclosure(transaction_log_evidence)
        mount = registry_hive_mount(path, hive, context)
        row_context = NativeHiveRowContext(path, hive, mount, source_hashes, disclosure)
        key_count = 0
        value_count = 0
        if include_key_tree:
            for components, key in hive.iter_keys():
                values = hive.values(key)
                key_count += 1
                value_count += len(values)
                yield build_native_key_tree_record(
                    row_context,
                    components,
                    key,
                    [str(value.name) or "(default)" for value in values],
                )
        walk_errors = dict(hive.errors)
        semantic_counts: Counter[str] = Counter()
        for record in registry_native_semantic_records(row_context):
            semantic_counts[record.artifact_type] += 1
            yield record
        depth_stats = DepthStats()
        for record in hive_depth_records(row_context, depth_stats):
            semantic_counts[record.artifact_type] += 1
            yield record
        free_candidates, allocator_stats = iter_registry_free_cell_candidates(hive)
        completeness = registry_hive_completeness(
            hive,
            file_size=stat_result.st_size,
            allocator_stats=allocator_stats,
            walk_errors=walk_errors,
            key_tree_walked=include_key_tree,
        )
        coverage_status, parser_confidence, key_tree_status = registry_hive_coverage(completeness, include_key_tree)
        keys_examined = key_tree_status in {"walked", "partial"}
        recovery_candidates = [*free_candidates, *native_parent_key_candidates(hive, free_candidates)]
        strings_record = _hive_strings_record(path, hive, stat_result.st_size, recovery_candidates, metadata, source_hashes)
        if strings_record is not None:
            yield strings_record
        shown_candidates = shown_free_cells(path, free_candidates)
        for candidate in shown_candidates:
            yield build_registry_deleted_cell_record(
                path, candidate, metadata, source_hashes, source_path=row_context.source_path
            )
        recovery_index = _RegistryRecoveryIndex(recovery_candidates)
        yield from build_registry_key_recovery_records(
            path, shown_candidates, metadata, source_hashes, mount=row_context.mount, index=recovery_index
        )
        yield from build_registry_value_recovery_records(
            path, hive._data, shown_candidates, metadata, source_hashes, mount=row_context.mount, index=recovery_index
        )
        metadata["native_walk"] = {
            "reader": "native-regf-tree-walk",
            "key_tree_status": key_tree_status,
            "key_count": key_count if keys_examined else None,
            "value_count": value_count if keys_examined else None,
            "walk_errors": walk_errors,
            "post_walk_lookup_errors": {
                key: count - walk_errors.get(key, 0) for key, count in hive.errors.items() if count - walk_errors.get(key, 0)
            },
            "allocator_stats": allocator_stats,
            "allocated_unreachable_nk_count": max(0, int(allocator_stats.get("allocated_nk", 0)) - key_count)
            if keys_examined
            else None,
            "free_cell_candidate_count": len(free_candidates),
            "free_cell_shown_count": len(shown_candidates),
            "semantic_row_counts": dict(sorted(semantic_counts.items())),
            "registry_depth": depth_stats.summary(),
            "hive_completeness": completeness,
            "read_cap_bytes": None,
            "cell_cap": None,
        }
        record = build_registry_hive_record(path, stat_result.st_size, metadata, source_hashes)
        record.details.update(
            {
                "coverage_status": coverage_status,
                "parser_confidence": parser_confidence,
                "hive_mount": row_context.mount,
                "user_sid": row_context.user_sid,
                "user_sid_source": mount.get("user_sid_source", ""),
                "root_key_name": mount.get("root_key_name", ""),
                # None = the key tree was not examined (walk not run or root cell unresolved), not "0 keys".
                "key_count": key_count if keys_examined else None,
                "value_count": value_count if keys_examined else None,
                "key_tree_status": key_tree_status,
                "hive_completeness_status": completeness["status"],
                "hive_completeness": completeness,
                "native_walk": metadata["native_walk"],
                "transaction_log_disclosure": disclosure["message_ko"],
                "transaction_log_disclosure_status": disclosure["status"],
                **registry_engine_row_fields(hive.engine_status),
            }
        )
        if len(shown_candidates) < len(free_candidates):
            record.details["deleted_cell_rows_truncated"] = True
            record.details["deleted_cell_row_disclosure"] = (
                f"삭제된 셀 {len(free_candidates):,}개를 찾았고 그중 {len(shown_candidates):,}개만 행으로 표시합니다"
                f"(COMPONENTS 하이브는 Windows 구성 요소 서비스 기록이라 최대 {MAX_COMPONENTS_RECOVERY_CELLS:,}개). "
                "나머지는 개수만 기록합니다."
            )
        if completeness["status"] != "complete":
            record.details["risk_flags"] = sorted({*record.details["risk_flags"], f"registry-hive-{completeness['status']}"})
        if key_tree_status in ("root-unresolved", "partial"):
            record.details.update(
                parser_error=True,
                error_type=coverage_status,
                error="레지스트리 하이브가 손상되어 "
                + ("키를 읽지 못했습니다." if key_tree_status == "root-unresolved" else "키를 일부만 읽었습니다."),
            )
        record.details["native_header"] = {
            key: value for key, value in metadata.items() if key not in {"native_walk"}
        }
        state = hive_state(hive, completeness, transaction_log_evidence)
        if state == IN_LOG:
            record.details["transaction_log_disclosure"] = incomplete_hive_text(path, completeness, state)
            record.details["transaction_log_disclosure_status"] = state
        elif state:
            record.details["hive_incomplete"] = True
        yield record
        if state and state != IN_LOG:
            yield from cut_source_rows(PROVIDER_NAME, path, incomplete_hive_text(path, completeness, state))
    finally:
        hive.close()


def shown_free_cells(path: Path, candidates: list[dict[str, object]]) -> list[dict[str, object]]:
    """The deleted cells that get rows: all of them, but at most ``MAX_COMPONENTS_RECOVERY_CELLS`` of a COMPONENTS hive.

    Cells that still have their own free cell come first, then those inside a joined one; the order stays the file order.
    """
    if path.name.upper() != "COMPONENTS" or len(candidates) <= MAX_COMPONENTS_RECOVERY_CELLS:
        return candidates
    ranked = sorted(candidates, key=lambda item: item["cell_scan_method"] == "merged-free-cell")
    return sorted(ranked[:MAX_COMPONENTS_RECOVERY_CELLS], key=lambda item: int(item["cell_offset"]))


def _hive_strings_record(
    path: Path,
    hive: NativeRegistryHive,
    file_size: int,
    recovery_candidates: Sequence[Mapping[str, object]],
    metadata: Mapping[str, object],
    source_hashes: Mapping[str, str],
) -> ArtifactRecord | None:
    strings = hive.utf16le_strings(min(file_size, MAX_HIVE_STRING_SCAN_BYTES))
    # WHY: the extractor stops at MAX_HIVE_STRINGS before the secret filter runs (registry/values.py), so the cap
    # evidence must be measured on the raw list; counting after filtering hid the cap whenever a secret was among them.
    string_limit_reached = len(strings) >= MAX_HIVE_STRINGS
    # R5 L2: PuTTY/WinSCP password values never reach the string pivot — neither the current
    # values nor the data of deleted/free vk cells named Password/ProxyPassword/… (old passwords).
    secrets = hive_secret_strings(hive) | deleted_secret_value_strings(hive._data, recovery_candidates)
    if secrets:
        strings = [item for item in strings if not any(secret in item for secret in secrets)]
    if not strings:
        return None
    record = build_registry_hive_strings_record(path, strings, metadata, source_hashes)
    record.details["scan_truncated"] = file_size > MAX_HIVE_STRING_SCAN_BYTES
    record.details["string_limit_reached"] = string_limit_reached
    record.details["string_limit"] = MAX_HIVE_STRINGS
    record.details["cap_disclosure"] = (
        f"문자열 스캔은 앞 {MAX_HIVE_STRING_SCAN_BYTES // (1024 * 1024)}MB·최대 {MAX_HIVE_STRINGS}개로 제한된 "
        "보조 피벗입니다(키/값 해석은 전체 트리 순회 결과를 사용)."
    )
    record.details["evidence_strength"] = "string-candidate-not-evidence"
    return record


def registry_native_semantic_records(context: NativeHiveRowContext) -> Iterable[ArtifactRecord]:
    upper = context.path.name.upper()
    if upper == "SYSTEM":
        yield from system_hive_records(context)
    elif upper == "SOFTWARE":
        yield from software_hive_records(context)
    elif upper == "NTUSER.DAT":
        yield from ntuser_hive_records(context)
