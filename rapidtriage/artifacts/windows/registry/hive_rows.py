"""Hive inventory, string, key-tree and native plugin row builders."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from ....core.models import ArtifactRecord
from ....core.report_grade import as_mapping
from .constants import (
    HIVE_BIN_BASE_OFFSET,
    MAX_HIVE_STRING_SCAN_BYTES,
    MAX_HIVE_STRINGS,
    PARSER_VERSION,
    PROVIDER_NAME,
)
from .hive import NativeRegistryHive, NativeRegistryKey
from .indicators import (
    registry_path_candidates,
    registry_url_candidates,
    suspicious_hive_strings,
)
from .mounts import hive_hint_from_path, registry_hive_path_hint
from .transaction_logs import registry_transaction_replay_profile


def registry_hive_completeness(
    hive: NativeRegistryHive,
    *,
    file_size: int,
    allocator_stats: Mapping[str, int],
    walk_errors: Mapping[str, int],
    key_tree_walked: bool,
) -> dict[str, object]:
    """Reconcile the declared hive-bin range, the bytes actually present, the bins walked, root-cell
    resolution and tree-walk errors into one status: complete / incomplete / unreadable."""
    declared = int(hive.header.get("hbin_data_size") or 0)
    declared_end = HIVE_BIN_BASE_OFFSET + declared if declared else None
    root_relative = int(hive.header.get("root_cell_offset") or 0)
    root_resolved = hive.root is not None
    walked_bytes = int(allocator_stats.get("hbin_walked_bytes", 0))
    losses: list[dict[str, object]] = []
    if declared_end is not None and file_size < declared_end:
        losses.append(
            {
                "kind": "hbin-data-truncated",
                "declared_end": declared_end,
                "actual_end": file_size,
                "missing_bytes": declared_end - file_size,
            }
        )
    skipped_bins = int(allocator_stats.get("hbin-signature-gap", 0)) + int(allocator_stats.get("hbin-size-invalid", 0))
    if skipped_bins:
        losses.append(
            {
                "kind": "hbin-not-walked",
                "walked_bytes": walked_bytes,
                "readable_end": hive.hbin_end,
                "hbin_signature_gaps": int(allocator_stats.get("hbin-signature-gap", 0)),
                "hbin_size_invalid": int(allocator_stats.get("hbin-size-invalid", 0)),
            }
        )
    unread_hbins = int(allocator_stats.get("cell-walk-unread-hbins", 0))
    if unread_hbins:
        losses.append(
            {
                "kind": "cell-walk-break",
                "unread_hbins": unread_hbins,
                "first_unread_offset": int(allocator_stats["cell-walk-first-unread-offset"]),
                "unread_bytes": int(allocator_stats["cell-walk-unread-bytes"]),
            }
        )
    if not root_resolved:
        losses.append(
            {
                "kind": "root-cell-unresolved",
                "root_cell_offset": HIVE_BIN_BASE_OFFSET + root_relative,
                "readable_end": hive.hbin_end,
            }
        )
    if walk_errors:
        losses.append({"kind": "key-tree-walk-errors", "errors": dict(sorted(walk_errors.items()))})
    status = "unreadable" if not root_resolved else "incomplete" if losses else "complete"
    return {
        "status": status,
        "declared_hbin_data_size": declared,
        "declared_end": declared_end,
        "actual_end": file_size,
        "readable_hbin_end": hive.hbin_end,
        "hbin_count_walked": int(allocator_stats.get("hbin_count", 0)),
        "hbin_walked_bytes": walked_bytes,
        "root_cell_offset": HIVE_BIN_BASE_OFFSET + root_relative,
        "root_cell_resolved": root_resolved,
        "key_tree_walked": key_tree_walked and root_resolved,
        "loss_locations": losses,
    }


def registry_hive_coverage(completeness: Mapping[str, object], include_key_tree: bool) -> tuple[str, float, str]:
    """(coverage_status, parser_confidence, key_tree_status) that never claims a walk that did not happen."""
    status = completeness.get("status")
    if status == "unreadable":
        return "native-hive-unreadable", 0.2, "root-unresolved"
    if not include_key_tree:
        return "native-hive-inventory", 0.72 if status == "complete" else 0.5, "not-run"
    if status == "incomplete":
        # WHY: unread bytes of a bin hide deleted cells only; the live keys are read by their references.
        only_cells = all(loss["kind"] == "cell-walk-break" for loss in completeness["loss_locations"])
        return "native-hive-partial-walk", 0.5, "walked" if only_cells else "partial"
    return "native-hive-full-walk", 0.9, "walked"


def build_registry_hive_record(
    path: Path,
    size: int,
    metadata: Mapping[str, object],
    source_hashes: Mapping[str, str],
) -> ArtifactRecord:
    regf_valid = bool(metadata.get("regf_valid"))
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="registry-hive",
        path=str(path.resolve()),
        supported=regf_valid,
        details={
            "parser": "windows-registry-hive-inventory",
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-hive-inventory" if regf_valid else "invalid-or-unsupported-hive",
            "reportability": "triage",
            "source_path": str(path.resolve()),
            "source_format": "registry-hive",
            "source_hashes": dict(source_hashes),
            "size": size,
            "hive_name": path.name,
            "hive_hint": hive_hint_from_path(path),
            "hive_path_hint": registry_hive_path_hint(path),
            "parser_confidence": 0.72 if regf_valid else 0.2,
            "evidence_strength": "registry-hive-header" if regf_valid else "registry-hive-candidate",
            "recommended_parsers": ["RECmd", "Registry Explorer", "RegRipper", "Eric Zimmerman's Registry tools"],
            "native_header": dict(metadata),
            "registry_transaction_log_evidence": dict(metadata.get("transaction_log_evidence") or {}),
            "registry_transaction_replay_profile": registry_transaction_replay_profile(
                as_mapping(metadata.get("transaction_log_evidence")),
                dirty=bool(metadata.get("dirty")),
            ),
            "risk_flags": ["dirty-hive-sequence"] if metadata.get("dirty") else [],
            "risk_score": 30 if metadata.get("dirty") else 0,
            "raw_preview": f"{path.name} regf={regf_valid}",
        },
    )


def build_registry_hive_strings_record(
    path: Path,
    strings: Sequence[str],
    metadata: Mapping[str, object],
    source_hashes: Mapping[str, str],
) -> ArtifactRecord:
    suspicious = suspicious_hive_strings(strings)
    path_candidates = registry_path_candidates(strings)
    url_candidates = registry_url_candidates(strings)
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="registry-hive-strings",
        path=str(path.resolve()),
        supported=bool(metadata.get("regf_valid")),
        details={
            "parser": "windows-registry-hive-string-scan",
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-hive-string-scan",
            "reportability": "triage",
            "source_path": str(path.resolve()),
            "source_format": "registry-hive",
            "source_hashes": dict(source_hashes),
            "hive_name": path.name,
            "hive_hint": hive_hint_from_path(path),
            "parser_confidence": 0.45,
            "evidence_strength": "registry-hive-string-candidate",
            "scan_limit_bytes": MAX_HIVE_STRING_SCAN_BYTES,
            "extracted_string_count": len(strings),
            "extracted_strings": list(strings[:MAX_HIVE_STRINGS]),
            "suspicious_strings": suspicious[:100],
            "path_candidates": path_candidates[:100],
            "url_candidates": url_candidates[:50],
            "risk_flags": sorted({flag for item in suspicious for flag in item.get("risk_flags", [])}),
            "risk_score": min(100, len(suspicious) * 10),
            "raw_preview": " ".join(strings[:20])[:2000],
        },
    )


class NativeHiveRowContext:
    def __init__(
        self,
        path: Path,
        hive: NativeRegistryHive,
        mount: Mapping[str, str],
        source_hashes: Mapping[str, str],
        transaction_disclosure: Mapping[str, str],
    ) -> None:
        self.path = path
        self.source_path = str(path.resolve())
        self.hive = hive
        self.mount = str(mount.get("mount") or path.name)
        self.user_sid = str(mount.get("user_sid") or "")
        self.source_hashes = dict(source_hashes)
        self.transaction_disclosure = dict(transaction_disclosure)
        self.hive_hint = hive_hint_from_path(path)

    def key_path(self, relative: str) -> str:
        relative = relative.strip("\\")
        return f"{self.mount}\\{relative}" if relative else self.mount

    def row(
        self,
        artifact_type: str,
        *,
        label: str,
        relative_key: str,
        key: NativeRegistryKey | None,
        fields: Mapping[str, object],
        timestamp: str = "",
        timestamp_label: str = "",
        raw_preview: str = "",
        risk_flags: Sequence[str] = (),
    ) -> ArtifactRecord:
        key_last_written_at = key.last_written_at if key is not None else ""
        details: dict[str, object] = {
            "parser": "windows-registry-native-hive-plugin",
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-hive-decoded",
            "reportability": "review",
            "label": label,
            "source_path": self.source_path,
            "source_format": "registry-hive",
            "source_hashes": self.source_hashes,
            "hive_name": self.path.name,
            "hive_hint": self.hive_hint,
            "hive_mount": self.mount,
            "user_sid": self.user_sid,
            "key_path": self.key_path(relative_key),
            "key": self.key_path(relative_key),
            "key_last_written_at": key_last_written_at,
            "key_cell_offset": HIVE_BIN_BASE_OFFSET + int(key.offset or 0) if key is not None else 0,
            **dict(fields),
            "timestamp": timestamp,
            "timestamp_label": timestamp_label if timestamp else "",
            "transaction_log_status": self.transaction_disclosure.get("status", ""),
            "risk_flags": sorted(set(risk_flags)),
            "risk_score": min(100, 25 * len(set(risk_flags))),
            "raw_preview": (raw_preview or self.key_path(relative_key))[:2000],
        }
        return ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type=artifact_type,
            path=self.source_path,
            supported=True,
            details=details,
        )


# ---------------------------------------------------------------------------
# Native key tree rows and free-cell (deleted) candidates.
# ---------------------------------------------------------------------------


def build_native_key_tree_record(
    context: NativeHiveRowContext,
    components: tuple[str, ...],
    key: NativeRegistryKey,
    value_names: Sequence[str],
) -> ArtifactRecord:
    relative = "\\".join(components)
    key_path = context.key_path(relative)
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="registry-key-tree-node",
        path=context.source_path,
        supported=True,
        details={
            "parser": "windows-registry-hive-key-tree",
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-hive-key-tree",
            "reportability": "triage",
            "source_path": context.source_path,
            "source_format": "registry-hive",
            "source_hashes": context.source_hashes,
            "hive_name": context.path.name,
            "hive_hint": context.hive_hint,
            "hive_mount": context.mount,
            "user_sid": context.user_sid,
            "key_path": key_path,
            "key_depth": len(components),
            "key_path_confidence": "tree-walk",
            "is_root_key": not components,
            "root_reachable": True,
            "name": str(key.name),
            "name_encoding": key.name_encoding,
            "last_written_at": key.last_written_at,
            "last_written_filetime": key.last_written_filetime,
            "subkey_count": key.subkey_count,
            "value_count": key.value_count,
            "value_names": list(value_names),
            "cell_offset": HIVE_BIN_BASE_OFFSET + int(key.offset or 0),
            "parent_cell_offset": HIVE_BIN_BASE_OFFSET + int(key.parent_offset or 0) if components else 0,
            "allocation_status": "allocated" if key.allocated else "free-cell-referenced",
            "transaction_log_status": context.transaction_disclosure.get("status", ""),
        },
    )
