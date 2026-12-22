"""Evidence, identity and parent lookups for deleted or free nk/vk cells."""

from __future__ import annotations

from bisect import bisect_left
from collections.abc import Mapping, Sequence

from ....core.recovery import build_recovery_record
from ..._shared import (
    decode_utf16le_string,
    read_u32,
    sha256_text,
    stable_json_sha256_lossy,
)
from ..registry_depth import SECRET_VALUE_NAMES
from .cells import registry_relative_to_file_offset
from .constants import (
    HIVE_BIN_BASE_OFFSET,
    HIVE_BIN_HEADER_SIZE,
    REGISTRY_HBIN_SIGNATURE,
)
from .report_grade import matrix_ids
from .values import read_i32


def registry_recovery_evidence(
    candidate: Mapping[str, object],
    candidate_kind: str,
    *,
    path_confidence: str = "",
    recovered_path: str = "",
    parent_confidence: str = "",
    parent_path: str = "",
    decoded_data_present: bool = False,
    allocator_neighbor_context: Mapping[str, object] | None = None,
) -> dict[str, object]:
    allocation_status = str(candidate.get("allocation_status") or "")
    cell_size = int(candidate.get("cell_size") or 0)
    evidence_reasons: list[str] = []
    if allocation_status == "free-or-deleted-candidate":
        evidence_reasons.append("allocator:positive-size-free-cell")
    if str(candidate.get("cell_signature") or "") in {"nk", "vk"}:
        evidence_reasons.append(f"signature:{candidate.get('cell_signature')}")
    if recovered_path:
        evidence_reasons.append(f"path:{path_confidence or 'unknown'}")
    if parent_path:
        evidence_reasons.append(f"parent:{parent_confidence or 'unknown'}")
    if decoded_data_present:
        evidence_reasons.append("value-data:preview-decoded")
    allocator_context = {
        "profile_version": "registry-free-cell-allocator-context-v1",
        "allocation_status": allocation_status,
        "positive_size_free_cell": allocation_status == "free-or-deleted-candidate" and cell_size > 0,
        "cell_size": cell_size,
        "hbin_offset": int(candidate.get("hbin_offset") or 0),
        "cell_relative_offset": int(candidate.get("cell_relative_offset") or 0),
        "validation_status": (
            "free-cell-candidate-validation-required"
            if allocation_status == "free-or-deleted-candidate" and cell_size > 0
            else "allocator-state-not-confirmed"
        ),
        "reporting_constraint": (
            "A positive registry cell size marks an unallocated/free cell candidate, not a proven deletion. "
            "Use only with surrounding hbin context and independent offset validation."
        ),
    }
    neighbor_context = dict(allocator_neighbor_context or {})
    if neighbor_context:
        evidence_reasons.append("allocator:neighbor-context-recorded")
    allocator_context_hash = stable_json_sha256_lossy(allocator_context)
    allocator_neighbor_context_hash = (
        stable_json_sha256_lossy(neighbor_context) if neighbor_context else ""
    )
    return {
        "candidate_kind": candidate_kind,
        "recovery": build_recovery_record(
            candidate_kind,
            subtype=candidate_kind,
            confidence=path_confidence or "low",
            validation_status=(
                "partial"
                if allocation_status == "free-or-deleted-candidate" and cell_size > 0
                else "unverified"
            ),
            deletion_state="registry-free-cell-candidate",
            source_offset=candidate.get("cell_offset"),
            limitation=(
                "A positive-size free cell is an unallocated-cell candidate, "
                "not a proven deletion; requires surrounding hbin context and "
                "independent offset validation."
            ),
        ),
        "cell_kind": str(candidate.get("cell_kind") or ""),
        "cell_signature": str(candidate.get("cell_signature") or ""),
        "cell_offset": int(candidate.get("cell_offset") or 0),
        "cell_relative_offset": int(candidate.get("cell_relative_offset") or 0),
        "hbin_offset": int(candidate.get("hbin_offset") or 0),
        "cell_size": cell_size,
        "allocation_status": allocation_status,
        "positive_size_free_cell": allocation_status == "free-or-deleted-candidate" and cell_size > 0,
        "path_confidence": path_confidence,
        "recovered_path": recovered_path,
        "parent_confidence": parent_confidence,
        "parent_path": parent_path,
        "decoded_data_present": decoded_data_present,
        "allocator_context": allocator_context,
        "allocator_context_hash": allocator_context_hash,
        "allocator_neighbor_context": neighbor_context,
        "allocator_neighbor_context_hash": allocator_neighbor_context_hash,
        "validation_required": True,
        "evidence_reasons": sorted(set(evidence_reasons)),
    }


def registry_recovery_identity_profile(
    candidate: Mapping[str, object],
    recovery_evidence: Mapping[str, object],
    *,
    recovered_path: str = "",
    parent_path: str = "",
    parent_confidence: str = "",
    decoded_data_preview: str = "",
) -> dict[str, object]:
    cell_kind = str(candidate.get("cell_kind") or "")
    candidate_class = (
        "deleted-key-cell"
        if cell_kind == "key-node"
        else "deleted-value-cell"
        if cell_kind == "value"
        else "deleted-generic-cell"
    )
    identity = {
        "cell_offset": int(candidate.get("cell_offset") or 0),
        "cell_relative_offset": int(candidate.get("cell_relative_offset") or 0),
        "hbin_offset": int(candidate.get("hbin_offset") or 0),
        "cell_size": int(candidate.get("cell_size") or 0),
        "cell_kind": cell_kind,
        "cell_signature": str(candidate.get("cell_signature") or ""),
        "allocation_status": str(candidate.get("allocation_status") or ""),
        "candidate_class": candidate_class,
        "candidate_kind": str(recovery_evidence.get("candidate_kind") or ""),
        "name": str(candidate.get("name") or ""),
        "name_sha256": sha256_text(str(candidate.get("name") or "")) if candidate.get("name") else "",
        "value_type": str(candidate.get("value_type") or ""),
        "value_data_size": int(candidate.get("value_data_size") or 0),
        "value_data_offset": int(candidate.get("value_data_offset") or 0),
        "decoded_data_preview_sha256": sha256_text(decoded_data_preview) if decoded_data_preview else "",
        "key_path_candidate": recovered_path,
        "parent_key_path_candidate": parent_path,
        "parent_key_confidence": parent_confidence,
        "allocator_context_hash": str(recovery_evidence.get("allocator_context_hash") or ""),
        "allocator_neighbor_context_hash": str(recovery_evidence.get("allocator_neighbor_context_hash") or ""),
    }
    return {
        "profile_version": "registry-recovery-identity-profile-v1",
        "identity": identity,
        "identity_hash": stable_json_sha256_lossy(identity),
        "allocator_context_hash": identity["allocator_context_hash"],
        "allocator_neighbor_context_hash": identity["allocator_neighbor_context_hash"],
        "commercial_diff_required_fields": [
            "cell_offset",
            "candidate_class",
            "cell_signature",
            "cell_size",
            "hbin_offset",
            "allocation_status",
            "name",
        ],
        "reporting_constraint": (
            "Treat this hash as a stable recovery-candidate identity only; it proves row consistency, "
            "not deletion truth, until an oracle/second-parser diff and transaction context are attached."
        ),
    }


class _RegistryRecoveryIndex:
    """Offset lookups shared by the key and value recovery passes over one hive."""

    def __init__(self, candidates: Sequence[Mapping[str, object]]) -> None:
        # Explicit value-list links resolve in input key order, with the last key at a duplicate offset.
        self.key_by_offset = {
            int(cell.get("cell_offset") or 0): cell for cell in candidates if cell.get("cell_kind") == "key-node"
        }
        self.key_offsets: list[int] = []
        self.ordered: list[Mapping[str, object]] = []
        self.first_index: dict[int, int] = {}
        for cell in sorted(candidates, key=lambda cell: int(cell.get("cell_offset") or 0)):
            offset = int(cell.get("cell_offset") or 0)
            if cell.get("cell_kind") == "key-node":
                self.key_offsets.append(offset)
            if offset > 0:
                # Neighbours are relative to the first equal offset in the stable sort.
                self.first_index.setdefault(offset, len(self.ordered))
                self.ordered.append(cell)


def registry_allocator_neighbor_context(
    candidate: Mapping[str, object],
    index: _RegistryRecoveryIndex,
) -> dict[str, object]:
    candidate_offset = int(candidate.get("cell_offset") or 0)
    position = index.first_index.get(candidate_offset, -1)
    ordered = index.ordered
    previous_cell = ordered[position - 1] if position > 0 else None
    next_cell = ordered[position + 1] if position >= 0 and position + 1 < len(ordered) else None
    current_end = candidate_offset + int(candidate.get("cell_size") or 0)
    next_offset = int(next_cell.get("cell_offset") or 0) if next_cell is not None else 0
    gap_to_next = next_offset - current_end if next_offset else 0
    previous_offset = int(previous_cell.get("cell_offset") or 0) if previous_cell is not None else 0
    return {
        "profile_version": "registry-allocator-neighbor-context-v1",
        "candidate_cell_offset": candidate_offset,
        "candidate_hbin_offset": int(candidate.get("hbin_offset") or 0),
        "ordered_cell_index": position,
        "previous_cell": registry_neighbor_cell_summary(previous_cell),
        "next_cell": registry_neighbor_cell_summary(next_cell),
        "same_hbin_previous": bool(
            previous_cell is not None
            and int(previous_cell.get("hbin_offset") or 0) == int(candidate.get("hbin_offset") or 0)
        ),
        "same_hbin_next": bool(
            next_cell is not None
            and int(next_cell.get("hbin_offset") or 0) == int(candidate.get("hbin_offset") or 0)
        ),
        "gap_to_next_cell": gap_to_next,
        "previous_gap_to_candidate": candidate_offset
        - (previous_offset + int(previous_cell.get("cell_size") or 0))
        if previous_cell is not None
        else 0,
        "context_quality": "bounded-neighbor-cells-recorded" if previous_cell or next_cell else "no-neighbor-cells-in-scan-window",
        "validation_guidance": (
            "Use neighbor context to detect overwritten/slack false positives; it is not sufficient alone "
            "to prove deletion without known-answer or second-parser offset validation."
        ),
    }


def registry_neighbor_cell_summary(cell: Mapping[str, object] | None) -> dict[str, object]:
    if cell is None:
        return {}
    return {
        "cell_offset": int(cell.get("cell_offset") or 0),
        "cell_relative_offset": int(cell.get("cell_relative_offset") or 0),
        "hbin_offset": int(cell.get("hbin_offset") or 0),
        "cell_size": int(cell.get("cell_size") or 0),
        "cell_kind": str(cell.get("cell_kind") or ""),
        "cell_signature": str(cell.get("cell_signature") or ""),
        "allocation_status": str(cell.get("allocation_status") or ""),
        "name_sha256": sha256_text(str(cell.get("name") or "")) if cell.get("name") else "",
    }


def registry_recovery_validation_profile(
    candidate: Mapping[str, object],
    recovery_evidence: Mapping[str, object],
    candidate_kind: str,
    *,
    validation_checks: Sequence[Mapping[str, object]],
    transaction_log_evidence: Mapping[str, object] | None = None,
    recovery_identity_profile: Mapping[str, object] | None = None,
) -> dict[str, object]:
    cell_kind = str(candidate.get("cell_kind") or "")
    signature = str(candidate.get("cell_signature") or "")
    failed_checks = matrix_ids(validation_checks, passed=False)
    required_checks = [
        "hive-allocator-positive-size-confirmation",
        "second-registry-parser-offset-confirmation",
        "transaction-log-replay-or-explicit-absence",
        "known-answer-deleted-cell-fixture-match",
    ]
    if cell_kind == "key-node":
        candidate_class = "deleted-key-cell"
        required_checks.extend(
            [
                "parent-chain-and-root-reachability-review",
                "last-write-timestamp-plausibility-review",
            ]
        )
    elif cell_kind == "value":
        candidate_class = "deleted-value-cell"
        required_checks.extend(
            [
                "parent-key-link-confirmation",
                "value-data-allocation-and-type-review",
            ]
        )
    else:
        candidate_class = "deleted-generic-cell"
        required_checks.append("manual-cell-structure-review")
    reportability_decision = registry_recovery_reportability_decision(
        candidate_kind,
        recovery_evidence,
        transaction_log_evidence or {},
        failed_validation_checks=failed_checks,
        required_independent_checks=required_checks,
    )
    return {
        "profile_version": "registry-deleted-cell-validation-v1",
        "candidate_class": candidate_class,
        "candidate_kind": candidate_kind,
        "cell_kind": cell_kind,
        "cell_signature": signature,
        "cell_offset": int(candidate.get("cell_offset") or 0),
        "cell_relative_offset": int(candidate.get("cell_relative_offset") or 0),
        "allocation_status": str(candidate.get("allocation_status") or ""),
        "positive_size_free_cell": bool(recovery_evidence.get("positive_size_free_cell")),
        "signature_confirmed": signature in {"nk", "vk"},
        "path_confidence": str(recovery_evidence.get("path_confidence") or ""),
        "parent_confidence": str(recovery_evidence.get("parent_confidence") or ""),
        "decoded_data_present": bool(recovery_evidence.get("decoded_data_present")),
        "allocator_neighbor_context_present": bool(recovery_evidence.get("allocator_neighbor_context")),
        "allocator_neighbor_context": dict(recovery_evidence["allocator_neighbor_context"]),
        "allocator_context_hash": str(recovery_evidence.get("allocator_context_hash") or ""),
        "allocator_neighbor_context_hash": str(recovery_evidence.get("allocator_neighbor_context_hash") or ""),
        "recovery_identity_profile": dict(recovery_identity_profile or {}),
        "recovery_identity_hash": str((recovery_identity_profile or {}).get("identity_hash") or ""),
        "failed_validation_checks": failed_checks,
        "independent_validation_status": "required",
        "false_positive_controls": [
            "positive-size-free-cell-confirmation",
            "cell-signature-confirmation",
            "allocator-context-review",
            "allocator-neighbor-context-review",
            "parent-or-path-link-review",
            "second-parser-offset-diff",
            "known-answer-deleted-cell-corpus",
        ],
        "false_positive_risk": "high" if failed_checks else "medium-validation-required",
        "analyst_wording": (
            "Report as a deleted/free registry cell candidate only; do not state that the key/value was deleted "
            "until independent offset, allocator, transaction-log, and corpus validation pass."
        ),
        "reportable_without_secondary_validation": False,
        "reportability_decision": reportability_decision,
        "required_independent_checks": sorted(set(required_checks)),
        "known_answer_corpus_requirement": (
            "Validate deleted/free registry nk/vk candidates against allocated, deleted, overwritten, "
            "and false-positive hive fixtures before using them as standalone testimony."
        ),
    }


def registry_recovery_reportability_decision(
    candidate_kind: str,
    recovery_evidence: Mapping[str, object],
    transaction_log_evidence: Mapping[str, object],
    *,
    failed_validation_checks: Sequence[str],
    required_independent_checks: Sequence[str],
) -> dict[str, object]:
    transaction_status = str(transaction_log_evidence.get("status") or "unknown")
    blockers = [
        "deleted-or-free-cell-independent-validation-required",
        "second-parser-cell-offset-confirmation-required",
        "hive-allocator-state-validation-required",
        "known-answer-deleted-cell-fixture-required",
    ]
    if transaction_status == "present-not-replayed":
        blockers.append("transaction-log-present-not-replayed")
    elif transaction_status == "absent":
        blockers.append("transaction-log-absent-or-not-supplied")
    else:
        blockers.append("transaction-log-context-unknown")
    blockers.extend(f"validation-check-failed:{check}" for check in failed_validation_checks)
    return {
        "profile_version": "registry-recovery-reportability-decision-v1",
        "candidate_kind": candidate_kind,
        "decision": "do-not-report-as-fact",
        "allowed_use": "triage-pivot-only",
        "blockers": sorted(set(blockers)),
        "transaction_log_status": transaction_status,
        "allocator_status": str(recovery_evidence.get("allocation_status") or ""),
        "positive_size_free_cell": bool(recovery_evidence.get("positive_size_free_cell")),
        "required_before_report": sorted(set(str(check) for check in required_independent_checks)),
        "analyst_wording": (
            "Describe this row as a deleted/free registry cell candidate until offset, allocator state, "
            "transaction context, and second-parser evidence are independently confirmed."
        ),
    }


def registry_value_offsets_for_key(blob: bytes, key_node: Mapping[str, object]) -> list[int]:
    value_count = int(key_node.get("value_count") or 0)
    value_list_offset = int(key_node.get("value_list_offset") or 0)
    if value_count <= 0 or value_count > 4096 or value_list_offset <= 0:
        return []
    list_start = value_list_offset + 4
    end = list_start + value_count * 4
    if end > len(blob):
        return []
    offsets: list[int] = []
    for index in range(value_count):
        relative = read_u32(blob, list_start + index * 4)
        file_offset = registry_relative_to_file_offset(relative)
        if file_offset:
            offsets.append(file_offset)
    return offsets


def registry_value_parent_map(
    blob: bytes,
    key_by_offset: Mapping[int, Mapping[str, object]],
) -> dict[int, Mapping[str, object]]:
    value_parent_by_offset: dict[int, Mapping[str, object]] = {}
    for key_node in key_by_offset.values():
        for value_offset in registry_value_offsets_for_key(blob, key_node):
            value_parent_by_offset.setdefault(value_offset, key_node)
    return value_parent_by_offset


def registry_key_path_for_node(
    key_node: Mapping[str, object],
    key_by_offset: Mapping[int, Mapping[str, object]],
) -> tuple[str, str]:
    names = [str(key_node.get("name") or "")]
    current = key_node
    seen = {int(key_node.get("cell_offset") or 0)}
    confidence = "orphan-name"
    for _ in range(32):
        parent_offset = int(current.get("parent_cell_offset") or 0)
        if not parent_offset or parent_offset in seen or parent_offset not in key_by_offset:
            break
        parent = key_by_offset[parent_offset]
        parent_name = str(parent.get("name") or "")
        if parent_name:
            names.append(parent_name)
        seen.add(parent_offset)
        current = parent
        confidence = "parent-chain"
    names = [name for name in reversed(names) if name]
    return "\\".join(names), confidence


def nearest_preceding_key(
    value_cell: Mapping[str, object],
    index: _RegistryRecoveryIndex,
) -> Mapping[str, object] | None:
    value_offset = int(value_cell.get("cell_offset") or 0)
    sorted_offsets = index.key_offsets
    position = bisect_left(sorted_offsets, value_offset)
    if position == 0:
        return None
    nearest_offset = sorted_offsets[position - 1]
    if value_offset - nearest_offset > 1024 * 1024:
        return None
    return index.key_by_offset[nearest_offset]


def is_secret_value_cell(value_cell: Mapping[str, object]) -> bool:
    """A vk cell named like a saved password (``Password``, ``ProxyPassword`` …), whatever its parent."""
    return str(value_cell.get("name") or "").strip('"').casefold() in SECRET_VALUE_NAMES


def deleted_secret_value_strings(blob: bytes, candidates: Sequence[Mapping[str, object]]) -> set[str]:
    """Data of free/deleted vk cells named like a saved password, so the hive string scan drops them."""
    secrets: set[str] = set()
    for candidate in candidates:
        if candidate.get("cell_kind") != "value" or not is_secret_value_cell(candidate):
            continue
        secret = registry_value_data_preview(blob, candidate).strip()
        if len(secret) >= 4:
            secrets.add(secret)
    return secrets


def registry_value_data_state(blob: bytes, value_cell: Mapping[str, object]) -> str:
    """Who holds the data of a deleted value now: ``inline``, ``free-cell``, ``reused-by-allocated-cell`` ...

    A freed data cell is merged with free neighbours and handed out again, so the size field in front of the
    old data can be stale; the cells of its bin are walked to find the cell that covers the data today.
    """
    size = int(value_cell.get("value_data_size") or 0)
    if value_cell.get("value_data_inline"):
        return "inline"
    if size <= 0:
        return "no-data"
    start = int(value_cell.get("value_data_offset") or 0) + 4
    page = start - start % 4096
    while page >= HIVE_BIN_BASE_OFFSET and blob[page : page + 4] != REGISTRY_HBIN_SIGNATURE:
        page -= 4096
    bin_end = min(len(blob), page + read_u32(blob, page + 8)) if page >= HIVE_BIN_BASE_OFFSET else 0
    cursor = page + HIVE_BIN_HEADER_SIZE
    while cursor + 8 <= bin_end:
        cell_size = read_i32(blob, cursor)
        cell_end = cursor + abs(cell_size)
        if abs(cell_size) < 8 or cell_end > bin_end:
            break
        if start < cell_end:
            if cell_size < 0:
                return "reused-by-allocated-cell"
            return "free-cell" if start + size <= cell_end else "partly-reused"
        cursor = cell_end
    return "unresolved"


def registry_value_data_preview(blob: bytes, value_cell: Mapping[str, object]) -> str:
    value_size = int(value_cell.get("value_data_size") or 0)
    if value_size <= 0 or value_size > 4096:
        return ""
    if value_cell.get("value_data_inline"):
        raw = int(value_cell.get("value_data_relative_offset") or 0).to_bytes(4, "little")[:value_size]
    else:
        data_offset = int(value_cell.get("value_data_offset") or 0)
        data_start = data_offset + 4
        if data_offset <= 0 or data_start + value_size > len(blob):
            return ""
        raw = blob[data_start : data_start + value_size]
    value_type = str(value_cell.get("value_type") or "")
    if value_type in {"REG_SZ", "REG_EXPAND_SZ"}:
        return decode_utf16le_string(raw) or raw.decode("latin-1", errors="replace").rstrip("\x00")
    if value_type == "REG_DWORD" and len(raw) >= 4:
        return str(int.from_bytes(raw[:4], "little", signed=False))
    if value_type == "REG_QWORD" and len(raw) >= 8:
        return str(int.from_bytes(raw[:8], "little", signed=False))
    return raw[:64].hex()
