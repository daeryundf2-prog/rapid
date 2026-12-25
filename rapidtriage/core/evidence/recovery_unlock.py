"""Snapshot and full-disk-encryption state of a source."""

from __future__ import annotations

import os
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from ..archive_image import ARCHIVE_IMAGE_SUFFIXES
from ..disk_image import RAW_IMAGE_SUFFIXES
from ..e01 import E01_SUFFIXES
from ..virtual_disk import VIRTUAL_DISK_SUFFIXES

FDE_SIGNATURES: tuple[tuple[bytes, str, str], ...] = (
    (b"-FVE-FS-", "bitlocker-fve-signature", "BitLocker"),
    (b"LUKS\xba\xbe", "luks-signature", "LUKS"),
    (b"EFI PART", "gpt-partition-table", "partition-table-not-encryption"),
)
SNAPSHOT_NAME_PATTERNS: tuple[tuple[str, str], ...] = (
    ("com.apple.timemachine.localsnapshots", "apfs-time-machine-local-snapshot"),
    (".snapshots", "apfs-or-time-machine-snapshot"),
    ("system volume information", "windows-system-volume-information"),
    ("snapshot", "snapshot-export"),
)
VOLUME_SHADOW_COPY_PATH_PARTS = {
    "vss",
    "volume shadow copy",
    "volume shadow copies",
    "volume-shadow-copy",
    "volume-shadow-copies",
    "shadowcopy",
    "shadowcopies",
    "shadow copy",
    "shadow copies",
}


def build_recovery_unlock_profile(source: Path, *, source_kind: str, support_level: str) -> dict[str, object]:
    snapshot_scan = discover_snapshot_candidates(source) if source.is_dir() else None
    snapshot_candidates = snapshot_scan.candidates if snapshot_scan is not None else []
    snapshot_truncated = snapshot_scan is not None and snapshot_scan.truncated
    fde_profile = detect_fde_indicators(source)
    source_is_container = source.is_file() and source.suffix.lower() in {
        *E01_SUFFIXES,
        *RAW_IMAGE_SUFFIXES,
        *ARCHIVE_IMAGE_SUFFIXES,
        *VIRTUAL_DISK_SUFFIXES,
    }
    return {
        "profile_version": "evidence-recovery-unlock-profile-v1",
        "source_path": str(source),
        "source_kind": source_kind,
        "support_level": support_level,
        "snapshot_workflow": {
            "status": "candidates-found"
            if snapshot_candidates
            else (
                "post-extraction-handoff"
                if source_is_container
                else (SNAPSHOT_SCAN_LIMITED_STATUS if snapshot_truncated else "not-detected")
            ),
            "candidate_count": len(snapshot_candidates),
            "candidates": snapshot_candidates[:25],
            # True when the walk stopped with entries left unseen (``scan_stop_reason``: the entry budget, or the
            # candidate cap with another candidate past it), so the count is a lower bound and an empty list does
            # not mean "no snapshot".
            "scan_truncated": snapshot_truncated,
            "scan_stop_reason": snapshot_scan.stop_reason if snapshot_scan is not None else "",
            "scanned_entries": snapshot_scan.entries_seen if snapshot_scan is not None else 0,
            "scan_entry_budget": snapshot_scan.entry_budget if snapshot_scan is not None else 0,
        },
        "fde_unlock_workflow": fde_profile,
    }


#: Entries `discover_snapshot_candidates` may look at. Evidence identification runs inside
#: `POST /api/runs`, and a whole mounted system drive has millions of paths: an unbounded walk
#: left run creation hanging (a C: drive over WSL never answered in 60 s).
SNAPSHOT_SCAN_ENTRY_BUDGET = 5_000
#: `snapshot_workflow.status` when the budget cut the walk before any candidate turned up.
SNAPSHOT_SCAN_LIMITED_STATUS = "unknown-scan-limit"


@dataclass(frozen=True)
class SnapshotScan:
    candidates: list[dict[str, object]]
    entries_seen: int
    entry_budget: int
    #: Entries were left unseen, so ``candidates`` is a lower bound (see ``stop_reason``).
    truncated: bool
    #: Why the walk stopped early: ``entry-budget`` or ``candidate-limit``; ``""`` when it walked everything.
    stop_reason: str = ""


def discover_snapshot_candidates(root: Path, *, limit: int = 50, entry_budget: int | None = None) -> SnapshotScan:
    """Breadth-first walk of ``root`` that looks at no more than ``entry_budget`` entries.

    ``os.scandir`` is read entry by entry, so one folder holding hundreds of thousands of files
    stops at the budget too (``Path.rglob`` lists a whole folder before yielding its first entry).
    Symlinks are not followed and unreadable folders are skipped, as ``rglob`` did. After ``limit``
    candidates the walk goes on, within the budget, only to learn whether another candidate exists.
    """
    budget = SNAPSHOT_SCAN_ENTRY_BUDGET if entry_budget is None else entry_budget
    candidates: list[dict[str, object]] = []
    seen = 0
    pending: deque[Path] = deque([root])
    while pending:
        directory = pending.popleft()
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    if seen >= budget:
                        return SnapshotScan(candidates, seen, budget, truncated=True, stop_reason="entry-budget")
                    seen += 1
                    path = Path(entry.path)
                    if entry.is_dir(follow_symlinks=False):
                        pending.append(path)
                    candidate = snapshot_candidate(root, path)
                    if candidate is None:
                        continue
                    if len(candidates) >= limit:
                        return SnapshotScan(candidates, seen, budget, truncated=True, stop_reason="candidate-limit")
                    candidates.append(candidate)
        except OSError:
            continue
    return SnapshotScan(candidates, seen, budget, truncated=False)


def snapshot_candidate(root: Path, path: Path) -> dict[str, object] | None:
    name = path.name.lower()
    full = str(path).lower()
    snapshot_kind = next(
        (kind for pattern, kind in SNAPSHOT_NAME_PATTERNS if pattern in name or pattern in full),
        None,
    )
    if snapshot_kind is None:
        if not {part.lower() for part in path.parts}.intersection(VOLUME_SHADOW_COPY_PATH_PARTS):
            return None
        snapshot_kind = "volume-shadow-copy-export"
    try:
        relative_path = str(path.relative_to(root))
    except ValueError:
        relative_path = str(path)
    return {
        "path": str(path),
        "relative_path": relative_path,
        "snapshot_kind": snapshot_kind,
        "is_directory": path.is_dir(),
        "review_status": "candidate-needs-manual-confirmation",
    }


def detect_fde_indicators(source: Path, *, scan_limit: int = 4 * 1024 * 1024) -> dict[str, object]:
    indicators: list[dict[str, object]] = []
    scan_status = "not-inspected"
    if source.is_file():
        scan_status = "completed"
        try:
            with source.open("rb") as handle:
                blob = handle.read(scan_limit)
        except OSError as exc:
            return {
                "status": "scan-failed",
                "error": str(exc)[:160],
                "indicators": [],
            }
        for signature, indicator_id, product in FDE_SIGNATURES:
            offset = blob.find(signature)
            if offset < 0:
                continue
            indicators.append(
                {
                    "indicator": indicator_id,
                    "product_hint": product,
                    "offset": offset,
                    "confidence": "medium" if product in {"BitLocker", "LUKS"} else "low",
                }
            )
    status = "indicator-found" if any(item["product_hint"] in {"BitLocker", "LUKS"} for item in indicators) else scan_status
    return {
        "status": status,
        "scan_limit_bytes": scan_limit if source.is_file() else 0,
        "indicators": indicators,
        "required_user_materials": [
            "BitLocker recovery key or decrypted export",
            "FileVault password/recovery key or decrypted APFS export",
            "LUKS passphrase/header/key material or decrypted export",
            "case authority/audit note for any unlock attempt",
        ],
    }


def snapshot_scan_warnings(recovery_profile: Mapping[str, object]) -> list[str]:
    workflow = recovery_profile.get("snapshot_workflow")
    if not isinstance(workflow, Mapping) or not workflow.get("scan_truncated"):
        return []
    return [
        f"Snapshot scan stopped at its {workflow.get('scan_entry_budget', 0):,}-entry limit (탐색 제한): "
        "VSS/snapshot folders past it were not checked, so their absence is unknown. "
        "Run rapidtriage vsc-discover on the root before reporting no snapshots."
    ]
