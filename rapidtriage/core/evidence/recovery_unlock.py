"""Snapshot, full-disk-encryption, and carving readiness of a source."""

from __future__ import annotations

import os
import struct
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from ..archive_image import ARCHIVE_IMAGE_SUFFIXES
from ..carving import DEFAULT_MAX_CANDIDATES, DEFAULT_MAX_SCAN_BYTES, SIGNATURES
from ..disk_image import RAW_IMAGE_SUFFIXES
from ..e01 import E01_SUFFIXES
from ..virtual_disk import VIRTUAL_DISK_SUFFIXES

FDE_SCAN_LIMIT_BYTES = 4 * 1024 * 1024
# WHY: these formats store a disk compressed or in blocks, so their file bytes are not the evidence volume's bytes.
FDE_CONTAINER_SUFFIXES = (
    *E01_SUFFIXES, *VIRTUAL_DISK_SUFFIXES, ".ad1", ".l01", ".lx01", ".aff", ".aff4", ".aff4-l", ".dmg", ".wim", ".swm"
)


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
    carving_signatures = [
        {
            "kind": signature.kind,
            "extension": signature.extension,
            "has_footer": signature.end is not None,
        }
        for signature in SIGNATURES
    ]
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
            "direct_image_level_mount_supported": False,
            "supported_user_action": "run-vsc-discover-compare-extract-after-mount-or-extraction",
            "gui_terms": ["VSS", "APFS snapshot", "Volume Shadow Copy", "Time Machine local snapshot"],
        },
        "fde_unlock_workflow": fde_profile,
        "unallocated_carving_workflow": {
            "status": "available-on-mounted-or-recovered-root",
            "native_unallocated_space_parser": False,
            "bounded_signature_carving_available": True,
            "default_max_scan_bytes_per_file": DEFAULT_MAX_SCAN_BYTES,
            "default_max_candidates": DEFAULT_MAX_CANDIDATES,
            "supported_signatures": carving_signatures,
            "recommended_command": "rapidtriage carve <mounted-or-recovered-root> --output-dir <case-output>/carving",
            "report_blockers": [
                "full-filesystem-unallocated-map-not-implemented",
                "sqlite-record-carving-known-answer-corpus-required",
                "trusted-carving-tool-diff-required",
            ],
        },
        "gui_actions": [
            "Show this profile in the evidence preflight panel before extraction.",
            "Offer VSC/APFS snapshot discovery after the image is mounted or recovered.",
            "Offer bounded carving as an explicit analyst-started queued job, not a default scan.",
            "If FDE indicators are present, require lawful key/password workflow outside RapidTriage before reporting filesystem absence.",
        ],
        "commercial_grade_ready": False,
        "validation_required": True,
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
    try:
        relative = path.relative_to(root)
    except ValueError:
        relative = path
    full = str(relative).lower()
    snapshot_kind = next((kind for pattern, kind in SNAPSHOT_NAME_PATTERNS if pattern in full), None)
    if snapshot_kind is None:
        if not {part.lower() for part in relative.parts}.intersection(VOLUME_SHADOW_COPY_PATH_PARTS):
            return None
        snapshot_kind = "volume-shadow-copy-export"
    return {
        "path": str(path),
        "relative_path": str(relative),
        "snapshot_kind": snapshot_kind,
        "is_directory": path.is_dir(),
        "review_status": "candidate-needs-manual-confirmation",
    }


def detect_fde_indicators(source: Path, *, scan_limit: int = FDE_SCAN_LIMIT_BYTES) -> dict[str, object]:
    indicators: list[dict[str, object]] = []
    scan_status = "not-inspected"
    scan_coverage = "not-inspected"
    source_size = 0
    partition_scan: dict[str, object] | None = None
    if source.is_file():
        scan_status = "completed"
        try:
            with source.open("rb") as handle:
                source_size = os.fstat(handle.fileno()).st_size
                blob = handle.read(scan_limit)
        except OSError as exc:
            profile = {
                "status": "scan-failed",
                "error": str(exc)[:160],
                "indicators": [],
                "lawful_unlock_supported": False,
                "on_the_fly_decryption_supported": False,
                "report_blockers": [
                    "fde-indicator-scan-failed",
                    "trusted-decryption-workflow-log-required",
                ],
                "validation_required": True,
            }
            profile["operator_runbook"] = build_fde_operator_runbook(profile)
            return profile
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
        suffix = source.suffix.lower()
        scan_coverage = "whole-file"
        if source_size > len(blob):
            scan_status = "partial-scan"
            scan_coverage = "prefix-only"
            if suffix in RAW_IMAGE_SUFFIXES:
                found, partition_scan = scan_partition_starts(source)
                known = {(item["indicator"], item["offset"]) for item in indicators}
                indicators.extend(item for item in found if (item["indicator"], item["offset"]) not in known)
                if partition_scan["status"] == "checked":
                    scan_coverage = "prefix-and-partition-starts"
        if suffix in FDE_CONTAINER_SUFFIXES:
            scan_coverage = "container-bytes-only"
    status = "indicator-found" if any(item["product_hint"] in {"BitLocker", "LUKS"} for item in indicators) else scan_status
    profile: dict[str, object] = {
        "status": status,
        "scan_limit_bytes": scan_limit if source.is_file() else 0,
        "scan_coverage": scan_coverage,
        "source_size_bytes": source_size,
        "partition_scan": partition_scan or {"status": "not-run"},
        "indicators": indicators,
        "lawful_unlock_supported": False,
        "on_the_fly_decryption_supported": False,
        "required_user_materials": [
            "BitLocker recovery key or decrypted export",
            "FileVault password/recovery key or decrypted APFS export",
            "LUKS passphrase/header/key material or decrypted export",
            "case authority/audit note for any unlock attempt",
        ],
        "report_blockers": [
            "no-built-in-fde-unlock-engine",
            "no-key-material-handling-vault",
            "trusted-decryption-workflow-log-required",
        ],
        "validation_required": True,
    }
    profile["operator_runbook"] = build_fde_operator_runbook(profile)
    return profile


def build_fde_operator_runbook(fde_profile: Mapping[str, object]) -> dict[str, object]:
    indicators = [
        item for item in fde_profile.get("indicators", []) if isinstance(item, Mapping)
    ]
    product_hints = sorted(
        {
            str(item.get("product_hint"))
            for item in indicators
            if str(item.get("product_hint") or "") in {"BitLocker", "FileVault", "LUKS"}
        }
    )
    status = "unlock-material-required" if product_hints else "standby-no-indicator"
    return {
        "profile_version": "fde-operator-runbook-v1",
        "status": status,
        "scan_coverage": str(fde_profile.get("scan_coverage") or "not-inspected"),
        "product_hints": product_hints,
        "authority_required": True,
        "rapidtriage_unlock_engine": "not-implemented",
        "supported_rapidtriage_role": "detect-required-materials-and-verify-decrypted-export",
        "accepted_inputs": [
            "operator-provided decrypted mounted folder",
            "operator-provided decrypted raw/export image",
            "vendor/tool export manifest with source/decrypted hashes",
            "case authority note and unlock command log",
        ],
        "unlock_tracks": [
            {
                "product": "BitLocker",
                "required_material": "48-digit recovery key, BEK file, TPM/key protector evidence, or decrypted export",
                "operator_tool_examples": ["manage-bde", "dislocker", "libbde/bdemount", "FTK/AXIOM/EnCase export"],
                "proof_to_attach": ["source image hash", "unlock command log", "decrypted volume hash or exported-root manifest"],
            },
            {
                "product": "FileVault",
                "required_material": "password/recovery key/keychain-derived authority or decrypted APFS export",
                "operator_tool_examples": ["diskutil apfs unlockVolume", "APFS-aware forensic suite export"],
                "proof_to_attach": ["source container hash", "unlock command log", "decrypted APFS export manifest"],
            },
            {
                "product": "LUKS",
                "required_material": "passphrase, key file, header/keyslot evidence, or decrypted export",
                "operator_tool_examples": ["cryptsetup luksOpen", "libguestfs/qemu-nbd with authorized key material"],
                "proof_to_attach": ["source image hash", "cryptsetup log", "decrypted mapper/export hash manifest"],
            },
        ],
        "post_unlock_next_steps": [
            "Run rapidtriage evidence on the decrypted export or mounted folder.",
            "Run rapidtriage run on the decrypted root so artifacts/search/review/report stages use decrypted content.",
            "Attach source/decrypted hash manifest and operator authority note to the report bundle.",
        ],
        "qc_checklist": [
            {"id": "authority-note-attached", "label": "Case authority/audit note attached", "required": True},
            {"id": "source-hash-recorded", "label": "Original encrypted source hash recorded", "required": True},
            {"id": "unlock-log-attached", "label": "External unlock command/tool log attached", "required": True},
            {"id": "decrypted-export-hash-recorded", "label": "Decrypted export or mounted-root manifest hash recorded", "required": True},
            {"id": "rapidtriage-rerun-on-decrypted-root", "label": "RapidTriage rerun on decrypted content", "required": True},
        ],
        "report_blockers": list(fde_profile.get("report_blockers") or ()),
        "commercial_grade_ready": False,
        "validation_required": True,
    }


def snapshot_scan_warnings(recovery_profile: Mapping[str, object]) -> list[str]:
    workflow = recovery_profile.get("snapshot_workflow")
    if not isinstance(workflow, Mapping) or not workflow.get("scan_truncated"):
        return []
    if workflow.get("scan_stop_reason") == "candidate-limit":
        stopped = f"after {workflow.get('candidate_count', 0):,} candidates (후보 수 제한): more candidates exist"
    else:
        stopped = f"at its {workflow.get('scan_entry_budget', 0):,}-entry limit (탐색 제한)"
    return [
        f"Snapshot scan stopped {stopped}: "
        "VSS/snapshot folders past it were not checked, so their absence is unknown. "
        "Run rapidtriage vsc-discover on the root before reporting no snapshots."
    ]


def scan_partition_starts(source: Path) -> tuple[list[dict[str, object]], dict[str, object]]:
    """BitLocker/LUKS signatures in the first sector of each partition of a raw image, and what was read."""
    from ..e01_native.media import RawMediaHandle
    from ..e01_native.partitions import native_partition_table

    indicators: list[dict[str, object]] = []
    unread: list[int] = []
    try:
        handle = RawMediaHandle(source)
        try:
            partitions, _sector_size = native_partition_table(handle)
            for row in partitions:
                start = int(row["byte_offset"])
                handle.seek(start)
                sector = handle.read(512)
                if len(sector) < 512:
                    unread.append(start)
                    continue
                for signature, indicator_id, product, position in (
                    (b"-FVE-FS-", "bitlocker-fve-signature", "BitLocker", 3),
                    (b"LUKS\xba\xbe", "luks-signature", "LUKS", 0),
                ):
                    if sector.startswith(signature, position):
                        indicators.append(
                            {
                                "indicator": indicator_id,
                                "product_hint": product,
                                "offset": start + position,
                                "confidence": "medium",
                                "partition_number": row.get("partition_number"),
                            }
                        )
        finally:
            handle.close()
    except (OSError, ValueError, KeyError, struct.error) as exc:
        return indicators, {"status": "failed", "error": f"{type(exc).__name__}: {exc}"[:160]}
    whole_media = any(row.get("whole_media") for row in partitions)
    return indicators, {
        "status": "no-partition-table" if whole_media or not partitions else "checked",
        "partition_count": 0 if whole_media else len(partitions),
        "unread_partition_offsets": unread,
    }
