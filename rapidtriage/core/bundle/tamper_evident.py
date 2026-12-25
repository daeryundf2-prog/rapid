"""Hash-chained audit bundle over the generated outputs."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..compare import stable_payload_sha256
from ..submission import compute_hashes


def build_tamper_evident_audit_bundle(*, output_paths: Sequence[tuple[str, Path]]) -> dict[str, object]:
    entries = []
    previous_hash = ""
    for label, path in output_paths:
        if not path.exists() or not path.is_file():
            continue
        entry = {
            "label": label,
            "path": str(path),
            "hashes": compute_hashes(path),
            "size_bytes": path.stat().st_size,
            "previous_entry_hash": previous_hash,
        }
        entry_hash = hashlib.sha256(
            json.dumps(entry, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8", "backslashreplace")
        ).hexdigest()
        entry["entry_hash"] = entry_hash
        previous_hash = entry_hash
        entries.append(entry)
    tamper_manifest = build_tamper_evident_audit_manifest(entries=entries, head_hash=previous_hash)
    return {
        "command": "tamper-evident-audit-bundle",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "summary": {
            "entry_count": len(entries),
            "head_hash": previous_hash,
            "tamper_evident_manifest_hash": tamper_manifest["manifest_hash"],
        },
        "entries": entries,
        "tamper_evident_manifest": tamper_manifest,
        "tamper_evident_manifest_hash": tamper_manifest["manifest_hash"],
        "verification_matrix_hash": tamper_manifest["verification_matrix_hash"],
        "verification_steps": [
            "Recompute each output hash.",
            "Recompute each entry_hash in order using previous_entry_hash.",
            "Compare the final head_hash against this file and the bundle manifest.",
        ],
        "limitation": "This is an export-time hash chain. External signing/notarization is still required for formal immutability.",
    }


def build_tamper_evident_audit_manifest(*, entries: Sequence[Mapping[str, object]], head_hash: str) -> dict[str, object]:
    verification_matrix = build_tamper_verification_matrix(entries=entries, head_hash=head_hash)
    manifest_core = {
        "profile_version": "tamper-evident-audit-manifest-v1",
        "entry_count": len(entries),
        "entry_hashes": [str(item.get("entry_hash") or "") for item in entries],
        "head_hash": head_hash,
        "verification_matrix": verification_matrix,
        "verification_matrix_hash": verification_matrix["matrix_hash"],
    }
    return {**manifest_core, "manifest_hash": stable_payload_sha256(manifest_core)}


def build_tamper_verification_matrix(*, entries: Sequence[Mapping[str, object]], head_hash: str) -> dict[str, object]:
    rows = []
    previous = ""
    for entry in entries:
        row_core = {
            "label": str(entry.get("label") or ""),
            "path": str(entry.get("path") or ""),
            "sha256": str((entry.get("hashes") or {}).get("sha256") if isinstance(entry.get("hashes"), Mapping) else ""),
            "previous_entry_hash": str(entry.get("previous_entry_hash") or ""),
            "entry_hash": str(entry.get("entry_hash") or ""),
            "previous_hash_matches_chain": str(entry.get("previous_entry_hash") or "") == previous,
        }
        previous = str(entry.get("entry_hash") or "")
        rows.append({**row_core, "row_hash": stable_payload_sha256(row_core)})
    matrix_core = {
        "profile_version": "tamper-verification-matrix-v1",
        "entry_count": len(entries),
        "rows": rows,
        "head_hash": head_hash,
        "head_hash_matches_last_entry": head_hash == previous if rows else None,
        "chain_links_valid": all(row.get("previous_hash_matches_chain") for row in rows) if rows else None,
    }
    return {**matrix_core, "matrix_hash": stable_payload_sha256(matrix_core)}
