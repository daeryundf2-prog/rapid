"""Court exhibit index and its package manifest."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..submission import compute_hashes


def build_court_exhibit_index(
    *,
    manifest: Mapping[str, object],
    selected: Mapping[str, object],
    output_paths: Sequence[tuple[str, Path]],
) -> dict[str, object]:
    items = selected.get("items") if isinstance(selected.get("items"), list) else []
    exhibit_items = []
    for index, item in enumerate(items, start=1):
        if not isinstance(item, Mapping):
            continue
        hashes = item.get("hashes") if isinstance(item.get("hashes"), Mapping) else {}
        reference = item.get("reference") if isinstance(item.get("reference"), Mapping) else {}
        exhibit_row = {
            "exhibit_id": f"EXH-{index:04d}",
            "bookmark_id": str(item.get("bookmark_id") or ""),
            "summary": str(item.get("summary") or ""),
            "path": str(item.get("path") or ""),
            "sha256": str(hashes.get("sha256") or ""),
            "review_status": str((item.get("review") or {}).get("status") if isinstance(item.get("review"), Mapping) else ""),
            "source_reference": dict(reference),
            "hash_status": str(item.get("hash_status") or ""),
        }
        exhibit_row["exhibit_row_hash"] = hashlib.sha256(
            json.dumps(exhibit_row, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8", "backslashreplace")
        ).hexdigest()
        exhibit_items.append(exhibit_row)
    output_hashes = []
    for label, path in output_paths:
        if not path.exists() or not path.is_file():
            continue
        output_hashes.append(
            {
                "label": label,
                "path": str(path),
                "hashes": compute_hashes(path),
                "size_bytes": path.stat().st_size,
            }
        )
    exhibit_manifest = build_court_exhibit_package_manifest(
        case_id=str(manifest.get("case_id") or ""),
        selected=selected,
        exhibits=exhibit_items,
        output_hashes=output_hashes,
    )
    return {
        "command": "court-exhibit-index",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "case_id": str(manifest.get("case_id") or ""),
        "summary": {
            "exhibit_item_count": len(exhibit_items),
            "output_hash_count": len(output_hashes),
        },
        "exhibits": exhibit_items,
        "output_hashes": output_hashes,
        "court_exhibit_manifest": exhibit_manifest,
        "court_exhibit_manifest_hash": exhibit_manifest["manifest_hash"],
        "custody_note": "This index documents selected report exhibits and generated bundle outputs. No evidence file is inside this bundle.",
        "verification_steps": [
            "Verify archive SHA256 from rapidtriage-bundle-manifest.json.",
            "Verify each generated output hash before handoff.",
            "Cross-check each exhibit path/hash against the authoritative source evidence.",
        ],
    }


def build_court_exhibit_package_manifest(
    *,
    case_id: str,
    selected: Mapping[str, object],
    exhibits: Sequence[Mapping[str, object]],
    output_hashes: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    selected_manifest_hash = hashlib.sha256(
        json.dumps(selected, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8", "backslashreplace")
    ).hexdigest()
    output_hash_manifest = [
        {
            "label": str(item.get("label") or ""),
            "sha256": str((item.get("hashes") or {}).get("sha256") if isinstance(item.get("hashes"), Mapping) else ""),
            "size_bytes": item.get("size_bytes"),
        }
        for item in output_hashes
    ]
    manifest_core = {
        "profile_version": "court-exhibit-package-manifest-v1",
        "case_id": case_id,
        "selected_evidence_manifest_hash": selected_manifest_hash,
        "exhibit_count": len(exhibits),
        "exhibit_row_hashes": [str(item.get("exhibit_row_hash") or "") for item in exhibits],
        "output_hash_manifest": output_hash_manifest,
    }
    manifest_hash = hashlib.sha256(
        json.dumps(manifest_core, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8", "backslashreplace")
    ).hexdigest()
    return {**manifest_core, "manifest_hash": manifest_hash}
