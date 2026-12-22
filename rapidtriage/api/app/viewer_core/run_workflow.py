"""Run viewer workflow: bounded candidate scan, route coverage and accuracy gates."""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from pathlib import Path

from ....core.forensic_accuracy import build_accuracy_gate
from ....core.source_paths import candidate_source_paths
from ..constants import (
    RUN_VIEWER_WORKFLOW_FAMILY_PRIORITY,
    RUN_VIEWER_WORKFLOW_REQUIRED_ROUTES,
    RUN_VIEWER_WORKFLOW_SUPPLEMENTAL_SCAN_LIMIT,
)
from ..helpers import stable_payload_sha256
from .families import source_viewer_family_for_path


def collect_bounded_viewer_candidate_path_strings(
    allowed_roots: Sequence[Path],
    *,
    existing_raw_paths: Sequence[str],
) -> tuple[list[str], dict[str, object]]:
    seen = {
        str(candidate)
        for raw_path in existing_raw_paths
        for candidate in candidate_source_paths(raw_path, allowed_roots)
    }
    collected: list[str] = []
    scanned = 0
    for root in allowed_roots:
        if len(collected) >= RUN_VIEWER_WORKFLOW_SUPPLEMENTAL_SCAN_LIMIT:
            break
        if not root.is_dir():
            continue
        for current_root, dir_names, file_names in os.walk(root):
            dir_names[:] = sorted(name for name in dir_names if not name.startswith("."))[:50]
            for file_name in sorted(file_names):
                if len(collected) >= RUN_VIEWER_WORKFLOW_SUPPLEMENTAL_SCAN_LIMIT:
                    break
                path = (Path(current_root) / file_name).expanduser().resolve()
                scanned += 1
                if str(path) in seen or not path.is_file():
                    continue
                if source_viewer_family_for_path(path) in RUN_VIEWER_WORKFLOW_FAMILY_PRIORITY:
                    collected.append(str(path))
                    seen.add(str(path))
            if len(collected) >= RUN_VIEWER_WORKFLOW_SUPPLEMENTAL_SCAN_LIMIT:
                break
    diagnostics = {
        "profile_version": "viewer-workflow-bounded-root-supplement-v1",
        "enabled": True,
        "scan_limit": RUN_VIEWER_WORKFLOW_SUPPLEMENTAL_SCAN_LIMIT,
        "scanned_file_count": scanned,
        "collected_path_count": len(collected),
        "purpose": "Find viewer families not present in the primary files/docs outputs without full evidence traversal.",
    }
    diagnostics["scan_hash"] = stable_payload_sha256(diagnostics)
    return collected, diagnostics


def run_viewer_candidate_sort_key(source_path: Path) -> tuple[int, int, str]:
    family = source_viewer_family_for_path(source_path)
    try:
        size = source_path.stat().st_size
    except OSError:
        size = 0
    return (
        int(RUN_VIEWER_WORKFLOW_FAMILY_PRIORITY.get(family, 99)),
        min(size, 10_000_000),
        source_path.name.lower(),
    )


def build_run_viewer_route_coverage(source_rows: Sequence[Mapping[str, object]]) -> dict[str, object]:
    coverage = {
        route_id: {
            "route_id": route_id,
            "implemented": True,
            "candidate_count": 0,
            "sample_ready_count": 0,
            "source_paths": [],
            "sample_urls": [],
        }
        for route_id in RUN_VIEWER_WORKFLOW_REQUIRED_ROUTES
    }
    for row in source_rows:
        routes = row.get("routes") if isinstance(row.get("routes"), Sequence) else []
        for route in routes:
            if not isinstance(route, Mapping):
                continue
            route_id = str(route.get("route_id") or "")
            if route_id not in coverage:
                continue
            entry = coverage[route_id]
            entry["candidate_count"] = int(entry["candidate_count"]) + 1
            if route.get("sample_ready"):
                entry["sample_ready_count"] = int(entry["sample_ready_count"]) + 1
            if len(entry["source_paths"]) < 5:
                entry["source_paths"].append(str(row.get("source_path") or ""))
            if len(entry["sample_urls"]) < 5:
                entry["sample_urls"].append(str(route.get("url") or ""))
    for entry in coverage.values():
        entry["sample_ready"] = int(entry["sample_ready_count"]) > 0
        entry["coverage_hash"] = stable_payload_sha256(entry)
    return coverage


def build_run_viewer_workflow_accuracy_gates(
    item_coverage: Sequence[Mapping[str, object]],
) -> list[dict[str, object]]:
    gates = []
    for row in item_coverage:
        item_number = int(row["item_number"])
        satisfied = [
            "viewer route contract emitted",
            "source locator validation emitted",
            "bounded large-data controls emitted",
        ]
        if row.get("validated_in_this_run"):
            satisfied.append("sample source route available in this run")
        gates.append(
            build_accuracy_gate(
                item_number,
                satisfied_checks=satisfied,
                evidence_refs=[
                    "viewer-workflow-validation.route_coverage",
                    "viewer-workflow-validation.source_viewer_rows",
                    "viewer-workflow-validation.item_coverage",
                ],
            )
        )
    return gates
