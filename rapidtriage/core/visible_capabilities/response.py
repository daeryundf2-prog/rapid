"""Capability response assembly and contract validation."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

from .catalog import (
    CAPABILITY_GROUPS,
    CATALOG_TABS,
    CATALOG_VIEWERS,
    CATALOG_WORKFLOW_STAGES,
    PROFILE_VERSION,
    STATUS_LABELS,
    STATUS_NEXT_ACTIONS,
)
from .signals import ArtifactSignalIndex, capability_signal_count, infer_artifact_types


def build_visible_capability_response(
    *,
    run_summary: Mapping[str, Any] | None = None,
    artifacts: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Return the forensic capability model, optionally annotated with run signals."""
    rendered_groups: list[dict[str, Any]] = []
    status_counts: Counter[str] = Counter()
    total_signals = 0
    capability_count = 0
    # Flatten every artifact row to lowercase text once; each capability
    # then only runs substring checks (rows were re-flattened per capability).
    prepared = ArtifactSignalIndex(artifacts) if artifacts else None
    for group in CAPABILITY_GROUPS:
        rendered_capabilities: list[dict[str, Any]] = []
        for capability in group["capabilities"]:
            signal_count = capability_signal_count(
                capability["terms"],
                run_summary=run_summary,
                artifacts=artifacts,
                prepared=prepared,
            )
            rendered = render_capability(group, capability)
            status = str(rendered["status"])
            status_counts[status] += 1
            total_signals += signal_count
            capability_count += 1
            rendered["signal_count"] = signal_count
            rendered["has_signals"] = signal_count > 0
            rendered_capabilities.append(rendered)
        rendered_groups.append(
            {
                "id": group["id"],
                "catalog_id": group["catalog_id"],
                "tab": CATALOG_TABS.get(str(group["catalog_id"]), "artifacts"),
                "workflow_stage": CATALOG_WORKFLOW_STAGES.get(str(group["catalog_id"]), "parse-review"),
                "label": group["label"],
                "capability_count": len(rendered_capabilities),
                "signal_count": sum(int(item["signal_count"]) for item in rendered_capabilities),
                "capabilities": rendered_capabilities,
            }
        )
    contract_issues = validate_visible_capability_contract()
    return {
        "profile_version": PROFILE_VERSION,
        "status_labels": STATUS_LABELS,
        "summary": {
            "group_count": len(rendered_groups),
            "capability_count": capability_count,
            "signal_count": total_signals,
            "status_counts": dict(status_counts),
            "run_bound": run_summary is not None or artifacts is not None,
            "gui_contract_pass": not contract_issues,
            "gui_contract_issue_count": len(contract_issues),
        },
        "gui_contract": {
            "profile_version": "visible-capability-gui-contract-v1",
            "required_fields": [
                "id",
                "label",
                "status",
                "terms",
                "tab",
                "viewer",
                "artifact_types",
                "workflow_stage",
                "next_action",
                "gui_surfaces",
            ],
            "issue_count": len(contract_issues),
            "issues": contract_issues,
        },
        "groups": rendered_groups,
    }


def render_capability(group: Mapping[str, Any], capability: Mapping[str, Any]) -> dict[str, Any]:
    catalog_id = str(group.get("catalog_id") or "")
    status = str(capability.get("status") or "partial")
    terms = tuple(str(term) for term in capability.get("terms") or ())
    tab = str(capability.get("tab") or CATALOG_TABS.get(catalog_id, "artifacts"))
    viewer = str(capability.get("viewer") or CATALOG_VIEWERS.get(catalog_id, "Artifact workbench"))
    workflow_stage = str(
        capability.get("workflow_stage") or CATALOG_WORKFLOW_STAGES.get(catalog_id, "parse-review")
    )
    artifact_types = tuple(
        str(item)
        for item in (
            capability.get("artifact_types")
            or capability.get("artifactTypes")
            or infer_artifact_types(str(capability.get("id") or ""), terms)
        )
        if str(item)
    )
    gui_surfaces = tuple(
        str(item)
        for item in (
            capability.get("gui_surfaces")
            or capability.get("guiSurfaces")
            or ("feature-catalog", "capability-chip", tab, viewer)
        )
        if str(item)
    )
    next_action = str(
        capability.get("next_action")
        or capability.get("nextAction")
        or STATUS_NEXT_ACTIONS.get(status, "Review source evidence before reporting.")
    )
    return {
        "id": str(capability.get("id") or ""),
        "label": str(capability.get("label") or ""),
        "status": status,
        "status_label": STATUS_LABELS.get(status, status),
        "terms": list(terms),
        "tab": tab,
        "viewer": viewer,
        "artifact_types": list(artifact_types),
        "workflow_stage": workflow_stage,
        "next_action": next_action,
        "gui_surfaces": list(gui_surfaces),
        "gui_contract": {
            "exposed": True,
            "primary_tab": tab,
            "primary_viewer": viewer,
            "required_surfaces": list(gui_surfaces),
        },
    }


def validate_visible_capability_contract(
    groups: Sequence[Mapping[str, Any]] = CAPABILITY_GROUPS,
) -> list[dict[str, str]]:
    issues: list[dict[str, str]] = []
    seen_ids: set[str] = set()
    required = (
        "id",
        "label",
        "status",
        "terms",
        "tab",
        "viewer",
        "artifact_types",
        "workflow_stage",
        "next_action",
        "gui_surfaces",
    )
    for group in groups:
        group_id = str(group.get("id") or "")
        catalog_id = str(group.get("catalog_id") or "")
        if not group_id:
            issues.append({"scope": "group", "id": "<missing>", "field": "id", "reason": "group id is required"})
        if catalog_id not in CATALOG_TABS:
            issues.append({"scope": "group", "id": group_id, "field": "catalog_id", "reason": "catalog must map to a GUI tab"})
        for capability in group.get("capabilities") or ():
            rendered = render_capability(group, capability)
            capability_id = str(rendered["id"])
            if capability_id in seen_ids:
                issues.append(
                    {"scope": "capability", "id": capability_id, "field": "id", "reason": "duplicate capability id"}
                )
            seen_ids.add(capability_id)
            if rendered["status"] not in STATUS_LABELS:
                issues.append({"scope": "capability", "id": capability_id, "field": "status", "reason": "unknown status"})
            for field in required:
                value = rendered.get(field)
                if value is None or value == "" or value == []:
                    issues.append(
                        {
                            "scope": "capability",
                            "id": capability_id or "<missing>",
                            "field": field,
                            "reason": "required GUI contract field is empty",
                        }
                    )
    return issues
