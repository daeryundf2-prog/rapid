"""Preview sandbox policy, manifest, validation plan and trusted diff."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from pathlib import Path

from ..constants import (
    HEX_PREVIEW_MAX_BYTES,
    PREVIEW_SANDBOX_REPORT_GRADE_BLOCKERS,
    PREVIEW_SANDBOX_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    PREVIEW_SANDBOX_TRUSTED_DIFF_BLOCKER,
    PREVIEW_SANDBOX_TRUSTED_TOOLS,
    STRUCTURED_PREVIEW_MAX_BYTES,
    VIEWER_WORKFLOW_GAP_IDS,
)
from ..helpers import preview_sandbox_core_accuracy_gates
from .assessment import source_viewer_component_assessment


def source_viewer_sandbox(source_path: Path, *, suffix: str, mime_type: str, max_chars: int) -> dict[str, object]:
    active_content = suffix in {".html", ".htm", ".svg", ".js", ".vbs", ".hta"} or mime_type in {
        "text/html",
        "image/svg+xml",
        "application/javascript",
    }
    policy_profile = preview_sandbox_policy_profile(
        source_path=source_path,
        suffix=suffix,
        mime_type=mime_type,
        max_chars=max_chars,
        active_content_blocked=active_content,
    )
    source_manifest = source_preview_sandbox_manifest(policy_profile=policy_profile)
    validation_plan = build_preview_sandbox_report_grade_validation_plan(
        policy_profile=policy_profile,
        source_manifest=source_manifest,
        scope="source-preview",
    )
    return {
        "mode": "read-only-bounded-preview",
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["preview_sandbox"]],
        "executes_content": False,
        "active_content_blocked": active_content,
        "preview_sandbox_policy_profile": policy_profile,
        "source_preview_sandbox_manifest": source_manifest,
        "source_preview_sandbox_manifest_hash": source_manifest["manifest_hash"],
        "preview_sandbox_report_grade_validation_plan": validation_plan,
        "preview_sandbox_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
        "report_grade_ready_slot_count": validation_plan["ready_slot_count"],
        "report_grade_blocking_slot_count": validation_plan["blocking_slot_count"],
        "path_redaction": "display-basename-in-summary-use-full-path-only-for-authorized-source-actions",
        "max_inline_text_chars": max_chars,
        "max_structured_preview_bytes": STRUCTURED_PREVIEW_MAX_BYTES,
        "max_hex_preview_bytes": HEX_PREVIEW_MAX_BYTES,
        "external_network_access": False,
        "notes": [
            "Preview routes never execute scripts, macros, HTML, SVG, or embedded active content.",
            "Use source metadata/hash actions for verification before report inclusion.",
        ],
        "preview_sandbox_assessment": source_viewer_component_assessment(
            VIEWER_WORKFLOW_GAP_IDS["preview_sandbox"],
            "preview-sandboxing",
            [
                "preview-is-application-level-bounded-rendering-not-a-separate-os-sandbox",
                "malicious-codecs-and-office-macros-require-external-sandboxed-tooling-before-opening-originals",
                PREVIEW_SANDBOX_TRUSTED_DIFF_BLOCKER,
            ],
        ),
        "trusted_preview_sandbox_diff": {
            "status": "missing",
            "blocker_id": PREVIEW_SANDBOX_TRUSTED_DIFF_BLOCKER,
            "required_tools": sorted(PREVIEW_SANDBOX_TRUSTED_TOOLS),
        },
        "core_accuracy_gates": preview_sandbox_core_accuracy_gates(
            source_path=source_path,
            active_content_blocked=active_content,
            max_chars=max_chars,
            policy_profile=policy_profile,
            validation_plan=validation_plan,
        ),
    }


def preview_sandbox_policy_profile(
    *,
    source_path: Path,
    suffix: str,
    mime_type: str,
    max_chars: int,
    active_content_blocked: bool,
) -> dict[str, object]:
    dangerous_extension = suffix in {".html", ".htm", ".svg", ".js", ".vbs", ".hta", ".docm", ".xlsm", ".pptm"}
    return {
        "profile_version": "preview-sandbox-policy-profile-v1",
        "source_name": source_path.name,
        "source_path_sha256": hashlib.sha256(str(source_path).encode("utf-8", errors="replace")).hexdigest(),
        "suffix": suffix,
        "mime_type": mime_type,
        "dangerous_extension_detected": dangerous_extension,
        "active_content_blocked": active_content_blocked,
        "executes_content": False,
        "external_network_access": False,
        "renderer_strategy": "escaped-bounded-data-rendering",
        "original_file_opening": "download-only-user-controlled-action",
        "max_inline_text_chars": max_chars,
        "max_structured_preview_bytes": STRUCTURED_PREVIEW_MAX_BYTES,
        "max_hex_preview_bytes": HEX_PREVIEW_MAX_BYTES,
        "os_sandbox_enabled": False,
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["preview_sandbox"]],
        "commercial_claim_allowed": False,
    }


def source_preview_sandbox_manifest(*, policy_profile: Mapping[str, object]) -> dict[str, object]:
    policy = dict(policy_profile)
    row_core = {
        "source_name": str(policy.get("source_name") or ""),
        "source_path_sha256": str(policy.get("source_path_sha256") or ""),
        "suffix": str(policy.get("suffix") or ""),
        "mime_type": str(policy.get("mime_type") or ""),
        "dangerous_extension_detected": bool(policy.get("dangerous_extension_detected")),
        "active_content_blocked": bool(policy.get("active_content_blocked")),
        "executes_content": bool(policy.get("executes_content")),
        "external_network_access": bool(policy.get("external_network_access")),
        "renderer_strategy": str(policy.get("renderer_strategy") or ""),
        "original_file_opening": str(policy.get("original_file_opening") or ""),
        "os_sandbox_enabled": bool(policy.get("os_sandbox_enabled")),
    }
    row_hash = hashlib.sha256(json.dumps(row_core, sort_keys=True).encode("utf-8")).hexdigest()
    manifest_core = {
        "profile_version": "source-preview-sandbox-manifest-v1",
        "item_number": 73,
        "gap_id": VIEWER_WORKFLOW_GAP_IDS["preview_sandbox"],
        "policy_profile_hash": hashlib.sha256(json.dumps(policy, sort_keys=True).encode("utf-8")).hexdigest(),
        "source_policy_row": {**row_core, "row_hash": row_hash},
        "row_head_hash": hashlib.sha256(row_hash.encode("utf-8")).hexdigest(),
        "active_content_blocking_required": bool(policy.get("dangerous_extension_detected"))
        or bool(policy.get("active_content_blocked")),
        "no_exec_no_network_contract": {
            "executes_content": False,
            "external_network_access": False,
            "renderer_strategy": "escaped-bounded-data-rendering",
            "original_file_opening": "download-only-user-controlled-action",
        },
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["preview_sandbox"]],
        "commercial_claim_allowed": False,
        "blockers": [
            PREVIEW_SANDBOX_TRUSTED_DIFF_BLOCKER,
            "separate-os-sandbox-for-risky-codecs-macros-not-enabled",
            "browser-renderer-exploit-corpus-not-attached",
        ],
    }
    return {
        **manifest_core,
        "manifest_hash": hashlib.sha256(json.dumps(manifest_core, sort_keys=True).encode("utf-8")).hexdigest(),
    }


def build_preview_sandbox_report_grade_validation_plan(
    *,
    policy_profile: Mapping[str, object],
    source_manifest: Mapping[str, object],
    scope: str,
) -> dict[str, object]:
    policy = dict(policy_profile)
    manifest_hash = str(source_manifest.get("manifest_hash") or "")
    row_head_hash = str(source_manifest.get("row_head_hash") or "")
    policy_profile_hash = str(source_manifest.get("policy_profile_hash") or "")
    active_content_blocking_required = bool(source_manifest.get("active_content_blocking_required"))
    no_exec_contract = source_manifest.get("no_exec_no_network_contract")
    no_exec_contract_hash = hashlib.sha256(
        json.dumps(no_exec_contract if isinstance(no_exec_contract, Mapping) else {}, sort_keys=True).encode("utf-8")
    ).hexdigest()
    ready_slots: list[dict[str, object]] = [
        {
            "slot_id": "policy-profile",
            "status": "ready",
            "evidence_ref": "policy_profile_hash",
            "evidence_hash": policy_profile_hash,
            "description": "Preview policy profile records source path hash, type, caps, renderer strategy, and no-exec state.",
        },
        {
            "slot_id": "source-policy-row-hash",
            "status": "ready",
            "evidence_ref": "source_preview_sandbox_manifest.row_head_hash",
            "evidence_hash": row_head_hash,
            "description": "Source preview policy row is hashed for source-level reviewer replay.",
        },
        {
            "slot_id": "source-preview-manifest",
            "status": "ready",
            "evidence_ref": "source_preview_sandbox_manifest_hash",
            "evidence_hash": manifest_hash,
            "description": "Source preview sandbox manifest is attached to the viewer payload.",
        },
        {
            "slot_id": "no-exec-no-network-contract",
            "status": "ready",
            "evidence_ref": "no_exec_contract_hash",
            "evidence_hash": no_exec_contract_hash,
            "description": "Viewer metadata preserves no active execution and no external network access.",
        },
        {
            "slot_id": "active-content-blocking",
            "status": "ready",
            "evidence_ref": "active_content_blocking_required",
            "evidence_hash": hashlib.sha256(str(active_content_blocking_required).encode("ascii")).hexdigest(),
            "description": "Dangerous extensions and active content are flagged for blocked escaped rendering.",
        },
        {
            "slot_id": "bounded-render-caps",
            "status": "ready",
            "evidence_ref": "max_preview_caps",
            "evidence_hash": hashlib.sha256(
                json.dumps(
                    {
                        "max_inline_text_chars": int(policy.get("max_inline_text_chars") or 0),
                        "max_structured_preview_bytes": int(policy.get("max_structured_preview_bytes") or 0),
                        "max_hex_preview_bytes": int(policy.get("max_hex_preview_bytes") or 0),
                    },
                    sort_keys=True,
                ).encode("utf-8")
            ).hexdigest(),
            "description": "Inline text, structured, and hex preview caps are preserved.",
        },
    ]
    blocking_slots: list[dict[str, object]] = [
        {
            "slot_id": "os-level-renderer-sandbox",
            "status": "blocked",
            "blocker": "os-level-renderer-sandbox-required",
            "required_evidence": "platform sandbox proof for HTML/SVG/Office/media renderers and risky codecs",
        },
        {
            "slot_id": "trusted-no-exec-manifest",
            "status": "blocked",
            "blocker": PREVIEW_SANDBOX_TRUSTED_DIFF_BLOCKER,
            "required_evidence": "trusted no-exec/no-network manifest diff for source preview payloads",
        },
        {
            "slot_id": "browser-renderer-exploit-corpus",
            "status": "blocked",
            "blocker": "browser-renderer-exploit-corpus-required",
            "required_evidence": "browser/renderer exploit corpus showing no script execution or outbound network calls",
        },
        {
            "slot_id": "malicious-active-content-corpus",
            "status": "blocked",
            "blocker": "malicious-active-content-corpus-required",
            "required_evidence": "known-answer HTML/SVG/JS/Office active-content corpus with expected blocked outcomes",
        },
        {
            "slot_id": "risky-codec-macro-external-sandbox",
            "status": "blocked",
            "blocker": "risky-codec-macro-external-sandbox-required",
            "required_evidence": "external sandbox workflow for risky codecs, macros, embedded scripts, and unknown binaries",
        },
        {
            "slot_id": "browser-e2e-preview-sandbox",
            "status": "blocked",
            "blocker": "browser-e2e-preview-sandbox-required",
            "required_evidence": "browser E2E run proving preview pages do not execute active content or contact networks",
        },
    ]
    plan_core = {
        "profile_version": PREVIEW_SANDBOX_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 73,
        "gap_id": VIEWER_WORKFLOW_GAP_IDS["preview_sandbox"],
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["preview_sandbox"]],
        "scope": scope,
        "source_name": str(policy.get("source_name") or ""),
        "source_path_sha256": str(policy.get("source_path_sha256") or ""),
        "source_preview_sandbox_manifest_hash": manifest_hash,
        "policy_profile_hash": policy_profile_hash,
        "row_head_hash": row_head_hash,
        "no_exec_contract_hash": no_exec_contract_hash,
        "active_content_blocking_required": active_content_blocking_required,
        "read_only_preview": True,
        "executes_content": False,
        "external_network_access": False,
        "renderer_strategy": str(policy.get("renderer_strategy") or ""),
        "os_sandbox_enabled": bool(policy.get("os_sandbox_enabled")),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "blockers": list(PREVIEW_SANDBOX_REPORT_GRADE_BLOCKERS),
        "commercial_claim_allowed": False,
        "ready_for_court_report": False,
        "report_use_warning": "Use as bounded source preview evidence only until OS renderer sandbox and trusted no-exec corpus validation are attached.",
    }
    validation_plan_sha256 = hashlib.sha256(json.dumps(plan_core, sort_keys=True).encode("utf-8")).hexdigest()
    return {
        **plan_core,
        "validation_plan_sha256": validation_plan_sha256,
        "validation_plan_hash": validation_plan_sha256,
    }


def build_preview_sandbox_trusted_diff(
    rapid_sandbox: Mapping[str, object],
    trusted_sandbox: Mapping[str, object],
    *,
    trusted_tool: str = "no-exec-preview-manifest",
) -> dict[str, object]:
    rapid = preview_sandbox_diff_value(rapid_sandbox)
    trusted = preview_sandbox_diff_value(trusted_sandbox)
    mismatched = [
        {"field": key, "rapid": rapid.get(key), "trusted": trusted.get(key)}
        for key in sorted(set(rapid).union(trusted))
        if rapid.get(key) != trusted.get(key)
    ]
    status = "pass" if not mismatched else "fail"
    return {
        "profile": "preview-sandbox-trusted-no-exec-diff-v1",
        "item_number": 73,
        "trusted_tool": trusted_tool,
        "status": status,
        "mismatched": mismatched,
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["preview_sandbox"]],
        "commercial_claim_allowed": status == "pass",
    }


def preview_sandbox_diff_value(item: Mapping[str, object]) -> dict[str, object]:
    policy = item.get("preview_sandbox_policy_profile")
    policy_profile = policy if isinstance(policy, Mapping) else {}
    return {
        "mode": str(item.get("mode") or ""),
        "executes_content": bool(item.get("executes_content")),
        "external_network_access": bool(item.get("external_network_access")),
        "active_content_blocked": bool(item.get("active_content_blocked")),
        "max_inline_text_chars": int(item.get("max_inline_text_chars") or 0),
        "policy_profile_version": str(policy_profile.get("profile_version") or ""),
        "renderer_strategy": str(policy_profile.get("renderer_strategy") or ""),
        "os_sandbox_enabled": bool(policy_profile.get("os_sandbox_enabled")),
    }
