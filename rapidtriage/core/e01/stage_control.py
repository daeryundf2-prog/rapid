"""Failure guidance, operator runbook, and stage control contract."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path

from .contract import RESUME_REFUSED, stable_manifest_sha256

E01_FAILURE_GUIDANCE: dict[str, dict[str, object]] = {
    "missing-tool": {
        "title": "Required E01 tool is missing",
        "analyst_message": "Direct E01 extraction cannot start until libewf/Sleuth Kit tools are available.",
        "next_actions": [
            "Install a Sleuth Kit build with EWF support (native Windows builds read E01 directly), libewf/ewf-tools, or use WSL2 which provides both.",
            "Or mount/export the image read-only with a trusted forensic suite and scan the exported folder.",
        ],
    },
    "unsupported-image": {
        "title": "Unsupported or missing E01 input",
        "analyst_message": "The selected path is not a readable E01/Ex01 image.",
        "next_actions": [
            "Confirm the path exists and has a supported .E01 or .Ex01 suffix.",
            "For split EWF sets, keep all segments together and select the first image segment.",
        ],
    },
    "encrypted-volume": {
        "title": "Encrypted or locked volume suspected",
        "analyst_message": "The image may contain an encrypted volume that needs a lawful unlock workflow before filesystem recovery.",
        "next_actions": [
            "Record the encryption indicator in case notes.",
            "Unlock or export the decrypted filesystem with an authorized forensic workflow, then scan that folder.",
        ],
    },
    "corrupt-image": {
        "title": "Corrupt or damaged image suspected",
        "analyst_message": "The image or exposed raw stream appears damaged, truncated, or unreadable.",
        "next_actions": [
            "Run ewfverify or the acquisition tool's validation workflow and preserve the transcript.",
            "Try a trusted forensic suite export and attach the export log if direct recovery fails.",
        ],
    },
    "unsupported-filesystem": {
        "title": "Unsupported filesystem or volume layout",
        "analyst_message": "RapidForensic did not find a supported filesystem partition for direct recovery.",
        "next_actions": [
            "Review the partition table manually and confirm the correct start sector.",
            "If the filesystem is unsupported, export the filesystem with a trusted tool and scan the exported folder.",
        ],
    },
    "partition-ambiguity": {
        "title": "Partition selection needs analyst review",
        "analyst_message": "RapidForensic could not confidently select a supported filesystem partition.",
        "next_actions": [
            "Review the partition table with mmls or a trusted forensic suite.",
            "Retry with --e01-partition-start-sector when the correct filesystem start sector is known.",
        ],
    },
    "permission": {
        "title": "Permission or mount access problem",
        "analyst_message": "The workstation could not access the image, mount point, or recovered output path.",
        "next_actions": [
            "Check filesystem permissions and confirm the output directory is writable.",
            "On macOS/Linux, verify FUSE/libewf permissions; on Windows, a Sleuth Kit build with EWF support can read the image directly, otherwise use WSL2 or a trusted export.",
        ],
    },
    "resume-refused": {
        "title": "이어서 처리하지 않았습니다",
        "analyst_message": "앞 처리의 준비 자료를 그대로 쓸 수 없어 멈췄습니다. 결과가 섞이지 않게 아무것도 새로 읽지 않았습니다.",
        "next_actions": ["아래 까닭을 없앤 뒤 다시 이어서 처리하거나, 새 결과 폴더에 처음부터 처리하세요."],
    },
    "external-tool-failure": {
        "title": "External forensic tool failed",
        "analyst_message": "libewf or Sleuth Kit returned an error during mount, partition enumeration, or recovery.",
        "next_actions": [
            "Review the captured command history and stderr in the E01 output JSON.",
            "Validate the image with a trusted tool and retry using a mounted/exported folder if needed.",
        ],
    },
}


def e01_failure_guidance(message: str) -> dict[str, object]:
    lowered = message.lower()
    if message.startswith(RESUME_REFUSED):
        category = "resume-refused"
    elif "requires external tools" in lowered or "missing e01 tools" in lowered:
        category = "missing-tool"
    elif any(token in lowered for token in ("bitlocker", "encrypted", "locked volume", "decrypt")):
        category = "encrypted-volume"
    elif any(token in lowered for token in ("corrupt", "damaged", "truncated", "checksum", "bad sector", "read error")):
        category = "corrupt-image"
    elif any(token in lowered for token in ("unsupported filesystem", "supported filesystem", "unsupported fs", "unsupported volume")):
        category = "unsupported-filesystem"
    elif any(token in lowered for token in ("could not find", "requested partition", "partition start sector")):
        category = "partition-ambiguity"
    elif "not found" in lowered or "unsupported e01 image extension" in lowered:
        category = "unsupported-image"
    elif any(token in lowered for token in ("permission", "operation not permitted", "access denied")):
        category = "permission"
    else:
        category = "external-tool-failure"
    profile = E01_FAILURE_GUIDANCE[category]
    return {
        "profile_version": "e01-failure-guidance-v1",
        "category": category,
        "title": profile["title"],
        "analyst_message": profile["analyst_message"],
        "next_actions": list(profile["next_actions"]),
        "raw_error": message,
    }


def build_e01_operator_runbook(
    source_path: Path,
    *,
    direct_extract_ready: bool,
    blocked_reason: str = "",
    partition_start_sector: int | None = None,
    output_dir_hint: str = "./rapidtriage-run-e01",
    mode: str = "hacking",
) -> dict[str, object]:
    source_text = str(source_path)
    partition_arg = (
        f" --e01-partition-start-sector {partition_start_sector}"
        if partition_start_sector is not None
        else ""
    )
    run_command = (
        f"rapidtriage run {json.dumps(source_text)} --mode {mode} "
        f"--output-dir {output_dir_hint}{partition_arg} --resume"
    )
    return {
        "profile_version": "windows11-e01-operator-runbook-v1",
        "goal": "Move one Windows 11 E01/Ex01 case from input selection through extraction, analysis, search, review, and report export.",
        "direct_extract_ready": direct_extract_ready,
        "blocked_reason": blocked_reason,
        "recommended_commands": {
            "preflight": f"rapidtriage evidence {json.dumps(source_text)} --json --output {output_dir_hint}/rapidtriage-evidence-preflight.json",
            "run": run_command,
            "review": f"rapidtriage web --root {output_dir_hint}",
        },
        "gui_flow": [
            {
                "step": 1,
                "label": "Select E01/Ex01",
                "user_action": "Select the first EWF segment; keep all E01/E02/... or Ex01/Ex02/... segments in the same folder.",
                "success_evidence": "segment_set_profile shows selected_is_first_segment=true and no missing segment warnings.",
            },
            {
                "step": 2,
                "label": "Dependency check",
                "user_action": "Confirm ewfmount, mmls, and tsk_recover are available, or switch to trusted export folder input.",
                "success_evidence": "preflight_summary.status is ready or ready-version-unverified.",
            },
            {
                "step": 3,
                "label": "Partition selection",
                "user_action": "Use automatic largest supported Windows filesystem first, or enter a verified mmls start sector.",
                "success_evidence": "partition_selection.selected_start_sector is recorded with requested/recommended sector provenance.",
            },
            {
                "step": 4,
                "label": "Read-only extraction",
                "user_action": "Recover to the run output stage; never write into the source image folder.",
                "success_evidence": "rapidtriage-e01.json records command_history and recovered_root_manifest hashes.",
            },
            {
                "step": 5,
                "label": "Artifact analysis",
                "user_action": "Run Windows artifact collectors, file/document indexing, timeline, and indicators from the extracted root.",
                "success_evidence": "run summary contains manifest/docs/files/artifacts/timeline/indicators outputs.",
            },
            {
                "step": 6,
                "label": "Search, review, report",
                "user_action": "Search globally, open source viewers, tag evidence, then export reviewed report candidates.",
                "success_evidence": "report/export items preserve source hashes, parser versions, offsets or source locators, and review status.",
            },
        ],
        "expected_outputs": [
            "rapidtriage-evidence-preflight.json",
            "rapidtriage-e01.json",
            "rapidtriage-run-summary.json",
            "rapidtriage-run-report.md",
            "rapidtriage-case.db when web/review workflow is used",
        ],
        "large_case_controls": [
            "Use --resume so extraction and analysis can continue after interruption.",
            "Use --max-file-count and --max-extract-size-bytes for first-pass triage on very large evidence.",
            "Use the web result table cursor/virtualized views instead of opening full raw JSON for review.",
        ],
        "report_limitations": [
            "Direct E01 support orchestrates libewf and Sleuth Kit; it is not a native commercial-grade EWF parser.",
            "Encrypted, malformed, corrupt, or deleted filesystem claims require trusted-tool comparison and known-answer validation.",
        ],
    }


def build_image_stage_control_contract(
    *,
    source_kind: str,
    stage_dir: Path | str | None,
    checkpoint_path: Path | str | None = None,
    resume_status: Mapping[str, object] | None = None,
    stages: Sequence[Mapping[str, object]] | None = None,
    failure_category: str | None = None,
    failure_guidance: Mapping[str, object] | None = None,
    checkpoint_supported: bool = True,
    resume_supported: bool = True,
    run_id_token: str = "<run-id>",
) -> dict[str, object]:
    stage_rows = []
    for index, stage in enumerate(stages or [], start=1):
        if not isinstance(stage, Mapping):
            continue
        evidence = stage.get("evidence")
        stage_rows.append(
            {
                "index": index,
                "id": str(stage.get("id") or stage.get("label") or f"stage-{index}"),
                "label": str(stage.get("label") or stage.get("id") or f"Stage {index}"),
                "status": str(stage.get("status") or "pending"),
                "evidence_present": bool(evidence),
            }
        )
    resume = dict(resume_status or {})
    checkpoint_text = str(checkpoint_path) if checkpoint_path else str(resume.get("checkpoint_path") or "")
    failed_stages = [
        str(row["id"])
        for row in stage_rows
        if row["status"] in {"failed", "blocked", "canceled"}
    ]
    if resume.get("failed_stages"):
        failed_stages = sorted(set(failed_stages + [str(item) for item in resume.get("failed_stages") or []]))
    completed_stages = [
        str(row["id"])
        for row in stage_rows
        if row["status"] in {"complete", "completed", "ready", "ready-after-extraction", "ready-after-analysis"}
    ]
    if resume.get("completed_stages"):
        completed_stages = sorted(set(completed_stages + [str(item) for item in resume.get("completed_stages") or []]))
    category = str(failure_category or (failure_guidance or {}).get("category") or "")
    control_status = "failed-stage-present" if failed_stages else ("resume-ready" if resume.get("resume_ready") else "controls-ready")
    payload: dict[str, object] = {
        "profile_version": "image-stage-control-contract-v1",
        "qc_prep_item": 4,
        "source_kind": source_kind,
        "stage_dir": str(stage_dir or ""),
        "status": control_status,
        "stage_count": len(stage_rows),
        "stage_rows": stage_rows,
        "checkpoint": {
            "supported": checkpoint_supported,
            "path": checkpoint_text,
            "exists": bool(resume.get("checkpoint_exists")),
            "resume_ready": bool(resume.get("resume_ready")),
            "completed": bool(resume.get("completed")),
            "resumed_from_checkpoint": bool(resume.get("resumed_from_checkpoint")),
            "sidecar_required_for_report": checkpoint_supported,
        },
        "resume": {
            "supported": resume_supported,
            "cli_flag": "--resume",
            "completed_stages": completed_stages,
            "failed_stages": failed_stages,
            "reuse_reasons": list(resume.get("reuse_reasons") or []),
            "warning": str(resume.get("resume_warning") or ""),
        },
        "cancel_retry": {
            "cancel_supported": True,
            "retry_supported_for": ["failed", "canceled"],
            "cancel_route": f"/api/runs/{run_id_token}/cancel",
            "retry_route": f"/api/runs/{run_id_token}/retry",
            "running_cancel_policy": "cooperative-stage-boundary",
            "partial_output_policy": "preserve-stage-output-and-record-warning",
        },
        "failure_classification": {
            "category": category or "none",
            "known_categories": sorted(E01_FAILURE_GUIDANCE),
            "guidance_title": str((failure_guidance or {}).get("title") or ""),
            "retry_after_fix": bool(category),
        },
        "validation_evidence_required": [
            "stage checkpoint or explicit no-checkpoint limitation",
            "resume decision with completed/failed stage list",
            "cancel/retry transition log from web job API when used",
            "failure category and operator guidance for blocked stages",
        ],
        "commercial_blockers": [
            "long-running-cancel-under-load-validation-required",
            "trusted-checkpoint-resume-diff-required",
            "partial-output-cleanup-validation-required",
        ],
    }
    payload["manifest_sha256"] = stable_manifest_sha256(payload)
    return payload
