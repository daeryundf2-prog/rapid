"""Terabyte stress-test plan: scenarios, manifests, validation plan and rendering."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..docs import write_result
from ..forensic_accuracy import build_accuracy_gate
from ..validation_state import move_unrecorded_slots, not_validated
from .claims import performance_commercial_uplift_evidence
from .constants import (
    DEFAULT_STRESS_SIZE_TB,
    FUNCTIONAL_SCALE_BATCH_ID,
    STRESS_NATIVE_CAPABILITIES,
    STRESS_REPORT_GRADE_BLOCKERS,
    STRESS_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    STRESS_TEST_GAP_ID,
    STRESS_TRUSTED_DIFF_BLOCKER_67,
    BenchmarkError,
    now_iso,
)


def build_stress_test_plan(
    *,
    output_dir: Path,
    evidence_sizes_tb: tuple[int, ...] = DEFAULT_STRESS_SIZE_TB,
    expected_throughput_mb_s: float = 80.0,
    overwrite: bool = False,
) -> dict[str, object]:
    output_dir = output_dir.expanduser().resolve()
    if output_dir.exists() and any(output_dir.iterdir()) and not overwrite:
        raise BenchmarkError(f"stress-plan output directory is not empty: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)
    if expected_throughput_mb_s <= 0:
        raise BenchmarkError("expected_throughput_mb_s must be greater than zero")

    scenarios = [
        build_stress_scenario(size_tb=size_tb, expected_throughput_mb_s=expected_throughput_mb_s)
        for size_tb in evidence_sizes_tb
    ]
    failure_thresholds = {
        "parser_crash_rate_percent": 0.1,
        "unhandled_exception_count": 0,
        "minimum_output_disk_free_percent": 15,
        "max_memory_percent_of_host": 70,
        "max_single_parser_stall_minutes": 30,
    }
    json_path = output_dir / "rapidtriage-stress-plan.json"
    markdown_path = output_dir / "rapidtriage-stress-plan.md"
    evidence_capture_profile = build_stress_evidence_capture_profile(
        scenarios=scenarios,
        failure_thresholds=failure_thresholds,
    )
    hardware_scale_manifest = build_hardware_scale_evidence_manifest(
        scenarios=scenarios,
        failure_thresholds=failure_thresholds,
        evidence_capture_profile=evidence_capture_profile,
    )
    stress_execution_manifest = build_stress_execution_proof_manifest(
        scenarios=scenarios,
        failure_thresholds=failure_thresholds,
        evidence_capture_profile=evidence_capture_profile,
        hardware_scale_manifest=hardware_scale_manifest,
        stress_json_path=json_path,
        stress_markdown_path=markdown_path,
    )
    stress_validation_plan = build_stress_test_validation_plan(
        scenarios=scenarios,
        failure_thresholds=failure_thresholds,
        evidence_capture_profile=evidence_capture_profile,
        hardware_scale_manifest=hardware_scale_manifest,
        stress_execution_manifest=stress_execution_manifest,
    )
    payload: dict[str, object] = {
        "command": "stress-plan",
        "generated_at": now_iso(),
        "output_dir": str(output_dir),
        "options": {
            "evidence_sizes_tb": list(evidence_sizes_tb),
            "expected_throughput_mb_s": expected_throughput_mb_s,
        },
        "summary": {
            "scenario_count": len(scenarios),
            "largest_size_tb": max(evidence_sizes_tb) if evidence_sizes_tb else 0,
            "requires_real_validation": True,
            "commercial_gap_ids": [STRESS_TEST_GAP_ID],
            "commercial_grade_ready": False,
        },
        "stress_native_capabilities": dict(STRESS_NATIVE_CAPABILITIES),
        "hardware_scale_evidence_manifest": hardware_scale_manifest,
        "hardware_scale_evidence_manifest_hash": hardware_scale_manifest["manifest_hash"],
        "stress_execution_proof_manifest": stress_execution_manifest,
        "stress_execution_proof_manifest_hash": stress_execution_manifest["manifest_hash"],
        "stress_report_grade_validation_plan": stress_validation_plan,
        "stress_report_grade_validation_plan_hash": stress_validation_plan["validation_plan_hash"],
        "report_grade_ready_slot_count": stress_validation_plan["ready_slot_count"],
        "report_grade_blocking_slot_count": stress_validation_plan["blocking_slot_count"],
        "functional_priority_profile": stress_functional_profile(
            scenarios=scenarios,
            hardware_scale_manifest=hardware_scale_manifest,
            stress_execution_manifest=stress_execution_manifest,
            validation_plan=stress_validation_plan,
        ),
        "stress_test_assessment": stress_test_assessment(scenarios=scenarios, validation_plan=stress_validation_plan),
        "evidence_capture_profile": evidence_capture_profile,
        "commercial_uplift_evidence": performance_commercial_uplift_evidence(
            item_number=67,
            validation_ids=[
                "TB-scale scenarios emitted",
                "resource caps specified",
                "required evidence bundle listed",
                "failure thresholds specified",
                "stress report-grade validation plan emitted",
            ],
            large_data_controls=[
                "1TB/5TB/10TB runbook scenarios include wall-clock and output reserve estimates",
                "memory, preview, SQLite, and inline-search caps are written per scenario",
                "stop thresholds require parser crash, disk free, memory, and stall tracking",
                "required evidence bundle lists hashes, checkpoints, warnings, and known-answer samples",
                "stress execution proof manifest records required run-log artifacts and unattached execution status",
                "stress report-grade validation plan records ready evidence slots and external blocking slots",
            ],
            external_validation=[
                "actual 1TB-10TB hardware stress runs",
                "bottleneck traces and independent reproduction logs",
                "trusted run-log manifest for each TB scenario",
                STRESS_TRUSTED_DIFF_BLOCKER_67,
            ],
        ),
        "core_accuracy_gates": stress_core_accuracy_gates(
            scenarios=scenarios,
            hardware_scale_manifest=hardware_scale_manifest,
            stress_execution_manifest=stress_execution_manifest,
            validation_plan=stress_validation_plan,
        ),
        "scenarios": scenarios,
        "runbook": [
            "Run on a write-blocked copy or mounted read-only extraction root; never mutate source evidence.",
            "Capture hardware profile, OS version, dependency versions, evidence hash, and output volume free space before start.",
            "Enable resume/checkpoint mode and record every parser crash, retry, cancellation, and skipped file.",
            "Stop the run if memory exceeds the cap, output disk drops below reserve, or parser failures exceed the threshold.",
            "Publish the completed benchmark JSON, stress plan, validation package, and representative known-answer checks together.",
        ],
        "failure_thresholds": failure_thresholds,
        "outputs": {
            "json": str(json_path),
            "markdown": str(markdown_path),
        },
    }
    write_result(payload, json_path)
    markdown_path.write_text(render_stress_plan_markdown(payload), encoding="utf-8")
    return payload


def build_stress_scenario(*, size_tb: int, expected_throughput_mb_s: float) -> dict[str, object]:
    size_bytes = size_tb * 1024**4
    expected_seconds = size_bytes / (expected_throughput_mb_s * 1024 * 1024)
    return {
        "size_tb": size_tb,
        "size_bytes": size_bytes,
        "expected_wall_clock_hours": round(expected_seconds / 3600, 2),
        "recommended_output_free_tb": round(size_tb * 0.25, 2),
        "checkpoint_interval_minutes": 15 if size_tb <= 1 else 30,
        "parser_batch_size_hint": 5000 if size_tb <= 1 else 2000,
        "resource_caps": {
            "memory_percent_of_host": 70,
            "preview_max_bytes": 4096,
            "sqlite_row_preview_limit": 10,
            "max_single_file_inline_search_mb": 50,
        },
        "required_evidence": [
            "source hash manifest",
            "run summary JSON",
            "benchmark JSON/Markdown",
            "crash report directory",
            "parser warning inventory",
            "validation known-answer sample",
        ],
        "commercial_gap_ids": [STRESS_TEST_GAP_ID],
        "validation_status": "runbook-generated-real-hardware-run-required",
        "run_log_template": build_stress_run_log_template(size_tb=size_tb),
        "commercial_uplift_evidence": performance_commercial_uplift_evidence(
            item_number=67,
            validation_ids=["TB-scale scenarios emitted", "resource caps specified", "required evidence bundle listed"],
            large_data_controls=[
                f"{size_tb}TB scenario size and estimated wall-clock are explicit",
                "checkpoint interval and parser batch-size hints are explicit",
                "resource caps and required evidence are attached to this scenario",
            ],
            external_validation=[
                "execute this scenario on real evidence hardware before commercial claims",
                STRESS_TRUSTED_DIFF_BLOCKER_67,
            ],
        ),
    }


def build_stress_run_log_template(*, size_tb: int) -> dict[str, object]:
    return {
        "profile_version": "stress-run-log-template-v1",
        "commercial_gap_ids": [STRESS_TEST_GAP_ID],
        "size_tb": size_tb,
        "required_fields": [
            "run_id",
            "operator",
            "hardware_profile_sha256",
            "source_hash_manifest_sha256",
            "started_at",
            "completed_at",
            "wall_clock_seconds",
            "peak_memory_bytes",
            "output_size_bytes",
            "parser_crash_count",
            "retry_count",
            "cancel_count",
            "checkpoint_count",
            "known_answer_sample_status",
        ],
        "telemetry_samples": [
            "timestamp",
            "stage",
            "processed_bytes",
            "rss_bytes",
            "output_free_bytes",
            "active_parser",
            "warning_count",
            "error_count",
        ],
        "required_artifacts": [
            "rapidtriage-run-summary.json",
            "rapidtriage-benchmark.json",
            "rapidtriage-stress-plan.json",
            "source-hash-manifest.json",
            "checkpoint-manifest.json",
            "parser-warning-inventory.json",
            "crash-report-directory",
            "known-answer-sample-report.json",
        ],
        "report_use_warning": "Populate this run-log template during the real hardware stress run; the generated template alone is not execution evidence.",
    }


def build_stress_evidence_capture_profile(
    *,
    scenarios: Sequence[Mapping[str, object]],
    failure_thresholds: Mapping[str, object],
) -> dict[str, object]:
    required_artifacts = sorted(
        {
            str(item)
            for scenario in scenarios
            for item in (
                scenario.get("run_log_template", {}).get("required_artifacts", [])
                if isinstance(scenario.get("run_log_template"), Mapping)
                else []
            )
        }
    )
    telemetry_fields = sorted(
        {
            str(item)
            for scenario in scenarios
            for item in (
                scenario.get("run_log_template", {}).get("telemetry_samples", [])
                if isinstance(scenario.get("run_log_template"), Mapping)
                else []
            )
        }
    )
    return {
        "profile_version": "stress-evidence-capture-profile-v1",
        "commercial_gap_ids": [STRESS_TEST_GAP_ID],
        "scenario_count": len(scenarios),
        "required_artifacts": required_artifacts,
        "telemetry_fields": telemetry_fields,
        "failure_thresholds": dict(failure_thresholds),
        "trusted_run_log_manifest_attached": False,
        "trusted_diff_blocker": STRESS_TRUSTED_DIFF_BLOCKER_67,
        "capture_status": "template-ready-real-run-required",
        "report_use_warning": "Archive all required artifacts, telemetry samples, and threshold pass/fail results before claiming TB-scale validation.",
    }


def build_hardware_scale_evidence_manifest(
    *,
    scenarios: Sequence[Mapping[str, object]],
    failure_thresholds: Mapping[str, object],
    evidence_capture_profile: Mapping[str, object],
) -> dict[str, object]:
    scenario_rows = [
        {
            "size_tb": int(scenario.get("size_tb") or 0),
            "size_bytes": int(scenario.get("size_bytes") or 0),
            "expected_wall_clock_hours": scenario.get("expected_wall_clock_hours"),
            "required_evidence_count": len(scenario.get("required_evidence", []))
            if isinstance(scenario.get("required_evidence"), list)
            else 0,
            "run_log_template_profile": str(
                scenario.get("run_log_template", {}).get("profile_version")
                if isinstance(scenario.get("run_log_template"), Mapping)
                else ""
            ),
        }
        for scenario in scenarios
    ]
    manifest_core = {
        "profile_version": "hardware-scale-evidence-manifest-v1",
        "item_number": 35,
        "gap_id": "#35",
        "commercial_gap_ids": [STRESS_TEST_GAP_ID],
        "scenario_count": len(scenario_rows),
        "largest_size_tb": max((row["size_tb"] for row in scenario_rows), default=0),
        "scenario_rows": scenario_rows,
        "failure_thresholds_hash": hashlib.sha256(
            json.dumps(dict(failure_thresholds), sort_keys=True).encode("utf-8")
        ).hexdigest(),
        "evidence_capture_profile_hash": hashlib.sha256(
            json.dumps(dict(evidence_capture_profile), sort_keys=True).encode("utf-8")
        ).hexdigest(),
        "actual_hardware_run_attached": False,
        "independent_reproduction_logs_attached": False,
        "trusted_run_log_manifest_attached": False,
        "commercial_claim_allowed": False,
    }
    return {
        **manifest_core,
        "manifest_hash": hashlib.sha256(json.dumps(manifest_core, sort_keys=True).encode("utf-8")).hexdigest(),
    }


def build_stress_execution_proof_manifest(
    *,
    scenarios: Sequence[Mapping[str, object]],
    failure_thresholds: Mapping[str, object],
    evidence_capture_profile: Mapping[str, object],
    hardware_scale_manifest: Mapping[str, object],
    stress_json_path: Path,
    stress_markdown_path: Path,
) -> dict[str, object]:
    run_log_rows = []
    for scenario in scenarios:
        template = scenario.get("run_log_template") if isinstance(scenario.get("run_log_template"), Mapping) else {}
        run_log_rows.append(
            {
                "size_tb": int(scenario.get("size_tb") or 0),
                "size_bytes": int(scenario.get("size_bytes") or 0),
                "run_log_template_hash": hashlib.sha256(
                    json.dumps(dict(template), sort_keys=True).encode("utf-8")
                ).hexdigest(),
                "required_field_count": len(template.get("required_fields", [])) if isinstance(template.get("required_fields"), list) else 0,
                "required_artifact_count": len(template.get("required_artifacts", [])) if isinstance(template.get("required_artifacts"), list) else 0,
                "telemetry_field_count": len(template.get("telemetry_samples", [])) if isinstance(template.get("telemetry_samples"), list) else 0,
                "execution_status": "real-run-not-attached",
                "commercial_gap_ids": [STRESS_TEST_GAP_ID],
            }
        )
    manifest_core: dict[str, object] = {
        "profile_version": "stress-execution-proof-manifest-v1",
        "item_number": 67,
        "commercial_gap_ids": [STRESS_TEST_GAP_ID],
        "scenario_count": len(run_log_rows),
        "largest_size_tb": max((row["size_tb"] for row in run_log_rows), default=0),
        "run_log_rows": run_log_rows,
        "run_log_rows_hash": hashlib.sha256(json.dumps(run_log_rows, sort_keys=True).encode("utf-8")).hexdigest(),
        "failure_thresholds_hash": hashlib.sha256(
            json.dumps(dict(failure_thresholds), sort_keys=True).encode("utf-8")
        ).hexdigest(),
        "evidence_capture_profile_hash": hashlib.sha256(
            json.dumps(dict(evidence_capture_profile), sort_keys=True).encode("utf-8")
        ).hexdigest(),
        "hardware_scale_manifest_hash": str(hardware_scale_manifest.get("manifest_hash") or ""),
        "evidence_paths": {
            "stress_plan_json": str(stress_json_path),
            "stress_plan_markdown": str(stress_markdown_path),
        },
        "actual_hardware_run_attached": False,
        "trusted_run_log_manifest_attached": False,
        "independent_reproduction_logs_attached": False,
        "blockers": [
            "actual-1tb-10tb-hardware-runs-and-bottleneck-logs-remain-required",
            "trusted-run-log-manifest-required",
            STRESS_TRUSTED_DIFF_BLOCKER_67,
        ],
        "commercial_claim_allowed": False,
        "report_use_warning": "This manifest proves the stress runbook and required evidence contract only; it is not proof that TB-scale evidence was processed.",
    }
    return {
        **manifest_core,
        "manifest_hash": hashlib.sha256(json.dumps(manifest_core, sort_keys=True).encode("utf-8")).hexdigest(),
    }


def build_stress_test_validation_plan(
    *,
    scenarios: Sequence[Mapping[str, object]],
    failure_thresholds: Mapping[str, object],
    evidence_capture_profile: Mapping[str, object],
    hardware_scale_manifest: Mapping[str, object],
    stress_execution_manifest: Mapping[str, object],
) -> dict[str, object]:
    scenario_sizes = [int(scenario.get("size_tb") or 0) for scenario in scenarios]
    ready_slots = [
        {
            "id": "stress-tb-scale-scenarios",
            "status": "ready",
            "evidence": "1TB/5TB/10TB-style scenarios include size, expected wall clock, output reserve, and checkpoint interval.",
            "evidence_hash": hashlib.sha256(
                json.dumps(
                    [
                        {
                            "size_tb": scenario.get("size_tb"),
                            "size_bytes": scenario.get("size_bytes"),
                            "checkpoint_interval_minutes": scenario.get("checkpoint_interval_minutes"),
                            "expected_wall_clock_hours": scenario.get("expected_wall_clock_hours"),
                        }
                        for scenario in scenarios
                    ],
                    sort_keys=True,
                ).encode("utf-8")
            ).hexdigest(),
        },
        {
            "id": "stress-resource-caps-and-thresholds",
            "status": "ready",
            "evidence": "Memory, disk, parser crash, stall, and output reserve thresholds are declared.",
            "evidence_hash": hashlib.sha256(json.dumps(dict(failure_thresholds), sort_keys=True).encode("utf-8")).hexdigest(),
        },
        {
            "id": "stress-required-evidence-bundle",
            "status": "ready",
            "evidence": "Required run artifacts and telemetry fields are enumerated for each hardware run.",
            "evidence_hash": hashlib.sha256(
                json.dumps(dict(evidence_capture_profile), sort_keys=True).encode("utf-8")
            ).hexdigest(),
        },
        {
            "id": "stress-hardware-scale-manifest",
            "status": "ready",
            "evidence": "Hardware-scale evidence manifest binds scenario rows and capture profile.",
            "evidence_hash": str(hardware_scale_manifest.get("manifest_hash") or ""),
        },
        {
            "id": "stress-execution-proof-manifest",
            "status": "ready",
            "evidence": "Execution proof manifest preserves run-log templates and explicitly marks real runs unattached.",
            "evidence_hash": str(stress_execution_manifest.get("manifest_hash") or ""),
        },
        {
            "id": "stress-run-log-templates",
            "status": "ready",
            "evidence": "Per-scenario run-log templates require wall clock, memory, output size, crash/retry/cancel, checkpoint, and known-answer status.",
            "evidence_hash": str(stress_execution_manifest.get("run_log_rows_hash") or ""),
        },
    ]
    blocking_slots = [
        {
            "id": "stress-1tb-hardware-run",
            "status": "external-evidence-required",
            "blocker": "actual-1tb-hardware-run-required",
            "required_artifacts": ["completed run log", "source hash manifest", "resource telemetry", "known-answer sample"],
        },
        {
            "id": "stress-5tb-hardware-run",
            "status": "external-evidence-required",
            "blocker": "actual-5tb-hardware-run-required",
            "required_artifacts": ["completed run log", "source hash manifest", "resource telemetry", "known-answer sample"],
        },
        {
            "id": "stress-10tb-hardware-run",
            "status": "external-evidence-required",
            "blocker": "actual-10tb-hardware-run-required",
            "required_artifacts": ["completed run log", "source hash manifest", "resource telemetry", "known-answer sample"],
        },
        {
            "id": "stress-trusted-run-log-manifest",
            "status": "external-evidence-required",
            "blocker": "trusted-run-log-manifest-required",
            "required_artifacts": ["signed run-log manifest", "threshold pass/fail summary"],
        },
        {
            "id": "stress-bottleneck-trace",
            "status": "external-evidence-required",
            "blocker": "bottleneck-trace-required",
            "required_artifacts": ["CPU/IO/memory telemetry", "parser-stage duration profile"],
        },
        {
            "id": "stress-independent-reproduction-log",
            "status": "external-evidence-required",
            "blocker": "independent-reproduction-log-required",
            "required_artifacts": ["second-lab run log", "result hash comparison", "reviewer signoff"],
        },
    ]
    move_unrecorded_slots(ready_slots, blocking_slots)
    plan_core: dict[str, object] = {
        "profile_version": STRESS_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 67,
        "commercial_gap_ids": [STRESS_TEST_GAP_ID],
        "scenario_sizes_tb": scenario_sizes,
        "scenario_count": len(scenarios),
        "largest_size_tb": max(scenario_sizes, default=0),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "blockers": list(STRESS_REPORT_GRADE_BLOCKERS),
        "hardware_scale_manifest_hash": str(hardware_scale_manifest.get("manifest_hash") or ""),
        "stress_execution_proof_manifest_hash": str(stress_execution_manifest.get("manifest_hash") or ""),
        "commercial_claim_allowed": False,
        "report_use_warning": "This plan proves the stress run contract and required evidence only; it is not proof that terabyte-scale evidence was processed.",
    }
    return {
        **plan_core,
        "validation_plan_hash": hashlib.sha256(json.dumps(plan_core, sort_keys=True).encode("utf-8")).hexdigest(),
    }


def stress_functional_profile(
    *,
    scenarios: Sequence[Mapping[str, object]],
    hardware_scale_manifest: Mapping[str, object],
    stress_execution_manifest: Mapping[str, object],
    validation_plan: Mapping[str, object],
) -> dict[str, object]:
    return {
        "batch_id": FUNCTIONAL_SCALE_BATCH_ID,
        "item_number": 35,
        "gap_id": "#35",
        "component": "hardware-scale-evidence",
        "status": "runbook-generated-real-hardware-evidence-required",
        "implemented": True,
        "usable": True,
        **not_validated(),
        "ready_for_commercial_claim": False,
        "controls": {
            "scenario_sizes_tb": [scenario.get("size_tb") for scenario in scenarios],
            "scenario_count": len(scenarios),
            "largest_size_tb": max((int(scenario.get("size_tb") or 0) for scenario in scenarios), default=0),
            "resource_caps_defined": all(bool(scenario.get("resource_caps")) for scenario in scenarios),
            "required_evidence_defined": all(bool(scenario.get("required_evidence")) for scenario in scenarios),
            "hardware_scale_manifest_hash": str(hardware_scale_manifest.get("manifest_hash") or ""),
            "evidence_capture_profile_hash": str(hardware_scale_manifest.get("evidence_capture_profile_hash") or ""),
            "stress_execution_proof_manifest_hash": str(stress_execution_manifest.get("manifest_hash") or ""),
            "stress_report_grade_validation_plan_hash": str(validation_plan.get("validation_plan_hash") or ""),
            "stress_run_log_row_count": int(stress_execution_manifest.get("scenario_count") or 0),
            "report_grade_ready_slot_count": int(validation_plan.get("ready_slot_count") or 0),
            "report_grade_blocking_slot_count": int(validation_plan.get("blocking_slot_count") or 0),
            "actual_hardware_run_attached": False,
        },
        "blockers": [
            STRESS_TRUSTED_DIFF_BLOCKER_67,
            "actual-1tb-5tb-10tb-run-logs-not-attached",
            "hardware-profile-and-bottleneck-traces-not-attached",
            "independent-reproduction-logs-not-attached",
        ],
        "validation_evidence": [
            "stress-plan-json-emits-functional-priority-profile",
            "unit-test-asserts-stress-profile-contract",
        ],
    }


def stress_test_assessment(
    *,
    scenarios: list[dict[str, object]],
    validation_plan: Mapping[str, object] | None = None,
) -> dict[str, object]:
    return {
        "component": "1tb-10tb-evidence-stress-test",
        "status": "stress-runbook-generated-real-validation-required",
        "commercial_gap_ids": [STRESS_TEST_GAP_ID],
        "scenario_sizes_tb": [scenario.get("size_tb") for scenario in scenarios],
        "stress_report_grade_validation_plan_hash": str((validation_plan or {}).get("validation_plan_hash") or ""),
        "report_grade_ready_slot_count": int((validation_plan or {}).get("ready_slot_count") or 0),
        "report_grade_blocking_slot_count": int((validation_plan or {}).get("blocking_slot_count") or 0),
        "ready_for_court_report": False,
        "blockers": [
            "stress-plan-does-not-generate-or-process-terabytes-of-evidence",
            "actual-1tb-10tb-hardware-runs-and-bottleneck-logs-remain-required",
            "independent-reproduction-logs-are-required-before-commercial-claims",
            STRESS_TRUSTED_DIFF_BLOCKER_67,
        ],
        "recommended_validation": [
            "Run the generated runbook on representative hardware with read-only evidence and resume enabled.",
            "Archive crash logs, checkpoint files, output hashes, resource telemetry, and known-answer validation samples.",
        ],
        "commercial_uplift_evidence": performance_commercial_uplift_evidence(
            item_number=67,
            validation_ids=["TB-scale scenarios emitted", "real-hardware validation warning"],
            large_data_controls=[
                "scenario sizes are recorded",
                "resource caps and stop thresholds are operator-visible",
            ],
            external_validation=["actual 1TB-10TB run logs remain required"],
        ),
        "core_accuracy_gates": stress_core_accuracy_gates(scenarios=scenarios, validation_plan=validation_plan),
    }


def stress_core_accuracy_gates(
    *,
    scenarios: Sequence[Mapping[str, object]],
    hardware_scale_manifest: Mapping[str, object] | None = None,
    stress_execution_manifest: Mapping[str, object] | None = None,
    validation_plan: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = ["real-hardware validation warning"]
    if scenarios:
        satisfied.append("TB-scale scenarios emitted")
    if any(scenario.get("resource_caps") for scenario in scenarios):
        satisfied.append("resource caps specified")
    if any(scenario.get("required_evidence") for scenario in scenarios):
        satisfied.append("required evidence bundle listed")
    if any(isinstance(scenario.get("run_log_template"), Mapping) for scenario in scenarios):
        satisfied.append("run-log template emitted")
    if hardware_scale_manifest:
        satisfied.append("hardware-scale evidence manifest hash emitted")
    if stress_execution_manifest:
        satisfied.append("stress execution proof manifest emitted")
    if validation_plan:
        satisfied.append("stress report-grade validation plan emitted")
        if int(validation_plan.get("ready_slot_count") or 0) > 0:
            satisfied.append("stress report-grade ready slots emitted")
    satisfied.append("failure thresholds specified")
    evidence_refs = [f"scenario_count:{len(scenarios)}"]
    if hardware_scale_manifest:
        evidence_refs.append(f"hardware_scale_manifest_hash:{hardware_scale_manifest.get('manifest_hash', '')}")
    if stress_execution_manifest:
        evidence_refs.append(f"stress_execution_proof_manifest_hash:{stress_execution_manifest.get('manifest_hash', '')}")
    if validation_plan and validation_plan.get("validation_plan_hash"):
        evidence_refs.append(f"stress_report_grade_validation_plan_hash:{validation_plan.get('validation_plan_hash')}")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted stress run-log diff pass")
        evidence_refs.append(f"trusted_tool:{trusted_diff.get('trusted_tool', '')}")
    return [
        build_accuracy_gate(
            67,
            satisfied_checks=satisfied,
            evidence_refs=evidence_refs,
        )
    ]


def render_stress_plan_markdown(payload: Mapping[str, object]) -> str:
    lines = [
        "# RapidTriage Stress Plan",
        "",
        f"- Generated at: `{payload.get('generated_at', '')}`",
        f"- Output: `{payload.get('output_dir', '')}`",
        "",
        "## Scenarios",
        "",
    ]
    for scenario in payload.get("scenarios", []):
        if not isinstance(scenario, Mapping):
            continue
        lines.extend(
            [
                f"- Size: `{scenario.get('size_tb')}` TB",
                f"  Expected wall clock: `{scenario.get('expected_wall_clock_hours')}` hours",
                f"  Output reserve: `{scenario.get('recommended_output_free_tb')}` TB",
                f"  Checkpoint interval: `{scenario.get('checkpoint_interval_minutes')}` minutes",
            ]
        )
    evidence_profile = payload.get("evidence_capture_profile") if isinstance(payload.get("evidence_capture_profile"), Mapping) else {}
    lines.extend(
        [
            "",
            "## Evidence Capture",
            "",
            f"- Capture status: `{evidence_profile.get('capture_status', '')}`",
            f"- Required artifacts: `{len(evidence_profile.get('required_artifacts', []) or [])}`",
            f"- Telemetry fields: `{len(evidence_profile.get('telemetry_fields', []) or [])}`",
        ]
    )
    lines.extend(["", "## Runbook", ""])
    lines.extend(f"- {item}" for item in payload.get("runbook", []) if isinstance(item, str))
    return "\n".join(lines) + "\n"
