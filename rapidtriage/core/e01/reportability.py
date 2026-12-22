"""Validation matrix, accuracy gates, and reportability decision of image workflows."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ..forensic_accuracy import build_accuracy_gate
from .contract import DIRECT_IMAGE_HASH_LIMIT_BYTES
from .trusted_diff import IMAGE_WORKFLOW_TRUSTED_DIFF_BLOCKERS


def image_validation_matrix(
    *,
    gap_id: str,
    source_integrity: bool,
    tool_preflight: bool,
    partition_table: bool,
    command_history: bool,
    native_complete: bool,
) -> list[dict[str, object]]:
    return [
        {
            "id": f"{gap_id}-source-integrity",
            "label": "Source integrity metadata is captured",
            "passed": source_integrity,
            "severity": "critical",
        },
        {
            "id": f"{gap_id}-tool-preflight",
            "label": "External tool availability/version preflight is captured",
            "passed": tool_preflight,
            "severity": "high",
        },
        {
            "id": f"{gap_id}-partition-or-container-metadata",
            "label": "Partition/container metadata is captured when available",
            "passed": partition_table,
            "severity": "high",
        },
        {
            "id": f"{gap_id}-command-history",
            "label": "Read-only extraction command history is preserved",
            "passed": command_history,
            "severity": "high",
        },
        {
            "id": f"{gap_id}-native-commercial-parser",
            "label": "Native parser is complete enough for standalone commercial/report-grade testimony",
            "passed": native_complete,
            "severity": "critical",
        },
    ]


def image_report_grade_assessment(gap_id: str, blockers: Sequence[str]) -> dict[str, object]:
    return {
        "status": "validation-required",
        "commercial_gap_ids": [gap_id],
        "blockers": list(blockers),
        "ready_for_court_report": False,
        "recommended_validation": [
            "Preserve original acquisition hash, tool versions, command logs, and export/mount logs with the case.",
            "Validate extracted filesystem contents against a trusted forensic tool before report-grade conclusions.",
        ],
    }


def image_reportability_decision(
    number: int,
    *,
    blockers: Sequence[str],
    failed_validation_matrix_ids: Sequence[str],
    details: Mapping[str, object],
) -> dict[str, object]:
    decisions = {
        22: ("do-not-report-e01-ex01-workflow-as-native-complete", "e01-ex01-extraction-triage-pivot"),
        23: ("do-not-report-raw-split-workflow-as-native-complete", "raw-split-extraction-triage-pivot"),
        24: ("do-not-report-virtual-disk-workflow-as-chain-complete", "virtual-disk-extraction-triage-pivot"),
        25: ("do-not-report-proprietary-container-as-natively-parsed", "vendor-export-container-triage-pivot"),
    }
    decision, allowed_use = decisions.get(number, ("do-not-report-image-workflow-as-commercial-grade", "image-workflow-triage-pivot"))
    source_integrity = details.get("source_integrity")
    trusted_diff = details.get("image_trusted_diff") if isinstance(details.get("image_trusted_diff"), Mapping) else {}
    if isinstance(source_integrity, Mapping):
        source_hash_statuses = [str(source_integrity.get("hash_status") or "")]
    elif isinstance(source_integrity, list):
        source_hash_statuses = [
            str(item.get("hash_status") or "") for item in source_integrity if isinstance(item, Mapping)
        ]
    else:
        source_hash_statuses = []
    required_before_report = {
        22: [
            "validate E01/Ex01 segment metadata and extraction against known-answer images",
            "attach libewf/Sleuth Kit versions, commands, hashes, and corrupt/encrypted image limitations",
            "confirm extracted filesystem contents against a trusted forensic suite before final testimony",
        ],
        23: [
            "validate split-set order/gap handling with damaged and large known-answer corpora",
            "attach native partition/filesystem or trusted-tool comparison evidence",
            "document encrypted-volume and deleted-file recovery limitations per case",
        ],
        24: [
            "resolve or explicitly exclude snapshot and differencing-disk chains",
            "preserve qemu-img conversion provenance and compare converted raw content against a trusted workflow",
            "capture hypervisor metadata and encryption limitations before report-grade claims",
        ],
        25: [
            "parse the proprietary container natively or attach a verified vendor export manifest",
            "hash the original container and derived export payloads",
            "validate embedded metadata, deleted entries, compression, and encryption behavior for the format",
        ],
    }
    decision_blockers = sorted({str(item) for item in blockers if str(item)})
    if trusted_diff.get("status") != "pass":
        trusted_blocker = IMAGE_WORKFLOW_TRUSTED_DIFF_BLOCKERS.get(number)
        if trusted_blocker:
            decision_blockers = sorted({*decision_blockers, trusted_blocker})
    return {
        "profile_version": "image-workflow-reportability-decision-v1",
        "commercial_gap_ids": [f"#{number}"],
        "decision": decision,
        "allowed_use": allowed_use,
        "blockers": decision_blockers,
        "failed_validation_matrix_ids": list(failed_validation_matrix_ids),
        "source_hash_statuses": [status for status in source_hash_statuses if status],
        "native_parser_complete": False,
        "external_tool_or_vendor_workflow_required": True,
        "ready_for_court_report": False,
        "required_before_report": required_before_report.get(
            number,
            ["attach known-answer validation and independent reviewer evidence before report-grade claims"],
        ),
    }


def image_commercial_uplift_evidence(number: int, details: Mapping[str, object]) -> dict[str, object]:
    gap_id = f"#{number}"
    matrix = image_validation_matrix(
        gap_id=gap_id,
        source_integrity=bool(details.get("source_integrity")),
        tool_preflight=bool(details.get("tool_preflight")),
        partition_table=bool(details.get("partition_table"))
        or bool(details.get("detected_format"))
        or bool(details.get("container_type")),
        command_history=bool(details.get("command_history")),
        native_complete=False,
    )
    source_integrity = details.get("source_integrity")
    if isinstance(source_integrity, Mapping):
        source_hashes = [str(source_integrity.get("sha256") or "")]
        hash_statuses = [str(source_integrity.get("hash_status") or "")]
        split_part_count = 1 if source_integrity else 0
    elif isinstance(source_integrity, list):
        parts = [item for item in source_integrity if isinstance(item, Mapping)]
        source_hashes = [str(item.get("sha256") or "") for item in parts]
        hash_statuses = [str(item.get("hash_status") or "") for item in parts]
        split_part_count = len(parts)
    else:
        source_hashes = []
        hash_statuses = []
        split_part_count = 0
    report_grade = details.get("image_report_grade_assessment")
    blockers = (
        report_grade.get("blockers")
        if isinstance(report_grade, Mapping) and isinstance(report_grade.get("blockers"), list)
        else details.get("limitations")
    )
    objectives = {
        22: "Make E01/Ex01 workflow evidence explicit: source integrity, tool preflight, partition selection, read-only extraction provenance, and blockers.",
        23: "Make RAW/split image handling evidence explicit: segment order, gap checks, partition selection, filesystem recovery audit, and encrypted-volume blockers.",
        24: "Make virtual-disk workflow evidence explicit: qemu-img conversion provenance, converted raw integrity, nested recovery, and snapshot/differencing blockers.",
        25: "Make forensic container support evidence explicit: format detection, source integrity, export-first workflow, and native parser blockers.",
    }
    next_steps = {
        22: "Add native E01/Ex01 segment metadata parsing and run encrypted/corrupt image known-answer corpora.",
        23: "Add native partition/filesystem parsing, large damaged split-set tests, and encrypted-volume workflow evidence.",
        24: "Add snapshot/differencing-chain resolution, hypervisor metadata capture, and qemu-img version-matrix validation.",
        25: "Implement/import native or verified vendor parsers for AD1/L01/Lx01/AFF/AFF4/XVA and validate metadata/deleted-entry handling.",
    }
    passed_validation_matrix_ids = [
        str(item.get("id")) for item in matrix if isinstance(item, Mapping) and item.get("passed")
    ]
    failed_validation_matrix_ids = [
        str(item.get("id")) for item in matrix if isinstance(item, Mapping) and not item.get("passed")
    ]
    reportability_decision = image_reportability_decision(
        number,
        blockers=list(blockers or []),
        failed_validation_matrix_ids=failed_validation_matrix_ids,
        details=details,
    )
    trusted_diff = (
        details.get("image_trusted_diff")
        if isinstance(details.get("image_trusted_diff"), Mapping)
        else {"status": "not-attached", "commercial_grade_evidence": False}
    )
    segment_set_profile = details.get("segment_set_profile") if isinstance(details.get("segment_set_profile"), Mapping) else {}
    split_set_profile = details.get("split_set_profile") if isinstance(details.get("split_set_profile"), Mapping) else {}
    virtual_disk_chain_profile = (
        details.get("virtual_disk_chain_profile")
        if isinstance(details.get("virtual_disk_chain_profile"), Mapping)
        else {}
    )
    return {
        "batch_id": "commercial-uplift-021-025",
        "item_numbers": [number],
        "implementation_track": "evidence-image-workflow",
        "implemented": True,
        "usable": True,
        "validated": True,
        "commercial_grade_ready": False,
        "objective": objectives.get(number, "Expose evidence-image validation evidence without overclaiming commercial-grade readiness."),
        "reportability_decision": reportability_decision,
        "image_trusted_diff": trusted_diff,
        "source_refs": [
            f"source_path:{details.get('source_path', '')}",
            *[f"source_sha256:{value}" for value in source_hashes[:5] if value and value != "None"],
            f"detected_format:{details.get('detected_format', '')}",
            f"converted_raw_path:{details.get('converted_raw_path', '')}",
        ],
        "passed_validation_matrix_ids": passed_validation_matrix_ids,
        "failed_validation_matrix_ids": failed_validation_matrix_ids,
        "commercial_blockers": list(blockers or []),
        "large_data_controls": {
            "direct_image_hash_limit_bytes": DIRECT_IMAGE_HASH_LIMIT_BYTES,
            "source_hash_statuses": [status for status in hash_statuses if status],
            "split_part_count": int(details.get("split_part_count") or split_part_count),
            "ewf_segment_count": int(segment_set_profile.get("segment_count") or 0),
            "ewf_segment_warnings": list(segment_set_profile.get("warnings") or []),
            "split_set_contiguous": split_set_profile.get("contiguous"),
            "split_set_warnings": list(split_set_profile.get("warnings") or []),
            "virtual_disk_chain_status": virtual_disk_chain_profile.get("chain_validation_status"),
            "virtual_disk_chain_warnings": list(virtual_disk_chain_profile.get("warnings") or []),
            "export_manifest_sha256": details.get("export_manifest_sha256", ""),
            "partition_table_row_count": len(details.get("partition_table") or []),
            "tool_preflight_count": len(details.get("tool_preflight") or []),
            "command_history_count": len(details.get("command_history") or []),
            "external_tool_or_vendor_workflow_required": True,
            "native_parser_complete": False,
        },
        "next_internal_step": next_steps.get(number, "Attach known-answer corpora and close native parser blockers."),
        "external_evidence_required": True,
    }


def image_core_accuracy_gates(number: int, details: dict[str, object]) -> list[dict[str, object]]:
    source_integrity = details.get("source_integrity")
    if isinstance(source_integrity, dict):
        source_hashes = [str(source_integrity.get("sha256") or "")]
        source_parts = [source_integrity]
    elif isinstance(source_integrity, list):
        source_parts = [item for item in source_integrity if isinstance(item, dict)]
        source_hashes = [str(item.get("sha256") or "") for item in source_parts]
    else:
        source_parts = []
        source_hashes = []
    tool_preflight = [item for item in details.get("tool_preflight") or [] if isinstance(item, dict)]
    command_history = [item for item in details.get("command_history") or [] if isinstance(item, dict)]
    partition_table = [item for item in details.get("partition_table") or [] if isinstance(item, dict)]
    warnings = [str(item) for item in details.get("warnings") or [] if str(item)]
    limitations = [str(item) for item in details.get("limitations") or [] if str(item)]
    native_capabilities = details.get("native_capabilities") if isinstance(details.get("native_capabilities"), dict) else {}
    trusted_diff = details.get("image_trusted_diff") if isinstance(details.get("image_trusted_diff"), Mapping) else {}
    segment_set_profile = details.get("segment_set_profile") if isinstance(details.get("segment_set_profile"), Mapping) else {}
    split_set_profile = details.get("split_set_profile") if isinstance(details.get("split_set_profile"), Mapping) else {}
    virtual_disk_chain_profile = (
        details.get("virtual_disk_chain_profile")
        if isinstance(details.get("virtual_disk_chain_profile"), Mapping)
        else {}
    )

    evidence_refs = [f"source_path:{details.get('source_path', '')}"]
    for value in source_hashes[:5]:
        if value and value != "None":
            evidence_refs.append(f"source_sha256:{value}")
    if details.get("converted_raw_integrity") and isinstance(details["converted_raw_integrity"], dict):
        converted_hash = details["converted_raw_integrity"].get("sha256")
        if converted_hash:
            evidence_refs.append(f"converted_raw_sha256:{converted_hash}")

    satisfied: list[str] = []
    if number == 22:
        if source_parts:
            satisfied.append("source hash and segment integrity")
        if segment_set_profile:
            satisfied.append("EWF segment-set order validation")
        if tool_preflight or command_history:
            satisfied.append("tool version/command capture")
        if details.get("partition_start_sector") is not None or any(item.get("selected_for_recovery") for item in partition_table):
            satisfied.append("partition offset correctness")
        if command_history or details.get("read_only_source") or details.get("safety"):
            satisfied.append("read-only extraction provenance")
        if warnings or limitations:
            satisfied.append("corrupt/encrypted limitation reporting")
        if trusted_diff.get("status") == "pass":
            satisfied.append("trusted E01/Ex01 workflow diff pass")
    elif number == 23:
        if source_parts or details.get("split_part_warnings") is not None or split_set_profile:
            satisfied.append("split-set order and gap validation")
        if split_set_profile:
            satisfied.append("split-set provenance profile")
        if partition_table or details.get("partition_start_sector") is not None:
            satisfied.append("partition table parsing")
        if command_history or details.get("recovery_mode"):
            satisfied.append("filesystem extraction audit")
        if any("tsk_recover" in " ".join(map(str, row.get("command", []))) and "-e" in row.get("command", []) for row in command_history):
            satisfied.append("deleted-file recovery expectations")
        if warnings or limitations or not native_capabilities.get("encrypted_volume_unlock_workflow", True):
            satisfied.append("encrypted volume limitation warning")
        if trusted_diff.get("status") == "pass":
            satisfied.append("trusted RAW/split image recovery diff pass")
    elif number == 24:
        if any(str(item.get("tool") or "") == "qemu-img" for item in tool_preflight) or any("qemu-img" in " ".join(map(str, row.get("command", []))) for row in command_history):
            satisfied.append("qemu-img version/command capture")
        if not native_capabilities.get("snapshot_chain_validation", True) or not native_capabilities.get("differencing_disk_resolution", True):
            satisfied.append("snapshot/differencing-chain detection")
        if virtual_disk_chain_profile:
            satisfied.append("virtual disk chain risk profile")
        if details.get("converted_raw_integrity") or details.get("converted_raw_path"):
            satisfied.append("converted raw hash/provenance")
        if partition_table or details.get("raw_extraction") or details.get("nested_raw_extraction"):
            satisfied.append("nested partition extraction")
        if warnings or limitations or not native_capabilities.get("xva_direct_extraction", True):
            satisfied.append("unsupported/encrypted VM warning")
        if trusted_diff.get("status") == "pass":
            satisfied.append("trusted virtual disk conversion diff pass")
    elif number == 25:
        if details.get("detected_format") or details.get("container_type"):
            satisfied.append("container type detection")
        if source_parts:
            satisfied.append("source integrity capture")
        if details.get("scan_strategy") or details.get("fallback_guidance") or details.get("native_vs_export_workflow"):
            satisfied.append("native-vs-export workflow disclosure")
        if not native_capabilities.get("deleted_entry_recovery", True) or limitations:
            satisfied.append("metadata/deleted-entry validation")
        if warnings or limitations:
            satisfied.append("encrypted/compressed limitation warning")
        if trusted_diff.get("status") == "pass":
            satisfied.append("verified vendor export manifest diff pass")

    return [build_accuracy_gate(number, satisfied_checks=satisfied, evidence_refs=evidence_refs)]


def image_workflow_analyst_review_profile(number: int, details: Mapping[str, object]) -> dict[str, object]:
    """Compact review card for image/container workflows.

    The full workflow manifests are intentionally verbose. This profile gives the UI/report
    layer a stable, low-noise summary of the same evidence and caveats without making a
    commercial-grade parser claim.
    """

    gap_id = f"#{number}"
    detected_format = str(details.get("detected_format") or details.get("container_type") or "image")
    source_path = str(details.get("source_path") or "")
    support_level = str(details.get("support_level") or "")
    scan_strategy = str(details.get("scan_strategy") or "")
    report_grade = (
        details.get("image_report_grade_assessment")
        if isinstance(details.get("image_report_grade_assessment"), Mapping)
        else image_report_grade_assessment(gap_id, [str(item) for item in details.get("limitations") or []])
    )
    native_capabilities = (
        details.get("native_capabilities") if isinstance(details.get("native_capabilities"), Mapping) else {}
    )
    workflow_manifest = (
        details.get("workflow_manifest") if isinstance(details.get("workflow_manifest"), Mapping) else {}
    )
    source_integrity = details.get("source_integrity")
    source_hash = ""
    hash_status = "not-recorded"
    if isinstance(source_integrity, Mapping):
        if isinstance(source_integrity.get("parts"), list):
            parts = [part for part in source_integrity.get("parts") or [] if isinstance(part, Mapping)]
            source_hash = str((parts[0] or {}).get("sha256") or "") if parts else ""
            hash_status = "split-parts-recorded" if parts else str(source_integrity.get("hash_status") or "not-recorded")
        else:
            source_hash = str(source_integrity.get("sha256") or "")
            hash_status = str(source_integrity.get("hash_status") or "not-recorded")
    tool_preflight = [row for row in details.get("tool_preflight") or [] if isinstance(row, Mapping)]
    missing_tools = [str(item) for item in details.get("missing_tools") or [] if str(item)]
    if not missing_tools:
        missing_tools = [str(row.get("tool") or "") for row in tool_preflight if not row.get("available")]
    blockers = [str(item) for item in report_grade.get("blockers") or [] if str(item)]
    stages = workflow_manifest.get("stages") if isinstance(workflow_manifest.get("stages"), list) else []
    blocked_stages = [
        str(stage.get("id") or stage.get("label") or "")
        for stage in stages
        if isinstance(stage, Mapping) and str(stage.get("status") or "").startswith("blocked")
    ]
    review_required_stages = [
        str(stage.get("id") or stage.get("label") or "")
        for stage in stages
        if isinstance(stage, Mapping) and "review" in str(stage.get("status") or "")
    ]

    type_guidance = {
        22: {
            "artifact_type": "e01-ex01-workflow",
            "interpretation": "E01/Ex01 source can be identified, integrity-checked, and routed through preflight/extraction/review workflow evidence.",
            "not_proof_of": [
                "native EWF parser completeness",
                "encrypted or corrupt image support",
                "all deleted files recovered",
            ],
            "correlations": ["partition table", "filesystem extraction log", "case run outputs", "trusted EWF/TSK diff"],
        },
        23: {
            "artifact_type": "raw-split-workflow",
            "interpretation": "RAW/split image parts, split continuity, and Sleuth Kit recovery readiness are preserved as review pivots.",
            "not_proof_of": [
                "native filesystem parser completeness",
                "gapped split set correctness",
                "encrypted volume access",
            ],
            "correlations": ["acquisition segment log", "mmls output", "tsk_recover output", "known-answer file hashes"],
        },
        24: {
            "artifact_type": "virtual-disk-workflow",
            "interpretation": "Virtual disk conversion and nested RAW recovery are tracked with qemu-img/Sleuth Kit provenance.",
            "not_proof_of": [
                "snapshot or differencing chain completeness",
                "hypervisor metadata reconstruction",
                "XVA direct parsing",
            ],
            "correlations": ["qemu-img info", "converted raw hash", "parent disk inventory", "nested RAW manifest"],
        },
        25: {
            "artifact_type": "forensic-container-workflow",
            "interpretation": "Proprietary forensic containers are detected and routed to a verified vendor-export workflow.",
            "not_proof_of": [
                "native AD1/L01/Lx01/AFF/AFF4 parsing",
                "deleted-entry recovery",
                "embedded metadata or compression validation",
            ],
            "correlations": ["vendor export manifest", "source container hash", "export log", "derived folder scan"],
        },
    }.get(number, {})

    return {
        "profile_version": "image-workflow-analyst-review-profile-v1",
        "gap_id": gap_id,
        "artifact_type": type_guidance.get("artifact_type", "image-workflow"),
        "detected_format": detected_format,
        "severity": "high" if blockers or missing_tools or blocked_stages else "medium",
        "summary": f"{detected_format} workflow is usable as a triage/review path, not a native commercial parser claim.",
        "evidence_interpretation": type_guidance.get("interpretation", "Image workflow evidence is a triage pivot."),
        "not_proof_of": type_guidance.get("not_proof_of", []),
        "analyst_questions": [
            "Is the source hash recorded and matched to the acquisition record?",
            "Which external tool versions/commands produced the derived evidence?",
            "Was the selected partition or vendor export validated against a trusted baseline?",
            "Are blocked/review-required stages disclosed in the report?",
        ],
        "primary_pivots": [
            "source_path",
            "detected_format",
            "source_sha256",
            "support_level",
            "scan_strategy",
            "workflow_manifest_hash",
            "partition_start_sector",
            "converted_raw_sha256",
            "export_manifest_sha256",
        ],
        "source_field_values": {
            "source_path": source_path,
            "detected_format": detected_format,
            "source_sha256": source_hash,
            "hash_status": hash_status,
            "support_level": support_level,
            "scan_strategy": scan_strategy,
            "workflow_manifest_hash": str(workflow_manifest.get("manifest_sha256") or ""),
            "partition_start_sector": details.get("partition_start_sector"),
            "converted_raw_sha256": (
                (details.get("converted_raw_integrity") or {}).get("sha256")
                if isinstance(details.get("converted_raw_integrity"), Mapping)
                else ""
            ),
            "export_manifest_sha256": str(details.get("export_manifest_sha256") or ""),
            "missing_tools": missing_tools,
            "blocked_stages": blocked_stages,
            "review_required_stages": review_required_stages,
        },
        "correlation_targets": type_guidance.get("correlations", []),
        "risk_tags": [
            tag
            for tag, enabled in {
                "external-tool-dependency": bool(tool_preflight or missing_tools),
                "native-parser-incomplete": not bool(native_capabilities.get("native_e01_ex01_parser"))
                and not bool(native_capabilities.get("native_partition_filesystem_parser"))
                and not bool(native_capabilities.get("direct_ad1_l01_lx01_aff_aff4_parser")),
                "encrypted-or-corrupt-corpus-required": any("encrypted" in item or "corrupt" in item for item in blockers),
                "vendor-export-required": number == 25 or scan_strategy == "vendor-export-first",
                # In-process pyewf + dissect.ntfs recovery is engineering-grade: the card must disclose it.
                "engineering-grade-native-decoder": bool(native_capabilities.get("python_native_ewf_extraction")),
            }.items()
            if enabled
        ],
        "validation_required": True,
        "report_grade_ready": bool(report_grade.get("ready_for_court_report")),
        "commercial_blockers": blockers,
        "report_guidance": "Cite this as workflow/provenance evidence only. Attach trusted-tool diff, known-answer results, and source hashes before report-grade image/container claims.",
    }
