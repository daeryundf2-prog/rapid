"""Lane, order, tools, commands and required output fields per backlog item."""

from __future__ import annotations


def forensic_lane_for_number(number: int) -> str:
    if 1 <= number <= 25:
        return "core-windows-forensics"
    if 26 <= number <= 45:
        return "mobile-messenger-mail-cloud"
    if 46 <= number <= 65:
        return "search-viewer-review-report"
    if 66 <= number <= 80:
        return "performance-large-scale"
    if 81 <= number <= 100:
        return "validation-legal-defensibility"
    if 101 <= number <= 120:
        return "release-operations-governance"
    return "other"


def forensic_priority_for_number(number: int) -> int:
    if number in {1, 2, 3, 4, 5, 12, 13, 22, 81, 82, 85}:
        return 1
    if number in {6, 7, 8, 9, 10, 11, 16, 17, 18, 49, 54, 64, 65, 66, 67, 68, 69, 70, 86, 87, 88, 89, 90}:
        return 2
    if 19 <= number <= 21 or 46 <= number <= 63 or 71 <= number <= 80 or 91 <= number <= 100:
        return 3
    if 26 <= number <= 45:
        return 4
    return 5


def implementation_order_for_number(number: int) -> int:
    priority = forensic_priority_for_number(number)
    lane_bias = {
        "core-windows-forensics": 0,
        "search-viewer-review-report": 100,
        "performance-large-scale": 150,
        "validation-legal-defensibility": 180,
        "mobile-messenger-mail-cloud": 200,
        "release-operations-governance": 300,
    }
    return priority * 1000 + lane_bias.get(forensic_lane_for_number(number), 300) + number


def next_internal_work_for_number(number: int) -> str:
    if 1 <= number <= 3:
        return "Add native EVTX parser fixtures, record-offset citations, and trusted EvtxECmd/Hayabusa diff assertions."
    if 4 <= number <= 6 or number == 15:
        return "Add Registry hive transaction/deleted-cell/account fixtures with RECmd/RegRipper/ShellBagsExplorer diff assertions."
    if number in {10, 11}:
        return "Add bounded ESE table/page fixture decoding and source-row citation manifests."
    if number in {12, 13}:
        return "Add NTFS MFT/USN known-answer fixtures for path reconstruction, rename/delete replay, and cursor determinism."
    if 46 <= number <= 65:
        return "Add source citation, reviewer state, large-result, and report evidence fixtures with stable manifest hashes."
    if 66 <= number <= 80:
        return "Add repeatable benchmark/stress/checkpoint/cursor fixtures with run logs, resource caps, and regression thresholds."
    if 81 <= number <= 100:
        return "Add validation/legal/integrity manifests with known-answer coverage, hash-chain evidence, provenance, and trusted diff gates."
    if 101 <= number <= 120:
        return "Add release-operation evidence slots, signed artifact checks, local-only proofs, security review hooks, and deployment smoke manifests."
    if 26 <= number <= 45:
        return "Add versioned export schema fixtures and legal/secret redaction gates for the service/app family."
    return "Attach known-answer fixtures, trusted reference output, and row-level diff evidence."


def external_evidence_for_number(number: int) -> list[str]:
    evidence = ["reviewer sign-off", "known-answer source hash", "trusted reference output"]
    if 1 <= number <= 25:
        evidence.append("Windows artifact corpus across OS versions")
    if 26 <= number <= 45:
        evidence.append("authorized export/acquisition scope record")
    if 46 <= number <= 65:
        evidence.append("analyst workflow replay or UI/source-citation oracle")
    if 66 <= number <= 80:
        evidence.append("repeatable performance run log with hardware/profile metadata")
    if 81 <= number <= 100:
        evidence.append("validation/legal reviewer sign-off and manifest hash")
    if 101 <= number <= 120:
        evidence.append("release/build/security/operations evidence artifact")
    return evidence


def completion_definition_for_number(number: int) -> str:
    return (
        f"Item #{number} is complete only when implemented and usable evidence remains present, "
        "known-answer/trusted diff validation passes, limitations are emitted in outputs, "
        "and commercial_readiness marks validated without commercial-grade overclaim."
    )


def trusted_reference_tools_for_number(number: int) -> list[str]:
    if number in {1, 2, 3}:
        return ["EvtxECmd", "Hayabusa", "Windows Event Viewer or wevtutil"]
    if number in {4, 5}:
        return ["RECmd", "Registry Explorer", "RegRipper"]
    if number == 6:
        return ["RECmd", "RegRipper", "Eric Zimmerman's Registry tools"]
    if 7 <= number <= 10:
        return ["AmcacheParser", "AppCompatCacheParser", "RECmd", "SrumECmd"]
    if number == 11:
        return ["libesedb", "WinSearchDBAnalyzer"]
    if number in {12, 13}:
        return ["MFTECmd", "analyzeMFT", "The Sleuth Kit"]
    if number in {14, 15}:
        return ["JLECmd", "ShellBagsExplorer", "RECmd"]
    if 66 <= number <= 80:
        return ["RapidTriage benchmark output", "system resource telemetry", "case-scale regression oracle"]
    if 81 <= number <= 100:
        return ["NIST CFReDS/CFTT or equivalent known-answer corpus", "independent reviewer manifest", "trusted report/audit manifest"]
    if 101 <= number <= 120:
        return ["platform signing/notarization tools", "CI advisory/SBOM scanner", "independent AppSec or operations evidence"]
    return ["trusted external parser", "hand-labeled known-answer fixture"]


def rapidtriage_command_hint_for_number(number: int) -> str:
    if number in {1, 2, 3}:
        return "rapidtriage artifacts <case-root> --windows-event-logs --json --output <rapid-evtx.json>"
    if number in {4, 5}:
        return "rapidtriage artifacts <case-root> --windows-registry --json --output <rapid-registry.json>"
    if 66 <= number <= 80:
        return "rapidtriage benchmark <case-root> --output <rapid-performance.json> plus the item-specific run/checkpoint command"
    if 81 <= number <= 100:
        return "rapidtriage validation --output-dir <validation-dir> --known-answer-manifest <manifest.json> --json"
    if 101 <= number <= 120:
        return "rapidtriage validation-diff-runners --output <runner-matrix.json> --json plus release evidence verifier commands"
    return "rapidtriage artifacts <case-root> --json --output <rapid-output.json>"


def trusted_reference_command_hint_for_number(number: int) -> str:
    if number == 1:
        return "EvtxECmd -f <source.evtx> --json <reference-dir> plus Hayabusa csv-json export for record cross-check"
    if number == 2:
        return "wevtutil qe <log> /f:RenderedXml or EvtxECmd with maps to verify provider/message rendering"
    if number == 3:
        return "EvtxECmd against corrupt/deleted/slack fixture plus hand-labeled recovered offsets"
    if number == 4:
        return "RECmd -f <hive> --nl plus Registry Explorer export for full key/value tree comparison"
    if number == 5:
        return "Registry Explorer deleted-cell export or hand-labeled free-cell fixture with key/value offsets"
    if 66 <= number <= 80:
        return "Run the matching benchmark/stress/checkpoint scenario twice and preserve resource telemetry, thresholds, and failure logs"
    if 81 <= number <= 100:
        return "Attach NIST/CFReDS/CFTT-style manifest, independent reviewer sign-off, and trusted report/audit/exhibit diff outputs"
    if 101 <= number <= 120:
        return "Attach signed build/notarization/CI/SBOM/AppSec/support evidence from the release environment"
    return "Run the item-specific trusted parser listed in trusted_reference_tools and export JSON/CSV"


def required_output_fields_for_number(number: int) -> list[str]:
    if number in {1, 2, 3}:
        return [
            "source_path",
            "record_id",
            "event_id",
            "provider",
            "channel",
            "timestamp",
            "record_offset",
            "template_id",
            "rendered_message",
            "recovery_status",
        ]
    if number in {4, 5}:
        return [
            "source_path",
            "hive_path",
            "key_path",
            "value_name",
            "value_type",
            "value_data_hash",
            "cell_offset",
            "allocation_state",
            "transaction_replay_status",
        ]
    if 66 <= number <= 80:
        return [
            "scenario_id",
            "input_scale",
            "record_count",
            "duration_ms",
            "peak_rss_bytes",
            "p95_latency_ms",
            "resume_or_retry_status",
            "threshold_status",
        ]
    if 81 <= number <= 100:
        return [
            "evidence_id",
            "source_hash",
            "manifest_hash",
            "reviewer_status",
            "provenance_status",
            "limitation_status",
            "audit_chain_head",
            "validation_status",
        ]
    if 101 <= number <= 120:
        return [
            "release_artifact",
            "platform",
            "version",
            "evidence_hash",
            "signoff_status",
            "smoke_status",
            "security_status",
            "blocker_status",
        ]
    return ["source_path", "artifact_type", "normalized_identity", "timestamp", "source_offset", "parser_confidence"]
