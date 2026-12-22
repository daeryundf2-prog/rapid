"""Arguments of the validation-package and trusted-diff commands."""

from __future__ import annotations

import argparse
import textwrap

from ...core.validation_diff_runners import VERSION_PROBE_TIMEOUT_SECONDS


def register_validation_package_commands(sub: argparse._SubParsersAction) -> None:
    """known-answer-qc, validation, validation-diff-runners and final-qc-report."""
    known_answer_qc = sub.add_parser(
        "known-answer-qc",
        help="Assess a known-answer corpus manifest and optional trusted manifest diff",
        description="Load a CFReDS/CFTT-style known-answer manifest, hash evidence paths, and compare against an optional trusted manifest",
    )
    known_answer_qc.add_argument("--manifest", required=True, help="RapidTriage known-answer manifest JSON")
    known_answer_qc.add_argument("--trusted-manifest", help="Optional trusted/reference known-answer manifest JSON")
    known_answer_qc.add_argument("--output-dir", required=True, help="Directory for QC JSON and Markdown outputs")
    known_answer_qc.add_argument("--overwrite", action="store_true", help="Allow writing into a non-empty QC output directory")
    known_answer_qc.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    validation = sub.add_parser(
        "validation",
        help="Build a release validation package",
        description="Build a release validation package with required checks, commands, documents, and known limits",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage validation --output-dir ./rapidtriage-validation
              rapidtriage validation --output-dir ./rapidtriage-validation --overwrite --json
            """
        ),
    )
    validation.add_argument("--output-dir", required=True, help="Directory for validation JSON and Markdown outputs")
    validation.add_argument("--overwrite", action="store_true", help="Allow writing into a non-empty validation output directory")
    validation.add_argument("--known-answer-manifest", help="Optional JSON manifest of NIST CFReDS/CFTT-style known-answer runs")
    validation.add_argument("--fixture-root", help="Repository/root path used to discover parser fixture corpus coverage")
    validation.add_argument("--independent-report", help="Optional independent validation report to hash and attach")
    validation.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    validation_diff_runners = sub.add_parser(
        "validation-diff-runners",
        help="Show trusted-tool runner matrix for QC items #76-#80",
        description="Build a machine-readable public corpus and trusted-tool diff runner matrix for EVTX, Registry, NTFS, and ESE validation",
    )
    validation_diff_runners.add_argument("--output", help="Optional JSON output path")
    validation_diff_runners.add_argument(
        "--search-path",
        action="append",
        default=[],
        help="Additional trusted-tool search path to prepend; repeat or separate directories with the OS path separator",
    )
    validation_diff_runners.add_argument(
        "--probe-versions",
        action="store_true",
        help="Run detected trusted-tool binaries with bounded version probes and capture output hashes",
    )
    validation_diff_runners.add_argument(
        "--version-timeout-seconds",
        type=float,
        default=VERSION_PROBE_TIMEOUT_SECONDS,
        help="Timeout per trusted-tool version probe when --probe-versions is set",
    )
    validation_diff_runners.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    final_qc_report = sub.add_parser(
        "final-qc-report",
        help="Build final QC execution report for items #81-#85",
        description="Generate the final QC wrapper report from validation package, runner matrix, performance runs, browser traces, reviewer signoff, and blocker ledger requirements",
    )
    final_qc_report.add_argument("--validation-package", help="Validation package JSON to hash into the final QC report")
    final_qc_report.add_argument("--runner-matrix", help="Validation diff runner matrix JSON to hash into the final QC report")
    final_qc_report.add_argument("--chain-of-custody", help="Chain-of-custody record/report path to hash into the final QC report")
    final_qc_report.add_argument("--audit-bundle", help="Audit hash chain or tamper-evident bundle path")
    final_qc_report.add_argument("--exhibit-bundle", help="Court exhibit bundle, manifest, or ZIP path")
    final_qc_report.add_argument("--performance-run", action="append", help="Performance run JSON/log path; repeatable")
    final_qc_report.add_argument("--browser-trace", action="append", help="Browser trace/screenshot artifact path; repeatable")
    final_qc_report.add_argument("--reviewer-signoff", action="append", help="Reviewer signoff document path; repeatable")
    final_qc_report.add_argument("--output", help="Optional final QC JSON output path")
    final_qc_report.add_argument("--json", action="store_true", help="Print machine-readable JSON")


def register_trusted_diff_commands(sub: argparse._SubParsersAction) -> None:
    """cross-tool-validate, image-workflow-validate, usn-state-replay-template and run-attach-validation-diff."""
    cross_tool = sub.add_parser(
        "cross-tool-validate",
        help="Compare RapidTriage output against external forensic tool exports",
        description="Build a cross-tool validation report for detecting parser omissions and schema mismatches",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage cross-tool-validate --rapid-output rapidtriage-artifacts-eventlog.json --reference-output evtxecmd=Security.csv --json
              rapidtriage cross-tool-validate --rapid-output rapidtriage-filesystem.json --reference-output mftecmd=MFTECmd.csv --min-overlap 0.9 --output cross-tool.json
            """
        ),
    )
    cross_tool.add_argument("--rapid-output", required=True, help="RapidTriage JSON/JSONL/CSV output to compare")
    cross_tool.add_argument(
        "--reference-output",
        action="append",
        required=True,
        help="External tool output as NAME=PATH; repeat for EvtxECmd, RECmd, MFTECmd, PECmd, Plaso, etc.",
    )
    cross_tool.add_argument("--min-overlap", type=float, default=0.8, help="Minimum reference-key overlap ratio")
    cross_tool.add_argument(
        "--backlog-item",
        action="append",
        type=int,
        help="Commercial-readiness backlog item number satisfied by a passing comparison; repeat for #1-#5 evidence",
    )
    cross_tool.add_argument(
        "--tool-version",
        action="append",
        help="External tool version metadata as NAME=VERSION; repeat for EvtxECmd, RECmd, RegistryExplorer, etc.",
    )
    cross_tool.add_argument(
        "--tool-command",
        action="append",
        help="External tool command/provenance as NAME=COMMAND; repeat for each reference export.",
    )
    cross_tool.add_argument(
        "--source-evidence",
        action="append",
        help="Original evidence file used to produce the compared outputs; repeat to hash multiple sources.",
    )
    cross_tool.add_argument(
        "--independent-report",
        action="append",
        help="Independent reviewer report/sign-off file to hash into the validation report.",
    )
    cross_tool.add_argument(
        "--corpus-scope",
        default="",
        help="Short corpus scope statement, e.g. NIST CFReDS Security.evtx plus local deleted-record fixture.",
    )
    cross_tool.add_argument("--output", help="Optional JSON report path")
    cross_tool.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    image_workflow_validate = sub.add_parser(
        "image-workflow-validate",
        help="Diff E01/RAW/virtual-disk/container workflow metadata against trusted exports",
        description=(
            "Build the #22-#25 image workflow trusted-diff artifact used before report-grade "
            "claims for E01/Ex01, RAW/split, VHD/VHDX/VMDK/VDI/QCOW, and vendor/export-first containers."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage image-workflow-validate --item-number 22 --rapid-output rapidtriage-e01.json --trusted-output ewfverify.csv --trusted-tool ewfverify --json
              rapidtriage image-workflow-validate --item-number 24 --rapid-output rapidtriage-virtual-disk.json --trusted-output qemu-reference.json --trusted-tool qemu-img --output image-diff.json
            """
        ),
    )
    image_workflow_validate.add_argument(
        "--item-number",
        type=int,
        choices=(22, 23, 24, 25),
        required=True,
        help="Commercial-readiness image workflow item: 22=E01/Ex01, 23=RAW/split, 24=virtual disk, 25=AD1/L01/AFF/XVA export workflow",
    )
    image_workflow_validate.add_argument("--rapid-output", required=True, help="RapidTriage image workflow JSON/JSONL/CSV output")
    image_workflow_validate.add_argument("--trusted-output", required=True, help="Trusted tool/vendor workflow JSON/JSONL/CSV output")
    image_workflow_validate.add_argument(
        "--trusted-tool",
        required=True,
        help="Trusted tool or workflow name, e.g. ewfverify, tsk_recover, qemu-img, FTK Imager, vendor export manifest",
    )
    image_workflow_validate.add_argument("--output", help="Optional JSON trusted-diff path")
    image_workflow_validate.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    usn_state_template = sub.add_parser(
        "usn-state-replay-template",
        help="Write a known-answer CSV template for USN state replay validation",
        description="Write a USN create/rename/delete state replay known-answer CSV and manifest for cross-tool validation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage usn-state-replay-template --output ./usn-state-replay-known-answer.csv
              rapidtriage usn-state-replay-template --output ./usn-state-replay-known-answer.csv --empty --json
            """
        ),
    )
    usn_state_template.add_argument("--output", required=True, help="CSV template output path")
    usn_state_template.add_argument("--empty", action="store_true", help="Write headers only, without example rows")
    usn_state_template.add_argument("--json", action="store_true", help="Print machine-readable manifest JSON")

    run_attach_validation_diff = sub.add_parser(
        "run-attach-validation-diff",
        help="Attach trusted-tool validation diff JSON files to a completed run",
        description=(
            "Copy trusted-tool/cross-tool validation diff outputs into a completed run directory "
            "and register them in rapidtriage-run-summary.json for API/UI validation-package review."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage run-attach-validation-diff ./rapidtriage-run --diff-output usn_state=./usn-state-cross-tool.json
              rapidtriage run-attach-validation-diff ./rapidtriage-run/rapidtriage-run-summary.json --diff-output evtx=./evtx-cross-tool.json --overwrite --json
            """
        ),
    )
    run_attach_validation_diff.add_argument(
        "run_output",
        help="Completed run output directory or rapidtriage-run-summary.json",
    )
    run_attach_validation_diff.add_argument(
        "--diff-output",
        action="append",
        required=True,
        help="Validation diff output as NAME=PATH; repeat for EVTX, Registry, MFT, USN, etc.",
    )
    run_attach_validation_diff.add_argument(
        "--overwrite",
        action="store_true",
        help="Replace an existing attached validation diff with the same NAME",
    )
    run_attach_validation_diff.add_argument("--json", action="store_true", help="Print machine-readable JSON")


def register_reproducibility_command(sub: argparse._SubParsersAction) -> None:
    """reproducibility-kit."""
    reproducibility = sub.add_parser(
        "reproducibility-kit",
        help="Compare two completed runs for same-input/same-output reproducibility",
        description="Build a reproducibility kit with canonical output hashes and per-output diffs",
    )
    reproducibility.add_argument("--baseline-run", required=True, help="Baseline run directory or summary JSON")
    reproducibility.add_argument("--candidate-run", required=True, help="Candidate run directory or summary JSON")
    reproducibility.add_argument("--output-dir", required=True, help="Directory for reproducibility JSON/Markdown outputs")
    reproducibility.add_argument("--json", action="store_true", help="Print machine-readable JSON")
