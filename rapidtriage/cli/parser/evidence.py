"""Arguments of the evidence-image commands."""

from __future__ import annotations

import argparse
import textwrap

from ...core.input_root import SUPPORTED_INPUT_ROOT_KINDS
from ...core.run import SUPPORTED_RUN_MODES


def register_evidence_image_commands(sub: argparse._SubParsersAction) -> None:
    """evidence, e01-known-answer, e01-smoke and e01-hash."""
    evidence = sub.add_parser(
        "evidence",
        help="Identify the evidence adapter that would handle a source path",
        description="Identify the evidence adapter that would handle a source path",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage evidence ./mounted-folder
              rapidtriage evidence ./case.E01 --json
            """
        ),
    )
    evidence.add_argument("source", help="Evidence source path to identify")
    evidence.add_argument("--output", help="Optional JSON output path for the evidence preflight/runbook")
    evidence.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    e01_known_answer = sub.add_parser(
        "e01-known-answer",
        help="Build a Windows 11 E01 known-answer manifest draft",
        description="Build a Windows 11 E01 known-answer manifest draft for single-case validation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage e01-known-answer ./case.E01 --output ./windows11-e01-known-answer.json
              rapidtriage e01-known-answer ./case.E01 --case-id CASE-001 --expected-partition-start-sector 2048 --expected-artifact "Security.evtx event 4624"
            """
        ),
    )
    e01_known_answer.add_argument("source", help="Windows 11 E01/Ex01 source image")
    e01_known_answer.add_argument("--case-id", default="windows11-e01-known-answer", help="Case identifier for the manifest")
    e01_known_answer.add_argument("--expected-partition-start-sector", type=int, help="Expected Windows filesystem start sector")
    e01_known_answer.add_argument("--expected-artifact", action="append", default=[], help="Expected high-value artifact assertion; repeatable")
    e01_known_answer.add_argument("--validation-command", action="append", default=[], help="Validation command to preserve in the manifest; repeatable")
    e01_known_answer.add_argument("--output", help="Optional JSON output path")
    e01_known_answer.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    e01_smoke = sub.add_parser(
        "e01-smoke",
        help="Run a Windows 11 E01 single-case workflow smoke report",
        description="Run a Windows 11 E01 workflow smoke report from preflight through report generation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage e01-smoke ./case.E01 --output-dir ./case-smoke --case-id CASE-001
              rapidtriage e01-smoke ./case.E01 --output-dir ./case-smoke --expected-partition-start-sector 2048 --plan-only
            """
        ),
    )
    e01_smoke.add_argument("source", help="Windows 11 E01/Ex01 source image")
    e01_smoke.add_argument("--output-dir", required=True, help="Directory for smoke report outputs")
    e01_smoke.add_argument("--case-id", default="windows11-e01-smoke", help="Case identifier for the smoke report")
    e01_smoke.add_argument("--mode", choices=sorted(SUPPORTED_RUN_MODES), default="hacking", help="Run mode for artifact triage")
    e01_smoke.add_argument("--input-kind", choices=SUPPORTED_INPUT_ROOT_KINDS, help="Override input root kind")
    e01_smoke.add_argument("--expected-partition-start-sector", type=int, help="Expected Windows filesystem start sector")
    e01_smoke.add_argument("--expected-artifact", action="append", default=[], help="Expected high-value artifact assertion; repeatable")
    e01_smoke.add_argument("--validation-command", action="append", default=[], help="Validation command to preserve in the manifest; repeatable")
    e01_smoke.add_argument("--plan-only", action="store_true", help="Write preflight/known-answer files without attempting extraction")
    e01_smoke.add_argument("--write-extracts", action="store_true", help="Allow extracted files to be written during the run stage")
    e01_smoke.add_argument("--resume", action="store_true", help="Reuse resumable stage outputs when possible")
    e01_smoke.add_argument("--max-file-count", type=int, default=0, help="Maximum extracted file count during run stage")
    e01_smoke.add_argument("--max-extract-size-bytes", type=int, default=0, help="Maximum extracted byte budget during run stage")
    e01_smoke.add_argument("--memory-cap-bytes", type=int, default=0, help="Soft memory cap for run stages")
    e01_smoke.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    e01_hash = sub.add_parser(
        "e01-hash",
        help="Compute streaming full-image hashes for E01/Ex01 evidence files",
        description="Compute SHA256/SHA1/MD5 over the selected evidence image with progress checkpoints for report-grade hash evidence",
    )
    e01_hash.add_argument("source", help="Path to the E01/Ex01 or raw image file to hash")
    e01_hash.add_argument("--output-dir", required=True, help="Directory for hash JSON, Markdown, and checkpoint outputs")
    e01_hash.add_argument("--algorithm", action="append", help="Hash algorithm to compute; repeatable; defaults to sha256/sha1/md5")
    e01_hash.add_argument("--chunk-size", type=int, default=8 * 1024 * 1024, help="Read chunk size in bytes")
    e01_hash.add_argument("--checkpoint-interval-bytes", type=int, default=128 * 1024 * 1024, help="Bytes between checkpoint writes")
    e01_hash.add_argument("--overwrite", action="store_true", help="Allow writing into a non-empty hash output directory")
    e01_hash.add_argument("--json", action="store_true", help="Print machine-readable JSON")
