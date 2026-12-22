"""Arguments of the evidence-image commands."""

from __future__ import annotations

import argparse
import textwrap


def register_evidence_image_commands(sub: argparse._SubParsersAction) -> None:
    """evidence and e01-hash."""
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
