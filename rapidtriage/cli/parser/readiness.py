"""Arguments of the readiness, forensic-validation and confidence commands."""

from __future__ import annotations

import argparse
import textwrap

from ...core.commercial_readiness import MATURITY_GATE_ORDER
from ...core.forensic_validation_plan import (
    DEFAULT_FORENSIC_VALIDATION_ITEMS,
    DEFAULT_FORENSIC_VALIDATION_PACK_ITEMS,
)


def register_commercial_readiness_command(sub: argparse._SubParsersAction) -> None:
    """commercial-readiness."""
    commercial_readiness = sub.add_parser(
        "commercial-readiness",
        help="Summarize commercial parity gaps from the 120-item backlog",
        description="Build a commercial-readiness gate report so partial features cannot be advertised as AXIOM/WISDOM-class",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage commercial-readiness --json
              rapidtriage commercial-readiness --output-dir ./commercial-readiness --json
              rapidtriage commercial-readiness --validation-package ./validation/rapidtriage-validation-package.json --json
              rapidtriage commercial-readiness --validation-package ./validation/core-001-025.json --validation-package ./validation/core-026-030.json --json
              rapidtriage commercial-readiness --next-gate validated --limit 10
              rapidtriage commercial-readiness --next-gate validated --limit 5 --write-known-answer-template ./known-answer-runs.template.json
              rapidtriage commercial-readiness --template-items 1-120 --template-batch-size 5 --write-known-answer-template-dir ./known-answer-batches
              rapidtriage commercial-readiness --uplift-targets 70 --uplift-batch-size 5 --output-dir ./commercial-uplift
              rapidtriage commercial-readiness --strict
            """
        ),
    )
    commercial_readiness.add_argument("--backlog", help="Path to rapidtriage-commercial-parity-backlog.md")
    commercial_readiness.add_argument("--output-dir", help="Optional directory for JSON and Markdown gate reports")
    commercial_readiness.add_argument(
        "--validation-package",
        action="append",
        help="Optional validation package or known-answer manifest that maps passing datasets to backlog item numbers; repeat to combine batches",
    )
    commercial_readiness.add_argument(
        "--mac-first-evidence",
        action="append",
        help="Attach macos-live-smoke, large-case-readiness, email-external-parse JSON, or a QC directory containing those files as preparatory Mac evidence without satisfying commercial gates",
    )
    commercial_readiness.add_argument(
        "--next-gate",
        choices=MATURITY_GATE_ORDER,
        help="Focus console/JSON triage on items whose next required maturity gate matches this value",
    )
    commercial_readiness.add_argument(
        "--limit",
        type=int,
        default=25,
        help="Maximum priority items to show in the focused readiness plan (default: 25)",
    )
    commercial_readiness.add_argument(
        "--write-known-answer-template",
        help="Write a not-run known-answer manifest template for the selected next-gate priority items",
    )
    commercial_readiness.add_argument(
        "--write-known-answer-template-dir",
        help="Write not-run known-answer manifest templates in batches for --template-items",
    )
    commercial_readiness.add_argument(
        "--template-items",
        default="1-120",
        help="Item range/list for --write-known-answer-template-dir, e.g. 1-5,10,20-25 (default: 1-120)",
    )
    commercial_readiness.add_argument(
        "--template-batch-size",
        type=int,
        default=5,
        help="Number of backlog items per known-answer template batch (default: 5)",
    )
    commercial_readiness.add_argument(
        "--uplift-targets",
        type=int,
        default=70,
        help="Number of prioritized non-commercial goals to include in the commercial uplift plan (default: 70)",
    )
    commercial_readiness.add_argument(
        "--uplift-batch-size",
        type=int,
        default=5,
        help="Number of uplift goals per execution batch (default: 5)",
    )
    commercial_readiness.add_argument("--strict", action="store_true", help="Exit non-zero when commercial gaps remain")
    commercial_readiness.add_argument("--json", action="store_true", help="Print machine-readable JSON")


def register_forensic_validation_commands(sub: argparse._SubParsersAction) -> None:
    """forensic-validation-*."""
    forensic_validation_plan = sub.add_parser(
        "forensic-validation-plan",
        help="Build a focused validation execution plan for forensic items",
        description="Build a machine-readable execution plan for forensic validation items, defaulting to #1-#120",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage forensic-validation-plan --json
              rapidtriage forensic-validation-plan --items 1-120 --output-dir ./forensic-validation-plan
            """
        ),
    )
    forensic_validation_plan.add_argument(
        "--items",
        default=DEFAULT_FORENSIC_VALIDATION_ITEMS,
        help=f"Item range/list to include (default: {DEFAULT_FORENSIC_VALIDATION_ITEMS})",
    )
    forensic_validation_plan.add_argument("--output-dir", help="Optional directory for JSON and Markdown plan outputs")
    forensic_validation_plan.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    forensic_validation_pack = sub.add_parser(
        "forensic-validation-pack",
        help="Create an executable evidence pack for a focused forensic validation batch",
        description="Create dataset templates, trusted-reference commands, and row-level diff contracts for a small validation batch",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage forensic-validation-pack --items 1-5 --output-dir ./evtx-registry-pack --json
              rapidtriage forensic-validation-pack --items 12-13 --output-dir ./ntfs-pack
            """
        ),
    )
    forensic_validation_pack.add_argument(
        "--items",
        default=DEFAULT_FORENSIC_VALIDATION_PACK_ITEMS,
        help=f"Item range/list to include (default: {DEFAULT_FORENSIC_VALIDATION_PACK_ITEMS})",
    )
    forensic_validation_pack.add_argument("--output-dir", required=True, help="Directory for pack JSON, Markdown, dataset template, and command checklist")
    forensic_validation_pack.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    forensic_validation_pack_assess = sub.add_parser(
        "forensic-validation-pack-assess",
        help="Assess whether a populated forensic validation pack is ready for validation gates",
        description="Check evidence path presence, SHA256 expectations, reviewer signoff, and row-level diff readiness for a validation pack",
    )
    forensic_validation_pack_assess.add_argument("--pack", required=True, help="Path to rapidtriage-forensic-validation-pack.json")
    forensic_validation_pack_assess.add_argument("--output", help="Optional JSON assessment output path")
    forensic_validation_pack_assess.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    forensic_validation_batches = sub.add_parser(
        "forensic-validation-batches",
        help="Write five-item validation packs for a full forensic item range",
        description="Create plan output plus one executable validation pack per five-item batch, defaulting to #1-#120",
    )
    forensic_validation_batches.add_argument(
        "--items",
        default=DEFAULT_FORENSIC_VALIDATION_ITEMS,
        help=f"Item range/list to include (default: {DEFAULT_FORENSIC_VALIDATION_ITEMS})",
    )
    forensic_validation_batches.add_argument("--output-dir", required=True, help="Directory for the plan and batch pack folders")
    forensic_validation_batches.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    forensic_validation_batches_assess = sub.add_parser(
        "forensic-validation-batches-assess",
        help="Assess all validation packs under a batch root directory",
        description="Assess every batch-*/rapidtriage-forensic-validation-pack.json under a validation batch root",
    )
    forensic_validation_batches_assess.add_argument("--root-dir", required=True, help="Directory created by forensic-validation-batches")
    forensic_validation_batches_assess.add_argument("--output", help="Optional JSON assessment output path")
    forensic_validation_batches_assess.add_argument(
        "--strict-external",
        action="store_true",
        help="Exit non-zero unless every dataset is backed by non-smoke external validation evidence",
    )
    forensic_validation_batches_assess.add_argument(
        "--strict-commercial",
        action="store_true",
        help="Exit non-zero unless every dataset is commercial-grade ready",
    )
    forensic_validation_batches_assess.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    forensic_validation_smoke_populate = sub.add_parser(
        "forensic-validation-smoke-populate",
        help="Populate validation batches with deterministic internal smoke evidence",
        description="Fill every generated validation pack dataset with synthetic evidence and clean internal diff output for plumbing verification",
    )
    forensic_validation_smoke_populate.add_argument("--root-dir", required=True, help="Directory created by forensic-validation-batches")
    forensic_validation_smoke_populate.add_argument("--output", help="Optional JSON smoke manifest output path")
    forensic_validation_smoke_populate.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    forensic_validation_evidence_import = sub.add_parser(
        "forensic-validation-evidence-import",
        help="Import external validation evidence paths into generated validation batches",
        description="Apply a manifest of source/RapidTriage/reference/diff/signoff paths to validation packs and rerun aggregate assessment",
    )
    forensic_validation_evidence_import.add_argument("--root-dir", required=True, help="Directory created by forensic-validation-batches")
    forensic_validation_evidence_import.add_argument("--manifest", required=True, help="JSON manifest with datasets and evidence paths")
    forensic_validation_evidence_import.add_argument("--output", help="Optional JSON import manifest output path")
    forensic_validation_evidence_import.add_argument("--json", action="store_true", help="Print machine-readable JSON")


def register_confidence_commands(sub: argparse._SubParsersAction) -> None:
    """confidence-dashboard, parser-explainability and reproducibility-kit."""
    confidence_dashboard = sub.add_parser(
        "confidence-dashboard",
        help="Summarize report-grade, validation-required, triage, and unsupported result counts",
        description="Build an evidence confidence dashboard from a completed run",
    )
    confidence_dashboard.add_argument("run_output", help="Completed run output directory or rapidtriage-run-summary.json")
    confidence_dashboard.add_argument("--output", help="Optional JSON output path")
    confidence_dashboard.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    parser_explainability = sub.add_parser(
        "parser-explainability",
        help="Export parser/source/provenance explanations for run records",
        description="Build a parser explainability report for source path, parser version, hashes, offsets, and validation state",
    )
    parser_explainability.add_argument("run_output", help="Completed run output directory or rapidtriage-run-summary.json")
    parser_explainability.add_argument("--output", help="Optional JSON output path")
    parser_explainability.add_argument("--markdown-output", help="Optional Markdown output path")
    parser_explainability.add_argument("--limit", type=int, default=500, help="Maximum records to include")
    parser_explainability.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    reproducibility = sub.add_parser(
        "reproducibility-kit",
        help="Compare two completed runs for same-input/same-output reproducibility",
        description="Build a reproducibility kit with canonical output hashes and per-output diffs",
    )
    reproducibility.add_argument("--baseline-run", required=True, help="Baseline run directory or summary JSON")
    reproducibility.add_argument("--candidate-run", required=True, help="Candidate run directory or summary JSON")
    reproducibility.add_argument("--output-dir", required=True, help="Directory for reproducibility JSON/Markdown outputs")
    reproducibility.add_argument("--json", action="store_true", help="Print machine-readable JSON")
