"""Arguments of the readiness, forensic-validation and confidence commands."""

from __future__ import annotations

import argparse
import textwrap

from ...core.commercial_readiness import MATURITY_GATE_ORDER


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
