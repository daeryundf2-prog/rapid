"""Arguments of the runtime, plugin and web commands."""

from __future__ import annotations

import argparse
import textwrap
from pathlib import Path

from ..helpers import add_web_arguments


def register_system_commands(sub: argparse._SubParsersAction) -> None:
    """doctor, support-bundle, enterprise-policy, telemetry, rearchitecture-status and worker-parse."""
    doctor = sub.add_parser(
        "doctor",
        help="Check local runtime, optional tools, storage, and web UI assets",
        description="Check local runtime, optional tools, storage, and web UI assets",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage doctor
              rapidtriage doctor --json
              rapidtriage doctor --host 127.0.0.1 --port 8765 --strict
            """
        ),
    )
    doctor.add_argument("--json", action="store_true", help="Print machine-readable JSON")
    doctor.add_argument("--host", default="127.0.0.1", help="Host to check for web port availability")
    doctor.add_argument("--port", type=int, default=8765, help="Port to check for web server availability")
    doctor.add_argument("--app-data-dir", help="Override the app data directory to probe")
    doctor.add_argument("--input-path", type=Path, help="Check a planned input path for WSL drive access (default: current directory)")
    doctor.add_argument("--output-dir", type=Path, help="Check a planned output directory for WSL drive access")
    doctor.add_argument("--no-write-probe", action="store_true", help="Do not create a temporary write probe file")
    doctor.add_argument("--strict", action="store_true", help="Return exit code 1 when any doctor check is error")

    support_bundle = sub.add_parser(
        "support-bundle",
        help="Write a scrubbed diagnostics ZIP to send when asking for help",
        description=(
            "Write versions, the log tail, recent crash reports and one run's plan and counts to a ZIP. Paths, names, "
            "e-mail addresses, tokens and IP addresses are removed; evidence content and file names are never included. "
            "Nothing is uploaded."
        ),
    )
    support_bundle.add_argument("--output", required=True, help="ZIP file to write (must not exist)")
    support_bundle.add_argument("--run", help="Output folder of the run to describe")

    enterprise_policy = sub.add_parser(
        "enterprise-policy",
        help="Print local-only enterprise/security policy status",
        description="Print local-only enterprise policy status for telemetry, license, RBAC, and collaboration readiness",
    )
    enterprise_policy.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    telemetry = sub.add_parser(
        "telemetry",
        help="Local product telemetry: status, metrics, enable/disable, export bundle",
        description=(
            "Local-only telemetry log (docs/telemetry.md). Nothing is uploaded; 'export' writes a bundle "
            "you review and hand over yourself."
        ),
    )
    telemetry.add_argument("action", choices=["status", "metrics", "enable", "disable", "export"])
    telemetry.add_argument("--out", help="export: empty folder for events.jsonl + manifest.json")

    rearchitecture_status = sub.add_parser(
        "rearchitecture-status",
        help="Evaluate Python/Rust commercial re-architecture progress",
        description="Evaluate the staged Python/Rust re-architecture plan, worker foundation, storage foundation, and local blockers",
    )
    rearchitecture_status.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    worker_parse = sub.add_parser(
        "worker-parse",
        help="Run an isolated Rust parser worker and store ArtifactRecordV1 JSONL",
        description="Run rapid-worker as an isolated parser process and stream normalized ArtifactRecordV1 rows to JSONL",
    )
    worker_parse.add_argument("source", help="Evidence source path for the worker")
    worker_parse.add_argument("--kind", required=True, help="Worker parser kind, e.g. noop or file-inventory")
    worker_parse.add_argument("--output", required=True, help="ArtifactRecordV1 JSONL output path")
    worker_parse.add_argument("--worker", help="Path to rapid-worker executable; defaults to RAPIDTRIAGE_RUST_WORKER or PATH")
    worker_parse.add_argument("--case-id", default="CASE", help="Case ID to pass to the worker")
    worker_parse.add_argument("--source-id", default="SOURCE", help="Source ID to pass to the worker")
    worker_parse.add_argument("--timeout-seconds", type=float, default=30.0, help="Worker timeout in seconds")
    worker_parse.add_argument("--extra-arg", action="append", default=[], help="Extra raw argument for the worker; repeat as needed")
    worker_parse.add_argument("--json", action="store_true", help="Print machine-readable JSON")


def register_plugin_commands(sub: argparse._SubParsersAction) -> None:
    """plugins and keyword-packs."""
    plugins = sub.add_parser(
        "plugins",
        help="List or validate RapidTriage plugin manifests",
        description="List or validate RapidTriage plugin manifests",
    )
    plugins.add_argument("--plugin-dir", action="append", help="Directory containing plugin.json files")
    plugins.add_argument("--validate", help="Validate one plugin.json manifest")
    plugins.add_argument("--list", action="store_true", help="List built-in and discovered plugins")
    plugins.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    keyword_packs = sub.add_parser(
        "keyword-packs",
        help="List built-in keyword packs for repeatable searches",
        description="List built-in keyword packs for credentials, execution, network, browser/AI, and Windows IR review",
    )
    keyword_packs.add_argument("--json", action="store_true", help="Print machine-readable JSON")


def register_web_command(sub: argparse._SubParsersAction) -> None:
    """web."""
    web = sub.add_parser(
        "web",
        help="Start the local rapidtriage web UI and API server",
        description="Start the local rapidtriage web UI and API server",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage web
              rapidtriage web --host 127.0.0.1 --port 8765
              rapidtriage web --remote --host 0.0.0.0 --token <token>
            """
        ),
    )
    add_web_arguments(web)
