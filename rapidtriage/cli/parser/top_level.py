"""The top-level rapidtriage argument parser."""

from __future__ import annotations

import argparse
import textwrap

from ... import __version__
from ...artifacts.windows.registry_engine import REGISTRY_ENGINE_ENV, REGISTRY_ENGINES
from .analyze import (
    register_ocr_indicator_commands,
    register_search_commands,
    register_source_commands,
)
from .benchmark import register_benchmark_commands, register_large_database_commands
from .case import (
    register_case_bookmark_command,
    register_case_catalog_command,
    register_case_custody_commands,
    register_case_db_commands,
    register_case_db_export_commands,
    register_case_report_commands,
    register_sample_command,
)
from .collect import (
    register_cloud_collect_command,
    register_collect_profile_commands,
    register_recovery_commands,
    register_vsc_commands,
)
from .evidence import register_evidence_image_commands
from .kakao import (
    register_kakaotalk_macos_collect_command,
    register_kakaotalk_message_commands,
    register_kakaotalk_windows_commands,
)
from .readiness import (
    register_commercial_readiness_command,
    register_confidence_commands,
    register_forensic_validation_commands,
)
from .run import register_run_command, register_run_control_commands
from .scan import (
    register_artifact_commands,
    register_compare_extract_commands,
    register_document_commands,
    register_file_commands,
)
from .system import (
    register_plugin_commands,
    register_system_commands,
    register_web_command,
)
from .validation import (
    register_trusted_diff_commands,
    register_validation_package_commands,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rapidtriage",
        description="Lightweight forensic triage CLI with OS-independent core and pluggable artifact providers",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage manifest . --output rapidtriage-manifest.json
              rapidtriage docs . -k incident -k registry --output rapidtriage-docs.json
              rapidtriage docs . -k incident --index-output rapidtriage-docs-index.json
              rapidtriage docs-index-search rapidtriage-docs-index.json -k incident
              rapidtriage files . --output rapidtriage-files.json
              rapidtriage collect-plan /Volumes/case-mount --profile intrusion --output rapidtriage-collect-plan.json
              rapidtriage collect-export /Volumes/case-mount ./collect-export --profile intrusion --copy
              rapidtriage compare ./before.txt ./after.txt --output compare.json
              rapidtriage vsc-compare ./current ./vss/snapshot-1 --output vsc-delta.json
              rapidtriage carve /cases/image-mount --output-dir ./carve-review --extract
              rapidtriage files . --category executables --ext exe --modified-after 2025-01-01 --output recent-executables.json
              rapidtriage extract rapidtriage-files.json ./extract-out --category documents --ext txt
              rapidtriage extract rapidtriage-docs.json ./docs-out --kind pdf
              rapidtriage extract rapidtriage-files.json ./extract-out --dry-run --max-file-count 100
              rapidtriage artifacts . --kind browser --output rapidtriage-artifacts-browser.json
              rapidtriage cloud-collect ./cloud-api-manifest.json --output-dir ./cloud-api-raw
              rapidtriage timeline . --output rapidtriage-timeline.json --report rapidtriage-timeline-report.md
              rapidtriage case ./incident-case.json --source rapidtriage-timeline.json --pointer /events/0 --tag suspicious
              rapidtriage manifest /Volumes/case-mount --input-kind mounted-image
              rapidtriage run . --mode fraud --output-dir ./rapidtriage-run --read-only
              rapidtriage run ./case.E01 --mode fraud --output-dir ./rapidtriage-run-e01
              rapidtriage search ./rapidtriage-run-fraud -k invoice -k password
              rapidtriage indicators ./rapidtriage-run-fraud --output rapidtriage-indicators.json
              rapidtriage sample --run --overwrite
              rapidtriage case-db ./rapidtriage-case.db --create-case CASE-001 --name "Case 001"
              rapidtriage case-search ./rapidtriage-case.db --case-id CASE-001 -k password
              rapidtriage case-review ./rapidtriage-case.db --case-id CASE-001 --target-type indexed_document --target-id 1 --status relevant --verification-status source_opened
              rapidtriage case-db-report ./rapidtriage-case.db --case-id CASE-001 --output report-candidates.json
              rapidtriage evidence ./case.E01
              rapidtriage benchmark --output-dir ./rapidtriage-benchmark --file-count 1000
              rapidtriage validation --output-dir ./rapidtriage-validation --overwrite
              rapidtriage commercial-readiness --output-dir ./commercial-readiness --json
              rapidtriage cross-tool-validate --rapid-output rapidtriage-artifacts-eventlog.json --reference-output evtxecmd=EvtxECmd.csv
              rapidtriage confidence-dashboard ./rapidtriage-run --json
              rapidtriage case-catalog --add-run ./rapidtriage-run --case-id CASE-001 --list
              rapidtriage timeline-export ./rapidtriage-run --source artifacts --output timeline-export.json
              rapidtriage normalize ./rapidtriage-run --output normalized-case.json
              rapidtriage bundle ./rapidtriage-case.json --allowed-root /cases/mount --output-dir ./submission-bundle
              rapidtriage verify ./submission-bundle.zip
              rapidtriage plugins --list
              rapidtriage doctor --json
              rapidtriage web --host 127.0.0.1 --port 8765
            """
        ),
    )
    parser.add_argument("--version", action="version", version=f"rapidtriage {__version__}")
    parser.add_argument(
        "--registry-engine",
        choices=REGISTRY_ENGINES,
        default=None,
        help=(
            f"Registry hive reader: auto (default: rust when rapid_registry_native loads, else python with a "
            f"warning), python, or rust (overrides {REGISTRY_ENGINE_ENV}). "
            "A requested but unavailable Rust build falls back to Python with a notice on each registry-hive row"
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)
    register_document_commands(sub)
    register_artifact_commands(sub)
    register_kakaotalk_message_commands(sub)
    register_kakaotalk_windows_commands(sub)
    register_kakaotalk_macos_collect_command(sub)
    register_cloud_collect_command(sub)
    register_file_commands(sub)
    register_collect_profile_commands(sub)
    register_vsc_commands(sub)
    register_recovery_commands(sub)
    register_compare_extract_commands(sub)
    register_search_commands(sub)
    register_source_commands(sub)
    register_ocr_indicator_commands(sub)
    register_system_commands(sub)
    register_case_custody_commands(sub)
    register_sample_command(sub)
    register_case_db_commands(sub)
    register_case_db_export_commands(sub)
    register_evidence_image_commands(sub)
    register_benchmark_commands(sub)
    register_large_database_commands(sub)
    register_validation_package_commands(sub)
    register_commercial_readiness_command(sub)
    register_forensic_validation_commands(sub)
    register_trusted_diff_commands(sub)
    register_confidence_commands(sub)
    register_case_catalog_command(sub)
    register_case_report_commands(sub)
    register_plugin_commands(sub)
    register_case_bookmark_command(sub)
    register_run_command(sub)
    register_run_control_commands(sub)
    register_web_command(sub)
    return parser
