"""The top-level rapidtriage argument parser."""

from __future__ import annotations

import argparse

from ... import __version__
from ...artifacts.windows.registry_engine import REGISTRY_ENGINE_ENV, REGISTRY_ENGINES
from .analyze import (
    register_ocr_indicator_commands,
    register_search_commands,
    register_source_commands,
)
from .benchmark import register_benchmark_commands, register_sqlite_commands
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
from .command_help import CommandHelpParser
from .evidence import register_evidence_image_commands
from .kakao import (
    register_kakaotalk_macos_collect_command,
    register_kakaotalk_message_commands,
    register_kakaotalk_windows_commands,
)
from .run import register_run_command, register_run_control_commands
from .scan import (
    register_artifact_commands,
    register_compare_extract_commands,
    register_document_commands,
    register_file_commands,
)
from .system import (
    register_keyword_pack_command,
    register_system_commands,
    register_web_command,
)
from .validation import (
    register_reproducibility_command,
    register_trusted_diff_commands,
    register_validation_package_commands,
)


def build_parser() -> argparse.ArgumentParser:
    parser = CommandHelpParser(prog="rapidtriage")
    # WHY: smoke_test in scripts/build-windows-bundle.py and docs/rapidtriage-windows-quickstart.md run `rapidtriage --version`.
    parser.add_argument("--version", action="version", version=f"rapidtriage {__version__}")
    parser.add_argument(
        "--registry-engine",
        choices=REGISTRY_ENGINES,
        default=None,
        help=(
            f"레지스트리를 읽을 엔진(기본 auto: rust를 쓰고, 없으면 경고 후 python). {REGISTRY_ENGINE_ENV}보다 우선하며, "
            "고른 rust를 쓸 수 없으면 python으로 읽고 그 사실을 각 행에 남깁니다"
        ),
    )
    sub = parser.add_subparsers(dest="command", metavar="<명령>", required=True, parser_class=argparse.ArgumentParser)
    parser.command_actions = sub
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
    register_sqlite_commands(sub)
    register_validation_package_commands(sub)
    register_trusted_diff_commands(sub)
    register_reproducibility_command(sub)
    register_case_catalog_command(sub)
    register_case_report_commands(sub)
    register_keyword_pack_command(sub)
    register_case_bookmark_command(sub)
    register_run_command(sub)
    register_run_control_commands(sub)
    register_web_command(sub)
    return parser
