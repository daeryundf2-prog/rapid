"""Compatibility package preserving the original cli.py namespace."""

from __future__ import annotations

import json
import os
import sys

from ..artifacts.windows.registry_engine import REGISTRY_ENGINE_ENV
from ..core import telemetry as _telemetry
from ..core.rules import RuleConfigError, load_rule_set
from . import (
    analyze,
    benchmark,
    case,
    collect,
    kakao,
    readiness,
    runops,
    scan,
    telemetry,
)
from . import validation as _validation
from .helpers import (
    add_rules_argument,
    add_web_arguments,
    build_source_read_review_note,
    compact_commercial_readiness_payload,
    load_image_workflow_rows,
    load_source_read_review_package,
    parse_named_cli_values,
    resolved_path,
    warn_skipped_rules,
    write_kakaotalk_message_residue_csv,
)
from .parser import build_parser
from .web import build_web_parser, run_web_server, web_main

HANDLERS = {
    **analyze.HANDLERS,
    **benchmark.HANDLERS,
    **case.HANDLERS,
    **collect.HANDLERS,
    **kakao.HANDLERS,
    **readiness.HANDLERS,
    **runops.HANDLERS,
    **scan.HANDLERS,
    **telemetry.HANDLERS,
    **_validation.HANDLERS,
}


def main(argv=None) -> int:
    # Emit UTF-8 regardless of the console codec (cp1252 CI consoles crash on
    # non-ASCII evidence text such as Korean filenames and arrow glyphs).
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "registry_engine", None):
        # Process-wide switch read by NativeRegistryHive (and inherited by child processes).
        os.environ[REGISTRY_ENGINE_ENV] = args.registry_engine
    rule_set = None
    if getattr(args, "rules", None):
        try:
            rule_set = load_rule_set(resolved_path(args.rules))
        except (FileNotFoundError, OSError, json.JSONDecodeError, RuleConfigError) as exc:
            parser.error(f"invalid rules file: {exc}")
        warn_skipped_rules(rule_set)

    handler = HANDLERS.get(args.command)
    if handler is not None:
        return handler(args, parser, rule_set)
    parser.error(f"unknown command: {args.command}")
    return 2


def app_main(argv=None) -> int:
    """``rapidtriage`` console script: the app itself, so local telemetry records (unless turned off)."""
    _telemetry.activate_for_process()
    return main(argv)


def web_app_main(argv=None) -> int:
    """``rapidtriage-web`` console script (see :func:`app_main`)."""
    _telemetry.activate_for_process()
    return web_main(argv)

__all__ = [
    "HANDLERS",
    "add_rules_argument",
    "add_web_arguments",
    "app_main",
    "build_parser",
    "build_source_read_review_note",
    "build_web_parser",
    "compact_commercial_readiness_payload",
    "load_image_workflow_rows",
    "load_source_read_review_package",
    "main",
    "parse_named_cli_values",
    "run_web_server",
    "web_app_main",
    "web_main",
    "write_kakaotalk_message_residue_csv",
]
