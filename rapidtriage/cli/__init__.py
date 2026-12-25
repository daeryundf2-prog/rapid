"""Compatibility package preserving the original cli.py namespace."""

from __future__ import annotations

import json
import os
import sys
import traceback

from ..artifacts.windows.registry_engine import REGISTRY_ENGINE_ENV
from ..core import app_log as _app_log
from ..core import telemetry as _telemetry
from ..core.evidence_text import PLAIN_ERRORS
from ..core.failures import explain_failure as _explain_failure
from ..core.failures import failure_text as _failure_text
from ..core.input_root import PackedInputError
from ..core.rules import RuleConfigError, load_rule_set
from . import (
    analyze,
    benchmark,
    case,
    collect,
    kakao,
    runops,
    scan,
    support,
    telemetry,
    verify,
)
from . import validation as _validation
from .helpers import resolved_path, write_kakaotalk_message_residue_csv
from .parser import build_parser
from .web import build_web_parser, run_web_server, web_main

HANDLERS = {
    **analyze.HANDLERS,
    **benchmark.HANDLERS,
    **case.HANDLERS,
    **collect.HANDLERS,
    **kakao.HANDLERS,
    **runops.HANDLERS,
    **scan.HANDLERS,
    **support.HANDLERS,
    **telemetry.HANDLERS,
    **_validation.HANDLERS,
    **verify.HANDLERS,
}


REMOVED_INDEX_OPTIONS = {"run": "--docs-index", "docs": "--index-output"}
REMOVED_INDEX_NOTICE = (
    "문서 색인 파일(--docs-index, --index-output, docs-index-search)은 없어졌습니다. "
    "사건 검색을 쓰세요: `rapidtriage case-search` 또는 콘솔의 검색 화면."
)


def _asks_for_removed_index(words: list[str]) -> bool:
    """Whether the command line names the word index file that runs wrote up to 2026-12-25."""
    command = next((word for word in words if word in HANDLERS or word == "docs-index-search"), "")
    option = REMOVED_INDEX_OPTIONS.get(command)
    return command == "docs-index-search" or any(word.partition("=")[0] == option for word in words)


def _use_utf8_streams() -> None:
    # Emit UTF-8 regardless of the console codec (cp1252 CI consoles crash on
    # non-ASCII evidence text such as Korean filenames and arrow glyphs).
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors=PLAIN_ERRORS)


def main(argv=None) -> int:
    _use_utf8_streams()
    if _asks_for_removed_index(sys.argv[1:] if argv is None else list(argv)):
        print(REMOVED_INDEX_NOTICE, file=sys.stderr)
        return 2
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

    handler = HANDLERS.get(args.command)
    if handler is not None:
        try:
            return handler(args, parser, rule_set)
        except PackedInputError as exc:
            parser.error(str(exc))
    parser.error(f"unknown command: {args.command}")
    return 2


def app_main(argv=None) -> int:
    """``rapidtriage`` console script: the app itself, so it writes the log file and local telemetry (unless turned off)."""
    return _run_as_app(main, argv)


def web_app_main(argv=None) -> int:
    """``rapidtriage-web`` console script (see :func:`app_main`)."""
    return _run_as_app(web_main, argv)


def _run_as_app(command, argv) -> int:
    """Run ``command``; an unhandled error is explained in Korean and its traceback goes to the log file."""
    _use_utf8_streams()
    _telemetry.activate_for_process()
    _app_log.configure_app_logging()
    try:
        return command(argv)
    except Exception as exc:
        log_path = _app_log.log_failure(exc, "rapidtriage ended with an error")
        detail = f"{type(exc).__name__}: {exc}".encode("utf-8", "backslashreplace").decode("utf-8")
        print(f"작업이 실패했습니다.\n{_failure_text(_explain_failure(exc))}\n오류: {detail}", file=sys.stderr)
        if log_path is not None:
            print(f"자세한 기록: {log_path}", file=sys.stderr)
        else:
            traceback.print_exception(type(exc), exc, exc.__traceback__)
        return 1

__all__ = [
    "HANDLERS",
    "app_main",
    "build_parser",
    "build_web_parser",
    "main",
    "run_web_server",
    "web_app_main",
    "web_main",
    "write_kakaotalk_message_residue_csv",
]
