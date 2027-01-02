"""Compatibility package preserving the original cli.py namespace."""

from __future__ import annotations

import json
import os
import sys
import traceback

from ..artifacts.windows.registry_engine import REGISTRY_ENGINE_ENV
from ..core import app_log as _app_log
from ..core import telemetry as _telemetry
from ..core.access_times import keep_access_times
from ..core.e01_lazy import plans_below, remember_evidence, serving_results
from ..core.evidence_text import PLAIN_ERRORS
from ..core.failures import explain_failure as _explain_failure
from ..core.failures import failure_text as _failure_text
from ..core.json_stream import read_member
from ..core.local_paths import path_within
from ..core.on_demand_open import noting_refused
from ..core.rules import RuleConfigError, load_rule_set
from ..core.run.output_claim import recorded_evidence_path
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
        return _with_result(handler, args, parser, rule_set)
    parser.error(f"unknown command: {args.command}")
    return 2


_RESULT_ARGUMENTS = {"source-read": ("run_output",), "source-search": ("run_output",), "extract": ("input_json",), "bundle": ("run_summary", "case_json")}
"""The commands that hand out content of evidence files, with the arguments that name a result of Rapid, the first one given first."""


def _with_result(handler, args, parser, rule_set) -> int:
    """Run a command; one that hands out evidence reads the files that a run left in its image, and fails when one cannot be read.

    WHY: evidence: only the folder named as a result is served. Nothing else on the command line, and nothing that lies in it, is changed."""
    if args.command not in (*_RESULT_ARGUMENTS, "compare"):
        return handler(args, parser, rule_set)
    named = next(filter(None, (getattr(args, name) for name in _RESULT_ARGUMENTS.get(args.command, ()))), None)
    folder = None
    if named is not None:
        result = resolved_path(named)
        folder = result if result.is_dir() else result.parent
        listed = _root_of_listing(result) if args.command == "extract" else None
        if listed is not None and any(path_within(str(plan.parent), listed) for plan in plans_below(folder)):
            # WHY: evidence: a run lists the files below the folder that it took out of its image; a list of more than that is one of evidence.
            remember_evidence(listed)
        for evidence in (recorded_evidence_path(folder), *map(resolved_path, getattr(args, "allowed_root", None) or ())):
            if evidence is not None and not path_within(str(evidence), str(folder)):
                remember_evidence(evidence)
    with noting_refused() as unread, serving_results(folder):
        code = handler(args, parser, rule_set)
    if unread and not code:
        path, reason = next(iter(unread.items()))
        print(f"읽지 못한 증거 파일이 {len(unread):,}개 있어 결과가 완전하지 않습니다. {path}: {reason}", file=sys.stderr)
        return 1
    return code


def _root_of_listing(path) -> str | None:
    """The evidence of a list of files; what is wrong with the list, the command itself tells."""
    try:
        root = read_member(path, "root")
    except (OSError, ValueError, KeyError):
        return None
    return root if isinstance(root, str) and root else None


def app_main(argv=None) -> int:
    """``rapidtriage`` console script: the app itself, so it writes the log file and local telemetry (unless turned off)."""
    return _run_as_app(main, argv)


def web_app_main(argv=None) -> int:
    """``rapidtriage-web`` console script (see :func:`app_main`)."""
    return _run_as_app(web_main, argv)


def _run_as_app(command, argv) -> int:
    """Run ``command``; an unhandled error is explained in Korean and its traceback goes to the log file."""
    _use_utf8_streams()
    keep_access_times()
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
