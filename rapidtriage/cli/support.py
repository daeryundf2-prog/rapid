"""``rapidtriage support-bundle``: the scrubbed diagnostics ZIP to send when asking for help."""

from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from collections.abc import Mapping
from pathlib import Path

from ..core.failures import explain_failure, failure_text
from ..core.files import path_is_within
from ..core.jobs import default_state_path
from ..core.run.plan import PLAN_FILE_NAME
from ..core.run.progress import load_run_progress_view
from ..core.run_summary_file import RUN_SUMMARY_NAME, read_run_summary_bytes
from ..core.support_bundle import (
    RunDiagnostics,
    saved_private_values,
    write_support_bundle,
)
from .helpers import resolved_path


def _read_json(path: Path) -> Mapping[str, object] | None:
    try:
        payload = json.loads(read_run_summary_bytes(path).decode("utf-8"))
    except (OSError, ValueError):
        return None
    return payload if isinstance(payload, Mapping) else None


def read_run_diagnostics(output_dir: Path) -> RunDiagnostics | None:
    """What the run folder ``output_dir`` records (``None`` when it is not a run folder)."""
    progress = load_run_progress_view(output_dir)
    plan = _read_json(output_dir / PLAN_FILE_NAME)
    summary = _read_json(output_dir / RUN_SUMMARY_NAME)
    if progress is None and plan is None and summary is None:
        return None
    if plan is not None and not isinstance((progress or {}).get("plan"), Mapping):
        progress = {**(progress or {}), "plan": plan}
    return RunDiagnostics(job=None, progress=progress, summary=summary)


def _evidence_root(run: RunDiagnostics) -> Path | None:
    for source, key in ((run.progress, "run_root"), (run.summary, "root")):
        root = (source or {}).get(key)
        if isinstance(root, str) and root:
            return Path(root)
    return None


def handle_support_bundle(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
    output = resolved_path(args.output)
    if output.exists():
        parser.error(f"--output: 이미 있는 파일입니다: {output}. 다른 이름을 지정하세요.")
    run = None
    if args.run:
        run_dir = resolved_path(args.run)
        run = read_run_diagnostics(run_dir)
        if run is None:
            parser.error(f"--run: 처리 작업 출력 폴더가 아니거나 읽을 수 없습니다: {run_dir}")
        root = _evidence_root(run)
        if root is not None and path_is_within(output, root):
            parser.error("--output: 증거 폴더 안에는 저장할 수 없습니다. 다른 폴더를 지정하세요.")
    partial = output.with_name(f".{output.name}.{uuid.uuid4().hex}.tmp")
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        try:
            with partial.open("xb") as stream:
                names = write_support_bundle(stream, private=saved_private_values(default_state_path()), run=run)
            os.replace(partial, output)
        finally:
            partial.unlink(missing_ok=True)
    except OSError as exc:
        print(f"지원 묶음을 저장하지 못했습니다.\n{failure_text(explain_failure(exc))}", file=sys.stderr)
        return 1
    print(f"지원 묶음을 저장했습니다: {output}")
    print(f"들어 있는 파일: {', '.join(names)}")
    print("보내기 전에 README.txt와 내용을 확인하세요. 자동으로 전송되지 않습니다.")
    return 0


HANDLERS = {"support-bundle": handle_support_bundle}
