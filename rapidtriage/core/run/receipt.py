"""What the run audit records: output files, engine builds, plan notes."""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..collection_scope import decoder_audit_fields
from ..e01_extract_engine import (
    E01_EXTRACT_METADATA_PREFIX,
    E01_PYTHON_EXTRACT_ENGINE_LABEL,
)
from ..e01_lazy import (
    FILLED_FILE_NAME,
    SERVER_LOG_NAME,
    STATS_FILE_NAME,
    read_plan_meta,
)
from ..e01_lazy import PLAN_FILE_NAME as LAZY_PLAN_FILE_NAME
from ..mediascan_engine import summarize_builds
from ..native_engines import PYTHON, RUST, engine_statuses, package_source_identity
from .output_claim import RUN_LOCK_NAME
from .progress import RUN_PROGRESS_FILE_NAME


def audited_run_outputs(
    output_dir: Path,
    listed: Sequence[tuple[str, Path]],
    *,
    live_files: Sequence[Path],
) -> list[tuple[str, Path]]:
    """Every file in the output folder, for the audit's integrity list.

    ``listed`` keeps its stage labels; any other regular file under
    ``output_dir`` (derived analyses, row stores, earlier runs' files in a
    resumed folder...) is added as ``output-file:<relative path>``, so the
    receipt re-verifies every byte a recipient gets. ``live_files`` (the audit
    itself and the progress file, still written after the audit) are left out, and
    so is the lock file that the run removes at its end.
    """
    # WHY: provenance: the process that serves an on-demand E01 tree writes these three after the audit too.
    served = [
        plan.with_name(name)
        for plan in _on_demand_plans(output_dir)
        for name in (FILLED_FILE_NAME, STATS_FILE_NAME, SERVER_LOG_NAME)
    ]
    left_out = (*live_files, output_dir / RUN_LOCK_NAME, *served)
    known = {path.resolve() for path in left_out} | {path.expanduser().resolve() for _label, path in listed}
    swept = [
        (f"output-file:{relative}", path)
        for path, relative in sorted(_other_files(output_dir, {os.path.normcase(path) for path in known}))
    ]
    return [*listed, *swept]


def _on_demand_plans(output_dir: Path) -> list[Path]:
    return [*output_dir.glob(LAZY_PLAN_FILE_NAME), *output_dir.glob(f"*/{LAZY_PLAN_FILE_NAME}")]


def on_demand_tree_roots(output_dir: Path) -> set[str]:
    """Extraction folders under ``output_dir`` served on demand from their E01 image: no bytes of
    theirs were written by the run, and the catalog and plan beside each bind every file to it."""
    roots: set[str] = set()
    for plan in _on_demand_plans(output_dir):
        roots.add(os.path.normcase(os.path.abspath(str(read_plan_meta(plan)["extract_dir"]))))
    return roots


def _other_files(output_dir: Path, known: set[str]) -> list[tuple[Path, str]]:
    """The regular files under ``output_dir`` whose resolved path is not in ``known``, each with its
    relative path; on-demand trees and links are left out."""
    skipped_roots = on_demand_tree_roots(output_dir)
    found: list[tuple[Path, str]] = []
    folders = [(output_dir, "")]
    while folders:
        folder, relative = folders.pop()
        # WHY: an output folder holds every extracted evidence file (98,000 for a Windows 7 image); resolving its folder
        # once and taking the kind from the listing replaces four system calls per file.
        resolved = os.path.normcase(os.path.realpath(folder))
        try:
            with os.scandir(folder) as entries:
                for entry in entries:
                    if entry.is_dir(follow_symlinks=False):
                        if os.path.normcase(os.path.abspath(entry.path)) not in skipped_roots:
                            folders.append((folder / entry.name, f"{relative}{entry.name}/"))
                    elif entry.is_file(follow_symlinks=False) and (
                        f"{resolved}{os.sep}{os.path.normcase(entry.name)}" not in known
                    ):
                        found.append((folder / entry.name, f"{relative}{entry.name}"))
        except PermissionError:
            continue
    return found


AUDIT_OUTPUT_SNAPSHOT_NOTE = (
    "산출물 해시 시점: 모든 단계가 끝난 뒤 감사 기록 직전. 이후에도 갱신되는 "
    f"{RUN_PROGRESS_FILE_NAME}와 감사 파일 자체는 목록에서 제외."
)


def native_engine_executions(
    image_manifest: Mapping[str, object] | None, *,
    files_payload: Mapping[str, object] | None = None, files_profile_reused: bool = False,
) -> dict[str, dict[str, str | None]]:
    """Which engines produced the extraction and files outputs, including runtime fallbacks.
    Media scan outcomes are accumulated from the image rows in the final media checkpoint."""
    outcomes: dict[str, dict[str, str | None]] = {}
    manifest = image_manifest or {}
    prefix = E01_EXTRACT_METADATA_PREFIX
    if manifest.get(prefix):
        outcomes["e01-extract"] = {"engine": str(manifest[prefix]), "fallback_reason": str(manifest.get(f"{prefix}_fallback_reason") or "")}
    elif manifest.get("engine") in (
        E01_PYTHON_EXTRACT_ENGINE_LABEL, E01_PYTHON_EXTRACT_ENGINE_LABEL.replace("pyewf+", "raw+")
    ):
        outcomes["e01-extract"] = {"engine": PYTHON, "fallback_reason": ""}

    summary = (files_payload or {}).get("summary")
    profile = summary.get("fuzzy_text_duplicate_profile") if isinstance(summary, Mapping) else None
    if isinstance(profile, Mapping) and "engine" in profile:
        outcomes["textdup"] = {
            "engine": str(profile["engine"]) if profile["engine"] else None,
            "fallback_reason": str(profile.get("engine_fallback_reason") or ""),
            "execution_source": "reused-files-profile" if files_profile_reused else "files-profile",
        }
        if profile["engine"] == RUST:
            outcomes["textdup"]["executed_sha256"] = str(profile.get("engine_sha256") or "") or None
    return outcomes


def run_tool_build_identity(
    evtx_engine: object = None, *, live_output: bool = False, executed: Mapping[str, Mapping[str, str | None]] | None = None,
    media_scan_builds: list[dict[str, object]] | None = None,
) -> dict[str, object]:
    """Version and source digest of the rapidtriage package that ran, and its native engines.

    ``native_engines`` names per engine (:func:`~rapidtriage.core.native_engines.engine_statuses`)
    the loaded Rust build (file, sha256, version, source digest: the package digest covers no
    compiled engine) and the engine selected from it and the request (``selected``; why Python in
    ``fallback_reason``). ``executed`` (:func:`native_engine_executions`) is the engine that
    processed the run's input and why it is not the selected one (``executed_fallback_reason``):
    a Rust engine that fails on an input hands it to Python while its build still loads. ``None``
    when there was no observed execution; rows name the engine that decoded them.
    Media scans that used both backends report ``mixed``.
    For Rust text comparisons, ``executed_sha256`` identifies the producer even on resume,
    while ``sha256`` still describes the installation at the time of this receipt.
    The Prefetch XPRESS decoder and the streaming row writer report their observed engines
    (mixed when both ran) and runtime retry counts from the run scope.
    The legacy active selection is unambiguous when there was no runtime fallback.
    ``evtx_engine`` is the eventlog collector option (``collector_options``), which overrides the
    environment for EVTX, so the EVTX entry is the selection the rows got."""
    outcomes = executed or {}
    decoder_fields = decoder_audit_fields()
    engines = []
    for status in engine_statuses(str(evtx_engine) if evtx_engine else None):
        entry = dict(status)
        if live_output and status["engine"] == "collect":
            entry["active"] = PYTHON
            entry["fallback_reason"] = "live-output-in-evidence: Python reads the changing run output"
        outcome = outcomes.get(str(status["engine"]))
        if status["engine"] == "mediascan" and media_scan_builds is not None:
            entry["executed_this_run"] = outcome["engine"] if outcome else None
            entry["row_builds"] = media_scan_builds
            outcome = summarize_builds(media_scan_builds)
        entry["selected"] = entry["active"]
        entry["executed"] = outcome["engine"] if outcome else None
        entry["executed_fallback_reason"] = outcome["fallback_reason"] if outcome else ""
        if outcome and "execution_source" in outcome:
            entry["execution_source"] = outcome["execution_source"]
        if outcome and "executed_sha256" in outcome:
            entry["executed_sha256"] = outcome["executed_sha256"]
        entry.update(decoder_fields.get(str(status["engine"]), {}))
        if entry["executed"] and entry["executed"] != entry["selected"]:
            del entry["active"]
        engines.append(entry)
    return {**package_source_identity(), "native_engines": engines}


def plan_control_requests(plan: Mapping[str, object] | None) -> list[dict[str, object]]:
    """Every control request the run applied (who/when/what), for the audit record."""
    control = plan.get("control") if isinstance(plan, Mapping) and isinstance(plan.get("control"), Mapping) else {}
    requests = control.get("requests") if isinstance(control, Mapping) else None
    return [dict(item) for item in requests if isinstance(item, Mapping)] if isinstance(requests, list) else []


def short_read_audit_notes(artifact_payloads: Mapping[str, Mapping[str, object]]) -> list[str]:
    notes = []
    for kind, payload in sorted(artifact_payloads.items()):
        errors = payload.get("parser_errors")
        if isinstance(errors, list):
            for error in errors:
                if isinstance(error, Mapping) and error.get("error_type") == "ShortReadError":
                    notes.append(f"{kind}: {error.get('path')}: {error.get('message')}")
    return notes


def plan_audit_notes(plan: Mapping[str, object] | None) -> list[str]:
    """Korean audit notes: one per failed/skipped/cancelled/partial plan task ("부분 처리 작업: ...")."""
    if not isinstance(plan, Mapping):
        return []
    notes: list[str] = []
    labels = {"skipped": "건너뜀", "cancelled": "취소", "partial": "일부 완료(취소)", "failed": "실패"}
    for group in plan.get("groups") or []:
        if not isinstance(group, Mapping):
            continue
        for task in group.get("tasks") or []:
            if not isinstance(task, Mapping):
                continue
            status = str(task.get("status") or "")
            if status not in labels or task.get("reason") in {"옵션 꺼짐", "케이스 DB 꺼짐", "폴더 입력"}:
                continue
            requested = task.get("requested_by") if isinstance(task.get("requested_by"), Mapping) else {}
            who = f"{requested.get('actor')}, {requested.get('at')}" if requested else "사유 기록"
            label = labels[status]
            if status == "partial" and not requested:
                label = "일부 완료(읽기 오류)" if task.get("parser_error_count") else "일부 완료"
            notes.append(
                f"부분 처리 작업: 그룹 {group.get('label')} · {task.get('label')} {label} ({who}) — {task.get('reason') or task.get('message') or ''}"
            )
    if plan.get("outcome") in {"partial", "cancelled"}:
        notes.append(f"처리 작업 결과: {plan.get('outcome')}")
    resumed = plan.get("resumed_from") if isinstance(plan.get("resumed_from"), Mapping) else None
    if resumed:
        requests = resumed.get("control_requests") or []
        notes.append(
            f"이어서 실행: 이전 처리 작업 결과 {resumed.get('outcome') or resumed.get('status')}, 이전 제어 요청 {len(requests)}건"
            " (plan.resumed_from)"
        )
    return notes
