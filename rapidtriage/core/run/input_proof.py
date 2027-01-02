"""The fingerprint stage: identify the input and decide what a resumed run may reuse."""

from __future__ import annotations

import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from ..docs import write_result
from ..hash_cache import invalidate_hash_cache_paths
from ..input_root import InputRoot
from ..merged_results import start_reading_again
from .incremental_indexing import (
    build_incremental_reuse_plan,
    build_run_evidence_identity,
    build_run_input_fingerprint,
    compare_replay_input_fingerprint,
    fingerprint_reuse_blockers,
    incremental_fingerprints_equivalent,
    incremental_indexing_core_accuracy_gates,
    load_reusable_json,
    refresh_incremental_fingerprint_manifest,
)
from .stage_state import RunOptions, StageState


@dataclass(frozen=True)
class InputProof:
    """The input fingerprint of a run and what it allows ``--resume`` to reuse."""

    evidence_identity: Mapping[str, object]
    fingerprint: dict[str, object]
    changed: bool
    resume: bool
    resume_disabled_reason: str
    replay_of: Mapping[str, object] | None
    replay_comparison: Mapping[str, object] | None
    restart_notice: str


def prove_run_input(
    input_root: InputRoot,
    *,
    scan_root: Path,
    options: RunOptions,
    state: StageState,
    stage_reuse_blocked: bool,
    replay_of: Mapping[str, object] | None,
) -> InputProof:
    """Fingerprint the input, compare it with the previous run's and write the fingerprint output."""
    # WHY: the default resume fingerprint hashes evidence bytes (bounded per file) so that a later
    # invocation can verify the same content. The fingerprint is
    # also bound to the evidence identity (input path, kind, scan root).
    # It covers the input root, not the profile's narrower scan scope: the
    # artifact providers read the whole input (event logs, registry hives...),
    # so a file they read must be part of the proof, or a revised log outside
    # the scan scope would leave the previous run's rows in a resumed run.
    state.progress.task_set_message(
        "fingerprint",
        "입력 지문 계산 중 (파일 메타데이터)" if options.live_fingerprint_listing else "입력 지문 계산 중 (파일 내용 해시, 파일당 16 MB 상한)",
    )
    evidence_identity = build_run_evidence_identity(
        input_root.source_path,
        input_kind=input_root.kind,
        scan_root=scan_root,
        source_state=options.evidence_state.digest,
    )
    merged = start_reading_again(state.paths.output_dir)
    current = state.run_cancellable(
        "fingerprint",
        lambda: build_run_input_fingerprint(
            input_root.root_path, evidence_identity=evidence_identity, live_listing=options.live_fingerprint_listing
        ),
        _fingerprinted_files,
    )
    if "source_state" in evidence_identity and options.evidence_state.files_method:
        current["files_method"] = options.evidence_state.files_method
    cancelled = bool(current.get("plan_status"))
    replay_comparison = None
    if replay_of:
        replay_comparison = compare_replay_input_fingerprint(replay_of, current)
        replay_of = {**replay_of, "input_comparison": replay_comparison}
    state.finish_cancellable("fingerprint", current, _fingerprinted_files(current))
    previous = (
        load_reusable_json(
            state.paths.fingerprint,
            expected_command="run-fingerprint",
            required_keys=("fingerprint",),
        )
        if state.paths.fingerprint.is_file()
        else None
    )
    identity_blockers = (
        fingerprint_reuse_blockers(previous, current)
        if previous is not None else ["previous fingerprint is missing or unreadable"]
    )
    changed = previous is None or not incremental_fingerprints_equivalent(previous, current)
    resume, resume_disabled_reason = _resume_decision(
        options, changed=changed, identity_blockers=identity_blockers, stage_reuse_blocked=stage_reuse_blocked, merged=merged
    )
    restart_notice = (
        _restart_notice(merged=merged, proven=not identity_blockers or _only_state_differs(previous, current))
        if options.resume and not resume and state.paths.fingerprint.is_file() else ""
    )
    if resume and Path(input_root.source_path).is_file() and options.evidence_state.reason:
        restart_notice = (
            f"이미지가 앞 처리 때와 같은지 확인할 수 없는 채 크기와 시각만 견주어 이어서 처리했습니다. {options.evidence_state.reason}. "
            "내용이 바뀌었을 수 있으면 처음부터 다시 처리하세요."
        )
    if restart_notice:
        state.progress.task_set_message("fingerprint", restart_notice)
        print(restart_notice, file=sys.stderr, flush=True)
    if previous is not None and changed:
        _forget_changed_digests(previous, current, input_root.root_path)
    if options.resume and changed:
        current["core_accuracy_gates"] = _reuse_disabled_gates(current)
    if previous:
        current["incremental_reuse_plan"] = build_incremental_reuse_plan(
            previous,
            current,
            resume_requested=options.resume,
            resume_effective=resume,
            resume_disabled_reason=resume_disabled_reason,
        )
        refresh_incremental_fingerprint_manifest(
            current,
            reuse_disabled=bool(resume_disabled_reason),
        )
    if cancelled and options.resume and previous is not None:
        # WHY: the previous run's complete fingerprint is what proves its finished provider outputs belong
        # to this evidence; a cancelled scan proves nothing and would force the next resume to collect again.
        current["plan_reason"] = f"{current['plan_reason']} · 이전 실행의 입력 지문 파일을 그대로 두었습니다"
    else:
        write_result(current, state.paths.fingerprint)

    return InputProof(
        evidence_identity=evidence_identity,
        fingerprint=current,
        changed=changed,
        resume=resume,
        resume_disabled_reason=resume_disabled_reason,
        replay_of=replay_of,
        replay_comparison=replay_comparison,
        restart_notice=restart_notice,
    )


def _fingerprinted_files(fingerprint: Mapping[str, object]) -> int:
    return len(fingerprint["files"])


def _resume_decision(
    options: RunOptions, *, changed: bool, identity_blockers: Sequence[str], stage_reuse_blocked: bool, merged: bool
) -> tuple[bool, str]:
    """``(resume, why it was refused or limited)`` of a run that may have asked for ``--resume``."""
    if not options.resume:
        return False, ""
    if changed:
        return False, (
            f"evidence identity not proven ({'; '.join(identity_blockers)}); rebuilding stage outputs"
            if identity_blockers
            else "input fingerprint changed; rebuilding stage outputs"
        )
    if merged:
        return False, "an earlier version merged these results from the changed files alone; rebuilding stage outputs"
    if options.live_fingerprint_listing:
        return False, "metadata-only fingerprint cannot prove evidence content"
    if stage_reuse_blocked:
        return True, (
            "previous run plan did not end complete (partial/cancelled/failed/interrupted); "
            "stage outputs are rebuilt, completed provider outputs are reused"
        )
    return True, ""


def _reuse_disabled_gates(fingerprint: Mapping[str, object]) -> object:
    summary = fingerprint.get("summary")
    summary = summary if isinstance(summary, Mapping) else {}
    return incremental_indexing_core_accuracy_gates(
        scanned_files=int(summary.get("scanned_file_count", 0)),
        max_files=int(summary.get("max_files", 0)),
        truncated=bool(summary.get("truncated", False)),
        fingerprint=str(fingerprint.get("fingerprint") or ""),
        reuse_disabled=True,
        content_hashed_files=int(summary.get("content_hashed_file_count", 0)),
    )


def _only_state_differs(previous: Mapping[str, object] | None, current: Mapping[str, object]) -> bool:
    """Whether the image has the path, size and time of the earlier run and was written to since."""
    # A different comparison method cannot prove a write or invalidate an otherwise identical fingerprint.
    if not previous or previous.get("files_method") != current.get("files_method"):
        return False
    before, now = previous.get("evidence_identity"), current.get("evidence_identity")
    if not isinstance(before, Mapping) or not isinstance(now, Mapping) or not (before.get("source_state") and now.get("source_state")):
        return False
    return {**before, "source_state": ""} == {**now, "source_state": ""}


def _restart_notice(*, merged: bool, proven: bool) -> str:
    """What the console, the terminal and the report say when a resumed run reads the evidence from the start."""
    if merged:
        return "이전 버전이 바뀐 파일만 읽어 합친 결과여서 처음부터 읽습니다."
    if proven:
        return "증거가 바뀌어 처음부터 읽습니다."
    return "증거가 앞 처리와 같은지 확인할 수 없어 처음부터 읽습니다."


def _forget_changed_digests(previous: Mapping[str, object], current: Mapping[str, object], root: Path) -> None:
    """Drop the cached digests of files whose content is not proven the same.

    WHY: the digest cache of the process keys on size, time and file ID, which an in-place rewrite of the evidence can keep."""
    known = {
        str(record.get("relative_path")): record.get("sha256")
        for record in previous.get("files") or []  # type: ignore[union-attr]
        if isinstance(record, Mapping)
    }
    invalidate_hash_cache_paths(
        # WHY: relative_path folds a backslash of a POSIX name into a slash; the exact name finds the evidence file.
        root / str(record.get("relative_path_exact") or record["relative_path"])
        for record in current.get("files") or []  # type: ignore[union-attr]
        if isinstance(record, Mapping)
        and not (record.get("sha256") and record["sha256"] == known.get(str(record.get("relative_path"))))
    )
