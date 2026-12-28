"""The fingerprint stage: identify the input and decide what a resumed run may reuse."""

from __future__ import annotations

import shutil
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from ..docs import write_result
from ..hash_cache import invalidate_hash_cache_paths
from ..incremental import (
    EVIDENCE_DELTA_SCOPE_DIR_NAME,
    EvidenceDeltaContext,
    build_evidence_delta,
    materialize_delta_scope,
    scope_holds_source,
)
from ..input_root import InputRoot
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
    delta: dict[str, object] | None
    delta_context: EvidenceDeltaContext | None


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
    )
    current = state.run_cancellable(
        "fingerprint",
        lambda: build_run_input_fingerprint(
            input_root.root_path, evidence_identity=evidence_identity, live_listing=options.live_fingerprint_listing
        ),
        _fingerprinted_files,
    )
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
        options, changed=changed, identity_blockers=identity_blockers, stage_reuse_blocked=stage_reuse_blocked
    )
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

    # R-7c: when --resume is requested but the input fingerprint changed,
    # compute a per-file delta so unchanged evidence paths can keep their
    # prior files/artifact stage rows instead of being recollected.
    delta: dict[str, object] | None = None
    delta_context: EvidenceDeltaContext | None = None
    if options.resume and not options.live_fingerprint_listing and changed and previous and not cancelled:
        delta, delta_context = _plan_evidence_delta(
            previous,
            current,
            fingerprint_root=input_root.root_path,
            scan_root=scan_root,
            options=options,
            output_dir=state.paths.output_dir,
        )
        # WHY: the pipeline deletes the evidence delta scope this run copied when the run ends, and only that one.
        state.delta_scope = delta_context
    return InputProof(
        evidence_identity=evidence_identity,
        fingerprint=current,
        changed=changed,
        resume=resume,
        resume_disabled_reason=resume_disabled_reason,
        replay_of=replay_of,
        replay_comparison=replay_comparison,
        delta=delta,
        delta_context=delta_context,
    )


def _fingerprinted_files(fingerprint: Mapping[str, object]) -> int:
    return len(fingerprint["files"])


def _resume_decision(
    options: RunOptions, *, changed: bool, identity_blockers: Sequence[str], stage_reuse_blocked: bool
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


def _plan_evidence_delta(
    previous: Mapping[str, object],
    current: Mapping[str, object],
    *,
    fingerprint_root: Path,
    scan_root: Path,
    options: RunOptions,
    output_dir: Path,
) -> tuple[dict[str, object], EvidenceDeltaContext | None]:
    """The changed paths since the previous run and, when usable, the scope to recollect."""
    delta = build_evidence_delta(previous, current)
    # WHY: The in-process digest cache keys on size/mtime/inode/device, which an in-place rewrite can
    # keep; the content fingerprint proved these paths changed, so any source-tree recollection
    # (media with sidecars, unusable deltas) must read their current bytes.
    delta_paths = {str(path) for key in ("added", "changed") for path in delta.get(key) or []}
    invalidate_hash_cache_paths(
        fingerprint_root / path for path in delta_paths
    )
    if delta.get("usable") and scope_holds_source(output_dir / EVIDENCE_DELTA_SCOPE_DIR_NAME, fingerprint_root):
        # WHY: rebuilding the scope empties its folder first, which would delete evidence stored inside it.
        delta["usable"] = False
        delta["blockers"] = [
            *(delta.get("blockers") or []),
            "evidence root lies inside the delta scope folder; full recollection",
        ]
    if not delta.get("usable"):
        return delta, None
    blockers = [str(item) for item in delta.get("blockers") or []]
    scope_manifest = materialize_delta_scope(
        fingerprint_root,
        output_dir / EVIDENCE_DELTA_SCOPE_DIR_NAME,
        delta.get("scope_paths") or [],
    )
    if skipped := scope_manifest.get("skipped"):
        # WHY: the files stage of the delta never sees evidence that could not be copied, and the merge drops its earlier row
        # as changed; a first run lists it from its folder entry, so this run collects everything again.
        shutil.rmtree(scope_manifest["scope_root"], ignore_errors=True)
        reasons = ", ".join(f"{reason} {count}" for reason, count in sorted(Counter(str(row["reason"]) for row in skipped).items()))
        delta["usable"] = False
        delta["blockers"] = [
            *(delta.get("blockers") or []),
            f"{len(skipped)} added or changed file(s) could not be copied for the delta ({reasons}); full recollection",
        ]
        return delta, None
    files_delta_enabled = options.known_good_unset
    if not files_delta_enabled:
        blockers.append(
            "known-good feeds change candidate classification; files stage delta disabled"
        )
    # WHY: The file cap applies to the whole evidence tree. A change can displace an unchanged
    # row or admit a previously omitted file that has no saved row to reuse.
    if options.scan_limit and any(
        len(fingerprint["files"]) > options.scan_limit
        for fingerprint in (previous, current)
    ):
        files_delta_enabled = False
        blockers.append("file collection cap may affect candidate selection; files stage delta disabled")
    if scan_root != fingerprint_root:
        files_delta_enabled = False
        blockers.append(
            "scan scope narrower than the fingerprinted input root; files stage delta disabled"
        )
    context = EvidenceDeltaContext(
        scope_root=Path(str(scope_manifest["scope_root"])),
        source_root=fingerprint_root,
        scope_file_count=int(scope_manifest.get("file_count") or 0),
        added=frozenset(str(path) for path in (delta.get("added") or [])),
        removed=frozenset(str(path) for path in (delta.get("removed") or [])),
        changed=frozenset(str(path) for path in (delta.get("changed") or [])),
        unchanged=frozenset(str(path) for path in (delta.get("unchanged_paths") or [])),
        files_delta_enabled=files_delta_enabled,
        # Fingerprint and providers share the input root.
        artifacts_delta_enabled=True,
        blockers=tuple(blockers),
        scope_manifest=scope_manifest,
        previous_fingerprint=delta["previous_fingerprint"],
    )
    if blockers:
        delta["blockers"] = blockers
    return delta, context
