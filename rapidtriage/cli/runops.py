"""Run, web, doctor, and operations subcommand handlers."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import sys
import threading
import time
import unicodedata
from collections.abc import Mapping
from pathlib import Path

from ..artifacts.media import MEDIA_HASH_PROFILES
from ..core.app_log import log_failure
from ..core.artifacts import (
    ArtifactCollectionError,
    media_hash_audit_files,
    run_artifact_collection,
)
from ..core.audit import audit_path_for, write_audit_record
from ..core.case_db.earlier_decisions import why_not_same_runs
from ..core.collection_index import scratch_outside
from ..core.docs import write_result
from ..core.doctor import format_doctor_text, run_doctor
from ..core.evidence_display import EvidenceDisplay
from ..core.failures import (
    UNKNOWN,
    explain_failure,
    failure_text,
)
from ..core.files import MOBILE_INNER_DIR_NAME, path_is_within
from ..core.input_root import resolve_input_root
from ..core.jobs import default_run_output_dir
from ..core.jobs.output_dirs import earlier_results_dir
from ..core.keyword_packs import keyword_pack_library_assessment, list_keyword_packs
from ..core.report_disclosures import collect_disclosures, unopened_folder_lines
from ..core.report_text import TEXT_STATUS_LABELS, counts_text, step_label
from ..core.review_carryover import (
    CARRYOVER_FILE_NAME,
    carry_review_decisions,
    original_outputs_id,
)
from ..core.rules import RuleConfigError, load_rule_set
from ..core.run import (
    KNOWN_GOOD_FEED_ARCHIVE_DIR_NAME,
    RunModeError,
    known_good_feed_sha256,
    run_tool_build_identity,
    run_triage_mode,
)
from ..core.run.output_claim import holds_run_results, used_output_problem
from ..core.run.plan import (
    ControlFileError,
    PlanTargetError,
    append_control_request,
    build_run_plan,
    evaluate_control,
    incomplete_run_failure,
    plan_counts_brief,
    recorded_plan_outcome,
    summary_outcome,
)
from ..core.run.progress import active_run_progress, load_run_progress_view
from ..core.run_report import PLAN_OUTCOME_TEXT, document_index_counts, run_outcome
from ..core.run_summary_file import RUN_SUMMARY_NAME, read_run_summary_bytes
from ..core.worker import RustWorkerClient, WorkerError
from .helpers import (
    eventlog_collector_options,
    optional_path,
    print_json,
    resolved_path,
)
from .web import run_web_server

EXIT_CANCELLED = 130
RUN_STATUS_LABELS = {
    "running": "실행 중",
    "completed": "끝남",
    "cancelled": "취소됨",
    "failed": "실패",
    "interrupted": "중단됨",
}
PLAN_STATUS_LABELS = {
    "queued": "대기",
    "running": "실행 중",
    "completed": "완료",
    "partial": "일부 완료",
    "failed": "실패",
    "skipped": "건너뜀",
    "cancelled": "취소됨",
}


def format_scan_scope_line(payload: Mapping[str, object]) -> str:
    """One-line scan scope of a finished run (D26 #6): scanned files, document indexing, matches, candidates.

    ``Docs matches: 0`` alone read as "nothing was scanned"; the line separates the files
    scanned, the documents indexed / not indexed (with the reasons) and the keyword matches.
    """
    summary = payload.get("summary") if isinstance(payload.get("summary"), Mapping) else {}
    disclosures = payload.get("disclosures") if isinstance(payload.get("disclosures"), Mapping) else {}
    documents = disclosures.get("documents") if isinstance(disclosures.get("documents"), Mapping) else {}
    counts = document_index_counts(
        {"candidate_count": summary.get("document_candidate_count"), "match_count": summary.get("document_match_count"), **documents}
    )
    not_indexed = counts["not_indexed_status_counts"]
    reasons = counts_text(not_indexed, TEXT_STATUS_LABELS) if not_indexed else ""
    unread = documents.get("unread_files")
    possible = unread.get("possible_count") if isinstance(unread, Mapping) else 0
    return (
        f"스캔 파일: {summary.get('scanned_file_count', 0)}  "
        f"문서 후보: {counts['candidate_count']}  "
        f"텍스트 색인: {counts['indexed_count']}  "
        f"미색인: {counts['not_indexed_count']}{f' ({reasons})' if reasons else ''}  "
        f"키워드 일치: {summary.get('document_match_count', 0)}  "
        f"파일 후보: {summary.get('file_candidate_count', 0)}"
        + (f"  본문 일부가 빠졌을 수 있음: {possible:,}건" if possible else "")
    )


def format_plan_table(plan: Mapping[str, object], outcome: str | None = None) -> str:
    """Plain-text run plan: one line per group, indented task lines. ``outcome`` is how its run ended (:func:`summary_outcome`)."""
    outcome = outcome or recorded_plan_outcome(plan)
    brief = plan_counts_brief(plan) or {}
    lines = [
        f"그룹 {brief.get('groups', 0)} / 태스크 {brief.get('tasks', 0)}"
        f" · 완료 {brief.get('completed', 0)} · 부분 {brief.get('partial', 0)} · 건너뜀 {brief.get('skipped', 0)}"
        f" · 취소 {brief.get('cancelled', 0)} · 실패 {brief.get('failed', 0)}"
        + (f" · 결과 {PLAN_OUTCOME_TEXT.get(outcome, outcome)}" if outcome else "")
    ]
    for group in plan.get("groups") or []:
        if not isinstance(group, Mapping):
            continue
        counts = group.get("counts") if isinstance(group.get("counts"), Mapping) else {}
        done = int(counts.get("completed") or 0) + int(counts.get("partial") or 0)
        lines.append(
            f"[{PLAN_STATUS_LABELS.get(str(group.get('status')), group.get('status'))}] {group.get('id')} {group.get('label')}"
            f" ({done}/{counts.get('total', 0)})"
        )
        for task in group.get("tasks") or []:
            if not isinstance(task, Mapping):
                continue
            extra = []
            if task.get("artifact_count") is not None:
                extra.append(f"{int(task['artifact_count']):,}행")
            elif task.get("status") == "running":
                extra.append(f"{int(task.get('rows_so_far') or 0):,}행 진행 중")
                if task.get("message"):
                    extra.append(str(task["message"]))
            if isinstance(task.get("duration_ms"), int):
                extra.append(f"{task['duration_ms'] / 1000:.1f}s")
            if task.get("reused"):
                extra.append("재사용")
            if task.get("reason"):
                extra.append(str(task["reason"]))
            lines.append(
                f"    - {task.get('id')} {task.get('label')}: {PLAN_STATUS_LABELS.get(str(task.get('status')), task.get('status'))}"
                + (f" ({', '.join(extra)})" if extra else "")
            )
    return "\n".join(lines)


class _CancelHandlers:
    """Ctrl+C (and Ctrl+Break on Windows) = "모두 취소"; a second press stops at once."""

    def __init__(self, output_dir: Path) -> None:
        self.output_dir = output_dir
        self._presses = 0
        self._pending = False
        self.previous: list[tuple[int, object]] = []
        if threading.current_thread() is not threading.main_thread():
            return
        for name in ("SIGINT", "SIGBREAK"):
            signum = getattr(signal, name, None)
            if signum is None:
                continue
            try:
                self.previous.append((signum, signal.signal(signum, self._on_signal)))
            except (OSError, ValueError):
                continue

    def _on_signal(self, signum, frame) -> None:
        self._presses += 1
        if self._presses > 1:
            raise KeyboardInterrupt
        print(
            "모두 취소 요청: 실행 중 처리는 지금까지의 행을 남기고 멈추고, 요약·보고서·감사를 기록합니다."
            " 즉시 중단하려면 한 번 더 누르세요.",
            file=sys.stderr,
            flush=True,
        )
        # WHY: during the output folder check (output_claim.py, up to 20 s on a slow evidence drive) the run has no progress yet, so the
        # request waits for apply_pending; the signal frame itself never takes the progress lock.
        self._pending = True

    def apply_pending(self) -> None:
        """Hand a pressed cancel to the run once its progress and plan exist (called off the signal frame)."""
        if not self._pending:
            return
        progress = active_run_progress(self.output_dir)
        if progress is None or progress.plan_snapshot() is None:
            return
        self._pending = False
        progress.request_cancel_all(actor="cli")

    def restore(self) -> None:
        for signum, handler in self.previous:
            try:
                signal.signal(signum, handler)
            except (OSError, ValueError, TypeError):
                continue


class _ProgressLine:
    """What the run is doing, on one rewritten console line; nothing when stderr is not a console."""

    INTERVAL_SECONDS = 1.0

    def __init__(self, output_dir: Path) -> None:
        self._output_dir = output_dir
        self._enabled = sys.stderr is not None and sys.stderr.isatty()
        self._next = 0.0
        self._shown_columns = 0

    def show(self) -> None:
        now = time.monotonic()
        if not self._enabled or now < self._next:
            return
        self._next = now + self.INTERVAL_SECONDS
        progress = active_run_progress(self._output_dir)
        text = progress.running_text() if progress is not None else ""
        if text:
            self._write(clip_columns(text, shutil.get_terminal_size().columns - 1))

    def clear(self) -> None:
        if self._shown_columns:
            self._write("")

    def _write(self, text: str) -> None:
        # WHY: a Windows console prints ANSI escape bytes as text unless a program enabled them; spaces erase everywhere.
        columns = sum(map(_columns, text))
        sys.stderr.write(f"\r{text}{' ' * (self._shown_columns - columns)}\r")
        sys.stderr.flush()
        self._shown_columns = columns


def _columns(character: str) -> int:
    """Console columns of one character: a Hangul syllable takes two."""
    return 2 if unicodedata.east_asian_width(character) in "WF" else 1


def clip_columns(text: str, columns: int) -> str:
    """The end of ``text`` in at most ``columns`` console columns."""
    used = 0
    for index in range(len(text) - 1, -1, -1):
        used += _columns(text[index])
        if used > columns:
            return text[index + 1 :]
    return text


def _run_interruptibly(cancel: _CancelHandlers | None, function, *args, **kwargs):
    """Run ``function`` in a worker thread while the main thread waits in short joins.

    On Windows a main thread blocked on a lock (thread pools) never runs a
    Python signal handler; waking every 0.2 s lets Ctrl+C request "모두 취소"
    at any point of the run. Without installed handlers
    (no ``cancel``) the call is direct.
    """
    if cancel is None:
        return function(*args, **kwargs)
    progress_line = _ProgressLine(cancel.output_dir)
    outcome: dict[str, object] = {}

    def target() -> None:
        try:
            outcome["value"] = function(*args, **kwargs)
        except BaseException as exc:  # re-raised in the main thread
            outcome["error"] = exc

    worker = threading.Thread(target=target, name="rapidtriage-run-main", daemon=True)
    worker.start()
    while worker.is_alive():
        worker.join(0.2)
        cancel.apply_pending()
        progress_line.show()
    progress_line.clear()
    if "error" in outcome:
        raise outcome["error"]  # type: ignore[misc]
    return outcome.get("value")


def _replay_input_file(candidates: list[Path], expected_sha256: str) -> Path | None:
    """The first candidate whose bytes still hash to the audited SHA-256."""
    for candidate in candidates:
        if candidate.is_file() and known_good_feed_sha256(candidate) == expected_sha256:
            return candidate
    return None


def _load_run_audit(audit_path: Path, parser: argparse.ArgumentParser) -> tuple[dict, Mapping[str, object]]:
    """The audit record of a finished run and the options it recorded."""
    try:
        audit = json.loads(audit_path.read_text(encoding="utf-8"))
        options = audit["provenance"]["options"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.error(f"--replay-audit: 실행 감사 기록을 읽을 수 없습니다 ({exc})")
    if audit.get("command") != "run" or not isinstance(options, Mapping):
        parser.error("--replay-audit: rapidtriage run 감사 기록(rapidtriage-run-audit.json)이 아닙니다")
    return audit, options


def _apply_recorded_options(args: argparse.Namespace, parser: argparse.ArgumentParser, options: Mapping[str, object]) -> None:
    args.mode = options.get("mode")
    args.input_kind = options.get("input_kind")
    for name in ("dry_run", "read_only", "extract", "overwrite", "hide_known_good", "columnar_store", "carve"):
        setattr(args, name, bool(options.get(name)))
    args.case_db = bool(options.get("case_db", True))
    # WHY: Older audit receipts omit the profile but used the full digest set.
    args.media_hash_profile = options.get("media_hash_profile", "full")
    if args.media_hash_profile not in MEDIA_HASH_PROFILES:
        parser.error(f"--replay-audit: unsupported media_hash_profile: {args.media_hash_profile}")
    for name in ("max_extract_size_bytes", "max_file_count", "known_good_max_hash_bytes"):
        setattr(args, name, int(options.get(name) or 0))
    args.memory_cap_bytes = int(options.get("memory_cap_bytes_requested", options.get("memory_cap_bytes")) or 0)
    args.e01_partition_start_sector = options.get("e01_partition_start_sector")
    args.skip_group = list(options.get("skip_groups") or [])
    args.skip_task = list(options.get("skip_tasks") or [])
    args.live_fingerprint_listing = (options.get("fingerprint_listing") or {}).get("requested") == "live"
    args.kakaotalk_memory = bool(options.get("memory_residue", True))  # WHY: Legacy receipts omit it; all modes ran it.
    args.resume = False


def _restore_collector_options(args: argparse.Namespace, parser: argparse.ArgumentParser, collector_options: object) -> None:
    """Set the recorded collector options on ``args``, refusing any that cannot be replayed exactly."""
    if not isinstance(collector_options, dict) or not all(isinstance(v, dict) for v in collector_options.values()):
        parser.error("--replay-audit: invalid collector_options")
    # WHY: Replay must preserve the original run's chain of custody.
    # Other collectors may record run-specific output destinations. Replaying
    # one verbatim could overwrite preserved outputs. The media digest profile
    # can be restored only if it agrees with the top-level profile in the audit.
    media_options = collector_options.get("media-image") or {}
    if media_options:
        if media_options.keys() != {"media_hash_profile"} or media_options["media_hash_profile"] not in MEDIA_HASH_PROFILES:
            parser.error(f"--replay-audit: unsupported media-image options: {json.dumps(media_options, sort_keys=True)}")
        if media_options["media_hash_profile"] != args.media_hash_profile:
            parser.error(
                f"--replay-audit: media-image media_hash_profile {media_options['media_hash_profile']} "
                f"differs from the recorded media_hash_profile {args.media_hash_profile}"
            )
    # WHY: provenance: the run sets this option from the plan, and the replay makes the same plan again.
    from_plan = {"linux-system"} if (collector_options.get("linux-system") or {}).keys() == {"macos_system"} else set()
    unsupported = sorted(
        kind for kind, value in collector_options.items() if value and kind not in {"eventlog", "media-image", *from_plan}
    )
    if unsupported:
        parser.error(f"--replay-audit: cannot restore collector options for {', '.join(unsupported)}")
    eventlog_options = collector_options.get("eventlog") or {}
    unknown = eventlog_options.keys() - {
        "structure_rows", "record_detail", "evtx_engine", "message_catalog_path", "message_catalog_sha256",
    }
    if unknown:
        parser.error(f"--replay-audit: unsupported eventlog options: {', '.join(sorted(unknown))}")
    if eventlog_options.get("message_catalog_path"):
        catalog = Path(str(eventlog_options["message_catalog_path"]))
        expected = str(eventlog_options.get("message_catalog_sha256") or "")
        if not expected or _replay_input_file([catalog], expected) is None:
            parser.error(f"--replay-audit: message_catalog_path {catalog}: cannot verify SHA-256 {expected or '(unrecorded)'}")
    args.replay_collector_options = collector_options
    args.eventlog_evtx_engine = eventlog_options.get("evtx_engine")


def _replay_known_good_feeds(options: Mapping[str, object], audit_dir: Path, parser: argparse.ArgumentParser) -> list[str]:
    """A readable copy of every recorded known-good feed whose bytes match the audited SHA-256."""
    # A current receipt can explicitly attest to an empty folder at run start.
    empty_snapshot = options.get("known_good_feed_snapshot_version") == 1 and options.get("known_good_hash_feed_files") == []
    if options.get("known_good_hash_feeds") and not options.get("known_good_hash_feed_files") and not empty_snapshot:
        parser.error("--replay-audit: 감사 기록에 알려진 정상 해시 목록의 판본(SHA-256)이 없어 같은 목록을 특정할 수 없습니다.")
    archive_dir = audit_dir / KNOWN_GOOD_FEED_ARCHIVE_DIR_NAME
    feeds: list[str] = []
    for record in options.get("known_good_hash_feed_files") or []:
        expected = str(record.get("sha256") or "")
        original = Path(str(record.get("path") or ""))
        archived = Path(str(record.get("archived_copy") or ""))
        found = _replay_input_file(
            [archive_dir / f"{expected}{original.suffix}", archived, original], expected
        ) if expected else None
        if found is None:
            parser.error(
                f"--replay-audit: 감사 기록의 알려진 정상 해시 목록 {original} (SHA-256 {expected or '기록 없음'})과 "
                "같은 판본을 찾을 수 없습니다. 목록이 개정되었거나 보관 사본이 없습니다."
            )
        feeds.append(str(found))
    return feeds


def _replay_rule_set(options: Mapping[str, object], provenance: Mapping[str, object], parser: argparse.ArgumentParser):
    """The recorded rules file, loaded only when its bytes match the audited SHA-256."""
    rules_record = next(
        (item for item in provenance.get("input_files") or [] if item.get("label") == "rules"), {}
    )
    rules_path = _replay_input_file([Path(str(options["rules"]))], str(rules_record.get("sha256") or ""))
    if rules_path is None:
        parser.error(f"--replay-audit: 감사 기록의 규칙 파일 {options['rules']}과 같은 판본을 찾을 수 없습니다.")
    try:
        return load_rule_set(rules_path)
    except (OSError, ValueError, RuleConfigError) as exc:
        parser.error(f"--replay-audit: invalid rules file: {exc}")


def _replay_source_image(
    recorded_image: Mapping[str, object], given: str | None, parser: argparse.ArgumentParser,
) -> dict[str, object]:
    """The recorded source image (or its new path ``given``) after checking its SHA-256."""
    expected = str(recorded_image["sha256"])
    image = resolved_path(given) if given else Path(str(recorded_image.get("path") or ""))
    if not image.is_file():
        parser.error(
            f"--replay-audit: 감사 기록의 원본 이미지 {recorded_image.get('path')} (SHA-256 {expected})를 찾을 수 없습니다. "
            "옮긴 이미지는 --source-image 경로로 지정하세요."
        )
    actual = known_good_feed_sha256(image)
    if actual != expected:
        parser.error(
            f"--replay-audit: 원본 이미지 {image}의 SHA-256 {actual or '읽을 수 없음'}이 감사 기록의 {expected}와 다릅니다. "
            "같은 원본 이미지가 아니면 재생하지 않습니다."
        )
    return {"path": str(image), "sha256": actual, "size": image.stat().st_size}


def _warn_replay_build_differences(options: Mapping[str, object], evtx_engine: str | None) -> None:
    """Warn on stderr when the replaying build or native engines differ from the recorded ones."""
    recorded_build = options.get("tool_build") if isinstance(options.get("tool_build"), Mapping) else {}
    # The replay runs with the audited eventlog option (set above), so compare that selection.
    current_build = run_tool_build_identity(evtx_engine)
    if recorded_build and recorded_build.get("package_source_sha256") != current_build["package_source_sha256"]:
        print(
            "경고: 감사 기록과 다른 rapidtriage 빌드로 재생합니다 "
            f"(기록 {recorded_build.get('version')} {str(recorded_build.get('package_source_sha256'))[:12]}, "
            f"현재 {current_build['version']} {str(current_build['package_source_sha256'])[:12]}).",
            file=sys.stderr,
        )
    for difference in replay_engine_differences(
        recorded_build.get("native_engines"), current_build["native_engines"], current_package=current_build,
    ):
        print(f"경고: 감사 기록과 다른 네이티브 엔진으로 재생합니다 ({difference}).", file=sys.stderr)
    reused = options.get("reused_decoder_history")
    if isinstance(reused, Mapping):
        for output, history in sorted(reused.items()):
            for difference in replay_engine_differences(history, current_build["native_engines"]):
                print(f"경고: 재사용 산출물 {output}의 네이티브 엔진과 다르게 재생합니다 ({difference}).", file=sys.stderr)


def apply_replay_audit(args: argparse.Namespace, parser: argparse.ArgumentParser):
    """Load the run settings recorded in a run audit into ``args``.

    Every recorded option replaces the command-line value (only ROOT and
    --output-dir come from the command line), and every recorded input
    revision is located and checked before the run starts: a known-good feed
    is read from the archived copy beside the audit, else from its original
    path, and only when the bytes still hash to the audited SHA-256; a rules
    file likewise. A revised feed or rules file stops the replay here.
    Returns the rule set to use (``None`` without rules)."""
    audit_path = resolved_path(args.replay_audit)
    audit, options = _load_run_audit(audit_path, parser)
    _apply_recorded_options(args, parser, options)
    _restore_collector_options(args, parser, options.get("collector_options") or {})
    args.known_good_hash_feed = _replay_known_good_feeds(options, audit_path.parent, parser)
    rule_set = _replay_rule_set(options, audit["provenance"], parser) if options.get("rules") else None
    recorded_image = options.get("source_image")
    if isinstance(recorded_image, Mapping) and recorded_image.get("sha256"):
        args.source_image_record = _replay_source_image(recorded_image, getattr(args, "source_image", None), parser)
    # The replay's audit names the audited run; its review decisions are carried after the run.
    fingerprint_receipts = [
        item for item in (audit.get("integrity") or {}).get("generated_outputs") or []
        if isinstance(item, Mapping) and item.get("label") == "run-fingerprint"
    ]
    args.replay_of = {
        "fingerprint_file_sha256": fingerprint_receipts[0].get("sha256") if len(fingerprint_receipts) == 1 else None,
        "audit": str(audit_path),
        "audit_sha256": known_good_feed_sha256(audit_path),
        "output_dir": str(audit_path.parent),
        "recorded_output_dir": str(options.get("output_dir") or ""),
        "recorded_scan_scope_root": str(options.get("scan_scope_root") or ""),
    }
    _warn_replay_build_differences(options, args.eventlog_evtx_engine)
    return rule_set


def _holds_files(folder: Path) -> bool:
    """Whether ``folder`` exists with any entry in it (one this user cannot list counts as holding)."""
    try:
        return folder.is_dir() and next(folder.iterdir(), None) is not None
    except OSError:
        return True


def _short_sha256(value: object) -> str:
    return str(value)[:12] if value else "없음"


def _engine_of_rows(entry: Mapping[str, object]) -> object:
    """The engine an audit entry says processed the run: ``executed`` when the run had an input
    for it, else ``selected`` (``active`` in audits written before the two were split)."""
    if "row_builds" in entry:
        return entry.get("executed")
    return entry.get("executed") or entry.get("selected") or entry.get("active")


def _rust_build_hashes(entry: Mapping[str, object]) -> set[str]:
    builds = entry.get("row_builds")
    if isinstance(builds, list):
        return {str(build.get("sha256") or "") for build in builds if build.get("engine") == "rust"}
    return {str(entry.get("sha256") or "")}


def _build_difference(entry: Mapping[str, object], present: Mapping[str, object], recorded_engine: object, current_engine: object) -> str | None:
    """How the build that produced the recorded rows differs from the current one, or ``None``."""
    source = entry.get("execution_source")
    if "row_builds" in entry:
        # WHY: Media rows record their producing build digest, so compare every surviving Rust producer.
        if recorded_engine in ("rust", "mixed") or current_engine in ("rust", "mixed"):
            before, after = _rust_build_hashes(entry), _rust_build_hashes(present)
            if before != after:
                before_text = ", ".join(_short_sha256(h) for h in sorted(before)) or "없음"
                after_text = ", ".join(_short_sha256(h) for h in sorted(after)) or "없음"
                return f"빌드 SHA-256 기록 {before_text}, 현재 {after_text}"
    else:
        # WHY: In legacy fresh receipts, sha256 identifies the producer. On resume it identifies the
        # currently installed build, so only executed_sha256 can identify the producer.
        reused = source == "reused-files-profile"
        recorded_sha = entry.get("executed_sha256", None if reused else entry.get("sha256"))
        # WHY: a mixed decoder run executed Rust on part of its input, so its build hash is
        # provenance for those rows.
        recorded_rust = recorded_engine in ("rust", "mixed")
        if recorded_rust and source in ("files-profile", "reused-files-profile") and not recorded_sha:
            return "결과 생성 빌드 확인 불가 (기록 SHA-256 없음)"
        elif recorded_sha != present.get("sha256") and (
            recorded_rust or (current_engine in ("rust", "mixed") and not reused)
        ):
            return f"빌드 SHA-256 기록 {_short_sha256(recorded_sha)}, 현재 {_short_sha256(present.get('sha256'))}"
    return None


def _engine_difference_parts(
    entry: Mapping[str, object], present: Mapping[str, object], current_package: Mapping[str, object] | None,
) -> list[str]:
    """Engine, build and package differences between one recorded engine entry and the current one."""
    parts = []
    recorded_engine = _engine_of_rows(entry)
    current_engine = _engine_of_rows(present)
    if recorded_engine is None and entry.get("row_builds") == []:
        return parts
    if recorded_engine != current_engine:
        parts.append(f"사용 엔진 기록 {recorded_engine}, 현재 {current_engine}")
    build = _build_difference(entry, present, recorded_engine, current_engine)
    if build:
        parts.append(build)
    if current_package is not None and isinstance(entry.get("row_builds"), list):
        for key, label in (("package_source_sha256", "패키지 SHA-256"), ("python_version", "Python")):
            present_value = current_package.get(key)
            values = {
                build[key] for build in entry["row_builds"]
                if isinstance(build, Mapping) and isinstance(build.get(key), str) and build[key] != present_value
            }
            if values and present_value:
                display = _short_sha256 if key == "package_source_sha256" else str
                parts.append(f"{label} 기록 {', '.join(display(v) for v in sorted(values))}, 현재 {display(present_value)}")
    return parts


def replay_engine_differences(
    recorded: object, current: object, *, current_package: Mapping[str, object] | None = None,
) -> list[str]:
    """Per engine recorded in the audit (``tool_build.native_engines``), how the current engine
    differs: the engine that processed the recorded run (``executed``, else ``selected``) against
    the current selection, plus the builds that produced surviving media rows.
    An audit that predates the record, or an engine it does not name, is not compared."""
    if not isinstance(recorded, list) or not isinstance(current, list):
        return []
    now = {str(entry.get("engine")): entry for entry in current if isinstance(entry, Mapping)}
    differences: list[str] = []
    for entry in recorded:
        if not isinstance(entry, Mapping) or str(entry.get("engine")) not in now:
            continue
        source = entry.get("execution_source")
        if source in ("files-profile", "reused-files-profile") and entry.get("executed") is None:
            # WHY: A null executed engine in the files receipt means no text pair needed comparison.
            continue
        parts = _engine_difference_parts(entry, now[str(entry.get("engine"))], current_package)
        if parts:
            differences.append(f"{entry.get('label') or entry.get('engine')}: {'; '.join(parts)}")
    return differences


def carry_replay_review_decisions(replay_of: Mapping[str, object], output_dir: Path, summary: Mapping[str, object]) -> tuple[str, bool]:
    """Carry review decisions and return the console message and case-memory completion status."""
    original_output = Path(str(replay_of["output_dir"]))
    try:
        original_summary = json.loads(read_run_summary_bytes(original_output / RUN_SUMMARY_NAME))
    except (OSError, ValueError):
        original_summary = {}
    record = carry_review_decisions(
        original_output=original_output,
        recorded_output_dir=str(replay_of.get("recorded_output_dir") or ""),
        recorded_root=str(replay_of.get("recorded_scan_scope_root") or ""),
        replay_output=output_dir,
        replay_summary=summary,
        unproven=why_not_same_runs(original_summary, summary, original_outputs_id(original_output, str(replay_of.get("recorded_output_dir") or ""))),
    )
    record_path = output_dir / CARRYOVER_FILE_NAME
    write_audit_record(
        audit_path_for(record_path),
        command="review-carryover",
        options={"replay_of": dict(replay_of)},
        input_files=[
            ("original-case-json", original_output / "rapidtriage-case.json"),
            ("original-case-db", original_output / "rapidtriage-case.db"),
        ],
        output_files=[
            ("review-carryover", record_path),
            ("case-json", output_dir / "rapidtriage-case.json"),
            ("case-db", output_dir / "rapidtriage-case.db"),
        ],
    )
    summary_counts = record["summary"]
    marks, bookmarks = summary_counts["case_db_marks"], summary_counts["case_bookmarks"]
    memory = summary_counts["case_memory"]
    line = (
        f"검토 결정 인계: 검토 표시 {marks['carried']}/{marks['found']}건, "
        f"북마크 {bookmarks['carried']}/{bookmarks['found']}건, 케이스 메모 {memory['carried']}/{memory['found']}건 ({record_path})"
    )
    unreadable = sum(
        1 for entry in record["case_db_marks"] if str(entry.get("reason") or "").startswith("case-db-marks-unreadable")
    )
    if unreadable:
        line += "\n경고: 원본 케이스 DB의 검토 표시를 읽지 못했습니다 — 위 파일의 case_db_marks reason을 확인하세요."
    missing = marks["not_carried"] - unreadable + bookmarks["not_carried"]
    if missing:
        line += f"\n경고: 인계하지 못한 검토 결정 {missing}건 — 이유는 위 파일의 reason과 콘솔 보고 화면의 '다시 확인할 이전 판정'에 있습니다."
    if memory["not_carried"]:
        line += f"\n경고: 이월하지 못한 케이스 메모 {memory['not_carried']}건의 사유는 이월 기록에서 확인하세요."
    return line, memory["not_carried"] == 0


def _print_run_plan(
    args: argparse.Namespace, parser: argparse.ArgumentParser, skip_groups: list[str], skip_tasks: list[str],
) -> None:
    try:
        plan = build_run_plan(
            mode=args.mode,
            carve=getattr(args, "carve", False),
            extract=getattr(args, "extract", False),
            case_db=getattr(args, "case_db", True),
            skip_groups=skip_groups,
            skip_tasks=skip_tasks,
            memory_residue=args.kakaotalk_memory,
        )
    except PlanTargetError as exc:
        parser.error(str(exc))
    if args.print_plan == "json":
        print_json(plan)
    else:
        print(format_plan_table(plan))


def _report_run_result(payload: Mapping[str, object], replay_of: Mapping[str, object] | None, output_dir: Path) -> int:
    """Print the finished run, carry a replay's review decisions, and return the exit code."""
    plan = payload.get("plan") if isinstance(payload.get("plan"), Mapping) else {}
    print(f"실행 요약(JSON): {payload['outputs']['summary']}")
    print(f"실행 보고서: {payload['outputs']['report']}")
    if payload.get("audit"):
        print(f"감사 기록(JSON): {payload['audit']}")
    print(format_scan_scope_line(payload))
    memory_complete = True
    if replay_of:
        comparison = payload.get("replay_input_comparison")
        if comparison:
            print(f"재처리 입력 지문 비교(상한 안에서 비교): {comparison['status']}")
            for reason in comparison["reasons"]:
                print(f"  {reason}")
        message, memory_complete = carry_replay_review_decisions(replay_of, output_dir, payload)
        print(message)
    outcome = summary_outcome(payload) or "complete"
    if outcome != "complete":
        print(f"처리 결과: {PLAN_OUTCOME_TEXT.get(outcome, outcome)} (처리 계획: {payload['outputs'].get('plan')})")
    if outcome not in {"complete", "cancelled"}:
        print(failure_text(incomplete_run_failure(payload)))
    if outcome == "complete" and (disclosures := collect_disclosures(payload)).lack_evidence:
        print(f"처리 결과: {run_outcome(payload, disclosures)}")
    for line in unopened_folder_lines(payload.get("disclosures") or {}, EvidenceDisplay.for_run(payload)):
        print(line)
    stuck = [item for item in plan.get("stuck_providers") or [] if isinstance(item, Mapping)]
    if stuck:
        print(
            "취소 뒤에도 끝나지 않은 수집기(그대로 두었고, 취소 뒤에 나온 행은 버림): "
            + ", ".join(step_label(item.get("task")) for item in stuck)
        )
    if plan.get("outcome") == "cancelled":
        return EXIT_CANCELLED
    if payload.get("carving", {}).get("status") == "partial":
        return 1
    return 0 if memory_complete else 1


def handle_run(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        try:
            return _run_from_arguments(args, parser, rule_set)
        except (RunModeError, PlanTargetError) as exc:
            log_failure(exc, "rapidtriage run was refused or stopped")
            failure = explain_failure(exc)
            if failure["code"] != UNKNOWN:
                print(failure_text(failure), file=sys.stderr)
            parser.error(str(exc))


def _run_from_arguments(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        if getattr(args, "replay_audit", None):
            rule_set = apply_replay_audit(args, parser)
        elif not args.mode:
            parser.error("the following arguments are required: --mode (or --replay-audit)")
        root = resolved_path(args.root)
        output_dir = (
            resolved_path(args.output_dir)
            if args.output_dir
            else default_run_output_dir(root, args.mode)
        )
        skip_groups = list(getattr(args, "skip_group", None) or [])
        skip_tasks = list(getattr(args, "skip_task", None) or [])
        if getattr(args, "print_plan", None):
            _print_run_plan(args, parser, skip_groups, skip_tasks)
            return 0
        if args.resume and not args.output_dir and not holds_run_results(output_dir):
            earlier = earlier_results_dir(root, args.mode)
            # WHY: starting over in a new folder would leave the verdicts of the earlier results behind unsaid.
            if earlier is not None:
                parser.error(
                    f"--resume: 이전 버전이 처리한 결과가 {earlier}에 있습니다. 지금 버전의 기본 출력 폴더는 {output_dir}이라 "
                    "이어서 처리하지 않고 멈췄습니다. 바뀐 것은 없습니다. "
                    f'그 결과를 이어서 처리하려면 --output-dir "{earlier}"를 붙이고, 새로 처리하려면 --resume을 빼고 실행하세요.'
                )
        used = None if args.resume or args.overwrite or getattr(args, "replay_of", None) else used_output_problem(output_dir)
        if used:
            parser.error(
                f"{used} 이어서 처리하려면 --resume을, 다른 폴더에 처리하려면 --output-dir을, 지워도 되면 --overwrite를 붙이세요."
            )
        source_image = getattr(args, "source_image_record", None)
        if source_image is None and getattr(args, "source_image", None):
            image = resolved_path(args.source_image)
            if not image.is_file():
                parser.error(f"--source-image: 원본 이미지 파일이 없습니다: {image}")
            source_image = {"path": str(image), "sha256": known_good_feed_sha256(image), "size": image.stat().st_size}
        replay_of = getattr(args, "replay_of", None)
        if replay_of and _holds_files(output_dir):
            # A replay writes a fresh folder: a folder holding files may be the audited run (its
            # own, the one the audit records, a copy), whose case DB and review marks the run
            # would rebuild before the decisions are carried.
            parser.error(
                f"--replay-audit: 출력 폴더 {output_dir}에 이미 파일이 있습니다(감사한 실행의 폴더일 수 있습니다). "
                "재생은 원본 출력과 검토 결정을 덮어쓰지 않도록 비어 있거나 없는 폴더에만 씁니다. --output-dir로 다른 폴더를 지정하세요."
            )
        if replay_of:
            collector_options = args.replay_collector_options
        else:
            eventlog_options = eventlog_collector_options(args)
            collector_options = {"eventlog": eventlog_options} if eventlog_options else None
        cancel = _CancelHandlers(output_dir)
        try:
            payload = _run_interruptibly(
                cancel if cancel.previous else None,
                run_triage_mode,
                root,
                mode=args.mode,
                output_dir=output_dir,
                input_kind=args.input_kind,
                dry_run=args.dry_run,
                read_only=args.read_only,
                allow_output_in_evidence=args.allow_output_in_evidence,
                max_extract_size_bytes=args.max_extract_size_bytes,
                max_file_count=args.max_file_count,
                memory_cap_bytes=args.memory_cap_bytes,
                e01_partition_start_sector=getattr(args, "e01_partition_start_sector", None),
                overwrite=args.overwrite,
                resume=args.resume,
                live_fingerprint_listing=getattr(args, "live_fingerprint_listing", False),
                extract_enabled=getattr(args, "extract", False),
                known_good_hash_feeds=args.known_good_hash_feed,
                hide_known_good=args.hide_known_good,
                known_good_max_hash_bytes=args.known_good_max_hash_bytes,
                rule_set=rule_set,
                columnar_store=args.columnar_store,
                media_hash_profile=args.media_hash_profile,
                carve=getattr(args, "carve", False),
                collector_options=collector_options,
                case_db=getattr(args, "case_db", True),
                skip_groups=skip_groups,
                skip_tasks=skip_tasks,
                memory_residue=args.kakaotalk_memory,
                actor="cli",
                source_image=source_image,
                replay_of=replay_of,
            )
        finally:
            cancel.restore()
        return _report_run_result(payload, replay_of, output_dir)


def handle_run_plan(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        output_dir = resolved_path(args.output_dir)
        progress = load_run_progress_view(output_dir)
        plan = progress.get("plan") if isinstance(progress, Mapping) else None
        if not isinstance(plan, Mapping):
            plan_file = output_dir / "rapidtriage-run-plan.json"
            try:
                plan = json.loads(plan_file.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                parser.error(f"run plan not found in {output_dir}")
        status = (progress or {}).get("status")
        outcome = _finished_run_outcome(output_dir, plan) if status != "running" else None
        if args.json:
            print_json({**plan, **({"outcome": outcome} if outcome else {}), "run_status": status})
            return 0
        print(f"처리 작업 상태: {RUN_STATUS_LABELS.get(str(status), status)}" + (" · 응답 없음(심장박동 90초 넘게 없음)" if (progress or {}).get("stale") else ""))
        if (progress or {}).get("heartbeat_at"):
            print(f"마지막 신호: {progress['heartbeat_at']}")
        print(format_plan_table(plan, outcome))
        return 0


def _finished_run_outcome(output_dir: Path, plan: Mapping[str, object]) -> str | None:
    """How the finished run in ``output_dir`` ended by its summary, which also says what it could not read; ``None`` without one."""
    try:
        summary = json.loads(read_run_summary_bytes(output_dir / RUN_SUMMARY_NAME))
    except (OSError, ValueError):
        return None
    return summary_outcome({**summary, "plan": plan}) if isinstance(summary, dict) else None


def parse_control_targets(raw_targets: list[str]) -> list[dict[str, str]]:
    targets: list[dict[str, str]] = []
    for raw in raw_targets:
        key, sep, value = str(raw).partition(":")
        if not sep or key not in {"group", "task"} or not value.strip():
            raise PlanTargetError(f"대상 형식은 group:ID 또는 task:ID 입니다: {raw}")
        targets.append({key: value.strip()})
    return targets


def handle_run_control(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        output_dir = resolved_path(args.output_dir)
        progress = load_run_progress_view(output_dir)
        if not isinstance(progress, Mapping) or progress.get("status") != "running":
            print("실행 중인 처리 작업이 아닙니다", file=sys.stderr)
            return 2
        try:
            targets = parse_control_targets(args.target)
        except PlanTargetError as exc:
            parser.error(str(exc))
        action = args.action.replace("-", "_")
        if action == "cancel" and not targets:
            action = "cancel_all"
        if action == "skip" and not targets:
            parser.error("대상을 지정하세요 (--target group:ID|task:ID)")
        plan = progress.get("plan") if isinstance(progress.get("plan"), Mapping) else {}
        accepted, rejected, _effects = evaluate_control(plan, action, targets)
        for item in rejected:
            print(f"거부: {item.get('target')} — {item.get('reason')}", file=sys.stderr)
        if action in {"cancel", "skip"} and not accepted:
            return 1
        if action in {"cancel_all", "finish"} and rejected:
            # The report stage started: the run's outcome is settled.
            return 1
        try:
            request = append_control_request(output_dir, action, accepted, actor="cli")
        except ControlFileError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        print_json({"request": request, "accepted": accepted, "rejected": rejected})
        return 0



def _artifact_collector_options(
    args: argparse.Namespace, parser: argparse.ArgumentParser, root: Path, output: Path,
) -> dict[str, object]:
    collector_options: dict[str, object] = {}
    if args.eventlog_message_catalog:
        collector_options["message_catalog_path"] = resolved_path(args.eventlog_message_catalog)
    eventlog_options = eventlog_collector_options(args)
    if eventlog_options and args.kind != "eventlog":
        parser.error(
            "--eventlog-structure-rows/--eventlog-record-detail/--eventlog-evtx-engine can only be used with --kind eventlog"
        )
    collector_options.update(eventlog_options)
    if args.media_hash_profile is not None and args.kind != "media-image":
        parser.error("--media-hash-profile requires --kind media-image")
    if args.kind == "media-image":
        # WHY: Record the default evidence digest profile in the artifact JSON; only the full profile is
        # dropped (legacy payload format), so the JSON alone tells which digests each row carries.
        collector_options["media_hash_profile"] = args.media_hash_profile or "evidence"
    if args.kind == "mobile-export":
        # R6 S2: adb backup inner databases are copied next to --output (never the evidence tree).
        inner_dir = output.parent / MOBILE_INNER_DIR_NAME
        if root.is_dir() and path_is_within(inner_dir, root):
            # R6 S2 review: never write copies into the evidence being scanned. The provider
            # also refuses such a folder (member inventory only, with a collection note).
            print(
                f"경고: adb 백업 해제 사본 폴더({inner_dir})가 스캔 대상 증거 폴더({root}) 안이라 "
                "내부 DB 해제를 건너뜁니다(구성원 목록만 기록). --output을 증거 폴더 밖으로 지정하십시오.",
                file=sys.stderr,
            )
        collector_options["inner_dir"] = inner_dir
    return collector_options


def handle_artifacts(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        root = resolved_path(args.root)
        input_root = resolve_input_root(root, kind=getattr(args, "input_kind", None))
        if args.eventlog_message_catalog and args.kind != "eventlog":
            parser.error("--eventlog-message-catalog can only be used with --kind eventlog")
        output = (
            resolved_path(args.output)
            if args.output
            else (Path.cwd() / f"rapidtriage-artifacts-{args.kind}.json").resolve()
        )
        collector_options = _artifact_collector_options(args, parser, root, output)
        try:
            with scratch_outside(input_root.root_path, output.parent):
                payload = run_artifact_collection(
                    root,
                    kind=args.kind,
                    input_kind=args.input_kind,
                    rule_set=rule_set,
                    collector_options=collector_options,
                )
        except ArtifactCollectionError as exc:
            parser.error(str(exc))
        write_result(payload, output)
        audit_output = audit_path_for(output)
        write_audit_record(
            audit_output,
            command="artifacts",
            media_hash_files=media_hash_audit_files(payload) if args.kind == "media-image" else None,
            options={
                "kind": args.kind,
                **({"media_hash_profile": args.media_hash_profile or "evidence"} if args.kind == "media-image" else {}),
                "output": str(output),
                "input_kind": args.input_kind,
                "rules": args.rules,
                "eventlog_message_catalog": args.eventlog_message_catalog,
            },
            input_root=input_root,
            output_files=[("artifacts-json", output)],
        )
        print(f"Saved artifact collector JSON: {output}")
        print(f"Saved audit JSON: {audit_output}")
        print(f"Kind: {payload['kind']}  Artifacts: {payload['summary']['artifact_count']}")
        return 0



def handle_web(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        try:
            return run_web_server(
                args.host,
                args.port,
                args.reload,
                args.auth_token,
                args.allow_remote_without_auth,
                args.crash_log_dir,
                remote=args.remote,
            )
        except RuntimeError as exc:
            parser.error(str(exc))



def handle_doctor(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        payload = run_doctor(
            host=args.host,
            port=args.port,
            app_data_dir=optional_path(args.app_data_dir),
            input_path=args.input_path,
            output_dir=args.output_dir,
            write_probe=not args.no_write_probe,
        )
        if args.json:
            print_json(payload)
        else:
            print(format_doctor_text(payload))
        return 1 if args.strict and payload["status"] == "error" else 0



def handle_worker_parse(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        env_worker = os.environ.get("RAPIDTRIAGE_RUST_WORKER") or ""
        client = (
            RustWorkerClient(executable=resolved_path(args.worker), timeout_seconds=args.timeout_seconds)
            if args.worker
            else RustWorkerClient(
                executable=resolved_path(env_worker) if env_worker else None,
                timeout_seconds=args.timeout_seconds,
            )
        )
        try:
            payload = client.parse_to_jsonl(
                kind=args.kind,
                source=resolved_path(args.source),
                output_path=resolved_path(args.output),
                case_id=args.case_id,
                source_id=args.source_id,
                extra_args=args.extra_arg or (),
            )
        except (WorkerError, OSError) as exc:
            parser.error(str(exc))
        if args.json:
            print_json(payload)
        else:
            print(f"Worker pipeline: {payload['pipeline_status']}")
            print(f"Records: {payload['artifact_store']['record_count']}")
            print(f"Output: {payload['artifact_store']['path']}")
        return 0



def handle_keyword_packs(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        payload = {
            "command": "keyword-packs",
            "packs": list_keyword_packs(),
            "keyword_pack_library_assessment": keyword_pack_library_assessment(),
        }
        if args.json:
            print_json(payload)
        else:
            for pack in payload["packs"]:
                print(f"- {pack['name']}: {pack['keyword_count']} keywords")
        return 0



__all__ = ["HANDLERS"]


HANDLERS = {
    "run": handle_run,
    "run-plan": handle_run_plan,
    "run-control": handle_run_control,
    "artifacts": handle_artifacts,
    "web": handle_web,
    "doctor": handle_doctor,
    "worker-parse": handle_worker_parse,
    "keyword-packs": handle_keyword_packs,
}
