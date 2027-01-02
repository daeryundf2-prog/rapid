"""Arguments of the run, run-plan and run-control commands."""

from __future__ import annotations

import argparse
import textwrap

from ...core.input_root import SUPPORTED_INPUT_ROOT_KINDS
from ...core.run import SUPPORTED_RUN_MODES
from ..helpers import (
    add_eventlog_output_arguments,
    add_media_hash_argument,
    add_rules_argument,
)


def register_run_command(sub: argparse._SubParsersAction) -> None:
    """run."""
    run = sub.add_parser(
        "run",
        help="Run an incident-mode triage workflow and write summary/report outputs",
        description="Run an incident-mode triage workflow and write summary/report outputs",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage run . --mode fraud
              rapidtriage run /cases/image-mount --mode seizure --output-dir ./rapidtriage-run
              rapidtriage run /cases/image-mount --mode recovery --output-dir ./rapidtriage-run-recovery
              rapidtriage run /cases/image.E01 --mode fraud --output-dir ./rapidtriage-run-e01
              rapidtriage run . --mode hacking --read-only --max-file-count 50
              rapidtriage run . --mode fraud --extract
              rapidtriage run . --mode hacking --skip-group messaging --skip-group mobile
              rapidtriage run . --mode hacking --print-plan
              rapidtriage run . --mode hacking --print-plan json

            Run plan: the run is planned as groups -> tasks (rapidtriage-run-plan.json).
            Ctrl+C cancels everything still running but keeps the rows written so far,
            then writes the summary, report and audit record (exit code 130);
            press Ctrl+C again to stop at once. Use `rapidtriage run-control` from
            another terminal to cancel/skip one task or group, or to finish early.

            A run in which a step failed or was cut short is reported as partial, with the
            step and what the results lack, and still exits 0; scripts read "outcome" in
            rapidtriage-run-plan.json. A carve step that skipped input (--carve) exits 1.
            """
        ),
    )
    run.add_argument("root", help="Directory to triage")
    run.add_argument("--input-kind", choices=SUPPORTED_INPUT_ROOT_KINDS, help="Override input root kind")
    run.add_argument("--mode", choices=sorted(SUPPORTED_RUN_MODES), help="Incident mode to execute (required unless --replay-audit)")
    run.add_argument(
        "--replay-audit",
        metavar="AUDIT_JSON",
        help="Re-run ROOT with every setting recorded in an earlier run's rapidtriage-run-audit.json "
        "(option flags are taken from the audit). Known-good feeds and the rules file are read from the "
        "archived copy or original path only when their bytes match the audited SHA-256; a revised "
        "input stops the replay before it starts",
    )
    run.add_argument(
        "--source-image",
        metavar="IMAGE",
        help="Evidence image ROOT was selected/extracted from (e.g. a RAW/E01 image read with icat). "
        "Its SHA-256 and size go into the run audit; a --replay-audit run checks the image again "
        "(pass the image's new path here when it moved) and stops when it is missing or differs",
    )
    run.add_argument(
        "--output-dir",
        help="Directory that receives the generated JSON, extract manifests (with --extract), "
        "and execution report (default: a ROOT-rapidtriage-run-MODE-ID folder, one for each source path, in Documents\\RapidTriage of the user, "
        "or in the app data folder when the evidence lies in Documents). A folder inside ROOT is rejected",
    )
    run.add_argument(
        "--allow-output-in-evidence",
        action="store_true",
        help="Accept an --output-dir inside ROOT. The run then changes the source folder; not possible with --read-only",
    )
    run.add_argument("--dry-run", action="store_true", help="Skip evidence copying during extract stages")
    run.add_argument(
        "--read-only",
        action="store_true",
        help="Run triage without copying evidence files during extract stages and without writing inside "
        "the source folder (an --output-dir inside ROOT is rejected)",
    )
    run.add_argument("--extract", action="store_true", help="Copy and hash extraction candidates into docs-extract/ and files-extract/ (default: off)")
    run.add_argument("--max-extract-size-bytes", type=int, default=0, help="Cap total copied bytes per extract stage (0 means unlimited; requires --extract)")
    run.add_argument("--max-file-count", type=int, default=0, help="Cap run docs/files candidates and copied files per extract stage (0 means unlimited)")
    run.add_argument("--memory-cap-bytes", type=int, default=0, help="Stop the run at safe stage boundaries if RSS exceeds this value (0 also honors RAPIDTRIAGE_MEMORY_CAP_BYTES when set)")
    run.add_argument("--e01-partition-start-sector", type=int, help="Use this mmls partition start sector for direct E01/Ex01 or raw/split recovery instead of the automatic recommendation")
    run.add_argument(
        "--read-image-on-demand",
        action="store_true",
        help="On Windows, leave the files of an E01 or raw image with an NTFS volume in the image and read them when they are needed. Takes less space "
        "and somewhat more time; the content of a file can be seen later only while the image is there (default: copy every file out)",
    )
    run.add_argument("--overwrite", action="store_true", help="Process into a folder that holds the results of an earlier run, and replace them. Without this or --resume such a folder is refused")
    run.add_argument(
        "--live-fingerprint-listing",
        action="store_true",
        help="Fingerprint directory metadata only, using Windows large-fetch enumeration when available. "
        "Content hashes and fingerprint-based resume are disabled for this run.",
    )
    run.add_argument(
        "--resume",
        action="store_true",
        help="Reuse valid existing stage JSON outputs in OUTPUT_DIR and rerun missing or invalid stages; "
        "a stage is reused only for the same evidence, content-hashed input fingerprint and stage options",
    )
    run.add_argument(
        "--known-good-hash-feed",
        action="append",
        default=[],
        help="Analyst-supplied MD5/SHA1/SHA256 known-good feed for the run file triage stage (TXT/CSV/JSON; repeatable)",
    )
    run.add_argument(
        "--hide-known-good",
        action="store_true",
        help="Hide known-good file candidates from the run Files output while preserving a suppression manifest",
    )
    run.add_argument(
        "--known-good-max-hash-bytes",
        type=int,
        default=64 * 1024 * 1024,
        help="Maximum file size to hash for run known-good checks (default: 67108864)",
    )
    run.add_argument(
        "--carve",
        action="store_true",
        help="Run an opt-in bounded signature-carving stage over the scan root and attach its summary to the run output",
    )
    run.add_argument(
        "--columnar-store",
        action="store_true",
        help="Write an opt-in columnar sidecar: stage ArtifactRecordV1 rows as JSONL and convert to Parquet for large-case query (requires pyarrow from the columnar extra; skipped when unavailable)",
    )
    run.add_argument(
        "--no-case-db",
        dest="case_db",
        action="store_false",
        help="Skip the persist step's run-local search index (rapidtriage-case.db); unified search then uses the bounded scan backend",
    )
    run.add_argument(
        "--keyword",
        action="append",
        metavar="WORD",
        help="Word to look for in documents (repeatable); replaces the words of the mode",
    )
    run.add_argument(
        "--skip-group",
        action="append",
        default=[],
        metavar="GROUP",
        help="Leave a run-plan group out before the run starts (repeatable; ids from --print-plan)",
    )
    run.add_argument(
        "--skip-task",
        action="append",
        default=[],
        metavar="TASK",
        help="Leave one run-plan task (provider kind or stage) out before the run starts (repeatable)",
    )
    residue = run.add_mutually_exclusive_group()
    residue.add_argument(
        "--memory-residue", dest="kakaotalk_memory", action="store_true", default=None,
        help="Include the memory residue task (default in seizure, hacking and recovery modes)",
    )
    residue.add_argument(
        "--no-memory-residue", "--no-kakaotalk-memory", dest="kakaotalk_memory", action="store_false", default=None,
        help="Omit the memory residue task in any mode",
    )
    run.add_argument(
        "--print-plan",
        nargs="?",
        const="table",
        choices=("table", "json"),
        help="Print the run plan (groups -> tasks) for these options and exit without running",
    )
    add_eventlog_output_arguments(run)
    add_media_hash_argument(run)
    add_rules_argument(run)


def register_run_control_commands(sub: argparse._SubParsersAction) -> None:
    """run-plan and run-control."""
    run_plan = sub.add_parser(
        "run-plan",
        help="Show the run plan (groups -> tasks, status, rows, durations) of a run output directory",
        description="Show the run plan of a running or finished run (rapidtriage-run-progress.json / rapidtriage-run-plan.json)",
    )
    run_plan.add_argument("output_dir", help="Run output directory")
    run_plan.add_argument("--json", action="store_true", help="Print the plan JSON instead of a table")

    run_control = sub.add_parser(
        "run-control",
        help="Cancel or skip a task/group of a running run, cancel everything, or finish early",
        description="Write a request to OUTPUT_DIR/rapidtriage-run-control.json; the run applies it within a second",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage run-control ./run-out cancel --target task:eventlog
              rapidtriage run-control ./run-out skip --target group:messaging
              rapidtriage run-control ./run-out cancel        (= cancel-all)
              rapidtriage run-control ./run-out finish
            """
        ),
    )
    run_control.add_argument("output_dir", help="Run output directory")
    run_control.add_argument("action", choices=("cancel", "skip", "finish", "cancel-all"), help="Control action")
    run_control.add_argument(
        "--target",
        action="append",
        default=[],
        metavar="group:ID|task:ID",
        help="Task or group to cancel/skip (repeatable); `cancel` without a target cancels everything",
    )
