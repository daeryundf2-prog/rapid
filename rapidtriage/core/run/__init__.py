"""Triage run orchestration (split from the former run.py module)."""

from __future__ import annotations

from .checkpoints import record_run_checkpoint, write_run_checkpoints
from .constants import SUPPORTED_RUN_MODES
from .pipeline import KNOWN_GOOD_FEED_ARCHIVE_DIR_NAME, run_triage_mode
from .preview_sandbox import build_preview_sandbox_run_policy_manifest
from .profiles import RUN_PROFILES, RunModeError
from .receipt import run_tool_build_identity
from .source import build_run_source_record
from .sqlite_fts import build_sqlite_fts_run_optimization_manifest
from .stage_reuse import known_good_feed_sha256
from .summary import build_run_summary

__all__ = [
    "KNOWN_GOOD_FEED_ARCHIVE_DIR_NAME",
    "RUN_PROFILES",
    "SUPPORTED_RUN_MODES",
    "RunModeError",
    "build_preview_sandbox_run_policy_manifest",
    "build_run_source_record",
    "build_run_summary",
    "build_sqlite_fts_run_optimization_manifest",
    "known_good_feed_sha256",
    "record_run_checkpoint",
    "run_tool_build_identity",
    "run_triage_mode",
    "write_run_checkpoints",
]
