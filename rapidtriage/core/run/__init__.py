"""Triage run orchestration (split from the former run.py module)."""

from __future__ import annotations

from .checkpoints import record_run_checkpoint, write_run_checkpoints
from .constants import SUPPORTED_RUN_MODES
from .pipeline import KNOWN_GOOD_FEED_ARCHIVE_DIR_NAME, run_triage_mode
from .profiles import RUN_PROFILES, RunModeError
from .receipt import run_tool_build_identity
from .source import build_run_source_record
from .stage_reuse import known_good_feed_sha256
from .summary import build_run_summary

__all__ = [
    "KNOWN_GOOD_FEED_ARCHIVE_DIR_NAME",
    "RUN_PROFILES",
    "SUPPORTED_RUN_MODES",
    "RunModeError",
    "build_run_source_record",
    "build_run_summary",
    "known_good_feed_sha256",
    "record_run_checkpoint",
    "run_tool_build_identity",
    "run_triage_mode",
    "write_run_checkpoints",
]
