"""Tests never write crash reports, the run list or run results into the operator's own folders.

The API's 500 handler writes a crash report whose exception message can name evidence paths.
Importing this module points ``RAPIDTRIAGE_CRASH_LOG_DIR`` at a temp folder removed at exit,
unless the environment already names one. ``RAPIDTRIAGE_STATE_PATH`` moves the same way: a test
that starts the web server would otherwise take, or be refused by, the lock of a running console.
Runs without an output folder write below a temp folder instead of the operator's documents.
``tests/__init__.py`` imports it, but
``unittest discover -s tests`` imports test modules top-level without that package, so every
test module that builds the app imports it too (checked by test_rapidtriage_api_security).
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

_CRASH_LOG_DIR = tempfile.TemporaryDirectory(prefix="rapidtriage-test-crash-")
os.environ.setdefault("RAPIDTRIAGE_CRASH_LOG_DIR", _CRASH_LOG_DIR.name)
_STATE_DIR = tempfile.TemporaryDirectory(prefix="rapidtriage-test-state-")
os.environ.setdefault("RAPIDTRIAGE_STATE_PATH", os.path.join(_STATE_DIR.name, "runs.json"))

from rapidtriage.core.jobs import (
    output_dirs,
)

_DOCUMENTS_DIR = tempfile.TemporaryDirectory(prefix="rapidtriage-test-documents-", ignore_cleanup_errors=True)
output_dirs.user_documents_dir = lambda: Path(_DOCUMENTS_DIR.name).resolve()
