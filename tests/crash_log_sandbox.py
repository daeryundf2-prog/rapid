"""Tests never write crash reports into the operator's ``~/.rapidtriage/crash-reports``.

The API's 500 handler writes a crash report whose exception message can name evidence paths.
Importing this module points ``RAPIDTRIAGE_CRASH_LOG_DIR`` at a temp folder removed at exit,
unless the environment already names one. ``tests/__init__.py`` imports it, but
``unittest discover -s tests`` imports test modules top-level without that package, so every
test module that builds the app imports it too (checked by test_rapidtriage_api_security).
"""

from __future__ import annotations

import os
import tempfile

_CRASH_LOG_DIR = tempfile.TemporaryDirectory(prefix="rapidtriage-test-crash-")
os.environ.setdefault("RAPIDTRIAGE_CRASH_LOG_DIR", _CRASH_LOG_DIR.name)
