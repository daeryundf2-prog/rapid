import os
import tempfile

# WHY: E01 extraction tests compare copied evidence files; on-demand trees are opted into by the tests that cover them.
os.environ.setdefault("RAPIDTRIAGE_E01_MATERIALIZE", "full")

# WHY: the 500 handler writes crash reports naming evidence paths; keep test runs out of the operator's ~/.rapidtriage.
_CRASH_LOG_DIR = tempfile.TemporaryDirectory(prefix="rapidtriage-test-crash-")
os.environ.setdefault("RAPIDTRIAGE_CRASH_LOG_DIR", _CRASH_LOG_DIR.name)
