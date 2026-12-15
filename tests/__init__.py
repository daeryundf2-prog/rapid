import os

# WHY: E01 extraction tests compare copied evidence files; on-demand trees are opted into by the tests that cover them.
os.environ.setdefault("RAPIDTRIAGE_E01_MATERIALIZE", "full")
