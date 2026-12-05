"""Set every corpus file's atime to one fixed future value (mtime untouched).

A read on a relatime/APFS mount can move a source atime, and the files payload
records it, so a before/after comparison needs the same fixed value in both
runs. The value is a constant (2035-01-01T00:00:00Z) so re-freezing between
runs does not itself change what the payload records. Metadata only: file
contents are never rewritten.

    python output/freeze-atimes.py <tree>
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

# WHY: one fixed timestamp (2035-01-01T00:00:00Z) keeps the source atime the files
# payload records identical between two compared runs.
ATIME_NS = 2051222400 * 10**9

tree = Path(sys.argv[1])
files = dirs = 0
for path in tree.rglob("*"):
    info = path.lstat()
    if path.is_symlink():
        continue
    os.utime(path, ns=(ATIME_NS, info.st_mtime_ns))
    if os.path.isdir(path):
        dirs += 1
    else:
        files += 1
print(f"frozen atimes: files={files} dirs={dirs} atime_ns={ATIME_NS}")
