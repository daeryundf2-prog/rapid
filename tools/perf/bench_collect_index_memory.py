"""Measure the million-file synthetic collection-index build in a fresh process.

Run with the checkout's Python on macOS or Linux. Directory listings reuse a
single stat template and repeat basenames across directories, matching D29's
1,000 x 1,000 workload. The 512 MiB peak RSS bound applies to this build,
including the interpreter, excluding provider output and on-disk fixture data.
"""

from __future__ import annotations

import json
import os
import resource
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from rapidtriage.core import collection_index, files

BOUND_MIB = 512


def peak_mib() -> float:
    units = 1 if sys.platform == "darwin" else 1024
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * units / (1024 * 1024)


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        sample = root / "template"
        sample.touch()
        file_stat, dir_stat = sample.stat(), root.stat()

        class Listings:
            def list_entries(self, batch, workers):
                result = []
                for directory in batch:
                    if directory == root:
                        rows = [(f"d{i:04}", dir_stat, None) for i in range(1000)]
                    else:
                        rows = [(f"f{i:04}.txt", file_stat, None) for i in range(1000)]
                    result.append((rows, None))
                return result

            def scan_files(self, batch, workers):
                return [(b"", None, None, None) for _ in batch]

        initial = peak_mib()
        environment = {"RAPIDTRIAGE_COLLECTION_INDEX": "1", "RAPIDTRIAGE_COLLECT_ENGINE": "python"}
        with patch.dict(os.environ, environment), patch.object(collection_index.index, "selected_module", return_value=Listings()):
            files.enable_evidence_path_cache(root)
        try:
            index = collection_index.index_for(root)
            file_count = len(index.content)
            peak = peak_mib()
            print(json.dumps({"files": file_count, "directories": len(index.directories),
                              "initial_MiB": round(initial, 1), "peak_MiB": round(peak, 1),
                              "bound_MiB": BOUND_MIB, "eager_stat_memo": len(files._EVIDENCE_STAT_MEMO)}))
            return int(file_count != 1_000_000 or len(index.directories) != 1001 or peak > BOUND_MIB)
        finally:
            files.disable_evidence_path_cache(root)


if __name__ == "__main__":
    raise SystemExit(main())
