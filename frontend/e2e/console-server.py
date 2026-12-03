"""Seed the driver's private synthetic case, then serve the selected revision."""

import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.sample_case import DEFAULT_SAMPLE_MODE, create_sample_case


def prepare_sample(root: Path) -> Path:
    sample = create_sample_case(root)
    evidence = Path(sample["evidence_root"])
    # WHY: The file grid displays the acquisition copy's modification timestamp.
    # Fix it before collection so both revisions see the same synthetic input.
    timestamp = datetime(2026, 4, 24, 9, 30, tzinfo=timezone.utc).timestamp()
    for path in evidence.rglob("*"):
        if path.is_file():
            os.utime(path, (timestamp, timestamp))
    output = root / "run-output"
    run_triage_mode(evidence, mode=DEFAULT_SAMPLE_MODE, output_dir=output, read_only=True)
    return output


if __name__ == "__main__":
    import uvicorn

    prepare_sample(Path(sys.argv[1]))
    uvicorn.main(args=sys.argv[2:])
