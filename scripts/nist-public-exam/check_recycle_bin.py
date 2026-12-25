#!/usr/bin/env python3
"""Question 51 after ``run_images.py --save-space``: the two .exe entries that were not extracted are read with ``icat``.

  python check_recycle_bin.py --rapid CHECKOUT --pc OUT/run-pc --image cfreds_2015_data_leakage_pc.E01 --work EMPTY_FOLDER
"""
import argparse
import collections
import os
import shutil
import subprocess
import sys
from pathlib import Path

from nistlib import use_rapid

SECTOR, ENTRIES = "206848", ((74761, "$IJEMT64.exe"), (74418, "$RJEMT64.exe"))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("--rapid", "--pc", "--image", "--work"):
        parser.add_argument(name, required=True, type=Path)
    args = parser.parse_args()
    root, source = args.work.resolve() / "_e01", args.pc / "_e01"
    deleted = root / "fs" / "_deleted_mft"
    deleted.mkdir(parents=True)
    (root / "_system").mkdir()
    shutil.copy2(source / "_system" / "deleted_files.jsonl", root / "_system")
    for path in (source / "fs" / "_deleted_mft").iterdir():
        if path.name.split("-", 1)[-1][:2] in ("$I", "$R"):
            shutil.copy2(path, deleted)
    for record, name in ENTRIES:
        with (deleted / f"{record}-{name}").open("wb") as target:
            subprocess.run(["icat", "-o", SECTOR, str(args.image), str(record)], stdout=target, check=True)
    result = args.work.resolve() / "recycle.json"
    env = {**os.environ, "PYTHONPATH": str(args.rapid.resolve()), "RAPIDTRIAGE_NO_BROWSER": "1", "PYTHONUTF8": "1"}
    subprocess.run([sys.executable, "-m", "rapidtriage", "artifacts", "--kind", "windows-filesystem", "--output", str(result),
                    str(root / "fs")], check=True, env=env, stdout=subprocess.DEVNULL)
    use_rapid(args.rapid)
    from rapidtriage.core.artifact_profiles.output_rows import iter_artifact_output_rows

    rows = [r["details"] for r in iter_artifact_output_rows(result) if r["artifact_type"] == "recycle-bin-entry"]
    print(len(rows), dict(collections.Counter(d["recycle_body_status"] for d in rows)), dict(collections.Counter(d["deleted_at"][:19] for d in rows)))
    print("맞음" if len(rows) == 14 else "확인 필요")


if __name__ == "__main__":
    main()
