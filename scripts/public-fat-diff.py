#!/usr/bin/env python3
"""Compare the built-in FAT/exFAT reader with Sleuth Kit on one public image.

Every FAT, exFAT partition of the image is extracted with Rapid's own reader and listed with ``fls``.
Files are paired by the position of their directory entry; name, deletion state, size, the three stored
times and the content (``icat``, ``icat -r`` for deleted files) are compared. Nothing is written to the
image. The findings are printed as JSON, one object per partition.

Usage:
    python scripts/public-fat-diff.py IMAGE.E01 --tools SLEUTHKIT/bin --work EMPTY_DIR
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import hashlib
import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from rapidtriage.core.e01_native import (
    extract_e01_native,
    open_image_media,
)
from rapidtriage.core.e01_native.fat_extraction import (
    FAT_ENTRY_LOG_NAME,
    FAT_FILESYSTEMS,
    open_fat_volume,
)
from rapidtriage.core.e01_native.fat_volume import ATTR_DIRECTORY
from rapidtriage.core.e01_native.partitions import (
    identify_partition_filesystems,
    native_partition_table,
)

ENTRY_BYTES = 32
FIRST_ENTRY_INODE = 3
MARKS = (" (deleted-realloc)", " (deleted)", " (realloc)")


class SleuthKit:
    def __init__(self, tools: Path, image: Path, kind: str) -> None:
        self.tools, self.image, self.kind = tools, image, kind

    def run(self, tool: str, *options: str, sector: int | None = None, address: str = "") -> bytes:
        offset = [] if sector is None else ["-o", str(sector)]
        command = [str(self.tools / tool), "-i", self.kind, *options, *offset, str(self.image), *filter(None, [address])]
        # WHY: fls prints FAT timestamps, which have no zone, in the zone of the process.
        return subprocess.run(command, capture_output=True, check=False, env={**os.environ, "TZ": "UTC"}).stdout


def tsk_partitions(kit: SleuthKit) -> list[tuple[int, int]]:
    rows = [line.split() for line in kit.run("mmls").decode("ascii", "replace").splitlines()]
    return [(int(row[2]), int(row[4])) for row in rows if len(row) > 5 and row[0][:3].isdigit() and row[1][:3].isdigit()]


def tsk_files(kit: SleuthKit, sector: int) -> dict[int, dict[str, object]]:
    """Files of the ``fls`` body listing by inode; one name of several, deleted only when every name is."""
    found: dict[int, dict[str, object]] = {}
    for line in kit.run("fls", "-r", "-p", "-m", "", sector=sector).decode("mbcs" if os.name == "nt" else "utf-8", "replace").splitlines():
        _md5, name, inode, mode, _uid, _gid, size, accessed, modified, _changed, created = line.split("|")
        if "(Volume Label Entry)" in name or "/r" not in mode or "v" in mode.lower() or name.startswith(("/$ALLOC", "/$UPCASE")):
            continue
        deleted = name.endswith(MARKS) or "/$OrphanFiles" in name
        for mark in MARKS:
            name = name.removesuffix(mark)
        row = {"path": name.lstrip("/"), "size": int(size), "times": (int(modified), int(accessed), int(created))}
        earlier = found.get(int(inode))
        found[int(inode)] = {**row, "deleted": deleted and (earlier is None or bool(earlier["deleted"]))}
    return found


def stored_seconds(text: object) -> int:
    """The stored wall clock as ``fls`` counts it under TZ=UTC; 0 when unset."""
    if not text:
        return 0
    return int(dt.datetime.fromisoformat(str(text)).replace(tzinfo=dt.timezone.utc).timestamp())


def compare_partition(kit: SleuthKit, row: dict[str, object], first_entry: int, work: Path) -> dict[str, object]:
    sector = int(str(row["start_sector"]))
    output = work / f"{kit.image.stem}-{sector}"
    result = extract_e01_native(
        kit.image, [kit.image], output / "fs", partition_start_sector=sector, system_dir=output / "_system", raw=kit.kind == "raw"
    )
    with (output / "_system" / FAT_ENTRY_LOG_NAME).open(encoding="utf-8") as lines:
        mine = {
            (entry["directory_entry_offset"] - first_entry) // ENTRY_BYTES + FIRST_ENTRY_INODE: entry
            for entry in map(json.loads, lines)
            if not entry.get("attributes", ATTR_DIRECTORY) & ATTR_DIRECTORY
        }
    theirs = tsk_files(kit, sector)
    equal: Counter[str] = Counter()
    without_content: Counter[str] = Counter()
    differences = []
    for inode in sorted(mine.keys() & theirs.keys()):
        ours, other = mine[inode], theirs[inode]
        deleted = ours["status"] != "allocated"
        same = {
            "name": ours["source_path"].rpartition("/")[2].replace("?", "_") == str(other["path"]).rpartition("/")[2],
            "deleted": deleted == other["deleted"],
            "size": ours["size"] == other["size"],
            "times": tuple(stored_seconds(ours[key]) for key in ("modified", "accessed", "created")) == other["times"],
        }
        if "output_path" in ours:
            content = kit.run("icat", *(["-r"] if deleted else []), sector=sector, address=str(inode))
            written = (output / "fs" / ours["output_path"]).read_bytes()
            same["content"] = hashlib.sha256(written).digest() == hashlib.sha256(content).digest()
        else:
            without_content[ours["status"]] += 1
        equal.update(key for key, value in same.items() if value)
        if not all(same.values()):
            differences.append(
                {"inode": inode, "rapid": ours["source_path"], "sleuthkit": other["path"], "differs": [k for k, v in same.items() if not v]}
            )
    return {
        "image": kit.image.name,
        "start_sector": sector,
        "filesystem": row["filesystem_guess"],
        "volume_label": result["volume_name"],
        "files_in_both": len(mine.keys() & theirs.keys()),
        "equal": dict(equal),
        "deleted_without_content": dict(without_content),
        "differences": differences,
        "only_in_rapid": [mine[inode]["source_path"] for inode in sorted(mine.keys() - theirs.keys())],
        "only_in_sleuthkit": [theirs[inode]["path"] for inode in sorted(theirs.keys() - mine.keys())],
    }


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("image", type=Path)
    parser.add_argument("--tools", type=Path, required=True, help="folder of the Sleuth Kit programs")
    parser.add_argument("--work", type=Path, required=True, help="folder the extracted files go to")
    options = parser.parse_args()
    image = options.image.resolve()
    with contextlib.ExitStack() as stack:
        handle, kind = stack.enter_context(open_image_media(image))
        kit = SleuthKit(options.tools, image, kind)
        partitions, _sector_size = native_partition_table(handle)
        identify_partition_filesystems(handle, partitions)
        listed = [(row["start_sector"], row["sector_count"]) for row in partitions if not row.get("whole_media")]
        print(json.dumps({"image": image.name, "partition_list_equal": listed == tsk_partitions(kit), "partitions": listed}))
        for row in partitions:
            filesystem = str(row.get("filesystem_guess"))
            if filesystem in FAT_FILESYSTEMS:
                volume = open_fat_volume(handle, int(str(row["byte_offset"])), int(str(row["size_bytes"])), filesystem)
                # WHY: Sleuth Kit numbers FAT entries from the root folder on FAT12/16, from the first cluster otherwise.
                first = volume._geometry.root_offset if filesystem in ("fat12", "fat16") else volume.cluster_offset(2)
                print(json.dumps(compare_partition(kit, row, first, options.work), ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
