"""Field-level comparison of two run output directories.

Every differing file is reported with **all** differing leaf paths (bounded by
``--limit`` per file), so a normalisation allowlist can be checked field by
field. ``--ignore`` takes a regex; matching paths are reported separately as
ignored instead of differing. Exit 1 when anything differs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def differing_paths(left, right, path="", found=None, limit=50):
    found = found if found is not None else []
    if len(found) >= limit:
        return found
    if type(left) is not type(right):
        found.append(path or "$")
        return found
    if isinstance(left, dict):
        for key in sorted(set(left) | set(right)):
            if key not in left or key not in right:
                found.append(f"{path}.{key}")
                if len(found) >= limit:
                    return found
                continue
            differing_paths(left[key], right[key], f"{path}.{key}", found, limit)
    elif isinstance(left, list):
        if len(left) != len(right):
            found.append(f"{path}[len {len(left)} vs {len(right)}]")
            return found
        for index, (left_item, right_item) in enumerate(zip(left, right)):
            differing_paths(left_item, right_item, f"{path}[{index}]", found, limit)
            if len(found) >= limit:
                return found
    elif left != right:
        found.append(path or "$")
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("left", type=Path)
    parser.add_argument("right", type=Path)
    parser.add_argument("--limit", type=int, default=200)
    parser.add_argument("--ignore", default="", help="regex of leaf paths to report as ignored")
    args = parser.parse_args()
    ignore = re.compile(args.ignore) if args.ignore else None
    left_root, right_root = args.left, args.right
    left_files = {p.relative_to(left_root).as_posix(): p for p in left_root.rglob("*") if p.is_file()}
    right_files = {p.relative_to(right_root).as_posix(): p for p in right_root.rglob("*") if p.is_file()}
    only_left = sorted(set(left_files) - set(right_files))
    only_right = sorted(set(right_files) - set(left_files))
    differing, ignored = [], []
    for name in sorted(set(left_files) & set(right_files)):
        left, right = left_files[name], right_files[name]
        if digest(left) == digest(right):
            continue
        paths: list[str] = []
        if name.endswith(".json"):
            try:
                paths = differing_paths(
                    json.loads(left.read_bytes()), json.loads(right.read_bytes()), "", None, args.limit
                )
            except (ValueError, UnicodeDecodeError):
                paths = ["<json-unreadable>"]
        if ignore is not None and (not paths or all(ignore.search(item) for item in paths)):
            ignored.append({"file": name, "differing_paths": paths})
            continue
        differing.append({
            "file": name,
            "left_bytes": left.stat().st_size,
            "right_bytes": right.stat().st_size,
            "differing_paths": paths,
        })
    print(json.dumps({
        "files_left": len(left_files),
        "files_right": len(right_files),
        "only_left": only_left,
        "only_right": only_right,
        "differing_count": len(differing),
        "ignored_count": len(ignored),
        "ignored": ignored,
        "differing": differing,
    }, indent=2, ensure_ascii=False))
    return 1 if (only_left or only_right or differing) else 0


if __name__ == "__main__":
    raise SystemExit(main())
