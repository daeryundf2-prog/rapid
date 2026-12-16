#!/usr/bin/env python3
"""Time the media collector's source-digest stage on a generated tree of valid BMPs.

The baseline uses the serial three-digest function previously called by each builder.
Each pass receives the same sorted paths and starts with an empty digest cache. The
OS file cache is left in place. Timings exclude image generation, traversal, pixel
decoding, other artifact analysis, report construction and digest comparisons.
"""

from __future__ import annotations

import argparse
import json
import statistics
import struct
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from rapidtriage.artifacts import media
from rapidtriage.core.hash_cache import reset_hash_cache
from rapidtriage.core.submission import compute_hashes


def bitmap(side: int) -> bytes:
    """A 24-bit square with 4-byte aligned rows for the sizes in this benchmark."""
    pixels = bytes(range(256)) * ((side * side * 3 + 255) // 256)
    pixels = pixels[:side * side * 3]
    header = struct.pack("<2sIHHI", b"BM", 54 + len(pixels), 0, 0, 54)
    info = struct.pack("<IiiHHIIiiII", 40, side, side, 1, 24, 0, len(pixels), 0, 0, 0, 0)
    return header + info + pixels


def generate(root: Path, count: int) -> tuple[list[Path], dict[int, int], int]:
    sides = [32] * 50 + [128] * 30 + [384] * 18 + [1024] * 2
    templates = {side: bitmap(side) for side in set(sides)}
    counts = dict.fromkeys(templates, 0)
    paths = []
    total_bytes = 0
    for index in range(count):
        side = sides[index % len(sides)]
        template = templates[side]
        directory = root / f"folder-{index // 100:05d}"
        if index % 100 == 0:
            directory.mkdir()
        path = directory / f"image-{index:07d}.bmp"
        # WHY: Encoding the index in the final pixels gives each file distinct bytes for digest comparisons.
        with path.open("wb") as output:
            output.write(memoryview(template)[:-4])
            output.write(index.to_bytes(4, "little"))
        paths.append(path)
        counts[side] += 1
        total_bytes += len(template)
    return paths, counts, total_bytes


def benchmark(paths: list[Path], repeat: int) -> dict[str, object]:
    labels = ["serial_legacy", "pooled_full", "pooled_evidence"]
    times: dict[str, list[float]] = {label: [] for label in labels}
    expected = []
    for trial in range(repeat):
        # WHY: Rotate which digest mode runs first so one mode doesn't always inherit a warmer OS file cache.
        offset = trial % len(labels)
        for label in labels[offset:] + labels[:offset]:
            reset_hash_cache()
            start = time.perf_counter()
            if label == "serial_legacy":
                rows = [(path, compute_hashes(path)) for path in paths]
            else:
                profile = label.removeprefix("pooled_")
                rows = list(media.iter_media_hashes(paths, media_hash_profile=profile))
            times[label].append(time.perf_counter() - start)
            if not expected:
                expected = rows
            if label == "pooled_evidence":
                reference = [(path, {name: digests[name] for name in ("md5", "sha256")}) for path, digests in expected]
            else:
                reference = expected
            if rows != reference:
                raise ValueError(f"{label} returned unexpected file order or digests")
    return {
        label: {"seconds": values, "median_seconds": statistics.median(values)}
        for label, values in times.items()
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--files", type=int, default=20_000)
    parser.add_argument("--repeat", type=int, default=3)
    args = parser.parse_args()
    if args.files < 1 or args.repeat < 1:
        parser.error("--files and --repeat must be positive")
    with tempfile.TemporaryDirectory(prefix=".media-hash-bench-", dir=REPO_ROOT) as temp:
        paths, sizes, total = generate(Path(temp), args.files)
        timings = benchmark(paths, args.repeat)
    print(json.dumps({
        "files": len(paths), "total_bytes": total, "square_bmp_counts_by_side": sizes,
        "matching_digests_and_order": True, "hash_stage": timings,
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
