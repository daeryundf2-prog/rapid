"""Compare original Python, shared-read Python and Rust on the same synthetic images.

Run with the checkout's Python after building rapid-collect:
    python tools/perf/bench_mediascan.py --baseline-checkout PATH_TO_ORIGINAL

Each worker imports its own checkout. Timings cover both production profiles, including
their window reads, scan and dict construction. Image generation, structure parsing,
warm-up and per-file JSON comparisons are outside the timed sections.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import platform
import random
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

SCRIPT = Path(__file__).resolve()
ROOT = SCRIPT.parents[2]
# WHY: Fixture groups (count, width, height, image format) match the published measurements.
GROUPS = (
    ("icons", 1900, 64, 64, "png"),
    ("screenshots", 80, 1024, 768, "png"),
    ("photos", 20, 2560, 1920, "jpg"),
)
SEED = 20261201


def make_images(root: Path) -> None:
    from PIL import Image, PngImagePlugin

    rng = random.Random(SEED)
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as out:
        out.writestr(zipfile.ZipInfo("synthetic.txt"), b"synthetic")
    for group, count, width, height, ext in GROUPS:
        directory = root / group
        directory.mkdir()
        for i in range(count):
            path = directory / f"{i:04d}.{ext}"
            with Image.frombytes("RGB", (width, height), rng.randbytes(width * height * 3)) as image:
                if ext == "png":
                    info = PngImagePlugin.PngInfo()
                    if i % 17 == 0:
                        info.add_text("parameters", "Stable Diffusion synthetic")
                    image.save(path, pnginfo=info, compress_level=1)
                else:
                    image.save(path, quality=85)
            if i % 29 == 0:
                with path.open("ab") as stream:
                    stream.write(archive.getvalue())


def measure(root: Path, engine: str) -> dict:
    # WHY: Import from the selected checkout (cwd) so an editable install cannot mix profile formats.
    sys.path.insert(0, str(Path.cwd()))
    from rapidtriage.artifacts import media
    from rapidtriage.core import files

    artifacts = Path.cwd() / "rapidtriage" / "artifacts"
    if Path(media.__file__).resolve() not in {artifacts / "media.py", artifacts / "media" / "__init__.py"}:
        raise RuntimeError("media module loaded from outside the selected checkout")
    if engine == "original":
        if hasattr(media, "image_byte_profiles"):
            raise RuntimeError("supply a baseline checkout from before the shared media scan")

        def profiles(path, width, height, structure):
            return (
                media.steganography_suspicion_profile(path, width=width, height=height, structure=structure),
                media.media_authenticity_profile(path, classification={}),
            )
    else:
        from rapidtriage.core import mediascan_engine

        def profiles(path, width, height, structure):
            return media.image_byte_profiles(path, width=width, height=height, structure=structure, classification={})

    # WHY: Run-scoped provenance verifies what executed, including any per-file fallback.
    files.enable_evidence_path_cache()
    measurements = {}
    with (root / f"{engine}.jsonl").open("wb") as rows:
        for group, count, width, height, ext in GROUPS:
            paths = sorted((root / group).glob(f"*.{ext}"))
            if len(paths) != count:
                raise ValueError(f"{group} contains {len(paths)} files, expected {count}")
            jobs = [(p, width, height, media.scan_image_structure(p)) for p in paths]
            profiles(*jobs[0])
            wall = time.perf_counter()
            cpu = time.process_time()
            outputs = [profiles(*job) for job in jobs]
            cpu = time.process_time() - cpu
            wall = time.perf_counter() - wall
            measurements[group] = {
                "files": count, "bytes": sum(p.stat().st_size for p in paths),
                "cpu_s": cpu, "wall_s": wall, "cpu_ms_per_file": 1000 * cpu / count,
                "wall_ms_per_file": 1000 * wall / count,
            }
            for output in outputs:
                if any(profile["status"] != "completed" for profile in output):
                    raise ValueError(f"{engine} could not scan a generated {group} file")
                rows.write(json.dumps(output, separators=(",", ":"), allow_nan=False).encode() + b"\n")
    if engine != "original":
        outcome = mediascan_engine.execution_outcome()["mediascan"]
        if outcome != {"engine": engine, "fallback_reason": ""}:
            raise RuntimeError(f"requested {engine}, observed {outcome}")
    files.disable_evidence_path_cache()
    measurements["total"] = {
        key: sum(group[key] for group in measurements.values()) for key in ("files", "bytes", "cpu_s", "wall_s")
    }
    return measurements


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-checkout", type=Path)
    parser.add_argument("--worker", choices=("original", "python", "rust"), help=argparse.SUPPRESS)
    parser.add_argument("--tree", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker:
        print(json.dumps(measure(args.tree, args.worker)))
        return
    if args.baseline_checkout is None:
        parser.error("--baseline-checkout is required")
    baseline = args.baseline_checkout.resolve()
    from PIL import __version__ as pillow_version

    result = {
        "python_version": platform.python_version(), "pillow_version": pillow_version,
        "system": platform.system(), "system_release": platform.release(), "machine": platform.machine(),
        "seed": SEED,
        "baseline_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=baseline, text=True).strip(),
    }
    with tempfile.TemporaryDirectory(dir=ROOT, prefix=".mediascan-", suffix=".noindex") as work:
        tree = Path(work)
        make_images(tree)
        for engine in ("original", "python", "rust"):
            output = subprocess.check_output(
                [sys.executable, "-B", SCRIPT, "--worker", engine, "--tree", tree],
                cwd=baseline if engine == "original" else ROOT,
                env={**os.environ, "RAPIDTRIAGE_MEDIASCAN_ENGINE": engine, "RAPIDTRIAGE_COLLECTION_INDEX": "0"},
            )
            result[engine] = json.loads(output)
            if engine != "original":
                with (tree / "original.jsonl").open("rb") as reference, (tree / f"{engine}.jsonl").open("rb") as actual:
                    for number, (expected, row) in enumerate(zip(reference, actual, strict=True), 1):
                        if row != expected:
                            raise ValueError(f"{engine} output differs from the original at file {number}")
    result["identical_profile_pairs"] = sum(group[1] for group in GROUPS)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
