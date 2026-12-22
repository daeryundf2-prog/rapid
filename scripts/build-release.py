#!/usr/bin/env python3
from __future__ import annotations

# Force UTF-8 stdio so JSON output with non-ASCII evidence text (e.g.
# Korean filenames) survives Windows consoles whose default codec is cp1252.
import sys as _sys

if hasattr(_sys.stdout, "reconfigure"):
    _sys.stdout.reconfigure(encoding="utf-8")
if hasattr(_sys.stderr, "reconfigure"):
    _sys.stderr.reconfigure(encoding="utf-8")

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rapidtriage.core.commercial_readiness import build_commercial_readiness_report
from scripts.build_release import (
    build_operations_document_trusted_diff,
    build_release_packaging_trusted_diff,
    is_windows_bundle,
    operations_documents_core_accuracy_gates,
    release_packaging_core_accuracy_gate,
    verify_sha256s,
    write_packaging_plan,
    write_release_manifest,
    write_sha256s,
    write_update_manifest,
)

__all__ = [
    "build_operations_document_trusted_diff",
    "build_release_packaging_trusted_diff",
    "main",
    "operations_documents_core_accuracy_gates",
    "release_packaging_core_accuracy_gate",
]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build RapidTriage release artifacts")
    parser.add_argument("--output-dir", default="release", help="Release artifact directory")
    parser.add_argument("--skip-build", action="store_true", help="Skip the wheel/sdist build and only write the release records")
    parser.add_argument(
        "--windows-bundle",
        type=Path,
        help="Windows bundle ZIP from scripts/build-windows-bundle.py to release with the wheel",
    )
    parser.add_argument("--verify", action="store_true", help="Verify SHA256SUMS in the output directory and exit")
    args = parser.parse_args(argv)

    if args.windows_bundle and not (args.windows_bundle.is_file() and is_windows_bundle(args.windows_bundle.name)):
        parser.error(f"--windows-bundle is not a ZIP built by scripts/build-windows-bundle.py: {args.windows_bundle}")

    repo = Path(__file__).resolve().parent.parent
    output_dir = (repo / args.output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    if args.verify:
        return verify_sha256s(output_dir)

    if not args.skip_build:
        subprocess.run([sys.executable, "-m", "build", "--wheel", "--sdist"], cwd=repo, check=True)
        dist_dir = repo / "dist"
        for artifact in dist_dir.glob("*"):
            shutil.copy2(artifact, output_dir / artifact.name)

    if args.windows_bundle and args.windows_bundle.resolve().parent != output_dir:
        shutil.copy2(args.windows_bundle, output_dir / args.windows_bundle.name)

    write_dependency_inventory(output_dir)
    # SBOM is generated before the release manifest/checksums so it is listed
    # in the artifact inventory and covered by SHA256SUMS.
    if run_repo_script(repo, "generate-sbom.py", "--output", str(output_dir / "sbom.cyclonedx.json")):
        print(f"Wrote SBOM: {output_dir / 'sbom.cyclonedx.json'}")
    commercial_readiness = build_commercial_readiness_report(output_dir=output_dir)
    write_packaging_plan(output_dir)
    write_update_manifest(output_dir)
    write_release_manifest(output_dir, repo, commercial_readiness)
    write_sha256s(output_dir)
    # Manifest signing runs last so it covers SHA256SUMS and every payload.
    if run_repo_script(repo, "sign-release.py", "--release-dir", str(output_dir)):
        print(f"Wrote release signature manifest: {output_dir / 'release-signature-manifest.json'}")

    print(f"Wrote checksums: {output_dir / 'SHA256SUMS'}")
    print(f"Wrote release manifest: {output_dir / 'release-manifest.json'}")
    return 0


def run_repo_script(repo: Path, script_name: str, *script_args: str) -> bool:
    """Run a sibling release helper; warn (do not fail the build) on error."""
    result = subprocess.run(
        [sys.executable, str(repo / "scripts" / script_name), *script_args],
        cwd=repo,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip().splitlines()
        tail = detail[-1] if detail else "no output"
        print(f"WARNING: scripts/{script_name} exited {result.returncode}: {tail}", file=sys.stderr)
        return False
    return True


def write_dependency_inventory(output_dir: Path) -> None:
    result = subprocess.run(
        [sys.executable, "-m", "pip", "freeze"],
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        check=False,
    )
    inventory = output_dir / "dependency-inventory.txt"
    header = [
        "# RapidTriage dependency inventory",
        f"# Python executable: {sys.executable}",
        f"# pip freeze exit code: {result.returncode}",
        "",
    ]
    body = result.stdout if result.stdout.strip() else result.stderr
    inventory.write_text("\n".join(header) + body, encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(main())
