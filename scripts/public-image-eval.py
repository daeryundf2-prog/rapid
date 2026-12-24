#!/usr/bin/env python3
"""Compare Rapid with independent tools on one NTFS volume of a public disk image.

Run with a Python that has the reference parsers (regipy, python-registry, python-evtx,
LnkParse3, olefile, windowsprefetch, dissect.esedb, dissect.ntfs) and Rapid's own
dependencies. The image must match the published hashes before anything is read from it.

Steps: verify hashes, list the volume with Sleuth Kit fls/ils, export the comparison inputs
with icat, run each *-reference-diff.py on them, compare the rows of a finished Rapid run
(--run), and write one aggregate JSON and Markdown file. Listings, exported files and
per-row reports stay under --work, which must be outside the repository.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import runpy
import shutil
import subprocess
import sys
import time
from collections import Counter
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = REPO_ROOT / "scripts"
REFERENCE_PACKAGES = (
    "regipy", "python-registry", "python-evtx", "LnkParse3", "olefile",
    "windowsprefetch", "dissect.esedb", "dissect.ntfs", "libfwsi-python", "libfwps-python",
)
SELECT = {
    "hive": re.compile(
        r"(?:Windows|WINNT)/System32/config/(?:SAM|SECURITY|SYSTEM|SOFTWARE|DEFAULT)"
        r"|(?:Users|Documents and Settings|Windows/ServiceProfiles)/[^/:]+/NTUSER\.DAT"
        r"|Users/[^/:]+/AppData/Local/Microsoft/Windows/UsrClass\.dat"
        r"|Windows/AppCompat/Programs/Amcache\.hve", re.IGNORECASE),
    "evtx": re.compile(r"Windows/System32/winevt/Logs/[^/:]+\.evtx", re.IGNORECASE),
    "prefetch": re.compile(r"Windows/Prefetch/[^/:]+\.pf", re.IGNORECASE),
    "lnk": re.compile(r"(?:[^:]+/)?[^/:]+\.lnk", re.IGNORECASE),
    "jumplist": re.compile(r"[^:]+\.(?:automatic|custom)Destinations-ms", re.IGNORECASE),
    "ese": re.compile(
        r"Windows/System32/sru/SRUDB\.dat|(?:[^:]+/)?Windows\.edb"
        r"|[^:]+/WebCache/WebCacheV01\.dat", re.IGNORECASE),
    "chromium": re.compile(
        r"[^:]+/User Data/(?:Default|Profile \d+)/(?:History|Login Data|Web Data|(?:Network/)?Cookies)"
        r"(?:-wal|-journal)?", re.IGNORECASE),
    "recycle": re.compile(r"\$Recycle\.Bin/[^/:]+/\$I[^/:]+", re.IGNORECASE),
}


def digest(path: Path, algorithm: str) -> str:
    value = hashlib.new(algorithm)
    with path.open("rb") as handle:
        while chunk := handle.read(4 * 1024 * 1024):
            value.update(chunk)
    return value.hexdigest()


def verify_segments(expected: list[str]) -> list[dict[str, object]]:
    """Check FILE=SHA1 pairs and stop on the first segment that differs from its publisher."""
    rows = []
    for item in expected:
        name, _, published = item.rpartition("=")
        path = Path(name)
        observed = digest(path, "sha1")
        if observed != published.lower():
            raise SystemExit(f"published SHA-1 mismatch, image not used: {path.name} {observed} != {published}")
        rows.append({"segment": path.name, "bytes": path.stat().st_size, "sha1": observed, "matches_published": True})
    return rows


def body_rows(path: Path):
    """Yield (relative path, attribute address, mode, size) from an fls -m listing."""
    with path.open(encoding="utf-8", errors="surrogateescape") as listing:
        for line in listing:
            _, tail = line.rstrip("\r\n").split("|", 1)
            name, address, mode, _, _, size, *_ = tail.rsplit("|", 9)
            yield name.removeprefix("/"), address, mode, int(size)


def select_streams(body: Path) -> list[tuple[str, str, str, int]]:
    """Return (family, path, address, size) of allocated unnamed streams used by a comparison."""
    selected = []
    for name, address, mode, size in body_rows(body):
        if "($FILE_NAME)" in name or not mode.startswith("r/r") or not re.fullmatch(r"\d+-128-\d+", address):
            continue
        for family, pattern in SELECT.items():
            if pattern.fullmatch(name):
                selected.append((family, name, address, size))
                break
    return selected


def run_tool(command: list[str], output: Path) -> None:
    with output.open("wb") as handle:
        subprocess.run(command, stdout=handle, check=True)


def list_volume(image: Path, sector: int, work: Path) -> dict[str, Path]:
    paths = {
        "allocated": work / "allocated.body",
        "fls": work / "fls-rp.txt",
        "fls_long": work / "fls-rpl.txt",
        "ils": work / "ils-e.txt",
    }
    commands = {
        "allocated": ["fls", "-r", "-u", "-m", "/", "-z", "UTC"],
        "fls": ["fls", "-r", "-p"],
        "fls_long": ["fls", "-r", "-p", "-l", "-z", "UTC"],
        "ils": ["ils", "-e"],
    }
    for name, path in paths.items():
        if not path.exists():
            partial = path.with_suffix(".partial")
            run_tool([*commands[name], "-o", str(sector), str(image)], partial)
            partial.replace(path)
    return paths


def export_streams(image: Path, sector: int, body: Path, tree: Path) -> Counter[str]:
    """Copy the selected allocated streams with icat; existing files of the right length are kept."""
    extract_stream = runpy.run_path(str(SCRIPTS / "public-windows-reference-export.py"))["extract_stream"]
    counts: Counter[str] = Counter()
    for family, name, address, size in select_streams(body):
        target = tree / name
        counts[family] += 1
        if target.exists() and target.stat().st_size == size:
            continue
        target.unlink(missing_ok=True)
        target.parent.mkdir(parents=True, exist_ok=True)
        extract_stream(image, sector, address, size, target)
    return counts


def export_ntfs_streams(image: Path, sector: int, fls: Path, work: Path) -> tuple[Path, Path | None]:
    """Export $MFT and the allocated tail of $UsnJrnl:$J without writing its sparse zeros."""
    mft = work / "MFT.bin"
    if not mft.exists():
        run_tool(["icat", "-o", str(sector), str(image), "0-128"], mft)
    journal = work / "UsnJrnl-J.bin"
    if journal.exists():
        return mft, journal
    address = None
    with fls.open(encoding="utf-8", errors="replace") as listing:
        for line in listing:
            if line.rstrip("\r\n").endswith("$Extend/$UsnJrnl:$J"):
                address = line.split(":", 1)[0].split()[-1]
    if address is None:
        return mft, None
    command = ["icat", "-o", str(sector), str(image), address]
    with journal.open("wb") as output, subprocess.Popen(command, stdout=subprocess.PIPE) as process:
        started = False
        while chunk := process.stdout.read(1024 * 1024):
            if not started:
                stripped = chunk.lstrip(b"\0")
                if not stripped:
                    continue
                chunk = chunk[(len(chunk) - len(stripped)) // 8 * 8:]
                started = True
            output.write(chunk)
        if process.wait():
            raise subprocess.CalledProcessError(process.returncode, command)
    return mft, journal


def comparisons(tree: Path, listings: dict[str, Path], mft: Path, journal: Path | None, out: Path,
                run: Path | None, recovered: Path | None):
    """Yield (label, script, arguments, report path) for each input that exists in the export."""
    def one(label, script, *arguments):
        report = out / f"{label}.json"
        return label, script, [*map(str, arguments), "--output", str(report)], report

    yield one("mft", "mft-reference-diff.py", "--mft", mft, "--ils", listings["ils"], "--fls", listings["fls"])
    if journal:
        yield one("usn", "usn-reference-diff.py", "--journal", journal)
    config = tree / "Windows/System32/config"
    if (config / "SYSTEM").exists():
        yield one("shimcache", "shimcache-reference-diff.py", "--system", config / "SYSTEM")
        yield one("bam-dam", "bam-dam-reference-diff.py", "--system", config / "SYSTEM")
    amcache = tree / "Windows/AppCompat/Programs/Amcache.hve"
    if amcache.exists():
        yield one("amcache", "amcache-reference-diff.py", "--amcache", amcache)
    for index, hive in enumerate(sorted((tree / "Users").glob("*/NTUSER.DAT"))):
        yield one(f"userassist-{index}", "userassist-reference-diff.py", "--ntuser", hive)
    yield one("registry-keys", "registry-reference-diff.py", "--hive-root", tree, "--max-hives", 40)
    if (tree / "Windows/Prefetch").exists():
        yield one("prefetch", "prefetch-reference-diff.py", "--pf-root", tree / "Windows/Prefetch", "--max-files", 5000)
    yield one("lnk", "lnk-reference-diff.py", "--lnk-root", tree, "--max-files", 5000)
    yield one("jumplist", "jumplist-reference-diff.py", "--dir", tree)
    if (tree / "Windows/System32/winevt/Logs").exists():
        yield one("evtx", "evtx-reference-diff.py", "--evtx-root", tree, "--max-files", 1000)
    srum = tree / "Windows/System32/sru/SRUDB.dat"
    if srum.exists():
        yield one("srum", "srum-reference-diff.py", "--srudb", srum)
    for index, edb in enumerate(sorted(tree.rglob("Windows.edb"))):
        yield one(f"windows-edb-{index}", "windows-edb-reference-diff.py", "--edb", edb)
    for index, edb in enumerate(sorted(tree.rglob("WebCacheV01.dat"))):
        yield one(f"webcache-{index}", "windows-edb-reference-diff.py", "--edb", edb)
    if run:
        # WHY: both readers need the same bytes; the content comparison reports extraction differences.
        own = run / "_e01/fs"
        fls_report = out / "file-coverage.json"
        yield "file-coverage", "fls-coverage-diff.py", [
            "--fls", str(listings["fls_long"]), "--extract-root", str(run / "_e01/fs"),
            "--stage-dir", str(run / "_e01"), "--output", str(fls_report)], fls_report
        yield "run-registry", "registry-value-diff.py", [
            "--run", str(run), "--hive-root", str(own)], out / "run-registry.json"
        yield "run-evtx", "public-evtx-diff.py", [
            "--run", str(run), "--reference-logs", str(own / "Windows/System32/winevt/Logs")], out / "run-evtx.json"
        yield one("run-rows", "public-run-diff.py", "--run", run, "--tree", tree, "--mft", mft,
                  *(["--journal", journal] if journal else []), *(["--recovered", recovered] if recovered else []))


def run_comparison(script: str, arguments: list[str], report: Path) -> dict[str, object]:
    started = time.monotonic()
    result = subprocess.run(
        [sys.executable, str(SCRIPTS / script), *arguments],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
    )
    if "--output" not in arguments:
        report.write_bytes(result.stdout)
    status = {"script": script, "exit_code": result.returncode, "seconds": round(time.monotonic() - started, 1)}
    if result.returncode:
        status["stderr_tail"] = result.stderr.decode("utf-8", "replace").strip().splitlines()[-1:]
    return status


def count_row(reference, rapid, matched, mismatched=0, **classes) -> dict[str, object]:
    """One aggregate line; both one-sided counts follow from the totals so the line must balance."""
    return {
        "reference": reference, "rapid": rapid, "matched": matched, "field_mismatch": mismatched,
        "only_reference": reference - matched - mismatched, "only_rapid": rapid - matched - mismatched,
        "classes": {name: value for name, value in classes.items() if value},
    }


def summarize(label: str, report: dict) -> dict[str, dict[str, object]]:
    """Reduce one private report to counts. Unknown reports raise so that no result is dropped."""
    family = re.sub(r"-\d+$", "", label)
    if family == "mft":
        cover, deleted = report["coverage"], report["deleted_detection"]
        paths, sizes = report["path_agreement"], report["size_agreement"]
        return {
            "$MFT record number": count_row(
                cover["ils_inode_count"], cover["parsed_inode_count"], cover["common_inode_count"]),
            "$MFT allocation flag": count_row(
                deleted["evaluated"], deleted["evaluated"], deleted["true_positives"] + deleted["true_negatives"],
                deleted["false_positives"] + deleted["false_negatives"]),
            "$MFT path": count_row(
                paths["compared"], paths["compared"], paths["matched"], paths["compared"] - paths["matched"],
                **paths["mismatch_classes"]),
            "$MFT $DATA size": count_row(
                sizes["compared"], sizes["compared"], sizes["matched"], sizes["compared"] - sizes["matched"]),
        }
    if family == "usn":
        both, same = report["compared_records"], report["fully_matched_records"]
        return {"$UsnJrnl:$J record": count_row(
            report["trusted_records"], report["rapid_records"], same, both - same, **report["field_diff_counts"])}
    if family == "shimcache":
        same = report["ordered_row_matches"]
        both = min(report["trusted_rows"], report["rapid_schema_rows"])
        return {"ShimCache entry": count_row(report["trusted_rows"], report["rapid_schema_rows"], same, both - same)}
    if family == "bam-dam":
        return {"BAM/DAM entry": count_row(
            report["trusted_rows"], report["rapid_schema_rows"], report["timestamp_matches"],
            report["timestamps_compared"] - report["timestamp_matches"])}
    if family == "amcache":
        return {"Amcache file path": count_row(
            report["trusted_unique_paths"], report["rapid_path_candidates"], report["common_paths"])}
    if family == "userassist":
        return {"UserAssist entry": count_row(
            report["trusted_rows_deduped"], report["rapid_schema_rows"], report["field_matched_rows"],
            report["common_names"] - report["field_matched_rows"], **report["field_mismatch_counts"])}
    if family == "registry-keys":
        rows = report["results"]
        both = sum(row["common_keys"] for row in rows)
        same = sum(row["common_key_exact_match"] for row in rows)
        return {"Registry key (path, time, value names)": count_row(
            sum(row["trusted_keys"] for row in rows), sum(row["rapid_keys"] for row in rows), same, both - same,
            reference_errors=len(report["errors"]), stale_cells=sum(row["rapid_only_stale_count"] for row in rows))}
    if family in {"prefetch", "lnk"}:
        total = report["totals"]
        failures = total["rapid_failures" if family == "prefetch" else "rapid_parse_failures"]
        refused = total["trusted_failures" if family == "prefetch" else "trusted_parse_failures"]
        row = count_row(total["files"] + failures, total["files"] + refused, total["matched"],
                        total["mismatch"] + total["one_sided"], **report["field_diff_counts"],
                        **report.get("one_sided_field_counts", {}))
        return {"Prefetch file" if family == "prefetch" else "LNK file": row}
    if family == "jumplist":
        return {"Jump list destination": count_row(
            report["trusted_destination_count"], report["rapid_destination_count"], report["path_matches"],
            report["path_mismatches"], reference_errors=report["trusted_error_count"])}
    if family == "evtx":
        total = report["totals"]
        return {"EVTX record, system fields": count_row(
            total["trusted_records"], total["rapid_records"], total["matched"], total["mismatch"],
            **report["missing_in_trusted_status_counts"], file_errors=len(total["errors"]))}
    if family in {"srum", "windows-edb", "webcache"}:
        name = {"srum": "SRUDB row", "windows-edb": "Windows.edb row", "webcache": "WebCacheV01 row"}[family]
        return {name: count_row(
            report["total_rows_trusted"], report["total_rows_rapid"], report["total_rows_matched"],
            reference_table_errors=len(report["trusted_table_errors"]),
            truncated_tables=sum(table["truncated"] for table in report["tables"]),
            **{table["name"]: table["only_trusted"] for table in report["tables"] if table["only_trusted"]})}
    if family == "file-coverage":
        cover = report["coverage"]
        content, zero, ads = (cover[key] for key in ("a_content_bearing_allocated", "b_zero_byte_listing", "c_ads_listing"))
        return {
            f"Run: {name}": count_row(row["denominator_rows"], row[key], row[key])
            for name, row, key in (
                ("allocated file with content", content, "covered_rows"),
                ("allocated empty file", zero, "listed_rows"),
                ("named data stream", ads, "listed_rows"),
            )
        }
    if family == "run-registry":
        return {f"Run: registry {name}": count_row(
            row["matched"] + row["differing"] + row["reference_only"], row["matched"] + row["differing"] + row["rapid_only"],
            row["matched"], row["differing"], unavailable_hives=row["unavailable_hives"])
            for name, row in report["families"].items()}
    if family == "run-evtx":
        return {f"Run: EVTX {name}": count_row(
            row["matched"] + row["mismatched_or_missing"] + row.get("reference_only", 0),
            row["matched"] + row["mismatched_or_missing"] + row.get("rapid_only", 0),
            row["matched"], row["mismatched_or_missing"],
            same_values_different_text=row["payload.same_values_different_text"],
            timestamp_rounding=row["timestamp.mismatch"])
            for name, row in ((name, Counter(row)) for name, row in report["families"].items())}
    if family == "run-rows":
        return {f"Run: {name}": {key: value for key, value in row.items() if key != "samples"}
                for name, row in report["families"].items()}
    raise ValueError(f"no summary for {label}")


def merge(total: dict[str, dict], part: dict[str, dict]) -> None:
    """Add rows of the same family from several hives or databases."""
    for name, row in part.items():
        if name not in total:
            total[name] = row
            continue
        kept = total[name]
        for key, value in row.items():
            if key == "classes":
                kept["classes"] = dict(Counter(kept["classes"]) + Counter(value))
            else:
                kept[key] += value


def markdown(report: dict) -> str:
    names = ("reference", "rapid", "matched", "field_mismatch", "only_reference", "only_rapid")
    lines = [
        "| Comparison | Reference | Rapid | Matched | Field mismatch | Reference only | Rapid only |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for name, row in report["comparisons"].items():
        lines.append(f"| {name} | " + " | ".join(f"{row[key]:,}" for key in names) + " |")
    failed = [name for name, step in report["steps"].items() if not step.get("summarized")]
    if failed:
        lines += ["", "Comparisons without a result: " + ", ".join(failed)]
    return "\n".join(lines) + "\n"


def tool_versions() -> dict[str, str]:
    versions = {"python": sys.version.split()[0]}
    banner = subprocess.run(["fls", "-V"], capture_output=True, text=True, check=True)
    versions["sleuthkit"] = (banner.stdout or banner.stderr).strip()
    for name in REFERENCE_PACKAGES:
        try:
            versions[name] = version(name)
        except PackageNotFoundError:
            versions[name] = "missing"
    versions["rapid_commit"] = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, capture_output=True, text=True, check=False).stdout.strip()
    return versions


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--image", required=True, type=Path, help="first image segment")
    parser.add_argument("--sector", required=True, type=int, help="NTFS start sector from mmls")
    parser.add_argument("--tools", required=True, type=Path, help="folder with fls, ils and icat")
    parser.add_argument("--work", required=True, type=Path, help="private folder for listings, exports and row reports")
    parser.add_argument("--sha1", action="append", default=[], metavar="FILE=HEX", help="published SHA-1 of a segment, repeatable")
    parser.add_argument("--hashes-verified", action="store_true", help="skip hashing after an earlier verified run of this script")
    parser.add_argument("--run", type=Path, help="finished `rapidtriage run` output of the same image and sector")
    parser.add_argument("--all-content", action="store_true",
                        help="with --run: recover every allocated file with tsk_recover and compare the bytes")
    parser.add_argument("--only", action="append", help="run only these comparison labels, repeatable")
    args = parser.parse_args(argv)
    work = args.work.resolve()
    if work.is_relative_to(REPO_ROOT):
        parser.error("--work must be outside the repository")
    os.environ["PATH"] = str(args.tools.resolve()) + os.pathsep + os.environ["PATH"]
    os.environ["TZ"] = "UTC"
    if not shutil.which("icat"):
        parser.error("icat not found in --tools")
    work.mkdir(parents=True, exist_ok=True)
    hash_file = work / "verified-segments.json"
    if args.hashes_verified:
        segments = json.loads(hash_file.read_text(encoding="utf-8"))
    else:
        if not args.sha1:
            parser.error("pass the published --sha1 of every segment")
        segments = verify_segments(args.sha1)
        hash_file.write_text(json.dumps(segments, indent=2) + "\n", encoding="utf-8")

    tree, reports = work / "tree", work / "reports"
    reports.mkdir(exist_ok=True)
    listings = list_volume(args.image, args.sector, work)
    exported = export_streams(args.image, args.sector, listings["allocated"], tree)
    mft, journal = export_ntfs_streams(args.image, args.sector, listings["fls"], work)
    recovered = work / "recovered" if args.all_content and args.run else None
    if recovered and not recovered.exists():
        partial = work / "recovered.partial"
        shutil.rmtree(partial, ignore_errors=True)
        subprocess.run(["tsk_recover", "-a", "-o", str(args.sector), str(args.image), str(partial)], check=True)
        partial.replace(recovered)
    aggregate = {
        "schema_version": "public-image-eval-v1",
        "engineering_check_only": True,
        "commercial_claim_allowed": False,
        "image": args.image.name,
        "sector": args.sector,
        "segments": segments,
        "versions": tool_versions(),
        "exported_files": dict(sorted(exported.items())),
        "steps": {},
        "comparisons": {},
    }
    for label, script, arguments, report in comparisons(
            tree, listings, mft, journal, reports, args.run, recovered):
        if args.only is None or label in args.only:
            step = run_comparison(script, arguments, report)
            (reports / f"{label}.step.json").write_text(json.dumps(step) + "\n", encoding="utf-8")
        elif report.exists() and (reports / f"{label}.step.json").exists():
            step = json.loads((reports / f"{label}.step.json").read_text(encoding="utf-8"))
        else:
            continue
        aggregate["steps"][label] = step
        try:
            merge(aggregate["comparisons"], summarize(label, json.loads(report.read_text(encoding="utf-8"))))
            step["summarized"] = True
        except (OSError, ValueError, KeyError) as error:
            step["summary_error"] = f"{type(error).__name__}: {error}"[:200]
        print(label, step, flush=True)
    (work / "aggregate.json").write_text(json.dumps(aggregate, indent=2) + "\n", encoding="utf-8")
    (work / "aggregate.md").write_text(markdown(aggregate), encoding="utf-8")
    print(markdown(aggregate))
    return int(any(not step.get("summarized") for step in aggregate["steps"].values()))


if __name__ == "__main__":
    raise SystemExit(main())
