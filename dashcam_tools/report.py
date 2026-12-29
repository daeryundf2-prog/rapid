#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations
import argparse
import csv
import datetime as dt
import hashlib
import json
import os
import platform
import subprocess
from pathlib import Path
from typing import Dict, Iterable, List

RENAME_HELPER_IMPORT_ERROR = ""

try:
    # Reuse renamer internals for consistency
    from ._rename_impl import (
        VENDOR_PROFILES,
        best_guess_time,
        ocr_only_time,
        get_file_times,
        get_duration_ffprobe,
    )
except Exception as exc:
    RENAME_HELPER_IMPORT_ERROR = f"{type(exc).__name__}: {exc}"
    VENDOR_PROFILES = {}
    def best_guess_time(path, profile, use_metadata_first=True, prefer_start_from_filetime=False, allow_ocr=True):
        return (None, "none")
    def ocr_only_time(path, profile):
        return (None, "none")
    def get_file_times(path):
        try:
            st = os.stat(path)
            birth = getattr(st, "st_birthtime", None)
            return (dt.datetime.fromtimestamp(birth) if birth else None, dt.datetime.fromtimestamp(st.st_mtime))
        except Exception:
            return (None, None)
    def get_duration_ffprobe(path):
        return 0.0

VIDEO_EXTS = {".mp4", ".mov", ".avi", ".mkv", ".mts", ".m2ts", ".ts"}
FILE_TIME_METHODS = {"birthtime", "mtime", "birth_minus_duration", "mtime_minus_duration"}


def with_local_zone(value: dt.datetime | None) -> dt.datetime | None:
    """A naive file time (``fromtimestamp``, this computer's clock) with its UTC offset written out."""
    return value.astimezone() if value is not None and value.tzinfo is None else value


def timeline_order(row: Dict[str, object]) -> dt.datetime:
    """The instant of a row; a camera clock without a zone is read as this computer's local time."""
    value = dt.datetime.fromisoformat(str(row["time"]))
    return value if value.tzinfo else value.astimezone()


def iter_videos(root: Path) -> Iterable[Path]:
    if root.is_file():
        if root.suffix.lower() in VIDEO_EXTS:
            yield root
        return
    for dirpath, _, files in os.walk(root):
        for name in files:
            p = Path(dirpath) / name
            if p.suffix.lower() in VIDEO_EXTS:
                yield p


def compute_hash(path: Path, algo: str = "sha256", chunk_size: int = 8 * 1024 * 1024) -> str:
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk_size)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def tool_version(cmd: List[str]) -> str:
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.STDOUT, text=True, timeout=5)
        first = out.splitlines()[0].strip()
        return first
    except Exception:
        return ""


def video_events(
    p: Path, profile, args: argparse.Namespace, errors: List[Dict[str, str]],
) -> List[Dict[str, object]]:
    """Timeline rows of one video; unreadable steps are appended to ``errors``."""
    size = None
    try:
        size = p.stat().st_size
    except OSError as exc:
        errors.append({"path": str(p), "stage": "stat", "error": f"{type(exc).__name__}: {exc}"})

    # Filesystem times
    # WHY: ffprobe gives aware UTC times while file times are naive local; written side by side they misorder and lose the zone.
    btime, mtime = (with_local_zone(value) for value in get_file_times(p))
    # Metadata/overlay decisions
    decided, method = best_guess_time(
        p, profile, use_metadata_first=True, prefer_start_from_filetime=args.prefer_start, allow_ocr=not args.no_ocr,
    ) if profile else (None, "none")
    if method in FILE_TIME_METHODS:
        decided = with_local_zone(decided)
    overlay = None
    if not args.no_ocr and profile:
        # WHY: best_guess_time(use_metadata_first=False) still answers with a filename timestamp before OCR, hiding the overlay row.
        overlay, _method = ocr_only_time(p, profile)
    # Hash
    hval = None
    if args.hash:
        try:
            hval = compute_hash(p, args.hash)
        except OSError as exc:
            errors.append({"path": str(p), "stage": "hash", "error": f"{type(exc).__name__}: {exc}"})

    events = [
        (btime, "file_birth", "filesystem"),
        (mtime, "file_mtime", "filesystem"),
        (decided if method == "metadata" else None, "container_creation", "metadata"),
        (overlay, "overlay_start", "ocr"),
        (decided if method not in ("metadata", "none") else None, f"decided_{method}", method),
    ]
    return [
        {
            "time": ts.isoformat(),
            "event": etype,
            "source": source,
            "path": str(p),
            "size": size,
            "hash_algo": args.hash or "",
            "hash": hval or "",
        }
        for ts, etype, source in events
        if ts is not None
    ]


def write_bodyfile(bf_path: Path, rows: List[Dict[str, object]], errors: List[Dict[str, str]]) -> None:
    """Sleuth Kit bodyfile (MACB) of the file-time rows; unknown fields are left as 0/-."""
    with open(bf_path, "w", newline="") as bf:
        for r in rows:
            if r["event"] not in ("file_mtime", "file_birth"):
                continue
            # bodyfile fields: md5|name|inode|mode_as_string|UID|GID|size|atime|mtime|ctime|crtime
            # We only set: md5, name, size, and the matching time; rest 0
            md5 = r["hash"] if r["hash_algo"] == "md5" else "-"
            try:
                ts = int(dt.datetime.fromisoformat(r["time"]).timestamp())
            except (TypeError, ValueError) as exc:
                errors.append({"path": str(r.get("path") or ""), "stage": "bodyfile-time", "error": f"{type(exc).__name__}: {exc}"})
                ts = 0
            mtime, crtime = (ts, 0) if r["event"] == "file_mtime" else (0, ts)
            bf.write(f"{md5}|{r['path']}|0|---------|0|0|{r.get('size') or 0}|0|{mtime}|0|{crtime}\n")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Generate forensic timeline/report for dashcam videos")
    ap.add_argument("--dir", required=True, help="Target directory or file")
    ap.add_argument("--profile", default="generic", choices=sorted(VENDOR_PROFILES.keys()) if VENDOR_PROFILES else ["generic"], help="ROI profile for OCR if enabled")
    ap.add_argument("--no-ocr", action="store_true", help="Skip OCR-derived overlay start time")
    ap.add_argument("--prefer-start", action="store_true", help="Use duration to estimate clip start time for file times")
    ap.add_argument("--hash", choices=["sha256","sha1","md5"], default=None, help="Compute hash for each file")
    ap.add_argument("--csv", default="timeline.csv", help="Timeline CSV output path")
    ap.add_argument("--json", default="timeline.json", help="JSON summary output path")
    ap.add_argument("--bodyfile", default="", help="Optional Sleuth Kit bodyfile output path")
    ap.add_argument("--limit", type=int, default=0, help="Limit number of files (0=all)")
    args = ap.parse_args(argv)

    root = Path(args.dir).expanduser().resolve()
    out_csv = Path(args.csv).expanduser()
    out_json = Path(args.json).expanduser()
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    bf_path = Path(args.bodyfile).expanduser() if args.bodyfile else None
    if bf_path:
        bf_path.parent.mkdir(parents=True, exist_ok=True)

    profile = VENDOR_PROFILES.get(args.profile) if VENDOR_PROFILES else None

    rows: List[Dict[str, object]] = []
    errors: List[Dict[str, str]] = []
    total = 0

    for p in iter_videos(root):
        if args.limit and total >= args.limit:
            break
        total += 1
        rows.extend(video_events(p, profile, args, errors))

    rows.sort(key=timeline_order)

    # Write CSV
    with open(out_csv, "w", newline="") as fp:
        wr = csv.DictWriter(fp, fieldnames=["time","event","source","path","size","hash_algo","hash"])
        wr.writeheader()
        wr.writerows(rows)

    if bf_path:
        write_bodyfile(bf_path, rows, errors)

    # JSON summary
    env = {
        "tool": "dashcam-tools/report",
        "python": platform.python_version(),
        "platform": platform.platform(),
        "ffprobe": tool_version(["ffprobe","-version"]),
        "tesseract": tool_version(["tesseract","--version"]),
    }
    summary = {
        "total_events": len(rows),
        "total_files": total,
        "error_count": len(errors),
        "hash_algo": args.hash or "",
        "generated_at": dt.datetime.now().isoformat(),
        "env": env,
        "helper_import_error": RENAME_HELPER_IMPORT_ERROR,
        "degraded": bool(RENAME_HELPER_IMPORT_ERROR or errors),
    }
    with open(out_json, "w") as jf:
        json.dump({"summary": summary, "timeline": rows, "errors": errors}, jf, ensure_ascii=False, indent=2)

    print(f"Timeline CSV: {out_csv}")
    if bf_path:
        print(f"Bodyfile: {bf_path}")
    print(f"JSON: {out_json}")
    return 1 if RENAME_HELPER_IMPORT_ERROR else 0

if __name__ == "__main__":
    raise SystemExit(main())
