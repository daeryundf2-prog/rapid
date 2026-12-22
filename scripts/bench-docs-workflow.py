"""Compare the same synthetic document tree across revisions.

Generate once, then run measure in a fresh process for each sample. Copy
this script into scripts/ on the baseline revision if needed. Use the same
scratch directory so paths, file times and the index digest are comparable.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import sys
from pathlib import Path
from time import perf_counter, process_time
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from rapidtriage.core import docs, submission
from rapidtriage.core.benchmark import build_synthetic_benchmark_case
from rapidtriage.core.case_report import build_case_report_markdown


class BenchmarkTime(dt.datetime):
    """Hold only the output timestamp fixed, including it in all digests."""

    @classmethod
    def now(cls, tz=None):
        return cls(2026, 1, 1, tzinfo=tz)


def digest(payload: object) -> str:
    return hashlib.sha256(
        json.dumps(payload, ensure_ascii=False).encode("utf-8")
    ).hexdigest()


def measure(source: Path, index: Path, count: int) -> dict:
    times = {}
    build = docs.build_docs_index

    def mark(stage: str) -> None:
        nonlocal wall, cpu
        now, used = perf_counter(), process_time()
        times[stage] = {"wall": now - wall, "cpu": used - cpu}
        wall, cpu = now, used

    def timed_build(*args, **kwargs):
        mark("collect")
        return build(*args, **kwargs)

    with patch.object(docs.document_search, "build_docs_index", timed_build):
        wall, cpu = perf_counter(), process_time()
        collected = docs.run_docs_search(
            source, ["계약"], manifest={}, index_output=index
        )
        mark("index")

    hits = docs.query_docs_index(index, ["계약", "benchmark", "row", "token"])
    mark("search")
    bookmarks = [
        {
            "bookmark_id": hit["source_locator"],
            "snapshot": hit,
            "review": {"include_in_report": True},
        }
        for hit in hits["results"]
    ]
    case = {
        "case_id": "synthetic",
        "bookmarks": bookmarks,
        "summary": {
            "bookmark_count": len(bookmarks),
            "report_item_count": len(bookmarks),
        },
    }
    manifest = submission.build_submission_manifest(case, allowed_roots=[source])
    report = build_case_report_markdown(
        run_summary={"root": str(source)},
        case_payload=case,
        submission_manifest=manifest,
    )
    mark("report")

    if (
        collected["index"]["document_count"] != count
        or collected["summary"]["match_count"] != (count + 9) // 10
        or hits["summary"]["matched_document_count"] != count
        or manifest["summary"]["hashed_item_count"] != min(count, 500)
    ):
        raise RuntimeError("incomplete synthetic workflow")
    return {
        "files": count,
        "bookmarks": len(bookmarks),
        "seconds": times,
        "sha256": {
            "collection": digest(collected),
            "index": hits["index_file"]["sha256"],
            "search": digest(hits),
            "manifest": digest(manifest),
            "report": hashlib.sha256(report.encode("utf-8")).hexdigest(),
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("generate", "measure"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("--files", type=int, default=100_000)
    args = parser.parse_args()
    work = args.directory.resolve()
    source = work / "source"
    marker = work / "synthetic-docs-count"
    if args.stage == "generate":
        work.mkdir(parents=True, exist_ok=True)
        if any(work.iterdir()) or args.files < 1:
            parser.error("use an empty directory and a positive file count")
        build_synthetic_benchmark_case(source, file_count=args.files, keyword="계약서")
        marker.write_text(str(args.files), encoding="utf-8")
        return
    if not marker.is_file():
        parser.error("use the scratch directory from generate")
    clock = SimpleNamespace(datetime=BenchmarkTime, timezone=dt.timezone)
    index = work / "benchmark-index.json"
    index.touch(exist_ok=False)
    try:
        with patch.object(docs.document_search, "dt", clock), patch.object(docs.inverted_index, "dt", clock), patch.object(submission, "dt", clock):
            print(
                json.dumps(
                    measure(source, index, int(marker.read_text(encoding="utf-8")))
                )
            )
    finally:
        index.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
