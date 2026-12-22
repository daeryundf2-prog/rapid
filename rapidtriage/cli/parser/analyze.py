"""Arguments of the timeline, search and source-review commands."""

from __future__ import annotations

import argparse
import textwrap

from ...core.input_root import SUPPORTED_INPUT_ROOT_KINDS
from ..helpers import add_rules_argument


def register_search_commands(sub: argparse._SubParsersAction) -> None:
    """timeline, search and search-index."""
    timeline = sub.add_parser(
        "timeline",
        help="Merge files/docs/artifacts JSON outputs into a time-ordered timeline and Markdown report",
        description="Merge files/docs/artifacts JSON outputs into a time-ordered timeline and Markdown report",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage timeline .
              rapidtriage timeline /cases/image-mount --output rapidtriage-timeline.json --report rapidtriage-timeline-report.md
              rapidtriage timeline . --files rapidtriage-files.json --docs rapidtriage-docs.json --artifacts ./browser.json --artifacts ./recent.json
            """
        ),
    )
    timeline.add_argument("root", nargs="?", default=".", help="Directory to scan (default: current directory)")
    timeline.add_argument("--input-kind", choices=SUPPORTED_INPUT_ROOT_KINDS, help="Override input root kind")
    timeline.add_argument("--files", action="append", help="Path to a rapidtriage files JSON output (repeatable)")
    timeline.add_argument("--docs", action="append", help="Path to a rapidtriage docs JSON output (repeatable)")
    timeline.add_argument("--artifacts", action="append", help="Path to a rapidtriage artifacts JSON output (repeatable)")
    timeline.add_argument("--output", default="rapidtriage-timeline.json", help="Timeline JSON output path")
    timeline.add_argument("--report", help="Markdown report output path (default: OUTPUT stem + -report.md)")
    add_rules_argument(timeline)

    search = sub.add_parser(
        "search",
        help="Search a completed run across documents, files, artifacts, timeline, and OCR text",
        description="Search a completed run across documents, files, artifacts, timeline, and OCR text",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage search ./rapidtriage-run-fraud -k invoice -k password
              rapidtriage search ./rapidtriage-run-fraud/rapidtriage-run-summary.json -k malicious --no-ocr
            """
        ),
    )
    search.add_argument("run_output", help="Run output directory or rapidtriage-run-summary.json")
    search.add_argument("-k", "--keyword", action="append", required=True, help="Keyword to search for")
    search.add_argument("--output", default="rapidtriage-search.json", help="JSON output path")
    search.add_argument("--limit", type=int, default=500, help="Maximum number of combined matches")
    search.add_argument("--no-ocr", action="store_true", help="Skip OCR over image candidates")
    search.add_argument("--no-analysis", action="store_true", help="Skip clustering/entity/graph/workbook analysis pivots")
    search.add_argument("--search-mode", choices=["exact", "fuzzy", "regex"], default="exact", help="Keyword matching mode")
    search.add_argument("--fuzzy-distance", type=int, default=1, help="Maximum edit distance for --search-mode fuzzy (0-2)")
    search.add_argument("--proximity-window", type=int, default=0, help="Annotate hits where multiple keywords occur within N word tokens")
    search.add_argument("--hide-known-good", action="store_true", help="Hide search hits inherited from known-good/NSRL file matches")
    search.add_argument("--keyword-pack", action="append", help="Add a built-in keyword pack such as credentials, execution, network, browser-ai, windows-ir")
    search.add_argument("--keyword-pack-file", action="append", help="JSON keyword pack file containing a keywords list")

    search_index = sub.add_parser(
        "search-index",
        help="Build or update the run search index (rapidtriage-search.db) used by the console search page",
        description="Build (full) or update (incremental, analysis rows only) <run output>/rapidtriage-search.db",
    )
    search_index.add_argument("run_output", help="Run output directory or rapidtriage-run-summary.json")
    search_index.add_argument("--mode", choices=["full", "incremental"], default="full", help="full rebuild or per-analysis update")
    search_index.add_argument("--analysis-id", action="append", help="Analysis id to (re)index in incremental mode (repeatable; default: all)")
    search_index.add_argument("--output", help="Index path (default: <run output>/rapidtriage-search.db)")
    search_index.add_argument("--run-id", help="Run id recorded in the index meta (default: output directory name)")
    search_index.add_argument("--json", action="store_true", help="Print the build summary as JSON")


def register_source_commands(sub: argparse._SubParsersAction) -> None:
    """source-read and source-search."""
    source_read = sub.add_parser(
        "source-read",
        help="Read a source file from a completed run with bounded preview, hashes, and forensic caveats",
        description="Read a source file from a completed run with bounded preview, hashes, and forensic caveats",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage source-read ./rapidtriage-run-hacking --path Users/alice/Documents/note.txt
              rapidtriage source-read ./rapidtriage-run-hacking --path /cases/mounted/Users/alice/AppData/Local/History --hash --json
            """
        ),
    )
    source_read.add_argument("run_output", help="Run output directory or rapidtriage-run-summary.json")
    source_read.add_argument("--path", required=True, help="Source file path, absolute or relative to the run analysis root")
    source_read.add_argument("--output", default="rapidtriage-source-read.json", help="JSON output path")
    source_read.add_argument("--max-chars", type=int, default=20_000, help="Maximum text characters to include in preview")
    source_read.add_argument("--hex-bytes", type=int, default=1024, help="Maximum binary bytes to include in hex preview")
    source_read.add_argument("--sqlite-table", help="Read a bounded page from a SQLite table instead of a generic file preview")
    source_read.add_argument("--sqlite-offset", type=int, default=0, help="SQLite table row offset for --sqlite-table")
    source_read.add_argument("--sqlite-limit", type=int, default=50, help="SQLite table row limit for --sqlite-table")
    source_read.add_argument("--sqlite-where-column", help="SQLite table column to filter with a contains match")
    source_read.add_argument("--sqlite-where-contains", help="SQLite table contains filter value for --sqlite-where-column")
    source_read.add_argument("--hash", action="store_true", help="Compute MD5/SHA1/SHA256 for the source file")
    source_read.add_argument("--json", action="store_true", help="Print machine-readable JSON instead of a compact preview")

    source_search = sub.add_parser(
        "source-search",
        help="Search inside one source file or ZIP entry from a completed run",
        description="Search inside one source file or ZIP entry from a completed run with bounded preview limits",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage source-search ./rapidtriage-run-hacking --path Users/alice/Documents/note.txt -k password
              rapidtriage source-search ./rapidtriage-run-hacking --path Users/alice/Documents/ChatGPT-export.zip::conversations.json -k evtx --json
              rapidtriage source-search ./rapidtriage-run-hacking --path Users/alice/Logs/big.log -k error --byte-offset 2000000 --max-search-bytes 2000000
              rapidtriage source-search ./rapidtriage-run-hacking --path Users/alice/Databases/chat.sqlite -k invoice --sqlite-row-scan-limit 100000
            """
        ),
    )
    source_search.add_argument("run_output", help="Run output directory or rapidtriage-run-summary.json")
    source_search.add_argument("--path", required=True, help="Source file path, absolute, run-root relative, or archive.zip::entry")
    source_search.add_argument("-k", "--keyword", action="append", required=True, help="Keyword to search for")
    source_search.add_argument("--output", default="rapidtriage-source-search.json", help="JSON output path")
    source_search.add_argument("--limit", type=int, default=100, help="Maximum current-source matches")
    source_search.add_argument("--context", type=int, default=120, help="Characters of snippet context around each hit")
    source_search.add_argument("--max-chars", type=int, default=2_000_000, help="Maximum text characters to read from the source preview")
    source_search.add_argument("--byte-offset", type=int, default=0, help="Start byte offset for large plain-text source streaming")
    source_search.add_argument("--max-search-bytes", type=int, default=2_000_000, help="Maximum bytes to scan in a plain-text source window")
    source_search.add_argument("--sqlite-row-scan-limit", type=int, default=5_000, help="Maximum SQLite rows to scan across text columns")
    source_search.add_argument("--json", action="store_true", help="Print machine-readable JSON instead of a compact summary")


def register_ocr_indicator_commands(sub: argparse._SubParsersAction) -> None:
    """ocr-queue and indicators."""
    ocr_queue = sub.add_parser(
        "ocr-queue",
        help="Build an OCR work queue for image candidates and sidecar imports",
        description="Scan image files, preserve OCR sidecar metadata, and produce retryable per-file OCR state",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage ocr-queue ./case-root --output rapidtriage-ocr-queue.json
              rapidtriage ocr-queue ./case-root --previous rapidtriage-ocr-queue.json --retry-failures --json
            """
        ),
    )
    ocr_queue.add_argument("root", help="Directory containing image evidence or extracted files")
    ocr_queue.add_argument("--output", default="rapidtriage-ocr-queue.json", help="OCR queue JSON output path")
    ocr_queue.add_argument("--previous", help="Previous OCR queue JSON for retry/status carry-forward")
    ocr_queue.add_argument("--retry-failures", action="store_true", help="Move previous failed items back to retry queue")
    ocr_queue.add_argument("--max-items", type=int, default=0, help="Cap scanned image candidates (0 means all)")
    ocr_queue.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    indicators = sub.add_parser(
        "indicators",
        help="Summarize URL, domain, IP, and hash indicators from a completed run",
        description="Summarize URL, domain, IP, and hash indicators from a completed run",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage indicators ./rapidtriage-run-fraud --output rapidtriage-indicators.json
              rapidtriage indicators ./rapidtriage-run-fraud/rapidtriage-run-summary.json --rules iocs.yaml
            """
        ),
    )
    indicators.add_argument("run_output", help="Run output directory or rapidtriage-run-summary.json")
    indicators.add_argument("--output", default="rapidtriage-indicators.json", help="JSON output path")
    indicators.add_argument(
        "--limit",
        type=int,
        default=0,
        help="Maximum number of indicators to keep (default 0 = uncapped; the cap is disclosed in summary.cap_policy)",
    )
    indicators.add_argument("--max-sources", type=int, default=10, help="Maximum source references per indicator")
    indicators.add_argument("--ti-feed", action="append", help="Local JSON/CSV/TXT threat-intel feed for offline IOC enrichment")
    indicators.add_argument("--json", action="store_true", help="Print JSON to stdout")
    add_rules_argument(indicators)
