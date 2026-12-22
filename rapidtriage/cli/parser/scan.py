"""Arguments of the document, file and artifact scan commands."""

from __future__ import annotations

import argparse
import textwrap

from ...core.artifacts import SUPPORTED_ARTIFACT_KINDS
from ...core.extract import DEFAULT_EXTRACT_MANIFEST_NAME, SUPPORTED_DOC_KINDS
from ...core.files import ALL_FILE_CATEGORIES
from ...core.input_root import SUPPORTED_INPUT_ROOT_KINDS
from ..helpers import (
    add_eventlog_output_arguments,
    add_media_hash_argument,
    add_rules_argument,
)


def register_document_commands(sub: argparse._SubParsersAction) -> None:
    """docs, docs-index-search and manifest."""
    docs = sub.add_parser(
        "docs",
        help="Search document bodies for keywords and save JSON output",
        description="Search document bodies for keywords and save JSON output",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage docs . -k incident -k registry --output rapidtriage-docs.json
              rapidtriage docs /cases/image-mount -k password --limit 250 --output docs-hits.json
              rapidtriage docs /cases/image-mount -k password --index-output docs-index.json
            """
        ),
    )
    docs.add_argument("root", help="Directory to scan")
    docs.add_argument("--input-kind", choices=SUPPORTED_INPUT_ROOT_KINDS, help="Override input root kind")
    docs.add_argument("-k", "--keyword", action="append", required=True, help="Keyword to search for")
    docs.add_argument("--output", default="rapidtriage-docs.json", help="JSON output path")
    docs.add_argument("--index-output", help="Optional processed-text inverted index JSON sidecar")
    docs.add_argument("--limit", type=int, default=0, help="Stop after scanning N candidates (0 means all)")
    add_media_hash_argument(docs)
    add_rules_argument(docs)

    docs_index_search = sub.add_parser(
        "docs-index-search",
        help="Query a processed-text docs-index sidecar without re-extracting document text",
        description="Query a processed-text docs-index sidecar without re-extracting document text",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage docs-index-search rapidtriage-docs-index.json -k password
              rapidtriage docs-index-search rapidtriage-docs-index.json incident credential --limit 100 --json
            """
        ),
    )
    docs_index_search.add_argument("index", help="Path to a docs-index JSON sidecar")
    docs_index_search.add_argument("terms", nargs="*", help="Optional positional query terms")
    docs_index_search.add_argument("-k", "--keyword", action="append", help="Keyword or term to search")
    docs_index_search.add_argument("--limit", type=int, default=500, help="Maximum result rows to return (capped at 5000)")
    docs_index_search.add_argument("--output", default="rapidtriage-docs-index-search.json", help="JSON output path")
    docs_index_search.add_argument("--json", action="store_true", help="Print JSON payload to stdout")

    manifest = sub.add_parser(
        "manifest",
        help="Write provider manifest JSON",
        description="Write provider manifest JSON",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage manifest . --output rapidtriage-manifest.json
              rapidtriage manifest /cases/image-mount --output case-manifest.json
            """
        ),
    )
    add_media_hash_argument(manifest)
    manifest.add_argument("root", help="Directory to describe")
    manifest.add_argument("--input-kind", choices=SUPPORTED_INPUT_ROOT_KINDS, help="Override input root kind")
    manifest.add_argument("--output", default="rapidtriage-manifest.json", help="JSON output path")


def register_artifact_commands(sub: argparse._SubParsersAction) -> None:
    """artifacts, email-external-parse and taxonomy-audit."""
    artifacts = sub.add_parser(
        "artifacts",
        help="Run a dedicated artifact collector and save JSON output",
        description="Run a dedicated artifact collector and save JSON output",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage artifacts . --kind browser --output rapidtriage-artifacts-browser.json
              rapidtriage artifacts /cases/image-mount --kind recent-files
            """
        ),
    )
    artifacts.add_argument("root", nargs="?", default=".", help="Directory to scan (default: current directory)")
    artifacts.add_argument("--input-kind", choices=SUPPORTED_INPUT_ROOT_KINDS, help="Override input root kind")
    artifacts.add_argument("--kind", required=True, choices=sorted(SUPPORTED_ARTIFACT_KINDS), help="Artifact collector kind")
    artifacts.add_argument("--output", help="JSON output path (default: ./rapidtriage-artifacts-KIND.json)")
    artifacts.add_argument(
        "--eventlog-message-catalog",
        help="JSON provider/event message catalog for --kind eventlog rendering",
    )
    add_eventlog_output_arguments(artifacts)
    add_media_hash_argument(artifacts)
    add_rules_argument(artifacts)

    email_external = sub.add_parser(
        "email-external-parse",
        help="Run optional external PST/OST/MSG parser wrappers and record evidence",
        description="Use pffexport/readpst/msg-extractor when available to export mailbox objects for trusted-diff validation",
    )
    email_external.add_argument("source", help="Path to PST, OST, or MSG file")
    email_external.add_argument("--output-dir", required=True, help="Directory for parser JSON, Markdown, and exported files")
    email_external.add_argument("--preferred-tool", help="Preferred parser command, e.g. pffexport, readpst, msg-extractor")
    email_external.add_argument("--timeout-seconds", type=int, default=300, help="External parser timeout")
    email_external.add_argument("--overwrite", action="store_true", help="Allow writing into a non-empty parser output directory")
    email_external.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    taxonomy_audit = sub.add_parser(
        "taxonomy-audit",
        help="Audit target forensic artifact coverage against collectors, artifact types, viewers, tests, and docs",
        description=(
            "Audit target forensic artifact coverage so Maestro-style missing artifact families are visible "
            "instead of being hidden behind broad collector counts"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage taxonomy-audit --json
              rapidtriage taxonomy-audit --output rapidtriage-taxonomy-audit.json --strict
            """
        ),
    )
    taxonomy_audit.add_argument("--repo-root", default=".", help="Repository root to audit (default: current directory)")
    taxonomy_audit.add_argument("--output", default="rapidtriage-taxonomy-audit.json", help="JSON output path")
    taxonomy_audit.add_argument("--json", action="store_true", help="Print machine-readable JSON")
    taxonomy_audit.add_argument("--strict", action="store_true", help="Return exit code 1 when any taxonomy target is incomplete")


def register_file_commands(sub: argparse._SubParsersAction) -> None:
    """files and known-good-index."""
    files = sub.add_parser(
        "files",
        help="Scan file metadata for likely forensic candidates and save JSON output",
        description="Scan file metadata for likely forensic candidates and save JSON output",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage files . --output rapidtriage-files.json
              rapidtriage files . --category executables --ext exe --modified-after 2025-01-01 --output recent-executables.json
              rapidtriage files . --name-contains note --path-contains desktop --output desktop-notes.json
            """
        ),
    )
    files.add_argument("root", help="Directory to scan")
    files.add_argument("--input-kind", choices=SUPPORTED_INPUT_ROOT_KINDS, help="Override input root kind")
    files.add_argument("--output", default="rapidtriage-files.json", help="JSON output path")
    files.add_argument("--limit", type=int, default=0, help="Stop after collecting N candidates (0 means all)")
    files.add_argument(
        "--category",
        action="append",
        choices=sorted(ALL_FILE_CATEGORIES),
        help="Restrict categories (repeatable; defaults to all built-in categories)",
    )
    files.add_argument("--name-contains", action="append", help="Only keep files whose basename contains this text")
    files.add_argument("--path-contains", action="append", help="Only keep files whose path contains this text")
    files.add_argument("--ext", action="append", help="Only keep files with this extension (repeatable)")
    files.add_argument("--modified-after", help="Only keep files modified at or after this ISO timestamp/date")
    files.add_argument("--modified-before", help="Only keep files modified at or before this ISO timestamp/date")
    files.add_argument(
        "--known-good-hash-feed",
        action="append",
        default=[],
        help="Analyst-supplied MD5/SHA1/SHA256 known-good feed (TXT/CSV/JSON; repeatable)",
    )
    files.add_argument(
        "--hide-known-good",
        action="store_true",
        help="Hide files that match the known-good hash feed while preserving a suppression manifest",
    )
    files.add_argument(
        "--known-good-max-hash-bytes",
        type=int,
        default=64 * 1024 * 1024,
        help="Maximum file size to hash for known-good checks (default: 67108864)",
    )
    add_rules_argument(files)

    known_good_index = sub.add_parser(
        "known-good-index",
        help="Build a reusable local known-good/NSRL hash index JSON",
        description="Build a reusable local known-good/NSRL hash index JSON from TXT/CSV/JSON/ZIP feeds or feed directories",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage known-good-index ./NSRLFile.txt --output known-good-index.json
              rapidtriage known-good-index ./NSRL-RDS.zip --output known-good-index.json
              rapidtriage known-good-index ./feeds-dir --output case-known-good-index.json --json
              rapidtriage files ./case --known-good-hash-feed ./known-good-index.json --hide-known-good
            """
        ),
    )
    known_good_index.add_argument("feed", nargs="+", help="Known-good feed file or directory (TXT/CSV/JSON/ZIP; repeatable)")
    known_good_index.add_argument("--output", default="known-good-index.json", help="Normalized index JSON output path")
    known_good_index.add_argument("--json", action="store_true", help="Print index JSON after saving it")


def register_compare_extract_commands(sub: argparse._SubParsersAction) -> None:
    """compare and extract."""
    compare = sub.add_parser(
        "compare",
        help="Compare two files for A/B review with hashes and optional text diff",
        description="Compare two files for analyst A/B review with hashes, field differences, and bounded text diffs",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage compare ./before.txt ./after.txt --output compare.json
              rapidtriage compare ./baseline.txt ./host-a.txt ./host-b.txt --label baseline --label host-a --label host-b
              rapidtriage compare ./export-a.evtx.json ./export-b.evtx.json --left-label baseline --right-label suspect --json
              rapidtriage compare ./large-a.log ./large-b.log --no-text-diff
            """
        ),
    )
    compare.add_argument("paths", nargs="+", help="Two or more files to compare; first file is the baseline for 3+ inputs")
    compare.add_argument("--left-label", default="left", help="Human label for the left file")
    compare.add_argument("--right-label", default="right", help="Human label for the right file")
    compare.add_argument("--label", action="append", help="Label for each positional file when comparing 3+ files")
    compare.add_argument("--output", default="rapidtriage-compare.json", help="JSON output path")
    compare.add_argument("--no-hash", action="store_true", help="Skip MD5/SHA1/SHA256 hashing")
    compare.add_argument("--no-text-diff", action="store_true", help="Skip bounded text diff preview")
    compare.add_argument("--max-text-bytes", type=int, default=256 * 1024, help="Maximum per-file bytes for text diff preview")
    compare.add_argument("--diff-context", type=int, default=3, help="Unified diff context lines")
    compare.add_argument("--selection-rationale", default="", help="Analyst rationale for why these evidence items are compared")
    compare.add_argument("--review-note", action="append", help="Bounded review note for a comparison row (repeatable)")
    compare.add_argument("--json", action="store_true", help="Print JSON to stdout")

    extract = sub.add_parser(
        "extract",
        help="Copy files referenced by files/docs JSON into an output directory and save a manifest JSON",
        description="Copy files referenced by files/docs JSON into an output directory and save a manifest JSON",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage extract rapidtriage-files.json ./extract-out --category documents --ext txt
              rapidtriage extract rapidtriage-docs.json ./docs-out --kind pdf --manifest ./docs-out/rapidtriage-extract-manifest.json
              rapidtriage extract rapidtriage-files.json ./extract-out --dry-run --max-extract-size-bytes 104857600
            """
        ),
    )
    extract.add_argument("input_json", help="Path to rapidtriage files/docs JSON")
    extract.add_argument("output_dir", help="Directory to copy matching files into")
    extract.add_argument(
        "--manifest",
        help=f"Manifest JSON output path (default: OUTPUT_DIR/{DEFAULT_EXTRACT_MANIFEST_NAME})",
    )
    extract.add_argument("--limit", type=int, default=0, help="Stop after extracting N matching files (0 means all)")
    extract.add_argument("--name-contains", action="append", help="Only extract files whose basename contains this text")
    extract.add_argument("--path-contains", action="append", help="Only extract files whose path contains this text")
    extract.add_argument("--ext", action="append", help="Only extract files with this extension (repeatable)")
    extract.add_argument(
        "--category",
        action="append",
        choices=sorted(ALL_FILE_CATEGORIES),
        help="Only for files JSON: restrict extracted candidates by category",
    )
    extract.add_argument(
        "--kind",
        action="append",
        choices=sorted(SUPPORTED_DOC_KINDS),
        help="Only for docs JSON: restrict extracted matches by document kind",
    )
    extract.add_argument("--dry-run", action="store_true", help="Select files and write manifest without copying evidence")
    extract.add_argument("--read-only", action="store_true", help="Do not copy source files; only record what would be extracted")
    extract.add_argument("--max-extract-size-bytes", type=int, default=0, help="Stop copying when total extracted bytes would exceed this value (0 means unlimited)")
    extract.add_argument("--max-file-count", type=int, default=0, help="Maximum number of files to copy (0 means unlimited)")
    extract.add_argument("--overwrite", action="store_true", help="Allow overwriting existing output files")
