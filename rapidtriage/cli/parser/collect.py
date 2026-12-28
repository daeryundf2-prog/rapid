"""Arguments of the collection, VSC and recovery commands."""

from __future__ import annotations

import argparse
import textwrap

from ...core.carving import (
    DEFAULT_MAX_CANDIDATES,
    DEFAULT_MAX_CARVE_BYTES,
    DEFAULT_MAX_SCAN_BYTES,
)
from ...core.cloud_api import (
    DEFAULT_CLOUD_API_MAX_RESPONSE_BYTES,
    DEFAULT_CLOUD_API_TIMEOUT_SECONDS,
    DEFAULT_CLOUD_BEARER_TOKEN_ENV,
)
from ...core.collect_plan import (
    DEFAULT_COLLECT_EXPORT_MAX_FILE_COUNT,
    DEFAULT_COLLECT_EXPORT_MAX_TOTAL_BYTES,
    supported_collect_profiles,
)
from ...core.input_root import SUPPORTED_INPUT_ROOT_KINDS


def register_cloud_collect_command(sub: argparse._SubParsersAction) -> None:
    """cloud-collect."""
    cloud_collect = sub.add_parser(
        "cloud-collect",
        help="Collect authorized cloud API JSON responses from a request manifest",
        description="Collect authorized cloud API JSON responses from a request manifest",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage cloud-collect ./cloud-api-manifest.json --output-dir ./cloud-api-raw
              RAPIDTRIAGE_CLOUD_BEARER_TOKEN=... rapidtriage cloud-collect ./manifest.json --output-dir ./cloud-api-raw
              rapidtriage artifacts ./cloud-api-raw/responses --kind cloud-export --output cloud-artifacts.json
            """
        ),
    )
    cloud_collect.add_argument("manifest", help="JSON manifest describing authorized API requests")
    cloud_collect.add_argument("--output-dir", required=True, help="Directory for raw responses and collection manifest")
    cloud_collect.add_argument(
        "--bearer-token-env",
        default=DEFAULT_CLOUD_BEARER_TOKEN_ENV,
        help=f"Environment variable containing a Bearer token (default: {DEFAULT_CLOUD_BEARER_TOKEN_ENV})",
    )
    cloud_collect.add_argument(
        "--timeout-seconds",
        type=int,
        default=DEFAULT_CLOUD_API_TIMEOUT_SECONDS,
        help=f"Per-request timeout in seconds (default: {DEFAULT_CLOUD_API_TIMEOUT_SECONDS})",
    )
    cloud_collect.add_argument(
        "--max-response-bytes",
        type=int,
        default=DEFAULT_CLOUD_API_MAX_RESPONSE_BYTES,
        help="Maximum bytes to keep per response before marking it truncated",
    )
    cloud_collect.add_argument("--allow-insecure-http", action="store_true", help="Allow non-local HTTP URLs")
    cloud_collect.add_argument("--dry-run", action="store_true", help="Validate and summarize requests without sending them")


def register_collect_profile_commands(sub: argparse._SubParsersAction) -> None:
    """collect-plan and collect-export."""
    collect_plan = sub.add_parser(
        "collect-plan",
        help="Preview KAPE-style evidence collection targets before scanning or copying",
        description="Preview KAPE-style evidence collection targets before scanning or copying",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage collect-plan /cases/image-mount --profile intrusion
              rapidtriage collect-plan /cases/image-mount --profile windows-core --output collect-plan.json --json
              rapidtriage collect-plan /cases/mac-export --profile macos-core
            """
        ),
    )
    collect_plan.add_argument("root", help="Mounted/exported evidence folder to inspect")
    collect_plan.add_argument("--input-kind", choices=SUPPORTED_INPUT_ROOT_KINDS, help="Override input root kind")
    collect_plan.add_argument("--profile", choices=sorted(supported_collect_profiles()), default="full", help="Target profile to preview")
    collect_plan.add_argument("--output", default="rapidtriage-collect-plan.json", help="JSON output path")
    collect_plan.add_argument("--json", action="store_true", help="Print the full JSON plan after saving it")

    collect_export = sub.add_parser(
        "collect-export",
        help="Export files selected by collect-plan profiles with hashes and copy logs",
        description="Export files selected by collect-plan profiles with hashes and copy logs",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage collect-export /cases/image-mount ./export --profile intrusion
              rapidtriage collect-export /cases/image-mount ./export --profile windows-core --copy
              rapidtriage collect-export /cases/image-mount ./export --profile full --copy --max-file-count 0 --max-total-bytes 0
            """
        ),
    )
    collect_export.add_argument("root", help="Mounted/exported evidence folder to inspect")
    collect_export.add_argument("output_dir", help="Directory that receives the export manifest and optional copied evidence")
    collect_export.add_argument("--input-kind", choices=SUPPORTED_INPUT_ROOT_KINDS, help="Override input root kind")
    collect_export.add_argument("--profile", choices=sorted(supported_collect_profiles()), default="intrusion", help="Target profile to export")
    collect_export.add_argument("--copy", action="store_true", help="Actually copy selected files; omitted means dry-run manifest only")
    collect_export.add_argument("--overwrite", action="store_true", help="Allow overwriting existing files in OUTPUT_DIR/evidence")
    collect_export.add_argument(
        "--max-file-count",
        type=int,
        default=DEFAULT_COLLECT_EXPORT_MAX_FILE_COUNT,
        help="Maximum selected files to copy or include (0 means unlimited)",
    )
    collect_export.add_argument(
        "--max-total-bytes",
        type=int,
        default=DEFAULT_COLLECT_EXPORT_MAX_TOTAL_BYTES,
        help="Maximum copied source bytes (0 means unlimited)",
    )
    collect_export.add_argument(
        "--manifest",
        help="Manifest JSON output path (default: OUTPUT_DIR/rapidtriage-collect-export.json)",
    )
    collect_export.add_argument("--json", action="store_true", help="Print the full JSON export manifest after saving it")


def register_vsc_commands(sub: argparse._SubParsersAction) -> None:
    """vsc-compare, vsc-discover and vsc-extract."""
    vsc_compare = sub.add_parser(
        "vsc-compare",
        help="Compare current files against one or more Volume Shadow Copy snapshot folders",
        description="Compare current files against one or more Volume Shadow Copy snapshot folders",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage vsc-compare ./current ./snapshot-1 --output vsc-delta.json
              rapidtriage vsc-compare ./current ./snapshot-1 ./snapshot-2 --hash --max-records 5000
            """
        ),
    )
    vsc_compare.add_argument("current_root", help="Current mounted/exported file tree")
    vsc_compare.add_argument("snapshot_roots", nargs="+", help="One or more VSC snapshot file trees to compare")
    vsc_compare.add_argument("--output", default="rapidtriage-vsc-compare.json", help="JSON output path")
    vsc_compare.add_argument("--hash", action="store_true", help="Hash common files before deciding modified status")
    vsc_compare.add_argument("--case-sensitive", action="store_true", help="Compare paths case-sensitively")
    vsc_compare.add_argument("--max-records", type=int, default=10000, help="Maximum change records per snapshot (0 means unlimited)")
    vsc_compare.add_argument("--json", action="store_true", help="Print the full JSON comparison after saving it")

    vsc_discover = sub.add_parser(
        "vsc-discover",
        help="Discover likely mounted/exported Volume Shadow Copy snapshot folders",
        description="Discover likely VSC snapshot folders near a mounted/exported current volume root",
    )
    vsc_discover.add_argument("current_root", help="Current mounted/exported file tree")
    vsc_discover.add_argument("--output", default="rapidtriage-vsc-discovery.json", help="JSON output path")
    vsc_discover.add_argument("--max-depth", type=int, default=3, help="Maximum directory depth to inspect around the current root")
    vsc_discover.add_argument("--json", action="store_true", help="Print the full JSON discovery report after saving it")

    vsc_extract = sub.add_parser(
        "vsc-extract",
        help="Copy deleted/modified Volume Shadow Copy candidates into an evidence package",
        description="Compare current files against VSC snapshot folders and copy selected snapshot/current files with hashes",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage vsc-extract ./current ./vss/snapshot-1 --output-dir ./vsc-evidence
              rapidtriage vsc-extract ./current ./vss/snapshot-1 --status deleted --status modified --max-file-count 500
            """
        ),
    )
    vsc_extract.add_argument("current_root", help="Current mounted/exported file tree")
    vsc_extract.add_argument("snapshot_roots", nargs="+", help="One or more VSC snapshot file trees to compare/extract")
    vsc_extract.add_argument("--output-dir", required=True, help="Directory that receives rapidtriage-vsc-extract.json and copied evidence")
    vsc_extract.add_argument("--manifest", help="Manifest JSON output path (default: OUTPUT_DIR/rapidtriage-vsc-extract.json)")
    vsc_extract.add_argument("--status", action="append", choices=["deleted", "modified", "added"], help="Change status to copy; repeatable. Defaults to deleted+modified")
    vsc_extract.add_argument("--no-hash", action="store_true", help="Skip comparison-time hashing; copied files are still hashed after copy")
    vsc_extract.add_argument("--case-sensitive", action="store_true", help="Compare paths case-sensitively")
    vsc_extract.add_argument("--overwrite", action="store_true", help="Allow overwriting existing files in OUTPUT_DIR/evidence")
    vsc_extract.add_argument("--max-records", type=int, default=10000, help="Maximum change records per snapshot (0 means unlimited)")
    vsc_extract.add_argument("--max-file-count", type=int, default=1000, help="Maximum files to copy (0 means unlimited)")
    vsc_extract.add_argument("--max-total-bytes", type=int, default=2 * 1024 * 1024 * 1024, help="Maximum copied source bytes (0 means unlimited)")
    vsc_extract.add_argument("--json", action="store_true", help="Print the full JSON extraction manifest after saving it")


def register_recovery_commands(sub: argparse._SubParsersAction) -> None:
    """carve and ntfs-meta."""
    carve = sub.add_parser(
        "carve",
        help="Run bounded signature carving for deleted/recovered file candidates",
        description="Run bounded signature carving for deleted/recovered file candidates",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage carve /cases/image-mount --output-dir ./carve-review
              rapidtriage carve disk.raw --output-dir ./carve-review --extract --max-candidates 50
            """
        ),
    )
    carve.add_argument("root", help="Mounted/exported folder or file to scan for carved candidates")
    carve.add_argument("--input-kind", choices=SUPPORTED_INPUT_ROOT_KINDS, help="Override input root kind")
    carve.add_argument("--output-dir", required=True, help="Directory that receives rapidtriage-carve.json and optional carved files")
    carve.add_argument("--extract", action="store_true", help="Write carved candidate bytes under OUTPUT_DIR/carved")
    carve.add_argument("--max-scan-bytes", type=int, default=DEFAULT_MAX_SCAN_BYTES, help="Maximum bytes to inspect per source file")
    carve.add_argument("--max-carve-bytes", type=int, default=DEFAULT_MAX_CARVE_BYTES, help="Maximum bytes to copy for one carved candidate")
    carve.add_argument("--max-candidates", type=int, default=DEFAULT_MAX_CANDIDATES, help="Maximum carving candidates to report")
    carve.add_argument("--ext", action="append", help="Only scan source files with this extension (repeatable)")
    carve.add_argument(
        "--kind",
        action="append",
        help="Only carve these signature kinds (repeatable; default all: jpeg, png, pdf, zip, sqlite, gif, 7z, rar)",
    )
    carve.add_argument("--resume", action="store_true", help="Resume from rapidtriage-carve.checkpoint.json in OUTPUT_DIR when the input root, sources, and carving options match")
    carve.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    ntfs_meta = sub.add_parser(
        "ntfs-meta",
        help="Extract NTFS $MFT, $UsnJrnl:$J and $LogFile from a raw/E01 image, or read an extracted $LogFile",
        description=(
            "Extract NTFS metadata files ($MFT, $UsnJrnl:$J, $LogFile) from a disk image using "
            "mmls/fls/icat or, without them, the built-in reader, then optionally run the native parsers and "
            "report record counts and candidate-kind classifications. An already extracted $LogFile is read in place."
        ),
    )
    ntfs_meta.add_argument("image", help="Raw/dd or E01 image, or an extracted $LogFile")
    ntfs_meta.add_argument("--output-dir", required=True, help="Directory that receives MFT.bin, UsnJrnl_J.bin, and the manifest")
    ntfs_meta.add_argument("--partition-offset", type=int, help="Filesystem partition start sector (default: largest filesystem partition from mmls)")
    ntfs_meta.add_argument("--full-journal", action="store_true", help="Write the full $J stream including sparse holes (default omits holes; offsets are then relative to the compacted output)")
    ntfs_meta.add_argument("--parse", action="store_true", help="Run the native MFT/USN/$LogFile parsers; $LogFile records go to LogFile-transactions.jsonl")
    ntfs_meta.add_argument("--json", action="store_true", help="Print machine-readable JSON")
