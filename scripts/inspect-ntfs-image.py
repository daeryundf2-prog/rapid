#!/usr/bin/env python3
"""List an acquired NTFS volume image or hash selected file ranges."""

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from rapidtriage.core.e01_extract_engine import (
    E01_EXTRACT_BUILD_HINT,
    load_extract_extension,
)

READ_ERRORS = (OSError, ValueError, RuntimeError, OverflowError)


def error_fields(exc: Exception) -> dict:
    fields = {
        "status": "error",
        "error": str(exc),
        "image_byte_ranges": getattr(exc, "image_byte_ranges", None),
    }
    if category := getattr(exc, "error_category", None):
        fields["error_category"] = category
    return fields


def digest_range(read, name: str, offset: int, length: int) -> dict:
    row = {"file": name, "file_offset": offset, "requested_length": length}
    try:
        data, ranges = read(name, offset, length)
    except READ_ERRORS as exc:
        return {**row, **error_fields(exc)}
    return {
        **row,
        "status": "ok",
        "image_byte_ranges": ranges,
        "bytes_read": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "image", type=Path, help="Regular image file starting at the NTFS boot sector"
    )
    select = parser.add_mutually_exclusive_group()
    select.add_argument(
        "--query",
        nargs=3,
        action="append",
        metavar=("FILE", "OFFSET", "LENGTH"),
        help="Hash a range using one shared image index (repeat for additional queries)",
    )
    select.add_argument(
        "--file", help="Exact, slash-separated path from the image listing"
    )
    parser.add_argument(
        "--offset", type=int, help="First logical byte in the selected file (default 0)"
    )
    parser.add_argument(
        "--length",
        type=int,
        help="Maximum bytes to hash from the selected file (up to 8 MiB)",
    )
    args = parser.parse_args()
    if args.file is None:
        if args.offset is not None or args.length is not None:
            parser.error("--offset and --length require --file")
    elif (
        args.length is None or not 0 <= args.length <= 8 << 20 or (args.offset or 0) < 0
    ):
        parser.error(
            "--file requires --length between 0 and 8388608 and a nonnegative offset"
        )

    queries = []
    for name, start, size in args.query or ():
        try:
            offset, length = int(start), int(size)
        except ValueError:
            parser.error("--query OFFSET and LENGTH must be integers")
        if offset < 0 or not 0 <= length <= 8 << 20:
            parser.error(
                "--query requires a nonnegative OFFSET and LENGTH between 0 and 8388608"
            )
        queries.append((name, offset, length))

    engine, problem = load_extract_extension()
    if engine is None or not callable(getattr(engine, "open_ntfs_image", None)):
        parser.exit(
            1,
            f"Image reader unavailable ({problem or 'image API missing'}). Build with {E01_EXTRACT_BUILD_HINT}\n",
        )

    audit = {
        "image": str(args.image.absolute()),
        "engine": "rapid-extract",
        "engine_version": engine.engine_version(),
        "source_digest": engine.SOURCE_DIGEST,
        "reason": "indexed-queries"
        if queries
        else "listing"
        if args.file is None
        else "selected-file",
    }
    try:
        if queries:
            index, audit["index_byte_ranges"] = engine.open_ntfs_image(args.image)
            results = [digest_range(index.read_file, *query) for query in queries]
            audit.update(
                queries=results,
                status="ok"
                if all(row["status"] == "ok" for row in results)
                else "error",
            )
        elif args.file is None:
            index, ranges = engine.open_ntfs_image(args.image)
            audit.update(
                status="ok",
                files=index.list_files(),
                reparse_tags=index.list_reparse_tags(),
                image_byte_ranges=ranges,
            )
        else:
            audit.update(
                digest_range(
                    lambda *query: engine.read_ntfs_image(args.image, *query),
                    args.file,
                    args.offset or 0,
                    args.length,
                )
            )
    except READ_ERRORS as exc:
        audit.update(error_fields(exc))
    print(json.dumps(audit, ensure_ascii=True))
    return 0 if audit["status"] == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
