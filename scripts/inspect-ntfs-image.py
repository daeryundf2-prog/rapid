#!/usr/bin/env python3
"""List an acquired NTFS volume image or hash a selected range of one file."""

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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path, help="Regular image file starting at the NTFS boot sector")
    parser.add_argument("--file", help="Exact, slash-separated path from the image listing")
    parser.add_argument("--offset", type=int, help="First logical byte in the selected file (default 0)")
    parser.add_argument("--length", type=int, help="Maximum bytes to hash from the selected file (up to 8 MiB)")
    args = parser.parse_args()
    if args.file is None:
        if args.offset is not None or args.length is not None:
            parser.error("--offset and --length require --file")
    elif args.length is None or not 0 <= args.length <= 8 << 20 or (args.offset or 0) < 0:
        parser.error("--file requires --length between 0 and 8388608 and a nonnegative offset")

    engine, problem = load_extract_extension()
    if engine is None or not callable(getattr(engine, "list_ntfs_image", None)):
        parser.exit(1, f"Image reader unavailable ({problem or 'image API missing'}). Build with {E01_EXTRACT_BUILD_HINT}\n")

    audit = {
        "image": str(args.image.absolute()),
        "engine": "rapid-extract",
        "engine_version": engine.engine_version(),
        "source_digest": engine.SOURCE_DIGEST,
        "reason": "listing" if args.file is None else "selected-file",
    }
    try:
        if args.file is None:
            audit["files"], ranges = engine.list_ntfs_image(args.image)
        else:
            offset = args.offset or 0
            audit.update(file=args.file, file_offset=offset, requested_length=args.length)
            data, ranges = engine.read_ntfs_image(args.image, args.file, offset, args.length)
            audit.update(bytes_read=len(data), sha256=hashlib.sha256(data).hexdigest())
    except (OSError, ValueError, RuntimeError, OverflowError) as exc:
        audit.update(status="error", error=str(exc))
        audit["image_byte_ranges"] = getattr(exc, "image_byte_ranges", None)
        if category := getattr(exc, "error_category", None):
            audit["error_category"] = category
        print(json.dumps(audit, ensure_ascii=True))
        return 1
    audit.update(status="ok", image_byte_ranges=ranges)
    print(json.dumps(audit, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
