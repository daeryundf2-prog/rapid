#!/usr/bin/env python3
"""Compare every NTFS-compressed file of an image with Sleuth Kit ``icat`` by SHA-256.

  python compare_compressed.py --rapid CHECKOUT IMAGE.E01 START_SECTOR [--fs OUT/run-hc/_e01/fs]

Reads each file with the Python engine and the Rust engine of Rapid; with --fs also the files a run wrote.
"""
import argparse
import collections
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def sha256(read):
    digest = hashlib.sha256()
    while block := read(8 << 20):
        digest.update(block)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rapid", type=Path, required=True)
    parser.add_argument("image", type=Path)
    parser.add_argument("sector", type=int)
    parser.add_argument("--fs", type=Path)
    args = parser.parse_args()
    sys.path.insert(0, str(args.rapid.resolve()))
    from rapidtriage.core import e01_native
    from rapidtriage.core.e01.segments import discover_e01_segments
    from rapidtriage.core.e01_extract_engine import load_extract_extension
    from rapidtriage.core.e01_native.extraction import native_partition_table
    from rapidtriage.core.e01_native.media import EwfSectorReader, open_ewf_segments
    from rapidtriage.core.e01_native.ntfs_streams import NtfsMetadataStreams
    from rapidtriage.core.e01_native.ntfs_walk import _limit_mft_to_valid_data, _open_valid_data

    segments = discover_e01_segments(args.image)
    handle = open_ewf_segments(segments)
    part = next(p for p in native_partition_table(handle)[0] if p["start_sector"] == args.sector)
    reader = EwfSectorReader(handle, base=part["byte_offset"], size=part["size_bytes"])
    volume = NtfsMetadataStreams(reader)
    ntfs = e01_native.NTFS(reader)
    _limit_mft_to_valid_data(ntfs)
    engine, fault = load_extract_extension()
    if engine is None:
        sys.exit(f"Rust 추출 엔진을 불러오지 못했습니다: {fault}")
    with tempfile.TemporaryDirectory() as folder:
        catalog = Path(folder) / "catalog.jsonl"
        engine.catalog([str(s) for s in segments], part["byte_offset"], part["size_bytes"], str(catalog), 4, True, None)
        with catalog.open(encoding="utf-8") as lines:
            rust = {row["path"]: row["sha256"] for row in map(json.loads, lines)}

    found = []
    for number in range(volume.mft_record_count):
        if any(volume.read_mft(number * volume.record_size + 0x20, 6)):
            continue  # an extension record; its base record has the file
        try:
            record = ntfs.mft.get(number)
            data = record.attributes.find("", 0x80)
            if data and not data[0].header.resident and data[0].header.flags & 0xFF:
                found.append((number, record))
        except Exception:  # noqa: BLE001 - a free or damaged record
            continue

    def icat(item):
        done = subprocess.run(["icat", "-o", str(args.sector), str(args.image), str(item[0])], capture_output=True)
        return hashlib.sha256(done.stdout).hexdigest()

    with ThreadPoolExecutor(4) as pool:
        wanted = list(pool.map(icat, found))
    written = {}
    if args.fs:
        for top, _dirs, names in os.walk(args.fs):
            for name in names:
                path = Path(top, name)
                written[path.relative_to(args.fs).as_posix().lower()] = path
    count, wrong = collections.Counter(), []
    for (number, record), expected in zip(found, wanted):
        size = int(record.size())
        live = int(record.header.Flags) & 1
        path = volume.path_of(volume.record(number)) if live else ""
        stream, _valid = _open_valid_data(record, size)
        same = {"python": sha256(stream.read) == expected}
        rust_hash = rust.get(path) if live else next((v for k, v in rust.items() if k.startswith(f"_deleted_mft/{number}-")), None)
        same["rust"] = rust_hash == expected
        if args.fs and live:
            file = written.get(path.lower())
            if file is not None:
                with file.open("rb") as source:
                    same["extracted"] = sha256(source.read) == expected
            else:
                same["extracted"] = False
        count["compressed"] += 1
        for name, equal in same.items():
            count[f"{name} = icat"] += equal
        if not all(same.values()):
            wrong.append((number, path, same))
    print(dict(count))
    for item in wrong[:40]:
        print("다름", item)
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
