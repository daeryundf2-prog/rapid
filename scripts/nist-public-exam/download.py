#!/usr/bin/env python3
"""Download the public NIST CFReDS images and answer sheets, and check size and SHA-1.

  python download.py DEST [--only dlc|hc] [--check-only]
"""
import argparse
import hashlib
import shutil
import sys
import urllib.request
from pathlib import Path

DLC = "https://cfreds-archive.nist.gov/data_leakage_case/"
HC = "https://cfreds-archive.nist.gov/images/"
FILES = [  # set, local name, URL, bytes, SHA-1
    ("dlc", "cfreds_2015_data_leakage_pc.E01", DLC + "images/pc/cfreds_2015_data_leakage_pc.E01", 2147463521, "72432916933f5a309a8c456b40c9601d1f8d2a4f"),
    ("dlc", "cfreds_2015_data_leakage_pc.E02", DLC + "images/pc/cfreds_2015_data_leakage_pc.E02", 2147452984, "0caf4261ed8432a8b3baa019b1b28fdf96f79130"),
    ("dlc", "cfreds_2015_data_leakage_pc.E03", DLC + "images/pc/cfreds_2015_data_leakage_pc.E03", 2147469124, "be836c891736c4c0c2253c6803399bf0f2a599ba"),
    ("dlc", "cfreds_2015_data_leakage_pc.E04", DLC + "images/pc/cfreds_2015_data_leakage_pc.E04", 1382823825, "9159bffd56097495f73fbbf967b75eb288b1e3de"),
    ("dlc", "rm2.E01", DLC + "images/rm%232/cfreds_2015_data_leakage_rm%232.E01", 255051328, "2228554cd6fdd3c85bb80e0a0cd7f21a2364dc99"),
    ("dlc", "rm3.E01", DLC + "images/rm%233/cfreds_2015_data_leakage_rm%233_type3.E01", 94594894, "75c106fdb2fd2f8068190e951589ff1f9860257e"),
    ("dlc", "answers.pdf", DLC + "leakage-answers.pdf", 1083100, "c4d1f3c6ac8828d70c339938bb4e60cd2d6d5b3d"),
    ("hc", "4Dell Latitude CPi.E01", HC + "4Dell%20Latitude%20CPi.E01", 671094597, "ff2bedb4ab9ee139cd4403b2e3424df368673fe2"),
    ("hc", "4Dell Latitude CPi.E02", HC + "4Dell%20Latitude%20CPi.E02", 419384951, "3b68105b2b6220258f89151d22ce914981aa0929"),
    ("hc", "TestAnswers.pdf", HC + "TestAnswers.pdf", 66916, "be8658bc1d98fdbb43ae4372fff0d22112619616"),
]


def problem(path, size, sha1):
    if not path.is_file():
        return "없음"
    if path.stat().st_size != size:
        return f"크기 다름: {path.stat().st_size:,} (맞는 값 {size:,})"
    digest = hashlib.sha1()
    with path.open("rb") as source:
        while block := source.read(8 << 20):
            digest.update(block)
    return "" if digest.hexdigest() == sha1 else f"SHA-1 다름: {digest.hexdigest()}"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dest", type=Path)
    parser.add_argument("--only", choices=("dlc", "hc"))
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args()
    bad = 0
    for group, name, url, size, sha1 in FILES:
        if args.only not in (None, group):
            continue
        path = args.dest / group / name
        fault = problem(path, size, sha1)
        if fault and not args.check_only:
            path.parent.mkdir(parents=True, exist_ok=True)
            part = path.with_name(path.name + ".part")
            print("받는 중", name, flush=True)
            with urllib.request.urlopen(url) as source, part.open("wb") as target:
                shutil.copyfileobj(source, target, 8 << 20)
            part.replace(path)
            fault = problem(path, size, sha1)
        bad += bool(fault)
        print(f"{group}/{name}: {fault or '맞음'}", flush=True)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
