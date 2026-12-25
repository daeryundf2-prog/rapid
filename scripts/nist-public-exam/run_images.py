#!/usr/bin/env python3
"""Run Rapid on the images of download.py, one after the other. Start it with the Python that Rapid uses.

  python run_images.py --rapid CHECKOUT --images DEST --out OUT [--only rm3 rm2 pc hc] [--save-space] [--no-verify-hash]

--save-space: the PC image is extracted without the file types in SKIP (53,531 files, 15.5 GB). Rapid itself is not
changed: only the list of skipped extensions given to its Rust extraction engine is longer.
"""
import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

IMAGES = {"rm3": ("dlc/rm3.E01", "fraud"), "rm2": ("dlc/rm2.E01", "fraud"),
          "pc": ("dlc/cfreds_2015_data_leakage_pc.E01", "fraud"), "hc": ("hc/4Dell Latitude CPi.E01", "hacking")}
SKIP = """.exe .dll .sys .mui .cat .mum .manifest .winmd .pyc .ttf .ttc .fon .cab .7z .wim .ngr .imd .lex .msi .msp .nlp .lib
.chm .h1s .hxs .pnf .ax .ocx .ime .cpl .tlb .drv .dic .xrm-ms .acm .gpd .ppd .icm .icc .mzz .wmv .mpg .potx .tbl .dlm .am .csd
.nls .pak .mof .sdi .lng .hyp .msstyles .ntf .bpl .aux""".split()


def child():
    """``rapidtriage`` itself, with the longer list of skipped extensions."""
    sys.path.insert(0, os.environ["PYTHONPATH"].split(os.pathsep)[0])
    from rapidtriage.cli import app_main
    from rapidtriage.core.e01_native import extraction

    original = extraction._run_rust_engine

    def run(*args, **kwargs):
        done = original(*args, **{**kwargs, "skip_extensions": frozenset(SKIP)})
        if not done:
            sys.exit("Rust 추출 엔진이 돌지 않아 --save-space를 쓸 수 없습니다.")
        return done

    extraction._run_rust_engine = run
    return app_main()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rapid", type=Path, required=True)
    parser.add_argument("--images", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--only", nargs="+", choices=tuple(IMAGES), default=list(IMAGES))
    parser.add_argument("--save-space", action="store_true")
    parser.add_argument("--no-verify-hash", action="store_true")
    args = parser.parse_args()
    rapid, out = args.rapid.resolve(), args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "PYTHONPATH": str(rapid), "RAPIDTRIAGE_NO_BROWSER": "1", "TZ": "UTC", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1"}
    failed = 0
    for name in args.only:
        image, mode = IMAGES[name]
        target = out / f"run-{name}"
        if target.exists():
            sys.exit(f"{target}가 이미 있습니다. 지우거나 다른 --out을 쓰십시오.")
        spare = name == "pc" and args.save_space
        command = [sys.executable, *([str(Path(__file__).resolve()), "--child"] if spare else ["-m", "rapidtriage"]),
                   "run", str((args.images / image).resolve()), "--mode", mode, "--read-only",
                   *([] if args.no_verify_hash else ["--verify-image-hash"]),
                   "--skip-task", "kakaotalk-windows", "--skip-task", "kakaotalk-macos",
                   # The unified search of the Hacking Case questions needs the case DB.
                   *([] if name == "hc" else ["--no-case-db"]), "--output-dir", str(target)]
        print(" ".join(command), flush=True)
        start = time.time()
        with (out / f"{name}.log").open("wb") as log:
            code = subprocess.run(command, cwd=rapid, env=env, stdout=log, stderr=subprocess.STDOUT).returncode
        failed |= code != 0
        print(f"{name}: 종료 코드 {code}, {time.time() - start:.0f}초, 기록 {out / f'{name}.log'}", flush=True)
    return int(failed)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--child"]:
        del sys.argv[1]
        sys.exit(child())
    sys.exit(main())
