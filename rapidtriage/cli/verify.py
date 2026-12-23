"""``rapidtriage verify <bundle.zip | output folder | audit JSON>``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from ..core.deliverable_verify import print_verification, verify_deliverable
from .helpers import print_json


def handle_verify(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
    """Exit 0 only when every recorded hash was computed again and matched."""
    if not args.json:
        print("기록된 해시를 다시 계산합니다. 큰 폴더는 시간이 걸립니다.", file=sys.stderr)
    result = verify_deliverable(Path(args.target).expanduser())
    if args.json:
        print_json(result)
    else:
        print_verification(result)
    return 0 if result["verdict"] == "passed" else 1


HANDLERS = {"verify": handle_verify}
