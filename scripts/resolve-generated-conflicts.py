#!/usr/bin/env python3
"""병합 중 생긴 **생성물 충돌**을 생성기로 푼다.

커밋된 빌드 산출물은 모든 PR 과 충돌한다. 소스가 하나도 겹치지 않는 두 PR 도
``rapidtriage/web/static/v2`` 아래 번들 120개에서 충돌한다.

이 자리는 손으로 고를 것이 아니다. 어느 쪽을 골라도 틀리고, **다시 만들어야** 맞다.
2026-12-02 에 같은 절차를 네 번 손으로 반복했고, 한 번은 폴백만 고치고 콘솔을 다시
빌드하지 않아 CI 가 떨어졌다. 그래서 명령 하나로 굳힌다.

    python scripts/resolve-generated-conflicts.py

하는 일은 셋이다.

1. 생성물 충돌을 들어오는 쪽으로 받는다(어느 쪽이든 어차피 다시 만든다).
2. 생성기를 돌린다 — 콘솔 폴백, 콘솔 번들.
3. 결과를 올린다(``git add``).

**소스 충돌은 건드리지 않는다.** 그것은 사람이 읽고 풀어야 하고, 남아 있으면 그대로
남겨 두고 무엇이 남았는지 알려 준다.

``--check`` 는 아무것도 바꾸지 않고 지금 병합에 어떤 충돌이 있는지만 가른다.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
#: 생성물 자리. ``.gitattributes`` 가 같은 목록을 linguist-generated 로 표시하고,
#: ``tests/test_generated_files_are_marked.py`` 가 둘이 어긋나지 않는지 본다.
GENERATED_PREFIXES = (
    "rapidtriage/web/static/v2/",
    "frontend/src/features/flags/families.fallback.json",
    "tests/fixtures/api_openapi_snapshot.json",
    "rapidtriage/web/static/manual-ko.html",
)


def git(*args: str, check: bool = True) -> str:
    done = subprocess.run(
        ["git", *args], cwd=REPO_ROOT, capture_output=True, text=True, check=False
    )
    if check and done.returncode != 0:
        raise SystemExit(f"git {' '.join(args)} 실패:\n{done.stderr.strip()}")
    return done.stdout


def conflicted_paths() -> list[str]:
    return [line for line in git("diff", "--name-only", "--diff-filter=U").splitlines() if line]


def is_generated(path: str) -> bool:
    return any(path.startswith(prefix) for prefix in GENERATED_PREFIXES)


def say(text: str) -> None:
    """진행 표시. **파이프가 닫혀도 일은 계속한다.**

    ``| head -1`` 로 받으면 두 번째 줄에서 SIGPIPE 가 떨어진다. 그대로 두면 충돌을
    스테이징한 직후, 다시 빌드하기 전에 죽는다 — 충돌은 사라졌는데 산출물은 옛
    것이라 **풀린 것처럼 보이지만 안 풀린 상태**가 된다. 실제로 그렇게 네 번 당했다.
    """
    try:
        print(text, flush=True)
    except BrokenPipeError:
        pass


def run(label: str, args: list[str], cwd: Path) -> None:
    say(f"  {label} …")
    # WHY: on Windows npm is npm.cmd, which CreateProcess cannot find by its bare name; the run died right after staging the conflicts, leaving stale build artifacts that looked resolved.
    program = shutil.which(args[0])
    if program is None:
        raise SystemExit(f"{label} 실패: {args[0]} 을 PATH 에서 찾지 못했다.")
    done = subprocess.run(
        [program, *args[1:]], cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False
    )
    if done.returncode != 0:
        tail = (done.stderr or done.stdout).strip().splitlines()[-6:]
        raise SystemExit(f"{label} 실패:\n" + "\n".join(tail))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="바꾸지 않고 충돌만 가른다")
    options = parser.parse_args()

    conflicts = conflicted_paths()
    generated = [path for path in conflicts if is_generated(path)]
    source = [path for path in conflicts if not is_generated(path)]

    say(f"충돌 {len(conflicts)}개 — 생성물 {len(generated)}, 소스 {len(source)}")
    for path in source:
        say(f"  소스: {path}")

    if options.check:
        return 1 if source else 0

    if not conflicts:
        say("풀 충돌이 없다. 생성물은 그래도 다시 만든다.")

    for path in generated:
        git("checkout", "--theirs", "--", path, check=False)
        git("add", "--", path)

    frontend = REPO_ROOT / "frontend"
    run("콘솔 폴백 다시 만들기", ["npm", "run", "gen:families"], frontend)
    run("콘솔 다시 빌드", ["npm", "run", "build"], frontend)
    run("설명서 다시 만들기", [sys.executable, "scripts/build-user-manual.py"], REPO_ROOT)
    for prefix in GENERATED_PREFIXES:
        git("add", "-A", "--", prefix.rstrip("/"))

    left = conflicted_paths()
    if left:
        say("\n남은 충돌은 사람이 읽어야 한다:")
        for path in left:
            say(f"  {path}")
        return 1
    say("\n생성물 충돌을 전부 풀었다. 커밋 전에 테스트를 한 번 돌린다:")
    say("  python -m pytest tests/test_d16_time.py -q")
    return 0


if __name__ == "__main__":
    sys.exit(main())
