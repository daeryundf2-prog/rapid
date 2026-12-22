"""생성물 목록이 생성기와 어긋나지 않는가.

커밋된 빌드 산출물은 **모든 PR 과 충돌합니다.** 프론트를 건드린 PR 둘은 서로 소스가
하나도 겹치지 않아도 산출물 120개에서 충돌합니다. 실제로 하루에 네 번 그랬습니다.

산출물을 커밋하지 않을 수는 없습니다 — 서버가 그것을 그대로 내보내고,
``test_d16_time.ShippedConsoleTests`` 가 소스와 일치하는지 봅니다.

그래서 ``.gitattributes`` 에 ``linguist-generated`` 로 표시합니다. 둘을 얻습니다.

* 리뷰에서 접힙니다. 리뷰어가 다시 빌드된 번들 백 개를 넘기지 않고 소스 변경만 읽습니다.
* 푸는 방법이 한 줄로 정해집니다 — 손으로 고르지 않고 ``scripts/resolve-generated-conflicts.py``.

**이 검사가 보는 것은 그 목록이 생성기와 맞는가입니다.** 새 생성기가 생기거나 출력
자리가 바뀌면 목록은 조용히 낡습니다. 그러면 그 파일이 리뷰에 다시 펼쳐지고, 아무도
눈치채지 못합니다. 목록을 사람이 기억하는 대신 **생성기 소스에서 읽어** 대조합니다.
"""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
GITATTRIBUTES = REPO_ROOT / ".gitattributes"

#: 생성기와, 그 소스에서 출력 경로를 뽑는 방법. 경로를 여기 적지 않는 이유는
#: 적어 두면 생성기가 바뀌어도 이 파일은 그대로이기 때문이다.
GENERATORS: tuple[tuple[str, str, str], ...] = (
    (
        "frontend/vite.config.ts",
        r'outDir:\s*"\.\./([^"]+)"',
        "vite 가 콘솔 번들을 쓰는 자리",
    ),
    (
        "frontend/scripts/gen-families-fallback.mjs",
        r'const out = join\(here, "\.\.",\s*([^)]+)\)',
        "npm run gen:families 가 콘솔 폴백을 쓰는 자리",
    ),
    (
        "scripts/update-api-snapshot.py",
        r'SNAPSHOT_PATH = REPO_ROOT /\s*(.+)$',
        "API 스냅샷을 쓰는 자리",
    ),
    (
        "scripts/build-user-manual.py",
        r'MANUAL_PATH = REPO_ROOT /\s*(.+)$',
        "사용 설명서 HTML 을 쓰는 자리",
    ),
)


def generated_paths() -> list[tuple[str, str]]:
    """``(저장소 기준 경로, 그것을 쓰는 생성기)`` — 생성기 소스에서 읽는다."""
    found: list[tuple[str, str]] = []
    for source, pattern, _why in GENERATORS:
        text = (REPO_ROOT / source).read_text(encoding="utf-8")
        match = re.search(pattern, text, re.MULTILINE)
        assert match, f"{source} 에서 출력 경로를 못 찾았다. 생성기가 바뀌었으면 이 검사도 고친다."
        # 세 생성기가 경로를 적는 모양이 다르다: 한 줄 문자열, join(...) 인자들,
        # Path / "a" / "b". 따옴표와 구분자를 걷어내고 조각만 남긴다.
        pieces = [piece.strip().strip('"').strip("'") for piece in re.split(r"[,/]", match.group(1))]
        relative = "/".join(piece for piece in pieces if piece and piece != "..")
        prefix = "frontend/" if source.startswith("frontend/") and not relative.startswith("rapidtriage/") else ""
        found.append((prefix + relative, source))
    return found


def marked_patterns() -> list[str]:
    patterns = []
    for line in GITATTRIBUTES.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "linguist-generated" not in stripped:
            continue
        patterns.append(stripped.split()[0])
    return patterns


def covers(pattern: str, path: str) -> bool:
    if pattern.endswith("/**"):
        root = pattern[:-3]
        # 생성기는 폴더를 가리키고(vite 의 outDir) 표시는 그 아래 전부를 가리킨다.
        return path == root or path.startswith(root + "/")
    return pattern == path


class GeneratedFilesAreMarkedTests(unittest.TestCase):
    def test_every_generator_output_is_marked_generated(self) -> None:
        patterns = marked_patterns()
        self.assertTrue(patterns, ".gitattributes 에 linguist-generated 표시가 하나도 없다")
        missing = [
            f"{path}  ({source} 가 쓴다)"
            for path, source in generated_paths()
            if not any(covers(pattern, path) for pattern in patterns)
        ]
        self.assertEqual(
            [],
            missing,
            "생성기가 쓰는데 .gitattributes 가 생성물로 표시하지 않은 자리다. "
            "표시하지 않으면 리뷰에서 펼쳐지고 충돌도 손으로 풀게 된다:\n" + "\n".join(missing),
        )

    def test_each_marked_path_still_exists(self) -> None:
        """지워진 자리를 가리키는 표시는 다음 사람을 속인다."""
        stale = [
            pattern
            for pattern in marked_patterns()
            if not (REPO_ROOT / pattern[:-3]).is_dir()
            if not (REPO_ROOT / pattern).is_file()
        ]
        self.assertEqual([], stale, f"없는 자리를 가리키는 표시: {stale}")

    def test_the_resolver_is_the_documented_way(self) -> None:
        """표시 옆의 설명이 가리키는 도구가 실제로 있어야 한다."""
        text = GITATTRIBUTES.read_text(encoding="utf-8")
        named = re.search(r"scripts/[a-z0-9-]+\.py", text)
        self.assertIsNotNone(named, ".gitattributes 가 푸는 방법을 가리키지 않는다")
        self.assertTrue((REPO_ROOT / named.group(0)).is_file(), f"{named.group(0)} 이 없다")

    def test_the_resolver_finishes_when_its_output_is_cut_off(self) -> None:
        """``| head -1`` 로 받아도 끝까지 돌아야 한다.

        진행 표시를 그냥 ``print`` 로 두면 두 번째 줄에서 SIGPIPE 가 떨어진다. 하필
        그 자리가 **충돌을 스테이징한 직후, 다시 빌드하기 전**이다. 충돌은 사라졌는데
        산출물은 옛 것이라 풀린 것처럼 보이지만 안 풀린 상태가 된다. 실제로 PR 네 개를
        그렇게 망가뜨린 뒤 이 검사를 붙였다.
        """
        resolver = REPO_ROOT / "scripts" / "resolve-generated-conflicts.py"
        namespace: dict[str, object] = {"__name__": "resolver_under_test", "__file__": str(resolver)}
        exec(compile(resolver.read_text(encoding="utf-8"), str(resolver), "exec"), namespace)  # noqa: S102
        say = namespace["say"]

        class ClosedPipe:
            def write(self, _text: str) -> int:
                raise BrokenPipeError(32, "Broken pipe")

            def flush(self) -> None:
                raise BrokenPipeError(32, "Broken pipe")

        original = sys.stdout
        sys.stdout = ClosedPipe()  # type: ignore[assignment]
        try:
            say("첫 줄")
            say("둘째 줄 — 여기서 죽으면 안 된다")
        finally:
            sys.stdout = original

    def test_the_resolver_runs_a_tool_named_without_its_extension(self) -> None:
        """Windows 에서 npm 은 ``npm.cmd`` 다. 이름만 넘겨도 찾아서 돌려야 한다.

        못 찾으면 충돌을 스테이징한 직후 생성기 앞에서 죽는다 — 산출물은 옛 것인데 풀린
        것처럼 보인다. 2026-12-14 에 PR 두 개를 그렇게 손으로 다시 풀었다.
        """
        import os
        import stat
        import tempfile

        resolver = REPO_ROOT / "scripts" / "resolve-generated-conflicts.py"
        namespace: dict[str, object] = {"__name__": "resolver_under_test", "__file__": str(resolver)}
        exec(compile(resolver.read_text(encoding="utf-8"), str(resolver), "exec"), namespace)  # noqa: S102
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            if os.name == "nt":
                (folder / "fake-generator.cmd").write_text("@echo off\r\necho done> ran.txt\r\n", encoding="utf-8")
            else:
                tool = folder / "fake-generator"
                tool.write_text("#!/bin/sh\necho done > ran.txt\n", encoding="utf-8")
                tool.chmod(tool.stat().st_mode | stat.S_IXUSR)
            original_path = os.environ["PATH"]
            os.environ["PATH"] = str(folder) + os.pathsep + original_path
            try:
                namespace["run"]("가짜 생성기", ["fake-generator"], folder)  # type: ignore[operator]
                with self.assertRaises(SystemExit) as missing:
                    namespace["run"]("없는 생성기", ["no-such-generator-tool"], folder)  # type: ignore[operator]
            finally:
                os.environ["PATH"] = original_path
            self.assertTrue((folder / "ran.txt").is_file(), "이름만 준 도구가 실행되지 않았다")
            self.assertIn("no-such-generator-tool", str(missing.exception))


if __name__ == "__main__":
    unittest.main()
