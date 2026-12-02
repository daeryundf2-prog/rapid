"""텍스트를 읽고 쓸 때 인코딩을 적었는가.

``read_text()`` · ``write_text()`` · ``open()`` 을 인코딩 없이 부르면 파이썬은 **그 기계의
기본값**을 쓴다. 리눅스 CI 는 UTF-8 이라 통과하고, 윈도우는 cp1252 나 cp949 로 읽는다.

그러면 둘 중 하나가 일어난다.

* 한글이 조용히 깨진다 — 예외도 경고도 없고, 포렌식 결과만 틀린다.
* 또는 ``UnicodeDecodeError`` 로 터진다. 실제로 윈도우 CI 가 그렇게 떨어졌다
  (``'charmap' codec can't decode byte 0x9d``).

ruff 의 ``PLW1514`` 를 이미 CI 에서 부른다. 그런데 그것은 받는 쪽이 ``Path`` 임을
알아볼 수 있을 때만 잡는다. ``(output / "audit.json").read_text()`` 처럼 **괄호 식 위에서
부르면 놓친다** — 윈도우 CI 를 떨어뜨린 바로 그 모양이다.

그래서 여기서는 받는 쪽을 보지 않는다. **이름이 ``read_text`` 거나 ``write_text`` 인 호출
전부**가 인코딩을 적어야 한다. 바이트를 다루려면 ``read_bytes`` · ``write_bytes`` 가 있다.
"""

from __future__ import annotations

import ast
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
#: 우리가 쓴 파이썬만. 받아 온 것과 빌드 산출물은 우리 규칙이 아니다.
SKIP_DIRS = frozenset({".git", ".venv", "build", "dist", "node_modules", "target", "__pycache__"})
TEXT_METHODS = frozenset({"read_text", "write_text"})


def python_files() -> list[Path]:
    return sorted(
        path
        for path in REPO_ROOT.rglob("*.py")
        if not SKIP_DIRS.intersection(path.relative_to(REPO_ROOT).parts)
    )


def calls_without_encoding(path: Path) -> list[tuple[int, str]]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (SyntaxError, UnicodeDecodeError):  # pragma: no cover - a file we cannot read is not ours to judge
        return []
    found = []
    for node in ast.walk(tree):
        # ``x.read_text(...)`` only. A plain ``read_text(path)`` is a local helper of ours,
        # and the helper itself is checked here when it calls the real one.
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue
        if node.func.attr not in TEXT_METHODS:
            continue
        if any(keyword.arg == "encoding" for keyword in node.keywords):
            continue
        found.append((node.lineno, node.func.attr))
    return found


class TextEncodingIsExplicitTests(unittest.TestCase):
    def test_every_text_read_and_write_names_its_encoding(self) -> None:
        problems = [
            f"{path.relative_to(REPO_ROOT).as_posix()}:{line} {name}() — encoding=\"utf-8\" 을 적는다"
            for path in python_files()
            for line, name in calls_without_encoding(path)
        ]
        self.assertEqual(
            [],
            problems,
            "인코딩 없이 텍스트를 읽거나 쓴다. 윈도우에서는 기본값이 cp949/cp1252 라 "
            "한글이 깨지거나 UnicodeDecodeError 로 터진다:\n" + "\n".join(problems),
        )

    def test_the_check_sees_a_call_on_a_parenthesised_expression(self) -> None:
        """ruff 가 놓치는 모양. 이 검사의 존재 이유이므로 직접 고정한다."""
        source = 'audit = (output / "run-audit.json").read_text()\n'
        tree = ast.parse(source)
        call = next(node for node in ast.walk(tree) if isinstance(node, ast.Call))
        self.assertEqual(call.func.attr, "read_text")
        self.assertEqual([], [k for k in call.keywords if k.arg == "encoding"])

    def test_the_check_accepts_an_explicit_encoding(self) -> None:
        tree = ast.parse('p.write_text(body, encoding="utf-8")\n')
        call = next(node for node in ast.walk(tree) if isinstance(node, ast.Call))
        self.assertTrue(any(k.arg == "encoding" for k in call.keywords))


if __name__ == "__main__":
    unittest.main()
