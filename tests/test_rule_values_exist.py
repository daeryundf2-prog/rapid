"""규칙이 행에서 읽어 비교하는 값은 수집기가 실제로 내는 값이어야 한다.

규칙이 없는 값과 비교하면 **조용히 아무것도 안 한다.** 예외도, 경고도, 테스트
실패도 없다. 픽스처를 같은 오해로 쓰면 규칙 테스트까지 통과하고, 제품에서만
한 건도 안 잡힌다.

실제로 그렇게 썼다가 손으로 발견한 일이 있다::

    # 규칙
    if row.text("redirect_kind") != "external-address":
        return None
    # 수집기 (artifacts/windows/system.py hosts_redirect_kind)
    return "routable-address"       # ← 실제로 내는 값

이 검사는 그 한 종류의 실수를 기계가 거부하게 한다. 규칙 모듈에서
``row.text(...)`` / ``row.get(...)`` 결과와 비교되는 문자열을 모아, 그 값이
수집기·API·카탈로그 어딘가에 실제로 쓰이는지 본다.

**규칙이 쓰는 값은 검사하지 않는다.** ``evidence(category="security-vendor")``
처럼 규칙이 직접 만들어 붙이는 분류 라벨은 수집기에 없는 것이 정상이다.
읽는 쪽만 본다.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = REPO_ROOT / "rapidtriage" / "core" / "triage_rules"
#: 행에서 값을 꺼내는 호출. 이 결과와 비교되는 리터럴이 검사 대상이다.
ROW_READERS = frozenset({"text", "get"})
#: 값이 쓰였는지 찾아볼 곳. 수집기가 1순위, 그 값을 다루는 API·코어도 본다.
VALUE_SOURCES = ("rapidtriage/artifacts", "rapidtriage/api", "rapidtriage/core")
#: 비교 대상이지만 수집기 값이 아닌 것들(파이썬 타입 이름, 빈 문자열 등).
IGNORED = frozenset({"", "true", "false", "none", "null"})


def string_literals(node: ast.AST) -> list[str]:
    """비교 대상에서 문자열을 모은다: ``== "a"``, ``in {"a", "b"}`` 둘 다."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, (ast.Set, ast.Tuple, ast.List)):
        return [item.value for item in node.elts if isinstance(item, ast.Constant) and isinstance(item.value, str)]
    return []


def reads_a_row(node: ast.AST) -> str | None:
    """``row.text("k")`` / ``as_list(row.get("k"))`` 이면 그 키, 아니면 None."""
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr in ROW_READERS:
            first = node.args[0] if node.args else None
            return first.value if isinstance(first, ast.Constant) and isinstance(first.value, str) else "?"
        # 한 겹 감싼 경우: as_list(row.get("k")), str(row.text("k"))
        for argument in node.args:
            inner = reads_a_row(argument)
            if inner is not None:
                return inner
    return None


class ComparedValues(ast.NodeVisitor):
    """``<행에서 읽은 값> <비교> <문자열>`` 의 문자열을 모은다."""

    def __init__(self, module: str) -> None:
        self.module = module
        self.found: list[tuple[str, str, int]] = []

    def visit_Compare(self, node: ast.Compare) -> None:
        left_key = reads_a_row(node.left)
        if left_key is not None:
            for comparator in node.comparators:
                for value in string_literals(comparator):
                    self.found.append((value, left_key, node.lineno))
        # 반대 방향도 본다: "a" in as_list(row.get("k"))
        for comparator in node.comparators:
            if reads_a_row(comparator) is not None:
                for value in string_literals(node.left):
                    self.found.append((value, reads_a_row(comparator) or "?", node.lineno))
        self.generic_visit(node)


def compared_values() -> list[tuple[str, str, str, int]]:
    """(값, 키, 모듈, 줄)."""
    rows: list[tuple[str, str, str, int]] = []
    for path in sorted(RULES_DIR.glob("*.py")):
        visitor = ComparedValues(path.name)
        visitor.visit(ast.parse(path.read_text(encoding="utf-8")))
        rows.extend((value, key, path.name, line) for value, key, line in visitor.found)
    return rows


def values_in_use() -> set[str]:
    """수집기·API·코어의 문자열과 카탈로그 YAML 의 토큰."""
    seen: set[str] = set()
    for base in VALUE_SOURCES:
        for path in (REPO_ROOT / base).rglob("*.py"):
            if "triage_rules" in path.parts:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            for match in re.finditer(r'"([^"\\\n]*)"|\'([^\'\\\n]*)\'', text):
                seen.add(match.group(1) or match.group(2))
    for path in (RULES_DIR / "catalog").glob("*.yaml"):
        for match in re.finditer(r"[A-Za-z0-9_.:-]+", path.read_text(encoding="utf-8")):
            seen.add(match.group(0))
    return seen


class RuleValuesExistTests(unittest.TestCase):
    def test_every_compared_value_is_one_a_collector_emits(self) -> None:
        known = values_in_use()
        unknown = [
            f"{module}:{line} {key}=={value!r}"
            for value, key, module, line in compared_values()
            if value.lower() not in IGNORED and value not in known
        ]
        self.assertEqual(
            sorted(unknown),
            [],
            "규칙이 수집기에 없는 값과 비교한다 — 그 규칙은 조용히 한 건도 발화하지 않는다",
        )

    def test_the_check_actually_reads_rules(self) -> None:
        """검사가 비어 돌면 통과만 하고 아무것도 보지 않는다."""
        values = compared_values()
        self.assertGreater(len(values), 5, "규칙에서 비교 대상을 하나도 못 찾았다 — 탐지가 깨졌다")
        # 오늘 붙인 hosts 규칙이 읽는 값. 탐지가 좁아지면 여기서 먼저 깨진다.
        self.assertIn("loopback-or-null", {value for value, _key, _module, _line in values})

    def test_a_value_no_collector_emits_is_caught(self) -> None:
        """검사가 진짜 잡는지 본다: 수집기에 없는 값과 비교하는 규칙을 만들어 본다."""
        source = 'if row.text("redirect_kind") != "external-address":\n    pass\n'
        visitor = ComparedValues("probe.py")
        visitor.visit(ast.parse(source))
        self.assertEqual([value for value, _key, _line in visitor.found], ["external-address"])
        self.assertNotIn("external-address", values_in_use())


if __name__ == "__main__":
    unittest.main()
