"""레이어 경계를 디렉터리 이름이 아니라 **검사**가 지킨다.

패키지 구조가 설계를 말한다::

    artifacts/   증거에서 행을 꺼낸다
    core/        행을 다룬다 (규칙, 타임라인, 사건 DB, 보고서)
    api/         HTTP 로 내놓는다
    cli/         명령줄 진입점

이 검사는 artifacts·core에서 api로, artifacts·core·api에서 cli로 향하는
새 import를 거부한다. 수집기가 사용하는 공용 core 모델은 허용한다.
"""

from __future__ import annotations

import ast
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKAGE = REPO_ROOT / "rapidtriage"

#: 이 레이어들은 ``cli`` 를 몰라야 한다. 진입점은 아래를 부르지, 불리지 않는다.
NEVER_IMPORT_CLI = frozenset({"artifacts", "core", "api"})
#: 이 레이어들은 ``api`` 를 몰라야 한다. HTTP 는 바깥 껍질이다.
NEVER_IMPORT_API = frozenset({"artifacts", "core"})

#: 아직 남은 역방향 하나. 늘지 못하게 여기 고정한다.
#:
#: ``core/browser_stress.py`` 는 콘솔 부하 시험 계획을 만들면서 웹 콘솔의
#: 셀렉터와 대용량 결과 증거(``api/app/viewer_core.py``)를 읽는다. 그 둘은
#: 콘솔 계약이라 api 에 있는 것이 자연스럽고, core 로 옮기면 viewer_core 의
#: 의존까지 따라온다. 함수 안에서 늦게 import 해 순환은 피해 두었다.
#:
#: 새 줄을 여기 더하기 전에, 그 지식이 정말 그 레이어의 것인지 먼저 본다.
KNOWN_BACKWARD_IMPORTS = frozenset(
    {
        "rapidtriage/core/browser_stress.py -> rapidtriage.api.app",
    }
)


def layer_of(path: Path) -> str:
    parts = path.relative_to(PACKAGE).parts
    return parts[0] if len(parts) > 1 else "(top)"


def imported_modules(path: Path, tree: ast.AST) -> list[tuple[str, int]]:
    """이 파일이 import 하는 ``rapidtriage.*`` 모듈 (상대 import 도 절대 경로로)."""
    found: list[tuple[str, int]] = []
    package_parts = path.relative_to(REPO_ROOT).parent.parts
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.extend((alias.name, node.lineno) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level:
                if node.level > len(package_parts):
                    continue
                base = package_parts[: len(package_parts) - node.level + 1]
                module = ".".join((*base, module)).rstrip(".")
            if module == "rapidtriage":
                found.extend((f"{module}.{alias.name}", node.lineno) for alias in node.names)
            else:
                found.append((module, node.lineno))
    return [(module, line) for module, line in found if module.startswith("rapidtriage.")]


def backward_imports() -> list[str]:
    """``<파일> -> <모듈>`` 형태의 역방향 import."""
    violations: list[str] = []
    for path in sorted(PACKAGE.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        source_layer = layer_of(path)
        if source_layer not in NEVER_IMPORT_CLI:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        for module, _line in imported_modules(path, tree):
            target = module.split(".")[1]
            crosses_cli = target == "cli" and source_layer in NEVER_IMPORT_CLI
            crosses_api = target == "api" and source_layer in NEVER_IMPORT_API
            if crosses_cli or crosses_api:
                # 경로는 항상 `/` 로 적는다. 윈도우의 `\` 를 그대로 쓰면 아래 목록과
                # 글자가 달라 같은 import 가 새 위반으로 보인다.
                violations.append(f"{path.relative_to(REPO_ROOT).as_posix()} -> {module}")
    return sorted(set(violations))


class LayerBoundaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.violations = backward_imports()

    def test_imports_from_package_root_identify_the_target_layer(self) -> None:
        path = PACKAGE / "core" / "probe.py"
        for statement in ("import rapidtriage.api", "from rapidtriage import api", "from .. import api as http"):
            with self.subTest(statement=statement):
                self.assertEqual(imported_modules(path, ast.parse(statement)), [("rapidtriage.api", 1)])

    def test_no_new_backward_import(self) -> None:
        self.assertEqual(
            [item for item in self.violations if item not in KNOWN_BACKWARD_IMPORTS],
            [],
            "수집기·코어가 HTTP 계층이나 명령줄을 알면 설계가 뒤집힌 것이다",
        )

    def test_the_known_list_does_not_rot(self) -> None:
        """고쳐 놓고 목록에 남겨 두면 다음 사람이 그것을 선례로 본다."""
        self.assertEqual(
            sorted(KNOWN_BACKWARD_IMPORTS - set(self.violations)),
            [],
            "목록에 있는데 실제로는 없다 — 고쳐졌으면 목록에서도 지운다",
        )

    def test_the_check_actually_walks_the_package(self) -> None:
        """빈 검사는 통과만 하고 아무것도 보지 않는다."""
        files = [path for path in PACKAGE.rglob("*.py") if "__pycache__" not in path.parts]
        self.assertGreater(len(files), 100)
        probe = ast.parse("from ..api.app import thing\n")
        modules = imported_modules(PACKAGE / "core" / "probe.py", probe)
        self.assertEqual(modules, [("rapidtriage.api.app", 1)])


if __name__ == "__main__":
    unittest.main()
