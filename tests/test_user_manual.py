"""The Korean user manual matches the product, and the packaged copy is served without case data.

In ``docs/rapidtriage-user-guide-ko.md`` bold marks a label as it appears on the screen, so a
renamed or removed button fails here instead of misleading an examiner. The shortcut table is
compared with the console's ``KEY_MAP`` and every command with the CLI parser. Labels of the
processing groups come from the server (``GROUP_LABELS``). ``ADDED_WITH_THE_SAME_RELEASE`` are
commands that arrive with other changes; they are parsed here as soon as they exist.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import re
import runpy
import shlex
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from rapidtriage.api import create_app
from rapidtriage.cli.parser import build_parser
from rapidtriage.core.jobs import RunJobStore
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

REPO_ROOT = Path(__file__).resolve().parents[1]
FRONTEND = REPO_ROOT / "frontend" / "src"
MANUAL = REPO_ROOT / "docs" / "rapidtriage-user-guide-ko.md"
BUILDER = runpy.run_path(str(REPO_ROOT / "scripts" / "build-user-manual.py"))
GROUP_LABELS = REPO_ROOT / "rapidtriage" / "core" / "run" / "plan" / "catalog.py"

ADDED_WITH_THE_SAME_RELEASE = {"verify", "support-bundle"}


def manual_text() -> str:
    return MANUAL.read_text(encoding="utf-8")


def screen_sources() -> str:
    """Console source without tests and comments, plus the server's processing-group labels."""
    files = [
        path
        for pattern in ("*.ts", "*.tsx")
        for path in sorted(FRONTEND.rglob(pattern))
        if ".test." not in path.name and "schemas" not in path.relative_to(FRONTEND).parts
    ]
    text = "\n".join(path.read_text(encoding="utf-8") for path in files)
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    text = re.sub(r"^\s*//.*$", "", text, flags=re.MULTILINE)
    return text + "\n" + GROUP_LABELS.read_text(encoding="utf-8")


def is_screen_label(label: str, sources: str) -> bool:
    """The label starts and ends where a string or element text does, not inside a longer word."""
    return (
        re.search(rf"(?:[\"'`>·]|^)\s*{re.escape(label)}\s*(?:[\"'`<{{$(…,*]|$)", sources, flags=re.MULTILINE)
        is not None
    )


def manual_commands() -> list[list[str]]:
    """Arguments of every ``rapidtriage.bat`` line in the manual's code blocks."""
    blocks = re.findall(r"^```\n(.*?)^```$", manual_text(), flags=re.DOTALL | re.MULTILINE)
    lines = [line for block in blocks for line in block.splitlines() if line.strip()]
    return [shlex.split(line.replace("\\", "/"))[1:] for line in lines if line.startswith("rapidtriage.bat ")]


class ManualMatchesTheProductTests(unittest.TestCase):
    def test_every_bold_label_is_on_the_screen(self) -> None:
        labels = set(re.findall(r"\*\*([^*]+)\*\*", manual_text())) - {"굵은 글자"}
        self.assertGreater(len(labels), 60)
        sources = screen_sources()
        self.assertEqual([], sorted(label for label in labels if not is_screen_label(label, sources)))

    def test_a_label_inside_a_longer_word_does_not_count(self) -> None:
        self.assertFalse(is_screen_label("마치기", 'label: "지금까지로 마치기"'))
        self.assertTrue(is_screen_label("마치기", "<button>\n  마치기\n</button>"))

    def test_the_shortcut_table_uses_the_console_keys(self) -> None:
        source = (FRONTEND / "contracts" / "command.ts").read_text(encoding="utf-8")
        key_map = source.split("export const KEY_MAP = {", 1)[1].split("} as const", 1)[0]
        keys = set(re.findall(r'^\s*\w+: "([^"]+)"', key_map, flags=re.MULTILINE))
        section = manual_text().split("## 12. 단축키", 1)[1]
        named = {
            key.replace("←", "ArrowLeft").replace("→", "ArrowRight")
            for row in section.splitlines()
            if row.startswith("| `")
            for key in re.findall(r"`([^`]+)`", row.split("|")[1])
        }
        self.assertGreater(len(named), 20)
        self.assertEqual(set(), named - keys)

    def test_every_command_is_accepted_by_the_cli(self) -> None:
        parser = build_parser()
        subcommands = next(action.choices for action in parser._actions if isinstance(action.choices, dict))
        commands = manual_commands()
        self.assertTrue(commands)
        for args in commands:
            if args[0] not in subcommands and not args[0].startswith("-"):
                self.assertIn(args[0], ADDED_WITH_THE_SAME_RELEASE)
                continue
            with (
                self.subTest(command=args),
                contextlib.redirect_stderr(io.StringIO()) as errors,
                contextlib.redirect_stdout(io.StringIO()),
            ):
                try:
                    parser.parse_args(args)
                except SystemExit as stop:
                    # WHY: argparse ends `--version` with exit code 0 after printing it (https://docs.python.org/3/library/argparse.html#action); only a nonzero exit is a rejection.
                    if stop.code:
                        self.fail(errors.getvalue())


class ManualPageTests(unittest.TestCase):
    def test_the_packaged_page_is_built_from_the_manual(self) -> None:
        page = BUILDER["render_manual"](manual_text())
        self.assertEqual(
            BUILDER["MANUAL_PATH"].read_bytes(),
            page.encode("utf-8"),
            "run python scripts/build-user-manual.py",
        )

    def test_the_page_needs_no_other_file(self) -> None:
        page = BUILDER["MANUAL_PATH"].read_text(encoding="utf-8")
        for found in re.findall(r'(?:src|href)="([^"]*)"', page):
            self.assertTrue(found.startswith("#"), found)
        self.assertNotRegex(page, r"<(?:script|img|link|iframe)|@import|url\(| on\w+=")

    def test_text_the_builder_cannot_render_stops_the_build(self) -> None:
        for body in ("![그림](a.png)", "<b>x</b>", "* 항목", "- 항목\n  - 하위", "**열린 글자", "[밖](https://example.com)",
                     "[없음](#nowhere)", "#### 깊은 제목", "| a | b |", "| a | b |\n|---|---|\n| 하나 |", "```\n끝 없음"):
            with self.subTest(body=body), self.assertRaises(BUILDER["ManualError"]):
                BUILDER["render_manual"](f"# 제목\n\n{body}\n")

    def test_text_is_escaped(self) -> None:
        page = BUILDER["render_manual"]("# 제목\n\n값 `<script>` & <3\n")
        self.assertIn("<code>&lt;script&gt;</code> &amp; &lt;3", page)


class ManualRouteTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        app = create_app(RunJobStore(), auth_token="t", cases_db_path=Path(temp.name) / "cases.db")
        self.client = TestClient(app)

    def test_the_manual_opens_without_a_token(self) -> None:
        self.assertEqual(self.client.get("/api/runs").status_code, 401)
        response = self.client.get("/manual")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["content-type"], "text/html; charset=utf-8")
        self.assertEqual(response.headers["x-content-type-options"], "nosniff")
        self.assertEqual(response.content, BUILDER["MANUAL_PATH"].read_bytes())

    def test_its_policy_allows_the_inline_style_and_nothing_else(self) -> None:
        response = self.client.get("/manual")
        policy = response.headers["content-security-policy"]
        style = re.search(r"<style>(.*?)</style>", response.text, flags=re.DOTALL).group(1)
        digest = base64.b64encode(hashlib.sha256(style.encode("utf-8")).digest()).decode("ascii")
        self.assertIn("default-src 'none'", policy)
        self.assertIn(f"style-src 'sha256-{digest}'", policy)
        self.assertIn("frame-ancestors 'none'", policy)
        self.assertNotIn("script-src", policy)
        self.assertNotIn("unsafe-inline", policy)

    def test_the_schema_does_not_list_it(self) -> None:
        schema = json.dumps(self.client.app.openapi())
        self.assertNotIn('"/manual"', schema)


if __name__ == "__main__":
    unittest.main()
