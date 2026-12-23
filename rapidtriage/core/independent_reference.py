"""When a comparison may be called validated: its reference must come from a tool other than Rapid.

A reference counts when it names that tool and its version and gives the SHA-256 of the reference
file, and the file on disk still has that hash. Rapid's own output, a fixture made for a test and a
file without a named tool do not count. The gaps are Korean sentences for the analyst.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path

from .artifact_store import sha256_file

NO_INDEPENDENT_REFERENCE = "독립 도구 비교 결과가 없음: Rapid가 아닌 도구의 이름, 버전, 참조 파일 SHA-256이 필요함"

_SHA256 = re.compile(r"[0-9a-f]{64}")
_OWN_NAMES = ("rapidtriage", "rapidforensic", "rapidcore")
_PLACEHOLDER_WORDS = frozenset(
    {
        "analyst", "answer", "baseline", "csv", "example", "expected", "export", "external", "file",
        "fixture", "generated", "golden", "hand", "internal", "json", "known", "labeled", "manual", "na",
        "none", "other", "output", "parser", "party", "placeholder", "reference", "replay", "result",
        "results", "sample", "self", "smoke", "state", "synthetic", "template", "test", "third", "tool",
        "trusted", "unknown", "usn", "vendor",
    }
)
_RAPID_JSON_HEAD = re.compile(
    rb"\s*\{\s*(?:\"command\"\s*:\s*\"[a-z0-9.-]+\"\s*,|\"provider\"\s*:\s*\"[^\"]*\"\s*,\s*\"artifact_type\"\s*:)"
)


def not_validated() -> dict[str, object]:
    """The ``validated`` fields of a control that only Rapid's own tests or measurements back."""
    return {"validated": False, "validated_missing": [NO_INDEPENDENT_REFERENCE]}


def reference_gaps(reference: Mapping[str, object], *, rapid_sha256: str = "", base_dir: Path | None = None) -> list[str]:
    """What keeps ``reference`` (``tool``, ``version``, ``path``, ``sha256``) from being independent; empty when nothing does."""
    tool = str(reference.get("tool") or "").strip()
    recorded = str(reference.get("sha256") or "").strip().lower()
    gaps = []
    if not tool:
        gaps.append("독립 도구 이름이 없음")
    elif _is_rapid(tool):
        gaps.append(f"참조 결과를 만든 도구가 Rapid 자신임({tool})")
    elif _is_placeholder(tool):
        gaps.append(f"참조 도구 이름이 실제 도구 이름이 아님({tool})")
    if not re.search(r"\d", str(reference.get("version") or "")):
        gaps.append("독립 도구 버전이 없음")
    if not _SHA256.fullmatch(recorded):
        gaps.append("참조 파일 SHA-256이 없음")
    path = _reference_path(reference.get("path"), base_dir)
    if path is None:
        gaps.append("참조 파일이 없어 SHA-256을 다시 계산할 수 없음")
        return gaps
    with path.open("rb") as handle:
        written_by_rapid = _RAPID_JSON_HEAD.match(handle.read(4096)) is not None
    actual = sha256_file(path)
    if _SHA256.fullmatch(recorded) and actual != recorded:
        gaps.append("참조 파일의 SHA-256이 기록값과 다름")
    if written_by_rapid or (rapid_sha256 and actual == rapid_sha256.lower()):
        gaps.append("참조 파일이 Rapid가 만든 결과 파일임")
    return gaps


def references_gaps(references: object, *, rapid_sha256: str = "", base_dir: Path | None = None) -> list[str]:
    """Gaps of a comparison: none when at least one of its references is independent."""
    gaps: list[str] = []
    for reference in references if isinstance(references, list) else []:
        if not isinstance(reference, Mapping):
            continue
        found = reference_gaps(reference, rapid_sha256=rapid_sha256, base_dir=base_dir)
        if not found:
            return []
        gaps.extend(found)
    return list(dict.fromkeys(gaps)) or [NO_INDEPENDENT_REFERENCE]


def _is_rapid(tool: str) -> bool:
    words = re.findall(r"[a-z0-9]+", tool.casefold())
    return "".join(words).startswith(_OWN_NAMES) or words[:1] == ["rapid"]


def _is_placeholder(tool: str) -> bool:
    words = re.findall(r"[^\W\d_]+", tool.casefold())
    return all(word in _PLACEHOLDER_WORDS for word in words)


def _reference_path(value: object, base_dir: Path | None) -> Path | None:
    text = str(value or "").strip()
    if not text:
        return None
    path = Path(text).expanduser()
    if not path.is_absolute() and base_dir is not None:
        path = base_dir / path
    return path if path.is_file() else None
