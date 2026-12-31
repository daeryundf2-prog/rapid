"""The sorted list of every file is kept once for all collectors, in the order that each of them had made for itself."""

from __future__ import annotations

import ast
import os
import unicodedata
from collections.abc import Iterator
from pathlib import Path

import pytest

from rapidtriage import artifacts
from rapidtriage.artifacts.kakaotalk_windows import (
    find_memory_sources,
    is_memory_dump_candidate,
)
from rapidtriage.core import files
from rapidtriage.core.files import evidence_paths
from rapidtriage.core.files.packed_paths import PackedPaths

NAMES = ["b.txt", "A.txt", "a b.txt", "a-b.txt", "가나.hwp", "Z", "z1/가.txt", "z1/나.txt", "Z2/deep.TXT", "ä.txt", "_x", "a/b/c/d.db", "a.b/c", "I.txt", "rapidtriage-run-old/x"]


def _by_text(paths: object) -> list[Path]:
    return sorted(paths, key=lambda item: str(item).lower())  # type: ignore[call-overload]


@pytest.fixture(params=[("0", 0), ("1", 0), ("0", 1_000), ("1", 1_000)], ids=["walked", "indexed", "walked-small", "indexed-small"])
def evidence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> Iterator[Path]:
    monkeypatch.setenv("RAPIDTRIAGE_COLLECTION_INDEX", request.param[0])
    monkeypatch.setattr(evidence_paths, "KEPT_AS_PATHS", request.param[1])
    root = tmp_path.resolve() / "evidence"
    for name in [*NAMES, unicodedata.normalize("NFD", "각.txt"), "길" * 60 + "/" + "이" * 60 + ".txt"]:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    files.enable_evidence_path_cache(root)
    yield root
    files.disable_evidence_path_cache(root)


def test_the_shared_lists_have_the_order_and_the_paths_of_a_list_of_ones_own(evidence: Path) -> None:
    for root in (evidence, evidence / "z1"):
        assert list(files.sorted_evidence_paths(root)) == _by_text(files.iter_evidence_paths(root, "*"))
        assert list(files.sorted_evidence_files(root)) == _by_text(files.iter_evidence_files(root))
        for shared in (files.sorted_evidence_paths(root), files.sorted_evidence_files(root)):
            assert len(shared) == len(list(shared))
            assert isinstance(shared, PackedPaths) == (evidence_paths.KEPT_AS_PATHS == 0)
            assert (shared[0], shared[-1], list(shared[1:3])) == (list(shared)[0], list(shared)[-1], list(shared)[1:3])
    assert not any("rapidtriage-run-old" in str(path) for path in files.sorted_evidence_paths(evidence))


def test_a_list_is_made_once_and_leaves_out_a_file_that_is_gone(evidence: Path) -> None:
    before = [files.sorted_evidence_paths(evidence) for _collector in range(3)]
    assert before[0] is before[1] is before[2] or (os.environ["RAPIDTRIAGE_COLLECTION_INDEX"] == "1" and before[0] == before[1] == before[2])
    if os.environ["RAPIDTRIAGE_COLLECTION_INDEX"] == "1":
        (evidence / "Z").unlink()
        assert evidence / "Z" not in list(files.sorted_evidence_paths(evidence))
        assert evidence / "Z" not in list(files.sorted_evidence_files(evidence))
        assert len(files.sorted_evidence_files(evidence)) == len(list(files.sorted_evidence_files(evidence)))


def test_both_sides_of_the_limit_give_the_same_list(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("b", "A", "가", "a b"):
        (tmp_path / name).touch()
    given = []
    for limit in (3, 4, 5):
        monkeypatch.setattr(evidence_paths, "KEPT_AS_PATHS", limit)
        files.enable_evidence_path_cache(tmp_path)
        try:
            shared = files.sorted_evidence_files(tmp_path)
            given.append((isinstance(shared, PackedPaths), len(shared), list(shared)))
        finally:
            files.disable_evidence_path_cache(tmp_path)
    assert [packed for packed, _count, _paths in given] == [True, False, False]
    assert given[0][1:] == given[1][1:] == given[2][1:]


def test_packed_paths_keep_the_order_over_several_parts() -> None:
    texts = [str(Path("e") / f"{at:05}\ud800.txt") for at in range(9_000)]
    packed = PackedPaths(texts, Path)
    assert [str(path) for path in packed] == texts
    assert packed.kept(lambda _path: True) is packed
    assert [str(path) for path in packed.kept(lambda path: not path.name.startswith("04095"))] == texts[:4_095] + texts[4_096:]


def test_no_collector_sorts_every_path_for_itself() -> None:
    """WHY: evidence: each such list took 2.6 GB on a PC with three million files, for as long as its collector ran."""
    found = []
    for source in Path(artifacts.__file__).parent.rglob("*.py"):
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("sorted", "list", "tuple") and node.args):
                continue
            inner = node.args[0]
            if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Name) and [ast.unparse(part) for part in inner.args] in (["root"], ["root", "'*'"]):
                if inner.func.id in ("iter_evidence_paths", "iter_evidence_files", "sorted_evidence_files", "sorted_evidence_paths"):
                    found.append(source.name)
    # WHY: provenance: there ``root`` is a folder of a browser profile.
    assert sorted(found) == ["ai_storage.py"]


def _folder_link(link: Path, target: Path) -> None:
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


def test_the_messenger_collector_finds_the_same_memory_dumps_in_the_same_order(evidence: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("Z2/KakaoTalk.dmp", "a/kakaotalk (2).DMP", "b/hiberfil.sys", "pagefile.sys", "가나/kakaotalk.exe.dmp", "a.b/notes.dmp.txt", "folder.dmp/x.txt", "b/refused.dmp"):
        path = evidence / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"x")
    _folder_link(evidence / "linked", evidence / "b")
    stat = os.stat

    def refusing(path: object, *args: object, **more: object) -> os.stat_result:
        if str(path).endswith("refused.dmp"):
            raise PermissionError(13, "Access is denied", str(path))
        return stat(path, *args, **more)  # type: ignore[call-overload,no-any-return]

    monkeypatch.setattr(os, "stat", refusing)

    def fresh() -> None:
        files.disable_evidence_path_cache(evidence)
        files.enable_evidence_path_cache(evidence)

    fresh()
    before = [path for path in sorted(files.iter_evidence_paths(evidence, "*"), key=lambda item: str(item).lower()) if path.is_file() and is_memory_dump_candidate(path)]
    fresh()
    assert list(find_memory_sources(evidence)) == before
    assert len(before) >= 4 and evidence / "folder.dmp" not in before
    if os.name == "nt":
        assert evidence / "linked" / "hiberfil.sys" in before
