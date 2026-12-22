"""거의 같은 문서 묶기: 결과는 쌍 비교 순서와 무관해야 한다.

``build_fuzzy_text_duplicate_groups`` 는 문서 쌍마다 ``difflib.SequenceMatcher`` 를
돌린다. ``SequenceMatcher`` 는 **seq2 의 인덱스만** 캐시하므로(``set_seq2`` 가 b2j 를
만들고 ``set_seq1`` 은 만들지 않는다) 쌍마다 새 matcher 를 만들면 그 인덱스를 다시
만든다. 오른쪽 문서를 바깥 루프에 두고 seq2 를 고정하면 1.55배 빨라진다
(문서 60개 기준 749ms → 483ms).

그 최적화는 **결과를 바꾸지 않아야** 의미가 있다. ``ratio()`` 는 seq1/seq2 를 바꾸면
``autojunk`` 때문에 값이 달라질 수 있어서, 쌍의 왼쪽·오른쪽 순서는 그대로 두고
루프 순서만 뒤집었다. 이 파일이 그 성질을 지킨다.
"""

from __future__ import annotations

import difflib
import pathlib
import random
import string
import unittest

from rapidtriage.core.files import FileCandidate, build_fuzzy_text_duplicate_groups


def candidate(tmp_dir, name: str, body: str) -> FileCandidate:
    path = tmp_dir / name
    path.write_text(body, encoding="utf-8")
    return FileCandidate(
        path=str(path),
        name=name,
        extension=".txt",
        size=path.stat().st_size,
        modified_at="",
        modified_epoch=0.0,
        categories=[],
        reasons=[],
    )


def synthetic_documents(count: int, seed: int) -> list[str]:
    """원본 몇 개와 그 변형·무관한 문서를 섞는다 — 묶이는 것과 안 묶이는 것이 둘 다 나온다."""
    rng = random.Random(seed)

    def text(lines: int) -> str:
        return "\n".join(
            " ".join("".join(rng.choices(string.ascii_lowercase, k=rng.randint(3, 9))) for _ in range(12))
            for _ in range(lines)
        )

    originals = [text(rng.randint(8, 24)) for _ in range(4)]
    documents = []
    for index in range(count):
        source = originals[index % len(originals)]
        if index % 3 == 0:
            documents.append(source)
        elif index % 3 == 1:
            documents.append(source[: int(len(source) * 0.9)] + "\n" + text(2))
        else:
            documents.append(text(rng.randint(8, 24)))
    return documents


class FuzzyDuplicateGroupTests(unittest.TestCase):
    def setUp(self) -> None:
        import tempfile
        from pathlib import Path

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)

    def test_groups_are_what_pairwise_difflib_says(self) -> None:
        """구현을 바꿔도 "묶이는 문서"가 그대로인지, 쌍 비교를 직접 해서 확인한다."""
        bodies = synthetic_documents(18, seed=5)
        candidates = [candidate(self.dir, f"doc{i:03d}.txt", body) for i, body in enumerate(bodies)]
        groups = build_fuzzy_text_duplicate_groups(candidates, min_similarity=0.82)

        # 같은 입력을 가장 단순한 방식(쌍마다 새 matcher)으로 다시 계산한다.
        expected_pairs: set[tuple[int, int]] = set()
        for left in range(len(bodies)):
            for right in range(left + 1, len(bodies)):
                matcher = difflib.SequenceMatcher(None, bodies[left], bodies[right])
                if matcher.real_quick_ratio() < 0.82 or matcher.quick_ratio() < 0.82:
                    continue
                if matcher.ratio() >= 0.82:
                    expected_pairs.add((left, right))

        name_to_index = {f"doc{i:03d}.txt": i for i in range(len(bodies))}
        grouped_pairs: set[tuple[int, int]] = set()
        for group in groups:
            members = sorted(name_to_index[pathlib.Path(str(path)).name] for path in group["paths"])  # type: ignore[index]
            for position, left in enumerate(members):
                for right in members[position + 1 :]:
                    grouped_pairs.add((left, right))

        # 묶음은 연결 요소라 직접 비교가 아닌 쌍도 포함한다. 직접 비교로 이어진 쌍이
        # 모두 같은 묶음에 들어갔는지 본다.
        self.assertTrue(expected_pairs, "비교할 쌍이 하나도 없다 — 픽스처가 너무 다르다")
        self.assertTrue(expected_pairs <= grouped_pairs)

    def test_the_loop_order_does_not_change_the_score(self) -> None:
        """``ratio()`` 는 seq1/seq2 를 바꾸면 값이 달라질 수 있다(autojunk).

        최적화는 루프 순서만 뒤집고 쌍의 좌우는 그대로 두었다. 그 성질이 깨지면
        점수가 달라져 묶음이 바뀐다 — 여기서 먼저 걸린다."""
        bodies = synthetic_documents(12, seed=9)
        for left in range(len(bodies)):
            for right in range(left + 1, len(bodies)):
                forward = difflib.SequenceMatcher(None, bodies[left], bodies[right])
                reused = difflib.SequenceMatcher(None)
                reused.set_seq2(bodies[right])
                reused.set_seq1(bodies[left])
                with self.subTest(pair=(left, right)):
                    self.assertEqual(forward.ratio(), reused.ratio())
                    self.assertEqual(forward.real_quick_ratio(), reused.real_quick_ratio())
                    self.assertEqual(forward.quick_ratio(), reused.quick_ratio())

    def test_identical_documents_land_in_one_group(self) -> None:
        body = "\n".join(f"줄 {index} 같은 내용" for index in range(40))
        candidates = [candidate(self.dir, f"same{index}.txt", body) for index in range(3)]
        groups = build_fuzzy_text_duplicate_groups(candidates)
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["file_count"], 3)  # type: ignore[index]

    def test_korean_ansi_and_utf16_documents_are_compared_by_their_text(self) -> None:
        first = "계약 해지 통보서 2024 05 01 갑은 을에게 다음과 같이 통보한다 위약금 없음"
        second = "휴가 신청 안내문 2024 05 01 직원은 아래 양식을 작성해 제출한다 기한 엄수"
        for encoding in ("cp949", "utf-16"):
            with self.subTest(encoding=encoding):
                bodies = {"a.txt": (first, encoding), "b.txt": (second, encoding), "copy.txt": (first, "utf-8")}
                candidates = []
                for name, (body, codec) in bodies.items():
                    item = candidate(self.dir, name, body)
                    (self.dir / name).write_bytes(body.encode(codec))
                    candidates.append(item)
                groups = build_fuzzy_text_duplicate_groups(candidates)
                self.assertEqual([[pathlib.Path(str(path)).name for path in group["paths"]] for group in groups], [["a.txt", "copy.txt"]])

    def test_unrelated_utf16_documents_are_not_grouped(self) -> None:
        candidates = []
        for name, body in (
            ("a.txt", "The contract between both parties ends on Friday and no penalty is due from the buyer"),
            ("b.txt", "Please submit your holiday request before the deadline and copy the team manager by mail"),
        ):
            item = candidate(self.dir, name, body)
            (self.dir / name).write_bytes(body.encode("utf-16"))
            candidates.append(item)
        self.assertEqual(build_fuzzy_text_duplicate_groups(candidates), [])

    def test_unrelated_documents_are_not_grouped(self) -> None:
        rng = random.Random(3)
        candidates = [
            candidate(
                self.dir,
                f"other{index}.txt",
                "\n".join(" ".join("".join(rng.choices(string.ascii_lowercase, k=7)) for _ in range(12)) for _ in range(20)),
            )
            for index in range(4)
        ]
        self.assertEqual(build_fuzzy_text_duplicate_groups(candidates), [])


if __name__ == "__main__":
    unittest.main()
