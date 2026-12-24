"""The order in which deleted files wrote shared clusters, against the rule written out pair by pair."""

from __future__ import annotations

import random
import time
import unittest

from rapidtriage.core.e01_native.cluster_owners import (
    CERTAIN,
    POSSIBLE,
    DeletedFile,
    TimedFile,
    later_owners,
    possibly_overwritten,
)


def covers(runs: list[tuple[int, int]], cluster: int) -> bool:
    return any(start <= cluster < start + count for start, count in runs)


def random_runs(source: random.Random) -> list[tuple[int, int]]:
    return [(start, source.randint(1, 9)) for start in source.sample(range(0, 60, 10), source.randint(1, 3))]


class ClusterOwnerTests(unittest.TestCase):
    def test_later_owners_follow_the_rule_for_every_pair(self) -> None:
        def state(mine: DeletedFile, other: DeletedFile) -> int:
            by_time = other.created > mine.alive
            if any(places.count(file.deleted) > 1 or not file.deleted for file in (mine, other)) or not other.created:
                return POSSIBLE
            if other.deleted > mine.deleted:
                return CERTAIN if by_time and mine.alive else POSSIBLE
            return POSSIBLE if by_time else 0

        source = random.Random(4)
        for _ in range(400):
            files = []
            for key in range(source.randint(2, 7)):
                created = source.choice([0, *range(1, 9)])
                files.append(DeletedFile(key, random_runs(source), created, created and created + source.randint(0, 4), source.randint(0, 9)))
            places = [file.deleted for file in files]
            found = later_owners(files, {file.key for file in files})
            for file in files:
                states = {}
                if file.key in found:
                    states = {start + step: value[0] for start, count, value in found[file.key].states.pieces(0, 80) for step in range(count)}
                for cluster in range(80):
                    others = [state(file, other) for other in files if other is not file and covers(other.runs, cluster)]
                    expected = max(others, default=0) if covers(file.runs, cluster) else 0
                    self.assertEqual(states.get(cluster, 0), expected, (files, file, cluster))

    def test_files_of_a_volume_without_an_order_of_deletions(self) -> None:
        source = random.Random(5)
        for _ in range(400):
            files = []
            for _file in range(source.randint(2, 6)):
                created = source.choice([None, *range(6)])
                files.append(TimedFile(random_runs(source), source.randint(0, 1), created, (created or 0) + source.randint(0, 2)))
            found = possibly_overwritten(files)
            for index, file in enumerate(files):
                expected = any(
                    file.created is None or other.created is None or file.clock != other.clock or other.alive >= file.created
                    for other in files
                    if other is not file and any(covers(file.runs, cluster) and covers(other.runs, cluster) for cluster in range(80))
                )
                self.assertEqual(index in found, expected, (files, index))

    def test_many_files_deleted_in_one_place_take_no_quadratic_time(self) -> None:
        source = random.Random(6)
        files = [DeletedFile(key, [(source.randrange(260_000), source.randint(1, 12))], key + 1, key + 1, key + 1) for key in range(30_000)]
        stacked = [DeletedFile(key, [(key % 7, 50)], key + 1, key + 1, key + 1) for key in range(30_000)]
        for case, sample in (("one gigabyte", files), ("one place", stacked)):
            with self.subTest(case):
                started = time.process_time()
                self.assertGreater(len(later_owners(sample, {file.key for file in sample})), 10_000)
                possibly_overwritten([TimedFile(file.runs, 0, file.created, file.alive) for file in sample])
                self.assertLess(time.process_time() - started, 12)


if __name__ == "__main__":
    unittest.main()
