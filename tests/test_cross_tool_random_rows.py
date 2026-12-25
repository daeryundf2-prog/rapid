"""Field comparison of random row sets against a brute-force comparison of the same rows as multisets.

The rows repeat, lack columns, come in another order and differ in a few values; the seed is fixed. Equal rows must be
compared with each other, whatever keys they share with their neighbours, and no two rows that could be one record may
both be left out without a word.

``FAMILIES``: index builder, key variants, normalized fields, compare function, the columns that make two rows different
records when both have them, and the values of every column.
"""

from __future__ import annotations

import random
import unittest
from collections import Counter
from collections.abc import Callable
from functools import partial
from itertools import product
from unittest import mock

from rapidtriage.core.cross_tool import (
    ese,
    event_logs,
    field_diff,
    field_families,
    ntfs,
    registry,
    windows_activity,
)
from rapidtriage.core.cross_tool.comparison import compare_datasets
from rapidtriage.core.cross_tool.field_families import (
    compare_family_fields,
    family_field_index,
)

ROUNDS = 250
Row = dict[str, object]
FAMILIES: dict[str, tuple[Callable, Callable, Callable, Callable, tuple[str, ...], dict[str, list[object]]]] = {
    "record": (
        event_logs.record_field_index, event_logs.evtx_record_key_variants, event_logs.evtx_normalized_fields, event_logs.compare_record_fields,
        ("event_record_id",),
        {"channel": ["a", "b"], "event_record_id": [1, 2, 3], "event_id": [10, 11], "provider_name": ["p"],
         "event_created_at": ["2024-01-01T00:00:01Z", "2024-01-01T00:00:02Z"], "event_data.user": ["u", "v"]},
    ),
    "registry": (
        registry.registry_field_index, registry.registry_key_variants, registry.registry_normalized_fields, registry.compare_registry_fields,
        ("value_name",),
        {"key_path": ["HKLM/s/a", "HKLM/s/b"], "value_name": ["x", "y", "z"], "value_data": ["1", "2"], "cell_offset": [64, 128]},
    ),
    "ese": (
        partial(family_field_index, "ese"), ese.ese_key_variants, ese.ese_normalized_fields, partial(compare_family_fields, "ese"),
        ("row_id",),
        {"ese_family": ["srum"], "table_name": ["t", "u"], "row_id": [1, 2, 3], "item_path": ["/a", "/b"], "bytes_sent": [5, 6]},
    ),
    "usn": (
        partial(family_field_index, "usn"), ntfs.usn_key_variants, ntfs.usn_normalized_fields, partial(compare_family_fields, "usn"),
        ("usn", "record_cursor"),
        {"usn": [8, 16], "file_reference_number": [40, 41], "record_cursor": [0, 80], "file_name": ["a", "b"], "reason": ["r", "s"]},
    ),
    "execution_artifact": (
        partial(family_field_index, "execution_artifact"), windows_activity.execution_artifact_key_variants,
        windows_activity.execution_artifact_normalized_fields, partial(compare_family_fields, "execution_artifact"),
        (),
        {"artifact_family": ["bam"], "executable_path": ["/a", "/b"], "user_sid": ["s-1-5-1", "s-1-5-2"], "timestamp": ["1", "2", "3"]},
    ),
}


def frozen(fields: dict[str, str]) -> frozenset[tuple[str, str]]:
    return frozenset(fields.items())


class RandomRowTests(unittest.TestCase):
    def rows(self, rng: random.Random, columns: dict[str, list[object]]) -> tuple[list[Row], list[Row]]:
        """One row set and a copy of it that is shuffled and, two times out of three, edited."""
        absent = rng.choice((0, 0, 0.2, 0.4))

        def row() -> Row:
            return {name: rng.choice(values) for name, values in columns.items() if len(values) == 1 or rng.random() >= absent}

        first = [row() for _ in range(rng.randrange(1, 7))]
        first += [dict(rng.choice(first)) for _ in range(rng.choice((0, 0, 1, 2)))]
        second = [dict(item) for item in first]
        for _ in range(rng.randrange(3)):
            edit = rng.choice(("change", "drop", "add"))
            if edit == "change":
                name = rng.choice([name for name, values in columns.items() if len(values) > 1])
                rng.choice(second)[name] = rng.choice(columns[name])
            elif edit == "drop" and len(second) > 1:
                second.pop(rng.randrange(len(second)))
            elif edit == "add":
                second.append(row())
        rng.shuffle(second)
        return first, second

    def test_against_a_brute_force_multiset_comparison(self) -> None:
        joined = {}

        def recorded(*args: object) -> object:
            joined["pairs"] = common_record_pairs(*args)[1]
            return common_record_pairs(*args)

        common_record_pairs = field_diff.common_record_pairs
        for family, (index, keys_of, fields_of, compare, contradicting, columns) in FAMILIES.items():
            rng = random.Random(f"cross-tool {family}")
            for number in range(ROUNDS):
                rapid, reference = self.rows(rng, columns)
                module = event_logs if family == "record" else registry if family == "registry" else field_families
                with mock.patch.object(module, "common_record_pairs", recorded):
                    result = compare({f"{family}_field_index": index(rapid)}, {f"{family}_field_index": index(reference)})
                left, right = ([(frozen(fields_of(row)), set(keys_of(row))) for row in rows if keys_of(row)] for rows in (rapid, reference))
                counts = Counter(row for row, _ in left), Counter(row for row, _ in right)
                equal = (counts[0] & counts[1]).total()
                alone = counts[0] - counts[1], counts[1] - counts[0]
                pairs = [(frozen(a), frozen(b)) for _, a, b in joined["pairs"]]
                different = [(a, b) for a, b in pairs if a != b]
                reported = result["mismatch_count"] + result["missing_common_field_count"]
                with self.subTest(family=family, number=number, rapid=rapid, reference=reference):
                    self.assertEqual(len(pairs) - len(different), equal, "equal rows were not all compared with each other")
                    self.assertEqual(reported > 0, bool(different))
                    self.assertTrue(all(a in alone[0] and b in alone[1] for a, b in different), "a row with an equal partner was called different")
                    could_be_one_record = any(
                        a in alone[0] and b in alone[1] and a_keys & b_keys
                        and all(dict(a).get(name, value) == value for name, value in b if name in contradicting)
                        for (a, a_keys), (b, b_keys) in product(left, right)
                    )
                    if could_be_one_record:
                        self.assertGreater(reported, 0, "two different rows of one record were not reported")

    def test_rows_after_the_limit_never_pass(self) -> None:
        index, keys_of, _fields_of, _compare, _contradicting, columns = FAMILIES["record"]
        rng = random.Random("cross-tool limit")
        for number in range(ROUNDS):
            rapid, reference = self.rows(rng, columns)
            limit = rng.randrange(1, 8)
            with mock.patch.object(event_logs, "MAX_RECORD_FIELD_DIFF_ROWS", limit):
                tables = [{"record_field_index": index(rows), "keys": [k for row in rows for k in keys_of(row)], "row_count": len(rows)}
                          for rows in (rapid, reference)]
                result = compare_datasets(*tables, min_overlap=0.0)
            compared = result["record_field_comparison"]
            cut = max(len(rapid), len(reference)) > limit and compared["common_record_count"] > 0
            with self.subTest(number=number, limit=limit, rapid=rapid, reference=reference):
                self.assertEqual(compared["truncated"], cut)
                if cut:
                    self.assertNotEqual(result["status"], "pass")


if __name__ == "__main__":
    unittest.main()
