"""Dictionary-encoded labels in artifact profiles: what a reader decodes must be the original row.

``hoist_constant_blocks`` documents itself as lossless; the originals are the expectation here.
"""

from __future__ import annotations

import copy
import json
import unittest

from rapidtriage.core.artifact_profiles import expand_profile, hoist_constant_blocks

STATES = ("allocated", "deleted-recovered", "orphaned")


def rows(count: int, **labels) -> list[dict[str, object]]:
    """``count`` rows of one type in distinct source files; each label is a function of the row number."""
    result = []
    for number in range(count):
        details = {"row_number": number}
        for key, value in labels.items():
            if (current := value(number)) is not None:
                details[key] = current
        result.append({"provider": "p", "artifact_type": "t", "path": f"C:/f{number}", "details": details})
    return result


class LabelCodeTests(unittest.TestCase):
    def assert_lossless(self, data: list[dict[str, object]]) -> tuple[list[dict[str, object]], dict[str, object]]:
        original = copy.deepcopy(data)
        stored, profiles = hoist_constant_blocks(data)
        stored, profiles = json.loads(json.dumps(stored)), json.loads(json.dumps(profiles))
        self.assertEqual([expand_profile(row, profiles) for row in stored], original)
        return stored, profiles.get("t", {}).get("codes", {})

    def test_labels_become_indexes_and_come_back(self) -> None:
        stored, codes = self.assert_lossless(rows(64, state=lambda n: STATES[n % 3], reason=lambda n: f"reason-{n % 64}"))
        self.assertEqual(codes["state"], list(STATES))
        self.assertEqual([row["details"]["state"] for row in stored[:4]], [0, 1, 2, 0])
        self.assertEqual(len(codes["reason"]), 64)

    def test_unknown_codes_keep_the_number_instead_of_borrowing_a_label(self) -> None:
        profiles = {"t": {"codes": {"service": ["ServiceA", "ServiceB"]}}}
        for code in (-1, 2):
            with self.subTest(code=code):
                stored = [{"profile_ref": "t", "details": {"service": value}} for value in (0, code, 1)]
                services = [expand_profile(row, profiles)["details"]["service"] for row in stored]
                self.assertEqual(services, ["ServiceA", {"raw_code": code, "decode_error": "out-of-range"}, "ServiceB"])

    def test_limits(self) -> None:
        _, few_rows = self.assert_lossless(rows(63, state=lambda n: STATES[n % 3]))
        self.assertEqual(few_rows, {})
        _, many_values = self.assert_lossless(rows(130, state=lambda n: STATES[n % 3], reason=lambda n: f"reason-{n % 65}"))
        self.assertEqual(set(many_values), {"state"})
        _, short = self.assert_lossless(rows(64, flag=lambda n: ("yes", "no")[n % 2]))
        self.assertEqual(short, {})

    def test_a_real_number_is_never_read_as_an_index(self) -> None:
        for position in (0, 40, 69):
            with self.subTest(position=position):
                stored, codes = self.assert_lossless(rows(70, level=lambda n, at=position: 1 if n == at else STATES[n % 3]))
                self.assertEqual(codes, {})
                self.assertEqual(stored[position]["details"]["level"], 1)

    def test_rows_without_the_label_stay_without_it(self) -> None:
        stored, codes = self.assert_lossless(rows(80, state=lambda n: STATES[n % 3] if n % 4 else None))
        self.assertEqual(codes["state"], [STATES[1], STATES[2], STATES[0]])
        self.assertNotIn("state", stored[0]["details"])

    def test_labels_that_differ_only_in_case_or_spaces_stay_apart(self) -> None:
        variants = ("Deleted", "deleted", "deleted ", "\ub418\uc0b4\ub9b0 \ud30c\uc77c", "")
        self.assert_lossless(rows(70, state=lambda n: variants[n % 5]))

    def test_identity_fields_stay_readable_on_the_row(self) -> None:
        stored, codes = self.assert_lossless(
            rows(70, user_name=lambda n: ("administrator", "guest-user")[n % 2], source_path=lambda n: ("C:/one.db", "C:/two.db")[n % 2])
        )
        self.assertEqual(codes, {})
        self.assertEqual(stored[1]["details"]["user_name"], "guest-user")

    def test_labels_constant_within_one_file_and_coded_across_the_type(self) -> None:
        data = rows(120, state=lambda n: STATES[n % 3] if n >= 40 else STATES[1], detail=lambda n: STATES[(n + 1) % 3])
        for row in data[:40]:
            row["path"] = "C:/shared.db"
        stored, codes = self.assert_lossless(data)
        self.assertEqual(set(codes), {"state", "detail"})
        self.assertNotIn("state", stored[0]["details"])

    def test_nested_blocks_with_holes_and_type_changes(self) -> None:
        """Residues of partly shared lists and objects: empty items, extra keys, 1 against true."""

        def gates(n: int) -> list[dict[str, object]]:
            varying: dict[str, object] = {} if n % 3 == 0 else {"value": n % 2 == 0}
            return [{"id": "#1", "seen": n}, varying, {"id": "#3", "ok": True if n % 2 else 1}, {"id": "#4", "sub": {"a": [], "b": {}}}]

        self.assert_lossless(rows(70, core_accuracy_gates=gates, review_profile=lambda n: {"same": {"x": 1}, **({"extra": n} if n % 2 else {})}))


if __name__ == "__main__":
    unittest.main()
