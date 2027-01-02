"""Sorted and filtered artifact pages: order of unusual values, damaged records and bounded scans.

Expected orders are written by hand from the values (RFC 3339 / ISO 8601 instants, integers, IEEE 754 text);
expected filter results are a plain Python selection over the same literal rows.
"""

from __future__ import annotations

import functools
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

try:
    from rapidtriage.api.app import artifact_filter
    from rapidtriage.api.app.artifact_filter import (
        field_matching_records,
        filter_across_kinds,
        filter_artifact_page,
        filter_files_by_category,
        kind_matches,
        parse_field_filters,
    )
    from rapidtriage.api.app.artifact_sort import (
        StaleSortIndex,
        build_sort_index,
        read_rows_at,
        sort_max_records,
    )
    from rapidtriage.api.app.routes_runs import artifact_pages
    from rapidtriage.api.app.row_conditions import MATCH_CACHE
    from tests.test_console_api_review import KIND, ReviewRun

    HAS_FASTAPI = True
except ModuleNotFoundError:  # pragma: no cover - optional dependency
    HAS_FASTAPI = False


ROWS = [
    {"path": f"C:\\증거\\{n}.{'exe' if n % 3 == 0 else 'txt'}", "artifact_type": "t", "details": {"browser": "chrome" if n % 2 else "edge", "event_id": n}}
    for n in range(11)
]
FILES = {
    "candidates": [{"n": 0, "categories": ["documents"]}, {"n": 1, "categories": []}, {"n": 2, "categories": ["images", "documents"]}],
    "inventory": [{"n": 0}, {"n": 1, "categories": ["images"]}, {"n": 2, "categories": []}],
}


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for API tests")
class _RecordsCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)
        artifact_filter._KIND_MATCHES.clear()
        self.addCleanup(artifact_filter._KIND_MATCHES.clear)

    def records(self, name: str, rows: list[object]) -> tuple[dict[str, object], Path]:
        """``(payload, payload path)`` of a JSONL kind; ``bytes`` rows are written as they are."""
        lines = [row if isinstance(row, bytes) else json.dumps(row, ensure_ascii=False).encode() for row in rows]
        (self.dir / f"{name}.jsonl").write_bytes(b"".join(line + b"\n" for line in lines))
        payload = {"records_path": str(self.dir / f"{name}.jsonl"), "record_count": len(rows), "artifacts": []}
        return payload, self.dir / f"{name}.json"


class SortOrderTests(_RecordsCase):
    def test_legacy_line_breaks_keep_the_search_hit_on_its_original_row(self) -> None:
        from rapidtriage.api.app.pagination import paginate_artifact_output
        from rapidtriage.core.artifact_profiles import read_payload_record
        from rapidtriage.core.search_index.build import iter_jsonl_rows

        payload, output = self.records("한글", [ROWS[1], b"{cut", ROWS[0]])
        path = Path(str(payload["records_path"]))
        first, broken, last = path.read_bytes().splitlines()
        path.write_bytes(first + b"\r" + broken + b"\r\n" + last)
        self.assertEqual(list(iter_jsonl_rows(path)), [(0, ROWS[1]), (1, None), (2, ROWS[0])])
        page = paginate_artifact_output(payload, payload_path=output, offset=2, limit=1)
        self.assertEqual(page["artifacts"], [{**ROWS[0], "record_index": 2}])
        self.assertEqual(read_payload_record(payload, 2, payload_path=output), ROWS[0])
        index = build_sort_index(path, "details.event_id", None)
        self.assertEqual(list(read_rows_at(path, index, list(index.order("asc")), None)), [(2, ROWS[0]), (0, ROWS[1])])
        found = kind_matches(("all",), path, None, lambda row: True, 10)
        self.assertEqual(found.read(path, range(2)), [ROWS[1], ROWS[0]])

    def order(self, key: str, values: list[object]) -> tuple[list[int], list[int]]:
        name = key.removeprefix("details.")
        payload, _ = self.records("kind", [{"details": {} if value is None else {name: value}} for value in values])
        index = build_sort_index(Path(str(payload["records_path"])), key, None)
        return list(index.order("asc")), list(index.order("desc"))

    def test_instants_outside_the_filetime_range_and_bare_dates_keep_their_place(self) -> None:
        """2024-01-01 alone is midnight UTC; 1600 precedes the FILETIME epoch; text without a time follows both ways."""
        values = [
            "2024-01-01T00:00:00.0000001Z",  # WHY: timestamp 100 ns after midnight
            "2024-01-01",
            "1600-12-31T23:59:59Z",
            "2024-01-01T08:59:59+09:00",  # WHY: 2023-12-31T23:59:59 in UTC
            "no time",
            None,
            "2023-12-31T20:00:00-05:00",  # WHY: 01:00 UTC on 2024-01-01
        ]
        ascending, descending = self.order("timestamp", values)
        self.assertEqual(ascending, [2, 3, 1, 0, 6, 4, 5])
        self.assertEqual(descending, [6, 0, 1, 3, 2, 4, 5])

    def test_numbers_written_differently_compare_by_value(self) -> None:
        values = ["0x10", 15, "9", "1e1", -1, "", float(2**53), 2**53 + 1, "1e999"]
        ascending, descending = self.order("details.n", values)
        self.assertEqual(ascending, [4, 2, 3, 1, 0, 6, 7, 5, 8])
        self.assertEqual(descending, [7, 6, 0, 1, 3, 2, 4, 5, 8])

    def test_one_word_turns_the_column_into_text_with_booleans_spelled_out(self) -> None:
        ascending, _ = self.order("details.n", ["Zeta", True, 10, 9, "alpha", False])
        self.assertEqual(ascending, [2, 3, 4, 5, 1, 0])

    def test_rows_of_a_rewritten_file_are_refused_not_served_at_old_offsets(self) -> None:
        payload, _ = self.records("kind", [{"id": n, "details": {"n": n}} for n in range(3)])
        path = Path(str(payload["records_path"]))
        index = build_sort_index(path, "details.n", None)
        self.assertEqual([row["id"] for _, row in read_rows_at(path, index, [2, 0], None)], [2, 0])
        for name, damage in (("cut", path.read_bytes()[:-8]), ("shifted", b" " * 5 + path.read_bytes()[:-5]), ("empty", b"")):
            path.write_bytes(damage)
            with self.subTest(name), self.assertRaises(StaleSortIndex):
                list(read_rows_at(path, index, [2, 1], None))

    def test_damaged_record_is_listed_last_and_has_no_row(self) -> None:
        payload, _ = self.records("kind", [{"id": "b", "details": {"n": 2}}, b'{"id": "cut', {"id": "a", "details": {"n": 1}}])
        path = Path(str(payload["records_path"]))
        index = build_sort_index(path, "details.n", None)
        self.assertEqual((list(index.order("asc")), list(index.order("desc"))), ([2, 0, 1], [0, 2, 1]))
        self.assertEqual([(n, row["id"]) for n, row in read_rows_at(path, index, [2, 0, 1], None)], [(2, "a"), (0, "b")])

    def test_a_wrong_record_limit_setting_keeps_the_built_in_limit(self) -> None:
        for raw, limit in (("abc", 5_000_000), ("", 5_000_000), ("7", 7), ("-3", 1)):
            with self.subTest(raw), mock.patch.dict(os.environ, {"RAPIDTRIAGE_SORT_MAX_RECORDS": raw}):
                self.assertEqual(sort_max_records(), limit)


class FilterPageTests(_RecordsCase):
    def test_field_filter_reads_details_before_the_top_level_and_matches_exactly(self) -> None:
        rows = [
            {"browser": "chrome", "details": {"browser": "edge"}},
            {"browser": "chrome", "details": {}},
            {"browser": "chrome", "details": {"browser": ""}},
            {"details": {"browser": "chrome-beta"}},
            b"{damaged",
            {"details": {"browser": "chrome"}},
            {"details": None},
        ]
        payload, path = self.records("kind", rows)
        fields = parse_field_filters({"browser": ["chrome"], "service": []})
        self.assertEqual(field_matching_records(payload, payload_path=path, fields=fields), {1, 2, 5})
        numeric = parse_field_filters({"event_id": ["10"]})
        payload, path = self.records("events", ROWS)
        self.assertEqual(field_matching_records(payload, payload_path=path, fields=numeric), {10})
        for values in ({"hostname": ["x"]}, {"browser": [" "]}, {"browser": ["a\x00b"]}, {"browser": ["x"] * 33}):
            with self.subTest(values), self.assertRaises(ValueError):
                parse_field_filters(values)

    def test_a_sorted_filter_that_stops_at_its_cap_gives_no_exact_total(self) -> None:
        """Field filters are scanned for each page; row conditions are cached between pages. Both must say so."""
        rows = [{"path": str(n), "details": {"browser": "c", "timestamp": f"2024-01-0{n + 1}T00:00:00Z"}} for n in range(6)]
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        run = ReviewRun(Path(temp.name), timeline=b'{"events":[]}', files=b"{}", jsonl=b"".join(json.dumps(row).encode() + b"\n" for row in rows))
        self.addCleanup(run.client.close)

        def page(query: str) -> dict:
            for _ in range(200):
                found = run.get("artifacts", f"kind={KIND}&sort=timestamp&{query}")[1]["artifacts"][KIND]
                if found["sort"]["status"] != "building":
                    return found
                time.sleep(0.05)
            raise AssertionError("sort index never ready")

        for query in ("browser=c", "from=2024-01-01T00:00:00Z"):
            for cap, matched in ((6, 6), (3, None)):
                MATCH_CACHE.clear()
                scan = functools.partial(field_matching_records, scan_cap=cap)
                with mock.patch.object(artifact_pages, "field_matching_records", scan):
                    for offset in (0, 2):
                        with self.subTest(query, cap=cap, offset=offset):
                            found = page(f"{query}&limit=2&offset={offset}")
                            self.assertEqual([row["path"] for row in found["artifacts"]], [str(n) for n in range(offset, min(offset + 2, cap))])
                            pagination = found["pagination"]
                            self.assertEqual((found["matched"], pagination["total"]), (matched, matched))
                            self.assertEqual(pagination.get("truncated", False), matched is None)

    def test_cached_and_streamed_pages_hold_the_same_rows(self) -> None:
        payload, path = self.records("kind", [*ROWS[:4], b"{cut", *ROWS[4:]])
        expected = [0, 3, 7, 10]  # WHY: the damaged source record holds index 4
        for limit in (1, 2, 4, 9):
            for offset in range(6):
                pages = [
                    filter_artifact_page(payload, payload_path=path, path_contains="증거\\", offset=offset, limit=limit,
                                         row_filter=lambda row: str(row["path"]).endswith("exe"), match_cache_key=key)
                    for key in (None, ("exe",), ("exe",))
                ]
                with self.subTest(offset=offset, limit=limit):
                    window = expected[offset:offset + limit]
                    self.assertEqual([row["record_index"] for row in pages[0]["artifacts"]], window)
                    self.assertEqual(pages[0]["pagination"]["has_more"], offset + limit < 4)
                    self.assertEqual(pages[0], pages[1])
                    self.assertEqual(pages[0], pages[2])

    def test_a_rewritten_kind_is_scanned_again(self) -> None:
        payload, path = self.records("kind", ROWS)
        request = {"payload_path": path, "path_contains": ".exe", "offset": 0, "limit": 50, "match_cache_key": ("k",)}
        self.assertEqual(len(filter_artifact_page(payload, **request)["artifacts"]), 4)
        self.records("kind", [{"path": "new.exe"}, *ROWS[1:3]])
        self.assertEqual([row["path"] for row in filter_artifact_page(payload, **request)["artifacts"]], ["new.exe"])

    def test_offsets_of_the_old_file_are_never_read_from_the_new_one(self) -> None:
        """The kind can be replaced between its scan and the page read."""
        payload, _ = self.records("kind", ROWS)
        path = Path(str(payload["records_path"]))
        found = kind_matches(("k",), path, None, lambda row: str(row["path"]).endswith("exe"), 100)
        self.assertEqual([row["details"]["event_id"] for row in found.read(path, range(1, 3))], [3, 6])
        # WHY: same line lengths: every old offset still starts a readable, but different, record.
        self.records("kind", [{**row, "path": str(row["path"]).replace("증거", "다른")} for row in ROWS] + ROWS)
        self.assertIsNone(found.read(path, range(1, 3)))

    def test_all_kinds_pager_returns_every_match_once_within_its_scan_budget(self) -> None:
        kinds = {"a": ROWS[:5], "b": [{"path": "none", "details": {}}], "c": ROWS[5:]}
        sources = [(name, *self.records(name, rows)) for name, rows in kinds.items()]
        expected = [[name, n] for name, rows in kinds.items() for n, row in enumerate(rows) if row["path"].endswith(".exe")]
        for limit, cap in ((1, 100), (2, 3), (3, 1), (50, 4)):
            with self.subTest(limit=limit, cap=cap):
                seen: list[list[object]] = []
                after = None
                for _ in range(40):
                    page = filter_across_kinds(sources, path_contains=".exe", artifact_types=None, offset=0, limit=limit, after=after, scan_cap=cap)
                    state = page["cross_kind"]
                    self.assertLessEqual(state["scanned"], cap)
                    for name, index in state["order"]:
                        row = next(r for r in page["artifacts"][name]["artifacts"] if r["record_index"] == index)
                        self.assertEqual(row["path"], kinds[name][index]["path"])
                    seen += state["order"]
                    after = state["next_after"]
                    if after is None:
                        break
                    self.assertIsNone(state["matched"])
                self.assertEqual((seen, after, state["matched"]), (expected, None, len(expected)))

    def test_continuation_must_name_a_kind_and_row_of_this_request(self) -> None:
        sources = [("a", *self.records("a", ROWS))]
        for token in ("z:1:0", "a:x:0", "a:1", ":1:0", "a:-1:0"):
            with self.subTest(token), self.assertRaises(ValueError):
                filter_across_kinds(sources, path_contains=None, artifact_types=None, offset=0, limit=5, after=token)


class FileCategoryTests(_RecordsCase):
    def page(self, categories: list[str], **changes: object) -> dict:
        return filter_files_by_category(FILES, categories, **{"offset": 0, "limit": 0, **changes})

    def test_inventory_rows_without_a_category_are_other_and_candidates_are_not(self) -> None:
        self.assertEqual([row["record_index"] for row in self.page(["other"], collection="inventory")["inventory"]], [0, 2])
        self.assertEqual(self.page(["other"])["candidates"], [])
        page = self.page(["documents"], limit=1, offset=1)
        self.assertEqual([row["record_index"] for row in page["candidates"]], [2])
        self.assertEqual((page["matched"], page["record_count"], page["pagination"]["has_more"]), (2, 3, False))
        self.assertNotIn("inventory", page)

    def test_a_scan_that_stops_early_does_not_claim_a_total(self) -> None:
        page = self.page(["documents"], limit=5, scan_cap=2)
        self.assertEqual([row["record_index"] for row in page["candidates"]], [0])
        self.assertEqual((page["matched"], page["pagination"]["truncated"], page["pagination"]["has_more"]), (None, True, True))
        whole = self.page(["documents"], limit=5, scan_cap=3)
        self.assertEqual((whole["matched"], whole["pagination"]["truncated"]), (2, False))


if __name__ == "__main__":
    unittest.main()
