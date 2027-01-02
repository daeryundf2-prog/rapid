"""Search query grammar (plan §3.1) and engine (§3.2 search/query) on the synthetic run."""

from __future__ import annotations

import bisect
import datetime as dt
import json
import random
import re
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from rapidtriage.core.search_index import engine
from rapidtriage.core.search_index.build import build_search_index, index_meta
from rapidtriage.core.search_index.engine import (
    Budget,
    QueryRequest,
    SearchOptions,
    run_count,
    run_query,
)
from rapidtriage.core.search_index.engine.compiler import CompileContext, Compiler
from rapidtriage.core.search_index.engine.values import resolve_time
from rapidtriage.core.search_index.query import (
    MAX_CLAUSES,
    Group,
    Not,
    QueryError,
    Term,
    parse_query,
)
from rapidtriage.core.search_index.regex_guard import analyze_regex
from rapidtriage.core.search_index.schema import INDEX_FILE_NAME, TOKENIZER_TRIGRAM
from rapidtriage.core.search_index.textutil import ms_to_iso
from tests.search_index_fixture import build_fixture_run

try:
    from fastapi import HTTPException

    from rapidtriage.api.app.search_index_service import QueryLimiter

    HAS_FASTAPI = True
except ImportError:  # pragma: no cover
    HAS_FASTAPI = False

S1_QUERIES = [
    "kw:급여대장", "word:급여", "re:/급여\\s*대장/i", "near:(직원, 공제, 5)",
    "time:[2025-05-28 .. 2025-05-30T23:59+09:00]", "time:[-7d .. ref]", "time:2025-05", "around:(artifacts:eventlog/artifacts/0, 5m)",
    "tskind:(event, last_written)", "in:(eventlog, registry)", "type:(eventlog-event)", "actor:bsh", "sid:S-1-5-21-*", "computer:진료실1",
    "afterhours:true", "gap:>=6h", "hash:" + "a" * 64, "md5:" + "b" * 32, "sha1:" + "c" * 40, "sha256:" + "d" * 64,
    "path:*\\Downloads\\*.exe", "ext:(exe, dll)", "extset:(documents, executables)", "size:[1MB .. 10MB]", "size:>=1KB", "deleted:true",
    "mismatch:true", "archive:true", "under:C:\\Users\\bsh\\", "author:김경리", "savedby:박원장", "template:normal*",
    "review:(relevant, needs-review)", "tag:북마크", 'note:"원본 확인"', "bookmark:true", "analysis:20251013T000000-aaaaaaaa",
    "eventid:(4624, 4634, 7045-7050)", "provider:security", "channel:system", "data.LogonType:10", "data.TargetUserName:bs*",
]


class QueryGrammarTests(unittest.TestCase):
    def test_every_s1_field_parses(self) -> None:
        for text in S1_QUERIES:
            with self.subTest(text=text):
                parsed = parse_query(text)
                self.assertEqual(len(parsed.terms), 1)
                clause = parsed.clauses()[0]
                self.assertTrue(clause["chip"])
                self.assertFalse(clause["negated"])

    def test_precedence_parentheses_and_not(self) -> None:
        root = parse_query("a OR b c").root
        assert isinstance(root, Group)
        self.assertEqual(root.op, "OR")
        self.assertIsInstance(root.children[1], Group)
        self.assertEqual(root.children[1].op, "AND")
        root = parse_query("(a OR b) AND NOT c -d").root
        assert isinstance(root, Group)
        self.assertEqual(root.op, "AND")
        self.assertIsInstance(root.children[0], Group)
        self.assertIsInstance(root.children[1], Not)
        self.assertIsInstance(root.children[2], Not)
        clauses = parse_query("x -hashset:hs-0123456789ab").clauses()
        self.assertEqual([(c["field"], c["negated"]) for c in clauses], [("kw", False), ("hashset", True)])
        self.assertEqual([c["negated"] for c in parse_query("-a -b").clauses()], [True, True])

    def test_bare_values_and_unknown_fields_stay_keywords(self) -> None:
        terms = parse_query("C:\\Users\\bsh http://x.example/a").terms
        self.assertEqual([(term.field, term.value.text) for term, _neg in terms], [("kw", "C:\\Users\\bsh"), ("kw", "http://x.example/a")])
        term = parse_query('"급여 대장"').terms[0][0]
        self.assertEqual((term.field, term.value.kind, term.value.text), ("kw", "phrase", "급여 대장"))
        term = parse_query("/급여.*대장/").terms[0][0]
        self.assertEqual((term.field, term.value.kind), ("re", "regex"))
        term = parse_query("data.LogonType:10").terms[0][0]
        self.assertEqual(term.field, "data.LogonType")
        self.assertIsInstance(term, Term)

    def assert_error(self, text: str, position: int, fragment: str) -> None:
        with self.assertRaises(QueryError) as caught:
            parse_query(text)
        self.assertEqual(caught.exception.position, position, caught.exception.detail)
        self.assertIn(fragment, caught.exception.detail)
        if position:
            self.assertTrue(caught.exception.detail.startswith(f"질의 {position}번째 글자: "))

    def test_error_positions(self) -> None:
        self.assert_error("(급여", 1, "닫는 괄호가 없습니다")
        self.assert_error('a kw:"abc', 6, "닫는 따옴표가 없습니다")
        self.assert_error("a AND", 3, "AND 뒤에 조건이 없습니다")
        self.assert_error("a OR", 3, "OR 뒤에 조건이 없습니다")
        self.assert_error("a )", 3, "여는 괄호 없이")
        self.assert_error("time:[2025-05-28", 6, "범위를 닫는 ]")
        self.assert_error("time:[2025]", 6, "[시작 .. 끝]")
        self.assert_error("ext:(exe,,dll)", 10, "빈 항목")
        self.assert_error("kw:", 1, "값이 없습니다")
        self.assert_error("()", 1, "빈 괄호")
        self.assert_error("deleted:maybe", 9, "true 또는 false")
        self.assert_error("", 0, "검색어가 비어 있습니다")

    def test_limits(self) -> None:
        self.assert_error("a" * 4001, 0, "질의가 너무 깁니다(최대 4,000자)")
        many = " ".join(f"t{index}" for index in range(MAX_CLAUSES + 1))
        with self.assertRaises(QueryError) as caught:
            parse_query(many)
        self.assertIn("조건이 너무 많습니다(최대 64개)", caught.exception.detail)
        parse_query(" ".join(f"t{index}" for index in range(MAX_CLAUSES)))
        self.assert_error("re:/" + "a" * 513 + "/", 4, "정규식이 너무 깁니다")
        self.assert_error("re:/(a+)+/", 4, "정규식이 너무 복잡합니다")
        self.assert_error("re:/(\\w*)*x/", 4, "정규식이 너무 복잡합니다")
        self.assert_error("re:/(a)\\1/", 4, "정규식이 너무 복잡합니다")
        self.assert_error("re:/[a/", 4, "정규식이 올바르지 않습니다")
        self.assert_error("ip:10.0.0.0/8", 1, "조건은 아직 쓸 수 없습니다")
        self.assert_error("list:patients", 1, "조건은 아직 쓸 수 없습니다")
        self.assert_error("geo:near(37.5, 126.9, 3km)", 1, "조건은 아직 쓸 수 없습니다")
        self.assert_error("NOT gap:>=6h x", 5, "NOT·OR 안에")

    def test_two_char_warning_and_required_literal(self) -> None:
        self.assertEqual(parse_query("급여").warnings, ["2자 이하 검색어는 느립니다"])
        self.assertEqual(analyze_regex("급여\\s*대장").literal, "급여")
        self.assertEqual(analyze_regex("AnyDesk\\.exe").literal, "AnyDesk.exe")
        self.assertEqual(analyze_regex("abcd?ef").literal, "abc")
        self.assertEqual(analyze_regex("foo|barbaz").literal, "")


class TimeBoundTests(unittest.TestCase):
    def test_a_bound_with_milliseconds_is_that_millisecond(self) -> None:
        generator = random.Random(1224)
        for _ in range(5000):
            millis = generator.randrange(-2_000_000_000_000, 4_000_000_000_000)
            text = ms_to_iso(millis).replace("+00:00", "Z")
            for end in (False, True):
                self.assertEqual(resolve_time(text, 0, end=end, tz=dt.timedelta(0), ref_ms=None), millis, text)


class WordFunctionTests(unittest.TestCase):
    def test_word_boundaries(self) -> None:
        self.assertEqual(engine.sx_word("Alpha beta", "alpha"), 1)
        self.assertEqual(engine.sx_word("one\nalpha", "alpha"), 1)
        self.assertEqual(engine.sx_word("가alpha", "alpha"), 0)
        self.assertEqual(engine.sx_word("one .NET!", ".net"), 1)
        self.assertEqual(engine.sx_word("one.NET!", ".net"), 0)
        self.assertEqual(engine.sx_word("one\nalpha", "\nalpha"), 0)

    def test_letter_case_belongs_to_the_word_itself(self) -> None:
        """``Foo`` as a whole word with its case is not in a text that holds ``Foobar`` and ``foo``."""
        for text, word, near in (("Foobar then foo here", 0, 0), ("then Foo here", 1, 1), ("then foo here", 0, 0)):
            with self.subTest(text=text):
                self.assertEqual(engine.sx_word(text, "Foo", 1), word)
                self.assertEqual(engine.sx_near(text, "Foo", "here", 3, 1), 1 if "Foo" in text else near)
                self.assertEqual(engine.sx_word(text, "Foo"), 1)


def reference_near(text: str, left: str, right: str, distance: int) -> int:
    """Word-index definition of near: each phrase maps to the word it starts in (first 1,000 hits)."""
    folded = engine.sql_functions.fold(text)
    starts = [match.start() for match in re.finditer(r"\w+", folded)]
    if not starts:
        return 0

    def positions(needle: str) -> list[int]:
        found: list[int] = []
        index = folded.find(needle)
        while index >= 0 and len(found) < 1000:
            found.append(max(0, bisect.bisect_right(starts, index) - 1))
            index = folded.find(needle, index + 1)
        return found

    right_positions = positions(engine.sql_functions.fold(right))
    return int(any(abs(a - b) <= distance for a in positions(engine.sql_functions.fold(left)) for b in right_positions))


class NearFunctionTests(unittest.TestCase):
    def test_distance_is_counted_in_words_including_boundaries(self) -> None:
        text = "Alpha one two three Beta, then gamma."
        self.assertEqual(engine.sx_near(text, "alpha", "beta", 4), 1)
        self.assertEqual(engine.sx_near(text, "alpha", "beta", 3), 0)
        self.assertEqual(engine.sx_near(text, "beta", "alpha", 4), 1)
        self.assertEqual(engine.sx_near(text, "alpha", "delta", 100), 0)
        self.assertEqual(engine.sx_near("...", ".", ".", 5), 0)
        self.assertEqual(engine.sx_near("직원 급여 공제 내역", "직원", "공제", 2), 1)
        self.assertEqual(engine.sx_near("직원 급여 공제 내역", "직원", "공제", 1), 0)

    def test_matches_the_word_index_definition_on_random_text(self) -> None:
        generator = random.Random(3117)
        alphabet = ["al", "be", "alpha", "beta", "가", "나다", "ß", "SS", ",", " ", "  ", ".", "-", "x1"]
        needles = ["al", "be", "a", "ss", "가", "나", ",", "x1", " ", "zz"]
        for case in range(3000):
            text = "".join(generator.choice(alphabet) + generator.choice(" .,") for _ in range(generator.randint(0, 40)))
            left, right = generator.choice(needles), generator.choice(needles)
            distance = generator.randint(0, 6)
            with self.subTest(case=case, text=text, left=left, right=right, distance=distance):
                self.assertEqual(engine.sx_near(text, left, right, distance), reference_near(text, left, right, distance))

    def test_near_matches_reference_for_random_overlapping_phrases(self) -> None:
        generator = random.Random(1219)
        for case in range(1000):
            # WHY: Sampling at known hit offsets keeps missing phrases from masking distance errors.
            text = "..." + "".join(generator.choices(["aaa", "A", "가", "ß", "_", " ", ".", "\n"], k=40))
            a, b = generator.randrange(len(text)), generator.randrange(len(text))
            left = text[a:a + generator.randint(1, 4)]
            right = text[b:b + generator.randint(1, 4)]
            distance = generator.randint(-1, 3)
            with self.subTest(case=case, text=text, left=left, right=right, distance=distance):
                self.assertEqual(engine.sx_near(text, left, right, distance), reference_near(text, left, right, distance))

    def test_only_the_first_thousand_hits_of_each_phrase_count(self) -> None:
        text = "alpha " * 1000 + "beta " * 1000 + "alpha beta"
        self.assertEqual(engine.sx_near(text, "alpha", "beta", 0), reference_near(text, "alpha", "beta", 0))
        self.assertEqual(engine.sx_near(text, "alpha", "beta", 1), 1)
        self.assertEqual(engine.sx_near("alpha " * 1001 + "beta", "alpha", "beta", 1), 0)


class QueryEngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory()
        cls.fixture = build_fixture_run(Path(cls.temp.name))
        build_search_index(cls.fixture["run_dir"], cls.fixture["summary"], run_id="fixture")
        cls.index = cls.fixture["run_dir"] / INDEX_FILE_NAME
        cls.meta = index_meta(cls.index)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp.cleanup()

    def run_q(self, q: str, **kwargs: object) -> dict:
        budget = kwargs.pop("budget", None) or Budget(15)
        provider = kwargs.pop("review_provider", None)
        resolver = kwargs.pop("hashset_resolver", None)
        return run_query(self.index, self.meta, QueryRequest(q=q, **kwargs), budget=budget, review_provider=provider, hashset_resolver=resolver)

    def total(self, q: str, **kwargs: object) -> int:
        return int(self.run_q(q, **kwargs)["page"]["total"])

    def test_field_totals(self) -> None:
        expected = {
            "급여대장": 4,  # docs, files, generic-documents metadata row, ShellBags path
            "word:급여": 1,
            "re:/급여\\s*대장/": 4,
            "near:(직원, 공제, 5)": 1,
            "SanDisk": 1,
            "AnyDesk.exe": 3,  # file, 7045 ImagePath, indicator URL
            "time:2025-05-28": 4,  # KST day: AnyDesk created, two events, ShellBags access
            "time:[2025-05-28T19:00+09:00 .. 2025-05-28T21:00+09:00]": 4,
            "around:(artifacts:eventlog/artifacts/0, 15m)": 2,
            "around:(artifacts:eventlog/artifacts/0, 1m)": 1,
            "tskind:last_written": 2,
            "tskind:item-accessed": 1,
            "in:docs": 1,
            "in:(eventlog, registry)": 6,
            "type:eventlog-*": 4,
            "actor:bsh": 1,
            "sid:S-1-5-21-*": 2,
            "computer:진료실1": 3,
            "afterhours:true": 1,  # 4624 at 00:00 KST
            "afterhours:false": 6,
            "path:*\\Downloads\\*.exe": 1,
            "under:C:\\Users\\bsh\\Desktop": 5,
            "ext:(txt, exe)": 4,
            "extset:executables": 1,
            "size:[1MB .. 10MB]": 1,
            "size:<100": 1,
            "deleted:true": 1,
            "mismatch:true": 1,
            "archive:true": 0,
            "author:김경리": 2,
            "savedby:박원장": 2,
            "template:normal*": 2,
            "eventid:4624": 3,
            "eventid:(7040-7050)": 1,
            "provider:service": 1,
            "channel:system": 1,
            "eventid:4624 data.LogonType:10": 1,
            "data.TargetUserName:SY*": 1,
            "analysis:20251013T000000-aaaaaaaa": 2,
            "AnyDesk OR SanDisk": 5,
            "NOT SanDisk eventid:4624": 3,
            "eventid:4624 -actor:SYSTEM": 2,
            "(급여대장 OR SanDisk) in:registry": 1,
            "hash:" + self.fixture["exe_hashes"]["sha256"]: 2,
            "md5:" + self.fixture["doc_hashes"]["md5"]: 2,
            "sha256:" + self.fixture["carve_hash"]: 1,
        }
        for q, count in expected.items():
            with self.subTest(q=q):
                self.assertEqual(self.total(q), count)

    def test_eventid_field_scopes_a_bare_number_to_eventlog_rows(self) -> None:
        # WHY: N13 evidence -- a bare numeric keyword (e.g. "4624") matches any row whose text
        # happens to contain it (paths, registry data, media metadata), while "eventid:4624"
        # only matches eventlog rows carrying that event id (build.py's "eventid" search field).
        bare = self.run_q("4624")
        scoped = self.run_q("eventid:4624")
        self.assertGreaterEqual(bare["page"]["total"], scoped["page"]["total"])
        self.assertGreater(scoped["page"]["total"], 0)
        self.assertTrue(all(row["domain"] == "eventlog" for row in scoped["rows"]))
        self.assertEqual(scoped["query"]["parsed"]["clauses"][0]["field"], "eventid")

    def test_rows_shape_snippet_and_collapse(self) -> None:
        result = self.run_q("급여대장", limit=10)
        self.assertEqual(result["query"]["parsed"]["clauses"][0]["field"], "kw")
        row = next(item for item in result["rows"] if item["kind"] == "windows-shellbags")
        self.assertEqual(row["locator"], "/artifacts/0")
        self.assertEqual(row["ts_kinds"], ["item-created", "item-accessed"])
        self.assertEqual(row["matched"], [{"term": "급여대장", "field": "kw"}])
        start, end = row["snippet"]["marks"][0]
        self.assertEqual(row["snippet"]["text"][start:end], "급여대장")
        for key in ("doc_id", "collection", "kind", "locator", "analysis_id", "domain", "artifact_type", "title", "path", "ts", "ts_kind",
                    "ts_kinds", "actor", "computer", "hashes", "snippet", "matched", "fields", "review", "pii", "masked_preview"):
            self.assertIn(key, row)
        self.assertEqual(result["facets"]["domain"][0]["count"] >= 1, True)
        self.assertTrue(result["page"]["total_exact"])
        self.assertEqual(result["index"]["build_id"], self.meta["build_id"])
        expanded = self.run_q("tskind:(item-created, item-accessed)", collapse=False)
        self.assertEqual(expanded["page"]["total"], 2)
        self.assertEqual(self.run_q("tskind:(item-created, item-accessed)")["page"]["total"], 1)

    def test_histogram_gaps_and_after_hours(self) -> None:
        result = self.run_q("time:2025-05-28", collapse=False, view="timeline", histogram="auto")
        histogram = result["histogram"]
        self.assertEqual(sum(bucket["count"] for bucket in histogram["buckets"]), result["page"]["total"])
        self.assertEqual(histogram["tz"], "+09:00")
        self.assertEqual(result["page"]["sort"], "ts")
        times = [row["ts"] for row in result["rows"]]
        self.assertEqual(times, sorted(times))
        gaps = self.run_q("gap:>=6h", collapse=False, histogram="auto")["histogram"]
        self.assertTrue(gaps["gaps"])
        self.assertTrue(all(item["seconds"] >= 6 * 3600 for item in gaps["gaps"]))
        self.assertEqual(gaps["after_hours_count"], 1)
        hourly = self.run_q("time:2025-05-28", collapse=False, histogram="1h")["histogram"]
        self.assertEqual(hourly["bucket_seconds"], 3600)
        self.assertEqual(len(hourly["buckets"]), 24)

    def test_gaps_past_the_limit_are_flagged(self) -> None:
        full = self.run_q("gap:>=6h", collapse=False, histogram="auto")["histogram"]
        self.assertFalse(full["gaps_truncated"])
        with mock.patch.object(engine.aggregates, "MAX_GAPS", len(full["gaps"]) - 1):
            cut = self.run_q("gap:>=6h", collapse=False, histogram="auto")["histogram"]
        self.assertEqual(cut["gaps"], full["gaps"][:-1])
        self.assertTrue(cut["gaps_truncated"])

    def test_data_field_says_letters_outside_a_z_keep_their_case(self) -> None:
        note = "영문자(A~Z)가 아닌 글자는"
        self.assertTrue(any(note in warning for warning in self.run_q("data.TargetUserName:ÉMILE")["query"]["parsed"]["warnings"]))
        self.assertFalse(any(note in warning for warning in self.run_q("data.TargetUserName:SY*")["query"]["parsed"]["warnings"]))

    def test_cursor_round_trip_and_previous_page(self) -> None:
        q = "in:(files, docs, artifacts, indicators, analysis)"
        for collapse, sort in ((True, "relevance"), (False, "ts"), (True, "-ts"), (True, "path")):
            seen: list[int] = []
            cursor = None
            pages: list[dict] = []
            while True:
                result = self.run_q(q, cursor=cursor, limit=3, collapse=collapse, sort=sort)
                pages.append(result)
                seen.extend(row["doc_id"] for row in result["rows"])
                cursor = result["page"]["next_cursor"]
                if cursor is None:
                    break
            total = pages[0]["page"]["total"]
            with self.subTest(collapse=collapse, sort=sort):
                self.assertEqual(len(seen), total)
                self.assertEqual(len(set(seen)), total)
                self.assertIsNone(pages[0]["page"]["previous_cursor"])
                back = self.run_q(q, cursor=pages[1]["page"]["previous_cursor"], limit=3, collapse=collapse, sort=sort)
                self.assertEqual([row["doc_id"] for row in back["rows"]], [row["doc_id"] for row in pages[0]["rows"]])
        first = self.run_q(q, limit=3)
        with self.assertRaises(QueryError) as caught:
            self.run_q("SanDisk", cursor=first["page"]["next_cursor"], limit=3)
        self.assertEqual(caught.exception.detail, "커서가 이 질의에 맞지 않습니다")
        with self.assertRaises(QueryError):
            self.run_q(q, cursor=first["page"]["next_cursor"], limit=3, sort="ts")
        with self.assertRaises(QueryError):
            self.run_q(q, cursor="not-base64!", limit=3)

    def test_sort_cap_falls_back_to_relevance(self) -> None:
        with mock.patch.object(engine.execution, "SORT_TS_CAP", 2):
            result = self.run_q("in:artifacts", sort="ts")
        self.assertEqual(result["page"]["sort"], "relevance")
        self.assertTrue(any("시간순 대신" in warning for warning in result["query"]["parsed"]["warnings"]))

    def test_total_cap(self) -> None:
        with mock.patch.object(engine.session, "TOTAL_CAP", 5), mock.patch.object(engine.execution, "TOTAL_CAP", 5):
            result = self.run_q("in:(files, docs, artifacts, indicators, analysis)", limit=3)
            self.assertFalse(result["page"]["total_exact"])
            self.assertFalse(result["facets"]["exact"])
            seen = [row["doc_id"] for row in result["rows"]]
            cursor = result["page"]["next_cursor"]
            while cursor:
                page = self.run_q("in:(files, docs, artifacts, indicators, analysis)", limit=3, cursor=cursor)
                seen.extend(row["doc_id"] for row in page["rows"])
                cursor = page["page"]["next_cursor"]
        self.assertEqual(len(seen), 19)  # paging continues on the live predicate past the cap

    def test_budget_truncation_and_cancellation(self) -> None:
        result = self.run_q("in:artifacts", budget=Budget(0.0))
        self.assertTrue(result["truncated"])
        self.assertIn("시간 예산", result["truncated_reason"])
        cancel = threading.Event()
        cancel.set()
        result = self.run_q("in:artifacts", budget=Budget(15, cancel))
        self.assertTrue(result["truncated"])
        self.assertIn("클라이언트 연결이 끊겨", result["truncated_reason"])
        self.assertEqual(result["rows"], [])

    def test_two_char_keyword_uses_scan_with_warning(self) -> None:
        result = self.run_q("급여")
        self.assertEqual(result["page"]["total"], 4)
        self.assertIn("2자 이하 검색어는 느립니다", result["query"]["parsed"]["warnings"])
        # LIKE metacharacters are literal text, never wildcards.
        self.assertEqual(self.total("kw:%"), 0)
        self.assertEqual(self.total("kw:_Classes"), 1)  # literal underscore (ShellBags key)
        self.assertEqual(self.total("'; DROP TABLE search_doc; --"), 0)
        self.assertEqual(self.total("SanDisk"), 1)

    def test_options(self) -> None:
        self.assertEqual(self.total("anydesk.com"), 1)
        self.assertEqual(self.total("anydesk.com", options=SearchOptions(case_sensitive=True)), 1)
        self.assertEqual(self.total("ANYDESK.COM", options=SearchOptions(case_sensitive=True)), 0)
        self.assertEqual(self.total("급여", options=SearchOptions(whole_word=True)), 1)
        whole, cased = (SearchOptions(whole_word=True, case_sensitive=value) for value in (False, True))
        self.assertEqual(self.total("successfully", options=cased), self.total("successfully", options=whole))
        self.assertGreater(self.total("near:(account, successfully, 3)", options=SearchOptions(case_sensitive=True)), 0)
        for q in ("SUCCESSFULLY", "near:(ACCOUNT, successfully, 3)"):
            with self.subTest(q=q):
                self.assertGreater(self.total(q, options=whole), 0)
                self.assertEqual(self.total(q, options=cased), 0)
        # In UTC the 00:00 KST logon is 15:00 (not after hours) and two early-morning UTC times are.
        self.assertEqual(self.total("afterhours:true", options=SearchOptions(tz="+00:00")), 2)  # 00:10Z, 01:00Z
        with self.assertRaises(QueryError):
            self.run_q("x", options=SearchOptions(tz="Asia/Seoul"))

    def test_around_validates_locators(self) -> None:
        for q in ("around:(artifacts:eventlog/artifacts/../x, 5m)", "around:(/etc/passwd, 5m)", "around:(artifacts:eventlog/artifacts/999, 5m)", "around:(/artifacts/0, 5m)"):
            with self.subTest(q=q):
                with self.assertRaises(QueryError):
                    self.run_q(q)
        self.assertEqual(self.total("around:(7, 15m)"), 2)  # doc_id form

    def test_review_filters_use_marks(self) -> None:
        marks = [
            {"collection": "artifacts", "kind": "eventlog", "locator": "/artifacts/0", "status": "relevant", "tags": ["북마크"], "note": "원본 확인 필요"},
            {"collection": "files", "kind": "", "locator": "/candidates/1", "status": "needs-review", "tags": [], "note": "", "include_in_report": True},
        ]
        provider = lambda: marks
        self.assertEqual(self.total("review:relevant", review_provider=provider), 1)
        self.assertEqual(self.total("review:(relevant, needs-review)", review_provider=provider), 2)
        self.assertEqual(self.total("review:include-in-report", review_provider=provider), 1)
        self.assertEqual(self.total("bookmark:true", review_provider=provider), 1)
        self.assertEqual(self.total('note:"원본 확인"', review_provider=provider), 1)
        self.assertEqual(self.total("tag:북마크 eventid:4624", review_provider=provider), 1)
        self.assertEqual(self.total("review:unreviewed in:eventlog", review_provider=provider), 3)
        result = self.run_q("review:relevant", review_provider=lambda: None)
        self.assertEqual(result["page"]["total"], 0)
        self.assertIn("케이스 DB가 없어 리뷰 조건과 일치하는 행이 없습니다", result["query"]["parsed"]["warnings"])

    def test_count(self) -> None:
        terms = [{"label": "급여", "q": "급여대장"}, {"label": "bad", "q": "(x"}, {"label": "usb", "q": "SanDisk"}]
        result = run_count(self.index, self.meta, terms, SearchOptions(), offset=0, budget=Budget(15))
        self.assertEqual(result["done"], 3)
        self.assertEqual([item["count"] for item in result["items"]], [4, None, 1])
        self.assertIn("닫는 괄호", result["items"][1]["error"])
        self.assertEqual(result["items"][2]["by_domain"], {"devices": 1})
        self.assertEqual(result["items"][2]["first_ts"], "2025-05-26T21:48:04.000+09:00")
        resumed = run_count(self.index, self.meta, terms, SearchOptions(), offset=2, budget=Budget(15))
        self.assertEqual([item["count"] for item in resumed["items"]], [1])
        stopped = run_count(self.index, self.meta, terms, SearchOptions(), offset=0, budget=Budget(0.0))
        self.assertTrue(stopped["truncated"])
        self.assertLess(stopped["done"], 3)

    def test_count_terms_do_not_share_query_state(self) -> None:
        hashset = Path(self.temp.name) / "count-terms-hide.db"
        with closing(sqlite3.connect(hashset)) as connection:
            connection.execute("CREATE TABLE hash_entry (algorithm TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (algorithm, value)) WITHOUT ROWID")
            connection.execute("INSERT INTO hash_entry VALUES ('sha256', ?)", (self.fixture["exe_hashes"]["sha256"].lower(),))
            connection.commit()
        marks = [{"collection": "artifacts", "kind": "eventlog", "locator": "/artifacts/0", "status": "relevant", "tags": ["북마크"], "note": ""}]
        options = SearchOptions(hide_hashsets=["hs-count-terms"])
        terms = [{"q": q} for q in ("re:/AnyDesk/i", "re:/급여\\s*대장/", "review:relevant", "tag:북마크 OR review:relevant", "AnyDesk")]

        def count(selected: list[dict[str, str]]) -> list[dict[str, object]]:
            return run_count(
                self.index, self.meta, selected, options, offset=0, budget=Budget(15),
                review_provider=lambda: marks, hashset_resolver={"hs-count-terms": hashset}.get,
            )["items"]

        together = count(terms)
        alone = [count([term])[0] for term in terms]
        self.assertEqual([item.get("error") for item in together], [None] * len(terms))
        self.assertEqual([item["count"] for item in together], [item["count"] for item in alone])
        self.assertEqual(alone[1]["count"], 4)

    @unittest.skipUnless(HAS_FASTAPI, "fastapi is required")
    def test_concurrency_limit(self) -> None:
        limiter = QueryLimiter(4)
        with limiter.slot("r"), limiter.slot("r"), limiter.slot("r"), limiter.slot("r"):
            with self.assertRaises(HTTPException) as caught, limiter.slot("r"):
                pass
            self.assertEqual(caught.exception.status_code, 429)
            self.assertEqual(caught.exception.detail, "검색이 너무 많이 실행 중입니다")
            with limiter.slot("other"):
                pass
        with limiter.slot("r"):
            pass

    def test_collapsed_descending_time_shows_the_timestamp_that_ordered_the_group(self) -> None:
        query = "tskind:(item-created, item-accessed, event)"
        rows = self.run_q(query, sort="-ts")["rows"]
        times = [row["ts"] for row in rows]
        self.assertEqual(times, sorted(times, reverse=True))
        shellbag = next(row for row in rows if row["kind"] == "windows-shellbags")
        self.assertEqual((shellbag["ts_kind"], shellbag["ts"]), ("item-accessed", "2025-05-28T10:40:00.000+00:00"))
        self.assertEqual(shellbag["ts_kinds"], ["item-created", "item-accessed"])
        (created,) = self.run_q("tskind:item-created", sort="-ts")["rows"]
        self.assertEqual(created["ts_kind"], "item-created")


class AroundReferenceTimeTests(unittest.TestCase):
    def compile_around(self, times: list[int], q: str) -> tuple[set[int], CompileContext]:
        connection = sqlite3.connect(":memory:")
        self.addCleanup(connection.close)
        connection.execute("CREATE TABLE search_doc (doc_id INTEGER PRIMARY KEY, group_id INTEGER, ts INTEGER, locator TEXT, collection TEXT, kind TEXT)")
        connection.executemany(
            "INSERT INTO search_doc VALUES (?, 1, ?, '/artifacts/0', 'artifacts', 'eventlog')", [(index + 1, ts) for index, ts in enumerate(times)]
        )
        ctx = CompileContext(connection=connection, tokenizer=TOKENIZER_TRIGRAM, tz=dt.timezone.utc, ref_ms=None, options=SearchOptions())
        root = parse_query(q).root
        assert root is not None
        sql, params = Compiler(ctx).compile(root)
        found = {int(row[0]) for row in connection.execute(f"SELECT doc_id FROM search_doc d WHERE {sql}", params)}
        return found, ctx

    def test_every_time_of_the_reference_row_is_searched(self) -> None:
        hour = 3_600_000
        times = [index * hour for index in range(40)]
        for q in ("around:(1, 1m)", "around:(artifacts:eventlog/artifacts/0, 1m)"):
            with self.subTest(q=q):
                found, ctx = self.compile_around(times, q)
                self.assertEqual(found, set(range(1, 41)))
                self.assertEqual(ctx.time_range, (-60_000, 39 * hour + 60_000))
                self.assertFalse(any(warning.startswith("around:") for warning in ctx.warnings))

    def test_spans_past_the_limit_are_named(self) -> None:
        hour = 3_600_000
        with mock.patch.object(engine.compiler, "AROUND_MAX_SPANS", 3):
            found, ctx = self.compile_around([0, 60_000, 5 * hour, 9 * hour, 13 * hour], "around:(1, 5m)")
        self.assertEqual(found, {1, 2, 3, 4})
        self.assertIn("around: 기준 시각 5개의 주변 구간 4개 중 이른 3개 구간만 찾습니다", ctx.warnings)


class FileQueryBoundaryTests(unittest.TestCase):
    def index_files(self, *rows: dict[str, object]) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        fixture = build_fixture_run(Path(temp.name))
        summary = fixture["summary"]
        Path(summary["outputs"]["files"]).write_text(json.dumps({"command": "files", "candidates": rows}), encoding="utf-8")
        build_search_index(fixture["run_dir"], summary, run_id="bounds")
        self.index = fixture["run_dir"] / INDEX_FILE_NAME
        self.meta = index_meta(self.index)

    def files(self, condition: str) -> list[str]:
        result = run_query(self.index, self.meta, QueryRequest(q=f"in:files {condition}"), budget=Budget(15))
        return [row["title"] for row in result["rows"]]

    def test_recorded_day_with_an_offset_matches_the_same_range_as_the_timeline(self) -> None:
        self.index_files(
            dict(path="east.txt", fs_modified_at="20250528", fs_timezone="+09:00"),
            dict(path="island.txt", fs_modified_at="2025-05-28", fs_timezone="+14:00"),
            dict(path="utc.txt", fs_modified_at="2025-05-28", fs_timezone="UTC"),
            dict(path="unknown.txt", fs_modified_at="2025-05-28", fs_timezone="local-unknown"),
        )
        whole = "time:[2025-05-27T15:00Z .. 2025-05-28T14:59Z]"
        for condition, titles, exact in (
            (whole, ["east.txt"], False),
            ("path:east.txt " + whole, ["east.txt"], True),
            ("path:island.txt time:[2025-05-27T10:00Z .. 2025-05-28T09:59Z]", ["island.txt"], True),
            ("path:island.txt NOT time:[2025-05-28T10:00Z .. 2025-06-01T00:00Z]", ["island.txt"], True),
            ("path:east.txt NOT time:2025-05-28T15:00Z", ["east.txt"], True),
            ("path:east.txt time:2025-05-28T12:00Z", [], False),
            ("path:east.txt NOT time:2025-05-28T12:00Z", [], False),
            ("path:utc.txt time:[2025-05-28T00:00Z .. 2025-05-28T23:59Z]", ["utc.txt"], True),
        ):
            with self.subTest(condition=condition):
                q = "in:files " + condition
                result = run_query(self.index, self.meta, QueryRequest(q), budget=Budget(15))
                self.assertEqual([row["title"] for row in result["rows"]], titles)
                self.assertEqual(result["page"]["total_exact"], exact)
                for row in result["rows"]:
                    self.assertIsNone(row["ts"])
                    self.assertEqual(row["ts_wall"], "20250528" if row["title"] == "east.txt" else "2025-05-28")
                item, = run_count(self.index, self.meta, [{"q": q}], SearchOptions(), offset=0, budget=Budget(15))["items"]
                self.assertEqual((item["count"], item["count_exact"]), (len(titles), exact))

    def test_unknown_clocks_are_not_daytime_and_only_affect_relevant_totals(self) -> None:
        self.index_files(
            dict(path="log-day.txt", fs_created_at="2025-05-28T03:00Z"),
            dict(path="log-date.txt", fs_created_at="2025-05-28"),
            dict(path="log-local.txt", fs_created_at="2025-05-28T14:00:00", fs_timezone="local-unknown"),
        )
        cases = [
            ("log NOT afterhours:true", 1, False),
            ("log afterhours:false", 1, False),
            ("log time:2025-05-28", 1, False),
            ("log NOT time:2025-05-28", 0, False),
            ("log-day time:2025-05-28", 1, True),
            ("log time:2025-05", 3, True),
            ("log OR afterhours:true", 3, True),
            ("log NOT re:/date|local/ time:2025-05-28", 1, True),
        ]
        cases = [(f"in:files ({q})", count, exact) for q, count, exact in cases]
        counts = run_count(self.index, self.meta, [{"q": q} for q, _, _ in cases], SearchOptions(), offset=0, budget=Budget(15))
        for (q, count, exact), item in zip(cases, counts["items"], strict=True):
            with self.subTest(q=q):
                result = run_query(self.index, self.meta, QueryRequest(q), budget=Budget(15))
                self.assertEqual((result["page"]["total"], result["page"]["total_exact"]), (count, exact))
                self.assertEqual(result["facets"]["exact"], exact)
                self.assertEqual((item["count"], item["count_exact"]), (count, exact))
                fast = run_query(self.index, self.meta, QueryRequest(q, aggregates=False), budget=Budget(15))
                self.assertEqual(fast["truncated"], not exact)

    def test_exact_count_does_not_recheck_clocks_far_outside_the_window(self) -> None:
        self.index_files(
            dict(path="old.txt", fs_created_at="2022-05-28"),
            dict(path="edge.txt", fs_created_at="2025-05-28"),
            dict(path="new.txt", fs_created_at="2025-05-28T03:00Z"),
        )
        request = QueryRequest("time:2025-05-28 path:new.txt")
        with mock.patch.object(engine.sql_functions, "sx_wall", wraps=engine.sql_functions.sx_wall) as checked:
            result = run_query(self.index, self.meta, request, budget=Budget(15))
        self.assertEqual((result["page"]["total"], result["page"]["total_exact"]), (1, True))
        clocks = {call.args[0] for call in checked.call_args_list}
        self.assertIn("2025-05-28", clocks)
        self.assertNotIn("2022-05-28", clocks)

    def test_count_lookahead_does_not_enter_facets_or_hide_times_on_later_pages(self) -> None:
        self.index_files(*[
            dict(path=f"log{i}.txt", fs_created_at="2025-05-20T10:00Z", fs_modified_at="2025-05-21T10:00Z")
            for i in range(4)
        ])
        with mock.patch.object(engine.session, "TOTAL_CAP", 4), mock.patch.object(engine.execution, "TOTAL_CAP", 4):
            request = QueryRequest("in:files", histogram="1d")
            result = run_query(self.index, self.meta, request, budget=Budget(15))
            item = run_count(self.index, self.meta, [{"q": request.q}], SearchOptions(), offset=0, budget=Budget(15))["items"][0]
        self.assertEqual((result["page"]["total"], item["count"]), (2, 2))
        self.assertEqual(result["facets"]["collection"], [{"key": "files", "count": 2}])
        self.assertEqual([bucket["count"] for bucket in result["histogram"]["buckets"]], [2, 2])
        self.assertEqual([row["ts_kinds"] for row in result["rows"]], [["created", "modified"]] * 4)

    def test_count_lookahead_follows_scan_order_even_when_ids_decrease(self) -> None:
        self.index_files(*[dict(path=f"note{i}.txt") for i in range(4)])
        with engine.session.SearchIndex(self.index, self.meta, budget=Budget(15)) as index, mock.patch.object(engine.session, "TOTAL_CAP", 2):
            db = index.connection
            db.execute("PRAGMA reverse_unordered_selects = ON")
            where = "d.collection = 'files'"
            first = [row[0] for row in db.execute(f"SELECT d.doc_id FROM search_doc d WHERE {where} LIMIT 2")]
            self.assertGreater(first[0], first[1])
            self.assertEqual(index.materialize(where, []), (2, True))
            self.assertCountEqual([row[0] for row in db.execute("SELECT doc_id FROM temp.m")], first)

    def test_size_filter_distinguishes_adjacent_byte_counts_above_2_to_53(self) -> None:
        self.index_files({"path": "small.bin", "size": 2**53}, {"path": "large.bin", "size": 2**53 + 1})
        self.assertEqual(self.files(f"size:{2**53 + 1}"), ["large.bin"])
        self.assertEqual(self.files(f"size:[ .. {2**43}.001KB]"), ["small.bin", "large.bin"])
        with self.assertRaises(QueryError):
            self.files(f"size:>{2**62 + 1}")

    def test_out_of_range_size_does_not_block_the_index_or_become_a_different_size(self) -> None:
        huge = 2**64 - 1
        self.index_files({"path": "overflow.bin", "size": huge}, {"path": "empty.bin", "size": 0})
        self.assertEqual(self.files("size:0"), ["empty.bin"])
        result = run_query(self.index, self.meta, QueryRequest(q="path:overflow.bin"), budget=Budget(15))
        (row,) = result["rows"]
        self.assertIsNone(row["size"])
        self.assertEqual(row["fields"]["size"], huge)
        self.assertEqual(self.meta["summary"]["skipped"]["integer-out-of-range"], 1)


if __name__ == "__main__":
    unittest.main()
