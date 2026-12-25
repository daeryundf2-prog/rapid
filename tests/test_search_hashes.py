"""Hash search (plan §3.2 search/hashes, /api/hash-sets): 10k mixed hashes, NSRL sets, -hashset."""

from __future__ import annotations

import hashlib
import json
import os
import random
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core.search_index.build import build_search_index, index_meta
from rapidtriage.core.search_index.engine import (
    Budget,
    QueryRequest,
    SearchOptions,
    run_count,
    run_hashes,
    run_query,
)
from rapidtriage.core.search_index.hashsets import (
    DATA_DIR_ENV,
    HashSetError,
    create_hash_set,
    delete_hash_set,
    hash_set_path,
    list_hash_sets,
    read_hash_set,
    read_hash_values,
)
from rapidtriage.core.search_index.schema import INDEX_FILE_NAME
from rapidtriage.core.search_index.textutil import normalize_hash
from tests.search_index_fixture import build_fixture_run, write_kind

FILE_COUNT = 5000


def _hashes(seed: str) -> dict[str, str]:
    data = seed.encode("utf-8")
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


class HashSearchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory()
        base = Path(cls.temp.name)
        cls.data_dir = base / "data"
        cls.env = mock.patch.dict(os.environ, {DATA_DIR_ENV: str(cls.data_dir)})
        cls.env.start()
        cls.fixture = build_fixture_run(base)
        run_dir = cls.fixture["run_dir"]
        files_path = Path(cls.fixture["summary"]["outputs"]["files"])
        files = json.loads(files_path.read_text(encoding="utf-8"))
        cls.file_hashes = [_hashes(f"file-{index}") for index in range(FILE_COUNT)]
        for index, hashes in enumerate(cls.file_hashes):
            files["candidates"].append(
                {"path": str(cls.fixture["evidence"] / "bulk" / f"f{index}.bin"), "name": f"f{index}.bin", "size": index, "categories": ["other"], "hashes": hashes}
            )
        files_path.write_text(json.dumps(files, ensure_ascii=False), encoding="utf-8")
        build_search_index(run_dir, cls.fixture["summary"], run_id="hashes")
        cls.index = run_dir / INDEX_FILE_NAME
        cls.meta = index_meta(cls.index)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.env.stop()
        cls.temp.cleanup()

    def query_total(self, q: str, **kwargs: object) -> int:
        result = run_query(self.index, self.meta, QueryRequest(q=q, **kwargs), budget=Budget(15), hashset_resolver=hash_set_path)
        return int(result["page"]["total"])

    def test_ten_thousand_mixed_hashes(self) -> None:
        rng = random.Random(7)
        wanted: list[str] = []
        for index, hashes in enumerate(self.file_hashes):
            wanted.append(hashes[("md5", "sha1", "sha256")[index % 3]])
        wanted.extend(_hashes(f"absent-{index}")[("md5", "sha1", "sha256")[index % 3]] for index in range(FILE_COUNT))
        rng.shuffle(wanted)
        pairs = [normalize_hash(value) for value in wanted]
        started = time.monotonic()
        result = run_hashes(self.index, self.meta, [pair for pair in pairs if pair is not None], budget=Budget(15))
        elapsed = time.monotonic() - started
        self.assertEqual(result["matched_count"], FILE_COUNT)
        self.assertEqual(result["unmatched_count"], FILE_COUNT)
        self.assertLess(elapsed, 10.0)  # plan target 3 s on the real run; loose bound for CI
        sample = result["matched"][0]
        self.assertEqual(sample["docs"][0]["collection"], "files")
        self.assertIn(sample["algorithm"], {"md5", "sha1", "sha256"})

    def test_artifact_analysis_and_indicator_hashes_match(self) -> None:
        exe = self.fixture["exe_hashes"]
        pairs = [normalize_hash(exe["sha256"]), normalize_hash(self.fixture["carve_hash"]), normalize_hash("0000" + exe["sha1"])]
        result = run_hashes(self.index, self.meta, [pair for pair in pairs if pair is not None], budget=Budget(15))
        collections = {row["hash"]: sorted(doc["collection"] for doc in row["docs"]) for row in result["matched"]}
        self.assertEqual(collections[exe["sha256"]], ["files", "indicators"])
        self.assertEqual(collections[self.fixture["carve_hash"]], ["analysis"])
        self.assertEqual(collections[exe["sha1"]], ["files"])  # Amcache-style 0000+SHA1 normalizes

    def test_nsrl_hash_set_and_exclusion(self) -> None:
        exe = self.fixture["exe_hashes"]
        lines = ['"SHA-1","MD5","CRC32","FileName","FileSize","ProductCode","OpSystemCode","SpecialCode"']
        lines.append(f'"{exe["sha1"].upper()}","{exe["md5"].upper()}","0000ABCD","AnyDesk.exe",68,1,"WIN",""')
        for index in range(1, 100):
            hashes = self.file_hashes[index]
            lines.append(f'"{hashes["sha1"].upper()}","{hashes["md5"].upper()}","00000000","f{index}.bin",{index},1,"WIN",""')
        lines.append('"","","00000000","empty.bin",0,1,"WIN",""')
        summary = create_hash_set(name="NSRL 일부", label="known-good", data="\n".join(lines).encode("utf-8"), filename="NSRLFile.txt")
        self.assertEqual(summary["format"], "nsrl-rds-csv")
        self.assertEqual(summary["count_by_algorithm"], {"md5": 100, "sha1": 100})
        self.assertEqual(summary["rejected_count"], 1)
        self.assertEqual(summary["rejected_lines"][0]["line"], 102)
        self.assertEqual(read_hash_set(summary["id"])["name"], "NSRL 일부")
        self.assertIn(summary["id"], [item["id"] for item in list_hash_sets()])
        self.assertEqual(len(read_hash_values(summary["id"])), 200)

        self.assertEqual(self.query_total(f"hashset:{summary['id']}"), 100)
        everything = self.query_total("in:files")
        self.assertEqual(self.query_total(f"in:files -hashset:{summary['id']}"), everything - 100)
        hidden = self.query_total("in:files", options=SearchOptions(hide_hashsets=[summary["id"]]))
        self.assertEqual(hidden, everything - 100)
        by_set = run_hashes(self.index, self.meta, read_hash_values(summary["id"]), budget=Budget(15))
        self.assertEqual(by_set["matched_count"], 200)  # 100 files x (sha1 + md5)

        delete_hash_set(summary["id"])
        self.assertIsNone(hash_set_path(summary["id"]))
        with self.assertRaises(HashSetError) as caught:
            read_hash_set(summary["id"])
        self.assertEqual(caught.exception.status, 404)

    def test_csv_without_a_hash_column_counts_the_lines_it_could_not_read(self) -> None:
        first, second = self.file_hashes[0]["md5"], self.file_hashes[1]["sha256"]
        data = f"a.exe,{first}\nb.exe,{second}\nc.exe,zz\n".encode()
        summary = create_hash_set(name="제목 줄 없음", label="custom", data=data, filename="list.csv")
        self.assertEqual((summary["format"], summary["count_by_algorithm"]), ("csv", {"md5": 1, "sha256": 1}))
        self.assertEqual((summary["rejected_count"], [row["line"] for row in summary["rejected_lines"]]), (1, [3]))

    def test_nsrl_malicious_records_are_not_known_good(self) -> None:
        # WHY: NSRL RDS format, table 2: SpecialCode "M" marks a malicious file; the same hash can also be listed as normal.
        lines = ["SHA-1,MD5,CRC32,FileName,FileSize,ProductCode,OpSystemCode,SpecialCode"]
        for index, code in ((0, ""), (1, "M"), (1, ""), (2, "S")):
            lines.append(f'{self.file_hashes[index]["sha1"]},{self.file_hashes[index]["md5"]},0,f{index}.exe,1,1,WIN,{code}')
        data = "\n".join(lines).encode("utf-8")
        summary = create_hash_set(name="NSRL", label="known-good", data=data, filename="NSRLFile.txt")
        self.assertEqual(summary["count_by_algorithm"], {"md5": 2, "sha1": 2})
        self.assertEqual([(row["line"], "SpecialCode M" in row["reason"]) for row in summary["rejected_lines"]], [(3, True), (4, True)])
        self.assertEqual(self.query_total(f"hashset:{summary['id']}"), 2)
        self.assertEqual(create_hash_set(name="NSRL", label="known-bad", data=data, filename="NSRLFile.txt")["count_by_algorithm"], {"md5": 3, "sha1": 3})

    def test_text_hash_set_rejects_lines(self) -> None:
        text = "# 수사기관 제공 목록\n" + self.file_hashes[0]["sha256"] + "\n" + "not a hash\n\n" + self.file_hashes[1]["md5"].upper() + "  file1\n"
        summary = create_hash_set(name="custom", label="known-bad", data=text.encode("utf-8"))
        self.assertEqual(summary["format"], "text")
        self.assertEqual(summary["count_by_algorithm"], {"md5": 1, "sha256": 1})
        self.assertEqual(summary["rejected_lines"], [{"line": 3, "reason": "해시(MD5·SHA-1·SHA-256 16진수)가 없습니다", "text": "not a hash"}])
        self.assertEqual(self.query_total(f"hashset:{summary['id']}"), 2)

    def test_hash_set_validation(self) -> None:
        with self.assertRaises(HashSetError):
            create_hash_set(name="x", label="weird", data=b"a" * 32)
        with self.assertRaises(HashSetError):
            create_hash_set(name="", label="custom", data=b"a" * 32)
        with self.assertRaises(HashSetError):
            create_hash_set(name="x", label="custom", data=b"nothing here")
        with self.assertRaises(HashSetError) as caught:
            create_hash_set(name="x", label="custom", data=b"0" * (50 * 1024 * 1024 + 1))
        self.assertEqual(caught.exception.status, 413)
        self.assertIsNone(hash_set_path("../../etc/passwd"))


class MediaHashCoverageTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        env = mock.patch.dict(os.environ, {DATA_DIR_ENV: str(base / "data")})
        env.start()
        self.addCleanup(env.stop)
        fixture = build_fixture_run(base)
        self.digest = _hashes("synthetic media")
        rows = [
            {"artifact_type": kind, "path": name, "details": {"hashes": {key: self.digest[key] for key in algorithms}}}
            for kind, name, algorithms in (
                ("media-video", "clip.mp4", ("md5", "sha256")),
                ("media-image-unreadable", "frame.jpg", ("sha256",)),
                ("media-audio", "sound.wav", ("md5", "sha1", "sha256")),
            )
        ]
        summary = fixture["summary"]
        run = fixture["run_dir"]
        summary["outputs"]["artifacts_media-image"] = str(write_kind(run, "media-image", rows))
        timeline_path = Path(summary["outputs"]["timeline"])
        timeline = json.loads(timeline_path.read_bytes())
        for timestamp in ("2025-05-01T00:00:00Z", "2025-05-02T00:00:00Z"):
            timeline["events"].append({"timestamp": timestamp, "source": "artifacts", "details": {
                "source_record": {"output": "artifacts_media-image", "row_index": 0}
            }})
        timeline_path.write_text(json.dumps(timeline), encoding="utf-8")
        build_search_index(run, summary, run_id="coverage")
        self.index = run / INDEX_FILE_NAME
        self.meta = index_meta(self.index)

    def test_direct_lookup_only_warns_for_requested_missing_algorithms(self) -> None:
        for algorithm, count, total in (("sha1", 2, 1), ("md5", 1, 2), ("sha256", 0, 3)):
            with self.subTest(algorithm=algorithm):
                request = QueryRequest(q=f"{algorithm}:{self.digest[algorithm]}")
                result = run_query(self.index, self.meta, request, budget=Budget(15))
                self.assertEqual(result["page"]["total"], total)
                self.assertEqual(result["media_missing_hash_counts"], {algorithm: count} if count else {})
                warnings = result["query"]["parsed"]["warnings"]
                if count:
                    self.assertIn(f"{count}건", " ".join(warnings))
                else:
                    self.assertFalse(warnings)

    def test_hash_set_inclusion_exclusion_and_hiding_report_coverage(self) -> None:
        hashset = create_hash_set(name="synthetic", label="custom", data=self.digest["sha1"].encode())
        term = f"hashset:{hashset['id']}"
        for q, options in ((term, SearchOptions()), (f"in:artifacts -{term}", SearchOptions()),
                           ("in:artifacts", SearchOptions(hide_hashsets=[hashset["id"]]))):
            with self.subTest(q=q):
                result = run_query(self.index, self.meta, QueryRequest(q=q, options=options),
                                   budget=Budget(15), hashset_resolver=hash_set_path)
                self.assertEqual(result["media_missing_hash_counts"], {"sha1": 2})
                self.assertIn("2건", " ".join(result["query"]["parsed"]["warnings"]))

    def test_older_index_without_coverage_metadata_remains_searchable(self) -> None:
        previous_summary = dict(self.meta["summary"])
        previous_summary.pop("media_missing_hash_counts")
        previous_meta = {**self.meta, "summary": previous_summary}
        result = run_hashes(self.index, previous_meta, [("md5", self.digest["md5"])], budget=Budget(15))
        self.assertEqual(result["matched_count"], 1)
        self.assertEqual(result["media_missing_hash_counts"], {"md5": 1})
        self.assertIn("1건", " ".join(result["warnings"]))

    def test_bulk_zero_hits_still_reports_missing_coverage(self) -> None:
        pairs = list(_hashes("absent media").items())
        result = run_hashes(self.index, self.meta, pairs, budget=Budget(15))
        self.assertEqual(result["matched_count"], 0)
        self.assertEqual(result["unmatched_count"], 3)
        self.assertEqual(result["media_missing_hash_counts"], {"md5": 1, "sha1": 2})
        self.assertEqual(len(result["warnings"]), 2)

    def test_count_lookup_warns_even_for_no_matches(self) -> None:
        result = run_count(self.index, self.meta, [{"q": "sha1:" + _hashes("missing")["sha1"]}],
                           SearchOptions(), offset=0, budget=Budget(15))
        item, = result["items"]
        self.assertEqual(item["count"], 0)
        self.assertEqual(item["media_missing_hash_counts"], {"sha1": 2})
        self.assertIn("2건", " ".join(item["warnings"]))


if __name__ == "__main__":
    unittest.main()
