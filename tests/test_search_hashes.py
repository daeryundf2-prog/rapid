"""Hash search (plan §3.2 search/hashes, /api/hash-sets): 10k mixed hashes, NSRL sets, -hashset."""

from __future__ import annotations

import hashlib
import json
import os
import random
import tempfile
import time
import unittest
import zipfile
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
from tests.search_index_fixture import build_fixture_run, write_analysis, write_kind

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


class HiddenFileRowsTests(unittest.TestCase):
    """Hiding a hash list hides every row that stands for one of its files, in each way a search is answered."""

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        env = mock.patch.dict(os.environ, {DATA_DIR_ENV: str(base / "data")})
        env.start()
        self.addCleanup(env.stop)
        fixture = build_fixture_run(base)
        evidence, summary, run = fixture["evidence"], fixture["summary"], fixture["run_dir"]
        good = [str(evidence / f"good{index}.txt") for index in range(6)]
        other, member, message, picture = (str(evidence / name) for name in ("other.txt", "good0.zip::in.txt", "good1.txt.lnk", "good.png"))
        files_path, docs_path = Path(summary["outputs"]["files"]), Path(summary["outputs"]["docs"])
        files, docs = json.loads(files_path.read_text(encoding="utf-8")), json.loads(docs_path.read_text(encoding="utf-8"))
        rows = [{"path": path, "name": Path(path).name, "categories": ["documents"], "hashes": _hashes(path)} for path in (*good, other, picture)]
        files["candidates"].extend(rows)
        docs["candidates"].extend({"path": path, "kind": "txt", "text_status": "ok"} for path in (*good, other, member))
        files_path.write_text(json.dumps(files), encoding="utf-8")
        docs_path.write_text(json.dumps(docs), encoding="utf-8")
        for path in (*good, other):
            Path(path).write_text("hiddenword in a text", encoding="utf-8")
        write_analysis(run, "20251014T000000-bbbbbbbb", "ocr-batch", [
            {"artifact_type": "ocr-batch-row", "path": picture, "details": {"source_path": picture, "text": "hiddenword in a picture"}},
        ])
        summary["outputs"]["artifacts_media-image"] = str(write_kind(run, "media-image", [
            {"artifact_type": "media-image", "path": picture, "details": {"software": "hiddenword", "hashes": {"sha256": _hashes(picture)["sha256"]}}},
        ]))
        summary["outputs"]["artifacts_recent-files"] = str(write_kind(run, "recent-files", [
            {"artifact_type": "recent-shortcut", "path": message, "details": {"target_path": good[1], "description": "hiddenword"}},
            {"artifact_type": "recent-shortcut", "path": good[2], "details": {"description": "hiddenword"}},
        ]))
        build_search_index(run, summary, run_id="hide")
        self.index, self.meta = run / INDEX_FILE_NAME, index_meta(run / INDEX_FILE_NAME)
        self.summary = summary
        self.good, self.other, self.picture = good, other, picture
        # WHY: NSRL lists give MD5 and SHA-1 only; the media row above holds a SHA-256.
        listed = "\n".join(_hashes(path)["md5"] for path in (*good, picture))
        self.hidden = SearchOptions(hide_hashsets=[create_hash_set(name="정상", label="known-good", data=listed.encode())["id"]])

    def query(self, q: str, options: SearchOptions, **request: object) -> dict[str, object]:
        return run_query(
            self.index, self.meta, QueryRequest(q=q, options=options, **request), budget=Budget(15), hashset_resolver=hash_set_path
        )

    def shown(self, q: str, options: SearchOptions, **request: object) -> list[tuple[str, str]]:
        return sorted((str(row["artifact_type"]), Path(str(row["path"]).replace("\\", "/")).name) for row in self.query(q, options, **request)["rows"])

    def test_the_rows_of_a_listed_file_are_hidden_in_every_kind_of_query(self) -> None:
        kept = [("document-txt", "other.txt"), ("recent-shortcut", "good1.txt.lnk"), ("recent-shortcut", "good2.txt")]
        for q in ("hiddenword", "re:/hidden[w]ord/", "hiddenword OR path:*nowhere*"):
            for aggregates in (True, False):
                for collapse in (True, False):
                    with self.subTest(q=q, aggregates=aggregates, collapse=collapse):
                        everything = self.shown(q, SearchOptions(), aggregates=aggregates, collapse=collapse)
                        self.assertEqual(len(everything), 7 + 2 + 2)
                        self.assertEqual(self.shown(q, self.hidden, aggregates=aggregates, collapse=collapse), kept)

    def test_the_total_the_counts_and_the_facets_leave_the_hidden_rows_out(self) -> None:
        incomplete = self.query("hiddenword", self.hidden)["page"]
        self.assertEqual((incomplete["total"], incomplete["total_exact"]), (3, False))

        with zipfile.ZipFile(Path(self.good[0]).with_suffix(".zip"), "w") as archive:
            archive.writestr("in.txt", "membertext")
        build_search_index(self.index.parent, self.summary, run_id="hide")
        self.meta = index_meta(self.index)
        self.assertEqual(self.shown("membertext", self.hidden), [("document-txt", "good0.zip::in.txt")])
        result = self.query("hiddenword", self.hidden)
        self.assertEqual((result["page"]["total"], result["page"]["total_exact"]), (3, True))
        self.assertEqual(sum(item["count"] for item in result["facets"]["collection"]), 3)
        counted = run_count(
            self.index, self.meta, [{"q": "hiddenword"}, {"q": "in:docs hiddenword"}], self.hidden, offset=0, budget=Budget(15),
            hashset_resolver=hash_set_path,
        )
        self.assertEqual([item["count"] for item in counted["items"]], [3, 1])

    def test_paging_gives_each_row_that_is_not_hidden_once(self) -> None:
        for sort in ("relevance", "path"):
            names: list[str] = []
            cursor = None
            while True:
                page = self.query("hiddenword", self.hidden, limit=1, sort=sort, aggregates=False, cursor=cursor)
                names.extend(Path(str(row["path"]).replace("\\", "/")).name for row in page["rows"])
                cursor = page["page"]["next_cursor"]
                if cursor is None:
                    break
            self.assertEqual(sorted(names), ["good1.txt.lnk", "good2.txt", "other.txt"])

    def test_a_document_inside_a_listed_archive_and_the_find_condition_keep_their_rows(self) -> None:
        self.assertEqual(self.shown("path:*good0.zip*", self.hidden), [("document-txt", "good0.zip::in.txt")])
        found = self.shown(f"hashset:{self.hidden.hide_hashsets[0]}", SearchOptions())
        self.assertEqual(found, sorted([("file-candidates", f"good{index}.txt") for index in range(6)] + [("file-candidates", "good.png")]))


class HashOfAnyRowOfTheFileTests(unittest.TestCase):
    """A list hides a whole file whichever of its rows holds the hash; the hash of something inside a file does not."""

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        env = mock.patch.dict(os.environ, {DATA_DIR_ENV: str(base / "data")})
        env.start()
        self.addCleanup(env.stop)
        fixture = build_fixture_run(base)
        evidence, summary, run = fixture["evidence"], fixture["summary"], fixture["run_dir"]
        self.path = {name: str(evidence / name) for name in ("portrait.jpg", "twin.JPG", "twin.jpg", "mail.eml", "app.pf", "pack.zip", "notes.sqlite")}
        files_path, docs_path = Path(summary["outputs"]["files"]), Path(summary["outputs"]["docs"])
        files, docs = json.loads(files_path.read_text(encoding="utf-8")), json.loads(docs_path.read_text(encoding="utf-8"))
        files["inventory"].extend({"path": path, "name": Path(path).name} for path in self.path.values())
        files["inventory"][-2]["hashes"] = _hashes("pack.zip")
        files["inventory"][-3]["hashes"] = {"md5": _hashes("app.pf")["md5"]}
        inside = f"{self.path['pack.zip']}::inner.eml"
        docs["candidates"].extend({"path": path, "kind": "eml", "text_status": "unsupported"} for path in (self.path["mail.eml"], inside))
        files_path.write_text(json.dumps(files), encoding="utf-8")
        docs_path.write_text(json.dumps(docs), encoding="utf-8")

        def row(kind: str, path: str, **details: object) -> dict[str, object]:
            return {"artifact_type": kind, "path": path, "details": {"source_path": path, **details}}

        mail, photo = self.path["mail.eml"], self.path["portrait.jpg"]
        kinds = {
            "media-image": [
                row("media-image", photo, hashes={"sha256": _hashes("photo")["sha256"]}),
                row("media-image", self.path["twin.jpg"], hashes={"sha256": _hashes("twin")["sha256"]}),
            ],
            "email": [
                row("email-message", mail, source_hashes=_hashes("mail")),
                row("email-attachment", mail, source_hashes=_hashes("mail"), sha256=_hashes("attachment")["sha256"], filename="report.pdf"),
                row("email-message", inside, source_hashes={"sha256": _hashes("inner")["sha256"]}),
            ],
            "windows-prefetch": [row("prefetch-file", self.path["app.pf"], source_hashes={"sha256": _hashes("app.pf")["sha256"]})],
            "generic-documents": [
                row("sticky-note", self.path["notes.sqlite"], sha256=_hashes("a note")["sha256"]),
                {**row("document-metadata-risk", self.path["notes.sqlite"], source_hashes=_hashes("elsewhere")), "path": photo},
            ],
        }
        for kind, rows in kinds.items():
            summary["outputs"][f"artifacts_{kind}"] = str(write_kind(run, kind, rows))
        write_analysis(run, "20251014T000000-cccccccc", "ocr-batch", [row("ocr-batch-row", photo, text="scanned")])
        build_search_index(run, summary, run_id="any-row")
        self.index, self.meta = run / INDEX_FILE_NAME, index_meta(run / INDEX_FILE_NAME)

    def left(self, name: str, *digests: str) -> list[str]:
        """The kinds of rows of the file that a list of ``digests`` leaves in the search."""
        options = SearchOptions()
        if digests:
            options = SearchOptions(hide_hashsets=[create_hash_set(name="x", label="known-good", data="\n".join(digests).encode())["id"]])
        shown = []
        for aggregates in (True, False):
            rows = run_query(
                self.index, self.meta, QueryRequest(q=f"path:*{name}*", options=options, aggregates=aggregates), budget=Budget(15),
                hashset_resolver=hash_set_path,
            )["rows"]
            shown.append(sorted(str(row["artifact_type"]) for row in rows if str(row["path"]).endswith(name)))
        self.assertEqual(shown[0], shown[1])
        return shown[0]

    def test_a_hash_that_only_another_row_of_the_file_holds(self) -> None:
        self.assertEqual(self.left("portrait.jpg"), ["document-metadata-risk", "file-inventory", "media-image", "ocr-batch-row"])
        self.assertEqual(self.left("portrait.jpg", _hashes("photo")["sha256"]), [])
        self.assertEqual(self.left("mail.eml"), ["document-eml", "email-attachment", "email-message", "file-inventory"])
        self.assertEqual(self.left("mail.eml", _hashes("mail")["md5"]), [])

    def test_rows_of_a_file_that_hold_different_kinds_of_hash(self) -> None:
        self.assertEqual(self.left("app.pf"), ["file-inventory", "prefetch-file"])
        for algorithm in ("md5", "sha256"):
            self.assertEqual(self.left("app.pf", _hashes("app.pf")[algorithm]), [], algorithm)

    def test_the_hash_of_something_inside_a_file_leaves_the_file(self) -> None:
        self.assertEqual(self.left("mail.eml", _hashes("attachment")["sha256"]), ["document-eml", "email-message", "file-inventory"])
        self.assertEqual(self.left("notes.sqlite", _hashes("a note")["sha256"]), ["file-inventory"])
        self.assertEqual(self.left("pack.zip", _hashes("inner")["sha256"]), ["file-inventory"])
        self.assertEqual(self.left("pack.zip::inner.eml", _hashes("inner")["sha256"]), [])
        self.assertEqual(self.left("pack.zip", _hashes("pack.zip")["sha1"]), [])
        self.assertEqual(self.left("pack.zip::inner.eml", _hashes("pack.zip")["sha1"]), ["document-eml", "email-message"])

    def test_a_row_that_only_names_the_path_does_not_vouch_for_the_file(self) -> None:
        self.assertEqual(self.left("portrait.jpg", _hashes("elsewhere")["sha256"]), ["file-inventory", "media-image", "ocr-batch-row"])

    def test_names_that_differ_in_letter_case_are_two_files(self) -> None:
        self.assertEqual(self.left("twin.jpg", _hashes("twin")["sha256"]), [])
        self.assertEqual(self.left("twin.JPG", _hashes("twin")["sha256"]), ["file-inventory"])


if __name__ == "__main__":
    unittest.main()
