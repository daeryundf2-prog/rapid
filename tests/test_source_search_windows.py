"""``GET source-search`` over text files too large for the console's text view (byte windows)."""

from __future__ import annotations

import random
import tempfile
import tracemalloc
import unicodedata
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.api.app.runops import build_source_search, text_scan
from tests.test_source_text_redaction import KEY, MASKED

ENCODINGS = {
    "utf-8": ("utf-8", b""),
    "utf-8-bom": ("utf-8", b"\xef\xbb\xbf"),
    "cp949": ("cp949", b""),
    "utf-16-le-bom": ("utf-16-le", b"\xff\xfe"),
    "utf-16-be-bom": ("utf-16-be", b"\xfe\xff"),
    "utf-16-le": ("utf-16-le", b""),
    "utf-16-be": ("utf-16-be", b""),
    "utf-32-le-bom": ("utf-32-le", b"\xff\xfe\x00\x00"),
}


class SourceSearchWindowTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)

    def write(self, name: str, data: bytes) -> Path:
        path = self.directory / name
        path.write_bytes(data)
        return path

    def search_all(
        self, path: Path, keyword: str, *, window: int, step: int, limit: int = 100
    ) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
        """Every hit of ``keyword`` and each response's summary, following the resume tokens to the end."""
        hits: list[dict[str, object]] = []
        summaries: list[dict[str, object]] = []
        token = None
        with patch.object(text_scan, "TEXT_SCAN_STEP_BYTES", step), patch.object(
            text_scan, "SOURCE_TEXT_REDACTION_MARGIN_BYTES", 256
        ):
            while True:
                payload = build_source_search(
                    path, [keyword], limit=limit, context=20, max_plain_text_bytes=window, file_resume_token=token
                )
                self.assertTrue(payload["searchable"], payload["message"])
                hits.extend(payload["matches"])
                summaries.append(payload["summary"])
                token = payload["summary"].get("file_resume_token")
                self.assertEqual(payload["truncated"], bool(token) or len(payload["matches"]) >= limit)
                if token is None:
                    return hits, summaries

    def test_equivalent_terms_share_one_resume_position(self) -> None:
        for codec in ("utf-8", "utf-16", "cp949"):
            text = "결재기록 Blue 결재 BLUE " + "본문 " * 50
            path = self.write("note.txt", text.encode(codec))
            words = ["결재", unicodedata.normalize("NFD", "결재"), "결재기록", "Blue", "BLUE"]
            token = None
            hits = []
            while True:
                page = build_source_search(path, words, max_plain_text_bytes=60, limit=1, file_resume_token=token)
                hits.extend((item["keyword"], item["offset"]) for item in page["matches"])
                token = page["summary"].get("file_resume_token")
                if not token:
                    break
            self.assertEqual([word for word, _ in hits], ["결재", "결재기록", "blue", "결재", "blue"])
            self.assertEqual(len(set(hits)), 5)

    def test_equivalence_follows_the_text_or_byte_matcher(self) -> None:
        terms = ["Straße", "STRASSE"]
        path = self.write("text.txt", "Straße offen\n".encode() * 20)
        for cap in (60, 2000):
            hits = build_source_search(path, terms, max_plain_text_bytes=cap)["matches"]
            self.assertEqual([hit["offset"] for hit in hits].count(0), 1)
        binary = self.write("data.bin", b"\0" * 100 + "straße strasse".encode())
        hits = build_source_search(binary, terms)["matches"]
        self.assertEqual([hit["offset"] for hit in hits], [100, 108])

    def test_hits_are_byte_offsets_of_the_source_at_every_window_border(self) -> None:
        text = "\n".join(f"{index} 가나 Invoice송금내역ABC 똠방 {'나' * (index % 7)}" for index in range(12)) + "\n송금내역"
        for name, (codec, bom) in ENCODINGS.items():
            data = bom + text.encode(codec)
            path = self.write(f"{name}.log", data)
            for keyword in ("송금내역", "invoice송금", "abc 똠"):
                expected = []
                at = text.lower().find(keyword)
                while at >= 0:
                    expected.append(len(bom) + len(text[:at].encode(codec)))
                    at = text.lower().find(keyword, at + len(keyword))
                for window, step in ((5, 1024), (64, 7), (97, 33), (len(data) - 1, 1024)):
                    with self.subTest(encoding=name, keyword=keyword, window=window, step=step):
                        hits, summaries = self.search_all(path, keyword, window=window, step=step)
                        self.assertEqual([hit["offset"] for hit in hits], expected)
                        for hit in hits:
                            raw = data[hit["offset"] : hit["offset"] + hit["byte_length"]]
                            self.assertEqual(raw.decode(codec).lower(), keyword)
                            self.assertIn(keyword, hit["snippet"].lower())
                        self.assertEqual(sum(item["file_undecodable_byte_count"] for item in summaries), 0)
                        self.assertEqual(summaries[-1]["file_scan_end_offset"], len(data))

    def test_result_limit_resumes_after_the_last_hit(self) -> None:
        path = self.write("many.log", ("가송금" * 40).encode("cp949"))
        hits, _summaries = self.search_all(path, "송금", window=150, step=64, limit=3)
        self.assertEqual([hit["offset"] for hit in hits], [2 + 6 * index for index in range(40)])

    def test_random_text_finds_what_a_whole_file_search_finds(self) -> None:
        random.seed(7)
        for _round in range(40):
            codec = random.choice(["utf-8", "cp949", "utf-16-le"])
            bom = b"\xff\xfe" if codec == "utf-16-le" else b""
            text = "".join(random.choice("가각ab B뷁\n") for _index in range(random.randint(60, 200)))
            data = bom + text.encode(codec)
            path = self.write("random.log", data)
            expected = [len(bom) + len(text[:at].encode(codec)) for at in _places(text.lower(), "가각")]
            hits, _summaries = self.search_all(path, "가각", window=random.randint(4, 50), step=random.randint(4, 40))
            self.assertEqual([hit["offset"] for hit in hits], expected, (codec, text))

    def test_response_says_when_the_encoding_is_inferred(self) -> None:
        line = "기록 record\n" * 30
        for name, guessed in (("utf-8", False), ("utf-8-bom", False), ("cp949", True), ("utf-16-le-bom", False)):
            codec, bom = ENCODINGS[name]
            path = self.write("guess.log", bom + line.encode(codec))
            for window in (100, 50_000_000):
                with self.subTest(encoding=name, window=window):
                    summary = build_source_search(path, ["없는말"], max_plain_text_bytes=window)["summary"]
                    self.assertEqual(summary["file_text_encodings"], [codec])
                    self.assertIs(summary["file_text_encoding_guessed"], guessed)
                    self.assertEqual(summary["file_undecodable_byte_count"], 0)
        latin = self.write("ascii.log", ("record " * 30 + "나 " * 30).encode("utf-16-le"))
        self.assertTrue(build_source_search(latin, ["x"], max_plain_text_bytes=100)["summary"]["file_text_encoding_guessed"])

    def test_cp949_after_an_ascii_start_is_found_and_reported_as_inferred(self) -> None:
        start = b"ascii only line\n" * 200
        path = self.write("mixed.log", start + "송금 완료\n".encode("cp949") * 3)
        with patch.object(text_scan, "SOURCE_TEXT_MAX_BYTES", 1024):
            hits, summaries = self.search_all(path, "송금", window=1000, step=500)
        self.assertEqual([hit["offset"] for hit in hits], [len(start) + 10 * index for index in range(3)])
        self.assertFalse(summaries[0]["file_text_encoding_guessed"])
        self.assertEqual(summaries[-1]["file_text_encodings"], ["cp949"])
        self.assertTrue(summaries[-1]["file_text_encoding_guessed"])

    def test_undecodable_bytes_are_counted_and_do_not_shift_later_offsets(self) -> None:
        damaged = "앞부분 ".encode() * 10 + b"\xff\xfe\x81" + " 송금".encode() * 5
        for window in (40, 50_000_000):
            path = self.write("damaged.log", damaged)
            with self.subTest(window=window):
                hits, summaries = self.search_all(path, "송금", window=window, step=4096)
                self.assertEqual(sum(item["file_undecodable_byte_count"] for item in summaries), 3)
                first = [item["file_first_undecodable_offset"] for item in summaries]
                self.assertEqual([value for value in first if value is not None][0], 100)
                if window == 40:
                    self.assertEqual([hit["offset"] for hit in hits], [104 + 7 * index for index in range(5)])
        odd = self.write("odd.log", b"\xff\xfe" + "가나다".encode("utf-16-le") * 20 + b"\x41")
        _hits, summaries = self.search_all(odd, "가", window=50, step=4096)
        self.assertEqual(sum(item["file_undecodable_byte_count"] for item in summaries), 1)
        self.assertEqual(summaries[-1]["file_scan_end_offset"], odd.stat().st_size)

    def test_snippets_are_masked_as_the_text_view_masks_them(self) -> None:
        text = f"{'x ' * 100}\nneedle 앞 {KEY} 뒤 needle\n{'y ' * 100}"
        path = self.write("keys.log", text.encode())
        for step in (4096, 64):
            with self.subTest(step=step):
                hits, _summaries = self.search_all(path, "needle", window=5000 if step == 4096 else 90, step=step)
                self.assertEqual(len(hits), 2)
        with patch.object(text_scan, "TEXT_SCAN_STEP_BYTES", 4096):
            payload = build_source_search(path, ["needle", KEY[:6]], context=80, max_plain_text_bytes=300)
        by_keyword = {hit["keyword"]: hit for hit in payload["matches"]}
        self.assertNotIn(KEY[:6], by_keyword["needle"]["snippet"])
        self.assertIn(MASKED, payload["matches"][0]["snippet"])
        self.assertEqual(by_keyword[KEY[:6]]["snippet"], text_scan.MASKED_HIT_SNIPPET)
        self.assertEqual(by_keyword[KEY[:6]]["offset"], len(text[: text.index(KEY)].encode()))

    def test_small_text_with_another_extension_is_decoded_and_masked(self) -> None:
        path = self.write("script.ps1", f"# 송금 {KEY}\n".encode("cp949"))
        payload = build_source_search(path, ["송금"])
        self.assertEqual(payload["summary"]["match_count"], 1)
        self.assertEqual(payload["matches"][0]["line"], 1)
        self.assertNotIn(KEY, payload["matches"][0]["snippet"])
        self.assertTrue(payload["summary"]["file_text_encoding_guessed"])

    def test_memory_does_not_grow_with_the_file(self) -> None:
        path = self.write("large.log", "송금 기록 line of a large log\n".encode("cp949") * 800_000)
        build_source_search(path, ["없는말"], max_plain_text_bytes=1_000_000)
        tracemalloc.start()
        try:
            payload = build_source_search(path, ["없는말"])
            _current, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertFalse(payload["truncated"])
        self.assertEqual(payload["summary"]["file_scanned_bytes"], path.stat().st_size)
        self.assertLess(peak, 20 * 1024 * 1024)


def _places(text: str, keyword: str) -> list[int]:
    found = []
    at = text.find(keyword)
    while at >= 0:
        found.append(at)
        at = text.find(keyword, at + len(keyword))
    return found


if __name__ == "__main__":
    unittest.main()
