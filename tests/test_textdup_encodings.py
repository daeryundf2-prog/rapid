"""Near-duplicate text groups compare what a file says, in the encoding it was written in.

Windows writes text as UTF-16 with a byte order mark (The Unicode Standard, 23.8) and, on a Korean system, in code
page 949; neither is UTF-8.
"""

from __future__ import annotations

import codecs
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.files import run_files_scan

ENGLISH = (
    "The quick brown fox jumps over the lazy dog while five boxing wizards vex the judge",
    "Pack my box with five dozen liquor jugs before the zebra quickly kicked and waved goodbye",
)
KOREAN = "피의자는 압수된 노트북에서 견적서 파일을 삭제하고 회사 서버에 다시 접속하였다"
OTHER_KOREAN = "참고인은 창고에 보관한 상자의 위치와 열쇠를 받은 날짜를 기억하지 못한다고 말했다"


class TextEncodingTests(unittest.TestCase):
    def groups(self, files: dict[str, bytes]) -> list[list[str]]:
        with tempfile.TemporaryDirectory() as temp:
            for name, data in files.items():
                (Path(temp) / name).write_bytes(data)
            payload = run_files_scan(Path(temp), categories=["documents"])
        return [sorted(Path(path).name for path in group["paths"]) for group in payload["fuzzy_text_duplicate_groups"]]

    def test_unrelated_utf16_texts_are_no_duplicates(self) -> None:
        for name, encode in (
            ("byte order mark", lambda text: codecs.BOM_UTF16_LE + text.encode("utf-16-le")),
            ("no mark", lambda text: text.encode("utf-16-le")),
        ):
            with self.subTest(name):
                self.assertEqual(self.groups({f"{i}.txt": encode(text) for i, text in enumerate(ENGLISH)}), [])

    def test_same_text_in_three_encodings_is_one_group(self) -> None:
        files = {
            "ansi.txt": KOREAN.encode("cp949"),
            "unicode.txt": codecs.BOM_UTF16_LE + (KOREAN + ".").encode("utf-16-le"),
            "utf8.txt": (KOREAN + "!").encode("utf-8"),
            "other-ansi.txt": OTHER_KOREAN.encode("cp949"),
        }
        self.assertEqual(self.groups(files), [["ansi.txt", "unicode.txt", "utf8.txt"]])


if __name__ == "__main__":
    unittest.main()


class KoreanEncodingTests(unittest.TestCase):
    def test_bomless_korean_both_byte_orders(self):
        from rapidtriage.core.doc_text.decoding import detect_and_decode_text

        text = "문서 담당에게 인수 서류와 정산 내역을 전달했습니다"
        for encoding in ("utf-16-le", "utf-16-be", "utf-8", "cp949"):
            self.assertEqual(detect_and_decode_text(text.encode(encoding)), (text, encoding))
