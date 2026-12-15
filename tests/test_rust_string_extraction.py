"""러스트 문자열 추출이 파이썬 폴백과 같은 결과를 내는지.

``extract_utf16_strings`` 는 인터프리터에서 4 MiB 당 약 4.7 초가 걸렸다 — 같은 바이트의
SHA-256 보다 770 배 비싸다. WMI 저장소(8 MiB) · 스풀러 파일 · hiberfil/pagefile 잔재 ·
원격제어 추적이 전부 이 함수를 지나므로 그 수집기들의 시간 대부분이 여기 있었다.

러스트 엔진이 빌드돼 있으면 그쪽이 돌고, 없으면 파이썬이 돈다. **두 결과가 다르면 같은
증거가 환경에 따라 달라진다.** 이 파일은 그 둘이 바이트 단위로 같은지만 본다.
"""

from __future__ import annotations

import os
import random
import unittest

from rapidtriage.artifacts.windows.system import (
    _extract_ascii_strings_python,
    _extract_utf16_strings_python,
    _string_extraction_native,
    extract_ascii_strings,
    extract_utf16_strings,
)


def mixed_blob(seed: int, target_bytes: int) -> bytes:
    """난수 · ASCII 경로 · UTF-16 URL · 널을 섞은 현실적인 입력."""
    rng = random.Random(seed)
    parts: list[bytes] = []
    total = 0
    index = 0
    while total < target_bytes:
        chunk = bytes(rng.randrange(256) for _ in range(rng.randint(16, 96)))
        path = f"C:\\Users\\alice\\Documents\\report-{index}.docx".encode()
        url = f"https://mail.example.com/thread/{index}".encode("utf-16-le")
        nulls = b"\x00" * rng.randint(1, 7)
        parts.extend((chunk, path, url, nulls))
        total += len(chunk) + len(path) + len(url) + len(nulls)
        index += 1
    return b"".join(parts)


class RustStringExtractionParityTests(unittest.TestCase):
    def test_ascii_matches_the_python_fallback(self) -> None:
        for seed in range(4):
            blob = mixed_blob(seed, 64 * 1024)
            with self.subTest(seed=seed):
                self.assertEqual(extract_ascii_strings(blob), _extract_ascii_strings_python(blob))

    def test_utf16_matches_the_python_fallback(self) -> None:
        for seed in range(4):
            blob = mixed_blob(seed, 64 * 1024)
            with self.subTest(seed=seed):
                self.assertEqual(extract_utf16_strings(blob), _extract_utf16_strings_python(blob))

    def test_edge_inputs_match(self) -> None:
        """빈 입력, 1바이트, 끝에서 끊긴 처리 작업, 최소 길이 경계."""
        cases = [
            b"",
            b"\x00",
            b"a",
            b"abcd",
            b"abcde",
            b"\x00abcde",
            b"abcde\x00",
            # UTF-16 런이 버퍼 끝에서 잘린 경우(마지막 바이트가 홀수로 남는다).
            "report".encode("utf-16-le") + b"\x41",
            # 두 정렬 모두에서 읽히는 구간.
            b"\x00" + "shifted".encode("utf-16-le"),
            bytes(range(256)),
        ]
        for index, blob in enumerate(cases):
            with self.subTest(case=index):
                self.assertEqual(extract_ascii_strings(blob), _extract_ascii_strings_python(blob))
                self.assertEqual(extract_utf16_strings(blob), _extract_utf16_strings_python(blob))

    def test_nonpositive_minimum_is_rejected_before_engine_selection(self) -> None:
        for extract in (extract_ascii_strings, extract_utf16_strings):
            for size in (-1, 0):
                with self.subTest(extract=extract.__name__, size=size):
                    with self.assertRaisesRegex(ValueError, "min_chars must be positive"):
                        extract(b"", min_chars=size)

    def test_min_chars_is_honoured_by_both(self) -> None:
        blob = mixed_blob(11, 32 * 1024)
        for min_chars in (1, 2, 4, 5, 12):
            with self.subTest(min_chars=min_chars):
                self.assertEqual(
                    extract_ascii_strings(blob, min_chars=min_chars),
                    _extract_ascii_strings_python(blob, min_chars=min_chars),
                )
                self.assertEqual(
                    extract_utf16_strings(blob, min_chars=min_chars),
                    _extract_utf16_strings_python(blob, min_chars=min_chars),
                )

    def test_the_switch_forces_the_python_engine(self) -> None:
        """RAPIDTRIAGE_MEMSCAN_ENGINE=python 이면 러스트가 있어도 쓰지 않는다."""
        previous = os.environ.get("RAPIDTRIAGE_MEMSCAN_ENGINE")
        os.environ["RAPIDTRIAGE_MEMSCAN_ENGINE"] = "python"
        try:
            self.assertIsNone(_string_extraction_native())
        finally:
            if previous is None:
                os.environ.pop("RAPIDTRIAGE_MEMSCAN_ENGINE", None)
            else:
                os.environ["RAPIDTRIAGE_MEMSCAN_ENGINE"] = previous


if __name__ == "__main__":
    unittest.main()
