"""러스트 바이트 통계가 파이썬 폴백과 **완전히 같은 값**을 내는지.

파일 서명 검사(``collect_signature_mismatch_artifacts``)는 증거 파일 **전부**의 앞 4 KiB 를
``sniff_content_kind`` 에 넘긴다. 그 안에서 바이트를 두 번 훑는다 — 엔트로피용 256칸 히스토그램과
출력 가능 바이트 세기. 인터프리터로 파일당 0.5 ms 쯤이라 70만 개면 CPU 만으로 390초다. 같은
바이트의 SHA-256 보다 67배 비싸다.

러스트 엔진(``rapid-ntfs``)이 빌드돼 있으면 그쪽이 돌고 없으면 파이썬이 돈다. 네이티브 .so 는
gitignore 라 CI 는 파이썬으로 돈다. **두 결과가 다르면 같은 증거의 엔트로피·내용 갈래가 환경에
따라 달라진다.** 이 파일은 그 둘이 비트 단위로 같은지만 본다.

엔트로피의 float 합은 일부러 파이썬에 남겼다. CPython 의 ``sum`` 은 3.12 부터 오차를 보정하고
(Neumaier) 3.10·3.11 은 그냥 더해서, 러스트가 합까지 하면 둘 중 하나와 1e-14 쯤 어긋난다.
러스트는 정수 히스토그램까지만 만든다. 이 테스트는 그 계약도 같이 고정한다.
"""

from __future__ import annotations

import os
import random
import struct
import unittest

from rapidtriage.artifacts.windows.filesystem import (
    _blob_stats_native,
    _byte_entropy_python,
    _looks_like_text_python,
    byte_entropy,
    looks_like_text,
    sniff_content_kind,
)


def same_bits(left: float, right: float) -> bool:
    """0.0 과 -0.0 도 구분한다: 엔트로피는 단일 바이트 파일에서 -0.0 이 나온다."""
    return struct.pack("<d", left) == struct.pack("<d", right)


def sample_of(seed: int, length: int, shape: int) -> bytes:
    """현실적인 앞부분들: 난수 · 텍스트 · 널 · 희소 · UTF-16LE · 고위 바이트."""
    rng = random.Random(seed)
    if shape == 0:
        return bytes(rng.randrange(256) for _ in range(length))
    if shape == 1:
        return bytes(rng.choice(b"abcdefg \t\r\n") for _ in range(length))
    if shape == 2:
        return b"\x00" * length
    if shape == 3:
        return bytes(rng.choice([0, rng.randrange(32, 127)]) for _ in range(length))
    if shape == 4:
        text = "".join(chr(rng.randrange(32, 127)) for _ in range(length))
        # 끝에서 잘린 UTF-16LE: 길이가 홀수면 마지막 코드 단위가 반만 남는다.
        return text.encode("utf-16-le")[:length]
    return bytes(rng.choice([rng.randrange(128, 256), rng.randrange(32, 127)]) for _ in range(length))


# 빈 값 · 1바이트 · 경계 길이(8은 UTF-16 판정의 하한)와 4 KiB 스캔 상한.
LENGTHS = (0, 1, 2, 3, 7, 8, 9, 15, 16, 255, 256, 1000, 4096)
SHAPES = range(6)

EDGE_CASES: tuple[bytes, ...] = (
    b"",
    b"\x00",
    b"a",
    b"\xff",
    b"\xef\xbb\xbf",
    b"\xef\xbb\xbfhello",
    b"\xff\xfeh\x00i\x00",
    b"\xfe\xff\x00h",
    bytes(range(256)),
    b"\x41" * 64,
    # 출력 가능 비율 경계: 97/100 은 텍스트, 96/100 은 아니다.
    b"\x01" * 3 + b"a" * 97,
    b"\x01" * 4 + b"a" * 96,
    # UTF-16LE 판정 경계 바로 아래 길이(7바이트)와 바로 위(8바이트).
    "abc".encode("utf-16-le") + b"\x41",
    "abcd".encode("utf-16-le"),
    # 끝에서 잘린 런.
    "C:\\Users\\alice".encode("utf-16-le")[:-1],
)


class RustBlobStatsParityTests(unittest.TestCase):
    def test_byte_entropy_matches_the_python_fallback(self) -> None:
        for shape in SHAPES:
            for length in LENGTHS:
                sample = sample_of(shape * 31 + length, length, shape)
                with self.subTest(shape=shape, length=length):
                    rust, python = byte_entropy(sample), _byte_entropy_python(sample)
                    self.assertTrue(same_bits(rust, python), f"{rust!r} != {python!r}")

    def test_looks_like_text_matches_the_python_fallback(self) -> None:
        for shape in SHAPES:
            for length in LENGTHS:
                if not length:
                    continue  # 빈 값은 두 쪽 다 파이썬으로 가서 ZeroDivisionError 를 낸다.
                sample = sample_of(shape * 17 + length, length, shape)
                with self.subTest(shape=shape, length=length):
                    self.assertEqual(looks_like_text(sample), _looks_like_text_python(sample))

    def test_edge_inputs_match(self) -> None:
        for index, sample in enumerate(EDGE_CASES):
            with self.subTest(case=index, sample=sample[:16]):
                rust, python = byte_entropy(sample), _byte_entropy_python(sample)
                self.assertTrue(same_bits(rust, python), f"{rust!r} != {python!r}")
                if sample:
                    self.assertEqual(looks_like_text(sample), _looks_like_text_python(sample))

    def test_an_empty_sample_keeps_the_python_behaviour(self) -> None:
        """빈 값: 엔트로피는 0.0, 텍스트 판정은 예전처럼 ZeroDivisionError."""
        self.assertEqual(byte_entropy(b""), 0.0)
        with self.assertRaises(ZeroDivisionError):
            looks_like_text(b"")
        with self.assertRaises(ZeroDivisionError):
            _looks_like_text_python(b"")

    def test_one_repeated_byte_keeps_the_negative_zero(self) -> None:
        """단일 바이트 파일의 엔트로피는 ``-sum(...)`` 때문에 -0.0 이다. 부호까지 같아야 한다."""
        for sample in (b"a", b"\x00" * 4096, b"\x41" * 17):
            with self.subTest(sample=sample[:4]):
                self.assertTrue(same_bits(byte_entropy(sample), _byte_entropy_python(sample)))

    def test_sniff_content_kind_agrees_between_the_engines(self) -> None:
        """두 함수를 쓰는 쪽까지: 갈래·엔트로피·널 비율이 모두 같아야 한다."""
        previous = os.environ.get("RAPIDTRIAGE_NTFS_ENGINE")
        samples = [sample_of(shape * 7 + 3, 4096, shape) for shape in SHAPES]
        samples += [b"MZ\x90\x00" + b"\x00" * 4092, b"%PDF-1.7\n" + b"x" * 100, b""]
        try:
            os.environ["RAPIDTRIAGE_NTFS_ENGINE"] = "python"
            python_results = [sniff_content_kind(sample) for sample in samples]
            os.environ.pop("RAPIDTRIAGE_NTFS_ENGINE")
            rust_results = [sniff_content_kind(sample) for sample in samples]
        finally:
            if previous is None:
                os.environ.pop("RAPIDTRIAGE_NTFS_ENGINE", None)
            else:
                os.environ["RAPIDTRIAGE_NTFS_ENGINE"] = previous
        for index, (left, right) in enumerate(zip(python_results, rust_results)):
            with self.subTest(case=index):
                self.assertEqual(left, right)
                self.assertTrue(same_bits(float(left["entropy"]), float(right["entropy"])))

    def test_the_switch_forces_the_python_engine(self) -> None:
        """RAPIDTRIAGE_NTFS_ENGINE=python 이면 러스트가 빌드돼 있어도 쓰지 않는다."""
        previous = os.environ.get("RAPIDTRIAGE_NTFS_ENGINE")
        os.environ["RAPIDTRIAGE_NTFS_ENGINE"] = "python"
        try:
            self.assertIsNone(_blob_stats_native())
        finally:
            if previous is None:
                os.environ.pop("RAPIDTRIAGE_NTFS_ENGINE", None)
            else:
                os.environ["RAPIDTRIAGE_NTFS_ENGINE"] = previous


class RustBlobStatsEngineTests(unittest.TestCase):
    """빌드가 있을 때만 의미 있는 것들 — 없으면 건너뛴다."""

    def setUp(self) -> None:
        self.native = _blob_stats_native()
        if self.native is None:
            self.skipTest("rapid_ntfs_native 미빌드(scripts/build-native-accel.py --crate rapid-ntfs)")

    def test_the_histogram_is_what_crosses_the_boundary(self) -> None:
        """러스트는 정수 히스토그램까지만 만든다(float 합은 파이썬이 한다)."""
        self.assertFalse(hasattr(self.native, "byte_entropy"))
        counts = self.native.byte_histogram(bytes(range(256)) * 3 + b"\x07\x07")
        self.assertEqual(len(counts), 256)
        self.assertEqual(counts[7], 5)
        self.assertEqual(counts[8], 3)
        self.assertEqual(sum(counts), 256 * 3 + 2)

    def test_the_histogram_matches_a_counted_one(self) -> None:
        for shape in SHAPES:
            sample = sample_of(shape, 4096, shape)
            expected = [0] * 256
            for value in sample:
                expected[value] += 1
            with self.subTest(shape=shape):
                self.assertEqual(list(self.native.byte_histogram(sample)), expected)

    def test_the_build_carries_the_crate_version_the_package_expects(self) -> None:
        from rapidtriage.core import ntfs_native

        self.assertEqual(self.native.engine_version(), ntfs_native.RAPID_NTFS_VERSION)


if __name__ == "__main__":
    unittest.main()
