"""Parity: ESE string scans stop after the first N unique strings (islice).

The old code materialised every printable string of the 8 MiB scan window and
then sliced; the new code stops the lazy scan once the cap is reached.  These
tests keep a verbatim copy of the old expressions and require byte-identical
JSON output on synthetic blobs.
"""

from __future__ import annotations

import json
import random
import sys
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows import ese, srum_ese
from rapidtriage.artifacts.windows.ese import (
    ESE_SCAN_READ_SIZE,
    ESE_SUSPICIOUS_TERMS,
    URL_RE,
    WINDOWS_PATH_RE,
    find_regex_candidates,
    iter_printable_strings,
    read_prefix,
    unique_preserve_order,
)
from rapidtriage.artifacts.windows.srum_ese import (
    iter_printable_string_hits,
    unique_string_hits,
)


def old_build_ese_string_pivots(path: Path, *, max_strings: int = 250) -> dict[str, object]:
    blob = read_prefix(path, ESE_SCAN_READ_SIZE)
    strings = list(unique_preserve_order(iter_printable_strings(blob)))[:max_strings]
    path_candidates = list(unique_preserve_order(find_regex_candidates(strings, WINDOWS_PATH_RE)))[:50]
    url_candidates = list(unique_preserve_order(find_regex_candidates(strings, URL_RE)))[:50]
    suspicious_strings = [
        value
        for value in strings
        if any(term in value.lower() for term in ESE_SUSPICIOUS_TERMS)
    ][:50]
    risk_flags = [f"ese-string:{term}" for term in ESE_SUSPICIOUS_TERMS if any(term in value.lower() for value in strings)]
    return {
        "string_scan_bytes": len(blob),
        "extracted_string_count": len(strings),
        "extracted_strings": strings[:50],
        "path_candidates": path_candidates,
        "url_candidates": url_candidates,
        "suspicious_strings": suspicious_strings,
        "risk_flags": risk_flags,
        "risk_score": min(100, len(risk_flags) * 15),
    }


def old_page_strings(page: bytes, max_strings: int) -> tuple[list[str], list[str], list[str]]:
    strings = list(unique_preserve_order(iter_printable_strings(page)))[:max_strings]
    path_candidates = list(unique_preserve_order(find_regex_candidates(strings, WINDOWS_PATH_RE)))[:10]
    url_candidates = list(unique_preserve_order(find_regex_candidates(strings, URL_RE)))[:10]
    return strings, path_candidates, url_candidates


def synthetic_blob(seed: int, unique_count: int) -> bytes:
    rng = random.Random(seed)
    pieces: list[bytes] = []
    words = [
        "C:\\Windows\\System32\\cmd.exe /c whoami",
        "https://example.invalid/payload.ps1",
        "PowerShell -enc AAAA",
        "\\\\server\\share\\Tools\\CertUtil.exe",
        "NetworkUsage BytesSent=12",
    ]
    for index in range(unique_count):
        text = f"{rng.choice(words)} item{index:05d}"
        if index % 3 == 0:
            pieces.append(text.encode("utf-16le"))
        else:
            pieces.append(text.encode("ascii"))
        if index % 7 == 0:
            pieces.append(b"\x00" + f"  {text}\t ".encode("ascii"))
        pieces.append(bytes([0, 0xFF, rng.randrange(0, 31), 0x80]))
    return b"".join(pieces)


def dumps(value: object) -> str:
    return json.dumps(value, sort_keys=True, default=str)


class EseStringPivotParityTest(unittest.TestCase):
    def test_string_limit_above_platform_maximum(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.edb"
            path.write_bytes(b"first string\x00second string")
            limit = sys.maxsize + 1
            expected = old_build_ese_string_pivots(path, max_strings=limit)
            self.assertGreater(expected["extracted_string_count"], 0)
            self.assertEqual(ese.build_ese_string_pivots(path, max_strings=limit), expected)

    def test_build_ese_string_pivots_matches_full_list_slice(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for seed, unique_count in ((1, 30), (2, 260), (3, 900)):
                path = Path(tmp) / f"db{seed}.edb"
                path.write_bytes(synthetic_blob(seed, unique_count))
                for max_strings in (0, 1, 24, 180, 250, 500, 5000, -3):
                    new = ese.build_ese_string_pivots(path, max_strings=max_strings)
                    old = old_build_ese_string_pivots(path, max_strings=max_strings)
                    self.assertEqual(dumps(new), dumps(old), (seed, max_strings))

    def test_page_sample_matches_full_list_slice(self) -> None:
        for seed, unique_count in ((4, 5), (5, 80)):
            page = synthetic_blob(seed, unique_count)
            for max_strings in (0, 24, 60, -1):
                sample = ese.build_ese_page_sample(
                    page,
                    page_index=1,
                    page_size=len(page),
                    table_markers={"net": ("networkusage", "bytessent")},
                    max_strings=max_strings,
                )
                strings, paths, urls = old_page_strings(page, max_strings)
                self.assertEqual(sample["path_candidates"], paths)
                self.assertEqual(sample["url_candidates"], urls)
                self.assertEqual(ese.take_first(iter(strings), len(strings) + 5), strings)


class SrumStringHitParityTest(unittest.TestCase):
    def test_islice_matches_list_slice_for_string_hits(self) -> None:
        for seed, unique_count in ((6, 50), (7, 399), (8, 400), (9, 1500)):
            blob = synthetic_blob(seed, unique_count)
            old = list(unique_string_hits(iter_printable_string_hits(blob)))[:400]
            new = list(srum_ese.islice(unique_string_hits(iter_printable_string_hits(blob)), 400))
            self.assertEqual(dumps(new), dumps(old), seed)

    def test_analyze_srudb_native_uses_capped_hits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "SRUDB.dat"
            blob = synthetic_blob(10, 1200)
            path.write_bytes(blob)
            result = srum_ese.analyze_srudb_native(path, ese_header={})
            old_hits = list(unique_string_hits(iter_printable_string_hits(blob)))[:400]
            self.assertEqual(result["native_string_hit_count"], len(old_hits))
            self.assertEqual(
                dumps(result["native_srum_table_candidates"]),
                dumps(srum_ese.build_srum_table_candidates(old_hits)),
            )
            self.assertEqual(
                dumps(result["native_srum_row_candidates"]),
                dumps(srum_ese.build_srum_row_candidates(old_hits)),
            )

    def test_a_repeated_string_counts_once_and_pushes_nothing_out(self) -> None:
        repeated = b"".join(b"Repeated  Value\x00" if index % 2 else b"repeated value\x00" for index in range(500))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "SRUDB.dat"
            path.write_bytes(repeated + b"\x00" + "Repeated Value".encode("utf-16-le") + b"\x00\x00\x00" + b"BytesSent\x00")
            result = srum_ese.analyze_srudb_native(path, ese_header={})
        self.assertEqual(result["native_string_hit_count"], 2)
        (network,) = [item for item in result["native_srum_table_candidates"] if item["candidate_strings"] == ["BytesSent"]]
        self.assertEqual(network["source_offsets"], [len(repeated) + 32])


if __name__ == "__main__":
    unittest.main()
