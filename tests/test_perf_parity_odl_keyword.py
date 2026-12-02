"""Parity of the ODL keyword pre-filter (``cloud_sync.LogKeywordScan``) with the per-record ``(?i)`` regex it replaced.

The old filter ran ``LOG_KEYWORD_RE.search(body[start:min(end, start + MAX_LOG_RECORD_BYTES)])`` on every record; the new one
lowercases the body once and walks each keyword's next occurrence. Both must select exactly the same records.
"""

from __future__ import annotations

import json
import random
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts import cloud_sync
from rapidtriage.artifacts.cloud_sync import (
    MAX_LOG_RECORD_BYTES,
    ODL_RECORD_SIGNATURE,
    CloudSyncClientsProvider,
    LogKeywordScan,
    odl_record_spans,
)
from tests.cloud_sync_fixtures import (
    BASE_MS,
    appdata_local,
    build_onedrive,
    odl_file,
    odl_record,
)

# Verbatim copy of the former pattern.
OLD_LOG_KEYWORD_RE = re.compile(rb"(?i)upload|download|hydrat|delete|recycle|rename|move|shar(?:e|ing)")


class OldLogKeywordScan:
    """The former per-record regex search behind the new interface (``record = body[start:limit]``)."""

    def __init__(self, body: bytes) -> None:
        self.body = body

    def hit(self, start: int, limit: int) -> bool:
        return OLD_LOG_KEYWORD_RE.search(self.body[start:limit]) is not None


def old_hits(body: bytes, cap: int) -> list[int]:
    return [start for start, end in odl_record_spans(body) if OLD_LOG_KEYWORD_RE.search(body[start : min(end, start + cap)])]


def new_hits(body: bytes, cap: int) -> list[int]:
    scan = LogKeywordScan(body)
    return [start for start, end in odl_record_spans(body) if scan.hit(start, min(end, start + cap))]


KEYWORDS = (b"upload", b"download", b"hydrat", b"delete", b"recycle", b"rename", b"move", b"share", b"sharing")
NEAR_MISSES = (b"uploa", b"ownload", b"hydra", b"delet", b"recycl", b"renam", b"mov", b"shar", b"sharin", b"sharng", b"shared")
# Non-ASCII look-alikes: UTF-8 long s (folds to "s" only in str regexes), Kelvin sign, dotted I, Latin-1 bytes, UTF-16LE text.
NON_ASCII = ("ſhare".encode(), "\u212aelvin".encode(), "İ".encode(), "MOVE".encode("utf-16-le"), b"\xc0\xdf\xe9\xff", b"\x80\x9f")


def random_case(rng: random.Random, word: bytes) -> bytes:
    return bytes(byte ^ 0x20 if 0x61 <= byte <= 0x7A and rng.random() < 0.5 else byte for byte in word)


def random_body(rng: random.Random) -> bytes:
    parts = [rng.choice((b"", b"prefix-upload-", random_case(rng, rng.choice(KEYWORDS))))]  # bytes before the first record
    for _ in range(rng.randrange(0, 40)):
        parts.append(ODL_RECORD_SIGNATURE)
        for _ in range(rng.randrange(0, 8)):
            kind = rng.random()
            if kind < 0.15:
                parts.append(random_case(rng, rng.choice(KEYWORDS)))
            elif kind < 0.35:
                parts.append(random_case(rng, rng.choice(NEAR_MISSES)))
            elif kind < 0.45:
                parts.append(rng.choice(NON_ASCII))
            elif kind < 0.5:
                parts.append(ODL_RECORD_SIGNATURE[: rng.randrange(1, 8)])  # partial signature, not a boundary
            else:
                parts.append(bytes(rng.randrange(256) for _ in range(rng.randrange(0, 12))))
    return b"".join(parts)


class OdlKeywordParityTests(unittest.TestCase):
    def test_compressed_fixture_is_identical_across_build_times(self) -> None:
        records = [odl_record(BASE_MS, "sync.cpp", "Upload", ["file.txt"])]
        with mock.patch("time.time", return_value=1_700_000_000):
            first = odl_file(records, compressed=True)
        with mock.patch("time.time", return_value=1_700_000_001):
            second = odl_file(records, compressed=True)
        self.assertEqual(first, second)

    def test_every_byte_value_at_every_keyword_position(self) -> None:
        # Case folding: a bytes (?i) regex folds A-Z only, as bytes.lower() does; every other byte must match only itself.
        for keyword in KEYWORDS:
            for upper in (False, True):
                base = keyword.upper() if upper else keyword
                for index in range(len(base)):
                    for value in range(256):
                        record = b"\x00" + base[:index] + bytes([value]) + base[index + 1 :] + b"\xff"
                        with self.subTest(keyword=keyword, upper=upper, index=index, value=value):
                            self.assertEqual(
                                LogKeywordScan(record).hit(0, len(record)), OLD_LOG_KEYWORD_RE.search(record) is not None
                            )

    def test_handcrafted_boundaries_overlaps_and_truncation(self) -> None:
        sig = ODL_RECORD_SIGNATURE
        bodies = [
            b"",
            b"no signature but upload",
            b"UPLOAD before" + sig + b"nothing here" + sig + b"DownLoad",
            sig + b"xxupl" + sig + b"oadxx",  # keyword split by a record boundary: neither record matches
            sig + b"sharing" + sig + b"shareing" + sig + b"sharng" + sig + b"SHARiNG",
            sig + b"downloadupload" + sig + b"removemove" + sig + b"recyclerename",  # adjacent/overlapping keywords
            sig + b"xxxxxxxxxxmove" + sig + b"movexxxxxxxxxx" + sig + b"xxxxx\xc5\xbfhare",
            sig * 5 + b"delete",
            sig + b"hydrat" * 50 + sig + b"a" * 100 + b"Rename",
        ]
        for body in bodies:
            for cap in (0, 1, 8, 9, 12, 14, 15, 16, 17, 18, 20, 22, 24, MAX_LOG_RECORD_BYTES):
                with self.subTest(body=body, cap=cap):
                    self.assertEqual(new_hits(body, cap), old_hits(body, cap))

    def test_random_bodies(self) -> None:
        rng = random.Random(20261201)
        for round_index in range(1500):
            body = random_body(rng)
            cap = rng.choice((rng.randrange(0, 64), MAX_LOG_RECORD_BYTES))
            with self.subTest(round=round_index, cap=cap):
                self.assertEqual(new_hits(body, cap), old_hits(body, cap))

    def test_provider_rows_identical(self) -> None:
        records = [
            odl_record(BASE_MS, "SyncEngineUpload.cpp", "UPLOADFileComplete", ["C:\\Users\\alice\\OneDrive\\a.docx"]),
            odl_record(BASE_MS + 1, "SyncEngine.cpp", "HeartbeatTick", ["state=1"]),
            odl_record(BASE_MS + 2, "SyncEngine.cpp", "SharingChanged", ["C:\\Users\\alice\\OneDrive\\b.xlsx"]),
            odl_record(BASE_MS + 3, "SyncEngine.cpp", "ReNaMeItem", ["C:\\Users\\alice\\OneDrive\\c.txt"], utf16_param="보고서.hwp"),
            odl_record(BASE_MS + 4, "SyncEngine.cpp", "LogStatus", ["state=2"], utf16_param="\u017fhare MOVE"),
            odl_record(BASE_MS + 5, "SyncEngineDownload.cpp", "DownloadFile", ["C:\\Users\\alice\\OneDrive\\d.pdf"]),
            odl_record(BASE_MS + 6, "SyncEngine.cpp", "DeleteItemRecycle", ["C:\\Users\\alice\\OneDrive\\e.png"]),
            odl_record(BASE_MS + 7, "SyncEngine.cpp", "MoveFile", ["C:\\Users\\alice\\OneDrive\\f.zip"], utf16_param="계약서"),
            odl_record(BASE_MS + 8, "SyncEngine.cpp", "HydrationStart", ["C:\\Users\\alice\\OneDrive\\g.mp4"]),
        ]

        def run(scan: type, cap: int) -> str:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                build_onedrive(root)
                logs = appdata_local(root) / "Microsoft" / "OneDrive" / "logs" / "Personal"
                (logs / "SyncEngine-2024-05-03.odl").write_bytes(odl_file(records, compressed=False))
                (logs / "SyncEngine-2024-05-04.odlgz").write_bytes(odl_file(records[::-1], compressed=True))
                with mock.patch.object(cloud_sync, "LogKeywordScan", scan), mock.patch.object(cloud_sync, "MAX_LOG_RECORD_BYTES", cap):
                    provider = CloudSyncClientsProvider()
                    rows = [row.to_dict() for row in provider.collect(root)]
                    return json.dumps([rows, provider.collection_notes], sort_keys=True, default=str).replace(tmp, "<root>")

        for cap in (MAX_LOG_RECORD_BYTES, 60, 72, 80, 90):
            with self.subTest(cap=cap):
                new = run(LogKeywordScan, cap)
                self.assertEqual(new, run(OldLogKeywordScan, cap))
                if cap == MAX_LOG_RECORD_BYTES:
                    self.assertIn("cloud-sync-event", new)


if __name__ == "__main__":
    unittest.main()
