import json
import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.kakaotalk_memory import COLLECTOR_KIND
from rapidtriage.core import kakaotalk_residue_memory as reader
from rapidtriage.core import memscan
from rapidtriage.core.artifact_profiles import iter_payload_records
from rapidtriage.core.run import run_triage_mode

PAGE = 4096


def engines():
    yield memscan.python_engine()
    native, problem = memscan.load_memscan_extension()
    if native is not None:
        yield memscan.MemscanEngine(memscan.RUST, memscan.RUST, module=native, threads=1)
    elif "1" in (
        os.getenv("RAPIDTRIAGE_REQUIRE_NATIVE_ENGINES"),
        os.getenv("RAPIDTRIAGE_REQUIRE_RUST_MEMSCAN"),
    ):
        raise AssertionError(problem)


def truncate(path, size):
    with path.open("r+b") as handle:
        handle.truncate(size)


def truncate_before(read, path, size):
    def shrink_then_read(*args):
        truncate(path, size)
        return read(*args)

    return shrink_then_read


def hibernation_file():
    header = bytearray(PAGE)
    header[:4] = b"HIBR"
    struct.pack_into("<I", header, 0x0C, 0x3E0)
    struct.pack_into("<I", header, 0x18, PAGE)
    struct.pack_into("<Q", header, 0x70, 1)
    struct.pack_into("<Q", header, 0x230, 2)
    for page in (1, 2):
        header.extend(struct.pack("<IQ", (PAGE << 8) | 1, page << 4))
        header.extend(bytes([page]) * PAGE)
    return header


class ResidueShortReadTests(unittest.TestCase):
    def test_raw_shrink_preserves_available_ownership_and_reports_failed_range(self):
        content = bytes(range(251)) * 50
        with tempfile.TemporaryDirectory() as tmp:
            for engine in engines():
                for name in ("pagefile.sys", "swapfile.sys"):
                    # (segment length, size after shrink, offset of the first short read).
                    for length, retained, offset in (
                        (256, 160, 128),
                        (PAGE, 0, 2048),
                        (PAGE, 2048, 2048),
                        (PAGE, 3072, 2048),
                        (PAGE, 5000, 2048),
                        (PAGE, 11264, 8192),
                        (PAGE, len(content), None),
                    ):
                        with self.subTest(engine=engine.active, name=name, retained=retained):
                            path = Path(tmp) / name
                            path.write_bytes(content)
                            statuses = []
                            segments = reader.iter_residue_segments(
                                [path],
                                statuses=statuses,
                                segment_bytes=length,
                                engine=engine,
                            )
                            first = next(segments)
                            truncate(path, retained)
                            owned = bytearray()
                            for segment in [first, *segments]:
                                self.assertEqual(segment.pages[0][1], len(owned))
                                self.assertLessEqual(segment.owned_end, len(segment.data))
                                owned.extend(segment.data[segment.owned_start : segment.owned_end])
                            self.assertEqual(owned, content[: max(first.owned_end, retained)])
                            status = statuses[0].to_dict()
                            if offset is None:
                                self.assertEqual(status["status"], "read")
                                self.assertFalse(status["errors"])
                            else:
                                expected = min(length, len(content) - offset)
                                actual = max(0, retained - offset)
                                self.assertEqual(status["status"], "partial")
                                self.assertEqual(
                                    status["short_read"],
                                    {
                                        "offset": offset,
                                        "expected": expected,
                                        "read": actual,
                                    },
                                )
                                self.assertIn(
                                    f"expected {expected} bytes, read {actual}",
                                    status["errors"][0],
                                )

    def test_hibernation_shrink_after_first_segment_does_not_use_future_sets(self):
        blob = hibernation_file()
        second = 2 * PAGE + 12
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hiberfil.sys"
            for engine in engines():
                with self.subTest(engine=engine.active):
                    path.write_bytes(blob)
                    statuses = []
                    segments = reader.iter_residue_segments([path], statuses=statuses, segment_bytes=PAGE, engine=engine)
                    self.assertEqual(next(segments).pages, [(0, PAGE, 1)])
                    truncate(path, second + 2)
                    self.assertEqual(list(segments), [])
                    status = statuses[0].to_dict()
                    self.assertEqual(status["status"], "partial")
                    self.assertEqual(status["short_read"], {"offset": second, "expected": 4, "read": 2})

    def test_hibernation_shrink_reports_header_descriptor_and_payload_ranges(self):
        blob = hibernation_file()
        second = PAGE * 2 + 12
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hiberfil.sys"
            for engine in engines():
                for retained, offset, expected, read, pages in (
                    (13, 0, PAGE, 13, []),
                    (second + 2, second, 4, 2, [1]),
                    (second + 7, second, 12, 7, [1]),
                    (second + 12 + 32, second + 12, PAGE, 32, [1]),
                ):
                    with self.subTest(engine=engine.active, retained=retained):
                        path.write_bytes(blob)

                        statuses = []
                        with patch.object(
                            reader,
                            "read_hiberfil_header",
                            truncate_before(reader.read_hiberfil_header, path, retained),
                        ):
                            segments = list(
                                reader.iter_residue_segments(
                                    [path],
                                    statuses=statuses,
                                    segment_bytes=4 * PAGE,
                                    engine=engine,
                                )
                            )
                        self.assertEqual([p[2] for segment in segments for p in segment.pages], pages)
                        status = statuses[0].to_dict()
                        self.assertEqual(status["status"], "partial" if pages else "error")
                        self.assertEqual(
                            status["short_read"],
                            {"offset": offset, "expected": expected, "read": read},
                        )

    def test_run_records_source_row_and_audit_when_first_read_is_short(self):
        with tempfile.TemporaryDirectory() as tmp:
            for engine in engines():
                with self.subTest(engine=engine.active):
                    base = Path(tmp) / engine.active
                    root = base / "source"
                    root.mkdir(parents=True)
                    path = root / "pagefile.sys"
                    path.write_bytes(b"x" * (3 * PAGE))
                    output = base / "out"
                    original = (
                        reader.iter_native_segments if engine.active == memscan.RUST else reader.iter_raw_page_segments
                    )

                    with (
                        patch.object(
                            reader,
                            original.__name__,
                            truncate_before(original, path, 0),
                        ),
                        patch.dict(os.environ, {memscan.MEMSCAN_ENGINE_ENV: engine.active}),
                    ):
                        run_triage_mode(root, mode="seizure", read_only=True, output_dir=output)
                    artifacts = output / "artifacts" / f"rapidtriage-artifacts-{COLLECTOR_KIND}.json"
                    payload = json.loads(artifacts.read_text(encoding="utf-8"))
                    row = next(
                        row
                        for row in iter_payload_records(payload, payload_path=artifacts)
                        if row["details"].get("source_kind") == "pagefile"
                    )
                    self.assertEqual(row["details"]["status"], "error")
                    self.assertEqual(
                        row["details"]["short_read"],
                        {"offset": 0, "expected": 3 * PAGE, "read": 0},
                    )
                    self.assertEqual(payload["summary"]["parser_error_reasons"], {"io": 1})
                    self.assertEqual(payload["summary"]["collection_status"], "unreadable-partial")
                    audit = json.loads((output / "rapidtriage-run-audit.json").read_text(encoding="utf-8"))["provenance"]
                    self.assertEqual(audit["options"]["plan_outcome"], "partial")
                    self.assertTrue(
                        any(
                            str(path.resolve()) in note and "expected 12288 bytes, read 0" in note
                            for note in audit["notes"]
                        )
                    )
