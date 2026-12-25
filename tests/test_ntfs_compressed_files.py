"""NTFS compressed files: the end of each file is decoded, and what cannot be decoded is said, in both engines.

A compression unit is compressed when it ends in a hole (libfsntfs, "Compressed data"). dissect.ntfs stopped before the
hole when the stored clusters were as long as the rest of the file: in the NIST "Hacking Case" 212 of 2,203 compressed
files kept their last unit packed, with the right size and no warning.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import random
import tempfile
import unittest
from collections.abc import Iterator
from pathlib import Path
from unittest.mock import patch

from rapidtriage.api.app.helpers import enrich_summary_counts
from rapidtriage.core import e01_native
from rapidtriage.core.e01.native_extraction import native_recovered_manifest
from rapidtriage.core.e01_extract_engine import (
    E01_CATALOG_FILE_NAME,
    load_extract_extension,
)
from rapidtriage.core.e01_native.ntfs_named_streams import recover_named_streams
from rapidtriage.core.e01_native.ntfs_streams import NtfsMetadataStreams
from rapidtriage.core.run.summary import earlier_extraction_warnings
from tests.ntfs_volume_gen import (
    CLUSTER,
    VolumeBuilder,
    encode_runs,
    lznt1_compress,
    nonresident_attr,
)

UNIT = 16 * CLUSTER


def text(size: int) -> bytes:
    return b"".join(b"line %07d of the evidence\n" % number for number in range(size // 20))[:size]


@unittest.skipIf(e01_native.NTFS is None, "dissect.ntfs is not installed")
class CompressedFileTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp = Path(temp.name)
        self.image = self.temp / "volume.raw"
        self.module, self.problem = load_extract_extension()

    def runs(self) -> Iterator[tuple[dict, Path]]:
        """Each engine's result for ``self.image`` and the folder it wrote."""
        for engine, threads in (("python", 1), *((("rust", 1), ("rust", 4)) if self.module is not None else ())):
            out = self.temp / f"{engine}{threads}"
            environment = {"RAPIDTRIAGE_E01_EXTRACT_ENGINE": engine, "RAPIDTRIAGE_E01_EXTRACT_THREADS": str(threads)}
            with (
                patch.dict(os.environ, environment),
                patch.object(e01_native.extraction, "open_ewf_segments", lambda parts: e01_native.RawMediaHandle(parts[0])),
            ):
                result = e01_native.extract_e01_native(self.image, [self.image], out / "fs", system_dir=out / "system")
            if engine == "rust":
                self.assertEqual(result["extract_engine"]["active"], "rust")
            yield result, out / "fs"

    def catalog(self) -> dict[str, dict]:
        target = self.temp / E01_CATALOG_FILE_NAME
        self.module.catalog([str(self.image)], 0, self.image.stat().st_size, str(target), 2, True, None)
        rows = map(json.loads, target.read_text(encoding="utf-8").splitlines())
        return {row["path"].replace("\\", "/"): row for row in rows}

    def test_the_last_unit_is_decoded_when_its_clusters_are_as_long_as_the_rest_of_the_file(self) -> None:
        builder = VolumeBuilder()
        contents = {
            "one-cluster.txt": b"x" * CLUSTER,
            "second-unit.txt": text(UNIT) + b"y" * CLUSTER,
            "two-clusters.txt": text(3 * UNIT) + b"z" * CLUSTER + os.urandom(CLUSTER - 600) + bytes(600),
            "whole-units.txt": text(2 * UNIT),
        }
        for name, data in contents.items():
            builder.add_file(builder.root, name, data, layout="compressed")
        gone = builder.add_file(builder.root, "gone.txt", contents["second-unit.txt"], layout="compressed", deleted=True)
        contents[f"_deleted_mft/{gone}-gone.txt"] = contents["second-unit.txt"]
        self.image.write_bytes(builder.build_volume())
        for result, tree in self.runs():
            for name, data in contents.items():
                self.assertEqual((tree / name).read_bytes(), data, name)
            self.assertEqual((result["stats"]["undecoded_compressed_files"], result["undecoded_compressed"]), (0, []))
        if self.module is None:
            self.skipTest(self.problem)
        rows = self.catalog()
        for name, data in contents.items():
            self.assertEqual(rows[name]["sha256"], hashlib.sha256(data).hexdigest(), name)
            self.assertNotIn("undecoded_compressed_bytes", rows[name])
        read = self.module.read_cataloged([str(self.image)], 0, self.image.stat().st_size, "second-unit.txt", UNIT - 5, 20)
        self.assertEqual(read, contents["second-unit.txt"][UNIT - 5 : UNIT + 15])

    def test_damage_costs_only_the_part_it_hits_and_is_named(self) -> None:
        builder = VolumeBuilder()
        builder.alloc(300)  # WHY: format: two-byte cluster numbers
        data = text(2 * UNIT + 9_000)
        numbers = {name: builder.add_file(builder.root, name, data, layout="compressed") for name in ("chunk.txt", "cut.txt", "fine.txt")}
        gone = builder.add_file(builder.root, "gone.txt", data, layout="compressed", deleted=True)
        volume = bytearray(builder.build_volume())
        first_unit = lznt1_compress(data[:UNIT])
        starts = [at for at in range(0, len(volume), CLUSTER) if volume.startswith(first_unit, at)]
        self.assertEqual(len(starts), 4)
        # WHY: format: chunk.txt: the second chunk of the first unit starts with a reference to bytes before the chunk.
        second = starts[0] + int.from_bytes(first_unit[:2], "little") % 4096 + 3
        volume[second + 2 : second + 5] = b"\x01\xff\xff"
        # WHY: format: cut.txt: its first unit lies past the end of the volume.
        used = [-(-len(lznt1_compress(data[at : at + UNIT].ljust(UNIT, b"\x00"))) // CLUSTER) for at in range(0, len(data), UNIT)]
        lcn = starts[1] // CLUSTER
        places = [lcn, lcn + used[0], lcn + used[0] + used[1]]
        mapping, moved = (
            encode_runs([run for place, count in zip(at, used, strict=True) for run in ((place, count), (None, 16 - count))])
            for at in (places, [len(volume) // CLUSTER + 5, *places[1:]])
        )
        position = volume.index(mapping)
        self.assertFalse(any(volume[position + len(mapping) : position + len(moved)]))  # WHY: format: room behind the runs
        volume[position : position + len(moved)] = moved
        # WHY: format: gone.txt: other data was written over its first unit.
        volume[starts[3] : starts[3] + CLUSTER] = b"\x00\x01" * (CLUSTER // 2)
        self.image.write_bytes(bytes(volume))

        expected = {
            "chunk.txt": data[:4096] + bytes(4096) + data[8192:],
            "cut.txt": bytes(UNIT) + data[UNIT:],
            "fine.txt": data,
            f"_deleted_mft/{gone}-gone.txt": bytes(UNIT) + data[UNIT:],
        }
        reports = []
        for result, tree in self.runs():
            for name, content in expected.items():
                self.assertEqual((tree / name).read_bytes(), content, name)
            self.assertEqual(result["stats"]["undecoded_compressed_files"], 3)
            reports.append(result["undecoded_compressed"])
            stated = {row["mft_segment"]: (row["source_path"], row["undecoded_bytes"], row["first_undecoded_offset"]) for row in reports[-1]}
            self.assertEqual(
                stated,
                {numbers["chunk.txt"]: ("chunk.txt", 4096, 4096), numbers["cut.txt"]: ("cut.txt", UNIT, 0), gone: (None, UNIT, 0)},
            )
            manifest = native_recovered_manifest(tree, result, [])
            self.assertEqual(manifest["native_undecoded_compressed"], reports[-1])
            (note,) = (text for text in manifest["extraction_notes_ko"] if "압축 파일 3개" in text)
            self.assertIn("(삭제됨) gone.txt", note)
        self.assertEqual(len({json.dumps(rows) for rows in reports}), 1)
        if self.module is not None:
            rows = self.catalog()
            self.assertEqual({name: rows[name].get("undecoded_compressed_bytes") for name in expected}, dict(zip(expected, (4096, UNIT, None, UNIT), strict=True)))
            self.assertEqual(rows["chunk.txt"]["sha256"], hashlib.sha256(expected["chunk.txt"]).hexdigest())

    def test_compressed_alternate_streams_are_recovered_and_damage_is_named(self) -> None:
        builder = VolumeBuilder()
        data = text(UNIT) + b"s" * CLUSTER
        host = builder.add_file(builder.root, "host.txt", b"text", ads={"packed": data})
        original = builder._stream_attrs
        builder._stream_attrs = lambda entry, name, body, layout, instance: original(
            entry, name, body, "compressed" if name == "packed" else layout, instance
        )
        volume = bytearray(builder.build_volume())
        for damaged in (False, True):
            if damaged:
                packed = lznt1_compress(data[:UNIT])
                second = volume.index(packed) + int.from_bytes(packed[:2], "little") % 4096 + 3
                volume[second + 2 : second + 5] = b"\x01\xff\xff"
            payload = recover_named_streams(NtfsMetadataStreams(io.BytesIO(bytes(volume))), self.temp / "stage")
            (row,) = (row for row in payload["streams"] if row["inode"] == host)
            with self.subTest(damaged=damaged):
                copy = Path(row["recovered_path"]).read_bytes()
                self.assertEqual((row["status"], copy), ("size-mismatch", data[:4096]) if damaged else ("recovered", data))
                self.assertEqual(any("앞부분만" in text for text in payload["warnings"]), damaged)

    def damaged_runs(self, runs: list[tuple[int | None, int]], layout: str) -> dict:
        """What every engine leaves of a file and an alternate stream with these runs, next to whole ones."""
        builder = VolumeBuilder()
        builder.alloc(40)
        data = text(2 * UNIT)
        builder.add_file(builder.root, "damaged.txt", data, layout="damaged", ads={"bad": data, "good": b"g" * 700})
        builder.add_file(builder.root, "whole.txt", data, layout="compressed")
        original = builder._stream_attrs
        unit = {"compression_unit": 4, "flags": 1} if layout == "compressed" else {}
        builder._stream_attrs = lambda entry, name, body, kind, instance: (
            [nonresident_attr(0x80, runs, len(data), name=name, instance=instance, allocated=2 * UNIT, **unit)]
            if name == "bad" or kind == "damaged" else original(entry, name, body, kind, instance)
        )
        self.image.write_bytes(builder.build_volume())
        outcomes = []
        for number, (result, tree) in enumerate(self.runs()):
            self.assertEqual((tree / "whole.txt").read_bytes(), data)
            streams = {row["stream_name"]: row for row in json.loads((tree.parent / "ads-map.json").read_text(encoding="utf-8"))["streams"]}
            self.assertEqual(streams["good"]["status"], "recovered")
            copy = tree / "damaged.txt"
            outcomes.append(
                {
                    "file": copy.read_bytes() if copy.exists() else None,
                    "stats": {key: value for key, value in result["stats"].items() if key != "free_bytes_at_start"},
                    "undecoded": result["undecoded_compressed"], "stream": streams["bad"]["status"],
                }
            )
            self.assertEqual(outcomes[0], outcomes[-1], number)
        return outcomes[0]

    def test_damaged_runs_cost_one_stream_and_never_read_the_rest_of_the_volume(self) -> None:
        cases = {
            "cluster before the volume": [(-5, 4), (None, 12), (20, 4), (None, 12)],
            "negative length": [(20, 4), (29, -2), (None, 14), (22, 4), (None, 12)],
            "negative length first": [(20, -2), (22, 6), (None, 28)],
            "no length": [(20, 4), (21, 0), (None, 28)],
        }
        for layout in ("compressed", "plain"):
            for name, runs in cases.items():
                with self.subTest(name, layout=layout), patch.object(
                    e01_native.EwfSectorReader, "readall", side_effect=AssertionError("unbounded read")
                ) as unbounded:
                    outcome = self.damaged_runs(runs, layout)
                    unbounded.assert_not_called()
                    self.assertIn(outcome["stream"], {"read-failed", "size-mismatch"} | ({"recovered"} if "length" in name else set()))
                    if layout == "compressed" or name == "cluster before the volume":
                        self.assertIsNone(outcome["file"])

    def test_overwritten_data_is_no_chunk_without_the_whole_signature(self) -> None:
        builder = VolumeBuilder()
        data = text(UNIT)
        builder.add_file(builder.root, "f.txt", data, layout="compressed")
        volume = bytearray(builder.build_volume())
        at = volume.index(lznt1_compress(data))
        volume[at : at + 2] = b"\x67\x7e"
        self.image.write_bytes(bytes(volume))
        for result, tree in self.runs():
            self.assertEqual((tree / "f.txt").read_bytes(), bytes(UNIT))
            self.assertEqual([row["undecoded_bytes"] for row in result["undecoded_compressed"]], [UNIT])

    def test_random_damage_never_stops_the_extraction_or_moves_the_rest(self) -> None:
        rng = random.Random(5)
        builder = VolumeBuilder()
        data = text(4 * UNIT + 777)
        for number in range(12):
            builder.add_file(builder.root, f"f{number}.txt", data, layout="compressed")
        volume = bytearray(builder.build_volume())
        first = volume.index(lznt1_compress(data[:UNIT]))
        for _ in range(60):
            volume[first + rng.randrange(12 * 5 * CLUSTER)] ^= 1 << rng.randrange(8)
        self.image.write_bytes(bytes(volume))
        trees = []
        for result, tree in self.runs():
            copies = {path.name: path.read_bytes() for path in tree.glob("f*.txt")}
            self.assertEqual({len(copy) for copy in copies.values()}, {len(data)})
            self.assertGreater(result["stats"]["undecoded_compressed_files"], 0)
            trees.append((copies, result["undecoded_compressed"]))
        self.assertTrue(all(tree == trees[0] for tree in trees))


class EarlierResultTests(unittest.TestCase):
    """A stored run of an earlier version says that its compressed files can be wrong; a new one does not."""

    @staticmethod
    def e01(engine: str, stats: dict | None) -> dict:
        manifest = {"engine": engine, **({} if stats is None else {"native_extraction_stats": stats})}
        return {"source": {"type": "e01", "recovered_root_manifest": manifest}, "warnings": [{"step": "docs", "message": "kept"}]}

    def test_only_results_of_the_old_reader_are_marked(self) -> None:
        old, new = {"files": 3}, {"files": 3, "undecoded_compressed_files": 0}
        stages = lambda missing: {"stages": [{"id": "dependency-preflight", "evidence": {"missing_tools": missing}}]}
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        fat_root = Path(temp.name) / "filesystem"
        (fat_root.parent / "_system").mkdir()
        (fat_root.parent / "_system" / "fat_entries.jsonl").touch()
        raw = {"type": "raw-image", "raw_split_workflow_manifest": stages(["mmls", "tsk_recover"])}
        for name, summary, marked in (
            ("old rust", self.e01("pyewf+rapid-extract(rust)", old), True),
            ("old python", self.e01("pyewf+dissect.ntfs", old), True),
            ("new", self.e01("pyewf+rapid-extract(rust)", new), False),
            ("fat", self.e01("pyewf+rapid-fat(python)", old), False),
            ("sleuth kit", self.e01("", None), False),
            ("old raw", {"source": raw}, True),
            ("new raw", {"source": {**raw, "native_extraction_stats": new}}, False),
            ("old raw fat", {"source": {**raw, "analysis_root": str(fat_root)}}, False),
            ("old raw fat, moved", {"source": {**raw, "extraction_notes": ["목록은 fat_entries.jsonl에 있습니다."]}}, False),
            ("old raw ntfs", {"source": {**raw, "analysis_root": str(fat_root.parent / "other" / "filesystem"), "extraction_notes": []}}, True),
            ("raw by sleuth kit", {"source": {**raw, "raw_split_workflow_manifest": stages([])}}, False),
            ("folder", {"source": {"type": "directory"}}, False),
            ("no source", {}, False),
        ):
            with self.subTest(name):
                self.assertEqual(bool(earlier_extraction_warnings(summary)), marked)
                shown = enrich_summary_counts(summary).get("warnings") or []
                self.assertEqual([row["message"] for row in shown if "덜 풀린" in row["message"]] != [], marked)
                self.assertEqual(shown[: len(summary.get("warnings") or [])], summary.get("warnings") or [])


if __name__ == "__main__":
    unittest.main()
