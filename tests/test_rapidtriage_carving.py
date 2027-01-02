from __future__ import annotations

import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.cli import build_parser, main
from rapidtriage.core.carving import CarvingError, run_bounded_carving


class RapidTriageCarvingTests(unittest.TestCase):
    def test_parser_exposes_carve_subcommand(self) -> None:
        parser = build_parser()
        commands = parser._subparsers._group_actions[0].choices

        self.assertIn("carve", commands)
        self.assertIn("--max-candidates", commands["carve"].format_help())

    def test_bounded_carving_reports_offsets_and_hashes_without_extracting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case"
            output_dir = Path(tmp_dir) / "carve"
            root.mkdir()
            blob = b"noise" + b"%PDF-1.7\nbody\n%%EOF" + b"gap" + b"\xff\xd8\xff\xe0image\xff\xd9"
            (root / "unallocated.bin").write_bytes(blob)

            payload = run_bounded_carving(root, output_dir, max_candidates=10)

            self.assertEqual(payload["command"], "carve")
            self.assertEqual(payload["summary"]["candidate_count"], 2)
            self.assertEqual(payload["summary"]["extracted_count"], 0)
            kinds = {entry["kind"] for entry in payload["entries"]}
            self.assertEqual(kinds, {"pdf", "jpeg"})
            offsets = {entry["kind"]: entry["offset"] for entry in payload["entries"]}
            self.assertEqual(offsets["pdf"], 5)
            self.assertGreater(offsets["jpeg"], offsets["pdf"])
            self.assertTrue((output_dir / "rapidtriage-carve.json").is_file())
            self.assertFalse((output_dir / "carved").exists())

    def test_bounded_carving_extracts_candidates_when_requested(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case"
            output_dir = Path(tmp_dir) / "carve"
            root.mkdir()
            (root / "slack.bin").write_bytes(b"prefix\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDRpayloadIEND\xaeB`\x82suffix")

            payload = run_bounded_carving(root, output_dir, extract=True)

            self.assertEqual(payload["summary"]["candidate_count"], 1)
            self.assertEqual(payload["summary"]["extracted_count"], 1)
            extracted_path = Path(str(payload["entries"][0]["extracted_path"]))
            self.assertTrue(extracted_path.is_file())
            self.assertEqual(extracted_path.suffix, ".png")

    def test_sqlite_carving_uses_declared_size_and_validates_header(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case"
            output_dir = Path(tmp_dir) / "carve"
            root.mkdir()
            header = (
                b"SQLite format 3\x00"
                + (1024).to_bytes(2, "big")  # page size
                + b"\x02\x02"  # write/read versions (WAL)
                + b"\x00"  # reserved space
                + b"\x40\x20\x20"  # payload fractions
                + b"\x00\x00\x00\x01"  # change counter
                + (3).to_bytes(4, "big")  # database size in pages
                + b"\x00" * 60
                + b"\x00\x00\x00\x01"
            )
            blob = b"pad" + header + b"\x00" * (3 * 1024 - len(header)) + b"trailing"
            (root / "free.bin").write_bytes(blob)

            payload = run_bounded_carving(root, output_dir, max_candidates=10)

            self.assertEqual(payload["summary"]["candidate_count"], 1)
            entry = payload["entries"][0]
            self.assertEqual(entry["kind"], "sqlite")
            self.assertEqual(entry["status"], "length-field")
            self.assertEqual(entry["size"], 3 * 1024)
            self.assertEqual(entry["end_offset"], 3 + 3 * 1024)
            self.assertEqual(entry["confidence"], "high")
            self.assertEqual(entry["recovery"]["boundary_method"], "length-field")
            self.assertEqual(entry["recovery"]["candidate_kind"], "carved")
            self.assertEqual(entry["recovery"]["validation_status"], "partial")

    def test_structural_rejection_emits_false_positive_row(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case"
            output_dir = Path(tmp_dir) / "carve"
            root.mkdir()
            # SQLite magic with garbage page-size/format bytes.
            (root / "noise.bin").write_bytes(
                b"xx" + b"SQLite format 3\x00" + b"\xff\xff" + b"\x09\x09" + b"junk" * 8
            )

            payload = run_bounded_carving(root, output_dir, max_candidates=10)

            self.assertEqual(payload["summary"]["candidate_count"], 1)
            self.assertEqual(payload["summary"]["rejected_count"], 1)
            entry = payload["entries"][0]
            self.assertEqual(entry["status"], "false-positive-rejected")
            self.assertTrue(entry["rejected_reason"])
            self.assertEqual(entry["recovery"]["validation_status"], "rejected")
            self.assertEqual(entry["recovery"]["candidate_kind"], "carved")

    def test_chunk_boundary_header_is_carved(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case"
            output_dir = Path(tmp_dir) / "carve"
            root.mkdir()
            # Place a PNG header straddling the 8 MiB scan-chunk boundary.
            filler = b"A" * (8 * 1024 * 1024 - 4)
            blob = (
                filler
                + b"\x89PNG\r\n\x1a\n"
                + b"\x00\x00\x00\x0dIHDR"
                + b"chunkdata"
                + b"IEND\xaeB`\x82"
                + b"tail"
            )
            (root / "big.bin").write_bytes(blob)

            payload = run_bounded_carving(root, output_dir, max_candidates=10)

            self.assertEqual(payload["summary"]["candidate_count"], 1)
            entry = payload["entries"][0]
            self.assertEqual(entry["kind"], "png")
            self.assertEqual(entry["offset"], len(filler))
            self.assertEqual(entry["status"], "footer-validated")

    def test_candidates_in_later_chunks_are_found_after_an_early_candidate(self) -> None:
        # Building a candidate reads its carve window; the chunk scan must resume
        # where it was, not after that window (which skipped the rest of the file
        # and shifted every later offset).
        from unittest.mock import patch

        from rapidtriage.core import carving

        jpeg = b"\xff\xd8\xff\xe0" + b"\x00\x10JFIF\x00" + b"\x11" * 64 + b"\xff\xd9"
        chunk = 8192
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case"
            root.mkdir()
            blob = b"".join(b"\x00" * 100 + jpeg + b"\x00" * (chunk - 100 - len(jpeg)) for _ in range(6))
            (root / "multi.bin").write_bytes(blob)
            with patch.object(carving.scan, "SCAN_CHUNK_BYTES", chunk):
                payload = run_bounded_carving(root, Path(tmp_dir) / "carve", max_candidates=50)
            offsets = [entry["offset"] for entry in payload["entries"]]
            self.assertEqual(offsets, [index * chunk + 100 for index in range(6)])
            self.assertEqual(payload["summary"]["scanned_byte_count"], len(blob))

    def test_resume_continues_from_checkpoint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case"
            output_dir = Path(tmp_dir) / "carve"
            root.mkdir()
            (root / "a.bin").write_bytes(b"%PDF-1.4\na\n%%EOF")
            (root / "b.bin").write_bytes(b"%PDF-1.5\nb\n%%EOF")

            first = run_bounded_carving(root, output_dir, max_candidates=1)
            self.assertEqual(first["summary"]["candidate_count"], 1)
            checkpoint = output_dir / "rapidtriage-carve.checkpoint.json"
            self.assertTrue(checkpoint.is_file())

            resumed = run_bounded_carving(root, output_dir, max_candidates=1, resume=True)
            self.assertTrue(resumed["resume"]["resumed_from_checkpoint"])
            self.assertEqual(resumed["summary"]["candidate_count"], 1)
            self.assertEqual(
                resumed["entries"][0]["offset"], first["entries"][0]["offset"]
            )

    def test_resume_rejects_changed_options(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case"
            output_dir = Path(tmp_dir) / "carve"
            root.mkdir()
            (root / "a.bin").write_bytes(b"%PDF-1.4\na\n%%EOF")
            run_bounded_carving(root, output_dir, max_candidates=1)

            from rapidtriage.core.carving import CarvingError

            with self.assertRaises(CarvingError):
                run_bounded_carving(root, output_dir, max_candidates=5, resume=True)

    def test_kind_filter_limits_signatures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case"
            output_dir = Path(tmp_dir) / "carve"
            root.mkdir()
            (root / "mixed.bin").write_bytes(
                b"%PDF-1.4\na\n%%EOF" + b"gap" + b"\xff\xd8\xff\xe0img\xff\xd9"
            )

            payload = run_bounded_carving(root, output_dir, kinds=["jpeg"])

            self.assertEqual(payload["summary"]["candidate_count"], 1)
            self.assertEqual(payload["entries"][0]["kind"], "jpeg")

    def test_cli_carve_outputs_json_and_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case"
            output_dir = Path(tmp_dir) / "carve"
            root.mkdir()
            (root / "slack.bin").write_bytes(b"PK\x03\x04zip-fragment")
            stdout = io.StringIO()

            with contextlib.redirect_stdout(stdout):
                exit_code = main(["carve", str(root), "--output-dir", str(output_dir), "--extract", "--json"])

            self.assertEqual(exit_code, 0)
            payload = json.loads(stdout.getvalue())
            self.assertEqual(payload["summary"]["candidate_count"], 1)
            self.assertTrue((output_dir / "rapidtriage-carve.json").is_file())
            self.assertTrue((output_dir / "rapidtriage-carve.audit.json").is_file())

    def test_header_names_in_every_line_are_read_once(self) -> None:
        from unittest.mock import patch

        from rapidtriage.core import carving_formats

        mail = b"return-path: <a@example.org>\nfrom: a@example.org\nto: b@example.org\nsubject: x\ndate: Mon, 1 Jan 2024 00:00:00 +0000\n\nhello\n\x00"
        usual = mail.replace(b"return-path", b"Return-Path")
        for line in (b"received: from x\n", b"delivered-to: user@example.org\n", b"received: from x\n\n"):
            for name, tail, found in (("log", b"", 0), ("mail", b"\n" + mail, 1), ("usual", b"no header here\n" + usual, 1)):
                with self.subTest(line=line, tail=name), tempfile.TemporaryDirectory() as tmp_dir:
                    root = Path(tmp_dir) / "case"
                    root.mkdir()
                    size = 400_000
                    (root / "x.log").write_bytes(line * (size // len(line)) + tail)
                    read = []

                    def names(probe, parse=carving_formats._eml_header_names, read=read):
                        result = parse(probe)
                        read.append(result[1] if not isinstance(result, str) else len(probe))
                        return result

                    with patch.object(carving_formats, "_eml_header_names", names):
                        result = run_bounded_carving(root, Path(tmp_dir) / "carve", kinds=["eml"])
                    self.assertEqual(result["summary"]["candidate_count"], found)
                    self.assertLess(sum(read), 4 * size)

    def test_results_of_an_earlier_version_are_read_again(self) -> None:
        for extract in (False, True):
            with self.subTest(extract=extract), tempfile.TemporaryDirectory() as tmp_dir:
                root, output = Path(tmp_dir) / "case", Path(tmp_dir) / "carve"
                root.mkdir()
                (root / "memo.bin").write_bytes(b"%PDF-1.4\nA\n%%EOF")
                first = run_bounded_carving(root, output, kinds=["pdf"], extract=extract)
                checkpoint = Path(first["resume"]["checkpoint_path"])
                state = json.loads(checkpoint.read_bytes())
                # WHY: an earlier format of the checkpoint had no revision; here it also missed the end of the candidate.
                del state["result_revision"]
                row = state["entries"][0]
                row["sha256"] = "0" * 64
                checkpoint.write_text(json.dumps(state), encoding="utf-8")
                extracted = [path.name for path in (output / "carved").iterdir()] if extract else []
                second = run_bounded_carving(root, output, kinds=["pdf"], extract=extract, resume=True)
                self.assertEqual([item["sha256"] for item in second["entries"]], [item["sha256"] for item in first["entries"]])
                self.assertFalse(second["resume"]["resumed_from_checkpoint"])
                facts = second["resume"]["read_again"]
                self.assertEqual((facts["earlier_candidate_count"], facts["missing_candidate_count"]), (1, 1))
                self.assertEqual([path.name for folder in facts["previous_extracts"] for path in Path(folder).iterdir()], extracted)
                third = run_bounded_carving(root, output, kinds=["pdf"], extract=extract, resume=True)
                self.assertTrue(third["resume"]["resumed_from_checkpoint"])
                self.assertEqual(third["resume"]["read_again"], facts)

    def test_extracts_of_an_earlier_version_inside_the_input_are_not_moved(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case"
            root.mkdir()
            (root / "memo.bin").write_bytes(b"%PDF-1.4\nA\n%%EOF")
            first = run_bounded_carving(root, root / "carve", kinds=["pdf"], extract=True)
            checkpoint = Path(first["resume"]["checkpoint_path"])
            state = json.loads(checkpoint.read_bytes())
            del state["result_revision"]
            checkpoint.write_text(json.dumps(state), encoding="utf-8")
            with self.assertRaisesRegex(CarvingError, "new output directory"):
                run_bounded_carving(root, root / "carve", kinds=["pdf"], extract=True, resume=True)
            self.assertTrue(Path(first["entries"][0]["extracted_path"]).is_file())

    def test_revision_two_keeps_unaffected_extracts_and_rescans_office(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "memo.bin").write_bytes(b"%PDF-1.4\nA\n%%EOF")
            for kinds in (["pdf"], ["pdf", "xlsx"]):
                out = root / "-".join(kinds)
                first = run_bounded_carving(root, out, kinds=kinds, extract=True)
                checkpoint = Path(first["resume"]["checkpoint_path"])
                state = json.loads(checkpoint.read_bytes())
                state["result_revision"] = 2
                checkpoint.write_text(json.dumps(state), encoding="utf-8")
                if "xlsx" in kinds:
                    with self.assertRaisesRegex(CarvingError, "new output directory"):
                        run_bounded_carving(root, out, kinds=kinds, extract=True, resume=True)
                else:
                    second = run_bounded_carving(root, out, kinds=kinds, extract=True, resume=True)
                    self.assertTrue(second["resume"]["resumed_from_checkpoint"])
                    self.assertEqual(first["entries"], second["entries"])

    def test_old_eml_checkpoint_is_read_again_without_an_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root, output = Path(tmp_dir) / "case", Path(tmp_dir) / "carve"
            root.mkdir()
            (root / "memo.bin").write_bytes(b"plain")
            first = run_bounded_carving(root, output, kinds=["eml"])
            path = Path(first["resume"]["checkpoint_path"])
            state = json.loads(path.read_bytes())
            options = {**first["safety"], "signature_kinds": ["eml"] * 3}
            options["max_scan_bytes"] = options.pop("max_scan_bytes_per_file")
            state["config_fingerprint"] = hashlib.sha256(json.dumps(options, sort_keys=True).encode()).hexdigest()
            del state["result_revision"]
            path.write_text(json.dumps(state), encoding="utf-8")
            result = run_bounded_carving(root, output, kinds=["eml"], resume=True)
            self.assertEqual(result["resume"]["read_again"]["earlier_candidate_count"], 0)
            self.assertEqual(result["resume"]["completed_source_count"], 1)


if __name__ == "__main__":
    unittest.main()
