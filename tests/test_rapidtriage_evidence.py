from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.cli import main
from rapidtriage.core import evidence as evidence_module
from rapidtriage.core.evidence import discover_snapshot_candidates, identify_evidence


class RapidTriageEvidenceAdapterTests(unittest.TestCase):
    def test_identifies_folder_as_direct_scan_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            result = identify_evidence(Path(tmp_dir)).to_dict()

            self.assertEqual(result["adapter"], "folder")
            self.assertEqual(result["detected_format"], "folder")
            self.assertEqual(result["supported"], True)
            self.assertEqual(result["can_extract"], False)
            self.assertEqual(result["support_level"], "direct-folder")
            self.assertEqual(result["scan_strategy"], "scan-folder")

    def test_identifies_e01_and_reports_external_tool_readiness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            image_path = Path(tmp_dir) / "case.E01"
            image_path.write_bytes(b"EVF\t\r\n\xff\x00")

            result = identify_evidence(image_path).to_dict()

            from rapidtriage.core.e01_native import native_e01_available

            native_decode = native_e01_available()
            self.assertEqual(result["adapter"], "ewf")
            self.assertEqual(result["detected_format"], "e01")
            self.assertIn("ewfmount", result["required_tools"])
            self.assertEqual(result["supported"], result["missing_tools"] == [] or native_decode)
            self.assertEqual(result["can_extract"], result["missing_tools"] == [] or native_decode)
            self.assertIn(result["support_level"], {"direct-extract", "tooling-required"})
            self.assertTrue(result["next_actions"])
            self.assertEqual(result["source_integrity"]["hash_status"], "computed")
            self.assertIn("sha256", result["source_integrity"])
            self.assertTrue(result["tool_preflight"])
            self.assertTrue(result["preflight_summary"])
            self.assertIn(result["preflight_summary"]["status"], {"ready", "ready-version-unverified", "blocked"})
            self.assertEqual(result["preflight_summary"]["missing_tools"], result["missing_tools"])
            self.assertIn("fallback_strategy", result["preflight_summary"])
            for row in result["tool_preflight"]:
                self.assertIn("purpose", row)
                self.assertIn("install_hint", row)
                self.assertIn("windows_hint", row)
            self.assertEqual(result["segment_set_profile"]["segment_count"], 1)

            self.assertIn("The extraction does not show that all deleted files were recovered.", result["limitations"])
            self.assertTrue(result["fallback_guidance"])

    def test_e01_identify_exposes_failure_guidance_when_tools_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            image_path = Path(tmp_dir) / "case.E01"
            image_path.write_bytes(b"EVF")

            with patch("rapidtriage.core.evidence.ewf.missing_e01_tools", return_value=["ewfmount"]), patch(
                "rapidtriage.core.e01_native.native_e01_available", return_value=False
            ):
                result = identify_evidence(image_path).to_dict()

            self.assertEqual(result["supported"], False)
            self.assertEqual(result["failure_guidance"]["category"], "missing-tool")
            self.assertIn("WSL2", " ".join(result["failure_guidance"]["next_actions"]))

    def test_e01_support_follows_native_decoder_readiness(self) -> None:
        from types import SimpleNamespace

        from rapidtriage.core import e01_native

        def broken_handle() -> object:
            raise OSError("libewf binding failed to initialise")

        all_missing = ["ewfmount", "mmls", "tsk_recover"]
        cases = {
            "working": (SimpleNamespace(get_version=lambda: "20240506", handle=object), "direct-extract", True),
            "importable-but-broken": (SimpleNamespace(get_version=lambda: "20240506", handle=broken_handle), "tooling-required", False),
        }
        for label, (fake_pyewf, support_level, can_extract) in cases.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as tmp_dir:
                image_path = Path(tmp_dir) / "case.E01"
                image_path.write_bytes(b"EVF")
                with patch("rapidtriage.core.evidence.ewf.missing_e01_tools", return_value=all_missing), patch.object(
                    e01_native.media, "pyewf", fake_pyewf
                ), patch.object(e01_native.media, "NTFS", object), patch.object(e01_native.media, "_distribution_version", return_value="3.16"):
                    result = identify_evidence(image_path).to_dict()
                self.assertEqual(result["can_extract"], can_extract)
                self.assertEqual(result["support_level"], support_level)

    def test_identifies_raw_image_as_direct_extract_when_sleuthkit_exists(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            image_path = Path(tmp_dir) / "disk.001"
            image_path.write_bytes(b"sample")

            with patch("rapidtriage.core.evidence.raw_and_iso.missing_raw_image_tools", return_value=[]):
                result = identify_evidence(image_path).to_dict()

            self.assertEqual(result["adapter"], "raw-image")
            self.assertEqual(result["supported"], True)
            self.assertEqual(result["can_extract"], True)
            self.assertEqual(result["support_level"], "direct-extract")
            self.assertEqual(result["scan_strategy"], "auto-extract-then-scan")
            self.assertIn("mmls", result["required_tools"])
            self.assertEqual(result["source_integrity"]["split_part_count"], 1)
            self.assertEqual(result["split_set_profile"]["part_count"], 1)

    def test_identifies_archive_image_as_direct_extract_when_tool_exists(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            image_path = Path(tmp_dir) / "install.iso"
            image_path.write_bytes(b"sample")

            with patch("rapidtriage.core.evidence.raw_and_iso.missing_archive_image_tools", return_value=[]):
                result = identify_evidence(image_path).to_dict()

            self.assertEqual(result["adapter"], "iso")
            self.assertEqual(result["detected_format"], "iso")
            self.assertEqual(result["supported"], True)
            self.assertEqual(result["can_extract"], True)
            self.assertEqual(result["support_level"], "direct-extract")
            self.assertEqual(result["scan_strategy"], "auto-extract-then-scan")

    def test_identifies_virtual_disk_as_direct_extract_when_tools_exist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            image_path = Path(tmp_dir) / "vm.vmdk"
            image_path.write_bytes(b"sample")

            with patch("rapidtriage.core.evidence.virtual_disks.missing_virtual_disk_tools", return_value=[]):
                result = identify_evidence(image_path).to_dict()

            self.assertEqual(result["adapter"], "virtual-disk")
            self.assertEqual(result["detected_format"], "vmdk")
            self.assertEqual(result["supported"], True)
            self.assertEqual(result["can_extract"], True)
            self.assertEqual(result["support_level"], "direct-extract")
            self.assertEqual(result["scan_strategy"], "auto-convert-extract-then-scan")
            self.assertEqual(result["source_integrity"]["hash_status"], "computed")
            self.assertEqual(result["virtual_disk_chain_profile"]["detected_format"], "vmdk")

    def test_identifies_xva_as_export_first_virtual_disk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            image_path = Path(tmp_dir) / "xen-server.xva"
            image_path.write_bytes(b"sample")

            result = identify_evidence(image_path).to_dict()

            self.assertEqual(result["adapter"], "virtual-disk")
            self.assertEqual(result["detected_format"], "xva")
            self.assertEqual(result["supported"], True)
            self.assertEqual(result["can_extract"], False)
            self.assertEqual(result["support_level"], "detected-only")
            self.assertEqual(result["scan_strategy"], "xva-export-or-convert-first")
            self.assertIn("XVA", result["message"])
            self.assertEqual(result["source_integrity"]["hash_status"], "computed")
            self.assertEqual(result["virtual_disk_chain_profile"]["detected_format"], "xva")
            self.assertTrue(result["fallback_guidance"])

    def test_identifies_common_image_formats_as_planned_adapters(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            expected = {
                "case.ad1": ("forensic-container", "ad1"),
                "case.l01": ("forensic-container", "l01"),
                "case.lx01": ("forensic-container", "lx01"),
                "case.aff": ("forensic-container", "aff"),
                "case.aff4": ("forensic-container", "aff4"),
                "case.aff4-l": ("forensic-container", "aff4-l"),
            }
            for file_name, (adapter, detected_format) in expected.items():
                image_path = Path(tmp_dir) / file_name
                image_path.write_bytes(b"sample")

                result = identify_evidence(image_path).to_dict()

                self.assertEqual(result["adapter"], adapter)
                self.assertEqual(result["detected_format"], detected_format)
                self.assertEqual(result["supported"], True)
                self.assertEqual(result["can_extract"], False)
                self.assertEqual(result["support_level"], "detected-only")
                self.assertTrue(result["next_actions"])
                self.assertTrue(result["warnings"])
                self.assertEqual(result["source_integrity"]["hash_status"], "computed")
                self.assertEqual(result["container_export_profile"]["workflow"], "vendor-export-first")
                self.assertTrue(result["limitations"])
                self.assertFalse(result["verified_export_manifest_profile"]["manifest_present"])
                self.assertEqual(result["verified_export_manifest_profile"]["validation_status"], "missing")

    def test_forensic_container_reads_verified_export_manifest_sidecar(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            image_path = Path(tmp_dir) / "case.ad1"
            image_path.write_bytes(b"sample")
            source_hash = hashlib.sha256(b"sample").hexdigest()
            manifest_path = image_path.with_suffix(image_path.suffix + ".export-manifest.json")
            manifest_path.write_text(
                json.dumps(
                    {
                        "vendor_tool": "FTK Imager",
                        "vendor_tool_version": "4.7",
                        "source_sha256": source_hash,
                        "export_root": "case-export",
                        "export_root_sha256": "a" * 64,
                        "files": [{"path": "Users/Alice/evidence.txt", "sha256": "b" * 64, "size": 12}],
                    }
                ),
                encoding="utf-8",
            )

            result = identify_evidence(image_path).to_dict()

            profile = result["verified_export_manifest_profile"]
            self.assertTrue(profile["manifest_present"])
            self.assertEqual(profile["parse_status"], "json-parsed")
            self.assertEqual(profile["validation_status"], "manifest-linked")
            self.assertEqual(profile["vendor_tool"], "FTK Imager")
            self.assertTrue(profile["source_hash_matches_manifest"])
            self.assertEqual(profile["file_count"], 1)
            self.assertEqual(profile["hashed_file_count"], 1)
            self.assertEqual(profile["sample_files"][0]["path"], "Users/Alice/evidence.txt")

    def test_unknown_format_is_not_supported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            image_path = Path(tmp_dir) / "evidence.unknown"
            image_path.write_text("sample", encoding="utf-8")

            result = identify_evidence(image_path).to_dict()

            self.assertEqual(result["adapter"], "unsupported")
            self.assertEqual(result["supported"], False)
            self.assertEqual(result["support_level"], "unsupported")
            self.assertEqual(result["scan_strategy"], "manual-export-first")

    def test_warns_when_source_name_looks_like_host_folder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            source = Path(tmp_dir) / "Users"
            source.mkdir()

            result = identify_evidence(source).to_dict()

            self.assertEqual(result["adapter"], "folder")
            self.assertTrue(
                any("common host folder" in warning for warning in result["warnings"]),
                result["warnings"],
            )

    def test_cli_evidence_outputs_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            stdout = io.StringIO()

            with contextlib.redirect_stdout(stdout):
                exit_code = main(["evidence", tmp_dir, "--json"])

            self.assertEqual(exit_code, 0)
            payload = json.loads(stdout.getvalue())
            self.assertEqual(payload["adapter"], "folder")
            self.assertEqual(payload["support_level"], "direct-folder")
            self.assertIn("next_actions", payload)

    def test_snapshot_candidates_do_not_treat_font_names_as_vss_exports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            font_notice = root / "Program Files" / "HNC" / "Vast Shadow_notice.txt"
            font_notice.parent.mkdir(parents=True)
            font_notice.write_text("font license", encoding="utf-8")

            result = identify_evidence(root).to_dict()

            snapshot_workflow = result["recovery_unlock_profile"]["snapshot_workflow"]
            self.assertEqual(snapshot_workflow["status"], "not-detected")
            self.assertEqual(snapshot_workflow["candidate_count"], 0)

    def test_snapshot_candidates_detect_explicit_vss_export_folders(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            snapshot_file = root / "Volume Shadow Copy" / "Users" / "alice" / "note.txt"
            snapshot_file.parent.mkdir(parents=True)
            snapshot_file.write_text("snapshot evidence", encoding="utf-8")

            result = identify_evidence(root).to_dict()

            snapshot_workflow = result["recovery_unlock_profile"]["snapshot_workflow"]
            self.assertEqual(snapshot_workflow["status"], "candidates-found")
            self.assertGreaterEqual(snapshot_workflow["candidate_count"], 1)
            self.assertEqual(snapshot_workflow["candidates"][0]["snapshot_kind"], "volume-shadow-copy-export")

    def test_snapshot_discovery_stops_at_its_entry_budget(self) -> None:
        # Identification runs inside POST /api/runs: a whole mounted system drive must not turn
        # run creation into a full-tree walk.
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            for index in range(40):
                (root / f"dir-{index:02d}").mkdir()
                (root / f"dir-{index:02d}" / "notes.txt").write_text("x", encoding="utf-8")
            (root / "zzz-last" / "Volume Shadow Copies").mkdir(parents=True)

            cut = discover_snapshot_candidates(root, entry_budget=10)
            whole = discover_snapshot_candidates(root)

        self.assertEqual(cut.candidates, [])
        self.assertTrue(cut.truncated)
        self.assertEqual(cut.entries_seen, 10)
        self.assertFalse(whole.truncated)
        self.assertEqual([item["relative_path"] for item in whole.candidates], [str(Path("zzz-last", "Volume Shadow Copies"))])

    def test_snapshot_discovery_stops_inside_one_large_folder(self) -> None:
        # A single folder of 200k files used to be listed whole (0.86 s, 49 MB) before the budget
        # was ever checked: the walk must stop reading the folder itself at the budget.
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            for index in range(200):
                (root / f"file-{index:03d}.txt").write_text("x", encoding="utf-8")

            read: list[str] = []
            real_scandir = os.scandir

            class CountingScandir:
                def __init__(self, path: object) -> None:
                    self._entries = real_scandir(path)

                def __enter__(self) -> CountingScandir:
                    return self

                def __exit__(self, *exc_info: object) -> None:
                    self._entries.close()

                def __iter__(self):
                    for entry in self._entries:
                        read.append(entry.name)
                        yield entry

            with patch.object(os, "scandir", CountingScandir):
                scan = discover_snapshot_candidates(root, entry_budget=10)

        self.assertLessEqual(len(read), 11)
        self.assertTrue(scan.truncated)
        self.assertEqual(scan.entries_seen, 10)

    def test_budget_cut_snapshot_scan_reports_unknown_instead_of_not_detected(self) -> None:
        # A VSS export folder past the budget was reported "not-detected" (탐지 안 됨): the analyst
        # read "no shadow copies" for a tree that has them.
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            for index in range(40):
                (root / f"dir-{index:02d}").mkdir()
            (root / "zzz" / "exports" / "Volume Shadow Copies" / "vsc2").mkdir(parents=True)

            with patch.object(evidence_module.recovery_unlock, "SNAPSHOT_SCAN_ENTRY_BUDGET", 10):
                cut = identify_evidence(root).to_dict()
                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    exit_code = main(["evidence", tmp_dir])
            whole = identify_evidence(root).to_dict()

        workflow = cut["recovery_unlock_profile"]["snapshot_workflow"]
        self.assertEqual(workflow["status"], "unknown-scan-limit")
        self.assertTrue(workflow["scan_truncated"])
        self.assertEqual(workflow["scanned_entries"], 10)
        self.assertEqual(workflow["scan_entry_budget"], 10)
        self.assertTrue(any("탐색 제한" in warning for warning in cut["warnings"]))
        self.assertEqual(exit_code, 0)
        self.assertIn("탐색 제한", stdout.getvalue())

        whole_workflow = whole["recovery_unlock_profile"]["snapshot_workflow"]
        self.assertEqual(whole_workflow["status"], "candidates-found")
        self.assertFalse(whole_workflow["scan_truncated"])
        self.assertFalse(any("탐색 제한" in warning for warning in whole["warnings"]))


if __name__ == "__main__":
    unittest.main()
