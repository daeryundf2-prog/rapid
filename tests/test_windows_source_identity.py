import struct
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.prefetch.provider import WindowsPrefetchProvider
from rapidtriage.artifacts.windows.recent_files.provider import (
    WindowsRecentFilesProvider,
)
from tests.test_parser_quality_prefetch_lnk import (
    TARGET_TIMES,
    build_lnk,
    build_scca,
    link_info_local,
    link_info_network,
)


def shortcut(suffix, base="C:\\Docs\\"):
    block = link_info_network(base, suffix) if base.startswith("\\\\") else link_info_local(1, "", base, suffix)
    return build_lnk(block, **TARGET_TIMES)


class SourceIdentityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.recent = self.root / "Users/operator/AppData/Roaming/Microsoft/Windows/Recent"
        self.profile = self.root / "Users/operator/AppData/Local/Google/Chrome/User Data/Default"

    def recent_rows(self, kind):
        return [r.details for r in WindowsRecentFilesProvider().collect(self.root) if r.artifact_type == kind]

    def prefetch(self, name, paths, first_length=None):
        folder = self.root / "Windows/Prefetch"
        folder.mkdir(parents=True)
        data = bytearray(
            build_scca(
                executable=name,
                paths=paths,
                run_times=list(TARGET_TIMES.values())[:2],
                run_count_c8=2,
            )
        )
        struct.pack_into(
            "<I",
            data,
            0x128 + 16,
            first_length or len(paths[0].encode("utf-16le")) // 2,
        )
        (folder / "TOOL.EXE-6D6290C5.PF").write_bytes(data)
        return next(r.details for r in WindowsPrefetchProvider().collect(self.root) if r.artifact_type == "prefetch-file")

    def test_shortcut_spaces(self):
        self.recent.mkdir(parents=True)
        for name, base in [("local", "C:\\Docs\\"), ("net", r"\\srv\share")]:
            (self.recent / f"{name}.lnk").write_bytes(shortcut(" file.docx", base))
        self.assertEqual(
            {r["target_path"] for r in self.recent_rows("recent-shortcut")},
            {r"C:\Docs\ file.docx", r"\\srv\share\ file.docx"},
        )

    def test_prefetch_executable_with_leading_space(self):
        paths = [r"C:\도구\TEST.EXE", r"D:\한글\ TEST.EXE"]
        row = self.prefetch(" TEST.EXE", paths)
        self.assertEqual(row["executable_reference_path"], paths[1])
        self.assertEqual(row["header_executable_name"], " TEST.EXE")

    def test_prefetch_header_full_at_29_utf16_units(self):
        name = "가" * 27 + "💻.EXE"
        path = "D:\\한글\\" + name
        row = self.prefetch(name, [path])
        self.assertTrue(row["header_executable_name_may_be_truncated"])
        self.assertEqual(row["executable_reference_path"], path)

    def test_prefetch_header_ends_in_first_half_of_a_surrogate_pair(self):
        name = "가" * 28 + "💻.EXE"
        path = "D:\\한글\\" + name
        row = self.prefetch(name, [path])
        self.assertEqual(row["header_executable_name"], "가" * 28 + "\ufffd")
        self.assertEqual(row["executable_reference_path"], path)

    def test_prefetch_lone_surrogate(self):
        paths = ["C:\\Lab\\a_.dll", r"C:\Lab\b.dll"]
        folder = self.root / "Windows/Prefetch"
        folder.mkdir(parents=True)
        blob = build_scca(executable="TOOL.EXE", paths=paths, run_times=[], run_count_c8=2)
        (folder / "TOOL.EXE-6D6290C5.pf").write_bytes(blob.replace(b"a\0_\0", b"a\0\x3d\xd8"))
        row = next(r.details for r in WindowsPrefetchProvider().collect(self.root) if r.artifact_type == "prefetch-file")
        self.assertEqual(row["referenced_paths"], ["C:\\Lab\\a\ufffd.dll", paths[1]])

    def test_prefetch_boundary(self):
        paths = [r"C:\LAB\a.dll", r"C:\LAB\b.dll"]
        row = self.prefetch("TOOL.EXE", paths, 20)
        self.assertEqual(row["file_metrics_decoded_count"], 1)
        self.assertEqual(row["referenced_paths"], paths[1:])
        self.assertEqual(row["file_metric_errors"][0]["index"], 0)

    def test_parent_name(self):
        self.recent.mkdir(parents=True)
        (self.recent / "a.lnk").write_bytes(shortcut("Docs"))
        (row,) = self.recent_rows("recent-shortcut")
        self.assertEqual(row["target_path"], r"C:\Docs\Docs")
