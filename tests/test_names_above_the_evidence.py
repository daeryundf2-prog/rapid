"""Folders above the chosen evidence folder are named by the examiner; collectors take no product from them."""

from __future__ import annotations

import tempfile
import unittest
from collections import Counter
from pathlib import Path, PurePosixPath, PureWindowsPath

from rapidtriage.artifacts._places import PLACE_RULE_VERSION, EvidencePlaces
from rapidtriage.core.artifacts.collection import run_artifact_collection
from rapidtriage.core.run.parser_versions import parser_versions

KINDS = ("windows-remote-access", "generic-documents", "windows-system", "windows-execution")
FILES = {
    "memo.txt": "2024-01-01 kim http://a.com\nExclusionPath : C:\\temp\n",
    "app.log": "2024-01-01 00:00:00 GET /index.html 200 10.0.0.1\n",
    "usage.csv": "Application,BytesSent\nC:/a.exe,100\n",
    "settings.json": '{"user": "kim"}',
    "job.spl": "SPL C:\\docs\\a.docx",
    "data.dat": "C:\\docs\\a.docx http://a.com/x",
}
TRACES = {
    "Users/kim/Library/Containers/com.openai.chat/Data/config.json": "{}",
    "Users/kim/AppData/Roaming/AnyDesk/connection_trace.txt": "Incoming 2024-01-01, 00:00 User 123456789\n",
    "Users/kim/AppData/Roaming/Claude/config.json": "{}",
    "Users/kim/.ollama/models/manifests/latest.json": "{}",
    "ProgramData/Microsoft/Network/Downloader/jobs.db": "http://a.com/x",
    "inetpub/logs/LogFiles/W3SVC1/u_ex240101.log": "#Fields: date time cs-method cs-uri-stem sc-status\n2024-01-01 00:00:00 GET /a.asp 200\n",
    "Windows/System32/spool/PRINTERS/00002.SPL": "SPL",
}


class NamesAboveTheEvidenceTests(unittest.TestCase):
    def rows(self, case: str, files: dict[str, str], chosen: str = "", *, input_kind: str | None = None) -> Counter[tuple[str, str]]:
        """``(row type, file name)`` of every row for ``files`` in a folder of ``case``, with the folder ``chosen`` in it as evidence."""
        with tempfile.TemporaryDirectory(prefix="t") as temp:
            top = Path(temp).resolve() / case / "evidence"
            for name, text in files.items():
                (top / name).parent.mkdir(parents=True, exist_ok=True)
                (top / name).write_text(text, encoding="utf-8")
            payloads = [run_artifact_collection(top / chosen, kind=kind, input_kind=input_kind) for kind in KINDS]
        found = [row for payload in payloads for row in payload["artifacts"]]
        self.told = [note for payload in payloads for note in payload["summary"].get("collection_notes", ()) if "위쪽 폴더 이름" in note]
        return Counter((row["artifact_type"], Path(row["path"]).name) for row in found)

    def test_the_name_of_the_case_makes_no_row(self) -> None:
        plain = self.rows("case", FILES)
        self.assertEqual(self.told, [])
        for name in ("AnyDesk TeamViewer", "ollama", "AppData Claude", "nginx", "LogFiles", "srum", "spool printer", "Windows Defender", "Network/Downloader"):
            with self.subTest(name):
                self.assertEqual(self.rows(name, FILES), plain)
                self.assertTrue(self.told)

    def test_each_product_is_told_once_with_its_folder_and_files(self) -> None:
        self.rows("AnyDesk TeamViewer", FILES)
        [note] = self.told
        self.assertTrue(all(part in note for part in ("‘AnyDesk TeamViewer’", "‘anydesk’", f"{len(FILES)}개", "원격 제어 흔적")), note)
        self.rows("srum", FILES)
        [note] = self.told
        self.assertIn("파일 1개", note)

    def test_an_image_taken_out_into_such_a_folder_tells_nothing(self) -> None:
        copy = {f"fs/{name}": text for name, text in FILES.items()}
        self.rows("AnyDesk", copy, "fs", input_kind="disk-image-derived")
        self.assertEqual(self.told, [])
        self.rows("AnyDesk", copy, "fs", input_kind="folder")
        self.assertEqual(len(self.told), 1)

    def test_a_damaged_file_that_is_only_counted_makes_no_gap(self) -> None:
        plain = self.rows("case", {"broken.csv": "\0" * 5000})
        self.assertEqual(self.rows("SRUM Windows Defender", {"broken.csv": "\0" * 5000}), plain)

    def test_a_folder_below_the_evidence_or_the_evidence_itself_still_names_the_product(self) -> None:
        for chosen in ("", "AnyDesk"):
            with self.subTest(chosen=chosen):
                rows = self.rows("case", {f"AnyDesk/{name}": text for name, text in FILES.items()}, chosen)
                self.assertEqual(sum(count for (kind, _name), count in rows.items() if kind == "third-party-remote-control-artifact"), len(FILES))

    def test_a_folder_inside_a_system_folder_gives_its_traces(self) -> None:
        whole = self.rows("case", TRACES)
        for chosen in (
            "Users", "Users/kim/Library/Containers/com.openai.chat", "Users/kim/AppData", "Users/kim/AppData/Roaming", "Users/kim/AppData/Roaming/AnyDesk", "Users/kim/.ollama/models",
            "ProgramData/Microsoft", "ProgramData/Microsoft/Network/Downloader", "inetpub", "inetpub/logs/LogFiles/W3SVC1", "Windows/System32/spool/PRINTERS",
        ):  # fmt: skip
            with self.subTest(chosen):
                names = {Path(name).name for name in TRACES if name.startswith(f"{chosen}/")}
                expected = {key for key in whole if key[1] in names}
                self.assertTrue(expected)
                self.assertLessEqual(expected, set(self.rows("case", TRACES, chosen)))

    def test_a_resumed_run_collects_them_again(self) -> None:
        versions = parser_versions()
        for kind in KINDS:
            self.assertIn(PLACE_RULE_VERSION, versions[kind].values())

    def test_what_counts_of_the_folders_above(self) -> None:
        for root, path, place in (
            ("C:\\", "C:\\Users\\kim\\A.txt", "/users/kim/a.txt"),
            ("D:\\AnyDesk\\Evidence", "D:\\AnyDesk\\Evidence\\A.txt", "/evidence/a.txt"),
            ("D:\\case\\C\\ProgramData\\AnyDesk\\logs", "D:\\case\\C\\ProgramData\\AnyDesk\\logs\\a", "/programdata/anydesk/logs/a"),
            ("C:\\Users\\me\\AppData\\Local\\Temp\\AnyDesk\\x", "C:\\Users\\me\\AppData\\Local\\Temp\\AnyDesk\\x\\a", "/x/a"),
            ("C:\\Users\\me\\AppData\\Local\\RapidTriage\\nginx\\filesystem", "C:\\Users\\me\\AppData\\Local\\RapidTriage\\nginx\\filesystem\\a", "/filesystem/a"),
            ("D:\\nginx\\C\\ProgramData\\AnyDesk\\etc\\x", "D:\\nginx\\C\\ProgramData\\AnyDesk\\etc\\x\\a", "/programdata/anydesk/etc/x/a"),
            ("C:\\ProgramData\\nginx\\filesystem\\Users", "C:\\ProgramData\\nginx\\filesystem\\Users\\a", "/users/a"),
        ):
            with self.subTest(root):
                chosen = PureWindowsPath(root)
                self.assertEqual(EvidencePlaces(chosen, (), "")(PureWindowsPath(path)), place)  # type: ignore[arg-type]

    def test_the_temporary_folder_of_this_mac_is_no_system_folder_of_the_evidence(self) -> None:
        temp = "var/folders/ab/c0/T"
        for root, place in (
            (f"/private/{temp}/AnyDesk/evidence", "/evidence/a"),
            (f"/{temp}/AnyDesk/evidence", "/evidence/a"),
            (f"/private/{temp}/case/ProgramData/AnyDesk", "/programdata/anydesk/a"),
            (f"/Volumes/Mac/private/{temp}/AnyDesk", "/var/folders/ab/c0/t/anydesk/a"),
            ("/Volumes/USB/AnyDesk/evidence", "/evidence/a"),
        ):
            with self.subTest(root):
                chosen = PurePosixPath(root)
                self.assertEqual(EvidencePlaces(chosen, (), "")(chosen / "a"), place)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
