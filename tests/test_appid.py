"""점프리스트 AppID 계산과 역매칭.

AppID 는 실행 파일 경로의 CRC-64 다. 해시라 역산은 안 되지만, 증거 안에서 이미 본 실행
파일 경로를 같은 식으로 해싱해 맞추면 앱 이름을 **계산으로** 얻는다. 외운 해시 표를 쓰면
틀린 앱 이름이 들어가고, 포렌식에서 틀린 이름은 빈 칸보다 나쁘다.
"""

from __future__ import annotations

import datetime as dt
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.recent_files import (
    JUMPLIST_CAPABILITIES,
    WindowsRecentFilesProvider,
    appid_resolution_fields,
    build_appid_index,
    prefetch_device_path_to_drive,
)
from rapidtriage.core.appid import appid_candidates, appid_for_path, resolve_appid
from tests.test_d14_events import cfb_v4, destlist_v4
from tests.windows_artifact_fixtures import build_minimal_lnk

#: 공개된 AppID. 알고리즘이 맞는지 이 값들로 확인한다
#: (Hexacorn appid_calc.pl v0.3, https://hexacorn.com/tools/appid_calc.pl).
PUBLISHED_APPIDS = {
    r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\notepad.exe": "9b9cdc69c1c24e2b",
    r"{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}\notepad.exe": "918e0ecb43d17e23",
    "MICROSOFT.INTERNETEXPLORER.DEFAULT": "28c8b86deab549a1",
}


class AppIdAlgorithmTests(unittest.TestCase):
    def test_published_appids_are_reproduced(self) -> None:
        for path, expected in PUBLISHED_APPIDS.items():
            with self.subTest(path=path):
                self.assertEqual(appid_for_path(path), expected)

    def test_a_real_path_reaches_the_published_system32_appid(self) -> None:
        """윈도우는 알려진 폴더 아래 경로를 폴더 GUID 로 바꿔 해싱한다."""
        candidates = dict(appid_candidates(r"c:\windows\system32\notepad.exe"))
        self.assertIn("9b9cdc69c1c24e2b", candidates)
        self.assertEqual(
            candidates["9b9cdc69c1c24e2b"],
            r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\notepad.exe",
        )

    def test_the_hash_is_case_insensitive_and_slash_normalised(self) -> None:
        self.assertEqual(
            appid_candidates(r"C:\Windows\System32\NOTEPAD.EXE")[0][0],
            appid_candidates("c:/windows/system32/notepad.exe")[0][0],
        )

    def test_program_files_yields_both_bitness_candidates(self) -> None:
        """같은 실행 파일이 32비트·64비트 폴더에 따라 다른 AppID 를 갖는다."""
        hashed = [form for _appid, form in appid_candidates(r"C:\Program Files\App\app.exe")]
        self.assertIn(r"{6D809377-6AF0-444B-8957-A3773F02200E}\App\app.exe", hashed)
        self.assertIn(r"{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}\App\app.exe", hashed)

    def test_resolve_returns_none_when_the_path_was_never_seen(self) -> None:
        """증거에서 그 실행 파일을 보지 못했으면 말할 수 있는 것이 없다."""
        self.assertIsNone(resolve_appid("9b9cdc69c1c24e2b", [r"C:\Windows\System32\cmd.exe"]))

    def test_resolve_reports_what_it_matched_on(self) -> None:
        matched = resolve_appid("9b9cdc69c1c24e2b", [r"c:\windows\system32\notepad.exe"])
        assert matched is not None
        self.assertEqual(matched["application_name"], "notepad.exe")
        self.assertEqual(matched["appid_match_basis"], "crc64-of-evidence-path")
        self.assertEqual(
            matched["appid_hashed_form"],
            r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\notepad.exe",
        )

    def test_empty_and_quoted_paths_do_not_crash(self) -> None:
        self.assertEqual(appid_candidates(""), [])
        self.assertEqual(appid_candidates('   "  "  '), [])


class JumplistAppIdResolutionTests(unittest.TestCase):
    def test_an_unmatched_appid_leaves_the_name_empty_and_says_why(self) -> None:
        fields = appid_resolution_fields("0123456789abcdef", {})
        self.assertEqual(fields["application_name"], "")
        self.assertEqual(fields["application_name_status"], "appid-not-matched-in-evidence")
        self.assertEqual(fields["application_name_basis"], "")

    def test_the_capability_flag_says_the_mapping_runs(self) -> None:
        self.assertTrue(JUMPLIST_CAPABILITIES["appid_hash_mapping"])

    def test_a_jumplist_gets_its_name_from_a_start_menu_shortcut(self) -> None:
        """시작 메뉴 바로가기가 가리키는 실행 파일이 그 PC 에 설치된 앱 목록이다."""
        target = r"C:\Program Files\Notepad++\notepad++.exe"
        appid = next(
            value
            for value, form in appid_candidates(target)
            if form.startswith("{905E63B6")
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            programs = root / "ProgramData" / "Microsoft" / "Windows" / "Start Menu" / "Programs"
            programs.mkdir(parents=True)
            (programs / "Notepad++.lnk").write_bytes(
                build_minimal_lnk(target, dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc))
            )
            jumplists = (
                root / "Users" / "alice" / "AppData" / "Roaming" / "Microsoft" / "Windows"
                / "Recent" / "AutomaticDestinations"
            )
            jumplists.mkdir(parents=True)
            (jumplists / f"{appid}.automaticDestinations-ms").write_bytes(
                b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 600
            )
            # 증거에 없는 앱의 점프리스트: 이름이 비어야 한다.
            (jumplists / "0123456789abcdef.automaticDestinations-ms").write_bytes(
                b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 600
            )
            rows = {
                Path(record.path).stem.split(".", 1)[0]: record.details
                for record in WindowsRecentFilesProvider().collect(root)
                if record.artifact_type == "jumplist-automatic"
            }
        self.assertEqual(rows[appid]["application_name"], "notepad++.exe")
        self.assertEqual(rows[appid]["application_path"], target)
        self.assertEqual(rows[appid]["application_name_status"], "matched")
        self.assertEqual(rows[appid]["application_name_basis"], "crc64-appid-of-shortcut-target")
        unknown = rows["0123456789abcdef"]
        self.assertEqual(unknown["application_name"], "")
        self.assertEqual(unknown["application_name_status"], "appid-not-matched-in-evidence")

    def test_every_jumplist_entry_carries_the_resolved_app_name(self) -> None:
        """앱 이름은 점프리스트 전체의 것이다: 항목 행도 컨테이너와 같은 이름을 단다."""
        target = r"C:\Program Files\Notepad++\notepad++.exe"
        appid = next(value for value, form in appid_candidates(target) if form.startswith("{905E63B6"))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            programs = root / "ProgramData" / "Microsoft" / "Windows" / "Start Menu" / "Programs"
            programs.mkdir(parents=True)
            (programs / "Notepad++.lnk").write_bytes(
                build_minimal_lnk(target, dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc))
            )
            jumplists = (
                root / "Users" / "alice" / "AppData" / "Roaming" / "Microsoft" / "Windows"
                / "Recent" / "AutomaticDestinations"
            )
            jumplists.mkdir(parents=True)
            (jumplists / f"{appid}.automaticDestinations-ms").write_bytes(cfb_v4(destlist_v4(2, 2)))
            entries = [
                record.details
                for record in WindowsRecentFilesProvider().collect(root)
                if record.artifact_type == "jumplist-entry"
            ]
        self.assertEqual(len(entries), 2)
        for entry in entries:
            self.assertEqual(entry["application_name"], "notepad++.exe")
            self.assertEqual(entry["application_path"], target)
            self.assertEqual(entry["application_name_status"], "matched")
            self.assertEqual(entry["application_name_basis"], "crc64-appid-of-shortcut-target")

    def test_the_index_only_takes_executables(self) -> None:
        """문서 바로가기는 앱이 아니다: 색인에 들어가면 엉뚱한 이름이 붙는다."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            programs = root / "ProgramData" / "Microsoft" / "Windows" / "Start Menu" / "Programs"
            programs.mkdir(parents=True)
            document = r"C:\Users\alice\Documents\report.docx"
            (programs / "Report.lnk").write_bytes(
                build_minimal_lnk(document, dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc))
            )
            index = build_appid_index(root)
        self.assertNotIn(appid_candidates(document)[0][0], index)


class AppIdIndexSourceTests(unittest.TestCase):
    """바로가기만 보면 시작 메뉴에 올라온 앱만 잡힌다.

    실제 사건 수집에서 점프리스트 111개 중 23개만 이름이 나왔다. 명령줄로만 실행한 앱은
    바로가기가 없다. 프리패치와 Amcache 는 **실제로 실행된** 것의 전체 경로를 들고 있다.
    """

    def test_a_prefetch_volume_path_becomes_a_drive_path(self) -> None:
        self.assertEqual(
            prefetch_device_path_to_drive(r"\DEVICE\HARDDISKVOLUME3\WINDOWS\SYSTEM32\NOTEPAD.EXE"),
            r"C:\WINDOWS\SYSTEM32\NOTEPAD.EXE",
        )
        # 그 형태가 아니면 쓰지 않는다 — 엉뚱한 경로를 만들지 않는다.
        self.assertEqual(prefetch_device_path_to_drive(r"C:\Windows\notepad.exe"), "")
        self.assertEqual(prefetch_device_path_to_drive(""), "")

    def test_prefetch_fills_an_app_without_a_shortcut(self) -> None:
        target = r"C:\PROGRAM FILES\TOOL\tool.exe"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prefetch = root / "Windows" / "Prefetch"
            prefetch.mkdir(parents=True)
            device = "\\DEVICE\\HARDDISKVOLUME1\\PROGRAM FILES\\TOOL\\tool.exe"
            (prefetch / "TOOL.EXE-ABCD1234.pf").write_bytes(
                b"MAM\x84" + b"\x00" * 40 + device.encode("utf-16-le") + b"\x00\x00"
            )
            index = build_appid_index(root)
        expected = dict(appid_candidates(target))
        self.assertTrue(expected)
        for appid in expected:
            self.assertEqual(index.get(appid), target)

    def test_amcache_paths_join_the_index(self) -> None:
        target = r"C:\Users\alice\AppData\Local\Programs\app\app.exe"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hive = root / "Windows" / "appcompat" / "Programs"
            hive.mkdir(parents=True)
            (hive / "Amcache.hve").write_bytes(b"regf" + b"\x00" * 32 + target.encode("utf-16-le") + b"\x00\x00")
            index = build_appid_index(root)
        self.assertIn(appid_candidates(target)[0][0], index)

    def test_a_document_path_never_enters_the_index(self) -> None:
        """실행 파일이 아닌 경로가 들어가면 점프리스트에 엉뚱한 이름이 붙는다."""
        document = r"C:\Users\alice\Documents\report.docx"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hive = root / "Windows" / "appcompat" / "Programs"
            hive.mkdir(parents=True)
            (hive / "Amcache.hve").write_bytes(b"regf" + document.encode("utf-16-le"))
            index = build_appid_index(root)
        self.assertNotIn(appid_candidates(document)[0][0], index)


if __name__ == "__main__":
    unittest.main()
