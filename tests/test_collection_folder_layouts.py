"""Volume folders of triage collections: KAPE drive folders, Velociraptor uploads and the UAC ``[root]`` folder."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.email_clients.constants import WINDOWS_LIVE_MAIL
from rapidtriage.artifacts.email_clients.mail_stores import client_mail_path_filter
from rapidtriage.artifacts.linux import LinuxSystemArtifactsProvider
from rapidtriage.artifacts.macos import MacOsSystemArtifactsProvider
from rapidtriage.artifacts.windows.prefetch import WindowsPrefetchProvider
from rapidtriage.artifacts.windows.remote_access import WindowsRemoteAccessProvider
from rapidtriage.artifacts.windows.system.webshell import iis_application_host_profiles
from rapidtriage.core.app_data_coverage import scan_unclaimed_app_data
from rapidtriage.core.artifacts import run_artifact_collection
from rapidtriage.core.evidence_volumes import (
    NO_WINDOWS_VOLUME_NOTE,
    unix_volume_roots,
    windows_volumes,
)
from tests.test_collection_coverage import denied_folder
from tests.windows_artifact_fixtures import build_windows_artifact_fixture

LAYOUTS = (
    "C",
    "D",
    "uploads/auto/C%3A",
    "uploads/ntfs/%5C%5C.%5CC%3A",
    "HOST1/C",
    "Collection-HOST1-2024-11-05/uploads/auto/C%3A",
)
FIXED_PATH_KINDS = (
    "windows-prefetch",
    "browser",
    "recent-files",
    "windows-execution",
    "windows-os-account",
    "windows-remote-access",
    "windows-system",
)
IIS_CONFIG = """<configuration><system.applicationHost><sites><site name="a" id="1"><application path="/">
<virtualDirectory path="/" physicalPath="%SystemDrive%\\inetpub\\wwwroot" />
<virtualDirectory path="/d" physicalPath="D:\\web" />
<virtualDirectory path="/e" physicalPath="E:\\web" />
</application></site></sites></system.applicationHost></configuration>"""


def link_directory(link: Path, target: Path) -> None:
    """A directory link; a junction on Windows, which needs no privilege."""
    if os.name == "nt":
        subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True)
    else:
        link.symlink_to(target, target_is_directory=True)


class CollectionFolderLayoutTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.temp = Path(folder.name).resolve()
        self.root = self.temp / "case"
        self.root.mkdir()

    def write(self, relative: str, text: str = "x") -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def summary(self, root: Path, kind: str) -> dict:
        return run_artifact_collection(root, kind=kind, use_cache=False)["summary"]

    def paths(self, root: Path, kind: str) -> list[str]:
        return [row["path"] for row in run_artifact_collection(root, kind=kind, use_cache=False)["artifacts"]]

    def test_every_layout_gives_the_rows_of_the_mounted_volume(self):
        """KAPE writes ``<tdest>\\C\\...``; Velociraptor ``reporting/container.go`` writes
        ``uploads/<accessor>/<path>`` and ``utils/sanitize.go`` encodes ``:`` as ``%3A`` and ``\\`` as ``%5C``."""
        volume = self.temp / "volume"
        build_windows_artifact_fixture(volume)
        expected = {kind: self.summary(volume, kind) for kind in FIXED_PATH_KINDS}
        for number, layout in enumerate(LAYOUTS):
            root = self.temp / f"layout{number}"
            shutil.copytree(volume, root / layout)
            for kind in FIXED_PATH_KINDS:
                with self.subTest(layout=layout, kind=kind):
                    found = self.summary(root, kind)
                    self.assertEqual(found["artifact_type_counts"], expected[kind]["artifact_type_counts"])
                    # WHY: provenance: some files of the fixture evidence are fragments and are named, in every layout alike.
                    self.assertEqual(len(found.get("collection_notes", [])), len(expected[kind].get("collection_notes", [])))
                    self.assertNotIn(NO_WINDOWS_VOLUME_NOTE, found.get("collection_notes", []))

    def test_a_volume_and_a_drive_folder_side_by_side_give_each_file_once(self):
        """Every row keeps the path of its own drive folder."""
        for prefix in ("", "C/", "D/"):
            self.write(f"{prefix}Users/kim/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/run.bat")
            self.write(f"{prefix}Windows/System32/drivers/etc/hosts", "10.0.0.1 server\n")
        rows = run_artifact_collection(self.root, kind="windows-system", use_cache=False)["artifacts"]
        for artifact_type, tail in (("startup-item", "run.bat"), ("hosts-file", "hosts")):
            found = [Path(row["path"]) for row in rows if row["artifact_type"] == artifact_type]
            self.assertEqual(
                [path.relative_to(self.root).parts[0] for path in found if path.name == tail],
                ["Users" if tail == "run.bat" else "Windows", "C", "D"],
            )

    def test_a_drive_folder_that_leaves_the_root_is_not_read(self):
        """Forensic boundary: a junction to a folder outside the evidence root is no volume."""
        outside = self.temp / "outside"
        (outside / "Windows").mkdir(parents=True)
        link_directory(self.root / "C", outside)
        self.assertEqual([volume.path for volume in windows_volumes(self.root)], [self.root])

    def test_a_drive_folder_that_links_to_another_one_is_listed_once(self):
        """Two names of one evidence folder give one volume."""
        self.write("C/Windows/win.ini")
        link_directory(self.root / "D", self.root / "C")
        self.assertEqual([volume.path for volume in windows_volumes(self.root)], [self.root, self.root / "C"])

    def test_one_letter_folders_without_windows_content_are_no_drives(self):
        """``C`` beside sources is a plain folder: no drive layout holds only such names."""
        self.write("C/main.c")
        self.assertEqual([volume.path for volume in windows_volumes(self.root)], [self.root])

    def test_a_missing_windows_volume_is_reported(self):
        """Zero rows from fixed paths are no finding when the evidence folder holds no Windows volume."""
        self.write("documents/a.txt")
        for kind in FIXED_PATH_KINDS:
            with self.subTest(kind=kind):
                self.assertEqual(self.summary(self.root, kind)["collection_notes"], [NO_WINDOWS_VOLUME_NOTE])

    def test_a_denied_folder_of_one_drive_leaves_the_other_drive(self):
        """One refusal names what was not read; the rows of the other drive folder stay."""
        for drive in ("C", "D"):
            self.write(f"{drive}/Windows/Prefetch/A.EXE-00000001.pf")
            self.write(f"{drive}/Users/kim/Documents/s.rdp", "full address:s:host.example\n")
        for provider, denied, artifact_type in (
            (WindowsPrefetchProvider(), "Windows/Prefetch", "prefetch-invalid-content"),
            (WindowsRemoteAccessProvider(), "Users", "rdp-config"),
        ):
            with self.subTest(provider=provider.name), denied_folder(self.root / "C" / denied):
                rows = list(provider.collect(self.root))
            found = [
                (row.artifact_type, Path(row.path).resolve().relative_to(self.root).parts[0])
                for row in rows
                if row.artifact_type in {artifact_type, "collection-error"}
            ]
            self.assertEqual(sorted(found), sorted([("collection-error", "C"), (artifact_type, "D")]))

    def test_iis_paths_resolve_to_the_drive_folder_of_the_collection(self):
        """``physicalPath`` of applicationHost.config: a drive that was not collected resolves to nothing."""
        self.write("C/Windows/System32/inetsrv/config/applicationHost.config", IIS_CONFIG)
        self.write("D/web/index.aspx")
        profile = iis_application_host_profiles(self.root)[0]
        resolved = [item["resolved_physical_path"] for item in profile["sites"][0]["applications"]]
        self.assertEqual(resolved, [str(self.root / "C" / "inetpub" / "wwwroot"), str(self.root / "D" / "web"), ""])

    def test_mail_client_files_have_an_owner_in_a_drive_folder(self):
        """The e-mail provider skips what the mail client provider reads, so one message stays one row."""
        message = self.write("C/Users/kim/AppData/Local/Microsoft/Windows Live Mail/a.eml")
        self.assertEqual(client_mail_path_filter(self.root)(message), WINDOWS_LIVE_MAIL)

    def test_unparsed_app_data_is_counted_in_a_drive_folder(self):
        """Databases without a parser are disclosed for a collection as for a mounted volume."""
        self.write("C/Users/kim/AppData/Roaming/SomeApp/store/data.sqlite")
        self.assertEqual(scan_unclaimed_app_data(self.root), {"SomeApp": 1})

    def test_linux_and_macos_collections(self):
        """UAC copies files below ``[root]`` (``uac`` script); Velociraptor below ``uploads/<accessor>``."""
        for prefix in ("[root]", "uploads/auto", "uac-host-linux/[root]"):
            root = self.temp / prefix.replace("/", "_")
            for relative, text in (
                ("etc/passwd", "kim:x:1000:1000::/home/kim:/bin/bash\n"),
                ("home/kim/.bash_history", "id\n"),
            ):
                path = root / prefix / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
            with self.subTest(prefix=prefix):
                self.assertEqual(unix_volume_roots(root), [root, root / prefix])
                types = [row.artifact_type for row in LinuxSystemArtifactsProvider().collect(root)]
                self.assertEqual((types.count("linux-user-profile"), types.count("linux-shell-history")), (1, 1))

    def test_macos_collection_users(self):
        """The folder ``[root]`` of a UAC collection is no macOS user."""
        self.write("[root]/Library/Receipts/x.plist")
        self.write("[root]/private/var/db/x")
        rows = list(MacOsSystemArtifactsProvider().collect(self.root))
        self.assertNotIn("macos-user-profile", [row.artifact_type for row in rows])
        self.write("[root]/Users/kim/Library/x")
        rows = list(MacOsSystemArtifactsProvider().collect(self.root))
        self.assertEqual(
            [row.details["user_name"] for row in rows if row.artifact_type == "macos-user-profile"], ["kim"]
        )


if __name__ == "__main__":
    unittest.main()
