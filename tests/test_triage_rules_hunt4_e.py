"""Triage-rule regressions of the hunt4-e findings (header fields, listing keys, built-in tasks, mail states)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.cloud.mail import mbox_message_row, normalize_cloud_mail
from rapidtriage.artifacts.email.sources import collect_eml
from rapidtriage.core.models import ArtifactRecord
from rapidtriage.core.triage_rules.base import split_windows_path
from tests.triage_cases import collector_rule_hits, row_refs, run_case
from tests.triage_cases.accounts import profile, task
from tests.triage_cases.antiforensics import hosts
from tests.triage_cases.email import MZ, attachment, message
from tests.triage_cases.execution import trace
from tests.triage_cases.media import camera
from tests.triage_cases.media import listed as listed_inventory

HEADER_RULES = (
    "email.spf_fail",
    "email.dkim_fail",
    "email.dmarc_fail",
    "email.reply_to_differs",
    "email.returnpath_from_mismatch",
    "email.date_vs_received_skew",
)

PHISH = b"""Return-Path: <bounce@evil.net>
Received: from mx.evil.net (mx.evil.net [203.0.113.5]) by mx.corp.com with ESMTP id a1; Sat, 04 May 2024 10:00:00 +0000
Authentication-Results: mx.corp.com; spf=fail smtp.mailfrom=evil.net; dkim=fail header.d=corp.com; dmarc=fail header.from=corp.com
From: CEO <ceo@corp.com>
Reply-To: x@evil.net
To: bob@corp.com
Subject: Wire transfer
Date: Wed, 01 May 2024 10:00:00 +0000
Message-ID: <a1@corp.com>

Please wire the money today.
"""

CLEAN = b"""Return-Path: <ceo@corp.com>
Received: from mx.corp.com by mx.corp.com with ESMTP id a2; Wed, 01 May 2024 10:00:05 +0000
Authentication-Results: mx.corp.com; spf=pass smtp.mailfrom=corp.com; dkim=pass header.d=corp.com; dmarc=pass header.from=corp.com
From: CEO <ceo@corp.com>
Reply-To: ceo@corp.com
To: bob@corp.com
Subject: Lunch
Date: Wed, 01 May 2024 10:00:00 +0000
Message-ID: <a2@corp.com>

Lunch at noon.
"""


def hits(rows: list[dict[str, object]], rule_id: str) -> set[int]:
    flagged, _expected, summary = run_case({"rows": rows}, rule_id)
    if summary["rule_errors"]:
        raise AssertionError(summary["rule_errors"])
    return {index for index, ref in enumerate(row_refs(rows)) if ref in flagged}


class EmailHeaderFieldTests(unittest.TestCase):
    def test_eml_and_mbox_rows_carry_the_headers_the_rules_read(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            records = []
            for name, raw in (("phish.eml", PHISH), ("clean.eml", CLEAN)):
                path = Path(temp) / name
                path.write_bytes(raw)
                records.extend(collect_eml(path))
            cloud = [
                ArtifactRecord("cloud-export", "cloud-mail", "Takeout/Mail/All mail.mbox", True, normalize_cloud_mail(mbox_message_row(raw), source_path="Takeout/Mail/All mail.mbox"))
                for raw in (PHISH, CLEAN)
            ]
            for rule_id in HEADER_RULES:
                with self.subTest(rule=rule_id):
                    self.assertEqual(collector_rule_hits(records, rule_id), {0})
                    self.assertEqual(collector_rule_hits(cloud, rule_id), {0})


class ListingKeyTests(unittest.TestCase):
    def test_listing_under_the_examiners_home_uses_the_scan_relative_path(self) -> None:
        base = r"C:\Users\analyst\cases\c1\filesystem"
        image_scan = {
            "files": "candidates",
            "row": {"path": base + r"\Users\bob\Downloads\readme.txt", "name": "readme.txt", "relative_path": "Users/bob/Downloads/readme.txt"},
        }
        profile_scan = {
            "files": "candidates",
            "row": {"path": r"C:\Users\bob\Downloads\readme.txt", "name": "readme.txt", "relative_path": "Downloads/readme.txt"},
        }
        evil = trace("amcache-entry", r"C:\Users\bob\Downloads\evil.exe")
        self.assertEqual(hits([image_scan, evil], "execution.deleted_executable"), {1})
        self.assertEqual(hits([profile_scan, evil], "execution.deleted_executable"), {1})

    def test_live_photo_of_a_phone_only_extraction_is_compared_by_host_path(self) -> None:
        dcim = r"D:\Case\private\var\mobile\Media\DCIM\100APPLE"
        rows = [
            camera("IMG_0001.HEIC", dcim, content_format="heic"),
            listed_inventory(dcim + r"\IMG_0001.HEIC"),
            camera("IMG_0002.HEIC", dcim, content_format="heic"),
            listed_inventory(dcim + r"\IMG_0002.HEIC"),
            listed_inventory(dcim + r"\IMG_0002.MOV"),
        ]
        flagged, _expected, summary = run_case({"rows": rows}, "media.live_photo_orphan")
        self.assertEqual({index for index, ref in enumerate(row_refs(rows)) if ref in flagged}, {0})
        self.assertNotIn("media.live_photo_orphan", {entry["id"] for entry in summary["not_evaluated"]})


class AccountRuleTests(unittest.TestCase):
    def test_task_actions_use_their_own_user_paths(self) -> None:
        uri = r"\Microsoft\Windows\Demo"
        script = {"command": r"C:\Windows\System32\wscript.exe", "arguments": "note.vbs"}
        system = {**script, "working_directory": r"C:\Windows\System32"}
        profile = {**script, "working_directory": r"C:\Users\sample\Documents"}
        rows = [
            task(r"\Demo", r"C:\Users\sample\Desktop\demo.exe", user_id="S-1-5-18"),
            task(r"\Demo", r"%USERPROFILE%\Desktop\viewer.exe"),
            task(r"\Demo", r"C:\ProgramData\Desktop\update.exe"),
            task(uri, actions=[system, profile]),
            task(uri, actions=[system]),
            task(uri, **profile),
            task(uri, **{**profile, "arguments": r"C:\Windows\System32\note.vbs"}),
            task(r"\Demo", r"C:\Users\sample\OneDrive\Desktop\demo.exe"),
            task(r"\Demo", r"%OneDrive%\Desktop\demo.exe"),
            task(r"\Demo", r"D:\Desktop\demo.exe"),
        ]
        self.assertEqual(hits(rows, "accounts.task_suspicious"), {0, 1, 3, 5, 7, 8, 9})

    def test_stock_windows_tasks_are_not_flagged(self) -> None:
        rows = [
            task(
                r"\Microsoft\Windows\Windows Defender\Windows Defender Scheduled Scan",
                r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090-0\MpCmdRun.exe",
                "Scan -ScheduleJob -ScanTrigger 55",
                user_id="S-1-5-18",
            ),
            task(r"\Microsoft\Windows\Autochk\Proxy", r"%windir%\system32\rundll32.exe", "/d acproxy.dll,PerformAutochkOperations", user_id="S-1-5-18"),
            task(r"\Microsoft\Windows\Application Experience\StartupAppTask", r"%windir%\system32\rundll32.exe", "Startupscan.dll,SusRunTask"),
            task(r"\Microsoft\Windows\Fake\Update", r"%windir%\system32\rundll32.exe", r"C:\Users\bob\AppData\Roaming\x.dll,Run"),
            task(r"\Evil", r"%windir%\system32\rundll32.exe", "shell32.dll,Control_RunDLL"),
            task(r"\Microsoft\Windows\Fake\Data", r"%windir%\system32\rundll32.exe", r"C:\ProgramData\x.dll,Run"),
            task(r"\Microsoft\Windows\Fake\Share", r"%windir%\system32\rundll32.exe", r"\\10.0.0.5\s\x.dll,Run"),
            task(r"\Microsoft\Windows\Fake\Quoted", r"%windir%\system32\rundll32.exe", r'"C:\Program Files\Vendor\v.dll",Run'),
        ]
        self.assertEqual(hits(rows, "accounts.task_suspicious"), {3, 4, 5, 6})

    def test_xp_profiles_under_systemdrive_are_normal(self) -> None:
        self.assertEqual(split_windows_path(r"%SystemDrive%\Documents and Settings\bob"), ("c", "documents and settings\\bob"))
        rows = [
            profile("S-1-5-21-1-2-3-1003", r"%SystemDrive%\Documents and Settings\bob"),
            profile("S-1-5-19", r"%SystemDrive%\Documents and Settings\LocalService"),
            profile("S-1-5-21-1-2-3-1013", r"C:\Temp\prof"),
        ]
        self.assertEqual(hits(rows, "accounts.profile_anomaly"), {2})


class SmallRuleTests(unittest.TestCase):
    def test_hosts_block_of_f_secure_and_withsecure(self) -> None:
        rows = [hosts("0.0.0.0", ["update.f-secure.com"]), hosts("127.0.0.1", ["download.withsecure.com"]), hosts("0.0.0.0", ["ads.example.com"])]
        self.assertEqual(hits(rows, "antiforensics.hosts_security_block"), {0, 1})

    def test_encrypted_office_attachment_is_not_a_disguise(self) -> None:
        rows = [
            message(attachments=[attachment("contract.docx", "d0cf11e0a1b11ae1")]),
            message(attachments=[attachment("invoice.docx", MZ)]),
        ]
        self.assertEqual(hits(rows, "email.attach_ext_mime_mismatch"), {1})

    def test_thunderbird_expunged_and_trash_are_measured_per_account(self) -> None:
        profile_root = r"C:\Users\alice\AppData\Roaming\Thunderbird\Profiles\x.default"
        store = profile_root + r"\Mail\pop.example.com"
        client = {"client_root": profile_root, "account": "alice@example.com"}
        rows = [
            message(store + r"\Inbox", folder="Inbox", submit_time="2025-06-01T00:00:00Z", **client),
            message(store + r"\Trash", folder="Trash", submit_time="2024-03-15T00:00:00Z", **client),
            message(store + r"\Inbox", folder="Inbox", deleted_state="deleted-or-recovered-candidate", submit_time="2025-05-25T00:00:00Z", **client),
        ]
        self.assertEqual(hits(rows, "email.deleted_folder_recent"), {2})


if __name__ == "__main__":
    unittest.main()
