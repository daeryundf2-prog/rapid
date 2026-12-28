"""Check that the NIST scorer compares every published value and not only the presence of a row."""

import contextlib
import copy
import io
import json
import runpy
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

answers = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts" / "public-nist-leakage-answers.py"))
HOME = "C:\\Users\\informant\\"
HIVE = "X:\\run\\_e01\\fs\\Users\\informant\\NTUSER.DAT"
WRONG_TIME = "1999-01-01T00:00:00+00:00"
SPY = "spy <spy.conspirator@nist.gov>"
IAMAN = "iaman <iaman.informant@nist.gov>"


class FakeRun(answers["Run"]):
    """A run made of (provider, type, row) and rows of the file list."""

    def __init__(self, rows=(), files=(), image=None):
        super().__init__(Path("unused"))
        self.table = rows
        self.listing = list(files)
        self.image = image or {"source_integrity": {}, "partition_table": []}

    def rows(self, provider, *types):
        for source, kind, row in self.table:
            if source == provider and (not types or kind in types):
                yield {"_type": kind, "_path": HIVE, **row}


def graded(group, name, rows=(), **more):
    found = [entry for entry in answers["grade"](FakeRun(rows, **more)) if (entry.group, entry.item) == (group, name)]
    assert len(found) == 1, (group, name, len(found))
    return found[0]


# WHY: group, item, provider, row type, a row as the run writes it, and a wrong value for each published field of the evidence.
CASES = (
    ("System", "operating system", "windows-registry", "windows-os-version",
     {"product_name": "Windows 7 Ultimate", "current_version": "6.1", "current_build": "7601", "registered_owner": "informant",
      "system_root": "C:\\Windows", "install_date": "2015-03-22T14:34:26+00:00"},
     {"product_name": "Windows 7 Home", "current_version": "6.2", "current_build": "7600", "registered_owner": "x", "system_root": "D:\\Windows",
      "install_date": WRONG_TIME}),
    ("System", "time zone", "windows-registry", "windows-timezone",
     {"time_zone_key_name": "Eastern Standard Time", "bias_minutes": 300, "daylight_bias_minutes": -60},
     {"time_zone_key_name": "UTC", "bias_minutes": 0, "daylight_bias_minutes": 0}),
    ("System", "computer name", "windows-registry", "windows-computer-name",
     {"computer_name": "INFORMANT-PC", "tcpip_hostname": "informant-PC"}, {"computer_name": "OTHER", "tcpip_hostname": "OTHER"}),
    ("System", "last shutdown", "windows-registry", "windows-control-set",
     {"last_shutdown_at": "2015-03-25T15:31:05.2320087+00:00"}, {"last_shutdown_at": WRONG_TIME}),
    ("System", "DHCP interface", "windows-registry", "windows-network-interface",
     {"dhcp_ip_address": "10.11.11.129", "dhcp_subnet_mask": "255.255.255.0", "dhcp_name_server": "10.11.11.2", "dhcp_domain": "localdomain",
      "dhcp_default_gateway": "10.11.11.2", "dhcp_enabled": True, "dhcp_server": "10.11.11.254"},
     {"dhcp_ip_address": "10.11.11.12", "dhcp_subnet_mask": "255.0.0.0", "dhcp_name_server": "10.11.11.254", "dhcp_domain": "x",
      "dhcp_default_gateway": "10.11.11.254", "dhcp_enabled": False, "dhcp_server": "10.11.11.2"}),
    ("Accounts", "informant", "windows-os-account", "windows-sam-account",
     {"rid": 1000, "user_name": "informant", "logon_count": 10, "account_disabled": False,
      "names_key_last_written_at": "2015-03-22T14:33:54+00:00", "last_logon_at": "2015-03-25T14:45:59+00:00",
      "last_failed_logon_at": "2015-03-25T14:45:43+00:00"},
     {"user_name": "x", "logon_count": 11, "account_disabled": True, "names_key_last_written_at": WRONG_TIME,
      "last_logon_at": WRONG_TIME, "last_failed_logon_at": ""}),
    ("Installed programs", "Bonjour", "windows-registry", "windows-installed-program",
     {"display_name": "Bonjour", "display_version": "3.0.0.10", "publisher": "Apple Inc.",
      "install_location": "C:\\Program Files (x86)\\Bonjour\\", "timestamp": "2015-03-23T20:00:58.04+00:00"},
     {"display_version": "3.0", "publisher": "x", "install_location": "C:\\Bonjour", "timestamp": WRONG_TIME}),
    ("USB devices", "4C530012450531101593 in the registry", "windows-registry", "windows-usb-device",
     {"serial_number": "4C530012450531101593&0", "friendly_name": "SanDisk Cruzer Fit USB Device",
      "first_install_at": "2015-03-23T18:31:11+00:00", "key_last_written_at": "2015-03-24T13:38:00+00:00"},
     {"friendly_name": "x", "first_install_at": WRONG_TIME, "key_last_written_at": WRONG_TIME}),
    ("USB devices", "4C530012450531101593 in setupapi.dev.log", "windows-system", "usb-setupapi-device",
     {"serial_number": "4C530012450531101593", "first_install_at": "2015-03-23T14:31:09.394"}, {"first_install_at": "2015-03-23T18:31:09.394"}),
    ("USB devices", "volume name of the second stick", "windows-registry", "windows-mounted-device",
     {"mount_kind": "volume-label", "drive_letter": "E:", "volume_label": "IAMAN $_@", "key_last_written_at": "2015-03-24T13:58:34+00:00"},
     {"volume_label": "x", "key_last_written_at": WRONG_TIME}),
    ("Network drive", "Run dialog", "windows-registry", "registry-user-activity",
     {"user_activity_category": "run-dialog-mru", "activity_value": "\\\\10.11.11.128\\secured_drive", "timestamp": "2015-03-23T20:23:28+00:00"},
     {"activity_value": "\\\\10.11.11.129\\secured_drive", "timestamp": WRONG_TIME}),
    ("Volume shadow copy", "OutlookOST is excluded", "windows-registry", "windows-backup-exclusion",
     {"value_name": "OutlookOST", "excluded_paths": ["$UserProfile$\\AppData\\Local\\Microsoft\\Outlook\\*.ost"]}, {"excluded_paths": ["*.pst"]}),
    ("Volume shadow copy", "store, time, size and identifiers", "windows-filesystem", "vss-shadow-copy",
     {"store_identifier": "9b365826-d2ef-11e4-b734-000c29ff2429", "shadow_copy_created_at": "2015-03-25T14:57:27.29Z",
      "store_file_size_bytes": 335544320, "shadow_copy_identifier": "8f1a2a2d-ce6b-42a5-b92b-f13e65d9c2cb",
      "shadow_copy_set_identifier": "56e43eb5-ac18-4f06-a521-1e17712b7ced", "store_file_path": "X:\\System Volume Information\\"
      "{9b365826-d2ef-11e4-b734-000c29ff2429}{3808876b-c176-4e48-b7ae-04046e6cc752}"},
     {"store_identifier": "x", "shadow_copy_created_at": "2015-03-25T14:58:27Z", "store_file_size_bytes": 1, "shadow_copy_identifier": "x",
      "shadow_copy_set_identifier": "x", "store_file_path": "x"}),
    ("Execution, Prefetch", "C:\\Windows\\System32\\StikyNot.exe", "windows-prefetch", "prefetch-file",
     {"header_executable_name": "STIKYNOT.EXE", "executable_reference_path": "\\DEVICE\\HARDDISKVOLUME2\\WINDOWS\\SYSTEM32\\STIKYNOT.EXE",
      "run_count": 2, "last_run_at": "2015-03-24T18:31:55.79+00:00"},
     {"executable_reference_path": "\\DEVICE\\HARDDISKVOLUME2\\TEMP\\STIKYNOT.EXE", "run_count": 3, "last_run_at": WRONG_TIME}),
    ("Execution, UserAssist", "C:\\PROGRAM FILES\\Microsoft Office\\Office15\\EXCEL.EXE", "windows-execution", "userassist-schema-entry",
     {"display_path": "%PROGRAMFILES%\\Microsoft Office\\Office15\\EXCEL.EXE", "run_counter": 1, "timestamp": "2015-03-23T20:26:50+00:00"},
     {"display_path": "D:\\EXCEL.EXE", "run_counter": 2, "timestamp": WRONG_TIME}),
    ("Execution, UserAssist", "C:\\Users\\informant\\Downloads\\icloudsetup.exe", "windows-execution", "userassist-schema-entry",
     {"display_path": "C:\\Users\\informant\\Downloads\\icloudsetup.exe", "run_counter": 0, "timestamp": ""},
     {"run_counter": 1, "timestamp": WRONG_TIME}),
    ("Execution, ShimCache", "22T11:11:04 C:\\Users\\informant\\Desktop\\temp\\IE11-Windows6.1-x64-en-us.exe", "windows-execution",
     "shimcache-schema-entry",
     {"executable_path": "C:\\Users\\informant\\Desktop\\temp\\IE11-Windows6.1-x64-en-us.exe", "timestamp": "2015-03-22T15:11:04.8+00:00"},
     {"executable_path": "D:\\IE11-Windows6.1-x64-en-us.exe", "timestamp": WRONG_TIME}),
    ("Logon and power events", "4608 22T10:51:14", "eventlog", "eventlog-event",
     {"event_id": "4608", "channel": "Security", "timestamp": "2015-03-22T14:51:14.9+00:00"}, {"timestamp": WRONG_TIME}),
    ("CD burning, registry", "burning option chosen", "windows-registry", "registry-key-tree-node",
     {"key_path": "HKU\\S-1-5-21-1000\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\CD Burning", "value_names": [],
      "last_written_at": "2015-03-24T20:53:16.6+00:00"}, {"last_written_at": WRONG_TIME}),
    ("Browser pages", "23T14:06:01 Chrome http://en.wikipedia.org/wiki/Intellectual_property", "browser", "browser-visit",
     {"browser": "chrome", "user": "informant", "url": "http://en.wikipedia.org/wiki/Intellectual_property", "timestamp": "2015-03-23T18:06:01+00:00"},
     {"timestamp": WRONG_TIME}),
    ("Browser searches", "23T14:08:31 IE11 DLP DRM", "browser", "browser-search",
     {"browser": "ie-edge-legacy", "user": "informant", "url": "http://www.bing.com/search?q=DLP%20DRM&qs=n", "timestamp": "2015-03-23T18:08:31+00:00"},
     {"timestamp": WRONG_TIME}),
    ("Explorer search", "secret", "windows-registry", "registry-user-activity",
     {"user_activity_category": "wordwheel-query", "activity_value": "secret", "timestamp": "2015-03-23T18:40:17+00:00"},
     {"activity_value": "secrets", "timestamp": WRONG_TIME}),
    ("Pages in Windows.edb", "22T11:09:23 http://www.msn.com/?ocid=iehp", "windows-search-index", "windows-search-indexed-page",
     {"url": "http://www.msn.com/?ocid=iehp", "visited_at": "2015-03-22T15:09:23+00:00"}, {"visited_at": WRONG_TIME}),
    ("Mail account", "address", "windows-search-index", "email-message", {"account": "iaman.informant@nist.gov"}, {"account": "x@nist.gov"}),
    ("Mail messages in the OST", "23T13:29:27 Hello, Iaman / How are you doing?", "email", "email-message",
     {"_path": "X:\\iaman.informant@nist.gov.ost::Inbox", "from": SPY, "to": IAMAN, "subject": "Hello, Iaman", "folder": "Mailbox/Inbox",
      "date": "2015-03-23T17:29:27Z", "attachments": [], "body_preview": "How are you doing?"},
     {"from": IAMAN, "to": SPY, "subject": "RE: Hello, Iaman", "folder": "Mailbox/Sent Items", "date": WRONG_TIME,
      "attachments": [{"filename": "x.zip"}]}),
    ("Mail messages in Windows.edb", "24T15:32:42 Watch out! / USB device may be easily detected.", "windows-search-index", "email-message",
     {"from": "spy", "to": IAMAN, "subject": "Watch out!", "folder": "/iaman.informant@nist.gov/Inbox", "date": "2015-03-24T19:32:42+00:00",
      "body_excerpt": "USB device may be easily detected. \r\n\r\nSo, try another method."},
     {"from": "iaman", "to": "x@nist.gov", "subject": "Watch out", "folder": "/x/Drafts", "date": WRONG_TIME}),
    ("Renamed files ($UsnJrnl)", "59814352 [secret_project]_final_meeting.pptx", "windows-filesystem", "usn-record",
     {"usn": 59814352, "file_name": "[secret_project]_final_meeting.pptx", "file_path": "[secret_project]_final_meeting.pptx",
      "timestamp": "2015-03-24T13:52:35.7+00:00", "reason": "RENAME_OLD_NAME"},
     {"file_name": "x.pptx", "file_path": "Desktop\\[secret_project]_final_meeting.pptx", "timestamp": WRONG_TIME, "reason": "RENAME_NEW_NAME"}),
    ("Folders opened (ShellBags)", "24T10:01:14 E:\\Secret Project Data\\proposal", "windows-shellbags", "shellbag-entry",
     {"shell_path": "My Computer\\E:\\Secret Project Data\\proposal", "timestamp": "2015-03-24T14:01:14.3+00:00"}, {"timestamp": WRONG_TIME}),
    ("Files opened (LNK, jump lists, Office)", "Windows-LNK 24T17:01:10 D:\\Penguins.jpg", "recent-files", "recent-shortcut",
     {"user": "informant", "location": "recent", "target_path": "D:\\Penguins.jpg", "source_file_mtime": "2015-03-24T21:01:10+00:00"},
     {"target_path": "E:\\Penguins.jpg", "source_file_mtime": WRONG_TIME}),
    ("Files opened (LNK, jump lists, Office)", "JumpList 23T16:27:33 V:\\Secret Project Data\\final", "recent-files", "jumplist-entry",
     {"user": "informant", "destlist_path": "V:\\Secret Project Data\\final", "destlist_last_modified_at": "2015-03-23T20:27:33+00:00"},
     {"destlist_path": "V:\\final", "destlist_last_modified_at": WRONG_TIME}),
    ("Files opened (LNK, jump lists, Office)", "Office-registry 23T16:27:37 V:\\Secret Project Data\\final\\[secret_project]_final_meeting.pptx",
     "windows-registry", "registry-office-mru",
     {"mru_kind": "file", "file_path": "V:\\Secret Project Data\\final\\[secret_project]_final_meeting.pptx",
      "last_opened_at": "2015-03-23T20:27:37+00:00"},
     {"file_path": "E:\\[secret_project]_final_meeting.pptx", "last_opened_at": WRONG_TIME}),
    ("Sticky Notes", "text", "generic-documents", "sticky-note", {"text_preview": "Tomorrow... Everything will be OK..."}, {"text_preview": "Today"}),
    ("Desktop files in Windows.edb", "temp\\Koala.jpg", "windows-search-index", "windows-search-missing-file",
     {"item_path": HOME + "Desktop\\temp\\Koala.jpg", "created_at": "2015-03-24T19:52:47+00:00"}, {"created_at": WRONG_TIME}),
    ("Recycle Bin", "$IU3FKWI.jpg Koala.jpg", "windows-filesystem", "recycle-bin-entry",
     {"recycle_id": "U3FKWI.jpg", "original_path": HOME + "AppData\\Local\\Microsoft\\Windows\\Burn\\Burn\\Koala.jpg",
      "deleted_at": "2015-03-24T20:11:42+00:00"}, {"original_path": HOME + "Koala.jpg", "deleted_at": WRONG_TIME}),
    ("Wiped and deleted files ($UsnJrnl)", "wiped Koala.jpg", "windows-filesystem", "usn-record",
     {"usn": 1, "file_name": "Koala.jpg", "timestamp": "2015-03-25T15:14:00+00:00"}, {"timestamp": "2015-03-25T15:15:00+00:00"}),
    ("Google Drive log", "created happy_holiday.jpg", "cloud-sync", "cloud-sync-event",
     {"operation": "local-create", "file_name": "happy_holiday.jpg", "timestamp": "2015-03-23T20:32:35+00:00", "size": 440517,
      "file_modified_at": "2015-01-29T20:35:14.5+00:00"}, {"timestamp": WRONG_TIME, "size": 1, "file_modified_at": WRONG_TIME}),
    ("Google Drive log", "account and its logon", "cloud-sync", "cloud-sync-event",
     {"operation": "sign-in", "actor": "iaman.informant.personal@gmail.com", "timestamp": "2015-03-23T20:05:32+00:00"},
     {"actor": "x@gmail.com", "timestamp": WRONG_TIME}),
)


def case(group, name):
    return copy.deepcopy(next((entry[2], entry[3], entry[4]) for entry in CASES if entry[:2] == (group, name)))


class PublishedValuesTests(unittest.TestCase):
    def test_a_row_is_found_only_when_every_published_value_agrees(self):
        for group, name, provider, kind, row, wrong in CASES:
            with self.subTest(group=group, item=name):
                self.assertEqual(graded(group, name, [(provider, kind, row)]).result, "found")
                self.assertEqual(graded(group, name).result, "missing")
            for field, value in wrong.items():
                with self.subTest(group=group, item=name, field=field):
                    entry = graded(group, name, [(provider, kind, {**row, field: value})])
                    self.assertEqual((entry.result, len(entry.differs) > 0), ("wrong", True))

    def test_file_times_and_folder_come_from_the_file_list(self):
        path = HOME + "Desktop\\Resignation_Letter_(Iaman_Informant).docx"
        name = ("Resignation letter", "$STANDARD_INFORMATION times")
        changed = "2015-03-24T18:59:30.6+00:00"
        row = {"path": path, "fs_created_at": "2015-03-24T18:48:40+00:00", "fs_modified_at": changed, "fs_accessed_at": changed, "fs_changed_at": changed}
        self.assertEqual(graded(*name, files=[row]).result, "found")
        self.assertEqual(graded(*name).result, "missing")
        for field in row:
            with self.subTest(field=field):
                value = HOME + "Resignation_Letter_(Iaman_Informant).docx" if field == "path" else WRONG_TIME
                self.assertEqual(graded(*name, files=[{**row, field: value}]).result, "wrong")
        other_user = path.replace("informant\\", "admin11\\")
        self.assertEqual(graded(*name, files=[{**row, "path": other_user}]).result, "missing")

    def test_image_hashes_and_partition_sizes(self):
        hashes = {"md5": "a49d1254c873808c58e6f1bcd60b5bde", "sha1": "afe5c9ab487bd47a8a9856b1371c2384d44fd785"}
        partition = {"partition_number": 0, "start_sector": 2048, "sector_count": 204800, "filesystem_guess": "ntfs", "boot_flag": False,
                     "size_bytes": 104857600}

        def result(group, name, stored, row):
            return graded(group, name, image={"source_integrity": {"stored_acquisition_hashes": stored}, "partition_table": [row]}).result

        self.assertEqual(result("Image hashes", "PC image", hashes, partition), "found")
        self.assertEqual(result("Image hashes", "PC image", {**hashes, "sha1": "0" * 40}, partition), "wrong")
        self.assertEqual(result("Partitions", "partition 1", hashes, partition), "found")
        for field, value in (("start_sector", 63), ("sector_count", 1), ("filesystem_guess", "fat32"), ("boot_flag", None), ("size_bytes", 1)):
            with self.subTest(field=field):
                self.assertEqual(result("Partitions", "partition 1", hashes, {**partition, field: value}), "wrong")


class SeveralRowsTests(unittest.TestCase):
    def test_a_contradicting_row_of_a_single_object_is_not_hidden_by_the_right_one(self):
        for group, name, field, value in (
            ("Execution, Prefetch", "C:\\Windows\\System32\\StikyNot.exe", "run_count", 999),
            ("Execution, UserAssist", "C:\\PROGRAM FILES\\Microsoft Office\\Office15\\EXCEL.EXE", "run_counter", 999),
            ("Accounts", "informant", "logon_count", 999), ("System", "time zone", "bias_minutes", 0),
            ("System", "computer name", "computer_name", "OTHER"), ("Installed programs", "Bonjour", "display_version", "0.0"),
            ("Recycle Bin", "$IU3FKWI.jpg Koala.jpg", "deleted_at", WRONG_TIME),
        ):
            with self.subTest(item=name):
                provider, kind, row = case(group, name)
                self.assertEqual(graded(group, name, [(provider, kind, row), (provider, kind, {**row, field: value})]).result, "wrong")

    def test_another_visit_or_uninstall_key_does_not_contradict(self):
        for group, name, field in (("Browser pages", "23T14:06:01 Chrome http://en.wikipedia.org/wiki/Intellectual_property", "timestamp"),
                                   ("Installed programs", "Bonjour", "timestamp")):
            with self.subTest(item=name):
                provider, kind, row = case(group, name)
                self.assertEqual(graded(group, name, [(provider, kind, {**row, field: WRONG_TIME}), (provider, kind, row)]).result, "found")

    def test_values_of_two_rows_do_not_make_one_right_row(self):
        group, name = "Google Drive log", "created happy_holiday.jpg"
        provider, kind, row = case(group, name)
        rows = [(provider, kind, {**row, "size": 1}), (provider, kind, {**row, "timestamp": WRONG_TIME})]
        self.assertEqual(graded(group, name, rows).result, "wrong")

    def test_one_log_row_does_not_answer_two_events(self):
        row = {"event_id": "4624", "channel": "Security", "timestamp": "2015-03-25T14:50:28.948605+00:00"}
        rows = [("eventlog", "eventlog-event", row)]
        self.assertEqual(graded("Logon and power events", "4624 25T10:50:28", rows).result, "found")
        self.assertEqual(graded("Logon and power events", "4624 25T10:50:30", rows).result, "missing")

    def test_the_browser_of_a_visit_counts(self):
        group, name = "Browser pages", "23T14:06:01 Chrome http://en.wikipedia.org/wiki/Intellectual_property"
        provider, kind, row = case(group, name)
        for change in ({"browser": "ie-edge-legacy"}, {"user": "admin11"}, {"url": "http://en.wikipedia.org/wiki/Property"}):
            with self.subTest(change=change):
                self.assertEqual(graded(group, name, [(provider, kind, {**row, **change})]).result, "missing")


class MailSourceTests(unittest.TestCase):
    LINKS = " ".join(answers["LINKS"])

    def test_a_quotation_in_a_reply_is_not_the_quoted_mail(self):
        reply = {"_path": "X:\\iaman.informant@nist.gov.ost::1", "from": SPY, "to": IAMAN, "subject": "RE: It's me", "folder": "Deleted Items",
                 "date": "2015-03-23T20:41:19Z", "body_preview": f"I got it. From: iaman Sent: Monday Subject: It's me Use links below, {self.LINKS}"}
        rows = [("email", "email-message", reply)]
        self.assertEqual(graded("Mail messages in the OST", "23T16:41:19 RE: It's me / I got it.", rows).result, "found")
        self.assertEqual(graded("Mail messages in the OST", "23T16:38:47 It's me / Use links below,", rows).result, "missing")

    def test_a_mail_counts_only_in_the_source_that_holds_it(self):
        mail = {"_path": "X:\\Windows.edb", "from": "iaman", "to": SPY, "subject": "It's me", "folder": "/x/Sent Items",
                "date": "2015-03-23T20:38:47.7+00:00", "body_excerpt": f"Use links below, {self.LINKS}"}
        ost, index = ("Mail messages in the OST", "23T16:38:47 It's me / Use links below,"), (
            "Mail messages in Windows.edb", "23T16:38:48 It's me / Use links below,")
        in_index = [("windows-search-index", "email-message", mail)]
        in_ost = [("email", "email-message", {**mail, "_path": "X:\\iaman.informant@nist.gov.ost::1"})]
        self.assertEqual([graded(*ost, in_index).result, graded(*index, in_index).result], ["missing", "found"])
        self.assertEqual([graded(*ost, in_ost).result, graded(*index, in_ost).result], ["found", "missing"])


class JournalTests(unittest.TestCase):
    def test_burn_files_need_all_names_and_the_time(self):
        names = "DAT67383.tmp DAT34216.tmp FIL39751.tmp POST39751.tmp"
        rows = [("windows-filesystem", "usn-record", {"usn": number, "file_name": name, "timestamp": "2015-03-24T19:47:47.4+00:00"})
                for number, name in enumerate(names.split())]
        name = ("CD burning, $UsnJrnl", f"24T15:47:47 {names}")
        self.assertEqual(graded(*name, rows).result, "found")
        self.assertEqual(graded(*name, rows[:-1]).result, "wrong")
        self.assertEqual(graded(*name, [(*row[:2], {**row[2], "timestamp": WRONG_TIME}) for row in rows]).result, "wrong")
        self.assertEqual(graded(*name).result, "missing")

    def test_a_staged_file_needs_its_folder(self):
        name = ("Files staged for the CD", "de\\winter_storm.amr")
        burn = "\\Users\\informant\\AppData\\Local\\Microsoft\\Windows\\Burn\\Burn\\"

        def result(path):
            return graded(*name, [("windows-filesystem", "usn-record", {"usn": 1, "file_name": "winter_storm.amr", "file_path": path})]).result

        self.assertEqual([result(burn + "de\\winter_storm.amr"), result(burn + "tr\\winter_storm.amr"), result("winter_storm.amr")],
                         ["found", "wrong", "missing"])


class DisputedTests(unittest.TestCase):
    def burn(self, **change):
        row = {"event_id": "133", "channel": "System", "provider_name": "cdrom", "timestamp": "2015-03-24T19:47:47.6+00:00", **change}
        return graded("CD burning, event log", "24T15:47:47", [("eventlog", "eventlog-event", row)])

    def test_a_disputed_value_still_fails_and_is_named_only_with_the_value_of_the_evidence(self):
        self.assertEqual((self.burn().result, self.burn().disputed), ("wrong", True))
        self.assertEqual((self.burn(event_id="134").result, self.burn(event_id="134").disputed), ("wrong", False))
        self.assertEqual((self.burn(timestamp=WRONG_TIME).result, self.burn(timestamp=WRONG_TIME).disputed), ("wrong", False))
        self.assertEqual((self.burn(event_id="113").result, self.burn(event_id="113").disputed), ("found", False))

    def test_every_disputed_entry_names_a_published_item(self):
        published = {(entry.group, entry.item) for entry in answers["grade"](FakeRun())}
        self.assertEqual(set(answers["DISPUTED"]) - published, set())


class OutputTests(unittest.TestCase):
    def test_an_answer_is_counted_once(self):
        names = [(entry.group, entry.item) for entry in answers["grade"](FakeRun())]
        self.assertEqual(len(names), len(set(names)))

    def test_table_and_json_name_what_is_not_compared(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "artifacts").mkdir()
            for provider in ("windows-registry", "windows-os-account", "windows-system", "windows-search-index", "windows-filesystem", "windows-prefetch",
                             "windows-execution", "eventlog", "browser", "email", "windows-shellbags", "recent-files", "generic-documents", "cloud-sync"):
                (root / "artifacts" / f"rapidtriage-artifacts-{provider}.json").write_text('{"artifacts": []}', encoding="utf-8")
            (root / "rapidtriage-e01.json").write_text('{"source_integrity": {}, "partition_table": []}', encoding="utf-8")
            (root / "rapidtriage-files.json").write_text('{"candidates": [], "inventory": []}', encoding="utf-8")
            printed = io.StringIO()
            with contextlib.redirect_stdout(printed):
                self.assertEqual(answers["main"](["--run", folder, "--output", str(root / "answers.json")]), 0)
            result = json.loads((root / "answers.json").read_text(encoding="utf-8"))
        left = sum(entry["values"] for entry in result["not_compared"])
        self.assertIn(f"not compared: {left} published values", printed.getvalue())
        self.assertTrue(all(entry["reason"] and entry["values"] > 0 for entry in result["not_compared"]))
        self.assertEqual({entry["result"] for entry in result["items"]}, {"missing"})

    def test_times_need_a_known_zone(self):
        near = answers["near"]
        published = datetime(2015, 3, 25, 10, 45, 59, tzinfo=timezone(timedelta(hours=-4)))
        self.assertTrue(near("2015-03-25T14:45:59.1802055+00:00", published))
        self.assertFalse(near("2015-03-25T10:45:59-05:00", published))
        self.assertFalse(near("2015-03-25T10:45:59", published))
        self.assertFalse(near(None, published))


if __name__ == "__main__":
    unittest.main()
