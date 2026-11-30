import unittest

from tests.test_windows_account_identity import collect_export


class MountedProfileListTests(unittest.TestCase):
    def test_offline_hive_roots_preserve_profile_sids_and_unresolved_keys(self):
        for root in (r"HKLM\OFFLINE_SOFTWARE", r"HKEY_USERS\Mounted\SoftwareHive"):
            with self.subTest(root=root):
                sid = "S-1-5-21-11-22-33-1001"
                profiles = root + r"\Microsoft\Windows NT\CurrentVersion\ProfileList"
                good_key = profiles + "\\" + sid
                backup_key = good_key + ".bak"
                nested_key = good_key + r"\Settings"
                records = collect_export(
                    f'[{good_key}]\n"ProfileImagePath"="C:\\Users\\profile"\n'
                    f'[{nested_key}]\n'
                    f'[{backup_key}]\n"ProfileImagePath"="C:\\Users\\backup"\n'
                )
                summary = next(row.details for row in records if row.artifact_type == "windows-os-account-summary")
                self.assertEqual(summary["profile_sids"], [sid])
                self.assertEqual(summary["unresolved_profile_keys"], [
                    {"key": backup_key, "reason": "invalid-profile-sid"},
                    {"key": nested_key, "reason": "nested-profile-subkey"},
                ])
                accounts = {row.details["key"]: row.details for row in records
                            if row.artifact_type == "windows-account-lifecycle"}
                self.assertEqual(accounts[good_key]["sid"], sid)
                self.assertEqual(accounts[good_key]["profile_path"], r"C:\Users\profile")
                self.assertEqual(accounts[backup_key]["sid"], "")
