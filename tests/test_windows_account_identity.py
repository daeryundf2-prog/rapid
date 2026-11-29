import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.os_account import WindowsOsAccountProvider


def collect_export(text):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "fixture.reg").write_text(text, encoding="utf-16")
        return list(WindowsOsAccountProvider().collect(root))


class WindowsAccountIdentityTests(unittest.TestCase):
    def test_group_membership_requires_matching_principal(self):
        sid = "S-1-5-21-11-22-33-1001"
        other_rid = "S-1-5-21-11-22-33-1002"
        other_domain = "S-1-5-21-44-55-66-1001"
        records = collect_export(rf"""
[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}]
"ProfileImagePath"="C:\Users\fixture"

[HKEY_LOCAL_MACHINE\SAM\SAM\Domains\Account\Users\Names\probe]
@=dword:000003e9

[HKEY_LOCAL_MACHINE\SAM\SAM\Domains\Builtin\Aliases\Names\Administrators]
"MemberSids"="{other_rid},{other_domain}"

[HKEY_LOCAL_MACHINE\SAM\SAM\Domains\Builtin\Aliases\Names\Guests]
"MemberSids"="{sid}.bak"

[HKEY_LOCAL_MACHINE\SAM\SAM\Domains\Builtin\Aliases\Names\Users]
"MemberSids"="{sid}"

[HKEY_LOCAL_MACHINE\SECURITY\Policy\Privilege Rights]
"SeDebugPrivilege"="S-1-5-32-544"
""")
        accounts = [row.details for row in records if row.artifact_type == "windows-account-lifecycle"]
        profile = next(account for account in accounts if account["profile_path"])
        self.assertEqual([g["group_name"] for g in profile["group_membership_hints"]], ["Users"])
        self.assertEqual(profile["sid"], sid)
        self.assertEqual(profile["group_membership_hints"][0]["match_types"], ["sid"])
        self.assertEqual(profile["account_security_context"]["inherited_privileges"], [])
        sam = next(account for account in accounts if account["user_name"] == "probe")
        self.assertEqual(sam["group_membership_hints"], [])
        self.assertIn("account-sid-unavailable", sam["group_membership_unresolved_reasons"])

    def test_group_does_not_resolve_a_duplicate_account_name(self):
        records = collect_export(r"""
[HKEY_LOCAL_MACHINE\SAM\SAM\Domains\Account\Users\000003E9]
"UserName"="probe"

[HKEY_LOCAL_MACHINE\SAM\SAM\Domains\Account\Users\000003EA]
"UserName"="Probe"

[HKEY_LOCAL_MACHINE\SAM\SAM\Domains\Builtin\Aliases\Names\Administrators]
"MemberNames"="probe"
""")
        accounts = [row.details for row in records if row.artifact_type == "windows-account-lifecycle"]
        self.assertEqual(len(accounts), 2)
        for account in accounts:
            self.assertEqual(account["group_membership_hints"], [])
            self.assertIn("account-name-ambiguous", account["group_membership_unresolved_reasons"])
