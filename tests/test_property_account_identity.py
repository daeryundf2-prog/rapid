"""Account, service and group links in synthetic registry exports (D28 and PR #146)."""

import struct
import tempfile
import unittest
from pathlib import Path, PureWindowsPath

from hypothesis import given, settings
from hypothesis import strategies as st

from rapidtriage.artifacts.windows import os_account
from rapidtriage.artifacts.windows.registry_depth import NETWORKLIST

SAM = r"HKLM\SAM\SAM\Domains\Account"
GROUPS = r"HKLM\SAM\SAM\Domains\Builtin\Aliases\Names"
SERVICES = r"HKLM\SYSTEM\CurrentControlSet\Services"


def export_rows(export):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "accounts.reg").write_text(export, encoding="utf-16")
        return list(os_account.WindowsOsAccountProvider().collect(root))


def account_rows(export):
    return [row.details for row in export_rows(export) if row.artifact_type == "windows-account-lifecycle"]


class AccountIdentityProperties(unittest.TestCase):
    @settings(max_examples=16, derandomize=True, database=None)
    @given(rid=st.integers(1000, 50000), name=st.text(alphabet="abcde", min_size=1, max_size=10))
    def test_named_sam_account_retains_rid_and_exact_local_service(self, rid, name):
        export = f'[{SAM}\\Users\\Names\\{name}]\n@=dword:{rid:08x}\n'
        export += f'[{SERVICES}\\selected]\n"ObjectName"=".\\\\{name.upper()}"\n'
        account, = account_rows(export)
        self.assertEqual((account["user_name"], int(account["rid"], 16)), (name, rid))
        matches = account["account_security_context"]["service_account_matches"]
        self.assertEqual([row["service_name"] for row in matches], ["selected"])

    @unittest.skipUnless(hasattr(os_account, "exported_sam_domain_sid"), "PR #146 checks the exported SAM domain")
    @settings(max_examples=18, derandomize=True, database=None)
    @given(domain=st.tuples(*(st.integers(1, 0xFFFF) for _ in range(3))), rid=st.integers(1000, 50000),
           has_domain=st.booleans())
    def test_group_name_and_rid_are_corroborated_by_the_whole_machine_sid(self, domain, rid, has_domain):
        a, b, c = domain
        sid = f"S-1-5-21-{a}-{b}-{c}"
        export = f'[{SAM}\\Users\\Names\\sample]\n@=hex({rid:x}):\n'
        if has_domain:
            # SID revision 1, four subauthorities, NT authority 5.
            binary_sid = bytes([1, 4, 0, 0, 0, 0, 0, 5]) + struct.pack("<4I", 21, *domain)
            export += f'[{SAM}]\n"V"=hex:{binary_sid.hex(",")}\n'
        for group, member in (
            ("Users", f"{sid}-{rid}"),
            ("Guests", f"{sid}-{rid + 1}"),
            ("Administrators", f"S-1-5-21-{a + 1}-{b}-{c}-{rid}"),
        ):
            export += f'[{GROUPS}\\{group}]\n"MemberNames"="sample"\n"MemberSids"="{member}"\n'
        account, = account_rows(export)
        self.assertEqual([g["group_name"] for g in account["group_membership_hints"]], ["Users"] if has_domain else [])
        reason = "account-domain-mismatch" if has_domain else "account-domain-unconfirmed"
        self.assertIn(reason, account["group_membership_unresolved_reasons"])

    @unittest.skipUnless(hasattr(os_account, "service_principal"), "PR #146 checks service key and account boundaries")
    @settings(max_examples=18, derandomize=True, database=None)
    @given(name=st.text(alphabet="abcde", min_size=1, max_size=8), suffix=st.text(alphabet="fgh", min_size=1, max_size=5))
    def test_services_match_the_whole_principal_under_a_service_key(self, name, suffix):
        export = f'[{SAM}\\Users\\Names\\{name}]\n@=dword:000003e9\n'
        for parent, service, principal in (
            (SERVICES, "correct", f".\\\\{name.upper()}"),
            (SERVICES, "longer", f".\\\\{name}{suffix}"),
            (SERVICES, "foreign", f"OTHER\\\\{name}"),
            (SERVICES.replace("HKLM", "HKCU"), "wrong-root", f".\\\\{name}"),
        ):
            export += f'[{parent}\\{service}]\n"ObjectName"="{principal}"\n'
        account, = account_rows(export)
        matches = account["account_security_context"]["service_account_matches"]
        self.assertEqual([row["service_name"] for row in matches], ["correct"])

    @unittest.skipUnless(hasattr(os_account, "profile_sid_from_key"), "PR #146 separates profile paths and SIDs")
    @settings(max_examples=16, derandomize=True, database=None)
    @given(rid=st.integers(1000, 50000), name=st.text(alphabet="abcdefgh", min_size=1, max_size=9),
           mount=st.sampled_from(["SOFTWARE", "OfflineHive"]))
    def test_only_the_sid_leaf_is_an_identity_even_when_it_appears_in_a_profile_path(self, rid, name, mount):
        # NetworkList and ProfileList share the same CurrentVersion registry parent.
        parent = PureWindowsPath("HKLM", mount, PureWindowsPath(NETWORKLIST).parent, "ProfileList")
        sid = f"S-1-5-21-11-22-33-{rid}"
        good, backup, nested = parent / sid, parent / (sid + ".bak"), parent / sid / name
        folder = rf"C:\Users\{name}-{sid}"
        export = f'[{good}]\n"ProfileImagePath"="{folder}"\n'
        export += f'[{backup}]\n"ProfileImagePath"="{folder}-old"\n[{nested}]\n'
        for group, member in (("Users", sid), ("Guests", f"S-1-5-21-11-22-33-{rid + 1}"),
                              ("Administrators", f"S-1-5-21-12-22-33-{rid}")):
            export += f'[{GROUPS}\\{group}]\n"MemberSids"="{member}"\n'
        records = export_rows(export)
        summary, = (row.details for row in records if row.artifact_type == "windows-os-account-summary")
        self.assertEqual(summary["profile_sids"], [sid])
        unresolved = {row["key"]: row["reason"] for row in summary["unresolved_profile_keys"]}
        self.assertEqual(unresolved, {str(backup): "invalid-profile-sid", str(nested): "nested-profile-subkey"})
        account, = (row.details for row in records if row.artifact_type == "windows-account-lifecycle" and
                    row.details["profile_path"] == folder)
        self.assertEqual(account["sid"], sid)
        self.assertEqual([g["group_name"] for g in account["group_membership_hints"]], ["Users"])
