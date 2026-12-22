import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from rapidtriage.artifacts.windows.os_account import (
    WindowsOsAccountProvider,
    native_sam,
)
from tests.windows_artifact_fixtures import (
    reg_hex_from_bytes,
    sam_f_reg_hex,
    sam_v_reg_hex,
)

# WHY: descriptor offsets follow USER_ACCOUNT_V in impacket secretsdump.py and user_V in chntpw sam.h.
SAM_V_ACCOUNT = (
    (0x0C, "user_name", "alice"),
    (0x18, "full_name", "Alice Example"),
    (0x24, "comment", "account comment"),
    (0x30, "user_comment", "user comment"),
    (0x48, "home_directory", r"\\srv\home\alice"),
    (0x54, "home_drive", "H:"),
    (0x60, "logon_script", "logon.cmd"),
    (0x6C, "profile_path", r"\\srv\profiles\alice"),
    (0x78, "workstations", "WS01,WS02"),
)


def sam_v_bytes():
    header, data = bytearray(0xCC), b""
    for descriptor, _field, text in SAM_V_ACCOUNT:
        encoded = text.encode("utf-16-le")
        header[descriptor : descriptor + 4] = len(data).to_bytes(4, "little")
        header[descriptor + 4 : descriptor + 8] = len(encoded).to_bytes(4, "little")
        data += encoded + b"\x00" * (-len(encoded) % 4)
    return bytes(header) + data


def collect_export(text):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "fixture.reg").write_text(text, encoding="utf-16")
        return list(WindowsOsAccountProvider().collect(root))


class WindowsAccountIdentityTests(unittest.TestCase):
    def test_exported_and_native_sam_v_values_name_the_same_strings(self):
        raw = sam_v_bytes()
        records = collect_export(
            "[HKEY_LOCAL_MACHINE\\SAM\\SAM\\Domains\\Account\\Users\\000003E9]\n"
            f'"V"=hex:{reg_hex_from_bytes(raw)}\n'
        )
        account = next(row.details for row in records if row.artifact_type == "windows-account-lifecycle")
        expected = {field: text for _descriptor, field, text in SAM_V_ACCOUNT}
        self.assertEqual(account["sam_binary_fields"]["V"]["layout_string_fields"], expected)
        self.assertEqual(account["profile_path"], r"\\srv\profiles\alice")

        native = native_sam.decode_native_sam_v(raw)
        expected["home_directory_drive"] = expected.pop("home_drive")
        self.assertEqual({field: native[field] for field in expected}, expected)

    def test_reg_exe_names_default_joins_numbered_sam_user(self):
        stamp = datetime(2024, 1, 1, tzinfo=timezone.utc)
        f_bytes = sam_f_reg_hex(last_logon=stamp, password_last_set=stamp, rid=1001, uac=0x0200)
        records = collect_export(rf"""Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SAM\SAM\Domains\Account]
"V"=hex:01,04,00,00,00,00,00,05,15,00,00,00,0b,00,00,00,16,00,00,00,21,00,00,00

[HKEY_LOCAL_MACHINE\SAM\SAM\Domains\Account\Users\Names\alice]
@=hex(3e9):

[HKEY_LOCAL_MACHINE\SAM\SAM\Domains\Account\Users\000003E9]
"F"=hex:{f_bytes}
"V"=hex:{sam_v_reg_hex("alice")}

[HKEY_LOCAL_MACHINE\SAM\SAM\Domains\Builtin\Aliases\Names\Administrators]
"Members"="S-1-5-21-11-22-33-1001"
"MemberNames"="alice"

[HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Services\AliceSvc]
"ObjectName"=".\\alice"
""")
        accounts = [row.details for row in records if row.artifact_type == "windows-account-lifecycle"]
        self.assertEqual(len(accounts), 1)
        account = accounts[0]
        self.assertEqual((account["rid"], account["user_name"]), ("000003E9", "alice"))
        self.assertEqual(set(account["sam_binary_fields"]), {"F", "V"})
        self.assertEqual([g["group_name"] for g in account["group_membership_hints"]], ["Administrators"])
        services = account["account_security_context"]["service_account_matches"]
        self.assertEqual([s["service_name"] for s in services], ["AliceSvc"])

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

    def test_service_authority_requires_authentic_account_and_service_keys(self):
        records = collect_export(r"""
[HKEY_CURRENT_USER\Software\Fixture\SAM\Domains\Account\Users\Names\probe]
@=dword:000003ed

[HKLM\SAM\SAM\Domains\Account\Users\Nested\Names\invalid]
"UserName"="invalid"

[HKLM\SAM\SAM\Domains\Account\Users\Names\local]
@=dword:000003ee

[HKLM\SYSTEM\CurrentControlSet\Services\valid]
"ObjectName"=".\\probe"

[HKLM\SYSTEM\CurrentControlSet\Services\other]
"ObjectName"=".\\invalid"

[HKLM\SYSTEM\CurrentControlSet\Services\collision]
"ObjectName"=".\\different"

[HKEY_CURRENT_USER\Software\Fixture\CurrentControlSet\Services\collision]
"ObjectName"=".\\local"

[HKLM\SYSTEM\ControlSet001\Services\known]
"ObjectName"=".\\local"
""")
        accounts = {row.details["user_name"]: row.details["account_security_context"]
                    for row in records if row.artifact_type == "windows-account-lifecycle"}
        for user in ("probe", "invalid"):
            with self.subTest(user=user):
                self.assertEqual(accounts[user]["service_account_matches"], [])
                self.assertIn("service-authority-unconfirmed", accounts[user]["service_account_unresolved_reasons"])
        self.assertEqual([s["service_name"] for s in accounts["local"]["service_account_matches"]], ["known"])
        self.assertIn("service-key-authority-unconfirmed", accounts["local"]["service_account_unresolved_reasons"])

    def test_rid_corroboration_requires_one_intact_account_domain_sid(self):
        export = r"""
[HKLM\SAM\SAM\Domains\Account]
"V"=hex:00,00,01,04,00,00,00,00,00,05,15,00,00,00,0b,00,00,00,\
  16,00,00,00,21,00,00,00

[HKLM\SAM\SAM\Domains\Account\Users\Names\probe]
@=dword:000003ed
"""
        for group, members in [
            ("Administrators", "S-1-5-32-1005"),
            ("Guests", "S-1-5-21-11-22-33-1005,S-1-5-21-11-22-33-1009.bak"),
            ("Remote Desktop Users", "S-1-5-21-44-55-66-1005"),
            ("Users", "S-1-5-21-11-22-33-1005"),
        ]:
            export += f'\n[HKLM\\SAM\\SAM\\Domains\\Builtin\\Aliases\\Names\\{group}]\n'
            export += f'"MemberNames"="probe"\n"MemberSids"="{members}"\n'
        row = next(row for row in collect_export(export) if row.artifact_type == "windows-account-lifecycle")
        self.assertEqual([g["group_name"] for g in row.details["group_membership_hints"]], ["Users"])
        self.assertIn("account-domain-mismatch", row.details["group_membership_unresolved_reasons"])

    def test_single_same_rid_requires_verifiable_machine_domain(self):
        account = r"""
[HKLM\SAM\SAM\Domains\Account\Users\Names\probe]
@=hex(3ed):

[HKLM\SAM\SAM\Domains\Builtin\Aliases\Names\Administrators]
"MemberNames"="probe"
"MemberSids"="S-1-5-21-11-22-33-1005"
"""
        root = r"[HKLM\SAM\SAM\Domains\Account]"
        domain_v = '"V"=hex:01,04,00,00,00,00,00,05,15,00,00,00,0b,00,00,00,16,00,00,00,21,00,00,00'
        for domain in ("", root + "\n" + domain_v[:-3], root + "\n" + domain_v.replace("0b,", "XX,0b,"),
                       root.replace("HKLM", "HKCU") + "\n" + domain_v,
                       root + "\n" + domain_v + "\n" + domain_v.replace("0b,", "0a,")):
            with self.subTest(domain=domain):
                rows = collect_export(domain + "\n" + account)
                sam = next(row.details for row in rows if row.artifact_type == "windows-account-lifecycle")
                self.assertEqual(sam["group_membership_hints"], [])
                self.assertEqual(sam["account_security_context"]["privileged_group_count"], 0)
                self.assertIn("account-domain-unconfirmed", sam["group_membership_unresolved_reasons"])

    def test_only_builtin_alias_membership_conveys_builtin_privileges(self):
        sid = "S-1-5-21-11-22-33-1005"
        records = collect_export(rf"""
[HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}]
"ProfileImagePath"="C:\Users\fixture"

[HKCU\Software\Fixture\Aliases\Names\Administrators]
"MemberSids"="{sid}"

[HKLM\SAM\SAM\Domains\Account\Groups\Names\Administrators]
"MemberSids"="{sid}"

[HKLM\SECURITY\Policy\Privilege Rights]
"SeDebugPrivilege"="S-1-5-32-544"
""")
        account = next(row.details for row in records if row.artifact_type == "windows-account-lifecycle")
        groups = account["group_membership_hints"]
        self.assertEqual([g["key"] for g in groups], [r"HKLM\SAM\SAM\Domains\Account\Groups\Names\Administrators"])
        self.assertEqual(groups[0]["group_sid_candidates"], [])
        self.assertFalse(groups[0]["privileged_group"])
        self.assertNotIn("privileged-group-membership-hint", account["risk_flags"])
        self.assertEqual(account["account_security_context"]["inherited_privileges"], [])
        self.assertIn("group-key-authority-unconfirmed", account["group_membership_unresolved_reasons"])

    def test_services_match_whole_accounts_and_authorities(self):
        export = r"""
[HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Control\ComputerName\ComputerName]
"ComputerName"="FIXTURE"

[HKEY_LOCAL_MACHINE\SAM\SAM\Domains\Account\Users\Names\probe]
@=dword:000003ed
"""
        for name, principal in [
            ("prefix", r".\\probe-extra"),
            ("dot", r".\\Probe"),
            ("local", r"FiXtUrE\\probe"),
            ("foreign", r"DOMAIN\\probe"),
            ("upn", "probe@fixture.example"),
            ("bare", "probe"),
        ]:
            export += f'\n[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\{name}]\n"ObjectName"="{principal}"\n'
        record = next(row for row in collect_export(export) if row.artifact_type == "windows-account-lifecycle")
        context = record.details["account_security_context"]
        self.assertEqual({s["service_name"] for s in context["service_account_matches"]}, {"dot", "local"})
        self.assertEqual(context["service_account_match_count"], 2)
        self.assertIn("service-authority-unconfirmed", context["service_account_unresolved_reasons"])

    def test_services_do_not_resolve_a_duplicate_local_name(self):
        records = collect_export(r"""
[HKEY_LOCAL_MACHINE\SAM\SAM\Domains\Account\Users\000003E9]
"UserName"="probe"

[HKEY_LOCAL_MACHINE\SAM\SAM\Domains\Account\Users\000003EA]
"UserName"="Probe"

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\sample]
"ObjectName"=".\\probe"
""")
        accounts = [row.details for row in records if row.artifact_type == "windows-account-lifecycle"]
        self.assertEqual(len(accounts), 2)
        for account in accounts:
            context = account["account_security_context"]
            self.assertEqual(context["service_account_match_count"], 0)
            self.assertIn("account-name-ambiguous", context["service_account_unresolved_reasons"])

    def test_qualified_profile_name_matches_its_own_service_authority(self):
        records = collect_export(r"""
[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-21-11-22-33-1001]
"UserName"="DOMAIN\\probe"

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\matching]
"ObjectName"="domain\\Probe"

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\malformed]
"ObjectName"="OTHer\\DOMAIN\\probe"

[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\local]
"ObjectName"=".\\probe"
""")
        row = next(row for row in records if row.artifact_type == "windows-account-lifecycle")
        matches = row.details["account_security_context"]["service_account_matches"]
        self.assertEqual([s["service_name"] for s in matches], ["matching"])

    def test_profile_sid_inventory_keeps_paths_and_invalid_keys_separate(self):
        sid1 = "S-1-5-21-11-22-33-1001"
        sid2 = "S-1-5-21-11-22-33-1002"
        export = ""
        profiles = {sid1: r"C:\Users\first", sid2: r"D:\Users\second", sid2 + ".bak": r"E:\Users\backup"}
        for key, path in profiles.items():
            export += f'\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\{key}]\n'
            export += f'"ProfileImagePath"="{path}"\n'
        records = collect_export(export)
        summary = next(row.details for row in records if row.artifact_type == "windows-os-account-summary")
        self.assertEqual(summary["profile_sids"], [sid1, sid2])
        rows = [row.details for row in records if row.artifact_type == "windows-account-lifecycle"]
        self.assertEqual({r["profile_path"]: r["sid"] for r in rows},
                         {profiles[sid1]: sid1, profiles[sid2]: sid2, profiles[sid2 + ".bak"]: ""})
        self.assertEqual(summary["unresolved_profile_keys"], [
            {"key": next(r["key"] for r in rows if not r["sid"]), "reason": "invalid-profile-sid"}
        ])
