import unittest

from tests.test_windows_account_identity import collect_export


class ServiceControlSetTests(unittest.TestCase):
    def test_same_service_matches_cite_their_own_control_sets(self):
        keys = [rf"HKLM\SYSTEM\{control_set}\Services\SampleSvc" for control_set in ("ControlSet001", "ControlSet002")]
        export = r"[HKLM\SAM\SAM\Domains\Account\Users\Names\probe]" + "\n@=dword:000003ec\n"
        for key in keys:
            export += f"[{key}]\n" + r'"ObjectName"=".\\probe"' + "\n"
        records = collect_export(export)
        account = next(row.details for row in records if row.artifact_type == "windows-account-lifecycle")
        context = account["account_security_context"]
        self.assertEqual(context["service_account_match_count"], 2)
        self.assertCountEqual([match.get("key") for match in context["service_account_matches"]], keys)
        rows = [row for row in account["normalized_security_context_rows"] if row["context_type"] == "service-account-match"]
        self.assertCountEqual([row["citation"].get("key") for row in rows], keys)
