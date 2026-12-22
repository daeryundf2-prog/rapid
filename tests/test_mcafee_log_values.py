"""McAfee log lines: columns, dates, accounts and actions.

Sources: plaso ``mcafeeav.py`` with its test file ``AccessProtectionLog.txt``; CLDR ko (day period before the time).
"""

from __future__ import annotations

import unittest

from rapidtriage.artifacts.windows.system_extras.mcafee import mcafee_log_records
from tests.test_export_row_readers import TemporaryRoot


class McAfeeLogTests(TemporaryRoot):
    def rows(self, name: str, text: str) -> list[dict[str, object]]:
        return [record.details for record in mcafee_log_records(self.write(f"McAfee/{name}", text), "p")]

    def test_access_protection_columns(self) -> None:
        """First and fifth line of plaso's ``AccessProtectionLog.txt``: status, user, process, trigger location, rule, action."""
        blocked, reported = self.rows(
            "AccessProtectionLog.txt",
            "\ufeff9/27/2013\t2:42:26 PM\tBlocked by Access Protection rule \tSOMEDOMAIN\\someUser\tC:\\Windows\\System32\\procexp64.exe\t"
            "C:\\Program Files (x86)\\McAfee\\Common Framework\\UdaterUI.exe\tCommon Standard Protection:Prevent termination of McAfee processes\tAction blocked : Terminate\r\n"
            "7/17/2013\t1:49:34 PM\tWould be blocked by Access Protection rule  (rule is currently not enforced) \tNT AUTHORITY\\SYSTEM\tC:\\Windows\\System32\\powercfg.exe\t"
            "\\REGISTRY\\USER\\.DEFAULT\\Software\\ZoneMap\\AutoDetect\tAnti-spyware Standard Protection:Protect Internet Explorer favorites and settings\tAction blocked : Create\r\n",
        )
        names = ("detected_at", "action", "account", "process_path", "object_path", "threat_name", "rule_name", "blocked_operation")
        self.assertEqual(
            [blocked[name] for name in names],
            [
                "2013-09-27T14:42:26",
                "blocked",
                "SOMEDOMAIN\\someUser",
                "C:\\Windows\\System32\\procexp64.exe",
                "C:\\Program Files (x86)\\McAfee\\Common Framework\\UdaterUI.exe",
                "",
                "Common Standard Protection:Prevent termination of McAfee processes",
                "Action blocked : Terminate",
            ],
        )
        self.assertEqual((reported["action"], reported["object_path"]), ("would-block", "\\REGISTRY\\USER\\.DEFAULT\\Software\\ZoneMap\\AutoDetect"))
        self.assertEqual(reported["process_path"], "C:\\Windows\\System32\\powercfg.exe")

    def test_one_unambiguous_date_settles_the_order_of_the_file(self) -> None:
        line = "\t10:00:00\tDeleted\tCORP\\a\tC:\\x.exe\tC:\\y.exe\tTrojan\n"
        for dates, expected in (
            (("05/03/2024", "17/03/2024"), ["2024-03-05T10:00:00", "2024-03-17T10:00:00", "day-first"]),
            (("05/03/2024", "05/17/2024"), ["2024-05-03T10:00:00", "2024-05-17T10:00:00", "month-first"]),
            (("05/03/2024", "05/04/2024"), ["2024-05-03T10:00:00", "2024-05-04T10:00:00", "month-first-assumed"]),
        ):
            with self.subTest(dates=dates):
                rows = self.rows("OnAccessScanLog.txt", "".join(date + line for date in dates))
                self.assertEqual([*(row["detected_at"] for row in rows), rows[0]["date_order"]], expected)

    def test_korean_time_and_a_date_that_does_not_exist(self) -> None:
        """The ko-KR long time is "오후 2:05:11" (day period first)."""
        rows = self.rows("OnAccessScanLog.txt", "2024-01-02 오후 2:05:11\t삭제\tCORP\\a\tC:\\x.exe\n2024-02-30\t10:00:00\tDeleted\tCORP\\a\tC:\\x.exe\n")
        self.assertEqual([row["detected_at"] for row in rows], ["2024-01-02T14:05:11", ""])

    def test_folder_names_are_neither_account_nor_action(self) -> None:
        [row] = self.rows("OnDemandScan_Activity.log", "2024-01-02 10:00:00 Threat detected: C:\\Users\\bob\\deleted\\x.exe\n2024-01-02 10:00:01 Scanned C:\\blocked\\y.exe\n")
        self.assertEqual((row["account"], row["action"], row["object_path"]), ("", "detected", "C:\\Users\\bob\\deleted\\x.exe"))


if __name__ == "__main__":
    unittest.main()
