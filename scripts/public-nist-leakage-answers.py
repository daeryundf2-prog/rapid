#!/usr/bin/env python3
"""Check a Rapid run of the NIST CFReDS Data Leakage PC image against the published answers.

The expected values come from leakage-answers.pdf (NIST, 2018-07-23) and are converted to UTC.
The PDF mixes offsets: the account and installation tables use UTC-5, the others UTC-4. It
prints 113 as the ID of the CD burning events; the log holds ID 133 at the four published times.
Each item is `found` (a row carries the published values), `wrong` (a row for the same object
carries another value) or `missing` (no row). Execution rows must match time and count.
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from contextlib import closing
from datetime import datetime, timedelta, timezone
from functools import cached_property
from pathlib import Path
from urllib.parse import unquote_plus

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from rapidtriage.core.artifact_profiles import iter_payload_records

SHARE = r"\\10.11.11.128\secured_drive"
ACCOUNTS = (
    ("informant", 1000, 10, "2015-03-25T14:45:59"), ("admin11", 1001, 2, "2015-03-22T15:57:02"),
    ("ITechTeam", 1002, 0, ""), ("temporary", 1003, 1, "2015-03-22T15:55:57"),
)
PROGRAMS = (
    ("Microsoft Office Professional Plus 2013", "15.0.4420.1017"), ("Google Chrome", "41.0.2272.101"),
    ("Google Update Helper", "1.3.26.9"), ("Apple Application Support", "3.0.6"), ("Bonjour", "3.0.0.10"),
    ("Apple Software Update", "2.1.3.127"), ("Google Drive", "1.20.8672.3137"),
    ("Microsoft .NET Framework 4", "4.0.30319"), ("Eraser", "6.2.2962"),
)
USB = (("4C530012450531101593", "2015-03-23T18:31"), ("4C530012550531106501", "2015-03-24T13:58"))
KEYWORDS = {
    "chrome": (
        "data leakage methods", "leaking confidential information", "information leakage cases",
        "intellectual property theft", "how to leak a secret", "cloud storage", "digital forensics",
        "how to delete data", "anti-forensics", "system cleaner", "how to recover data", "data recovery tools",
        "apple icloud", "google drive", "security checkpoint cd-r"),
    "ie-edge-legacy": (
        "file sharing and tethering", "DLP DRM", "e-mail investigation", "Forensic Email Investigation",
        "what is windows system artifacts", "investigation on windows machine", "windows event logs",
        "cd burning method", "cd burning method in windows", "external device and forensics",
        "anti-forensic tools", "eraser", "ccleaner"),
}
SITES = (
    "sans.org/reading-room/whitepapers/awareness/data-leakage", "emirates247.com/business/technology/top-5-sources-leaking",
    "fbi.gov/about-us/investigate/white_collar/ipr/ipr", "wikipedia.org/wiki/Intellectual_property",
    "research.microsoft.com/en-us/um/people/yael/publications/2001-leak_secret.pdf", "wikipedia.org/wiki/Cloud_storage",
    "pcadvisor.co.uk/test-centre/internet/3506734", "wikipedia.org/wiki/Digital_forensics",
    "nij.gov/topics/forensics/evidence/digital", "forensicswiki.org/wiki/Anti-forensic_techniques",
    "defcon.org/images/defcon-20/dc-20-presentations/Perklin", "wikipedia.org/wiki/List_of_data_recovery_software",
    "forensicswiki.org/wiki/Tools:Data_Recovery", "apple.com/icloud/setup/pc.html", "google.com/drive/download",
    "sysinfotools.com/blog/tethering-internet-files-sharing",
    "resources.infosecinstitute.com/windows-systems-and-artifacts-in-digital-forensics-part-i-registry",
    "technet.microsoft.com/en-us/library/cc162846.aspx", "support.microsoft.com/en-us/kb/308427",
    "wikipedia.org/wiki/Event_Viewer", "msdn.microsoft.com/en-us/library/windows/desktop/dd562212",
    "forensicswiki.org/wiki/USB_History_Viewing", "eraser.heidi.ie", "Eraser%206.2.0.2962.exe",
    "piriform.com/ccleaner/download", "windows.microsoft.com/en-us/internet-explorer/ie-8-welcome",
    "windows.microsoft.com/en-us/internet-explorer/download-ie", "IE11-Windows6.1-x64-en-us.exe",
)
MAIL_OST = (
    ("Hello, Iaman", "How are you doing"), ("RE: Hello, Iaman", "Successfully secured"),
    ("Good job, buddy", "more detailed data about this business"), ("RE: Good job, buddy", "be in touch"),
    ("Important request", "Do your best"), ("RE: Important request", "I need time to think"),
    ("It's me", "Use links below"), ("RE: It's me", "I got it"), ("Last request", "get the remaining data"),
    ("RE: Last request", "This is the last time"), ("RE: Watch out!", "I am trying"), ("Done", "See you tomorrow"),
)
MAIL_INDEX_ONLY = (
    ("RE: Good job, buddy", "This is a sample"), ("RE: Last request", "very hard to transfer all data"),
    ("RE: Last request", "directly deliver storage devices"), ("Watch out!", "may be easily detected"),
)
PREFETCH = (
    ("SOLITAIRE.EXE", 1, "2015-03-24T18:29:07"), ("STIKYNOT.EXE", 2, "2015-03-24T18:31:55"),
    ("CHROME.EXE", 71, "2015-03-24T21:05:38"), ("OUTLOOK.EXE", 1, "2015-03-25T14:41:03"),
    ("WMPLAYER.EXE", 1, "2015-03-25T14:42:47"), ("ERASER 6.2.0.2962.EXE", 1, "2015-03-25T14:50:14"),
    ("DOTNETFX40_FULL_SETUP.EXE", 1, "2015-03-25T14:50:15"), ("CCSETUP504.EXE", 1, "2015-03-25T14:57:56"),
    ("ERASER.EXE", 2, "2015-03-25T15:13:30"), ("CCLEANER64.EXE", 2, "2015-03-25T15:15:50"),
    ("GOOGLEUPDATE.EXE", 38, "2015-03-25T15:16:00"), ("UNINST.EXE", 1, "2015-03-25T15:18:29"),
    ("GOOGLEDRIVESYNC.EXE", 2, "2015-03-25T15:21:31"), ("IEXPLORE.EXE", 2, "2015-03-25T15:22:06"),
    ("IEXPLORE.EXE", 14, "2015-03-25T15:22:07"), ("WINWORD.EXE", 3, "2015-03-25T15:24:48"),
    ("XPSRCHVW.EXE", 1, "2015-03-25T15:28:47"),
)
USERASSIST = (
    ("IE11-Windows6.1-x64-en-us.exe", 1, "2015-03-22T15:12:32"), ("EXCEL.EXE", 1, "2015-03-23T20:26:50"),
    ("POWERPNT.EXE", 2, "2015-03-23T20:27:33"), ("Microsoft.Windows.StickyNotes", 13, "2015-03-24T18:31:55"),
    ("OUTLOOK.EXE", 5, "2015-03-25T14:41:03"), ("Microsoft.Windows.MediaPlayer32", 1, "2015-03-25T14:42:47"),
    ("Eraser 6.2.0.2962.exe", 1, "2015-03-25T14:50:14"), ("ccsetup504.exe", 1, "2015-03-25T14:57:56"),
    ("Eraser.exe", 1, "2015-03-25T15:12:28"), ("CCleaner64.exe", 1, "2015-03-25T15:15:50"),
    ("googledrivesync.exe", 1, "2015-03-25T15:21:30"), ("WINWORD.EXE", 4, "2015-03-25T15:24:48"),
    ("xpsrchvw.exe", 1, "2015-03-25T15:28:47"),
)
SHIMCACHE = (
    r"desktop\temp\IE11-Windows6.1-x64-en-us.exe", r"desktop\download\IE11-Windows6.1-x64-en-us.exe",
    r"downloads\googledrivesync.exe", r"GUMA150.tmp\GoogleUpdateSetup.exe", r"downloads\icloudsetup.exe",
    "AppleSoftwareUpdateIco.exe", r"GUMA150.tmp\GoogleUpdate.exe", r"GUMA94B.tmp\GoogleUpdate.exe",
    r"download\Eraser 6.2.0.2962.exe", r"download\ccsetup504.exe",
    r"eraserInstallBootstrapper\dotNetFx40_Full_setup.exe",
)
EVENTS = {
    4608: ("22T14:51:14", "23T17:24:23", "24T13:21:29", "25T13:05:41"),
    1100: ("22T16:00:09", "23T21:02:59", "24T21:07:26", "25T15:31:00"),
    4647: ("22T16:00:08", "23T21:02:53", "24T21:07:25", "25T15:30:57"),
    4624: ("22T15:00:08", "22T15:22:54", "23T17:24:23", "23T18:36:07", "23T20:00:22", "23T20:01:02", "24T13:21:29",
           "24T13:23:40", "24T15:14:30", "24T15:22:39", "24T15:46:14", "24T18:28:38", "24T20:58:52", "25T13:05:41",
           "25T13:07:49", "25T13:23:59", "25T14:31:53", "25T14:50:28", "25T14:50:30", "25T14:50:50", "25T14:56:55",
           "25T14:57:18", "25T15:18:54"),
}
BURNS = ("2015-03-24T19:47:47", "2015-03-24T19:56:11", "2015-03-24T20:24:46", "2015-03-24T20:41:21")
FOLDERS = (
    *(rf"E:\Secret Project Data{name}" for name in (
        "", r"\technical review", r"\proposal", r"\progress", r"\pricing decision", r"\design",
        r"\design\winter_whether_advisory.zip")),
    *(SHARE + name for name in (
        "", r"\Common Data", r"\Past Projects", r"\Secret Project Data", r"\Secret Project Data\design",
        r"\Secret Project Data\pricing decision", r"\Secret Project Data\final", r"\Secret Project Data\technical review",
        r"\Secret Project Data\proposal", r"\Secret Project Data\progress")),
    r"V:\Secret Project Data", r"V:\Secret Project Data\final",
)
OPENED = (
    SHARE + r"\Secret Project Data\pricing decision\(secret_project)_pricing_decision.xlsx",
    r"V:\Secret Project Data\final\[secret_project]_final_meeting.pptx",
    r"E:\Secret Project Data\design\winter_whether_advisory.zip", r"D:\de\winter_whether_advisory.zip",
    r"D:\Penguins.jpg", r"D:\Koala.jpg", r"D:\Tulips.jpg",
)
RENAMES = (
    (56306184, "[secret_project]_detailed_proposal.docx"), (56306328, "landscape.png"),
    (56307712, "[secret_project]_design_concept.ppt"), (56307848, "space_and_earth.mp4"),
    (58506640, "(secret_project)_pricing_decision.xlsx"), (58506776, "happy_holiday.jpg"),
    (58510288, "[secret_project]_final_meeting.pptx"), (58510424, "do_u_wanna_build_a_snow_man.mp3"),
    (59801680, "[secret_project]_detailed_design.pptx"), (59801816, "winter_whether_advisory.zip"),
    (59802408, "[secret_project]_revised_points.ppt"), (59802544, "winter_storm.amr"),
    (59803456, "[secret_project]_design_concept.ppt"), (59803592, "space_and_earth.mp4"),
    (59814352, "[secret_project]_final_meeting.pptx"), (59814488, "do_u_wanna_build_a_snow_man.mp3"),
    (59814904, "(secret_project)_market_analysis.xlsx"), (59815040, "new_years_day.jpg"),
    (59815232, "(secret_project)_market_shares.xls"), (59815360, "super_bowl.avi"),
    (59815536, "(secret_project)_price_analysis_#1.xlsx"), (59815680, "my_favorite_movies.7z"),
    (59815968, "(secret_project)_price_analysis_#2.xls"), (59816104, "my_favorite_cars.db"),
    (59816312, "(secret_project)_pricing_decision.xlsx"), (59816448, "happy_holiday.jpg"),
    (59816880, "[secret_project]_progress_#1.docx"), (59817008, "my_smartphone.png"),
    (59817984, "[secret_project]_progress_#2.docx"), (59818112, "new_year_calendar.one"),
    (59818320, "[secret_project]_progress_#3.doc"), (59818448, "my_friends.svg"),
    (59818624, "[secret_project]_detailed_proposal.docx"), (59818768, "a_gift_from_you.gif"),
    (59818976, "[secret_project]_proposal.docx"), (59819096, "landscape.png"),
    (59819272, "[secret_project]_technical_review_#1.docx"), (59819416, "diary_#1d.txt"),
    (59819592, "[secret_project]_technical_review_#1.pptx"), (59819736, "diary_#1p.txt"),
    (59819912, "[secret_project]_technical_review_#2.docx"), (59820056, "diary_#2d.txt"),
    (59823280, "[secret_project]_technical_review_#2.ppt"), (59823424, "diary_#2p.txt"),
    (59823600, "[secret_project]_technical_review_#3.doc"), (59823744, "diary_#3d.txt"),
    (59823920, "[secret_project]_technical_review_#3.ppt"), (59824064, "diary_#3p.txt"),
)
RECYCLED = ("$I40295N", "$IXWGVWC", "$I55Z163", "$I9M7UMY", "$I508CBB.jpg", "$I8YP3XK.jpg", "$IDOI3HE.jpg",
            "$IFVCH5V.jpg", "$II3FM2A.jpg", "$IIQGWTT.ini", "$IJEMT64.exe", "$IKXD1U3.jpg", "$IU3FKWI.jpg", "$IX538VH.jpg")


def near(value: object, expected: str, seconds: float = 2) -> bool:
    if not value or not expected:
        return not value and not expected
    stamp = datetime.fromisoformat(str(value))
    stamp = stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)
    return abs(stamp - datetime.fromisoformat(expected).replace(tzinfo=timezone.utc)) <= timedelta(seconds=seconds)


class Run:
    """Read the needed row types of a run once. Backup hives (RegBack) are not current state."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def rows(self, provider: str, *types: str) -> Iterator[dict]:
        head = self.root / "artifacts" / f"rapidtriage-artifacts-{provider}.json"
        payload = json.loads(head.read_text(encoding="utf-8"))
        for row in iter_payload_records(payload, payload_path=head):
            if (not types or row["artifact_type"] in types) and "regback" not in row["path"].casefold():
                yield {**row["details"], "_type": row["artifact_type"], "_path": row["path"]}

    @cached_property
    def registry(self) -> dict[str, list[dict]]:
        wanted = ("windows-os-version", "windows-timezone", "windows-computer-name", "windows-control-set",
                  "windows-network-interface", "registry-network-share", "registry-user-activity", "windows-usb-device",
                  "windows-installed-program", "windows-mounted-device")
        table = defaultdict(list)
        for row in self.rows("windows-registry", *wanted):
            table[row["_type"]].append(row)
        return table

    @cached_property
    def urls(self) -> dict[str, set[str]]:
        table = defaultdict(set)
        for row in self.rows("browser", "browser-history", "browser-visit", "browser-search", "browser-download"):
            browser = "chrome" if row.get("browser") == "chrome" else "ie-edge-legacy"
            table[browser].add(unquote_plus(str(row.get("url") or row.get("source_url") or "")).casefold())
        return table

    @cached_property
    def mail_text(self) -> str:
        parts = [json.dumps(row, ensure_ascii=False) for row in self.rows("email")]
        parts += [json.dumps(row, ensure_ascii=False) for row in self.rows("windows-search-index")]
        return "\n".join(parts).replace("\u2019", "'").casefold()

    @cached_property
    def document_text(self) -> str:
        """Path and text of every document in the run's case database."""
        database = (self.root / "rapidtriage-case.db").resolve().as_uri()
        with closing(sqlite3.connect(f"{database}?mode=ro", uri=True)) as connection:
            rows = connection.execute(
                "SELECT COALESCE(f.path, d.title), d.body FROM indexed_document AS d"
                " LEFT JOIN file_record AS f ON f.id = d.file_record_id WHERE d.source_type = 'document'"
            )
            return "\n".join(f"{path}\n{body}" for path, body in rows).casefold()


def pick(checks: Iterable[bool]) -> str:
    """Grade one object from its rows: a row with the published values wins over other rows."""
    results = list(checks)
    return "found" if any(results) else "wrong" if results else "missing"


def yes(value: object) -> str:
    return "found" if value else "missing"


def leaf(path: object) -> str:
    return re.split(r"[\\/]", str(path or ""))[-1].casefold()


def grade(run: Run) -> Iterator[tuple[str, str, str]]:
    """Yield (group, item, grade)."""
    registry = run.registry
    yield "System", "product, build, owner, install time", pick(
        r["product_name"].startswith("Windows 7 Ultimate") and r["current_build"] == "7601"
        and r["registered_owner"] == "informant" and near(r["install_date"], "2015-03-22T14:34:26")
        for r in registry["windows-os-version"])
    yield "System", "time zone", pick(
        r["time_zone_key_name"] == "Eastern Standard Time" and r["bias_minutes"] == 300
        for r in registry["windows-timezone"])
    yield "System", "computer name", pick(
        r["computer_name"].upper() == "INFORMANT-PC" for r in registry["windows-computer-name"])
    yield "System", "last shutdown", pick(
        near(r["last_shutdown_at"], "2015-03-25T15:31:05") for r in registry["windows-control-set"])

    accounts = list(run.rows("windows-os-account", "windows-sam-account"))
    for name, rid, count, last in ACCOUNTS:
        yield "Accounts", name, pick(
            r["user_name"].casefold() == name.casefold() and int(r["logon_count"]) == count
            and near(r.get("last_logon_at"), last)
            for r in accounts if str(r["rid"]) == str(rid))
    latest = max(accounts, key=lambda r: str(r.get("last_logon_at") or ""), default={})
    yield "Accounts", "last user to log on", "found" if latest.get("user_name") == "informant" else "wrong"

    interfaces = [json.dumps(r) for r in registry["windows-network-interface"]]
    yield "Network", "DHCP address, gateway and servers", pick(
        all(address in text for address in ('10.11.11.2"', "10.11.11.254", "255.255.255.0"))
        for text in interfaces if "10.11.11.129" in text)
    yield "Network", "shared drive address", yes(any(
        str(r.get("share_path")).casefold() == SHARE for r in registry["registry-network-share"]))

    setup = list(run.rows("windows-system", "usb-setupapi-device"))
    for serial, first in USB:
        yield "USB devices", serial, pick(
            "Cruzer Fit" in r["friendly_name"] and str(r["first_install_at"]).startswith(first)
            for r in registry["windows-usb-device"] if str(r["serial_number"]).startswith(serial))
        local = f"{first[:11]}{int(first[11:13]) - 4:02d}{first[13:]}"
        yield "USB devices", f"{serial} in setupapi.dev.log (local time)", pick(
            str(r["first_install_at"]).startswith(local) for r in setup if r.get("serial_number") == serial)
    yield "USB devices", "volume label of the second stick", yes(any(
        r.get("volume_label") == "IAMAN $_@" for r in run.rows("recent-files")))

    for name, number in PROGRAMS:
        yield "Installed programs", name, pick(
            r.get("display_version") == number
            for r in registry["windows-installed-program"] if str(r.get("display_name")).startswith(name))

    for browser, words in KEYWORDS.items():
        for word in words:
            pattern = re.compile(rf"[?&#]q={re.escape(word.casefold())}(?:&|$)")
            yield "Browser searches", f"{browser}: {word}", yes(any(map(pattern.search, run.urls[browser])))
    every = "\n".join(url for urls in run.urls.values() for url in urls)
    for site in SITES:
        yield "Browser pages", site, yes(unquote_plus(site).casefold() in every)
    yield "Explorer search", "secret", yes(any(
        r.get("activity_value") == "secret" and "WordWheelQuery" in r["key_path"] for r in registry["registry-user-activity"]))

    yield "Mail", "OST path and account", yes(any(
        leaf(r["_path"]) == "iaman.informant@nist.gov.ost" for r in run.rows("email", "email-container-inventory")))
    for group, messages in (("Mail messages in the OST", MAIL_OST), ("Mail messages only in Windows.edb", MAIL_INDEX_ONLY)):
        for subject, body in messages:
            yield group, f"{subject} / {body}", yes(body.casefold() in run.mail_text)

    prefetch = list(run.rows("windows-prefetch", "prefetch-file"))
    for name, count, stamp in PREFETCH:
        yield "Execution, Prefetch", f"{name} {count}", pick(
            r["run_count"] == count and near(r["last_run_at"], stamp)
            for r in prefetch if r["header_executable_name"].upper() == name[:29])
    assist = [r for r in run.rows("windows-execution", "userassist-schema-entry") if "\\informant\\" in r["_path"].casefold()]
    for name, count, stamp in USERASSIST:
        yield "Execution, UserAssist", name, pick(
            r["run_counter"] == count and near(r["timestamp"], stamp)
            for r in assist if leaf(r["display_path"]) == name.casefold())
    shim = [str(r["executable_path"]).casefold() for r in run.rows("windows-execution", "shimcache-schema-entry")]
    for name in SHIMCACHE:
        yield "Execution, ShimCache", name, yes(any(path.endswith(name.casefold()) for path in shim))

    events = defaultdict(list)
    for row in run.rows("eventlog", "eventlog-event"):
        if str(row["event_id"]).isdigit():
            events[int(row["event_id"])].append(row)
    for number, stamps in EVENTS.items():
        for stamp in stamps:
            yield "Logon and power events", f"{number} {stamp}", yes(any(
                row["channel"] == "Security" and near(row["timestamp"], f"2015-03-{stamp}") for row in events[number]))
    for stamp in BURNS:
        yield "CD burning events", stamp, yes(any(
            row["channel"] == "System" and near(row["timestamp"], stamp) for row in events[133]))

    folders = [re.sub(r"\\+", r"\\", str(r["shell_path"])).casefold() for r in run.rows("windows-shellbags", "shellbag-entry")]
    for path in FOLDERS:
        wanted = re.sub(r"\\+", r"\\", path).casefold()
        yield "Folders opened (ShellBags)", path, yes(any(folder.rstrip("\\").endswith(wanted) for folder in folders))
    opened = {str(r.get(key)).casefold() for r in run.rows("recent-files") for key in ("target_path", "destlist_path")}
    for path in OPENED:
        yield "Files opened (LNK, jump lists)", path, yes(path.casefold() in opened)

    names = {int(r["usn"]): r["file_name"] for r in run.rows("windows-filesystem", "usn-record")}
    for usn, name in RENAMES:
        yield "Renamed files ($UsnJrnl)", str(usn), "missing" if usn not in names else "found" if names[usn] == name else "wrong"
    listing = json.loads((run.root / "rapidtriage-files.json").read_text(encoding="utf-8"))
    paths = {leaf(row["relative_path"]) for key in ("candidates", "inventory") for row in listing[key]}
    for name in RECYCLED:
        yield "Deleted Recycle Bin files recovered", name, yes(any(path.endswith(name.casefold()) for path in paths))
    yield "Volume shadow copy", "creation time", pick(
        any(near(value, "2015-03-25T14:57:27", 60) for key, value in r.items() if key.endswith("_at") and value)
        for r in run.rows("windows-filesystem", "vss-shadow-copy"))
    cloud = "\n".join(json.dumps(r, ensure_ascii=False) for r in run.rows("cloud-sync")).casefold()
    for item in ("iaman.informant.personal@gmail.com", "happy_holiday.jpg", "do_u_wanna_build_a_snow_man.mp3"):
        yield "Google Drive log, parsed rows", item, yes(item in cloud)
        yield "Google Drive log, document search", item, yes(item in run.document_text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--run", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path, help="JSON with every graded item")
    args = parser.parse_args(argv)
    items = list(grade(Run(args.run)))
    totals: dict[str, Counter] = defaultdict(Counter)
    for group, _, result in items:
        totals[group][result] += 1
    args.output.write_text(json.dumps({
        "schema_version": "public-nist-leakage-answers-v1",
        "source": "https://cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf",
        "groups": totals, "items": items}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("| Published answer | Items | Found | Missing | Wrong |\n| --- | ---: | ---: | ---: | ---: |")
    for group, counts in totals.items():
        print(f"| {group} | {counts.total()} | {counts['found']} | {counts['missing']} | {counts['wrong']} |")
    everything = sum(totals.values(), Counter())
    print(f"| **Total** | {everything.total()} | {everything['found']} | {everything['missing']} | {everything['wrong']} |")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
