#!/usr/bin/env python3
"""Score questions 1 to 57 of the NIST Data Leakage Case.

  python score_dlc.py --rapid CHECKOUT --pc OUT/run-pc --rm2 OUT/run-rm2 --rm3 OUT/run-rm3 --answers answers.pdf [--json FILE]

--answers takes the PDF (needs ``pdftotext``) or the text of ``pdftotext -layout``. All times here are UTC.
맞음: the rows carry the published values. 확인 필요: a person decides, see README.md.
"""
import argparse
import collections
import hashlib
import re
from urllib.parse import unquote_plus

from nistlib import STATED, Answers, Run, Score, near, slash, text, use_rapid, utc

SHARE = r"\\10.11.11.128\secured_drive"
CLOCK = r"(?<!\d)(\d\d:\d\d:\d\d)"
KEYWORDS = """data leakage methods;leaking confidential information;information leakage cases;intellectual property theft
how to leak a secret;file sharing and tethering;DLP DRM;e-mail investigation;Forensic Email Investigation
what is windows system artifacts;investigation on windows machine;windows event logs;cd burning method
cd burning method in windows;external device and forensics;cloud storage;digital forensics;how to delete data
anti-forensics;system cleaner;how to recover data;data recovery tools;apple icloud;google drive;security checkpoint cd-r
anti-forensic tools;eraser;ccleaner""".lower().replace("\n", ";").split(";")
MAILS = (
    ("Hello, Iaman", "2015-03-23T17:29:27"), ("RE: Hello, Iaman", "2015-03-23T18:44:31"),
    ("Good job, buddy.", "2015-03-23T19:14:58"), ("RE: Good job, buddy.", "2015-03-23T19:20:41"),
    ("Important request", "2015-03-23T19:26:22"), ("RE: Important request", "2015-03-23T19:27:05"),
    ("It's me", "2015-03-23T20:38:47"), ("RE: It's me", "2015-03-23T20:41:19"),
    ("Last request", "2015-03-24T13:25:57"), ("RE: Last request", "2015-03-24T13:35:10"),
    ("RE: Watch out!", "2015-03-24T19:34:02"), ("Done", "2015-03-24T21:05:09"))
RENAMES = {int(k): v for k, v in (item.split("|") for item in """
56306184|[secret_project]_detailed_proposal.docx;56306328|landscape.png;56307712|[secret_project]_design_concept.ppt
56307848|space_and_earth.mp4;58506640|(secret_project)_pricing_decision.xlsx;58506776|happy_holiday.jpg
58510288|[secret_project]_final_meeting.pptx;58510424|do_u_wanna_build_a_snow_man.mp3
59801680|[secret_project]_detailed_design.pptx;59801816|winter_whether_advisory.zip
59802408|[secret_project]_revised_points.ppt;59802544|winter_storm.amr;59803456|[secret_project]_design_concept.ppt
59803592|space_and_earth.mp4;59814352|[secret_project]_final_meeting.pptx;59814488|do_u_wanna_build_a_snow_man.mp3
59814904|(secret_project)_market_analysis.xlsx;59815040|new_years_day.jpg;59815232|(secret_project)_market_shares.xls
59815360|super_bowl.avi;59815536|(secret_project)_price_analysis_#1.xlsx;59815680|my_favorite_movies.7z
59815968|(secret_project)_price_analysis_#2.xls;59816104|my_favorite_cars.db;59816312|(secret_project)_pricing_decision.xlsx
59816448|happy_holiday.jpg;59816880|[secret_project]_progress_#1.docx;59817008|my_smartphone.png
59817984|[secret_project]_progress_#2.docx;59818112|new_year_calendar.one;59818320|[secret_project]_progress_#3.doc
59818448|my_friends.svg;59818624|[secret_project]_detailed_proposal.docx;59818768|a_gift_from_you.gif
59818976|[secret_project]_proposal.docx;59819096|landscape.png;59819272|[secret_project]_technical_review_#1.docx
59819416|diary_#1d.txt;59819592|[secret_project]_technical_review_#1.pptx;59819736|diary_#1p.txt
59819912|[secret_project]_technical_review_#2.docx;59820056|diary_#2d.txt;59823280|[secret_project]_technical_review_#2.ppt
59823424|diary_#2p.txt;59823600|[secret_project]_technical_review_#3.doc;59823744|diary_#3d.txt
59823920|[secret_project]_technical_review_#3.ppt;59824064|diary_#3p.txt""".strip().replace("\n", ";").split(";"))}
BURNED = {
    "de": "winter_storm.amr winter_whether_advisory.zip", "pd": "my_favorite_cars.db my_favorite_movies.7z new_years_day.jpg super_bowl.avi",
    "prog": "my_friends.svg my_smartphone.png new_year_calendar.one", "prop": "a_gift_from_you.gif landscape.png",
    "tr": "diary_#1d.txt diary_#1p.txt diary_#2d.txt diary_#2p.txt diary_#3d.txt diary_#3p.txt"}
SECRET = {name for names in BURNED.values() for name in names.split()}
RECYCLED = set("40295N XWGVWC 55Z163 9M7UMY 508CBB.jpg 8YP3XK.jpg DOI3HE.jpg FVCH5V.jpg I3FM2A.jpg IQGWTT.ini JEMT64.exe "
               "KXD1U3.jpg U3FKWI.jpg X538VH.jpg".split())
WIPED = ("Chrysanthemum.jpg Desert.jpg Hydrangeas.jpg Jellyfish.jpg Koala.jpg Lighthouse.jpg Penguins.jpg Tulips.jpg "
         "IE11-Windows6.1-x64-en-us.exe").split()


def score(pc, rm2, rm3, answers):
    out = Score()
    ask = out.ask
    first = lambda kind, name: pc.live(kind, name)[0]  # noqa: E731
    reg = lambda *names: pc.live("windows-registry", *names)  # noqa: E731
    cut = lambda value: str(value or "")[:19]  # noqa: E731

    def at(path, stamp, pairs):
        return any(p.lower().endswith(path.lower()) and t == stamp for p, t in pairs)

    def recovered(run):
        return {p.name.split("-", 1)[1]: p for p in run.folder("fs", "_deleted_mft").glob("*-*")}

    def q1():
        states = {name: run.lines("해시 확인 |") for name, run in (("pc", pc), ("rm2", rm2), ("rm3", rm3))}
        if all(any("같습니다" in line for line in lines) for lines in states.values()):
            return True, states
        # The worst part counts: one image that was not compared, and says so, makes the question 알리고 못 함.
        told = all(any("같습니다" in line or "비교하지 않았습니다" in line for line in lines) for lines in states.values())
        return told, states, STATED
    ask(1, q1)

    def q2():
        table = [(p["start_sector"], p["sector_count"]) for p in pc.json("rapidtriage-e01.json")["partition_table"]]
        return table == [(2048, 204800), (206848, 41734144)], table
    ask(2, q2)

    def q3():
        r = first("windows-registry", "windows-os-version")
        got = (r["os_name"], r["current_version"], r["current_build"], r["registered_owner"], r["system_root"], cut(r["install_date"]))
        return got == ("Windows 7 Ultimate", "6.1", "7601", "informant", "C:\\Windows", "2015-03-22T14:34:26"), got
    ask(3, q3)

    def q4():
        r = first("windows-registry", "windows-timezone")
        got = (r["time_zone_key_name"], r["bias_minutes"], r["daylight_bias_minutes"])
        return got == ("Eastern Standard Time", 300, -60), got
    ask(4, q4)
    ask(5, lambda: (first("windows-registry", "windows-computer-name")["computer_name"] == "INFORMANT-PC", ""))

    def accounts():
        return {int(r["rid"]): (r["user_name"].lower(), int(r["logon_count"]), cut(r["last_logon_at"]), cut(r["last_failed_logon_at"]))
                for r in pc.live("windows-os-account", "windows-sam-account")}

    def q6():
        got = accounts()
        want = {1000: ("informant", 10, "2015-03-25T14:45:59", "2015-03-25T14:45:43"),
                1001: ("admin11", 2, "2015-03-22T15:57:02", "2015-03-22T15:53:02"),
                1002: ("itechteam", 0, ""), 1003: ("temporary", 1, "2015-03-22T15:55:57", "2015-03-22T15:56:37")}
        return all(got.get(k, ())[:len(v)] == v for k, v in want.items()), {k: got.get(k) for k in want}
    ask(6, q6)
    ask(7, lambda: (max(accounts().values(), key=lambda v: v[2])[0] == "informant", ""))

    def q8():
        value = first("windows-registry", "windows-control-set")["last_shutdown_at"]
        return cut(value) == "2015-03-25T15:31:05", value
    ask(8, q8)

    def q9():
        r = next(x for x in reg("windows-network-interface") if x.get("dhcp_ip_address"))
        got = tuple(r[k] for k in ("dhcp_ip_address", "dhcp_subnet_mask", "dhcp_name_server", "dhcp_domain", "dhcp_default_gateway", "dhcp_server"))
        return got == ("10.11.11.129", "255.255.255.0", "10.11.11.2", "localdomain", "10.11.11.2", "10.11.11.254"), got
    ask(9, q9)

    def programs():
        return {(r["display_name"], r["display_version"]) for r in reg("windows-installed-program") if r.get("display_name")}

    def q10():
        want = {("Google Chrome", "41.0.2272.101"), ("Google Update Helper", "1.3.26.9"), ("Apple Application Support", "3.0.6"),
                ("Bonjour", "3.0.0.10"), ("Apple Software Update", "2.1.3.127"), ("Google Drive", "1.20.8672.3137"),
                ("Eraser 6.2.0.2962", "6.2.2962"), ("Microsoft Office Professional Plus 2013", "15.0.4420.1017")}
        got = programs()
        return want <= got and any(".NET Framework 4" in name for name, _ in got), {"없음": sorted(want - got)}
    ask(10, q10)

    def executions():
        stamps = {cut(d.get("timestamp")) for _p, d in pc.rows("windows-execution")}
        return stamps | {cut(d["last_run_at"]) for _p, d in pc.rows("windows-prefetch", "prefetch-file")}

    def q11():
        part, stamps = answers.section(11), executions()
        days, clocks = re.findall(r"(2015-03-2\d)", part), re.findall(CLOCK + r"\s", part)
        missing = [t for t in map(utc, days, clocks) if t not in stamps]
        return len(days) == len(clocks) == 41 and not missing, f"{len(clocks) - len(missing)}/{len(clocks)}, 없음 {missing}"
    ask(11, q11)

    def events():
        table = collections.defaultdict(set)
        for path, d in pc.rows("eventlog", "eventlog-event"):
            table[path.rsplit("/", 1)[-1], str(d["event_id"])].add(cut(d["timestamp"]))
        return table

    def q12():
        table = events()
        wanted = re.findall(r"(2015-03-2\d) (\d\d:\d\d:\d\d)\s+(\d{4})\s", answers.section(12))
        # The sheet prints 4637 for one logoff; the log has 4634 at that time.
        missing = [w for w in wanted if not near(utc(w[0], w[1]), table["Security.evtx", {"4637": "4634"}.get(w[2], w[2])])]
        return len(wanted) == 36 and not missing, f"{len(wanted) - len(missing)}/{len(wanted)}, 없음 {missing}"
    ask(12, q12)

    def q13():
        version = first("windows-registry", "windows-os-version")["internet_explorer_version"]
        return version == "11.0.9600.17691" and ("Google Chrome", "41.0.2272.101") in programs(), version
    ask(13, q13)

    def q14():
        sources = collections.Counter(slash(d.get("source_path") or p) for p, d in pc.rows("browser"))
        need = ("informant/AppData/Local/Google/Chrome/User Data/Default/History",
                "informant/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat")
        return all(any(s.endswith(n) for s in sources) for n in need), f"출처 파일 {len(sources)}개"
    ask(14, q14)

    def q15():
        plain = lambda url: re.sub(r"\W", "", unquote_plus(str(url)).lower())  # noqa: E731
        visits = collections.defaultdict(set)
        for _p, d in pc.rows("browser", "browser-history", "browser-visit", "browser-download"):
            visits[cut(d.get("visited_at") or d.get("last_visited_at") or d.get("timestamp"))].add(plain(d.get("url")))
        pages = []
        for line in answers.section(15).splitlines():
            if m := re.search(r"(2015-03-2\d)\s+(https?://\S+)", line):
                pages.append([m[1], m[2], None])
            elif (m := re.search(CLOCK + r"\b", line)) and pages and pages[-1][2] is None:
                pages[-1][2] = m[1]
        missing = [p for p in pages if not p[2] or not any(
            v.startswith(plain(p[1])[:30]) for stamp in visits if near(utc(p[0], p[2]), {stamp}, 2) for v in visits[stamp])]
        # One page of the sheet has the time of the redirect to it (11:09:01).
        return len(pages) >= 70 and len(missing) <= 1, f"{len(pages) - len(missing)}/{len(pages)}, 없음 {missing}"
    ask(15, q15)

    def terms():
        return {str(d["term"]).lower() for _p, d in pc.rows("browser", "browser-search")}
    ask(16, lambda: (set(KEYWORDS) <= terms(), {"없음": sorted(set(KEYWORDS) - terms())}))
    ask(17, lambda: (any(d.get("user_activity_category") == "wordwheel-query" and d["activity_value"] == "secret"
                         and cut(d["timestamp"]) == "2015-03-23T18:40:17" for d in reg("registry-user-activity")), ""))
    ask(18, lambda: (any("Office" in n and "2013" in n for n, _ in programs())
                     and any("OUTLOOK" in text(d) for _p, d in pc.rows("windows-execution", "userassist-schema-entry")), ""))

    def store():
        return [p for p, _d in pc.rows("email", "email-container-inventory")]
    ask(19, lambda: (any(p.endswith("Users/informant/AppData/Local/Microsoft/Outlook/iaman.informant@nist.gov.ost") for p in store()), ""))
    ask(20, lambda: (any("iaman.informant@nist.gov" in p for p in store()), ""))

    def q21():
        ost, index = ([d for _p, d in pc.rows(kind, "email-message")] for kind in ("email", "windows-search-index"))
        has = lambda rows, name, stamp: any(  # noqa: E731
            str(d.get("subject")).replace("\u2019", "'") == name and stamp in text(d) for d in rows)
        got = {f"{name} {stamp}": ("OST" if has(ost, name, stamp) else "색인" if has(index, name, stamp) else "없음") for name, stamp in MAILS}
        return "없음" not in got.values(), got
    ask(21, q21)

    def q22():
        usb, mounted = reg("windows-usb-device"), reg("windows-mounted-device")
        setup = text([d for _p, d in pc.rows("windows-system", "usb-setupapi-device")])
        return ({d["usb_instance_id"] for d in usb} == {"4C530012450531101593", "4C530012550531106501"}
                and any(d.get("volume_label") == "IAMAN $_@" and d.get("volume_serial_number") == "B4D8-5399" for d in mounted)
                and "2015-03-23T14:31:10" in setup and "2015-03-24T09:58:32" in setup  # local time of setupapi.dev.log
                and {cut(d["key_last_written_at"]) for d in usb} >= {"2015-03-24T13:38:00", "2015-03-24T13:58:33"}), sorted(
                    {str(d["volume_label"]) for d in mounted if d.get("volume_label")})
    ask(22, q22)

    def journal():
        return [d for _p, d in pc.rows("windows-filesystem", "usn-record")]

    def q23():
        names = {int(d["usn"]): d["file_name"] for d in journal()}
        good = sum(names.get(usn) == name for usn, name in RENAMES.items())
        return good == 48, f"{good}/48"
    ask(23, q23)
    ask(24, lambda: (any(d["activity_value"] == SHARE and cut(d.get("timestamp")) == "2015-03-23T20:23:28"
                         for d in reg("registry-user-activity")), ""))

    def bags():
        return [(str(d.get("shell_path") or ""), cut(d.get("key_last_written_at"))) for _p, d in pc.rows("windows-shellbags", "shellbag-entry")]

    def jumps():
        return [(str(d.get("destlist_path") or ""), cut(d.get("destlist_last_modified_at"))) for _p, d in pc.rows("recent-files", "jumplist-entry")]

    def q25():
        rows = bags()
        return all(at("E:\\Secret Project Data" + p, "2015-03-24T" + t, rows) for p, t in (
            ("", "20:54:07"), ("\\technical review", "14:01:11"), ("\\proposal", "14:01:14"), ("\\progress", "14:01:15"),
            ("\\pricing decision", "14:01:17"), ("\\design", "14:01:29"))), ""
    ask(25, q25)
    ask(26, lambda: (at("winter_whether_advisory.zip", "2015-03-24T14:01:23", jumps())
                     and at("winter_whether_advisory.zip\\ppt", "2015-03-24T14:01:29", jumps()), ""))

    def q27():
        rows = bags()
        return all(at(p, "2015-03-2" + t, rows) for p, t in (
            (SHARE + "\\Common Data", "3T20:24:01"), (SHARE + "\\Past Projects", "3T20:24:08"),
            (SHARE + "\\Secret Project Data\\design", "3T20:24:12"), (SHARE + "\\Secret Project Data\\final", "3T20:24:16"),
            (SHARE + "\\Secret Project Data\\technical review", "3T20:24:18"), (SHARE + "\\Secret Project Data\\proposal", "3T20:24:20"),
            (SHARE + "\\Secret Project Data\\progress", "3T20:24:27"), (SHARE, "4T13:47:54"),
            ("V:\\Secret Project Data\\final", "3T20:27:29"))) and at("V:\\Secret Project Data\\final", "2015-03-23T20:27:33", jumps()), ""
    ask(27, q27)

    def links():
        return [d for _p, d in pc.rows("recent-files", "recent-shortcut")]

    def q28():
        office = sum(d.get("location") == "office-recent" for d in links())
        recent = [text(d) for d in reg("registry-office-mru")]
        return (office == 7 and at("(secret_project)_pricing_decision.xlsx", "2015-03-23T20:26:53", jumps())
                and at("[secret_project]_final_meeting.pptx", "2015-03-23T20:27:33", jumps())
                and any("pricing_decision.xlsx" in r and "2015-03-23T20:26:56" in r for r in recent)
                and any("final_meeting.pptx" in r and "2015-03-23T20:27:37" in r for r in recent)), f"오피스 바로가기 {office}"
    ask(28, q28)
    ask(29, lambda: (bool(pc.rows("cloud-sync", "cloud-sync-inventory")) and ("Google Drive", "1.20.8672.3137") in programs()
                     and any("icloudsetup" in text(d).lower() for _p, d in pc.rows("windows-execution", "userassist-schema-entry")), ""))

    def drive(operation):
        return [d for _p, d in pc.rows("cloud-sync", "cloud-sync-event") if d["operation"] == operation]

    def q30():
        got = {(d["file_name"], cut(d["timestamp"]), cut(d.get("file_modified_at"))) for d in drive("delete")}
        # The sheet swaps the two modified times; these are the ones in the log lines it quotes.
        return {("happy_holiday.jpg", "2015-03-23T20:42:17", "2015-01-29T20:35:14"),
                ("do_u_wanna_build_a_snow_man.mp3", "2015-03-23T20:42:17", "2015-01-30T16:49:20")} <= got, sorted(got)
    ask(30, q30)
    ask(31, lambda: (any(d.get("actor") == "iaman.informant.personal@gmail.com" and cut(d["timestamp"]) == "2015-03-23T20:05:32"
                         for d in drive("sign-in")), ""))
    burns = {"2015-03-24T19:47:47", "2015-03-24T19:56:11", "2015-03-24T20:24:46", "2015-03-24T20:41:21"}
    ask(32, lambda: (burns <= events()["System.evtx", "133"], "이벤트 133 (정답지는 113으로 적음)"))
    ask(33, lambda: (burns <= events()["System.evtx", "133"] and any(
        cut(d.get("last_written_at")) == "2015-03-24T20:53:16" for d in reg("registry-key-tree-node")), sorted(events()["System.evtx", "133"])))

    def q34():
        seen = {str(d.get("file_path")).lower() for d in journal()}
        want = [f"burn\\burn\\{folder}\\{name}" for folder, names in BURNED.items() for name in names.split()]
        want += [f"burn\\burn\\{name}" for name in ("penguins.jpg", "koala.jpg", "tulips.jpg")]
        missing = [w for w in want if not any(s.endswith(w) for s in seen)]
        return not missing, f"{len(want) - len(missing)}/{len(want)}, 없음 {missing}"
    ask(34, q34)

    def q35():
        rows = [(str(d.get("target_path") or ""), cut(d.get("source_file_mtime"))) for d in links()]
        return all(at("D:\\" + p, "2015-03-24T" + t, rows) for p, t in (
            ("Penguins.jpg", "21:01:10"), ("Koala.jpg", "21:01:12"), ("Tulips.jpg", "21:01:14"),
            ("de\\winter_whether_advisory.zip", "20:44:18"))) and at("zip\\ppt\\slideMasters", "2015-03-24T20:44:18", jumps()), ""
    ask(35, q35)

    def q36():
        name = "Resignation_Letter_(Iaman_Informant).docx"
        row = next(r for r in pc.files() if slash(r["relative_path"]).endswith("Desktop/" + name))
        made, saved = "2015-03-24T18:48:40", "2015-03-24T18:59:30"
        want = {"fs_created_at": made, "fs_modified_at": saved, "fs_accessed_at": saved, "fs_changed_at": saved,
                "fn_created_at": made, "fn_modified_at": saved, "fn_accessed_at": saved, "fn_mft_modified_at": saved}
        inner = next(d for p, d in pc.rows("generic-documents") if p.endswith(name))
        return (all(cut(row.get(k)) == v for k, v in want.items()) and cut(inner["created_at"])[:16] == "2015-03-24T18:32"
                and cut(inner["modified_at"])[:16] == "2015-03-24T18:59"), {k: row.get(k) for k in want}
    ask(36, q36)
    ask(37, lambda: (any("Resignation_Letter_(Iaman_Informant).xps" in str(d.get("activity_value"))
                         and cut(d.get("timestamp")) == "2015-03-25T15:28:33" for d in reg("registry-user-activity")), ""))

    def q38():
        paths = [p for p, _d in pc.rows("windows-system", "thumbnail-cache-file") if "/informant/" in p]
        # The sheet names thumbcache_64.db; the disk has thumbcache_96.db.
        return all(any(p.endswith(f"thumbcache_{n}.db") for p in paths) for n in ("32", "96", "256", "idx")), sorted(p[-22:] for p in paths)
    ask(38, q38)

    def q39():
        images = sum(bool(d.get("data_size") or d.get("image_size") or d.get("payload_size"))
                     for p, d in pc.rows("windows-system", "thumbcache-entry") if "/informant/" in p)
        return images == 380, f"그림이 든 항목 {images} (그림 내용은 보지 않음)"
    ask(39, q39)

    def notes():
        return pc.rows("generic-documents", "sticky-note")
    ask(40, lambda: (any(p.endswith("Sticky Notes/StickyNotes.snt") for p, _d in notes()), ""))
    ask(41, lambda: (any("Everything will be OK" in d["text_preview"] for _p, d in notes()), [d["text_preview"] for _p, d in notes()]))
    ask(42, lambda: (any(d["service_name"] == "WSearch" and d["start"] == 2 for d in reg("windows-service-config")) and any(
        p.endswith("Applications/Windows/Windows.edb") for p, _d in pc.rows("windows-search-index", "windows-search-edb-file")), ""))

    def index(name):
        return [d for _p, d in pc.rows("windows-search-index", name)]

    def q43():
        got = {n: len(index(n)) for n in ("windows-search-indexed-file", "windows-search-indexed-page", "windows-search-indexed-note", "email-message")}
        return tuple(got.values()) == (364, 46, 1, 17), got
    ask(43, q43)

    def clocks(wanted, stamps, least):
        """Times of the sheet (UTC-4, some without a day) against the times of day of the rows."""
        have = {"2015-03-24T" + s[11:19] for s in stamps if s}
        missing = [c for c in wanted if not near("2015-03-24T" + utc("2015-03-24", c)[11:], have)]
        return len(wanted) >= least and not missing, f"{len(wanted) - len(missing)}/{len(wanted)}, 없음 {missing}"
    ask(44, lambda: clocks(re.findall(CLOCK + r"\s", answers.section(44)), [cut(d["visited_at"]) for d in index("windows-search-indexed-page")], 44))
    ask(45, lambda: clocks([*re.findall(CLOCK + r"\s+From", answers.section(45)), "14:44:32"], [
        cut(d.get(k)) for d in index("email-message") for k in ("date", "submit_time", "delivery_time")], 16))
    ask(46, lambda: clocks(re.findall(CLOCK + r"\s", answers.section(46)), [
        cut(d["created_at"]) for d in index("windows-search-indexed-file") if "Users\\informant\\Desktop" in d["item_path"]], 22))

    def q47():
        rows = [d for _p, d in pc.rows("windows-filesystem", "vss-shadow-copy")]
        return len(rows) == 1 and cut(rows[0]["shadow_copy_created_at"]) == "2015-03-25T14:57:27" and rows[0][
            "store_identifier"].startswith("9b365826"), [d["shadow_copy_created_at"] for d in rows]
    ask(47, q47)

    def shadow():
        return {d["file_name"]: d for _p, d in pc.rows("windows-filesystem", "vss-file")
                if d["original_path"].endswith("\\Google\\Drive\\user_default\\" + d["file_name"])}

    def q48():
        got = {n: (d["shadow_file_status"], d["size_bytes"], cut(d["old_created_at"]), cut(d["old_modified_at"])) for n, d in shadow().items()}
        made = "2015-03-23T20:02:51"
        return (got.get("snapshot.db") == ("deleted", 20480, made, "2015-03-23T20:47:55")
                and got.get("sync_config.db") == ("deleted", 11264, made, "2015-03-23T20:47:55")
                and got.get("sync_log.log") == ("changed", 349702, made, "2015-03-23T20:47:56")), got
    ask(48, q48)

    def q49():
        old = shadow().get("snapshot.db") or {}
        told = pc.lines("쉐도 복사본", "지워진 행", "삭제된 행")
        return False, {"사람이 판정": "README 49번", "snapshot.db": [old.get(k) for k in ("shadow_content_status", "shadow_content_note", "extracted_path")],
                       "보고서": told}
    ask(49, q49)
    ask(50, lambda: (any(d["exclusion_list"] == "FilesNotToSnapshot" and d["value_name"] == "OutlookOST" and any(
        p.endswith("Outlook\\*.ost") for p in d["excluded_paths"]) for d in reg("windows-backup-exclusion")), ""))

    def q51():
        rows = [d for _p, d in pc.rows("windows-filesystem", "recycle-bin-entry")]
        times = {cut(d["deleted_at"]) for d in rows}
        missing = sorted(RECYCLED - {d["recycle_id"] for d in rows})
        return not missing and len(rows) == 14 and times == {"2015-03-24T19:51:47", "2015-03-24T20:11:42"}, {
            "행": len(rows), "없음": missing, "--save-space로 돌렸다면": "JEMT64.exe 하나만 빠짐, check_recycle_bin.py로 확인"}
    ask(51, q51)

    def q52():
        rows = [d for d in journal() if cut(d["timestamp"]).startswith("2015-03-25T15:1")]
        gone = {d["file_name"] for d in rows if "FILE_DELETE" in d["reason_flags"] and cut(d["timestamp"]) == "2015-03-25T15:15:45"}
        wiped = {d["file_name"] for d in rows if "RENAME_OLD_NAME" in d["reason_flags"] and "2015-03-25T15:13:3" < cut(d["timestamp"]) < "2015-03-25T15:14"}
        runs = [t for t in ("14:50:14", "14:57:56", "15:13:30", "15:15:50", "15:18:29") if "2015-03-25T" + t not in executions()]
        pages = text([d for _p, d in pc.rows("browser", "browser-history", "browser-visit", "browser-download")])
        got = {"지운 설치 파일": sorted(gone), "Eraser로 지움": sorted(wiped & set(WIPED)), "실행 기록 없음": runs}
        return ({"ccsetup504.exe", "Eraser 6.2.0.2962.exe"} <= gone and set(WIPED) <= wiped and not runs
                and {"anti-forensic tools", "eraser", "ccleaner"} <= terms()
                and "Eraser%206.2.0.2962.exe" in pages and "piriform.com/ccleaner/download" in pages
                and any(cut(d["timestamp"]) == "2015-03-25T15:22:47" for d in drive("sign-out"))), got
    ask(52, q52)

    ask(53, lambda: (SECRET <= set(recovered(rm2)), f"{len(SECRET & set(recovered(rm2)))}/17"))
    ask(54, lambda: ("빠른 포맷" in rm2.report, rm2.lines("빠른 포맷")))
    ask(55, lambda: (SECRET <= set(recovered(rm2)), f"내용이 확장자와 다르다는 행 {len(rm2.rows('windows-filesystem', 'file-signature-mismatch'))}"))

    def q56():
        sums = [{n: hashlib.sha1(p.read_bytes()).hexdigest() for n, p in recovered(run).items() if n in SECRET} for run in (rm2, rm3)]
        equal = sum(sums[0].get(n) == sums[1].get(n) is not None for n in SECRET)
        return equal == 17, f"RM#2의 같은 파일과 SHA-1이 같음 {equal}/17"
    ask(56, q56)
    ask(57, lambda: ("파일 17개를 복구" in rm3.report, rm3.lines("파일 17개를 복구")))
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("--rapid", "--pc", "--rm2", "--rm3", "--answers"):
        parser.add_argument(name, required=True)
    parser.add_argument("--json")
    args = parser.parse_args()
    use_rapid(args.rapid)
    score(Run(args.pc), Run(args.rm2), Run(args.rm3), Answers(args.answers)).show(args.json)


if __name__ == "__main__":
    main()
