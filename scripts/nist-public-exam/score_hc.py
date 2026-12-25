#!/usr/bin/env python3
"""Score the 31 questions of the NIST Hacking Case.

  python score_hc.py --rapid CHECKOUT --run OUT/run-hc [--json FILE]

Needs the case DB of the run (do not use --no-case-db). All times here are UTC; the sheet has local time (UTC-5).
맞음: the rows carry the published values. 확인 필요: a person decides, see README.md.
"""
import argparse
import re
import sqlite3

from nistlib import STATED, Run, Score, slash, text, use_rapid

OWNER = "Greg Schardt"  # the fictional suspect of the public case
TOOLS = ("Cain & Abel", "Ethereal", "123 Write All", "Anonymizer", "CuteFTP", "Look@LAN", "Network Stumbler")


def score(run):
    out = Score()
    ask = out.ask
    reg = lambda *names: run.live("windows-registry", *names)  # noqa: E731
    cut = lambda value: str(value or "")[:19]  # noqa: E731
    paths = [slash(row["relative_path"]) for row in run.files()]
    base = (run.root / "rapidtriage-case.db").resolve().as_uri() + "?mode=ro"

    def document(name, *words):
        """Whether the indexed text of a document has all words: what the unified search finds."""
        with sqlite3.connect(base, uri=True) as db:
            rows = db.execute("select body from indexed_document where title like ?", (f"%{name}%",)).fetchall()
        return any(all(w.lower() in (body or "").lower() for w in words) for (body,) in rows)

    def q1():
        lines = run.lines("해시 확인 |")
        if any("같습니다" in line for line in lines):
            return "aee4fcd9301c03b3b054623ca261959a" in run.report.lower(), lines
        return any("비교하지 않았습니다" in line for line in lines), lines, STATED
    ask(1, q1)
    ask(2, lambda: ("Windows XP" in reg("windows-os-version")[0]["os_name"], reg("windows-os-version")[0]["os_name"]))
    ask(3, lambda: (cut(reg("windows-os-version")[0]["install_date"]) == "2004-08-19T22:48:27", reg("windows-os-version")[0]["install_date"]))
    ask(4, lambda: ((z := reg("windows-timezone")[0])["standard_name"] == "Central Standard Time" and z["utc_offset"] == "-05:00", z["utc_offset"]))
    ask(5, lambda: (reg("windows-os-version")[0]["registered_owner"] == OWNER, ""))
    ask(6, lambda: (reg("windows-computer-name")[0]["computer_name"] == "N-1A9ODN6ZXK4LQ", ""))
    ask(7, lambda: (any(str(d.get("event_id")) == "3260" and "EVIL" in text(d) for _p, d in run.rows("eventlog", "eventlog-event")), "이벤트 3260"))
    ask(8, lambda: (cut(reg("windows-control-set")[0]["last_shutdown_at"]) == "2004-08-27T15:46:33", reg("windows-control-set")[0]["last_shutdown_at"]))
    users = lambda: run.live("windows-os-account", "windows-sam-account")  # noqa: E731
    ask(9, lambda: (len(users()) == 5, [d["user_name"] for d in users()]))
    ask(10, lambda: ((d := max(users(), key=lambda u: int(u["logon_count"])))["user_name"] == "Mr. Evil" and int(d["logon_count"]) == 15, d["logon_count"]))
    ask(11, lambda: ((d := max(users(), key=lambda u: str(u["last_logon_at"])))["user_name"] == "Mr. Evil", d["last_logon_at"]))
    ask(12, lambda: (document("irunin.ini", OWNER, "Mr. Evil"), "Look@LAN/irunin.ini 본문"))
    cards = lambda: [(d["card_description"], cut(d["key_last_written_at"])) for d in reg("registry-network-card")]  # noqa: E731
    ask(13, lambda: (all(any(n in c for c, _t in cards()) for n in ("Xircom CardBus", "Compaq WL110")), cards()))
    ask(14, lambda: (document("irunin.ini", "192.168.1.111", "0010a4933e09"), "Look@LAN/irunin.ini 본문"))

    def q15():
        program = next(d for d in reg("windows-installed-program") if "Look@LAN" in str(d.get("display_name")))
        before = [c for c, t in cards() if t < cut(program["key_last_written_at"])]
        return len(before) == 1 and "Xircom" in before[0], {"Look@LAN 설치 전에 기록된 카드": before, "주의": "시각으로 미룬 것, README 15번"}
    ask(15, q15)

    def q16():
        names = [str(d.get("display_name")) for d in reg("windows-installed-program")]
        missing = [t for t in TOOLS if not any(t in n for n in names)]
        return not missing, {"없음": missing}
    ask(16, q16)
    ask(17, lambda: (document("AGENT.INI", "whoknowsme@sbcglobal.net"), "AGENT.INI 본문"))
    ask(18, lambda: (document("AGENT.INI", "news.dallas.sbcglobal.net"), "AGENT.INI 본문"))

    def q19():
        rows = reg("email-client-account")
        return (any(d["mail_client_id"] == "outlook-express" and d["server_hostname"] == "news.dallas.sbcglobal.net" for d in rows)
                and any("whoknowsme@sbcglobal.net" in text(d) for d in rows)
                and any("Agent" in str(d.get("display_name")) for d in reg("windows-installed-program"))), [d["server_hostname"] for d in rows]
    ask(19, q19)
    groups = [p for p in paths if p.lower().endswith(".dbx")]
    ask(20, lambda: (sum(("alt." in p.lower() or "free." in p.lower()) for p in groups) >= 5, f".dbx {len(groups)}개"))
    ask(21, lambda: (document("mirc.ini", "user=Mini Me", "none@of.ya", "nick=Mr", "anick=mrevilrulez"), "mirc.ini 본문"))
    ask(22, lambda: ((n := sum("mirc/logs/" in p.lower() for p in paths)) >= 12, f"대화 기록 {n}개"))
    captures = lambda: [(p, d) for p, d in run.rows("network-capture", "network-capture-file") if p.endswith("/interception")]  # noqa: E731
    ask(23, lambda: (captures() and captures()[0][1]["packet_count"] == 459, [(d["packet_count"], d["first_packet_at"]) for _p, d in captures()]))
    requests = lambda: [d for _p, d in run.rows("network-capture") if "user_agent" in d and "host" in d]  # noqa: E731
    ask(24, lambda: (any("Windows CE" in d["user_agent"] for d in requests()), sorted({d["user_agent"] for d in requests()})))
    ask(25, lambda: (any(d["host"] == "mobile.msn.com" for d in requests()) and "hotmail" in text(requests()).lower(), sorted({d["host"] for d in requests()})))
    ask(26, lambda: (document("ShowLetter", "mrevilrulez@yahoo.com"), "ShowLetter[1].htm 본문"))
    ask(27, lambda: (any(p.lower().endswith("showletter[1].htm") for p in paths), ""))
    ask(28, lambda: ((n := sum(bool(re.search(r"recycler/.*/dc\d+\.exe$", p.lower())) for p in paths)) == 4, n))

    def q29():
        rows = [d for _p, d in run.rows("windows-filesystem", "recycle-bin-entry")]
        return len(rows) == 4 and all(d["original_path"] and d["deleted_at"] and d["recycle_body_status"] == "present" for d in rows), [
            (d["recycle_id"], cut(d["deleted_at"]), d["recycle_body_status"]) for d in rows]
    ask(29, q29)
    ask(30, lambda: (len([p for p in paths if p.startswith("_deleted_mft/")]) == 3, run.lines("MFT에 기록이 남은 삭제 파일은")))
    # Rapid has no malware scan. It must say so; naming a virus file would need a person to judge.
    ask(31, lambda: (any("악성코드" in line and "검사하지 않았습니다" in line for line in run.lines("악성코드")), run.lines("악성코드"), STATED))
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rapid", required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--json")
    args = parser.parse_args()
    use_rapid(args.rapid)
    score(Run(args.run)).show(args.json)


if __name__ == "__main__":
    main()
