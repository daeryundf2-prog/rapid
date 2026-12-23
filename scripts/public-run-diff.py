#!/usr/bin/env python3
"""Compare the rows of a finished Rapid run with independent readers of the same files.

The *-reference-diff.py scripts call single parsers. This script reads what an examiner gets:
the rows written by `rapidtriage run`. Row limits, files the extraction skipped and collectors
that never saw their input therefore count as reference-only rows. --tree is the icat export
of public-image-eval.py; paths inside it equal the paths below the run's evidence root.
The report holds counts and up to 25 row keys per class. Keep it in private storage.
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
import warnings
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from xml.etree import ElementTree

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from rapidtriage.core.artifact_profiles import iter_payload_records
from scripts.reference_rows import canon_utc_ms

Table = dict[tuple, list[tuple]]
Classifier = Callable[[str, tuple], str]
CHROMIUM_TABLES = {
    "History": (("urls", "id", "url"), ("visits", "id", "visit_time"), ("downloads", "id", "target_path"),
                ("keyword_search_terms", "rowid", "term")),
    "Cookies": (("cookies", "creation_utc", "host_key"),),
}
SAMPLE_LIMIT = 25


def relative_key(path: str | Path, root: Path) -> str:
    return Path(path).relative_to(root).as_posix().casefold()


def files(tree: Path, pattern: str) -> Iterator[Path]:
    expression = re.compile(pattern, re.IGNORECASE)
    return (path for path in sorted(tree.rglob("*")) if expression.search(path.as_posix()) and path.is_file())


def filetime_ms(value: int) -> str:
    return canon_utc_ms(datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value // 10)) if value > 0 else ""


def rapid_rows(run: Path, provider: str, *types: str) -> Iterator[tuple[str, str, dict]]:
    """Yield (artifact type, path key, details) and fail when the row stream is incomplete."""
    head = run / "artifacts" / f"rapidtriage-artifacts-{provider}.json"
    payload = json.loads(head.read_text(encoding="utf-8"))
    root, count = Path(payload["root"]), 0
    for row in iter_payload_records(payload, payload_path=head):
        count += 1
        if row["artifact_type"] in types:
            yield row["artifact_type"], relative_key(row["path"], root), row["details"]
    if count != payload.get("record_count", count):
        raise ValueError(f"incomplete {provider} row stream")


def compare(reference: Table, rapid: Table, classify: Classifier | None = None) -> dict[str, object]:
    """Pair rows by key. A paired row matches when the multisets of values are equal."""
    counts: Counter[str] = Counter()
    classes: Counter[str] = Counter()
    samples: dict[str, list] = defaultdict(list)
    for key in reference.keys() | rapid.keys():
        left, right = Counter(reference.get(key, [])), Counter(rapid.get(key, []))
        counts["reference"] += left.total()
        counts["rapid"] += right.total()
        same = (left & right).total()
        paired = min(left.total(), right.total())
        counts["matched"] += same
        counts["field_mismatch"] += paired - same
        for kind, amount in (("field_mismatch", paired - same), ("only_reference", left.total() - paired),
                             ("only_rapid", right.total() - paired)):
            if not amount:
                continue
            counts[kind] += amount if kind != "field_mismatch" else 0
            label = f"{kind}:{classify(kind, key) if classify else 'unexplained'}"
            classes[label] += amount
            if len(samples[label]) < SAMPLE_LIMIT:
                samples[label].append([list(key), sorted(map(str, left - right))[:2], sorted(map(str, right - left))[:2]])
    names = ("reference", "rapid", "matched", "field_mismatch", "only_reference", "only_rapid")
    return {**{name: counts[name] for name in names}, "classes": dict(classes), "samples": dict(samples)}


def prefetch(run: Path, tree: Path) -> tuple[Table, Table]:
    from windowsprefetch import Prefetch

    reference: Table = defaultdict(list)
    for path in files(tree, r"/Prefetch/[^/]+\.pf$"):
        parsed = Prefetch(str(path))
        times = sorted(canon_utc_ms(value) for value in parsed.timestamps if not str(value).startswith("1601"))
        reference[(relative_key(path, tree),)].append((parsed.executableName.casefold(), int(parsed.runCount), *times))
    rapid: Table = defaultdict(list)
    for _, path, row in rapid_rows(run, "windows-prefetch", "prefetch-file"):
        times = sorted(canon_utc_ms(row[name]) for name in row if re.fullmatch(r"run_time_\d", name) and row[name])
        rapid[(path,)].append((row["header_executable_name"].casefold(), int(row["run_count"]), *times))
    return reference, rapid


def shortcuts(run: Path, tree: Path) -> tuple[Table, Table, Classifier]:
    from LnkParse3.lnk_file import LnkFile

    fields = ("creation_time", "modified_time", "accessed_time")
    reference: Table = defaultdict(list)
    for path in files(tree, r"\.lnk$"):
        with path.open("rb") as handle, warnings.catch_warnings():
            warnings.simplefilter("ignore")
            header = LnkFile(fhandle=handle).get_json()["header"]
        reference[(relative_key(path, tree),)].append(
            (*(canon_utc_ms(header[name]) for name in fields), int(header["file_size"])))
    rapid: Table = defaultdict(list)
    for _, path, row in rapid_rows(run, "recent-files", "recent-shortcut", "shell-shortcut"):
        rapid[(path,)].append((*(canon_utc_ms(row.get(f"target_{name}_at")) for name in ("created", "modified", "accessed")),
                               int(row.get("target_file_size") or 0)))
    return reference, rapid, lambda kind, key: "/".join(key[0].split("/")[:2 if key[0].startswith("windows/") else 1])


def jump_lists(run: Path, tree: Path) -> tuple[Table, Table]:
    import olefile

    reference: Table = defaultdict(list)
    for path in files(tree, r"\.automaticDestinations-ms$"):
        with olefile.OleFileIO(str(path)) as container:
            for entry in container.listdir():
                if re.fullmatch(r"[0-9a-fA-F]+", entry[0]):
                    reference[(relative_key(path, tree), entry[0].casefold())].append(())
    rapid: Table = defaultdict(list)
    for _, path, row in rapid_rows(run, "recent-files", "jumplist-entry"):
        if row["jumplist_kind"] == "automatic" and row["lnk_stream_present"]:
            rapid[(path, str(row["lnk_stream_name"]).casefold())].append(())
    return reference, rapid


def user_assist(run: Path, tree: Path) -> tuple[Table, Table, Classifier]:
    from regipy.plugins.ntuser.user_assist import UserAssistPlugin
    from regipy.registry import RegistryHive

    def name(value: object) -> str:
        return str(value or "").replace("/", "\\").casefold()

    reference: Table = defaultdict(list)
    for path in files(tree, r"/NTUSER\.DAT$"):
        plugin = UserAssistPlugin(registry_hive=RegistryHive(str(path)))
        plugin.run()
        # WHY: regipy 6.6 lists two artifact GUIDs twice, so equal rows of one hive are collapsed.
        rows = {(name(row["name"]), row["run_counter"], canon_utc_ms(row["timestamp"])) for row in plugin.entries}
        for entry, count, stamp in rows:
            reference[(relative_key(path, tree), entry)].append((count, "" if stamp.startswith("1601") else stamp))
    rapid: Table = defaultdict(list)
    for _, path, row in rapid_rows(run, "windows-execution", "userassist-schema-entry"):
        rapid[(path, name(row["display_path"] or row["decoded_name"]))].append(
            (row["run_counter"], canon_utc_ms(row["timestamp"])))
    return reference, rapid, lambda kind, key: "ueme-counter-not-a-program" if key[1].startswith("ueme_") else "unexplained"


def shim_cache(run: Path, tree: Path) -> tuple[Table, Table]:
    from regipy.plugins.system.shimcache import ShimCachePlugin
    from regipy.registry import RegistryHive

    def key(value: object) -> str:
        return str(value or "").replace("/", "\\").casefold()

    reference: Table = defaultdict(list)
    for path in files(tree, r"/config/SYSTEM$"):
        plugin = ShimCachePlugin(registry_hive=RegistryHive(str(path)))
        plugin.run()
        for row in plugin.entries:
            reference[(relative_key(path, tree), key(row["path"]))].append((canon_utc_ms(row["last_mod_date"]),))
    rapid: Table = defaultdict(list)
    for _, path, row in rapid_rows(run, "windows-execution", "shimcache-schema-entry"):
        rapid[(path, key(row["executable_path"]))].append((canon_utc_ms(row["timestamp"]),))
    return reference, rapid


def shell_bags(run: Path, tree: Path) -> tuple[Table, Table]:
    from regipy.plugins.ntuser.shellbags_ntuser import ShellBagNtuserPlugin
    from regipy.plugins.usrclass.shellbags_usrclass import ShellBagUsrclassPlugin
    from regipy.registry import RegistryHive

    def key(value: str) -> str:
        return value.strip("\\").casefold()

    reference: Table = defaultdict(list)
    for pattern, plugin_type in ((r"/NTUSER\.DAT$", ShellBagNtuserPlugin), (r"/UsrClass\.dat$", ShellBagUsrclassPlugin)):
        for path in files(tree, pattern):
            plugin = plugin_type(RegistryHive(str(path)), as_json=False)
            plugin.run()
            for row in plugin.entries:
                node = key(f"{row['reg_path']}\\{row['slot']}")
                reference[(relative_key(path, tree), node)].append((canon_utc_ms(row["modification_time"])[:19],))
    rapid: Table = defaultdict(list)
    for _, path, row in rapid_rows(run, "windows-shellbags", "shellbag-entry"):
        if row["slot_name"] == "":
            continue
        stamp = canon_utc_ms(row["item_modified_at"])[:19]
        rapid[(path, key(row["node_key_path"]))].append((stamp,))
    return reference, rapid


def chromium(run: Path, tree: Path) -> tuple[Table, Table]:
    reference: Table = defaultdict(list)
    for name, tables in CHROMIUM_TABLES.items():
        for path in files(tree, rf"/User Data/[^/]+/(?:Network/)?{name}$"):
            database = sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)
            try:
                for table, identity, _ in tables:
                    for (row_id,) in database.execute(f"SELECT {identity} FROM {table}"):
                        reference[(relative_key(path, tree), table, str(row_id))].append(())
            finally:
                database.close()
    known = {table for tables in CHROMIUM_TABLES.values() for table, _, _ in tables}
    rapid: Table = defaultdict(list)
    types = ("browser-history", "browser-visit", "browser-download", "browser-search", "browser-cookie")
    for _, path, row in rapid_rows(run, "browser", *types):
        if row["source_table"] in known:
            rapid[(path, row["source_table"], str(row["source_row_id"]))].append(())
    return reference, rapid


def web_cache(run: Path, tree: Path) -> tuple[Table, Table, Classifier]:
    """Compare WebCache rows. A Rapid row names the time column it used, so read the same one."""
    from dissect.esedb import EseDB

    kinds: dict[tuple, str] = {}
    rapid: Table = defaultdict(list)
    types = ("browser-history", "browser-cookie", "browser-cache-entry", "browser-download", "browser-web-storage-entry")
    for _, path, row in rapid_rows(run, "browser", *types):
        if path.endswith("/webcachev01.dat"):
            key = (path, row["source_table"], str(row["source_row_id"]))
            kinds[key] = row["timestamp_kind"]
            rapid[key].append((canon_utc_ms(row["timestamp"]),))
    reference: Table = defaultdict(list)
    containers: dict[tuple[str, str], str] = {}
    for path in files(tree, r"/WebCacheV01\.dat$"):
        with path.open("rb") as handle:
            database = EseDB(handle)
            for row in database.table("Containers").records():
                name = re.sub(r"\d+$", "", str(row.get("Name")).rstrip("\0"))
                containers[(relative_key(path, tree), f"Container_{row.get('ContainerId')}")] = name
            for table in database.tables():
                if not re.fullmatch(r"Container_\d+", table.name) or "Url" not in table.column_names:
                    continue
                for row in table.records():
                    key = (relative_key(path, tree), table.name, str(row.get("EntryId")))
                    column = "CreationTime" if "creat" in kinds.get(key, "") else "AccessedTime"
                    reference[key].append((filetime_ms(row.get(column) or 0),))
    return reference, rapid, lambda kind, key: f"container-{containers.get(key[:2], '?')}"


def event_logs(run: Path, tree: Path) -> tuple[Table, Table, Classifier]:
    from Evtx.Evtx import Evtx

    def number(value: object) -> int:
        return int(value) if str(value).isdigit() else -1

    states: dict[tuple, set[str]] = defaultdict(set)
    space = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    reference: Table = defaultdict(list)
    for path in files(tree, r"/winevt/Logs/[^/]+\.evtx$"):
        with Evtx(str(path)) as log:
            for record in log.records():
                system = ElementTree.fromstring(record.xml()).find(f"{space}System")
                reference[(relative_key(path, tree), int(system.findtext(f"{space}EventRecordID")))].append(
                    (int(system.findtext(f"{space}EventID")), system.findtext(f"{space}Channel")))
    rapid: Table = defaultdict(list)
    for _, path, row in rapid_rows(run, "eventlog", "eventlog-event"):
        key = (path, number(row["record_id"]))
        states[key].add(str(row.get("evtx_recovery_status") or "active"))
        rapid[key].append((number(row["event_id"]), row["channel"]))
    return reference, rapid, lambda kind, key: "+".join(sorted(states[key])) or "missing"


def mft_records(run: Path, mft: Path) -> tuple[Table, Table, Classifier]:
    """Count FILE records by their own header number. Names are compared by mft-reference-diff.py."""
    reference: Table = defaultdict(list)
    with mft.open("rb") as handle:
        number = 0
        while record := handle.read(1024):
            if record[:4] == b"FILE":
                reference[(number,)].append((bool(record[22] & 1),))
            number += 1
    rapid: Table = defaultdict(list)
    for _, _, row in rapid_rows(run, "windows-filesystem", "mft-record"):
        rapid[(int(row["record_number"]),)].append((bool(row["in_use"]),))
    last = max(rapid, default=(-1,))
    return reference, rapid, lambda kind, key: "after-the-last-row-of-the-run" if key > last else "unexplained"


def usn_records(run: Path, journal: Path) -> tuple[Table, Table, Classifier]:
    from dissect.ntfs.usnjrnl import UsnJrnl

    reference: Table = defaultdict(list)
    with journal.open("rb") as handle:
        for record in UsnJrnl(handle).records():
            reference[(int(record.record.Usn),)].append((str(record.filename),))
    rapid: Table = defaultdict(list)
    for _, _, row in rapid_rows(run, "windows-filesystem", "usn-record"):
        rapid[(int(row["usn"]),)].append((row["file_name"],))
    first, last = min(rapid, default=(0,)), max(rapid, default=(-1,))

    def classify(kind: str, key: tuple) -> str:
        if not rapid:
            return "no-usn-row-in-the-run"
        return "outside-the-read-range" if key < first or key > last else "unexplained"

    return reference, rapid, classify


def file_bytes(run: Path, recovered: Path) -> tuple[Table, Table, Classifier]:
    """Compare every file recovered by tsk_recover with the run's extraction, byte by byte."""
    root = run / "_e01/fs"
    reference: Table = defaultdict(list)
    rapid: Table = defaultdict(list)
    zero_tails: set[tuple] = set()
    for path in recovered.rglob("*"):
        if not path.is_file():
            continue
        key = (path.relative_to(recovered).as_posix(),)
        reference[key].append((path.stat().st_size, "reference bytes"))
        own = root / key[0]
        if not own.is_file():
            continue
        same, zero_tail = same_bytes(path, own)
        rapid[key].append((own.stat().st_size, "reference bytes" if same else "other bytes"))
        if zero_tail:
            zero_tails.add(key)
    return reference, rapid, lambda kind, key: "reference-is-zero-where-rapid-is-not" if key in zero_tails else "unexplained"


def same_bytes(reference: Path, rapid: Path) -> tuple[bool, bool]:
    """Return (equal, the reference holds a zero at every differing byte)."""
    if reference.stat().st_size != rapid.stat().st_size:
        return False, False
    equal = only_zero = True
    with reference.open("rb") as left, rapid.open("rb") as right:
        while expected := left.read(1 << 20):
            observed = right.read(1 << 20)
            if expected == observed:
                continue
            equal = False
            for at in range(0, len(expected), 4096):
                page, other = expected[at:at + 4096], observed[at:at + 4096]
                if page != other and any(x and x != y for x, y in zip(page, other, strict=True)):
                    only_zero = False
    return equal, not equal and only_zero


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True, type=Path)
    parser.add_argument("--tree", required=True, type=Path)
    parser.add_argument("--mft", type=Path, help="independently exported $MFT")
    parser.add_argument("--journal", type=Path, help="independently exported $UsnJrnl:$J without leading zeros")
    parser.add_argument("--recovered", type=Path, help="folder written by tsk_recover -a for the same volume")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)

    readers = {
        "Prefetch file": lambda: prefetch(args.run, args.tree),
        "LNK file": lambda: shortcuts(args.run, args.tree),
        "jump list stream": lambda: jump_lists(args.run, args.tree),
        "UserAssist entry": lambda: user_assist(args.run, args.tree),
        "ShimCache entry": lambda: shim_cache(args.run, args.tree),
        "ShellBag node": lambda: shell_bags(args.run, args.tree),
        "Chromium row": lambda: chromium(args.run, args.tree),
        "WebCache row": lambda: web_cache(args.run, args.tree),
        "EVTX record": lambda: event_logs(args.run, args.tree),
    }
    if args.mft:
        readers["$MFT record"] = lambda: mft_records(args.run, args.mft)
    if args.journal:
        readers["$UsnJrnl record"] = lambda: usn_records(args.run, args.journal)
    if args.recovered:
        readers["allocated file bytes"] = lambda: file_bytes(args.run, args.recovered)
    families, errors = {}, {}
    for name, reader in readers.items():
        try:
            families[name] = compare(*reader())
        except Exception as error:
            errors[name] = f"{type(error).__name__}: {error}"[:300]
        print(name, {k: v for k, v in families.get(name, {"error": errors.get(name)}).items() if k != "samples"}, flush=True)
    report = {
        "schema_version": "public-run-diff-v1",
        "engineering_check_only": True,
        "families": families,
        "errors": errors,
    }
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(main())
