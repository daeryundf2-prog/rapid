"""Run registered artifact collectors with a file replaced after the run snapshots its inputs."""

import builtins
import errno
import hashlib
import io
import json
import os
import plistlib
import re
import sqlite3
import tempfile
import unittest
import zipfile
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from rapidtriage.artifacts import _builtin_providers, _shared
from rapidtriage.artifacts import email as email_artifacts
from rapidtriage.artifacts import memory as memory_artifacts
from rapidtriage.artifacts.cloud_sync import CLIENT_LABELS, classify_client_path
from rapidtriage.artifacts.email_clients import LIVECOMM_PARTS
from rapidtriage.artifacts.knowledgec import SYSTEM_DB
from rapidtriage.artifacts.windows import phone_link
from rapidtriage.artifacts.windows.messenger import APPS
from rapidtriage.artifacts.windows.os_account import WindowsOsAccountProvider
from rapidtriage.core import artifacts, collection_index, files, sqlite_snapshot
from rapidtriage.core.native_engines import ENGINES
from tests.collection_patch import patch_lookup
from tests.test_network_capture import pcap, tcp
from tests.test_parser_quality_prefetch_lnk import build_scca
from tests.test_parser_quality_registry import REG_SZ, HiveWriter, Key, sz
from tests.windows_artifact_fixtures import build_minimal_lnk

MARKERS = ("fixturealpha", "fixturebravo")


def text_bytes(template):
    return lambda marker: template.replace("MARKER", marker).encode()


def zip_bytes(name, contents):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr(zipfile.ZipInfo(name), contents)
    return buf.getvalue()


def exported_conversation(marker):
    message = {"author": {"role": "user"}, "content": {"parts": [marker]}}
    return json.dumps([{"title": marker, "mapping": {"node": {"message": message}}}]).encode()


def prefetch(marker):
    return build_scca(executable=marker + ".exe", paths=["C:\\samples\\" + marker], run_times=[])


def shortcut(marker):
    return build_minimal_lnk("C:\\samples\\" + marker, datetime(2020, 1, 1, tzinfo=timezone.utc))


def databases(schemas, insert, value=lambda marker: marker):
    def encode(marker):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input.db"
            connection = sqlite3.connect(path)
            try:
                for schema in schemas:
                    connection.execute(schema)
                connection.execute(insert, (value(marker),))
                connection.commit()
            finally:
                connection.close()
            return path.read_bytes()

    return encode


def database(schema, insert, value=lambda marker: marker):
    return databases((schema,), insert, value)


def user_hive(marker):
    root = Key("ROOT")
    root.path(r"Software\Microsoft\Windows\CurrentVersion\Run").value("sample", REG_SZ, sz(f"C:\\samples\\{marker}.exe"))
    return HiveWriter().build(root)


def media_image(marker):
    # Read dimensions are independent of the raw PNG digest.
    from PIL import Image

    buf = io.BytesIO()
    with Image.new("RGB", (2 + MARKERS.index(marker), 2)) as picture:
        picture.save(buf, format="PNG")
    return buf.getvalue()


def analyze_synthetic(path, **_options):
    return {"status": "analyzed", "kind": "text", "result": {"verdict": path.read_text(encoding="utf-8")}}


def cloud_info_path():
    home = Path("Users/sample/AppData/Local")
    for label in CLIENT_LABELS.values():
        path = home / label / "info.json"
        classified = classify_client_path(path)
        if classified and classified[-1] == "info-json":
            return path
    raise AssertionError("cloud-sync client info.json location is missing")


USER = Path("Users/sample")
ATTACHMENT_APP = next(app for app in APPS if app.home_file_stores)
MAIL = text_bytes("Subject: MARKER\n\nMARKER\n")
REG = text_bytes(r'[HKEY_CURRENT_USER\Shell\BagMRU\MARKER]' + '\n"field"="MARKER"\n')
CASES = {
    "android-apk": ("sample.apk", lambda m: zip_bytes("AndroidManifest.xml", f'<manifest package="{m}"/>')),
    "browser": ("conversations.json", exported_conversation),
    "cloud-sync": (cloud_info_path(), text_bytes('{"personal":{"path":"MARKER","host":42}}')),
    "cloud-export": ("conversations.json", exported_conversation),
    "email": ("sample.eml", MAIL),
    "email-clients": (Path("Users/sample", *LIVECOMM_PARTS, "account", "Mail", "sample.eml"), MAIL),
    "eventlog": ("Windows/System32/winevt/Logs/Security.xml", text_bytes(
        '<Events><Event><System><Provider Name="MARKER"/><EventID>1</EventID></System></Event></Events>')),
    "generic-documents": ("sample.zip", lambda m: zip_bytes(m + ".txt", m)),
    "linux-system": ("etc/passwd", text_bytes("MARKER:x:1000:1000::/home/MARKER:/bin/sh\n")),
    "macos-knowledgec": (SYSTEM_DB, database(
        "CREATE TABLE ZOBJECT (ZSTREAMNAME, ZSTARTDATE, ZENDDATE, ZVALUESTRING)",
        "INSERT INTO ZOBJECT VALUES ('/app/activity', 600000000, 600000001, ?)")),
    "omp-pi": ("Users/sample/.omp/agent/history.db", database(
        "CREATE TABLE history (prompt, created_at, cwd, session_id, use_count)",
        "INSERT INTO history VALUES (?, 1600000000, '/work', 'session', 1)")),
    "editor-chat": ("home/sample/.config/Code/User/globalStorage/state.vscdb", database(
        "CREATE TABLE ItemTable (key, value)", "INSERT INTO ItemTable VALUES ('aiService.prompts', ?)",
        lambda marker: json.dumps([marker]))),
    "cataly-hub": ("home/sample/.local/state/cataly/cataly.db", database(
        "CREATE TABLE lane_history (key, seq, at_ms, state, note)",
        "INSERT INTO lane_history VALUES ('lane', 1, 1600000000000, 'done', ?)")),
    "macos-system": ("Library/LaunchAgents/sample.plist", lambda m: plistlib.dumps({"Label": m})),
    "media-image": ("sample.png", media_image),
    "memory-volatility": ("pslist.json", text_bytes('[{"PID":1,"ImageFileName":"MARKER"}]')),
    "mobile-export": ("Messages.csv", text_bytes("Service,Timestamp,Body\nSMS,2025-01-02T03:04:05Z,MARKER\n")),
    "orca-bots": ("Users/sample/.orca/bots/sample/MEMORY.md", text_bytes("MARKER")),
    "recent-files": ("Users/sample/Desktop/sample.lnk", shortcut),
    "synthetic-media": ("sample.txt", text_bytes("MARKER")),
    "windows-execution": ("PcaAppLaunchDic.txt", text_bytes("C:\\MARKER.exe|2025-01-02 03:04:05\n")),
    "windows-filesystem": ("MFT.csv", text_bytes("EntryNumber,FullPath\n1,MARKER\n")),
    "windows-messenger": (USER.joinpath(*ATTACHMENT_APP.home_file_stores[0], "sample.dat"),
                          lambda m: b"%PDF" if m == MARKERS[0] else b"GIF8"),
    "windows-os-account": ("account.reg", lambda m: (
        r'[HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Control\ComputerName\ComputerName]' + f'\n"ComputerName"="{m}"\n').encode("utf-16")),
    "windows-phone-link": (USER.joinpath("AppData/Local/Packages", phone_link.PACKAGE_DIRS[0],
                                        "LocalCache/Indexed/device/System/Database/phone.db"),
                           database("CREATE TABLE message (message_id, body, type)",
                                    "INSERT INTO message VALUES (1, ?, 1)")),
    "windows-prefetch": ("Windows/Prefetch/SAMPLE-00000001.pf", prefetch),
    "windows-registry": ("sample.reg", REG),
    "windows-remote-access": ("Users/sample/Documents/sample.rdp", text_bytes("full address:s:MARKER.example\n")),
    "windows-search-index": ("windows-search-index.csv", text_bytes("DocID,System.Title\n1,MARKER\n")),
    "windows-shellbags": ("sample.reg", REG),
    "windows-system": ("Windows/System32/drivers/etc/hosts", text_bytes("192.0.2.1 MARKER.example\n")),
}
CHROME = USER / "AppData/Local/Google/Chrome/User Data/Default"
SQLITE_CASES = {
    "browser:chromium-history": (CHROME / "History", database(
        "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER)",
        "INSERT INTO urls VALUES (1, ?, 'page', 1, 13350000000000000)", lambda m: f"https://chatgpt.com/c/{m}")),
    "browser:firefox-history": (USER / "AppData/Roaming/Mozilla/Firefox/Profiles/sample/places.sqlite", databases(
        ("CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER)",
         "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER)"),
        "INSERT INTO moz_places VALUES (1, ?, 'page', 1)", lambda m: f"https://example.test/{m}")),
    "browser:sync-database": (USER / "AppData/Local/Google/DriveFS/sync_config.db", database(
        "CREATE TABLE files (local_path TEXT, status TEXT)", "INSERT INTO files VALUES (?, 'synced')")),
    "cloud-sync:dropbox": (USER / "AppData/Local/Dropbox/instance1/sync_history.db", database(
        "CREATE TABLE sync_history (file_event_type TEXT, direction TEXT, local_path TEXT, timestamp INTEGER)",
        "INSERT INTO sync_history VALUES ('add', 'upload', ?, 1700000000)")),
    "generic-documents:sticky-notes": (USER / "Packages/Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe/plum.sqlite", database(
        "CREATE TABLE Note (Text TEXT)", "INSERT INTO Note VALUES (?)", lambda m: f"note for {m}@example.test")),
    "generic-documents:desktop-ai": (USER / "AppData/Roaming/Claude/conversations.db", database(
        "CREATE TABLE messages (role TEXT, content TEXT)", "INSERT INTO messages VALUES ('user', ?)")),
    "generic-documents:local-llm": (USER / ".ollama/history.db", database(
        "CREATE TABLE prompts (prompt TEXT)", "INSERT INTO prompts VALUES (?)")),
    "windows-system:bits-queue": ("ProgramData/Microsoft/Network/Downloader/qmgr.db", database(
        "CREATE TABLE jobs (url TEXT, state INTEGER)", "INSERT INTO jobs VALUES (?, 1)",
        lambda m: f"https://example.test/{m}")),
    "macos-system:quarantine": ("Users/sample/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2", database(
        "CREATE TABLE LSQuarantineEvent (LSQuarantineTimeStamp REAL, LSQuarantineAgentName TEXT, "
        "LSQuarantineDataURLString TEXT, LSQuarantineOriginURLString TEXT, LSQuarantineSenderName TEXT)",
        "INSERT INTO LSQuarantineEvent VALUES (700000000, 'Mail', ?, '', '')")),
    "macos-system:tcc": ("Users/sample/Library/Application Support/com.apple.TCC/TCC.db", database(
        "CREATE TABLE access (service TEXT, client TEXT, auth_value INTEGER)",
        "INSERT INTO access VALUES ('kTCCServiceCamera', ?, 2)")),
    "macos-system:safari": ("Users/sample/Library/Safari/History.db", databases(
        ("CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL)",
         "CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT)"),
        "INSERT INTO history_items VALUES (1, ?)", lambda m: f"https://example.test/{m}")),
    "mobile-native:telephony": ("data/data/com.android.providers.telephony/databases/mmssms.db", database(
        "CREATE TABLE sms (_id INTEGER PRIMARY KEY, thread_id INTEGER, address TEXT, date INTEGER, type INTEGER, body TEXT)",
        "INSERT INTO sms VALUES (1, 1, '01000000000', 1700000000000, 1, ?)")),
    "mobile-export:ios-manifest": ("backup/Manifest.db", database(
        "CREATE TABLE Files (fileID TEXT, domain TEXT, relativePath TEXT, flags INTEGER)",
        "INSERT INTO Files VALUES ('0', 'HomeDomain', ?, 1)")),
}
CASES.update(SQLITE_CASES)
CASES["network-capture"] = ("captures/sniffed", lambda marker: pcap([tcp(b"GET / HTTP/1.1\r\nHost: %s\r\n\r\n" % marker.encode(), 1)]))
CASES["windows-registry:native-hive"] = (USER / "NTUSER.DAT", user_hive)
# WHY: the "unreadable" phase denies the CASES file and needs a second evidence file of the same
# provider, which must still be collected with its own digest.
UNREADABLE_COMPANIONS = {
    "browser": "other/conversations.json",
    "cloud-export": "other/conversations.json",
    "email": "other.eml",
    "linux-system": ("home/sample/.bash_history", text_bytes("echo MARKER\n")),
    "macos-system": "Library/LaunchAgents/other.plist",
    "memory-volatility": "psscan.json",
    "windows-os-account": "other.reg",
    "windows-prefetch": "Windows/Prefetch/OTHER-00000002.pf",
    "windows-registry": "other.reg",
    "windows-remote-access": "Users/sample/Documents/other.rdp",
    "windows-search-index": "other-windows-search-index.csv",
    "windows-shellbags": "other.reg",
    "windows-system": "Windows/System32/drivers/etc/hosts.ics",
}


def source_digest(details):
    for key in ("source_hashes", "hashes"):
        if key in details:
            return details[key].get("sha256")
    snapshot = details.get("source_snapshot", {}).get("files", [])
    if snapshot:
        return snapshot[0]["sha256"]
    direct = details.get("source_sha256") or details.get("sha256") or details.get("text_sha256") or details.get("snapshot_id")
    members = details.get("source_snapshot_files")
    return direct or (members[0]["sha256"] if members else None)


def row_markers(kind, details):
    if kind == "media-image":
        return [m for i, m in enumerate(MARKERS) if details.get("width") == i + 2]
    if kind == "windows-messenger":
        return [m for m, sig in zip(MARKERS, ("pdf", "gif")) if details.get("signature_type") == sig]
    body = json.dumps(details).lower()
    return [marker for marker in MARKERS if marker in body]


class SnapshotRun:
    """One ``CASES`` fixture; its provider kind is the part of the case name before ":"."""

    def __init__(self, root, kind):
        self.kind = kind.partition(":")[0]
        relative, encode = CASES[kind]
        self.sqlite = kind in SQLITE_CASES or kind in {"omp-pi", "editor-chat", "cataly-hub"}
        self.root = root / "evidence"
        self.path = self.root / relative
        self.path.parent.mkdir(parents=True)
        if kind == "mobile-export":
            (self.root / "sample.ufd").touch()
        if kind == "mobile-export:ios-manifest":
            self.path.with_name("Info.plist").write_bytes(plistlib.dumps({"Device Name": "sample"}))
        if kind == "windows-messenger":
            (self.root / USER).joinpath(*ATTACHMENT_APP.roots[0]).mkdir(parents=True)
        self.payloads = {marker: encode(marker) for marker in MARKERS}
        self.sha256 = {marker: hashlib.sha256(data).hexdigest() for marker, data in self.payloads.items()}
        if kind in {"omp-pi", "editor-chat", "cataly-hub"}:
            # These providers cite the identity of the SQLite file set (only one member here).
            for m, data in self.payloads.items():
                identity = json.dumps({"files": [(self.path.name, self.sha256[m], len(data))]}, separators=(",", ":"))
                self.sha256[m] = hashlib.sha256(identity.encode()).hexdigest()
        self.swapped = False
        self.rejected_fingerprint = False
        self.phone_snapshot = {}

    @contextmanager
    def observe_phone_snapshot(self, path):
        # Observe the copied DB used by this connection, including for path-only rows.
        with sqlite_snapshot.open_sqlite_snapshot(path, provenance=self.phone_snapshot) as db:
            yield db

    def collect(self, phase, marker):
        initial = self.root.parent / "initial"
        initial.write_bytes(self.payloads[marker])
        initial.replace(self.path)
        replacement = self.root.parent / "replacement"
        replacement.write_bytes(self.payloads[MARKERS[1]])
        self.phone_snapshot.clear()
        with ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, {spec.env_var: "python" for spec in ENGINES}))
            if self.kind == "windows-phone-link":
                stack.enter_context(patch.object(phone_link, "open_sqlite_snapshot", self.observe_phone_snapshot))
            if phase == "indexed":
                stack.enter_context(patch.dict(os.environ, {"RAPIDTRIAGE_COLLECTION_INDEX": "1"}))
                files.enable_evidence_path_cache(self.root)
                stack.callback(files.disable_evidence_path_cache, self.root)
                replacement.replace(self.path)  # after the run's input stat and prefetch
                self.swapped = True
            elif phase == "first_open":
                # Give the very first reader A's inode with the original logical stream
                # name, and make subsequent opens see B. Move A before opening it so the
                # same fixture works on Windows without renaming an open file.
                original_open = io.open

                def swap_on_open(name, mode="r", *args, **kwargs):
                    if (not self.swapped and isinstance(name, (str, os.PathLike))
                            and Path(name) == self.path and mode.startswith("r")):
                        original = self.root.parent / "original"
                        self.path.rename(original)
                        replacement.replace(self.path)
                        self.swapped = True
                        assert not kwargs.get("opener"), "custom opener needs a fixture adapter"
                        kwargs["opener"] = lambda _name, flags: os.open(original, flags)
                    return original_open(name, mode, *args, **kwargs)

                stack.enter_context(patch.object(io, "open", swap_on_open))
                stack.enter_context(patch.object(builtins, "open", swap_on_open))
            elif phase == "between_reads":
                # WHY: a live file can hold other bytes only while its private copy is made; a separate read sees A.
                scratch, connect = sqlite_snapshot._scratch, sqlite3.connect

                def swap_in(path):
                    if path == self.path:
                        self.path.write_bytes(self.payloads[MARKERS[1]])
                        self.swapped = True
                    return scratch(path)

                def swap_out(*args, **kwargs):
                    self.path.write_bytes(self.payloads[MARKERS[0]])
                    return connect(*args, **kwargs)

                stack.enter_context(patch.object(sqlite_snapshot, "_scratch", swap_in))
                stack.enter_context(patch.object(sqlite3, "connect", swap_out))
            elif phase == "unreadable":
                companion = UNREADABLE_COMPANIONS[self.kind]
                relative, encode = companion if isinstance(companion, tuple) else (companion, CASES[self.kind][1])
                self.companion = self.root / relative
                self.companion.parent.mkdir(parents=True, exist_ok=True)
                companion_bytes = encode(MARKERS[1])
                self.companion.write_bytes(companion_bytes)
                self.companion_sha256 = hashlib.sha256(companion_bytes).hexdigest()
                open_content = collection_index.open_content

                def deny(path):
                    if Path(path) == self.path:
                        self.swapped = True
                        raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), str(path))
                    return open_content(path)

                stack.enter_context(patch_lookup("open_content", deny))

            if self.sqlite:
                fingerprint = sqlite_snapshot._fingerprint

                def observe_fingerprint(source):
                    try:
                        return fingerprint(source)
                    except sqlite_snapshot.SqliteSnapshotError as exc:
                        if source == self.path and "changed while fingerprinting" in str(exc):
                            self.rejected_fingerprint = True
                        raise

                stack.enter_context(patch.object(sqlite_snapshot, "_fingerprint", observe_fingerprint))
            if self.kind == "synthetic-media":
                backend = SimpleNamespace(analyze_file=analyze_synthetic)
                stack.enter_context(patch.dict("sys.modules", {"deepfake_lens": backend}))
            payload = artifacts.run_artifact_collection(
                self.root, kind=self.kind, use_cache=False,
                collector_options={"bot_memory_text": True} if self.kind == "orca-bots" else None,
            )
            if phase == "indexed":
                assert collection_index.collection_error_for(self.path) == "changed during collection"
            return payload

    def phone_message_digest(self, case, details):
        reference = sqlite_snapshot.sqlite_snapshot_reference(self.phone_snapshot)
        db_hash = reference["files"][0]["sha256"]
        for key in ("source_hashes", "hashes"):
            if key in details and "sha256" in details[key]:
                case.assertEqual(details[key]["sha256"], db_hash, key)
        for key in ("source_sha256", "sha256", "text_sha256"):
            if key in details:
                case.assertEqual(details[key], db_hash, key)
        for key in ("snapshot_id", "source_snapshot_id"):
            if key in details:
                case.assertEqual(details[key], reference["snapshot_id"], key)
        if "source_snapshot_files" in details:
            case.assertEqual(details["source_snapshot_files"], reference["files"], "source_snapshot_files")
        snapshot = details.get("source_snapshot", {})
        for key in ("snapshot_id", "files"):
            if key in snapshot:
                case.assertEqual(snapshot[key], reference[key], f"source_snapshot.{key}")
        return db_hash

    def observations(self, case, payload, types=None):
        rows = payload["artifacts"]
        # EVTX export event rows reference the file receipt by path.
        receipt = next((source_digest(r["details"]) for r in rows
                        if r["artifact_type"] == "eventlog-file" and Path(r["path"]) == self.path), None)
        observed = []
        for row in rows:
            details = row["details"]
            kind = row["artifact_type"]
            source = self.root / row["path"]
            if kind == "collection-error" or (kind == "agent-parse-note" and details.get("reason") == "source-unreadable"):
                case.assertEqual(source, self.path)
                case.assertEqual(self.root / details.get("source_path", row["path"]), self.path)
            if kind == "collection-error":
                case.assertEqual(details["reason"], "changed during collection")
                case.assertFalse(source_digest(details))
                case.assertFalse(row_markers(self.kind, details))
                continue
            if types is not None and kind not in types:
                continue
            markers = row_markers(self.kind, details)
            if kind == "phone-link-message":
                digest = self.phone_message_digest(case, details)
            else:
                digest = receipt if kind == "eventlog-event" else source_digest(details)
            if types is None and (not markers or not digest):
                continue  # stable controls identify which row types carry both facts
            case.assertEqual(source, self.path, kind)
            case.assertEqual(self.root / details.get("source_path", row["path"]), self.path)
            case.assertEqual(len(markers), 1, kind)
            case.assertIn(digest, self.sha256.values(), kind)
            observed.append((kind, markers[0], digest))
        return observed


# A new provider must supply a fixture or explain where it records its inputs.
# These builtins emit logical records, subrecord digests or external references
# without publishing a digest of the full input file beside its decoded content.
NO_FILE_DIGEST = {
    "linux-journald", "macos-unified-log", "p2p", "media-player",
    "claude-code", "codex-cli", "gemini-cli", "agent-mcp",
    "dori-state", "herdr-sessions", "shadow-copy-records", "deleted-db-rows",
}


class PhoneLinkCitationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.run_fixture = SnapshotRun(Path(tmp.name).resolve(), "windows-phone-link")
        self.payload = self.run_fixture.collect("stable", MARKERS[0])
        self.message = next(row for row in self.payload["artifacts"] if row["artifact_type"] == "phone-link-message")
        self.reference = sqlite_snapshot.sqlite_snapshot_reference(self.run_fixture.phone_snapshot)
        self.file_hash = self.run_fixture.sha256[MARKERS[0]]
        self.assertNotEqual(self.reference["snapshot_id"], self.file_hash)

    def observe(self, **citations):
        with patch.dict(self.message["details"], citations):
            return self.run_fixture.observations(self, self.payload)

    def test_standalone_snapshot_id(self):
        observed = self.observe(snapshot_id=self.reference["snapshot_id"])
        self.assertIn(("phone-link-message", MARKERS[0], self.file_hash), observed)
        with self.assertRaises(AssertionError):
            self.observe(snapshot_id=self.file_hash)

    def test_nested_snapshot_id(self):
        self.observe(source_snapshot=self.reference)
        with self.assertRaises(AssertionError):
            self.observe(source_snapshot=dict(self.reference, snapshot_id=self.file_hash))

    def test_file_hash_cannot_mask_another_citation(self):
        bad_member = dict(self.reference["files"][0], sha256="0" * 64)
        for wrong in (
            {"source_snapshot": dict(self.reference, files=[bad_member])},
            {"hashes": {"sha256": "0" * 64}},
            {"sha256": "0" * 64},
            {"text_sha256": "0" * 64},
            {"snapshot_id": self.file_hash},
            {"source_snapshot_id": self.file_hash},
            {"source_snapshot_files": [bad_member]},
        ):
            with self.subTest(field=next(iter(wrong))), self.assertRaises(AssertionError):
                self.observe(source_hashes={"sha256": self.file_hash}, **wrong)


class IndexedRefusalTests(unittest.TestCase):
    def test_exception_must_name_the_complete_replaced_path(self):
        collect = WindowsOsAccountProvider.collect
        for format_path, accepted in (
            (str, True),
            (repr, True),
            (lambda path: f'"{path}"', True),
            (lambda path: path + ".bak", False),
            (lambda path: "other" + path, False),
        ):
            def report_change(provider, root, format_path=format_path):
                if collection_index.index_for(root) is not None:
                    cited = format_path(str(root / "account.reg"))
                    raise OSError(f"file changed during collection: {cited}")
                yield from collect(provider, root)

            provider_test = provider_case("windows-os-account", "indexed")("test_reports_the_replaced_file")
            with self.subTest(citation=format_path("account.reg")), patch.object(
                WindowsOsAccountProvider, "collect", report_change
            ):
                if accepted:
                    provider_test.setUp()
                    provider_test.test_reports_the_replaced_file()
                else:
                    with self.assertRaises(AssertionError):
                        provider_test.setUp()

    def test_parse_note_must_cite_the_replaced_file_in_its_details(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = SnapshotRun(Path(tmp).resolve(), "omp-pi")
            payload = run.collect("indexed", MARKERS[0])
            note = next(row for row in payload["artifacts"] if row["artifact_type"] == "agent-parse-note")
            self.assertEqual(note["details"]["reason"], "source-unreadable")
            self.assertEqual(run.root / payload["parser_errors"][0]["path"], run.path)
            run.observations(self, payload, {"agent-message"})
            with patch.dict(note["details"], source_path="another.db"):
                with self.assertRaisesRegex(AssertionError, "another[.]db"):
                    run.observations(self, payload, {"agent-message"})


class SnapshotInventoryTests(unittest.TestCase):
    def test_registry_coverage(self):
        # Job scope excludes this vendor family. Discover its keys from the registry.
        registered = {p.collector_kind for p in _builtin_providers()}
        accounted = {kind.partition(":")[0] for kind in CASES} | NO_FILE_DIGEST
        self.assertFalse(accounted - registered)
        # The excluded application ships exactly three providers under one family.
        untested = [kind.rsplit("-", 1) for kind in registered - accounted]
        self.assertEqual(len({family for family, _ in untested}), 1, untested)
        self.assertCountEqual([platform for _, platform in untested], ["windows", "macos", "memory"])
        self.assertFalse(CASES.keys() & NO_FILE_DIGEST)


def provider_case(kind, phase):
    class ProviderSnapshot(unittest.TestCase):
        def setUp(self):
            # All of the fixture, controls, actual collector, error handling, row schema
            # checks and hook reachability execute outside any expectedFailure decorator.
            with tempfile.TemporaryDirectory() as tmp:
                run = SnapshotRun(Path(tmp).resolve(), kind)
                self.assertNotEqual(*run.sha256.values())
                types = set()
                for marker in MARKERS:
                    stable = run.collect("stable", marker)
                    self.assertFalse(stable["parser_errors"], kind)
                    observed = run.observations(self, stable)
                    self.assertTrue(observed, f"{kind} fixture returned no parsed, hashed rows")
                    self.assertTrue(all(m == marker and d == run.sha256[marker] for _, m, d in observed))
                    if types:
                        self.assertEqual({t for t, _, _ in observed}, types)
                    types = {t for t, _, _ in observed}
                payload = run.collect(phase, MARKERS[0])
                self.assertTrue(run.swapped, f"input never reached the {phase} hook")
                observed = run.observations(self, payload, types)
                self.mixed = [(t, m, d) for t, m, d in observed if run.sha256[m] != d]
                refused = phase == "indexed" or run.rejected_fingerprint
                diagnosed = False
                for error in payload["parser_errors"]:
                    message = error["message"]
                    agent_refusal = refused and (error["error_type"], message) == ("agent-parse-note", "source-unreadable")
                    self.assertTrue("changed during collection" in message or agent_refusal, error)
                    if phase == "indexed":
                        if "path" in error:
                            self.assertEqual(run.root / error["path"], run.path, error)
                        else:
                            # Raised I/O errors publish the filename inside the exception text.
                            filename = str(run.path)
                            spellings = (filename, repr(filename), f'"{filename}"', f"'{filename}'")
                            alternatives = "|".join(re.escape(value) for value in spellings)
                            pattern = rf"(?:^|[\s=:(])(?:{alternatives})(?=$|[\s)]|[,;](?:\s|$))"
                            self.assertRegex(message, pattern, error)
                        diagnosed = True
                if phase == "indexed":
                    refusal_row = any(
                        run.root / row["path"] == run.path
                        and (row["artifact_type"], row["details"].get("reason")) in {
                            ("collection-error", "changed during collection"),
                            ("agent-parse-note", "source-unreadable"),
                        }
                        for row in payload["artifacts"]
                    )
                    self.reported_file = bool(observed and not self.mixed) or diagnosed or refusal_row
                if phase == "first_open" and types - {t for t, _, _ in observed}:
                    refusals = [r["details"].get("reason", "") for r in payload["artifacts"]]
                    self.assertTrue(
                        run.rejected_fingerprint or any("changed while fingerprinting" in reason for reason in refusals),
                        f"{kind} suppressed expected rows without a source-change diagnosis",
                    )

        def test_consistent_rows(self):
            self.assertEqual(self.mixed, [])

        if phase == "indexed":
            def test_reports_the_replaced_file(self):
                self.assertTrue(self.reported_file, f"{kind} emitted neither a file-bound row nor a refusal for its input")

    name = "Test_" + re.sub(r"\W", "_", kind) + "_" + phase
    ProviderSnapshot.__name__ = ProviderSnapshot.__qualname__ = name
    return ProviderSnapshot


for _kind in CASES:
    for _phase in ("indexed", "first_open"):
        _case = provider_case(_kind, _phase)
        globals()[_case.__name__] = _case
del _case


class CitedCopyTests(unittest.TestCase):
    def test_rows_cite_the_bytes_of_the_copy_they_were_read_from(self):
        for kind in SQLITE_CASES:
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                run = SnapshotRun(Path(tmp).resolve(), kind)
                payload = run.collect("between_reads", MARKERS[0])
                self.assertTrue(run.swapped, "the database was never copied")
                observed = run.observations(self, payload)
                self.assertIn(MARKERS[1], {marker for _, marker, _ in observed}, "no row came from the copy")
                self.assertEqual([item for item in observed if run.sha256[item[1]] != item[2]], [])


def unreadable_case(kind):
    class ProviderUnreadable(unittest.TestCase):
        def test_one_refusal_and_other_files_collected(self):
            with tempfile.TemporaryDirectory() as tmp:
                run = SnapshotRun(Path(tmp).resolve(), kind)
                payload = run.collect("unreadable", MARKERS[0])
            self.assertTrue(run.swapped, "the denied input was never read")
            rows = payload["artifacts"]
            refusals = [row for row in rows if row["artifact_type"] == "collection-error"]
            self.assertEqual(len(refusals), 1, refusals)
            refusal = refusals[0]
            self.assertEqual(run.root / refusal["path"], run.path)
            self.assertEqual(run.root / refusal["details"]["source_path"], run.path)
            self.assertEqual((refusal["details"]["reason"], refusal["details"]["errno"]), ("unreadable", errno.EACCES))
            self.assertFalse(source_digest(refusal["details"]))
            self.assertEqual([e["source"] for e in payload["parser_errors"]], ["row"], payload["parser_errors"])
            self.assertFalse(
                [row for row in rows if row is not refusal and run.root / row["path"] == run.path],
                "rows still cite the unreadable file",
            )
            collected = [
                row for row in rows
                if run.root / row["path"] == run.companion
                and row_markers(kind, row["details"]) == [MARKERS[1]]
                and source_digest(row["details"]) == run.companion_sha256
            ]
            self.assertTrue(collected, f"{kind} stopped collecting after one unreadable file")

    name = "TestUnreadable_" + kind.replace("-", "_")
    ProviderUnreadable.__name__ = ProviderUnreadable.__qualname__ = name
    return ProviderUnreadable


for _kind in UNREADABLE_COMPANIONS:
    _case = unreadable_case(_kind)
    globals()[_case.__name__] = _case
del _case


def deny_paths(denied):
    open_content = collection_index.open_content

    def deny(path):
        if Path(path) in denied:
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), str(path))
        return open_content(path)

    return patch_lookup("open_content", deny)


class EmailUnreadableFormatTests(unittest.TestCase):
    def test_each_unreadable_mailbox_format_yields_one_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve() / "evidence"
            denied = {
                root / "a.pst": b"!BDN" + b"\0" * 64,
                root / "b.ost": b"!BDN" + b"\0" * 64,
                root / "c.eml": MAIL("fixturealpha"),
                root / "d.emlx": b"20\n" + MAIL("fixturealpha"),
                root / "e.mbox": b"From a@example.com Mon Jan 1 00:00:00 2024\n" + MAIL("fixturealpha"),
                # WHY: ":" in "host:2,S" names an NTFS alternate data stream on Windows; "!" is the Windows Maildir flag separator.
                root / "Maildir" / "cur" / "1700000000.M1P1.host!2,S": b"From: a@example.com\n" + MAIL("fixturealpha"),
            }
            for path, data in denied.items():
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            good = root / "z.eml"
            good.write_bytes(MAIL("fixturebravo"))
            with deny_paths(set(denied)):
                payload = artifacts.run_artifact_collection(root, kind="email", use_cache=False)
        rows = payload["artifacts"]
        refusals = [row for row in rows if row["artifact_type"] == "collection-error"]
        self.assertCountEqual([root / row["path"] for row in refusals], list(denied))
        self.assertTrue(all(row["details"]["reason"] == "unreadable" for row in refusals), refusals)
        self.assertFalse([row for row in rows if row not in refusals and root / row["path"] in denied])
        self.assertTrue([row for row in rows if root / row["path"] == good and "fixturebravo" in json.dumps(row)])


def mbox_bytes(count):
    parts = []
    for index in range(count):
        ending = b"\r\n" if index % 2 else b"\n"
        parts.append(
            b"From sender@example.com Mon Jan 1 00:00:00 2024" + ending
            + b"Subject: message " + str(index).encode() + ending + ending
            + b"From \n>From quoted\nbody " + b"x" * 300 + ending
        )
    return b"".join(parts) + b"From tail@example.com\nSubject: last"


class LargeSourceSpillTests(unittest.TestCase):
    @contextmanager
    def spill_watch(self):
        spills = []
        copy_path = _shared.HashedSnapshot._copy_path

        def record(snapshot):
            path = copy_path(snapshot)
            spills.append(path)
            return path

        with patch.object(_shared.HashedSnapshot, "_copy_path", record):
            yield spills
        for path in spills:
            self.assertFalse(path.exists(), "spill copy left behind")

    def collect(self, module, path, *, limit):
        reader = email_artifacts.sources if module is email_artifacts else memory_artifacts.volatility
        with patch.object(reader, "SNAPSHOT_MEMORY_LIMIT", limit):
            if module is email_artifacts:
                return [row.details for row in email_artifacts.collect_mbox(path)]
            return [row.details for row in memory_artifacts.collect_volatility_output(path, plugin="pslist")]

    def test_large_mbox_spills_and_parses_like_in_memory(self):
        data = mbox_bytes(40)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "large.mbox"
            path.write_bytes(data)
            with self.spill_watch() as spills:
                spilled = self.collect(email_artifacts, path, limit=1024)
            self.assertTrue(spills, "a large mbox was read whole into memory")
            with self.spill_watch() as spills:
                in_memory = self.collect(email_artifacts, path, limit=len(data) * 2)
            self.assertFalse(spills)
        self.assertEqual(spilled, in_memory)
        expected = [chunk for chunk in re.split(rb"\n(?=From [^\n]+\n)", data) if chunk.split(b"\n", 1)[-1].strip()]
        messages = [row for row in spilled if row.get("source_format") == "mbox" and "subject" in row]
        self.assertEqual(len(messages), len(expected))
        self.assertEqual(messages[-1]["subject"], "last")
        self.assertEqual(messages[1]["source_hashes"]["sha256"], hashlib.sha256(data).hexdigest())

    def test_large_volatility_output_spills_and_parses_like_in_memory(self):
        rows = [{"PID": index, "ImageFileName": f"proc{index}.exe"} for index in range(200)]
        cases = {
            "pslist.json": json.dumps(rows).encode(),
            "pslist.jsonl": "\n".join(json.dumps(row) for row in rows).encode() + b"\r\n\n",
        }
        for name, data in cases.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / name
                path.write_bytes(data)
                with self.spill_watch() as spills:
                    spilled = self.collect(memory_artifacts, path, limit=1024)
                self.assertTrue(spills, "large Volatility output was read whole into memory")
                with self.spill_watch() as spills:
                    in_memory = self.collect(memory_artifacts, path, limit=len(data) * 2)
                self.assertEqual(spilled, in_memory)
                self.assertEqual([row["raw"] for row in spilled], rows)
