"""Row-to-source invariants for the collectors without a ``test_collector_snapshots`` fixture.

Those collectors publish logical records, subrecord digests or decoded messages rather than one digest of
the whole input beside each row, so ``SnapshotRun.observations`` cannot pair rows with a file digest. Here
each collector gets two recognizable generations A/B of a minimal input it really parses. The generations
differ in their marker, their length and their modification time, so every fact a row publishes about the
input (decoded text, any digest, the size, the list time) names exactly one generation. The same
``first_open`` and ``indexed`` swaps as ``SnapshotRun.collect`` then check that no row (and no run) pairs
content of one generation with facts of the other, and that an indexed swap yields consistent rows or a
refusal for that file.
"""

import hashlib
import json
import os
import re
import sqlite3
import struct
import tempfile
import unittest
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts import _builtin_providers
from tests.invariants import test_collector_snapshots as snapshots
from tests.invariants.test_collector_snapshots import CASES, MARKERS, SnapshotRun
from tests.kakaotalk_message_fixtures import (
    encrypt_pagewise,
    fixture_key_iv,
    write_registry_export,
)
from tests.test_journald import make_journal
from tests.test_kakaotalk_memory_auto import build_minidump
from tests.test_r5_l3_p2p import bencode
from tests.test_unified_sidecars import make_dsc, make_timesync, make_uuidtext
from tests.unified_trace_fixture import BOOT, CACHE, MAIN, make_trace

ALPHA, BRAVO = MARKERS
# WHY: generation modification timestamps (seconds): A 2001-01-01, B 2002-02-02 UTC.
MTIMES = {ALPHA: 978_307_200, BRAVO: 1_012_608_000}
DIGEST_KEY = re.compile(r"sha1|sha256|md5|hash|digest", re.IGNORECASE)
HEX_DIGEST = re.compile(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}")
SIZE_KEYS = ("source_size", "size", "file_size", "file_bytes")


def padded(marker, text):
    """Generation A is longer than B (trailing blanks inside the first line), so a size or a read bound taken
    from the other generation's inode changes what is decoded."""
    if marker != ALPHA:
        return text
    first, newline, rest = text.partition("\n")
    return first + " " * 96 + newline + rest


def jsonl(*records):
    return "".join(json.dumps(record, ensure_ascii=False) + "\n" for record in records)


def claude_session(marker):
    common = {"sessionId": "session", "timestamp": "2026-05-01T12:00:00Z", "cwd": "/work"}
    return padded(marker, jsonl({**common, "type": "user", "message": {"content": marker}},
                                {**common, "type": "assistant", "message": {"content": [{"type": "text", "text": marker}]}})).encode()


def codex_rollout(marker):
    # WHY: a progress event and its replay in one turn: the replay stands for the event (``replay_counts``) in the artifact rows.
    return padded(marker, jsonl(
        {"type": "session_meta", "payload": {"id": "session", "cwd": "/work"}},
        {"type": "turn_context", "payload": {"turn_id": "t1", "cwd": "/work"}},
        {"type": "event_msg", "payload": {"type": "user_message", "message": marker}},
        {"type": "response_item", "payload": {"type": "message", "role": "user",
                                              "content": [{"type": "input_text", "text": marker}]}},
    )).encode()


def gemini_chat(marker):
    chat = {"sessionId": "session", "messages": [{"type": "user", "content": [{"text": marker}]}]}
    return padded(marker, json.dumps(chat) + "\n").encode()


def mcp_config(marker):
    return padded(marker, json.dumps({"mcpServers": {marker: {"command": "runner"}}}) + "\n").encode()


def dori_worklog(marker):
    return padded(marker, jsonl({"op": "add", "id": "0a1b2c3d", "at": "2026-09-21T14:13:20.000Z", "title": marker})).encode()


def herdr_screen(marker):
    return f"$ echo {marker}\n{marker}"


def herdr_history(marker):
    pane = {"ansi": herdr_screen(marker), "lines": 2}
    doc = {"version": 3, "layout_fingerprint": marker, "workspaces": [{"tabs": [{"panes": {"1": pane}}]}]}
    return padded(marker, json.dumps(doc) + "\n").encode()


def journal(marker):
    fields = [b"MESSAGE=" + marker.encode(), b"_HOSTNAME=test.invalid"]
    if marker == ALPHA:
        fields.append(b"EXTRA=" + marker.encode() * 8)
    return bytes(make_journal([fields])[0])


# WHY: every event of the trace names its process; each generation's process ID differs so rows show their provenance.
TRACE_PID = {ALPHA: 4101, BRAVO: 4102}


def trace(marker):
    data = make_trace(private=b"\0" * 8 if marker == ALPHA else b"")
    process = struct.pack("<4HQ6I", 0, 0, 0, 1, 17, 3, 42, 501, 0, 0, 0)
    assert data.count(process) == 1
    return data.replace(process, struct.pack("<4HQ6I", 0, 0, 0, 1, 17, 3, TRACE_PID[marker], 501, 0, 0, 0))


def unified_log_markers(details):
    return [marker for marker, pid in TRACE_PID.items() if details.get("pid") == pid]


def write_unified_sidecars(root):
    store = root / UNIFIED_STORE
    strings = store.with_name("uuidtext")
    files = {
        store / "timesync/boot.timesync": make_timesync(
            BOOT, 125, 3, 1_600_000_000_000_000_000, [(1000, 1_600_000_002_000_000_000)]),
        strings / MAIN[:2] / MAIN[2:]: make_uuidtext(
            [(0x100, b"%{public}s / %{private}s\0"), (0x120, b"started\0"), (0x140, b"value %u\0")],
            "/synthetic/demo"),
        strings / "dsc" / CACHE: make_dsc(2, 0x200, "begin", "/synthetic/library"),
    }
    for path, data in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


TORRENT_LENGTH = {ALPHA: 90_000, BRAVO: 9}


def torrent_info(marker):
    return {"name": marker, "length": TORRENT_LENGTH[marker], "piece length": 16384, "pieces": b"\x00" * 20}


def torrent(marker):
    return bencode({"info": torrent_info(marker), "comment": "x" * 64 if marker == ALPHA else ""})


def vlc_ini(marker):
    return padded(marker, f"[RecentsMRU]\nlist=file:///E:/{marker}.mp4\ntimes=0\n").encode()


def mtime_iso(marker):
    return datetime.fromtimestamp(MTIMES[marker], timezone.utc).isoformat()


def kakaotalk_plaintext(marker):
    """A ``chatLogs`` database (the schema ``kakaotalk_messages`` reads) with one message per generation;
    A carries a longer text, so its database spans more pages."""
    with tempfile.TemporaryDirectory() as scratch:
        path = Path(scratch) / "chatLogs.sqlite"
        with sqlite3.connect(path) as db:
            db.execute("PRAGMA page_size = 4096")
            db.execute("CREATE TABLE chatLogs (logId INTEGER PRIMARY KEY, chatId INTEGER, authorId INTEGER, "
                       "type INTEGER, sendAt INTEGER, message TEXT, attachement TEXT)")
            text = marker + (" " + marker) * (600 if marker == ALPHA else 0)
            db.execute("INSERT INTO chatLogs VALUES (101, 42, 67890, 1, 1710000000, ?, '')", (text,))
        db.close()
        data = path.read_bytes()
    return data + b"\0" * (-len(data) % 4096)


def kakaotalk_database(marker):
    return encrypt_pagewise(kakaotalk_plaintext(marker), *fixture_key_iv())


def kakaotalk_message_digests(marker):
    plaintext = kakaotalk_plaintext(marker)
    text = marker + (" " + marker) * (600 if marker == ALPHA else 0)
    return {hashlib.sha256(plaintext).hexdigest(), hashlib.sha256(text.encode()).hexdigest()}

def kakaotalk_registry_digests(root):
    """Candidate rows cite the SHA-256 of each Kakao line of the registry export and of its value data."""
    text = (root / "Users/alice/NTUSER-kakao.reg").read_text(encoding="utf-16")
    values = [line.strip() for line in text.splitlines()] + re.findall(r'"([^"]*)"', text)
    return {hashlib.sha256(value.encode()).hexdigest() for value in values}



def kakaotalk_macos_database(marker):
    """A plain SQLite store whose only table is named for the generation (``schema_samples`` lists it)."""
    with tempfile.TemporaryDirectory() as scratch:
        path = Path(scratch) / "talk.db"
        with sqlite3.connect(path) as db:
            db.execute(f"CREATE TABLE {marker} (id INTEGER PRIMARY KEY, value TEXT)")
            if marker == ALPHA:
                db.execute(f"CREATE TABLE {marker}_extra (id INTEGER PRIMARY KEY)")
        db.close()
        return path.read_bytes()


def kakaotalk_dump(marker):
    message = json.dumps({"attachment": "", "authorId": 11, "chatId": 500, "deleted": False, "logId": 600,
                          "message": marker, "sendAt": 1700000100, "type": 1}, separators=(",", ":")).encode()
    size = 96 * 1024 if marker == ALPHA else 80 * 1024
    return build_minidump(r"C:\Program Files (x86)\Kakao\KakaoTalk\KakaoTalk.exe", pid=4242, payload=message, size=size)


def default_markers(details):
    body = json.dumps(details, ensure_ascii=False)
    return [marker for marker in MARKERS if marker in body]


def no_setup(_root):
    pass


@dataclass(frozen=True)
class Coverage:
    relative: Path
    encode: Callable[[str], bytes]
    # WHY: row types decoded from the input: each must carry exactly one generation's marker (provenance).
    types: frozenset
    setup: Callable[[Path], None] = no_setup
    markers: Callable[[dict], list] = default_markers
    # WHY: digests a row may publish about one generation besides the input file's own (independently computed).
    derived: Callable[[str], set] = lambda _marker: set()
    # WHY: (field, generation value) facts other than digests and size, e.g. a file time.
    facts: Callable[[str], dict] = lambda _marker: {}
    # WHY: digests of sub-values of the inputs that stay the same across generations.
    constants: Callable[[Path], set] = lambda _root: set()


UNIFIED_STORE = Path("private/var/db/diagnostics")
KAKAO_PROFILE = Path("Users/alice/AppData/Local/Kakao/KakaoTalk/users/abc123")
KAKAO_MAC_STORE = Path("Users/sample/Library/Containers/com.kakao.KakaoTalkMac/Data/Library/Application Support"
                       "/com.kakao.KakaoTalkMac")
AGENT_ROWS = frozenset({"agent-message"})

COVERAGE = {
    "claude-code": Coverage(Path("Users/sample/.claude/projects/project/session.jsonl"), claude_session, AGENT_ROWS),
    "codex-cli": Coverage(Path("home/sample/.codex/sessions/2026/05/01/rollout.jsonl"), codex_rollout, AGENT_ROWS),
    "gemini-cli": Coverage(Path("home/sample/.gemini/tmp/project/chats/session-one.json"), gemini_chat, AGENT_ROWS),
    "agent-mcp": Coverage(Path("Users/sample/.claude.json"), mcp_config, frozenset({"agent-mcp-server"})),
    "dori-state": Coverage(Path("Users/o/.dori/state/worklog.jsonl"), dori_worklog, frozenset({"agent-worklog"})),
    "herdr-sessions": Coverage(
        Path("Users/o/.config/herdr/session-history.json"), herdr_history, frozenset({"agent-terminal-history"}),
        derived=lambda m: {hashlib.sha256(herdr_screen(m).encode()).hexdigest()}),
    "linux-journald": Coverage(Path("var/log/journal/machine/sample.journal"), journal,
                               frozenset({"linux-journald-entry"})),
    "macos-unified-log": Coverage(UNIFIED_STORE / "Persist/sample.tracev3", trace,
                                  frozenset({"macos-unified-log-event"}), setup=write_unified_sidecars,
                                  markers=unified_log_markers),
    "p2p": Coverage(Path("Users/lee/Downloads/sample.torrent"), torrent, frozenset({"p2p-torrent"}),
                    derived=lambda m: {hashlib.sha1(bencode(torrent_info(m))).hexdigest()}),
    "media-player": Coverage(Path("Users/alice/AppData/Roaming/vlc/vlc-qt-interface.ini"), vlc_ini,
                             frozenset({"media-player-recent"}), facts=lambda m: {"list_last_written": mtime_iso(m)}),
    "kakaotalk-windows": Coverage(KAKAO_PROFILE / "chat_data/chatLogs_42.edb", kakaotalk_database,
                                  frozenset({"kakaotalk-message"}), setup=write_registry_export,
                                  derived=kakaotalk_message_digests, constants=kakaotalk_registry_digests),
    "kakaotalk-macos": Coverage(KAKAO_MAC_STORE / "talk.db", kakaotalk_macos_database,
                                frozenset({"kakaotalk-macos-database"})),
    "kakaotalk-memory": Coverage(Path("Users/kim/Desktop/memo.bin"), kakaotalk_dump,
                                 frozenset({"kakaotalk-memory-message-residue"}),
                                 derived=lambda m: {hashlib.sha256(m.encode()).hexdigest()},
                                 facts=lambda m: {"file_times.modified_at": mtime_iso(m)}),
}


def file_digests(data):
    return {hashlib.new(name, data).hexdigest() for name in ("md5", "sha1", "sha256")}


def published_digests(value, key=""):
    if isinstance(value, dict):
        for name, item in value.items():
            yield from published_digests(item, name if isinstance(name, str) else key)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from published_digests(item, key)
    elif isinstance(value, str) and DIGEST_KEY.search(key) and HEX_DIGEST.fullmatch(value):
        yield key, value.lower()


class CoverageRun(SnapshotRun):
    """``SnapshotRun`` for a ``COVERAGE`` fixture: the same ``collect`` swaps, plus generation file times and
    a swap on a raw ``os.open`` (readers that bypass ``io.open``)."""

    def __init__(self, root, kind):
        self.kind = kind
        self.case = COVERAGE[kind]
        self.root = root / "evidence"
        self.path = self.root / self.case.relative
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.case.setup(self.root)
        self.payloads = {marker: self.case.encode(marker) for marker in MARKERS}
        self.sha256 = {marker: hashlib.sha256(data).hexdigest() for marker, data in self.payloads.items()}
        self.swapped = False
        self.rejected_fingerprint = False
        self.phone_snapshot = {}
        self.constant = self.case.constants(self.root)
        for path in self.root.rglob("*"):
            if path.is_file():
                self.constant |= file_digests(path.read_bytes())
        self.generation = {}
        for marker, data in self.payloads.items():
            for digest in file_digests(data) | self.case.derived(marker):
                self.generation[digest.lower()] = marker

    def collect(self, phase, marker):
        run_collection = snapshots.artifacts.run_artifact_collection
        at_path = BRAVO if phase == "indexed" else marker
        replacement = self.root.parent / "replacement"

        def dated_collection(*args, **kwargs):
            os.utime(self.path, (MTIMES[at_path], MTIMES[at_path]))
            if replacement.exists():
                os.utime(replacement, (MTIMES[BRAVO], MTIMES[BRAVO]))
            return run_collection(*args, **kwargs)

        with ExitStack() as stack:
            stack.enter_context(patch.object(snapshots.artifacts, "run_artifact_collection", dated_collection))
            if phase == "first_open":
                os_open = os.open

                def swap_on_os_open(name, flags, *args, **kwargs):
                    if (not self.swapped and isinstance(name, (str, os.PathLike)) and Path(name) == self.path
                            and flags & (os.O_WRONLY | os.O_RDWR) == 0):
                        original = self.root.parent / "original"
                        self.path.rename(original)
                        replacement.replace(self.path)
                        self.swapped = True
                        name = original
                    return os_open(name, flags, *args, **kwargs)

                stack.enter_context(patch.object(os, "open", swap_on_os_open))
            return super().collect(phase, marker)

    def cites_input(self, row):
        details = row["details"]
        return all((self.root / str(value)).resolve() == self.path.resolve()
                   for value in (row["path"], details.get("source_path", row["path"])))

    def refusals(self, payload):
        """Rows and parser errors that refuse this input as changed during the collection."""
        found = []
        for row in payload["artifacts"]:
            reason = (row["artifact_type"], row["details"].get("reason"))
            if self.cites_input(row) and reason in {("collection-error", "changed during collection"),
                                                    ("agent-parse-note", "source-unreadable")}:
                found.append(reason)
        for error in payload["parser_errors"]:
            if self.names_input(error):
                found.append(("parser-error", error.get("message")))
        return found

    def names_input(self, error):
        """A parser error for this input: its ``path``, or (a raised I/O error) the full file name in its text,
        spelled as ``SnapshotRun`` accepts it."""
        if "path" in error:
            return (self.root / error["path"]).resolve() == self.path.resolve()
        filename = str(self.path)
        spellings = (filename, repr(filename), f'"{filename}"', f"'{filename}'")
        alternatives = "|".join(re.escape(value) for value in spellings)
        return re.search(rf"(?:^|[\s=:(])(?:{alternatives})(?=$|[\s)]|[,;](?:\s|$))", error["message"]) is not None

    def row_generations(self, case, row):
        """The generations each fact of one row names; fails on a fact that names neither."""
        details = row["details"]
        kind = row["artifact_type"]
        named = {}
        if kind in self.case.types:
            markers = self.case.markers(details)
            case.assertEqual(len(markers), 1, f"{kind} decoded row must carry exactly one generation: {details}")
            case.assertTrue(self.cites_input(row), f"{kind} row must cite {self.path}: {row['path']}")
            named["content"] = markers[0]
        for key, digest in published_digests(details):
            if digest in self.constant:
                continue
            case.assertIn(digest, self.generation, f"{kind}.{key} is no digest of either generation or a constant input")
            named[f"digest {key}"] = self.generation[digest]
        if self.cites_input(row):
            for key in SIZE_KEYS:
                if isinstance(details.get(key), int):
                    sizes = [m for m, data in self.payloads.items() if len(data) == details[key]]
                    case.assertEqual(len(sizes), 1, f"{kind}.{key}={details[key]} is no generation's size")
                    named[f"size {key}"] = sizes[0]
            for key in self.case.facts(ALPHA):
                value = details
                for part in key.split("."):
                    value = value.get(part) if isinstance(value, dict) else None
                if value is not None:
                    values = [m for m in MARKERS if self.case.facts(m)[key] == value]
                    case.assertEqual(len(values), 1, f"{kind}.{key}={value!r} is no generation's value")
                    named[key] = values[0]
        return named

    def generations(self, case, payload):
        """``{generation: [(row type, fact), ...]}`` over every published row (refusals name none)."""
        found = {}
        for row in payload["artifacts"]:
            if row["artifact_type"] == "collection-error":
                case.assertTrue(self.cites_input(row), row)
                case.assertEqual(row["details"]["reason"], "changed during collection")
                continue
            for fact, marker in self.row_generations(case, row).items():
                found.setdefault(marker, []).append((row["artifact_type"], fact))
        return found

    def content(self, payload):
        """The decoded rows of the input, order-independent and comparable across runs."""
        rows = [row for row in payload["artifacts"] if row["artifact_type"] in self.case.types]
        return sorted(json.dumps(row, sort_keys=True, ensure_ascii=False, default=str) for row in rows)


def coverage_case(kind):
    class Coverage_(unittest.TestCase):
        def setUp(self):
            tmp = tempfile.TemporaryDirectory()
            self.addCleanup(tmp.cleanup)
            self.run_fixture = CoverageRun(Path(tmp.name).resolve(), kind)
            self.stable = {}
            for marker in MARKERS:
                payload = self.run_fixture.collect("stable", marker)
                self.assertFalse(payload["parser_errors"], kind)
                self.stable[marker] = payload

        def test_stable_rows_cite_their_generation(self):
            run = self.run_fixture
            self.assertNotEqual(*run.sha256.values())
            for marker, payload in self.stable.items():
                with self.subTest(generation=marker):
                    self.assertTrue(run.content(payload), f"{kind} fixture produced no decoded row")
                    self.assertEqual(set(run.generations(self, payload)), {marker})
            self.assertNotEqual(*(run.content(payload) for payload in self.stable.values()))

        def test_first_open_rows_are_one_generation(self):
            run = self.run_fixture
            payload = run.collect("first_open", ALPHA)
            self.assertTrue(run.swapped, "input never reached the first_open hook")
            found = run.generations(self, payload)
            self.assertLessEqual(len(found), 1, f"{kind} published facts of both generations: {found}")
            decoded = run.content(payload)
            if decoded:
                # WHY: a single read of either generation decodes exactly the bytes a stable run of it decodes.
                self.assertIn(decoded, [run.content(stable) for stable in self.stable.values()])
            else:
                self.assertTrue(run.refusals(payload), f"{kind} dropped its rows without a refusal")

        def test_indexed_swap_is_consistent_or_refused(self):
            run = self.run_fixture
            payload = run.collect("indexed", ALPHA)
            found = run.generations(self, payload)
            self.assertLessEqual(len(found), 1, f"{kind} published facts of both generations: {found}")
            for error in payload["parser_errors"]:
                refusal = (error["error_type"], error["message"]) == ("agent-parse-note", "source-unreadable")
                self.assertTrue(refusal or "changed during collection" in error["message"], error)
                self.assertTrue(run.names_input(error), error)
            self.assertTrue(run.content(payload) or run.refusals(payload),
                            f"{kind} emitted neither a decoded row nor a refusal for its replaced input")

    name = "Test_" + kind.replace("-", "_")
    Coverage_.__name__ = Coverage_.__qualname__ = name
    return Coverage_


for _kind in COVERAGE:
    _case = coverage_case(_kind)
    globals()[_case.__name__] = _case
del _case


class CoverageInventoryTests(unittest.TestCase):
    def test_every_registered_collector_is_covered(self):
        registered = {provider.collector_kind for provider in _builtin_providers()}
        self.assertEqual(CASES.keys() | COVERAGE.keys(), registered)
        self.assertFalse(CASES.keys() & COVERAGE.keys())
