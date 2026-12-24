"""KakaoTalk collectors: evidence lost, misattributed or misreported without a trace."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts import (
    kakaotalk_memory,
    kakaotalk_messages,
    kakaotalk_windows,
)
from rapidtriage.artifacts.kakaotalk_windows import KakaoTalkWindowsProvider
from rapidtriage.core.kakaotalk import (
    extract_user_id_candidates_from_native_hive,
)
from tests.kakaotalk_message_fixtures import (
    build_chatlogs_sqlite,
    encrypt_pagewise,
    fixture_key_iv,
    write_kakaotalk_pc_profile,
    write_registry_export,
)
from tests.test_parser_quality_apps_docsmem import HiveBuilder, utf16z

POSIX_USER = os.name != "nt" and os.geteuid() != 0


class TemporaryRootCase(unittest.TestCase):
    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name).resolve()
        clean = {name: "" for name in os.environ if name.startswith("RAPIDTRIAGE_KAKAO")}
        patcher = mock.patch.dict(os.environ, clean)
        patcher.start()
        self.addCleanup(patcher.stop)

    def windows_rows(self, root: Path | None = None) -> list:
        return list(KakaoTalkWindowsProvider().collect(root or self.root))


def of_type(rows: list, artifact_type: str) -> list[dict]:
    return [row.details for row in rows if row.artifact_type == artifact_type]


class RegistryTests(TemporaryRootCase):
    def test_ansi_registry_export_is_read_whatever_its_length(self) -> None:
        text = (
            "REGEDIT4\n\n[HKEY_CURRENT_USER\\Software\\Kakao\\KakaoTalk]\n"
            '"talk_user_id"="12345"\n"DownloadPath"="C:\\\\Users\\\\김철수\\\\KakaoTalk"\n'
        )
        for encoding in ("utf-8", "cp949", "utf-8-sig", "utf-16"):
            for pad in ("", "\n"):
                with self.subTest(encoding=encoding, pad=bool(pad)):
                    path = self.root / "export.reg"
                    path.write_bytes((text + pad).encode(encoding))
                    lines = kakaotalk_windows.read_registry_export_lines(path)
                    self.assertIn('"talk_user_id"="12345"', lines)
                    self.assertTrue(any("김철수" in line for line in lines))

    def hive(self, *key_path: str, name: str = "userid", value: str = "john_doe_1234") -> Path:
        builder = HiveBuilder()
        node = builder.add_nk("ROOT", 0, root=True)
        for part in key_path:
            node = builder.add_nk(part, node)
        builder.set_values(node, [(name, 1, utf16z(value))])
        path = self.root / "NTUSER.DAT"
        path.write_bytes(builder.build())
        return path

    def test_kakaotalk_user_id_in_a_hive_is_still_found(self) -> None:
        path = self.hive("Software", "Kakao", "KakaoTalk", name="talk_user_id", value="12345")
        self.assertEqual([item["value"] for item in extract_user_id_candidates_from_native_hive(path)], ["12345"])
        self.assertEqual(len(of_type(self.windows_rows(), "kakaotalk-windows-user-id-candidate")), 1)


class WindowsInventoryTests(TemporaryRootCase):
    def test_case_folder_name_does_not_turn_files_into_kakaotalk_databases(self) -> None:
        evidence = self.root / "KakaoTalk 사건" / "evidence"
        (evidence / "Windows").mkdir(parents=True)
        (evidence / "Windows" / "unrelated.db").write_bytes(b"x" * 64)
        self.assertEqual(of_type(self.windows_rows(evidence), "kakaotalk-windows-app-database"), [])

    def test_chat_databases_past_the_inventory_cap_are_kept_and_the_cap_is_disclosed(self) -> None:
        folder = self.root / "Users" / "a" / "AppData" / "Local" / "Kakao" / "KakaoTalk" / "users" / "u" / "chat_data"
        folder.mkdir(parents=True)
        for index in range(6):
            (folder / f"a_cache{index}.edb").write_bytes(b"c" * 16)
            (folder / f"chatLogs_{index}.edb").write_bytes(b"d" * 16)
        with mock.patch.object(kakaotalk_windows, "KAKAO_APP_DB_LIMIT", 4):
            rows = self.windows_rows()
        names = [Path(item["source_path"]).name for item in of_type(rows, "kakaotalk-windows-app-database")]
        self.assertEqual(sum(name.startswith("chatLogs_") for name in names), 6)
        self.assertEqual(sum(name.startswith("a_cache") for name in names), 4)
        summary = of_type(rows, "kakaotalk-windows-correlation-summary")[0]
        self.assertTrue(summary["app_databases_truncated"])

    def test_utf16_text_at_an_odd_offset_is_readable(self) -> None:
        dump = self.root / "scan.bin"
        dump.write_bytes(b"\x01" * 1001 + r"C:\Program Files\Kakao\KakaoTalk\KakaoTalk.exe".encode("utf-16le") + b"\x00" * 500)
        hits = list(kakaotalk_windows.scan_binary_kakao_hits(dump, limit=1 << 20))
        self.assertTrue(any(r"C:\Program Files\Kakao\KakaoTalk\KakaoTalk.exe" in str(hit["value"]) for hit in hits))

    def test_a_hit_near_a_chunk_boundary_is_one_row_with_its_full_text(self) -> None:
        dump = self.root / "scan.bin"
        text = b"kakaocdn.example/" + b"q" * 150 + b"/END"
        start = kakaotalk_windows.KAKAO_CHUNK_SIZE - 60
        dump.write_bytes(b" " * start + text + b" " * 4096)
        hits = [hit for hit in kakaotalk_windows.scan_binary_kakao_hits(dump, limit=1 << 22) if hit["matched_term"] == "kakaocdn"]
        self.assertEqual([hit["offset"] for hit in hits], [start])
        self.assertIn("/END", str(hits[0]["value"]))

    def test_registry_rows_cite_the_digest_of_the_bytes_they_were_parsed_from(self) -> None:
        text = '[HKEY_CURRENT_USER\\Software\\Kakao\\KakaoTalk]\n"Path"="C:\\\\Kakao\\\\KakaoTalk\\\\one"\n'
        path = self.root / "export.reg"
        path.write_text(text, encoding="utf-16")
        first = path.stat()
        original = kakaotalk_windows.read_registry_export_lines

        def replace_then_read(target: Path) -> list[str]:
            path.write_text(text.replace("one", "two"), encoding="utf-16")
            os.utime(path, ns=(first.st_atime_ns, first.st_mtime_ns))
            return original(target)

        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        with mock.patch.object(kakaotalk_windows, "read_registry_export_lines", side_effect=replace_then_read):
            rows = of_type(self.windows_rows(), "kakaotalk-windows-source-candidate")
        self.assertEqual({row["source_hashes"]["sha256"] for row in rows}, {digest})
        self.assertTrue(any(row["candidate_value"].endswith('one"') for row in rows))
        self.assertFalse(any("two" in row["candidate_value"] for row in rows))

    def test_large_source_changed_between_hash_and_parse_is_refused(self) -> None:
        dump = self.root / "memory.raw"
        dump.write_bytes(b"KakaoTalk.exe one" + b"\0" * 4096)
        original = kakaotalk_windows.compute_hashes

        def hash_then_replace(target: Path, *args, **kwargs):
            digest = original(target, *args, **kwargs)
            if Path(target).name == dump.name:
                dump.write_bytes(b"KakaoTalk.exe two" + b"\0" * 4096)
            return digest

        with (
            mock.patch.object(kakaotalk_windows, "SOURCE_COPY_LIMIT", 0, create=True),
            mock.patch.object(kakaotalk_windows, "compute_hashes", side_effect=hash_then_replace),
        ):
            rows = self.windows_rows()
        self.assertEqual(of_type(rows, "kakaotalk-windows-source-candidate"), [])
        self.assertEqual([row["reason"] for row in of_type(rows, "collection-error")], ["changed during collection"])

    def test_plain_database_rows_match_the_cited_digest(self) -> None:
        folder = self.root / "Kakao" / "KakaoTalk"
        folder.mkdir(parents=True)
        database = folder / "cache.db"
        with contextlib.closing(sqlite3.connect(database)) as connection:
            connection.execute("CREATE TABLE first (id INTEGER)")
            connection.commit()
        original = kakaotalk_windows.compute_hashes

        def hash_then_change(target: Path, *args, **kwargs):
            digest = original(target, *args, **kwargs)
            with contextlib.closing(sqlite3.connect(database)) as connection:
                connection.execute("CREATE TABLE IF NOT EXISTS second (id INTEGER)")
                connection.commit()
            return digest

        with mock.patch.object(kakaotalk_windows, "compute_hashes", side_effect=hash_then_change):
            rows = self.windows_rows()
        self.assertEqual(of_type(rows, "kakaotalk-windows-app-database"), [])
        self.assertTrue(of_type(rows, "collection-error"))

    @unittest.skipUnless(POSIX_USER, "needs POSIX permissions")
    def test_one_unreadable_source_keeps_the_rest(self) -> None:
        write_registry_export(self.root)
        locked = self.root / "a.reg"
        locked.write_text("x", encoding="utf-8")
        os.chmod(locked, 0)
        self.addCleanup(os.chmod, locked, 0o600)
        rows = self.windows_rows()
        self.assertTrue(of_type(rows, "collection-error"))
        self.assertTrue(of_type(rows, "kakaotalk-windows-crypto-material-candidate"))


class MessageTests(TemporaryRootCase):
    def test_chat_database_replaced_after_hashing_is_not_cited(self) -> None:
        write_registry_export(self.root)
        paths = write_kakaotalk_pc_profile(self.root)
        replacement = encrypt_pagewise(build_chatlogs_sqlite(self.root / "p.sqlite", rows=3), *fixture_key_iv())
        original = kakaotalk_messages.compute_hashes

        def hash_then_replace(target: Path, *args, **kwargs):
            digest = original(target, *args, **kwargs)
            if Path(target).name == paths["database"].name:
                paths["database"].write_bytes(replacement)
            return digest

        with mock.patch.object(kakaotalk_messages, "compute_hashes", side_effect=hash_then_replace):
            rows = self.windows_rows()
        self.assertEqual(of_type(rows, "kakaotalk-message"), [])
        inventory = of_type(rows, "kakaotalk-app-inventory")[0]
        self.assertEqual(inventory["chat_databases"][0]["reason_code"], "changed-during-collection")

    @unittest.skipUnless(POSIX_USER, "needs POSIX permissions")
    def test_unreadable_chat_database_is_not_a_key_mismatch(self) -> None:
        write_registry_export(self.root)
        paths = write_kakaotalk_pc_profile(self.root)
        os.chmod(paths["database"], 0)
        self.addCleanup(os.chmod, paths["database"], 0o600)
        inventory = of_type(self.windows_rows(), "kakaotalk-app-inventory")[0]
        self.assertEqual((inventory["decryption_status"], inventory["chat_databases"][0]["reason_code"]), ("error", "read-error"))

    def test_unapplied_write_ahead_log_is_disclosed(self) -> None:
        write_registry_export(self.root)
        paths = write_kakaotalk_pc_profile(self.root)
        paths["database"].with_name(paths["database"].name + "-wal").write_bytes(b"w" * 4128)
        inventory = of_type(self.windows_rows(), "kakaotalk-app-inventory")[0]
        self.assertTrue(inventory["chat_databases"][0]["wal_not_applied"])
        self.assertIn("WAL", inventory["reason"])

    def test_picture_folder_outside_the_evidence_does_not_name_pictures(self) -> None:
        evidence = self.root / "KakaoTalk" / "case"
        picture = evidence / "Users" / "a" / "AppData" / "Local" / "Other" / "logo.png"
        picture.parent.mkdir(parents=True)
        picture.write_bytes(b"\x89PNG")
        self.assertEqual(of_type(self.windows_rows(evidence), "kakaotalk-shared-picture"), [])

    def test_picture_cap_is_disclosed(self) -> None:
        for index in range(3):
            (self.root / f"KakaoTalk_20240309_16020{index}123.jpg").write_bytes(b"\xff\xd8\xff")
        provider = KakaoTalkWindowsProvider()
        with mock.patch.object(kakaotalk_messages, "PICTURE_ROW_LIMIT", 2):
            rows = list(provider.collect(self.root))
        self.assertEqual(len(of_type(rows, "kakaotalk-shared-picture")), 2)
        self.assertTrue(any("3" in note and "2" in note for note in provider.collection_notes))

    def test_attachment_cap_is_disclosed(self) -> None:
        write_registry_export(self.root)
        many = json.dumps([{"k": f"a/{index}.jpg"} for index in range(60)])
        write_kakaotalk_pc_profile(self.root, extra=[(200, 42, 67890, 2, 1710000500, "", many)])
        rows = {row["message_id"]: row for row in of_type(self.windows_rows(), "kakaotalk-message")}
        self.assertEqual((len(rows["200"]["attachments"]), rows["200"]["attachment_count"]), (50, 60))
        self.assertEqual(rows["101"]["attachment_count"], 0)


class MemoryRowTests(unittest.TestCase):
    def test_dump_rows_do_not_push_out_residue_rows(self) -> None:
        full = [{"source_path": "a.dmp", "message_text": str(index)} for index in range(kakaotalk_memory.MAX_MESSAGE_ROWS)]
        carve = {
            "chat_message_residues": full,
            "residue_memory": {"chat_message_residues": [{"source_path": "pagefile.sys", "message_text": "x"}]},
        }
        rows = list(kakaotalk_memory.build_analysis_rows({"carve": carve, "probe": {}, "key_store": {}}))
        paths = [row.path for row in rows if row.artifact_type == "kakaotalk-memory-message-residue"]
        self.assertEqual((paths.count("a.dmp"), paths.count("pagefile.sys")), (len(full), 1))
        self.assertTrue(rows[-1].details["message_residue_limit_reached"])


class SearchIndexTests(TemporaryRootCase):
    def test_value_on_the_first_page_keeps_its_offset(self) -> None:
        index = self.root / "Windows.edb"
        index.write_bytes(b"\x00" * 4096)
        page = {"page_index": 0, "page_offset": 0, "suspicious_strings": ["KakaoTalk chatLogs_1.edb"]}
        with (
            mock.patch.object(kakaotalk_windows, "build_ese_string_pivots", return_value={}),
            mock.patch.object(kakaotalk_windows, "build_ese_page_map", return_value={"page_samples": [page]}),
        ):
            rows = kakaotalk_windows.collect_edb_kakao_candidates(index)
        self.assertEqual([row.details["source_offset"] for row in rows], [0])


if __name__ == "__main__":
    unittest.main()
