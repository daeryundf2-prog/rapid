"""KakaoTalk collectors: evidence lost, misattributed or misreported without a trace."""
from __future__ import annotations

import contextlib
import csv
import hashlib
import json
import os
import sqlite3
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts import (
    kakaotalk_macos,
    kakaotalk_memory,
    kakaotalk_messages,
    kakaotalk_windows,
)
from rapidtriage.artifacts.kakaotalk_windows import KakaoTalkWindowsProvider
from rapidtriage.core import kakaotalk as core_kakao
from rapidtriage.core.kakaotalk import (
    build_candidate_key_materials_from_pragma_candidates,
    build_kakaotalk_media_inventory,
    create_zip_from_directory,
    derive_kakaotalk_key_iv,
    extract_user_id_candidates_from_native_hive,
    run_kakaotalk_decrypt,
    run_kakaotalk_sqlcipher_probe,
    run_kakaotalk_windows_collect,
    safe_export_name,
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

    def test_another_programs_user_id_is_not_kakaotalk_evidence(self) -> None:
        path = self.hive("Software", "SomeVpn", "Account")
        self.assertEqual(extract_user_id_candidates_from_native_hive(path), [])
        self.assertEqual(self.windows_rows(), [])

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

    def test_each_device_profile_gets_its_own_key(self) -> None:
        pragmas = [{"variant": "registry-dev_id-stored-pragma", "pragma": value} for value in ("A" * 44, "B" * 44)]
        materials = build_candidate_key_materials_from_pragma_candidates(pragmas, ["12345"])
        keys = {material["key"] for material in materials}
        for pragma in pragmas:
            self.assertIn(derive_kakaotalk_key_iv(pragma["pragma"], "12345")[0], keys)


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

    def test_pk_string_in_utf16_memory_has_its_real_offset(self) -> None:
        secret = "A" * 86 + "==" + "12345"
        dump = self.root / "memory.dmp"
        for start in (1000, 1001):
            with self.subTest(start=start):
                dump.write_bytes(b"\x01" * start + secret.encode("utf-16le") + b"\x00\x00" + b"\x01" * 50)
                found = core_kakao.scan_pk_candidates_from_file(dump)
                self.assertEqual([(item["pk"], item["source_offset"]) for item in found], [(secret, start)])


class CoreCommandTests(TemporaryRootCase):
    @unittest.skipUnless(POSIX_USER, "needs POSIX permissions")
    def test_locked_file_is_listed_in_the_collection(self) -> None:
        source = self.root / "KakaoTalk" / "users" / "u" / "chat_data"
        source.mkdir(parents=True)
        (source / "chatLogs_1.edb").write_bytes(b"one")
        (source / "chatLogs_2.edb").write_bytes(b"two")
        os.chmod(source / "chatLogs_2.edb", 0)
        self.addCleanup(os.chmod, source / "chatLogs_2.edb", 0o600)
        payload = run_kakaotalk_windows_collect(output_root=self.root / "out", kakao_root=self.root / "KakaoTalk")
        self.assertEqual(payload["summary"]["copy_error_count"], 1)
        self.assertEqual(payload["summary"]["status"], "collected-with-errors")
        metadata = json.loads(Path(payload["collection"]["metadata_path"]).read_text(encoding="utf-8"))
        self.assertIn("chatLogs_2.edb", metadata["copy_errors"][0]["relative_path"])

    def test_file_dated_before_1980_does_not_break_the_collection_zip(self) -> None:
        source = self.root / "source"
        source.mkdir()
        (source / "old.dat").write_bytes(b"old")
        os.utime(source / "old.dat", (0, 0))
        create_zip_from_directory(source, self.root / "out.zip")
        with zipfile.ZipFile(self.root / "out.zip") as archive:
            self.assertEqual(archive.read("old.dat"), b"old")

    def same_room_in_two_profiles(self) -> tuple[Path, list[Path]]:
        evidence = self.root / "evidence"
        databases = []
        for user, rows in (("홍길동", 0), ("김철수", 5)):
            folder = evidence / user / "chat_data"
            folder.mkdir(parents=True)
            database = folder / "chatLogs_42.edb"
            plain = build_chatlogs_sqlite(self.root / f"{user}.sqlite", rows=rows)
            database.write_bytes(encrypt_pagewise(plain, *fixture_key_iv()))
            databases.append(database)
        return evidence, databases

    def test_database_replaced_after_hashing_is_not_reported_as_decrypted(self) -> None:
        evidence, databases = self.same_room_in_two_profiles()
        key, iv = fixture_key_iv()
        from rapidtriage.core.aes_cbc import aes_cbc_decrypt

        replacement = databases[1].read_bytes()
        real_hashes = core_kakao.compute_hashes

        def hash_then_replace(path: Path) -> dict[str, str]:
            hashes = real_hashes(path)
            if path.resolve() == databases[0].resolve():
                path.write_bytes(replacement)
            return hashes

        with (
            mock.patch.object(
                core_kakao, "openssl_aes_128_cbc", side_effect=lambda data, *, key, iv, **_kw: aes_cbc_decrypt(key, iv, data)
            ),
            mock.patch.object(core_kakao.shutil, "which", return_value="openssl"),
            mock.patch.object(core_kakao, "compute_hashes", side_effect=hash_then_replace),
        ):
            payload = run_kakaotalk_decrypt(
                evidence, output=self.root / "out" / "result.json", key_hex=key.hex(), iv_hex=iv.hex(), write_decrypted=True
            )
        states = {Path(entry["source_path"]).parents[1].name: entry["decrypt_status"] for entry in payload["entries"]}
        self.assertEqual(sorted(states.values()), ["failed", "success"])
        self.assertEqual(payload["summary"]["decrypt_success_count"], 1)

    def test_decrypted_copies_of_one_room_do_not_overwrite_each_other(self) -> None:
        evidence, databases = self.same_room_in_two_profiles()
        key, iv = fixture_key_iv()
        from rapidtriage.core.aes_cbc import aes_cbc_decrypt

        with (
            mock.patch.object(
                core_kakao, "openssl_aes_128_cbc", side_effect=lambda data, *, key, iv, **_kw: aes_cbc_decrypt(key, iv, data)
            ),
            mock.patch.object(core_kakao.shutil, "which", return_value="openssl"),
        ):
            payload = run_kakaotalk_decrypt(
                evidence,
                output=self.root / "report.json",
                key_hex=key.hex(),
                iv_hex=iv.hex(),
                write_decrypted=True,
                postpatch_memory_carve=False,
            )
        paths = [Path(str(entry["decrypted_path"])) for entry in payload["entries"]]
        self.assertEqual(len(set(paths)), len(databases))
        for entry, path in zip(payload["entries"], paths):
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), entry["decrypted_sha256"])

    def test_export_names_keep_korean_profiles_apart(self) -> None:
        names = {safe_export_name(Path("/e"), Path("/e") / user / "chatLogs_1.edb") for user in ("홍길동", "김철수")}
        self.assertEqual(len(names), 2)
        self.assertEqual(safe_export_name(Path("/e"), Path("/e/abc/chatLogs_1.edb")), "abc_chatLogs_1.edb")

    def test_sqlcipher_probe_tries_every_key_on_same_named_databases(self) -> None:
        evidence = self.root / "evidence"
        databases = []
        for user in ("a", "b"):
            folder = evidence / user / "chat_data"
            folder.mkdir(parents=True)
            (folder / "chatLogs_7.edb").write_bytes(user.encode() * 4096)
            databases.append(folder / "chatLogs_7.edb")
        keys = {"a": "1" * 64, "b": "2" * 64}
        candidates = [
            {"key_hex": value, "candidate_sha256": name, "raw_key_sha256": name, "source_path": "", "source_offset": 0}
            for name, value in keys.items()
        ]

        def probe(_tool, database: Path, *, key_hex: str, **_kwargs):
            owner = Path(database).read_bytes()[:1].decode()
            return {"opened": keys[owner] == key_hex, "schema_count": 1}

        with (
            mock.patch.object(core_kakao.shutil, "which", return_value="/bin/sqlcipher"),
            mock.patch.object(core_kakao, "collect_sqlcipher_key_literals_from_memory", return_value=candidates),
            mock.patch.object(core_kakao, "probe_sqlcipher_database", side_effect=probe),
        ):
            payload = run_kakaotalk_sqlcipher_probe(evidence, output=self.root / "probe.json")
        self.assertEqual({match["database"] for match in payload["matches"]}, {str(path) for path in databases})
        self.assertEqual(payload["summary"]["opened_database_count"], 2)

    def test_every_derived_key_of_a_database_is_tried(self) -> None:
        folder = self.root / "evidence" / "chat_data"
        folder.mkdir(parents=True)
        database = folder / "chatLogs_7.edb"
        database.write_bytes(b"s" * 4096)
        derived = [
            {"database": str(database), "role": "chatlog", "key_hex": key * 64, "derived_key_sha256": key} for key in ("1", "2")
        ]

        def probe(_tool, _database, *, key_hex: str, **_kwargs):
            return {"opened": key_hex.startswith("1"), "schema_count": 1}

        with (
            mock.patch.object(core_kakao.shutil, "which", return_value="/bin/sqlcipher"),
            mock.patch.object(core_kakao, "derive_kakaotalk_postpatch_v2_dek_candidates", return_value=derived),
            mock.patch.object(core_kakao, "probe_sqlcipher_database", side_effect=probe),
        ):
            payload = run_kakaotalk_sqlcipher_probe(self.root / "evidence", output=self.root / "probe.json")
        self.assertEqual([match["key_candidate_sha256"] for match in payload["matches"]], ["1"])

    def test_room_preview_cap_is_disclosed(self) -> None:
        database = self.root / "chatListInfo.sqlite"
        with contextlib.closing(sqlite3.connect(database)) as connection:
            connection.execute("CREATE TABLE chatRoomList (chatId INTEGER, type INTEGER, lastChatMessage TEXT, lastChatlog TEXT)")
            connection.executemany("INSERT INTO chatRoomList VALUES (?, 1, 'x', '')", [(index,) for index in range(5)])
            connection.commit()
        previews = core_kakao.extract_postpatch_chat_room_previews([database], root=self.root, max_rooms=3)
        self.assertEqual((len(previews), {item["source_room_count"] for item in previews}), (3, {5}))

    def test_non_object_attachment_json_does_not_end_the_media_inventory(self) -> None:
        database = self.root / "chatLogs_1.sqlite"
        build_chatlogs_sqlite(
            database,
            extra=[
                (201, 42, 1, 2, 1710000400, "", "null"),
                (202, 42, 1, 2, 1710000401, "", '[{"k": "a/b.jpg"}, {"k": "a/c.jpg"}]'),
                (203, 42, 1, 2, 1710000402, "", '{"k": "a/d.jpg"}'),
            ],
        )
        media = self.root / "media"
        media.mkdir()
        inventory = build_kakaotalk_media_inventory(root=media, exported_sqlite_paths=[database])
        names = {row["display_name"] for row in inventory["attachments"]}
        self.assertLessEqual({"b.jpg", "c.jpg", "d.jpg"}, names)

    def test_signature_check_reads_only_the_header(self) -> None:
        picture = self.root / "p.png"
        picture.write_bytes(b"\x89PNG\r\n\x1a\n" + b"0" * 64)
        with mock.patch.object(Path, "read_bytes", side_effect=AssertionError("whole file read")):
            self.assertEqual(core_kakao.detect_file_signature(picture), "png")
            self.assertTrue(core_kakao.read_header_hex(picture).startswith("89504e47"))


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


class MacOsTests(TemporaryRootCase):
    def container(self) -> Path:
        base = self.root / "Users" / "kim" / "Library" / "Containers" / "com.kakao.KakaoTalkMac" / "Data"
        support = base / "Library" / "Application Support" / "com.kakao.KakaoTalkMac"
        support.mkdir(parents=True)
        return base

    def database(self, path: Path, count: int = 1) -> None:
        with contextlib.closing(sqlite3.connect(path)) as connection:
            connection.execute("CREATE TABLE NTChatMessage (logId INTEGER, chatId INTEGER, authorId INTEGER, sentAt INTEGER, message TEXT, attachment TEXT)")
            connection.executemany(
                "INSERT INTO NTChatMessage VALUES (?, 1, 2, ?, 'hello', ?)",
                [(index, 1710000000 + index, '{"name": "a.jpg"}' if index == 0 else "") for index in range(count)],
            )
            connection.commit()

    def test_damaged_preferences_plist_keeps_the_databases(self) -> None:
        base = self.container()
        self.database(base / "Library" / "Application Support" / "com.kakao.KakaoTalkMac" / "talk.db")
        preferences = base / "Library" / "Preferences"
        preferences.mkdir()
        (preferences / "com.kakao.KakaoTalkMac.plist").write_text('<?xml version="1.0"?><plist><dict>', encoding="utf-8")
        rows = list(kakaotalk_macos.KakaoTalkMacOsProvider().collect(self.root))
        self.assertEqual(len(of_type(rows, "kakaotalk-macos-database")), 1)

    def test_scan_cap_is_disclosed(self) -> None:
        base = self.container() / "Library" / "Application Support" / "com.kakao.KakaoTalkMac"
        for index in range(5):
            (base / f"zcache{index}.bin").write_bytes(b"x")
        self.database(base / "talk.db")
        with mock.patch.object(kakaotalk_macos, "KAKAO_MAC_MAX_SCANNED_FILES", 3):
            rows = list(kakaotalk_macos.KakaoTalkMacOsProvider().collect(self.root))
        summary = of_type(rows, "kakaotalk-macos-summary")[0]
        self.assertEqual(summary["database_count"], 0)
        self.assertTrue(summary["scan_limit_reached"])

    def report(self, **options) -> dict:
        return kakaotalk_macos.run_kakaotalk_macos_report(self.root, output_dir=self.root / "report", **options)

    def test_redacted_report_still_counts_attachments(self) -> None:
        base = self.container() / "Library" / "Application Support" / "com.kakao.KakaoTalkMac"
        self.database(base / "talk.db")
        payload = self.report()
        self.assertEqual(payload["summary"]["media_reference_count"], 1)
        with Path(payload["outputs"]["media_csv"]).open(encoding="utf-8-sig", newline="") as handle:
            row = next(csv.DictReader(handle))
        self.assertEqual(row["attachment_sha256"], hashlib.sha256(b'{"name": "a.jpg"}').hexdigest())
        self.assertEqual(row["attachment_name"], "")

    def test_viewer_says_when_it_shows_only_part_of_the_messages(self) -> None:
        base = self.container() / "Library" / "Application Support" / "com.kakao.KakaoTalkMac"
        self.database(base / "talk.db", count=8)
        with mock.patch.object(kakaotalk_macos, "VIEWER_MESSAGE_LIMIT", 5, create=True):
            payload = self.report()
        text = Path(payload["outputs"]["viewer_html"]).read_text(encoding="utf-8")
        self.assertEqual(text.count('<article class="bubble">'), 5)
        self.assertIn("8건 중 5건", text)

    def test_failed_row_count_is_unknown_not_zero(self) -> None:
        with mock.patch.object(kakaotalk_macos, "run_sqlcipher", return_value=None):
            self.assertIsNone(kakaotalk_macos.sqlcipher_count_rows("sqlcipher", self.root, "k", 4, "NTChatMessage"))
        with (
            mock.patch.object(kakaotalk_macos, "sqlcipher_table_columns", return_value=["message"]),
            mock.patch.object(kakaotalk_macos, "sqlcipher_count_rows", side_effect=[7, None]),
        ):
            _schema, found, total = kakaotalk_macos.sqlcipher_schema_and_message_counts(
                "sqlcipher", self.root, "k", 4, ["messages", "NTChatMessage"]
            )
        self.assertEqual(([item["row_count"] for item in found], total), ([7, None], 7))

    def test_message_table_after_forty_others_is_still_counted(self) -> None:
        names = [f"a{index:03d}" for index in range(60)] + ["NTChatMessage"]
        with (
            mock.patch.object(kakaotalk_macos, "sqlcipher_table_columns", return_value=["message"]),
            mock.patch.object(kakaotalk_macos, "sqlcipher_count_rows", return_value=9),
        ):
            _schema, found, total = kakaotalk_macos.sqlcipher_schema_and_message_counts("sqlcipher", self.root, "k", 4, names)
        self.assertEqual(([item["table"] for item in found], total), (["NTChatMessage"], 9))

    @unittest.skipUnless(POSIX_USER, "needs POSIX permissions")
    def test_one_unreadable_database_keeps_the_rest(self) -> None:
        base = self.container() / "Library" / "Application Support" / "com.kakao.KakaoTalkMac"
        self.database(base / "a.db")
        self.database(base / "b.db")
        os.chmod(base / "a.db", 0)
        self.addCleanup(os.chmod, base / "a.db", 0o600)
        rows = list(kakaotalk_macos.KakaoTalkMacOsProvider().collect(self.root))
        self.assertEqual((len(of_type(rows, "collection-error")), len(of_type(rows, "kakaotalk-macos-database"))), (1, 1))

    def test_failed_sqlcipher_query_is_not_an_empty_table(self) -> None:
        timed_out = mock.patch.object(kakaotalk_macos, "run_sqlcipher_csv", return_value=None)
        options = {
            "key": "k",
            "compatibility": 4,
            "table_names": ["NTChatMessage"],
            "max_rows": 0,
            "include_message_text": False,
            "tool": "sqlcipher",
            "working_path": self.root / "w.db",
            "source_hash": "",
        }
        with timed_out, mock.patch.object(kakaotalk_macos, "sqlcipher_table_columns", return_value=["logId", "message"]):
            with self.assertRaises(kakaotalk_macos.KakaoTalkMacOsReportError):
                kakaotalk_macos.read_kakaotalk_macos_sqlcipher_messages(self.root / "talk.db", **options)

    def test_sqlcipher_ok_banner_is_not_a_csv_header(self) -> None:
        output = "ok\r\nok\r\nlogId,message\r\n1,hello\r\n2,ok\r\n"
        completed = subprocess.CompletedProcess([], 0, output, "")
        with mock.patch.object(kakaotalk_macos, "run_sqlcipher_csv", return_value=completed):
            rows = kakaotalk_macos.run_sqlcipher_select_dicts(
                "sqlcipher",
                self.root / "w.db",
                key="k",
                compatibility=4,
                table_name="NTChatMessage",
                columns=["logId", "message"],
                order_columns=[],
                max_rows=0,
            )
        self.assertEqual(rows, [{"logId": "1", "message": "hello"}, {"logId": "2", "message": "ok"}])


if __name__ == "__main__":
    unittest.main()
