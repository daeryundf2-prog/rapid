from __future__ import annotations

import errno
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts import kakaotalk_messages, kakaotalk_windows
from rapidtriage.artifacts.kakaotalk_windows import (
    KakaoTalkWindowsProvider,
    decode_vk_value_at_name_offset,
)
from rapidtriage.cli import build_parser, main
from rapidtriage.core.collection_index import (
    ChangedDuringCollectionError,
    ScratchSpaceError,
)


class RapidTriageKakaoTalkWindowsTests(unittest.TestCase):
    def test_parser_exposes_kakaotalk_windows_collector_kind(self) -> None:
        parser = build_parser()
        commands = parser._subparsers._group_actions[0].choices
        help_text = commands["artifacts"].format_help()

        self.assertIn("kakaotalk-windows", help_text)

    def test_kakaotalk_windows_correlates_edb_registry_and_memory_sources(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            write_kakaotalk_windows_fixture(root)
            output = root / "kakaotalk-windows.json"

            exit_code = main(["artifacts", str(root), "--kind", "kakaotalk-windows", "--output", str(output)])

            self.assertEqual(exit_code, 0)
            payload = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(payload["provider"]["name"], "kakaotalk-windows-correlation")
            artifacts = payload["artifacts"]
            candidates = [item for item in artifacts if item["artifact_type"] == "kakaotalk-windows-source-candidate"]
            app_databases = [item for item in artifacts if item["artifact_type"] == "kakaotalk-windows-app-database"]
            crypto_contexts = [
                item for item in artifacts if item["artifact_type"] == "kakaotalk-windows-crypto-material-candidate"
            ]
            user_id_contexts = [
                item for item in artifacts if item["artifact_type"] == "kakaotalk-windows-user-id-candidate"
            ]
            summary = next(item for item in artifacts if item["artifact_type"] == "kakaotalk-windows-correlation-summary")

            self.assertGreaterEqual(len(candidates), 3)
            families = {item["details"]["source_family"] for item in candidates}
            self.assertEqual(families, {"windows-edb", "registry", "memory-dump"})
            self.assertEqual(len(app_databases), 1)
            app_database = app_databases[0]
            self.assertEqual(app_database["details"]["source_family"], "kakaotalk-app-db")
            self.assertEqual(app_database["details"]["database_role"], "chat-log")
            self.assertTrue(app_database["details"]["has_wal"])
            self.assertFalse(app_database["details"]["sqlite_access"]["sqlite_header"])
            self.assertIn("kakaotalk-custom-or-encrypted-db", app_database["details"]["risk_flags"])
            self.assertTrue(
                app_database["details"]["kakaotalk_decryption_readiness"]["encrypted_page_model_candidate"]
            )
            self.assertFalse(app_database["details"]["kakaotalk_decryption_readiness"]["decrypt_attempted"])
            self.assertFalse(app_database["details"]["commercial_grade_ready"])
            self.assertEqual(len(crypto_contexts), 1)
            crypto_context = crypto_contexts[0]
            self.assertEqual(crypto_context["details"]["present_fields"], ["hdd_model", "hdd_serial", "sys_uuid"])
            self.assertTrue(crypto_context["details"]["values_redacted"])
            self.assertFalse(crypto_context["details"]["kakaotalk_decryption_context"]["hardcoded_application_key_included"])
            self.assertEqual(len(crypto_context["details"]["field_hashes"]["sys_uuid"]), 64)
            self.assertEqual(len(user_id_contexts), 1)
            user_id_context = user_id_contexts[0]
            self.assertEqual(user_id_context["details"]["field_names"], ["talk_user_id"])
            self.assertTrue(user_id_context["details"]["values_redacted"])
            self.assertEqual(user_id_context["details"]["field_shapes"]["talk_user_id"], "numeric-id")
            self.assertTrue(user_id_context["details"]["auto_decrypt_eligible"])
            self.assertNotIn("12345", json.dumps(user_id_context))
            self.assertTrue(any(item["details"]["candidate_kind"] == "path" for item in candidates))
            self.assertTrue(any(item["details"]["candidate_kind"] == "chat-store" for item in candidates))
            self.assertTrue(any(item["details"]["source_offset"] != "" for item in candidates))
            self.assertTrue(all(item["details"]["validation_required"] for item in candidates))
            self.assertTrue(all(not item["details"]["commercial_grade_ready"] for item in candidates))
            self.assertTrue(all(item["details"]["forensic_review"]["gap_id"] == "#31" for item in candidates))
            self.assertTrue(
                any(
                    "KakaoTalk.exe" in item["details"]["candidate_value"]
                    or "KakaoTalk" in item["details"]["candidate_value"]
                    for item in candidates
                )
            )
            edb_candidate = next(
                item
                for item in candidates
                if item["details"]["source_family"] == "windows-edb" and item["details"]["page_sha256"]
            )
            self.assertEqual(len(edb_candidate["details"]["page_sha256"]), 64)
            self.assertIn("kakaotalk", edb_candidate["details"]["matched_terms"])
            memory_candidate = next(item for item in candidates if item["details"]["source_family"] == "memory-dump")
            self.assertIn("volatile-memory-kakaotalk-string", memory_candidate["details"]["risk_flags"])
            self.assertIn("private communications", memory_candidate["details"]["privacy_legal_warning"])
            self.assertEqual(summary["details"]["correlation_strength"], "strong")
            self.assertEqual(
                summary["details"]["candidate_count"],
                len(candidates) + len(app_databases) + len(crypto_contexts) + len(user_id_contexts),
            )
            self.assertEqual(summary["details"]["app_database_count"], len(app_databases))
            self.assertEqual(summary["details"]["crypto_material_candidate_count"], len(crypto_contexts))
            self.assertEqual(summary["details"]["user_id_candidate_count"], len(user_id_contexts))
            self.assertFalse(summary["details"]["commercial_grade_ready"])

    def test_memory_dump_changed_during_collection_feeds_no_key_material(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            write_kakaotalk_windows_fixture(root)
            memory = root / "incident.raw"

            def changed(path: Path) -> list:
                raise ChangedDuringCollectionError(path)

            gather = kakaotalk_messages.gather_key_material
            with (
                mock.patch.object(kakaotalk_windows, "collect_memory_kakao_candidates", changed),
                mock.patch.object(kakaotalk_messages, "gather_key_material", wraps=gather) as spy,
            ):
                rows = list(KakaoTalkWindowsProvider().collect(root))

        refused = [row for row in rows if row.artifact_type == "collection-error"]
        self.assertEqual([Path(row.path) for row in refused], [memory.resolve()])
        self.assertEqual(list(spy.call_args.args[1]), [])

    @unittest.skipUnless(os.name == "posix", "RLIMIT_FSIZE is POSIX")
    def test_scratch_fault_of_one_database_keeps_the_other_database_rows(self) -> None:
        """Per provider, a WAL-mode database whose private WAL copy hits the file-size limit becomes one
        scratch-fault row; the plain database beside it keeps its row and digest."""
        script = textwrap.dedent(
            """
            import json, os, resource, shutil, signal, sqlite3, sys
            from pathlib import Path
            from rapidtriage.core import artifacts

            def plain(db):
                db.parent.mkdir(parents=True, exist_ok=True)
                with sqlite3.connect(db) as c:
                    c.execute("CREATE TABLE chatLogs (id INTEGER PRIMARY KEY, message TEXT)")
                    c.execute("INSERT INTO chatLogs(message) VALUES ('x')")
                c.close()

            def walmode(db):
                db.parent.mkdir(parents=True, exist_ok=True)
                c = sqlite3.connect(db)
                c.execute("PRAGMA journal_mode=WAL")
                c.execute("PRAGMA wal_autocheckpoint=0")
                c.execute("CREATE TABLE base (id INTEGER PRIMARY KEY)")
                c.commit()
                c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                c.execute("CREATE TABLE chatLogs (id INTEGER PRIMARY KEY, message TEXT)")
                for i in range(3):
                    c.execute("INSERT INTO chatLogs(message) VALUES (?)", (f"m{i}",))
                c.commit()
                kept = db.parent / "kept"
                kept.mkdir()
                shutil.copy(db, kept / "db")
                shutil.copy(str(db) + "-wal", kept / "wal")
                c.close()
                os.replace(kept / "db", db)
                os.replace(kept / "wal", str(db) + "-wal")
                for shm in db.parent.glob(db.name + "-shm"):
                    shm.unlink()
                kept.rmdir()

            root = Path(sys.argv[1])
            win = root / "win/Users/alice/AppData/Local/Kakao/KakaoTalk/users/abc123/chat_data"
            plain(win / "chatLogs_2.db")
            walmode(win / "chatLogs_1.db")
            mac = root / ("mac/Users/sample/Library/Containers/com.kakao.KakaoTalkMac/Data/Library/"
                          "Application Support/com.kakao.KakaoTalkMac")
            plain(mac / "aaa.db")
            walmode(mac / "talk.db")
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (10000, resource.RLIM_INFINITY))
            result = {}
            for kind, folder in (("kakaotalk-windows", "win"), ("kakaotalk-macos", "mac")):
                rows = artifacts.run_artifact_collection(root / folder, kind=kind, use_cache=False)["artifacts"]
                result[kind] = [(Path(row["path"]).name, row["artifact_type"], row["details"].get("errno"),
                                 row["details"].get("scratch_error"),
                                 len((row["details"].get("source_hashes") or {}).get("sha256", "")))
                                for row in rows if row["artifact_type"].endswith(("database", "collection-error"))]
            print(json.dumps(result))
            """
        )
        repo = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp_dir:
            completed = subprocess.run(
                [sys.executable, "-c", script, tmp_dir], cwd=repo,
                env={**os.environ, "PYTHONPATH": str(repo), "PYTHONDONTWRITEBYTECODE": "1"},
                capture_output=True, text=True, timeout=300, check=False,
            )
        self.assertEqual(completed.returncode, 0, completed.stderr[-2000:])
        result = json.loads(completed.stdout.strip().splitlines()[-1])
        self.assertEqual(
            sorted(map(tuple, result["kakaotalk-windows"])),
            [("chatLogs_1.db", "collection-error", errno.EFBIG, True, 0),
             ("chatLogs_2.db", "kakaotalk-windows-app-database", None, None, 64)],
        )
        self.assertEqual(
            sorted(map(tuple, result["kakaotalk-macos"])),
            [("aaa.db", "kakaotalk-macos-database", None, None, 64),
             ("talk.db", "collection-error", errno.EFBIG, True, 0)],
        )

    def test_unreadable_evidence_wal_is_not_a_scratch_fault(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            database = Path(tmp_dir) / "chatLogs_1.db"
            database.write_bytes(b"SQLite format 3\x00" + bytes(4080))
            database.with_name(database.name + "-wal").write_bytes(b"wal")

            class UnreadableWal:
                def __enter__(self):
                    return self

                def __exit__(self, *_exc):
                    return False

                def read(self, _size):
                    raise OSError(errno.EIO, "Input/output error")

            with (
                mock.patch.object(kakaotalk_windows, "open_content", return_value=UnreadableWal()),
                self.assertRaises(OSError) as raised,
                kakaotalk_windows.stage_database(database),
            ):
                pass
        self.assertNotIsInstance(raised.exception, ScratchSpaceError)
        self.assertEqual(raised.exception.errno, errno.EIO)

    def test_native_hive_vk_deviceinfo_value_decoder(self) -> None:
        blob = bytearray(8192)
        value = "Samsung SSD 970 EVO 500GB".encode("utf-16le") + b"\x00\x00"
        value_offset = 4300
        blob[value_offset : value_offset + len(value)] = value
        signature_offset = 4104
        cell_offset = signature_offset - 4
        name = b"hdd_model"
        cell_size = 24 + len(name)
        blob[cell_offset:signature_offset] = (-cell_size).to_bytes(4, "little", signed=True)
        blob[signature_offset : signature_offset + 2] = b"vk"
        blob[signature_offset + 2 : signature_offset + 4] = len(name).to_bytes(2, "little")
        blob[signature_offset + 4 : signature_offset + 8] = len(value).to_bytes(4, "little")
        blob[signature_offset + 8 : signature_offset + 12] = (value_offset - 4096).to_bytes(4, "little")
        blob[signature_offset + 12 : signature_offset + 16] = (1).to_bytes(4, "little")
        blob[signature_offset + 16 : signature_offset + 18] = (1).to_bytes(2, "little")
        blob[signature_offset + 20 : signature_offset + 20 + len(name)] = name

        candidate = decode_vk_value_at_name_offset(bytes(blob), signature_offset + 20)

        self.assertIsNotNone(candidate)
        self.assertEqual(candidate["name"], "hdd_model")
        self.assertEqual(candidate["value_type"], "REG_SZ")


def write_kakaotalk_windows_fixture(root: Path) -> None:
    edb_path = root / "ProgramData" / "Microsoft" / "Search" / "Data" / "Applications" / "Windows" / "Windows.edb"
    edb_path.parent.mkdir(parents=True, exist_ok=True)
    edb_path.write_bytes(
        minimal_ese_database(
            [
                "SystemIndex_PropertyStore System.ItemPathDisplay System.FileName",
                r"C:\Users\alice\AppData\Local\Kakao\KakaoTalk\users\12345\chatLogs",
                "KakaoTalk cache indexed conversation metadata candidate",
            ]
        )
    )
    reg_path = root / "Users" / "alice" / "NTUSER-kakao.reg"
    reg_path.parent.mkdir(parents=True, exist_ok=True)
    reg_path.write_text(
        "Windows Registry Editor Version 5.00\n\n"
        r"[HKEY_CURRENT_USER\Software\Kakao\KakaoTalk]" "\n"
        r'"InstallPath"="C:\\Users\\alice\\AppData\\Local\\Kakao\\KakaoTalk\\KakaoTalk.exe"' "\n"
        r'"talk_user_id"="12345"' "\n"
        r"[HKEY_CURRENT_USER\Software\Kakao\KakaoTalk\DeviceInfo]" "\n"
        r'"sys_uuid"="550e8400-e29b-41d4-a716-446655440000"' "\n"
        r'"hdd_model"="Sample SSD"' "\n"
        r'"hdd_serial"="SERIAL1234"' "\n",
        encoding="utf-16",
    )
    memory_path = root / "incident.raw"
    memory_path.write_bytes(
        b"RAM\x00"
        + "KakaoTalk.exe C:\\Users\\alice\\AppData\\Local\\Kakao\\KakaoTalk\\users\\12345\\chatLogs".encode("utf-16le")
        + b"\x00"
    )
    app_db_path = root / "Users" / "alice" / "chat_data" / "chatLogs_12345.edb"
    app_db_path.parent.mkdir(parents=True, exist_ok=True)
    app_db_path.write_bytes(bytes.fromhex("7fe43f1b") + b"encrypted-or-custom-kakaotalk-store")
    app_db_path.with_name(f"{app_db_path.name}-wal").write_bytes(b"kakaotalk-wal-companion")


def minimal_ese_database(strings: list[str]) -> bytes:
    page_size = 8192
    header = bytearray(8192)
    header[4:8] = bytes.fromhex("efcdab89")
    header[8:12] = (0x620).to_bytes(4, "little")
    header[12:16] = (1).to_bytes(4, "little")
    header[0xEC:0xF0] = page_size.to_bytes(4, "little")
    payload = b"\x00\x00".join(value.encode("utf-16le") for value in strings)
    database = bytes(header) + payload
    padding = (page_size - (len(database) % page_size)) % page_size
    return database + (b"\x00" * padding)


if __name__ == "__main__":
    unittest.main()
