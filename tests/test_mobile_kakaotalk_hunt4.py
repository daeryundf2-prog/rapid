"""Mobile export and KakaoTalk decrypt/collect regressions from the round-four defect hunt."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.mobile.collector.exports import collect_mobile_export
from rapidtriage.artifacts.mobile.correlation import build_mobile_correlation_summary
from rapidtriage.artifacts.mobile.loaders import load_rows
from rapidtriage.core import kakaotalk
from rapidtriage.core.kakaotalk import (
    build_candidate_key_materials_from_pragma_candidates,
    infer_windows_user_profile_from_root,
    run_kakaotalk_decrypt,
    run_kakaotalk_windows_collect,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SQLITE_BYTES = b"SQLite format 3\x00" + b"\x00" * 4080


class MobileKeyOrderTests(unittest.TestCase):
    def test_message_id_and_media_reference_do_not_depend_on_the_hash_seed(self) -> None:
        """A Telegram video message names its file and its thumbnail; an iMessage row has ROWID and guid. The chosen
        column must be the same in every process, and the real file must win over the thumbnail."""
        script = (
            "import json\n"
            "from rapidtriage.artifacts.mobile.normalize import normalize_message\n"
            "from pathlib import Path\n"
            "row = {'rowid': '7', 'guid': 'G-7', 'text': 'x', 'file': 'video_files/v.mp4',"
            " 'thumbnail': 'video_files/v.mp4_thumb.jpg', 'timestamp': '2024-01-01T00:00:00Z'}\n"
            "out = normalize_message(row, Path('messages.json'))\n"
            "print(json.dumps([out['message_id'], out['media_reference']]))\n"
        )
        seen = set()
        for seed in range(12):
            env = {**os.environ, "PYTHONHASHSEED": str(seed)}
            result = subprocess.run(
                [sys.executable, "-c", script], cwd=REPO_ROOT, env=env, capture_output=True, text=True, check=True
            )
            seen.add(tuple(json.loads(result.stdout.strip().splitlines()[-1])))
        self.assertEqual(seen, {("G-7", "video_files/v.mp4")})


class TelegramTextTests(unittest.TestCase):
    def test_a_text_array_becomes_the_joined_message_text(self) -> None:
        export = {
            "name": "Kim",
            "type": "personal_chat",
            "id": 1,
            "messages": [
                {"id": 100, "type": "message", "date": "2024-01-01T00:00:00", "from": "Kim",
                 "text": ["See ", {"type": "link", "text": "https://t.me/x"}, "!"]},
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "result.json"
            path.write_text(json.dumps(export), encoding="utf-8")
            rows = [row for row in load_rows(path) if row.get("id") == 100]
        self.assertEqual([row["text"] for row in rows], ["See https://t.me/x!"])


class MediaLinkStatusTests(unittest.TestCase):
    @staticmethod
    def message(conversation: str, message_id: str, reference: str = "") -> dict[str, object]:
        return {"artifact_type": "mobile-message", "conversation_id": conversation, "message_id": message_id,
                "timestamp": "2024-01-01T00:00:00+00:00", "service": "Telegram", "media_reference": reference}

    @staticmethod
    def statuses(summary: dict[str, object]) -> dict[tuple[str, str], str]:
        events = summary["mobile_timeline_correlation_profile"]["events"]  # type: ignore[index]
        return {(event["message_id"], event["media_reference"]): event["media_link_status"]
                for event in events if event["event_type"] == "message"}

    def test_a_repeated_message_id_in_another_chat_keeps_its_own_status(self) -> None:
        rows = [self.message("private-1", "100"), self.message("group-2", "100", "photos/p.jpg"),
                {"artifact_type": "mobile-media", "media_path": "/export/photos/p.jpg", "timestamp": ""}]
        self.assertEqual(self.statuses(build_mobile_correlation_summary(rows)),
                         {("100", ""): "not-applicable", ("100", "photos/p.jpg"): "candidate"})

    def test_messages_past_the_link_cap_are_not_called_unresolved(self) -> None:
        rows = [self.message("c", str(n), f"photos/{n}.jpg") for n in range(105)]
        rows += [{"artifact_type": "mobile-media", "media_path": f"/export/photos/{n}.jpg", "timestamp": ""} for n in range(105)]
        summary = build_mobile_correlation_summary(rows)
        self.assertTrue(summary["media_message_links_truncated"])
        found = set(self.statuses(summary).values())
        self.assertNotIn("unresolved-candidate", found)
        self.assertEqual(found, {"candidate", "not-evaluated-link-cap"})


class RowCapTests(unittest.TestCase):
    def export(self, tmp: str, rows: list[dict[str, str]]) -> dict[str, object]:
        path = Path(tmp) / "messages.json"
        path.write_text(json.dumps(rows), encoding="utf-8")
        records = list(collect_mobile_export(path))
        return next(record.details for record in records if record.artifact_type == "mobile-export-source")

    def test_rows_dropped_by_the_cap_make_the_source_partial(self) -> None:
        message = {"sender": "+8210", "recipient": "+8211", "text": "hi", "timestamp": "2024-01-01T00:00:00Z"}
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch("rapidtriage.artifacts.mobile.collector.exports.MAX_ROWS_PER_SOURCE", 3):
            details = self.export(tmp, [message] * 5)
        profile = details["mobile_export_source_profile"]
        self.assertEqual(details["coverage_status"], "partial")
        self.assertTrue(profile["truncated_by_row_cap"])
        self.assertFalse(any("not classified" in warning for warning in profile["warnings"]))

    def test_unclassified_rows_alone_are_not_a_row_cap_truncation(self) -> None:
        message = {"sender": "+8210", "recipient": "+8211", "text": "hi", "timestamp": "2024-01-01T00:00:00Z"}
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch("rapidtriage.artifacts.mobile.collector.exports.MAX_ROWS_PER_SOURCE", 3), \
                mock.patch("rapidtriage.artifacts.mobile.gates.MAX_ROWS_PER_SOURCE", 3):
            details = self.export(tmp, [message] * 2 + [{"unrelated": str(n)} for n in range(4)])
        self.assertFalse(details["mobile_export_source_profile"]["truncated_by_row_cap"])
        self.assertEqual(details["coverage_status"], "vendor-export-import")


class KakaoTalkKeyMaterialTests(unittest.TestCase):
    def test_every_stored_pragma_of_one_export_yields_key_material(self) -> None:
        """A .reg export with two DeviceInfo subkeys gives two stored pragmas with the same variant label."""
        candidates = [{"variant": "registry-dev_id-stored-pragma", "pragma": "old-device"},
                      {"variant": "registry-dev_id-stored-pragma", "pragma": "current-device"}]
        materials = build_candidate_key_materials_from_pragma_candidates(candidates, ["123456"])
        expected = {kakaotalk.derive_kakaotalk_key_iv_from_pk(pragma + "123456", repeat_to_512=True)
                    for pragma in ("old-device", "current-device")}
        self.assertEqual(len(materials), 4)
        self.assertTrue(expected <= {(material["key"], material["iv"]) for material in materials})


class KakaoTalkDecryptOutputTests(unittest.TestCase):
    def test_same_named_databases_of_two_accounts_get_their_own_decrypted_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            for account in ("a" * 40, "b" * 40):
                database = root / "users" / account / "chat_data" / "chatLogs_42.edb"
                database.parent.mkdir(parents=True)
                database.write_bytes(account.encode("ascii")[:1] * 4096)
            contents = {b"a": SQLITE_BYTES[:-1] + b"A", b"b": SQLITE_BYTES[:-1] + b"B"}

            def decrypt(path: Path, **_: object) -> bytes:
                return contents[path.read_bytes()[:1]]

            with mock.patch.object(kakaotalk, "decrypt_kakaotalk_header", side_effect=lambda path, **_: SQLITE_BYTES[:16]), \
                    mock.patch.object(kakaotalk, "decrypt_kakaotalk_edb", side_effect=decrypt), \
                    mock.patch.object(kakaotalk, "inspect_decrypted_sqlite", return_value={}):
                payload = run_kakaotalk_decrypt(
                    root, output=Path(tmp) / "out.json", key_hex="00" * 16, iv_hex="11" * 16,
                    write_decrypted=True, postpatch_memory_carve=False,
                )
            entries = payload["entries"]
            paths = [entry["decrypted_path"] for entry in entries]
            self.assertEqual(len(set(paths)), 2)
            for entry in entries:
                written = Path(entry["decrypted_path"]).read_bytes()
                self.assertEqual(kakaotalk.hashlib.sha256(written).hexdigest(), entry["decrypted_sha256"])


class KakaoTalkCollectTests(unittest.TestCase):
    def test_a_file_that_cannot_be_copied_is_named_and_marks_the_collection_partial(self) -> None:
        real_copy = kakaotalk.shutil.copy2

        def copy(source: Path, target: Path, *args: object, **kwargs: object) -> object:
            if Path(source).name == "locked.edb":
                raise PermissionError(13, "Permission denied")
            return real_copy(source, target, *args, **kwargs)

        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "KakaoTalk"
            (source / "users").mkdir(parents=True)
            (source / "users" / "locked.edb").write_bytes(b"x")
            (source / "users" / "ok.edb").write_bytes(b"y")
            with mock.patch.object(kakaotalk.shutil, "copy2", side_effect=copy):
                payload = run_kakaotalk_windows_collect(output_root=Path(tmp) / "out", kakao_root=source)
            metadata = json.loads(Path(payload["collection"]["metadata_path"]).read_text(encoding="utf-8"))
        self.assertEqual(payload["summary"]["status"], "collected-partial")
        self.assertEqual([failure["relative_path"] for failure in metadata["copy_failures"]], ["users/locked.edb"])


class KakaoTalkProfileInferenceTests(unittest.TestCase):
    def test_a_hangul_profile_name_is_inferred_whole(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            text = "C:\\Users\\Kim민수\\AppData\\Local\\Kakao\\KakaoTalk\x00"
            (root / "NTUSER.DAT").write_bytes(text.encode("utf-16le") * 3 + "C:\\Users\\Public\x00".encode("utf-16le"))
            self.assertEqual(infer_windows_user_profile_from_root(root), "C:\\Users\\Kim민수")


if __name__ == "__main__":
    unittest.main()
