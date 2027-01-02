"""A resumed run whose readers changed: marks and bookmarks stay on the evidence rows whose values did not change, and only on them."""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.media import exif_profile
from rapidtriage.core import case
from rapidtriage.core.artifact_profiles import (
    hoist_constant_blocks,
    iter_payload_records,
)
from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.case_db.earlier_decisions import NO_SINGLE_ROW
from rapidtriage.core.case_db.row_links import RowLinks
from rapidtriage.core.case_db.row_templates import (
    ROW_TEMPLATE_TABLE,
    keep_templates_before_resume,
)
from rapidtriage.core.evidence_state import EvidenceState
from rapidtriage.core.review_carryover.rows import CASE_JSON_FILE_NAME
from rapidtriage.core.run import RUN_PROFILES, run_triage_mode
from rapidtriage.core.run.persist import CASE_DB_FILE_NAME, build_run_case_db
from tests.test_parser_quality_apps_media import build_tiff, jpeg_with_exif

Row = dict[str, object]


def photo(number: int, **details: object) -> Row:
    """A row whose only names are in the path; most of its values are those of every other photo."""
    return {
        "artifact_type": "media-image", "path": f"C:/p/{number}.jpg",
        "details": {
            "parser_version": "v1", "width": number, "readable": True, "camera_note": "",
            "gps_profile": {"present": {"time": True, "place": True}, "latitude": 30 + number}, **details,
        },
    }


def message(number: int, **details: object) -> Row:
    return {
        "artifact_type": "chat-message", "path": "C:/chat.db",
        "details": {"parser_version": "v1", "record_id": number, "text": f"text {number}", "send_profile": {"state": "sent", "room": "a"}, **details},
    }


def read_again(rows: list[Row]) -> list[Row]:
    rows = copy.deepcopy(rows)
    for row in rows:
        row["details"]["parser_version"] = "v2"  # type: ignore[index]
    return rows


class MarksFollowTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.output_dir = Path(folder.name).resolve() / "run"
        (self.output_dir / "artifacts").mkdir(parents=True)
        self.output = self.output_dir / "artifacts/rapidtriage-artifacts-sample.json"

    def write(self, rows: list[Row]) -> None:
        stored, profiles = hoist_constant_blocks(copy.deepcopy(rows))
        self.output.write_text(json.dumps({"command": "artifacts", "artifacts": stored, "artifact_type_profiles": profiles}), encoding="utf-8")

    def process(self, rows: list[Row]) -> dict[str, object]:
        self.write(rows)
        record = build_run_case_db(
            self.output_dir, {"artifacts_sample": str(self.output)}, root="C:/", input_fingerprint="same", evidence=EvidenceState("unchanged")
        )
        self.assertEqual(record["status"], "completed", record.get("error"))
        return record

    def follow(self, old: list[Row], new: list[Row], *, earlier_version: bool = False, overwritten: list[Row] | None = None) -> dict[int, int]:
        """``{place in old: place in new}`` of the marks that went along, with every row marked; the others have to be listed."""
        database_path = self.output_dir / CASE_DB_FILE_NAME
        for name in ("", "-wal", "-shm"):
            database_path.with_name(database_path.name + name).unlink(missing_ok=True)
        case_id = self.process(old)["case_id"]
        database = CaseDatabase(database_path)
        for number in range(1, len(old) + 1):
            database.mark_review(case_id=case_id, target_type="artifact", target_id=str(number), status="relevant")
        if earlier_version or overwritten:
            with database.connect() as connection:
                connection.execute(f"DROP TABLE {ROW_TEMPLATE_TABLE}")
        if overwritten:
            self.write(overwritten)
        keep_templates_before_resume(database_path, self.output_dir / "artifacts")
        marks = self.process(new).get("review_marks") or {"linked": 0, "not_linked": []}
        with database.connect() as connection:
            links = RowLinks(connection)
            current = {number: int(links.current("artifact", str(number))) for number in range(1, len(old) + 1)}
        found = {number - 1: row_id - len(old) - 1 for number, row_id in current.items() if row_id != number}
        self.assertEqual(marks["linked"], len(found))
        self.assertEqual({(item["target_id"], item["reason"]) for item in marks["not_linked"]}, {(str(n + 1), NO_SINGLE_ROW) for n in range(len(old)) if n not in found})
        return found

    def test_a_new_reader_version_alone_moves_every_mark(self) -> None:
        old = [photo(n, review_manifest={"parser": "v1", "manifest_sha256": f"{n}a"}) for n in range(5)]
        new = read_again(old)
        for number, row in enumerate(new):
            row["details"]["review_manifest"]["manifest_sha256"] = f"{number}b"  # type: ignore[index]
            row["details"]["review_manifest_hash"] = f"{number}b"  # type: ignore[index]
        for earlier in (False, True):
            self.assertEqual(self.follow(old, read_again(old), earlier_version=earlier), {n: n for n in range(5)})
        for row in (*old, *new):
            row["details"]["review_manifest"].pop("parser")  # type: ignore[index]
        self.assertEqual(self.follow(old, new), {n: n for n in range(5)})

    def test_one_corrected_row_leaves_the_marks_of_the_others(self) -> None:
        for make in (photo, message):
            old = [make(n) for n in range(6)]
            new = read_again(old)
            if make is photo:
                new[2]["details"].update(readable=False, gps_profile={"present": {"time": False, "place": True}, "latitude": 32})  # type: ignore[attr-defined]
            else:
                new[2]["details"]["send_profile"]["state"] = "failed"  # type: ignore[index]
            for earlier in (False, True):
                with self.subTest(make=make.__name__, earlier=earlier):
                    self.assertEqual(self.follow(old, new, earlier_version=earlier), {n: n for n in (0, 1, 3, 4, 5)})
                    # WHY: evidence: the corrected row can as well be the one that had moved the values of the others out of the shared ones.
                    self.assertEqual(self.follow(read_again(new), old, earlier_version=earlier), {n: n for n in (0, 1, 3, 4, 5)})

    def test_only_unchanged_evidence_keeps_its_mark_when_rows_move(self) -> None:
        old: list[Row] = [
            {"artifact_type": "recycle-bin-entry", "path": "$I1", "details": {"recovery": {"confidence": "high"}}},
            {"artifact_type": "eventlog-logon-session", "path": "Security.xml", "details": {"session_status": "closed"}},
            {"artifact_type": "browser-history", "path": "History", "details": {"query_hint": "C"}},
            {"artifact_type": "email-message", "path": "mail.eml", "details": {"date_utc": "2024-05-01T01:30:00"}},
            message(1),
        ]
        new = read_again(old)
        for row, fields in zip(new[:4], (
            {"recovery": {"confidence": "low"}},
            {"session_status": "open-or-not-observed"},
            {"query_hint": "C++"},
            {"date_utc": "2024-04-30T16:30:00+00:00"},
        ), strict=True):
            row["details"].update(fields)  # type: ignore[attr-defined]
        new.insert(0, message(2))
        for earlier in (False, True):
            with self.subTest(earlier=earlier):
                self.assertEqual(self.follow(old, new, earlier_version=earlier), {4: 5})

    def test_a_value_that_changed_in_every_row_moves_no_mark(self) -> None:
        """The value stands in no row of the case DB: all rows share it, before and after."""
        old = [message(n) for n in range(4)]
        for field, value in (("send_profile", {"state": "draft", "room": "a"}), ("deleted", True)):
            new = read_again(old)
            for row in new:
                row["details"][field] = value  # type: ignore[index]
            before = copy.deepcopy(old)
            for row in before:
                row["details"].setdefault("deleted", False)  # type: ignore[attr-defined]
            with self.subTest(field):
                self.assertEqual(self.follow(before, [{**row, "details": {"deleted": False, **row["details"]}} for row in new]), {})  # type: ignore[dict-item]

    def test_a_value_that_is_gone_moves_no_mark(self) -> None:
        old = [message(n, sender=f"person {n}", duplicates=n + 5) for n in range(3)]
        new = read_again(old)
        del new[0]["details"]["sender"]  # type: ignore[attr-defined]
        new[1]["details"]["duplicates"] = None  # type: ignore[index]
        new[2]["details"]["author"] = new[2]["details"].pop("sender")  # type: ignore[index, attr-defined]
        # WHY: evidence: a sender who stands under another name now can be taken for someone else.
        self.assertEqual(self.follow(old, new), {})

    def test_rows_with_the_same_values_keep_their_order_while_their_number_stays(self) -> None:
        old = [message(1), message(1), message(2), message(3)]
        new = read_again([message(3, send_profile={"state": "failed", "room": "a"}), message(1), message(2), message(1)])
        self.assertEqual(self.follow(old, new), {0: 1, 1: 3, 2: 2})
        self.assertEqual(self.follow(old, new[:3]), {2: 2})
        self.assertEqual(self.follow(old, [*new, copy.deepcopy(new[1])]), {2: 2})

    def test_copies_of_which_one_is_the_same_as_a_whole_take_one_row_each(self) -> None:
        old = [message(1, cache_order=1), message(1, cache_order=2), message(2, cache_order=3)]
        new = [message(2, cache_order=1), message(1, cache_order=2), message(1, cache_order=3)]
        self.assertEqual(self.follow(old, new), {0: 2, 1: 1, 2: 0})

    def test_a_value_shared_by_all_rows_that_nobody_can_check_any_more_moves_no_mark(self) -> None:
        """An earlier version wrote the outputs anew and stopped, so what its rows shared before is not known."""
        old = [message(n) for n in range(4)]
        received = read_again([message(n, send_profile={"state": "received", "room": "a"}) for n in range(4)])
        self.assertEqual(self.follow(old, received, overwritten=received), {})
        self.assertEqual(self.follow(old, read_again(old), overwritten=received), {})
        self.assertEqual(self.follow(old, [message(9), *old], overwritten=received), {n: n + 1 for n in range(4)})

    def test_settings_of_the_program_are_not_values_of_the_evidence(self) -> None:
        old = [message(n, import_manifest={"large_data_controls": {"max_rows_per_source": 500}, "source": "a"}) for n in range(3)]
        new = read_again([message(n, import_manifest={"large_data_controls": {"viewer_default": 50}, "source": "a"}) for n in range(3)])
        self.assertEqual(self.follow(old, new), {n: n for n in range(3)})

    def test_shared_values_of_other_outputs_are_not_taken_for_those_of_an_import(self) -> None:
        """A stopped run of an earlier version left other outputs beside the import."""
        old = [message(n) for n in range(3)]
        case_id = self.process(old)["case_id"]
        database = CaseDatabase(self.output_dir / CASE_DB_FILE_NAME)
        with database.connect() as connection:
            connection.execute(f"DELETE FROM {ROW_TEMPLATE_TABLE}")
        self.write([message(n, send_profile={"state": "failed", "room": "a"}) for n in range(3)])
        keep_templates_before_resume(database.path, self.output_dir / "artifacts")
        with database.connect() as connection:
            self.assertEqual(connection.execute(f"SELECT COUNT(*) FROM {ROW_TEMPLATE_TABLE}").fetchone()[0], 0)
        self.assertTrue(case_id)


class PhotoFolderTests(unittest.TestCase):
    def test_one_photo_with_a_damaged_time_leaves_the_marks_of_the_others(self) -> None:
        for earlier_version in (False, True):
            with self.subTest(earlier_version=earlier_version):
                self.check(earlier_version=earlier_version)

    def check(self, *, earlier_version: bool) -> None:
        skip = [kind for kind in RUN_PROFILES["seizure"].artifacts_kinds if kind != "media-image"]
        real = exif_profile.gps_timestamp_to_text

        def uncorrected(value: object) -> str:
            return "25:61:33" if str(value).startswith("[(25, ") else real(value)

        with tempfile.TemporaryDirectory() as tmp:
            root, output = Path(tmp) / "source", Path(tmp) / "out"
            root.mkdir()
            for number in range(8):
                clock = [(25, 1), (61, 1), (33, 1)] if number == 7 else [(number, 1), (5, 1), (0, 1)]
                gps = [(1, 2, "N"), (2, 5, [(30 + number, 1), (0, 1), (0, 1)]), (3, 2, "E"), (4, 5, [(127, 1), (0, 1), (0, 1)]), (7, 5, clock), (29, 2, "2024:01:15")]
                (root / f"p{number}.jpg").write_bytes(jpeg_with_exif(build_tiff("<", [(0x010F, 2, "Cam")], None, gps)))

            def run(resume: bool) -> dict[str, object]:
                return run_triage_mode(root, mode="seizure", output_dir=output, resume=resume, skip_tasks=skip)

            with mock.patch("rapidtriage.artifacts.media.records.PARSER_VERSION", "older"), mock.patch("rapidtriage.artifacts.media.constants.PARSER_VERSION", "older"), mock.patch(
                "rapidtriage.artifacts.media.exif_profile.gps_timestamp_to_text", uncorrected
            ):
                first = run(resume=False)
            database = CaseDatabase(Path(first["outputs"]["case_db"]))
            case_id = first["case_db"]["case_id"]
            with database.connect() as connection:
                photos = {str(row[0]): row[1] for row in connection.execute("SELECT id, title FROM artifact WHERE artifact_type = 'media-image'")}
                if earlier_version:
                    connection.execute(f"DROP TABLE {ROW_TEMPLATE_TABLE}")
            self.assertEqual(len(photos), 8)
            for row_id in photos:
                database.mark_review(case_id=case_id, target_type="artifact", target_id=row_id, status="relevant")
            source, case_json = Path(first["outputs"]["artifacts_media-image"]), output / CASE_JSON_FILE_NAME

            def rows() -> list[Row]:
                return list(iter_payload_records(json.loads(source.read_text(encoding="utf-8")), payload_path=source))

            for place, row in enumerate(rows()):
                bookmark = case.create_or_update_case_payload(case_json, source_path=source, source_pointer=f"/artifacts/{place}", note=Path(str(row["path"])).name)
                case.save_case_payload(case_json, bookmark)

            resumed = run(resume=True)["case_db"]
            damaged = next(row_id for row_id, title in photos.items() if "p7.jpg" in title)
            self.assertEqual(resumed["review_marks"], {"linked": 7, "not_linked": [{"target_type": "artifact", "target_id": damaged, "reason": NO_SINGLE_ROW}]})
            with database.connect() as connection:
                links = RowLinks(connection)
                titles = {row_id: connection.execute("SELECT title FROM artifact WHERE id = ?", (links.current("artifact", row_id),)).fetchone()[0] for row_id in photos}
            self.assertEqual(titles, photos)
            present = rows()
            for bookmark in case.load_case_payload(case_json)["bookmarks"]:
                place = int(bookmark["reference"]["pointer"].rsplit("/", 1)[1])
                self.assertEqual(Path(str(present[place]["path"])).name, bookmark["note"])
                self.assertEqual("earlier" in bookmark, bookmark["note"] == "p7.jpg")


if __name__ == "__main__":
    unittest.main()
