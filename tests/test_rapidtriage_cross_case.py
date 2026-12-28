from __future__ import annotations

import contextlib
import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from rapidtriage.cli import build_parser, main
from rapidtriage.core.case_db import open_case_database
from rapidtriage.core.case_db.reporting.synthetic_media import (
    build_synthetic_media_summary,
)
from rapidtriage.core.case_db.superseded import record_superseded_rows
from rapidtriage.core.case_db.time_analysis import (
    build_clock_skew_analysis,
    build_timezone_validation,
)
from rapidtriage.core.cross_case import (
    CROSS_CASE_DEFAULT_REPORT_NAME,
    CROSS_CASE_REPORT_VERSION,
    CrossCaseError,
    correlate_case_databases,
)

SHARED_SHA256 = "ab" * 32
SHARED_PATH = "/evidence/shared/report.pdf"


def _build_db(db_path: Path, *, case_id: str, shared: bool) -> None:
    database = open_case_database(db_path)
    database.create_case(case_id=case_id, name=f"Case {case_id}")
    with database.connect() as connection:
        connection.execute(
            """
            INSERT INTO file_record (
                citation_id, case_id, path, normalized_path, extension,
                size_bytes, hash_md5, hash_sha1, hash_sha256
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                f"{case_id}-FILE-1",
                case_id,
                SHARED_PATH if shared else f"/evidence/{case_id}/only.bin",
                (SHARED_PATH if shared else f"/evidence/{case_id}/only.bin").lower(),
                ".pdf" if shared else ".bin",
                512,
                ("aa" * 16) if shared else (case_id.lower() * 8)[:32],
                ("bb" * 20) if shared else (case_id.lower() * 8)[:40],
                SHARED_SHA256 if shared else case_id.lower().ljust(64, "0")[:64],
            ),
        )
        connection.execute(
            """
            INSERT INTO file_record (
                citation_id, case_id, path, normalized_path, extension, hash_sha256
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                f"{case_id}-FILE-2",
                case_id,
                f"/evidence/{case_id}/unique.txt",
                f"/evidence/{case_id}/unique.txt",
                ".txt",
                case_id.lower().ljust(64, "f")[:64],
            ),
        )
        connection.execute(
            """
            INSERT INTO artifact (
                citation_id, case_id, artifact_type, parser_name, title,
                summary, data_json, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                f"{case_id}-ART-1",
                case_id,
                "browser-history" if shared else f"{case_id.lower()}-artifact",
                "fixture-parser",
                "Visited example.test" if shared else f"{case_id} unique artifact",
                "fixture artifact",
                json.dumps({"url": "https://example.test"}, sort_keys=True),
                "2026-01-01T00:00:00+00:00",
            ),
        )


class RapidTriageCrossCaseTests(unittest.TestCase):
    def test_parser_exposes_cross_case_correlate(self) -> None:
        parser = build_parser()
        commands = parser._subparsers._group_actions[0].choices

        self.assertIn("cross-case-correlate", commands)
        help_text = commands["cross-case-correlate"].format_help()
        self.assertIn("--case-id", help_text)
        self.assertIn("--output", help_text)

    def test_shared_entities_correlate_across_databases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_a = Path(tmp_dir) / "case-a.db"
            db_b = Path(tmp_dir) / "case-b.db"
            _build_db(db_a, case_id="CASE-A", shared=True)
            _build_db(db_b, case_id="CASE-B", shared=True)

            report = correlate_case_databases([db_a, db_b])

            self.assertEqual(report["profile_version"], CROSS_CASE_REPORT_VERSION)
            self.assertEqual(report["summary"]["scope_count"], 2)
            self.assertGreaterEqual(report["summary"]["shared_hash_count"], 1)
            self.assertGreaterEqual(report["summary"]["shared_path_count"], 1)
            self.assertEqual(report["summary"]["shared_artifact_identifier_count"], 1)
            self.assertEqual(report["summary"]["correlated_scope_pair_count"], 1)
            self.assertFalse(report["summary"]["truncated"])
            self.assertEqual(len(report["report_hash"]), 64)

            sha_hits = [
                entry
                for entry in report["shared_hashes"]
                if entry["algorithm"] == "sha256" and entry["value"] == SHARED_SHA256
            ]
            self.assertEqual(len(sha_hits), 1)
            self.assertEqual(sha_hits[0]["scope_count"], 2)
            self.assertEqual(
                {occ["case_id"] for occ in sha_hits[0]["occurrences"]},
                {"CASE-A", "CASE-B"},
            )

            path_hit = report["shared_paths"][0]
            self.assertEqual(path_hit["normalized_path"], SHARED_PATH.lower())
            self.assertEqual(path_hit["scope_count"], 2)

            artifact_hit = report["shared_artifact_identifiers"][0]
            self.assertEqual(artifact_hit["artifact_type"], "browser-history")
            self.assertEqual(artifact_hit["title"], "Visited example.test")
            self.assertEqual(artifact_hit["scope_count"], 2)

            pair = report["correlated_scope_pairs"][0]
            self.assertEqual(pair["left_scope"], "case-a.db:CASE-A")
            self.assertEqual(pair["right_scope"], "case-b.db:CASE-B")
            self.assertGreaterEqual(pair["shared_entity_count"], 3)

    def test_rows_titled_by_their_own_type_are_no_shared_finding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            databases = [Path(tmp_dir) / name for name in ("case-a.db", "case-b.db")]
            for path, case_id in zip(databases, ("CASE-A", "CASE-B"), strict=True):
                _build_db(path, case_id=case_id, shared=False)
                with contextlib.closing(sqlite3.connect(path)) as connection, connection:
                    connection.executemany(
                        "INSERT INTO artifact (citation_id, case_id, artifact_type, parser_name, title, data_json, created_at)"
                        " VALUES (?, ?, ?, 'fixture', ?, '{}', '')",
                        [
                            (f"{case_id}-S1", case_id, "synthetic-media-scan-status", "synthetic-media-scan-status"),
                            (f"{case_id}-S2", case_id, "browser-history", " "),
                            (f"{case_id}-S3", case_id, "installed-program", "VeraCrypt"),
                        ],
                    )

            report = correlate_case_databases(databases)

            self.assertEqual([entry["title"] for entry in report["shared_artifact_identifiers"]], ["VeraCrypt"])

    def test_same_named_run_databases_with_the_same_case_id_are_distinct_scopes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            databases = [Path(tmp_dir) / device / "run" / "rapidtriage-case.db" for device in ("pc", "usb")]
            for path in databases:
                path.parent.mkdir(parents=True)
                _build_db(path, case_id="run", shared=True)

            report = correlate_case_databases(databases, case_ids=["run"])

            self.assertEqual(report["summary"]["correlated_scope_pair_count"], 1)
            scopes = {scope["scope"] for scope in report["scopes"]}
            self.assertEqual(len(scopes), 2)
            pair = report["correlated_scope_pairs"][0]
            self.assertEqual({pair["left_scope"], pair["right_scope"]}, scopes)
            for section in ("shared_hashes", "shared_paths", "shared_artifact_identifiers"):
                with self.subTest(section=section):
                    self.assertTrue(report[section])
                    for hit in report[section]:
                        self.assertEqual(hit["scope_count"], 2)
                        self.assertEqual({occ["scope"] for occ in hit["occurrences"]}, scopes)

    def test_disjoint_databases_produce_empty_correlation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_a = Path(tmp_dir) / "case-a.db"
            db_b = Path(tmp_dir) / "case-b.db"
            _build_db(db_a, case_id="CASE-A", shared=False)
            _build_db(db_b, case_id="CASE-B", shared=False)

            report = correlate_case_databases([db_a, db_b])

            self.assertEqual(report["shared_hashes"], [])
            self.assertEqual(report["shared_paths"], [])
            self.assertEqual(report["shared_artifact_identifiers"], [])
            self.assertEqual(report["correlated_scope_pairs"], [])
            self.assertEqual(report["summary"]["scope_count"], 2)
            self.assertEqual(report["summary"]["shared_hash_count"], 0)

    def test_case_id_filter_limits_scopes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_a = Path(tmp_dir) / "case-a.db"
            db_b = Path(tmp_dir) / "case-b.db"
            _build_db(db_a, case_id="CASE-A", shared=True)
            _build_db(db_b, case_id="CASE-B", shared=True)
            open_case_database(db_a).create_case(case_id="CASE-OTHER")

            report = correlate_case_databases([db_a, db_b], case_ids=["CASE-A", "CASE-B"])

            self.assertEqual(report["summary"]["scope_count"], 2)
            self.assertEqual(report["case_id_filter"], ["CASE-A", "CASE-B"])

    def test_correlation_requires_two_databases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_a = Path(tmp_dir) / "case-a.db"
            _build_db(db_a, case_id="CASE-A", shared=True)

            with self.assertRaises(CrossCaseError):
                correlate_case_databases([db_a])

    def test_correlation_rejects_missing_database(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_a = Path(tmp_dir) / "case-a.db"
            _build_db(db_a, case_id="CASE-A", shared=True)

            with self.assertRaises(CrossCaseError):
                correlate_case_databases([db_a, Path(tmp_dir) / "missing.db"])

    def test_cli_writes_default_report_next_to_first_database(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_a = Path(tmp_dir) / "case-a.db"
            db_b = Path(tmp_dir) / "case-b.db"
            _build_db(db_a, case_id="CASE-A", shared=True)
            _build_db(db_b, case_id="CASE-B", shared=True)

            with contextlib.redirect_stdout(io.StringIO()) as output:
                exit_code = main(["cross-case-correlate", str(db_a), str(db_b)])

            self.assertEqual(exit_code, 0)
            self.assertIn("cross-case correlation", output.getvalue())
            report_path = db_a.parent / CROSS_CASE_DEFAULT_REPORT_NAME
            self.assertTrue(report_path.is_file())
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["summary"]["correlated_scope_pair_count"], 1)
            self.assertEqual(
                set(report),
                {
                    "command",
                    "profile_version",
                    "generated_at",
                    "databases",
                    "case_id_filter",
                    "scopes",
                    "summary",
                    "shared_hashes",
                    "shared_paths",
                    "shared_artifact_identifiers",
                    "correlated_scope_pairs",
                    "shared_contacts",
                    "shared_contacts_coverage",
                    "shared_contacts_sha256",
                    "commercial_claim_allowed",
                    "report_hash",
                },
            )

    def test_cli_json_output_and_output_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_a = Path(tmp_dir) / "case-a.db"
            db_b = Path(tmp_dir) / "case-b.db"
            report_path = Path(tmp_dir) / "reports" / "correlation.json"
            _build_db(db_a, case_id="CASE-A", shared=True)
            _build_db(db_b, case_id="CASE-B", shared=True)

            with contextlib.redirect_stdout(io.StringIO()) as output:
                exit_code = main(
                    [
                        "cross-case-correlate",
                        str(db_a),
                        str(db_b),
                        "--output",
                        str(report_path),
                        "--json",
                    ]
                )

            self.assertEqual(exit_code, 0)
            payload = json.loads(output.getvalue())
            self.assertEqual(payload["command"], "cross-case-correlate")
            self.assertEqual(payload["output"], str(report_path.resolve()))
            self.assertTrue(report_path.is_file())


def _import(
    connection: sqlite3.Connection, case_id: str, *, parser_version: str = "1", files: tuple[str, ...] = ("a.exe",), linked: str = "own",
    root: str = "/evidence", **evidence: str,
) -> int:
    """One import of the evidence ``/evidence``, whose files lie below ``root``: its files (all of one content), a program,
    a contact and a scanned picture per file, and one event of the first. ``linked``: the rows name their "own" file record,
    an "other" one, or "none" (then the file list does not hold the files)."""
    source = {"display_name": "PC", "source_type": "image", "original_path": "/evidence", "added_at": "", **evidence}
    number = connection.execute("SELECT COUNT(*) FROM evidence_source").fetchone()[0] + 1
    source_id = connection.execute(
        f"INSERT INTO evidence_source (citation_id, case_id, {', '.join(source)}) VALUES (?, ?, {', '.join('?' for _ in source)})",
        (f"{case_id}-SRC-{number}", case_id, *source.values()),
    ).lastrowid
    other_id = None
    if linked == "other":
        other_id = connection.execute(
            "INSERT INTO file_record (citation_id, case_id, evidence_source_id, path, normalized_path, extension) VALUES (?, ?, ?, ?, ?, '')",
            (f"{case_id}-FILE-{number}-other", case_id, source_id, f"/{case_id}/alias", f"/{case_id.lower()}/alias"),
        ).lastrowid
    file_id = None
    for position, name in enumerate(files):
        file_id = other_id if linked != "own" else connection.execute(
            "INSERT INTO file_record (citation_id, case_id, evidence_source_id, path, normalized_path, extension, mime_type, hash_sha256)"
            " VALUES (?, ?, ?, ?, ?, '.exe', ?, ?)",
            (f"{case_id}-FILE-{number}-{name}" + (f"-{position}" if name in files[:position] else ""), case_id, source_id, f"{root}/{name}", f"{root}/{name}".lower(), parser_version, SHARED_SHA256),
        ).lastrowid
        for kind, title, details in (
            ("installed-program", "VeraCrypt", {}),
            ("mobile-contact", "홍길동", {"phone_number": "010-1234-5678", "phones": ["010-9999-888*"]}),
            ("synthetic-media-image", "face.jpg", {"score": 80, "band": "high"}),
        ):
            connection.execute(
                "INSERT INTO artifact (citation_id, case_id, evidence_source_id, file_record_id, artifact_type, parser_name, parser_version,"
                " title, data_json, created_at) VALUES (?, ?, ?, ?, ?, 'fixture', ?, ?, ?, '')",
                (
                    f"{case_id}-ART-{number}-{position}-{kind}", case_id, source_id, file_id, kind, parser_version, title,
                    json.dumps({"artifact_type": kind, "path": f"{root}/{name}", "details": details}, ensure_ascii=False),
                ),
            )
    connection.execute(
        "INSERT INTO event (citation_id, case_id, evidence_source_id, file_record_id, event_type, timestamp, target)"
        " VALUES (?, ?, ?, ?, 'modified', '1970-01-01T00:00:00Z', ?)",
        (f"{case_id}-EV-{number}", case_id, source_id, file_id, f"{root}/{files[0]}"),
    )
    return int(source_id)


class ReprocessedCaseTests(unittest.TestCase):
    """What a case holds once is counted once, however often its evidence was processed."""

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.paths = [Path(temporary.name) / f"{name}.db" for name in ("a", "b")]
        for path in self.paths:
            open_case_database(path).create_case(case_id=path.stem.upper(), name=path.stem)

    @contextlib.contextmanager
    def database(self, path: Path):
        with contextlib.closing(sqlite3.connect(path)) as connection, connection:
            connection.row_factory = sqlite3.Row
            yield connection

    def counts(self) -> dict[str, int]:
        report = correlate_case_databases(self.paths)
        shared = {
            name: [entry["occurrence_count"] for entry in report[name] if entry.get("artifact_type") in (None, "installed-program")]
            for name in ("shared_hashes", "shared_paths", "shared_artifact_identifiers", "shared_contacts")
        }
        for name in shared:
            for entry in report[name]:
                self.assertEqual(entry["scope_count"], 2)
                self.assertEqual(len(entry["occurrences"]), entry["occurrence_count"])
        self.scopes = report["scopes"]
        self.coverage = report["shared_contacts_coverage"]["scopes"]
        return {name: values[0] for name, values in shared.items() if len(values) == 1}

    def test_a_case_processed_again_counts_each_record_once(self) -> None:
        for path in self.paths:
            with self.database(path) as connection:
                _import(connection, path.stem.upper())
                current = _import(connection, path.stem.upper())
                self.assertGreater(record_superseded_rows(connection, path.stem.upper(), current), 0)

        self.assertEqual(
            self.counts(), {"shared_hashes": 2, "shared_paths": 2, "shared_artifact_identifiers": 2, "shared_contacts": 2}
        )
        self.assertEqual([(row["file_record_count"], row["artifact_count"]) for row in self.scopes], [(1, 3), (1, 3)])
        self.assertEqual(
            [(row["artifact_count"], row["records_read"], row["value_count"], row["masked_value_count"]) for row in self.coverage],
            [(3, 1, 1, 1)] * 2,
        )

    def test_rows_a_newer_program_version_wrote_differently_are_still_one_record(self) -> None:
        for path in self.paths:
            with self.database(path) as connection:
                _import(connection, path.stem.upper(), files=("a.exe", "copy.exe"))
                current = _import(connection, path.stem.upper(), parser_version="2", files=("a.exe", "copy.exe"))
                record_superseded_rows(connection, path.stem.upper(), current)

        report = correlate_case_databases(self.paths)
        self.assertEqual([entry["occurrence_count"] for entry in report["shared_hashes"]], [4])
        self.assertEqual([entry["occurrence_count"] for entry in report["shared_paths"]], [2, 2])
        self.assertEqual({entry["occurrence_count"] for entry in report["shared_artifact_identifiers"]}, {4})
        self.assertEqual([entry["occurrence_count"] for entry in report["shared_contacts"]], [4])
        listed = {entry["citation_id"] for entry in report["shared_hashes"][0]["occurrences"]}
        self.assertEqual(listed, {f"{case}-FILE-2-{name}" for case in "AB" for name in ("a.exe", "copy.exe")})
        coverage = report["shared_contacts_coverage"]["scopes"]
        self.assertEqual([(row["value_count"], row["masked_value_count"]) for row in coverage], [(2, 2), (2, 2)])

    def test_a_file_only_the_earlier_import_holds_is_still_compared(self) -> None:
        for path in self.paths:
            with self.database(path) as connection:
                _import(connection, path.stem.upper(), files=("a.exe", "gone.exe"))
                current = _import(connection, path.stem.upper(), parser_version="2")
                record_superseded_rows(connection, path.stem.upper(), current)

        report = correlate_case_databases(self.paths)
        self.assertEqual([entry["occurrence_count"] for entry in report["shared_hashes"]], [4])
        self.assertEqual({entry["normalized_path"] for entry in report["shared_paths"]}, {"/evidence/a.exe", "/evidence/gone.exe"})
        self.assertEqual([entry["occurrence_count"] for entry in report["shared_contacts"]], [4])

    def test_rows_of_a_stopped_import_that_a_whole_one_replaced_are_left_out(self) -> None:
        for path in self.paths:
            with self.database(path) as connection:
                _import(connection, path.stem.upper(), files=("a.exe", "half.exe"), adapter_name="run-output-import")
                current = _import(connection, path.stem.upper(), adapter_name="run-output-import")
                connection.execute(
                    "INSERT INTO audit_event (citation_id, case_id, action, target_type, target_id, timestamp, params_json)"
                    " VALUES (?, ?, 'run.imported', 'case_record', '', '', ?)",
                    (f"{path.stem}-AUDIT", path.stem.upper(), json.dumps({"evidence_source_id": current})),
                )

        self.assertEqual(
            self.counts(), {"shared_hashes": 2, "shared_paths": 2, "shared_artifact_identifiers": 2, "shared_contacts": 2}
        )
        self.assertEqual([row["file_record_count"] for row in self.scopes], [1, 1])

    def assert_one_record_of_each(self, connection: sqlite3.Connection, case_id: str) -> None:
        media = build_synthetic_media_summary(connection, case_id)
        self.assertEqual((media["artifact_count"], media["scanned_file_count"], media["scored_file_count"]), (1, 1, 1))
        self.assertEqual(build_timezone_validation(connection, case_id)["summary"]["event_count"], 1)
        skew = build_clock_skew_analysis(connection, case_id)["summary"]
        self.assertEqual((skew["event_count"], skew["warning_count"]), (1, 1))

    def test_records_count_once_whatever_file_record_they_name(self) -> None:
        for first, second in (("own", "none"), ("none", "own"), ("own", "other"), ("none", "other")):
            for recorded in (True, False):
                with self.subTest(first=first, second=second, recorded=recorded):
                    self.setUp()
                    for path in self.paths:
                        with self.database(path) as connection:
                            _import(connection, path.stem.upper(), linked=first)
                            current = _import(connection, path.stem.upper(), linked=second)
                            if recorded:
                                self.assertGreaterEqual(record_superseded_rows(connection, path.stem.upper(), current), 4)
                            self.assert_one_record_of_each(connection, path.stem.upper())
                    counts = self.counts()
                    self.assertEqual((counts["shared_artifact_identifiers"], counts["shared_contacts"]), (2, 2))
                    self.assertEqual([row["artifact_count"] for row in self.scopes], [3, 3])
                    self.assertEqual(
                        [(row["artifact_count"], row["records_read"], row["value_count"], row["masked_value_count"]) for row in self.coverage],
                        [(3, 1, 1, 1)] * 2,
                    )

    def test_a_value_that_one_import_holds_three_times_stays_three(self) -> None:
        for path in self.paths:
            with self.database(path) as connection:
                _import(connection, path.stem.upper(), files=("a.exe",) * 3) if path is self.paths[0] else None
                current = _import(connection, path.stem.upper(), linked="none")
                record_superseded_rows(connection, path.stem.upper(), current)
                if path is self.paths[0]:
                    self.assertEqual(build_synthetic_media_summary(connection, "A")["artifact_count"], 3)

        report = correlate_case_databases(self.paths)
        for section in ("shared_artifact_identifiers", "shared_contacts"):
            self.assertEqual({entry["occurrence_count"] for entry in report[section]}, {3 + 1})
        self.assertEqual([row["masked_value_count"] for row in report["shared_contacts_coverage"]["scopes"]], [3, 1])

    def test_the_same_value_in_another_file_is_another_record(self) -> None:
        for path in self.paths:
            with self.database(path) as connection:
                _import(connection, path.stem.upper(), files=("a.exe",), linked="none")
                _import(connection, path.stem.upper(), files=("b.exe",), linked="none")
                self.assertEqual(build_synthetic_media_summary(connection, path.stem.upper())["artifact_count"], 2)
                self.assertEqual(build_clock_skew_analysis(connection, path.stem.upper())["summary"]["event_count"], 2)

        report = correlate_case_databases(self.paths)
        for section in ("shared_artifact_identifiers", "shared_contacts"):
            self.assertEqual({entry["occurrence_count"] for entry in report[section]}, {4})

    def test_two_output_folders_of_one_image_hold_the_same_records(self) -> None:
        for path in self.paths:
            with self.database(path) as connection:
                for folder in ("/out1/Stage", "/out2/Stage"):
                    _import(connection, path.stem.upper(), root=f"{folder}/{path.stem}", staged_path=f"{folder}/{path.stem}")
                self.assert_one_record_of_each(connection, path.stem.upper())

        counts = self.counts()
        self.assertEqual({name: counts[name] for name in ("shared_hashes", "shared_artifact_identifiers", "shared_contacts")}, {
            "shared_hashes": 2, "shared_artifact_identifiers": 2, "shared_contacts": 2,
        })
        self.assertEqual([(row["file_record_count"], row["artifact_count"]) for row in self.scopes], [(1, 3), (1, 3)])

    def test_a_database_named_twice_is_one_case(self) -> None:
        for path in self.paths:
            with self.database(path) as connection:
                _import(connection, path.stem.upper())

        report = correlate_case_databases([self.paths[0], *self.paths])
        self.assertEqual(report["summary"]["scope_count"], 2)
        self.assertEqual([entry["occurrence_count"] for entry in report["shared_hashes"]], [2])

    def test_a_case_with_many_records_of_a_value_does_not_push_the_other_case_out(self) -> None:
        for path, files in zip(self.paths, (250, 1), strict=True):
            with self.database(path) as connection:
                _import(connection, path.stem.upper(), files=tuple(f"{index}.exe" for index in range(files)))

        report = correlate_case_databases(self.paths)
        for section, listed in (("shared_hashes", 200), ("shared_artifact_identifiers", 200)):
            entry = report[section][0]
            self.assertEqual((entry["occurrence_count"], entry["scope_count"], len(entry["occurrences"])), (251, 2, listed))
            self.assertEqual({row["case_id"] for row in entry["occurrences"]}, {"A", "B"})
        self.assertEqual([pair["shared_entity_count"] for pair in report["correlated_scope_pairs"]], [5])

    def test_the_report_sections_count_a_row_of_two_imports_once(self) -> None:
        with self.database(self.paths[0]) as connection:
            _import(connection, "A")
            record_superseded_rows(connection, "A", _import(connection, "A"))
            media = build_synthetic_media_summary(connection, "A")
            self.assertEqual((media["artifact_count"], media["scanned_file_count"], media["high_band_count"]), (1, 1, 1))
            self.assertEqual(build_timezone_validation(connection, "A")["summary"]["event_count"], 1)
            skew = build_clock_skew_analysis(connection, "A")["summary"]
            self.assertEqual((skew["event_count"], skew["warning_count"]), (1, 1))


if __name__ == "__main__":
    unittest.main()
