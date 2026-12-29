"""The same phone number, mail address or postal address in two cases or evidences."""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from collections.abc import Iterable, Mapping
from pathlib import Path

from rapidtriage.artifacts.mobile.normalize import normalize_mobile_row
from rapidtriage.artifacts.windows.browser.form_values import browser_pii_value
from rapidtriage.cli import main
from rapidtriage.core.case_db import open_case_database
from rapidtriage.core.case_db.schema import encode_artifact_data
from rapidtriage.core.cross_case import correlate_case_databases
from rapidtriage.core.shared_contacts import (
    COMMON_MIN_RECORDS,
    MAX_CONTACT_OCCURRENCES,
    SAME_VALUE_NOTE,
    address_value,
    mail_values,
    phone_value,
)

Row = tuple[str, Mapping[str, object]]


def write_case(path: Path, case_id: str, evidences: Mapping[str, Iterable[Row]], *, with_data: bool = True) -> Path:
    """A case database whose artifact rows hold ``details`` as the run import stores them."""
    database = open_case_database(path)
    database.create_case(case_id=case_id, name=case_id)
    with database.connect() as connection:
        number = 0
        for index, (name, rows) in enumerate(evidences.items(), start=1):
            evidence = connection.execute(
                "INSERT INTO evidence_source (citation_id, case_id, display_name, source_type, original_path, added_at) VALUES (?, ?, ?, 'image', ?, '')",
                (f"{case_id}-SRC-{index}", case_id, name, f"/evidence/{name}"),
            ).lastrowid
            for artifact_type, details in rows:
                number += 1
                text = json.dumps({"artifact_type": artifact_type, "details": details}, ensure_ascii=False) if with_data else "{}"
                connection.execute(
                    "INSERT INTO artifact (citation_id, case_id, evidence_source_id, artifact_type, parser_name, data_json, created_at, data_blob, data_codec)"
                    " VALUES (?, ?, ?, ?, 'fixture', ?, '', ?, ?)",
                    (f"{case_id}-ART-{number}", case_id, evidence, artifact_type, *encode_artifact_data(text)),
                )
    return path


def contact(**row: str) -> Row:
    return "mobile-contact", normalize_mobile_row("mobile-contact", row)


def sms(address: str) -> Row:
    return "mobile-message", normalize_mobile_row("mobile-message", {"address": address, "body": "내일 봅시다", "date": "2026-01-01 10:00:00"})


def mail(sender: str, recipient: str) -> Row:
    return "email-message", {"from": sender, "to": recipient, "subject": "견적서"}


def form(field_name: str, value: str) -> Row:
    return "browser-autofill", {"field_name": field_name, **browser_pii_value(field_name, value, default_mask=True)}


class ValueRuleTests(unittest.TestCase):
    def test_phone_numbers(self) -> None:
        for text, expected in {
            "+82 10-1234-5678": "+821012345678",
            "010-1234-5678": "+821012345678",
            "01012345678": "+821012345678",
            "82-10-1234-5678": "+821012345678",
            "0082 10 1234 5678": "+821012345678",
            "+82 (0)10-1234-5678": "+821012345678",
            "０１０－１２３４－５６７８": "+821012345678",
            "\u202a010\u2011 1234 5678\u202c": "+821012345678",
            "821012345678@s.whatsapp.net": "+821012345678",
            "홍길동 (010-1234-5678)": "+821012345678",
            "02-123-4567": "+8221234567",
            "0505-1234-5678": "+8250512345678",
            "+1 555-010-9999": "+15550109999",
            "1588-1234": "15881234",
            "114": "114",
            "07700 900123": "07700900123",
            "010-1234-567": "0101234567",
            "010-1234-567*": None,
            "010-****-5678": None,
            "02-123-4567 내선 12": None,
            "000-0000-0000": None,
        }.items():
            with self.subTest(text=text):
                self.assertEqual(phone_value(text, as_written=True), expected)
        self.assertIsNone(phone_value("1588-1234", as_written=False))
        self.assertIsNone(phone_value("123456789", as_written=False))

    def test_mail_addresses(self) -> None:
        for text, expected in {
            "Kim <Min.Su@Example.COM>": ["min.su@example.com"],
            "'kim@example.com'": ["kim@example.com"],
            "ho***@example.com": [],
            "***ng@example.com": [],
            "kim@example.c*m": [],
            "kim@example.com…": [],
            "120363@g.us": [],
            "root@10.0.0.5": [],
        }.items():
            with self.subTest(text=text):
                self.assertEqual(list(mail_values(text)), expected)

    def test_postal_addresses_unify_blanks_and_commas_only(self) -> None:
        self.assertEqual(address_value("서울시 강남구,  테헤란로 123"), address_value("서울시  강남구 테헤란로 123"))
        self.assertNotEqual(address_value("서울시 강남구 테헤란로 123"), address_value("서울시 강남구 테헤란로123"))
        self.assertNotEqual(address_value("12 Main St"), address_value("12 MAIN ST"))
        for text in ("서울", "서울시 강남구", "서울시 강남구 테헤란로 1**", "12345"):
            self.assertIsNone(address_value(text), text)


class SharedContactTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)

    def compare(self, *cases: Mapping[str, Iterable[Row]], **options: object) -> dict[str, object]:
        paths = [write_case(self.base / f"{index}.db", f"CASE-{index}", rows) for index, rows in enumerate(cases)]
        return correlate_case_databases(paths, **options)  # type: ignore[arg-type]

    def test_pc_mail_and_browser_against_phone_contacts_and_sms(self) -> None:
        home = "서울시 강남구 테헤란로 123"
        report = self.compare(
            {
                "PC.E01": [
                    mail("Kim <Min.Su@example.com>", "lee@example.com, 'park@example.com'"),
                    contact(name="거래처", phone="010-1234-5678", address=home),
                    form("tel", "010-7777-0000"),
                    form("password", "010-9999-8888"),
                    form("address", home),
                    ("browser-login", {"username": "01055556666", "origin": "https://shop.example"}),
                    ("contact", {"display_name": "가려짐", "phones": ["010-1234-567*"]}),
                ]
            },
            {
                "Phone": [
                    contact(name="김민수", phone="+82 10-1234-5678", email="min.su@Example.com", address="서울시 강남구, 테헤란로 123"),
                    contact(name="이영", phone="010-7777-0000 / 010-5555-6666", address=home),
                    contact(name="다른 사람", phone="010-1234-5670"),
                    contact(name="비밀", phone="010-9999-8888"),
                    sms("01012345678"),
                ]
            },
        )
        shared = {(entry["kind"], entry["value"]): entry for entry in report["shared_contacts"]}
        self.assertEqual(
            set(shared),
            {
                ("phone", "+821012345678"),
                ("phone", "+821055556666"),
                ("mail", "min.su@example.com"),
                ("address", home),
            },
        )
        phone = shared["phone", "+821012345678"]
        self.assertEqual((phone["scope_count"], phone["evidence_count"], phone["occurrence_count"], phone["common"]), (2, 2, 3, False))
        self.assertEqual({entry["stored_value"] for entry in phone["occurrences"]}, {"010-1234-5678", "+82 10-1234-5678", "01012345678"})
        by_type = {entry["artifact_type"]: entry for entry in phone["occurrences"]}
        self.assertEqual(
            by_type["mobile-message"],
            {
                "database": str((self.base / "1.db").resolve()),
                "case_id": "CASE-1",
                "scope": "1.db:CASE-1",
                "evidence_id": "CASE-1-SRC-1",
                "evidence": "Phone",
                "citation_id": "CASE-1-ART-5",
                "artifact_type": "mobile-message",
                "field": "phone_number",
                "stored_value": "01012345678",
            },
        )
        self.assertEqual({entry["case_id"] for entry in phone["occurrences"][:2]}, {"CASE-0", "CASE-1"})
        self.assertEqual(report["summary"]["shared_contact_counts"], {"phone": 2, "mail": 1, "address": 1})
        self.assertEqual(report["shared_contacts_coverage"]["scopes"][0]["masked_value_count"], 3)
        self.assertNotIn("browser-autofill", by_type)

    def test_two_people_with_one_company_number_are_only_the_same_value(self) -> None:
        report = self.compare(
            {"A": [contact(name="김민수", phone="02-123-4567")]},
            {"B": [contact(name="이영희", phone="+82-2-123-4567")]},
        )
        [entry] = report["shared_contacts"]
        self.assertEqual((entry["kind"], entry["value"]), ("phone", "+8221234567"))
        self.assertEqual(report["shared_contacts_coverage"]["note"], SAME_VALUE_NOTE)
        self.assertNotIn("김민수", json.dumps(entry, ensure_ascii=False))

    def test_messenger_account_numbers_are_not_phone_numbers(self) -> None:
        row = "chat-message", {"service": "Telegram", "sender": "123456789"}
        self.assertEqual(self.compare({"A": [row]}, {"B": [row]})["shared_contacts"], [])

    def test_two_evidences_of_one_case_are_compared_and_two_imports_of_one_evidence_are_not(self) -> None:
        paths = [
            write_case(self.base / "a.db", "A", {"PC": [contact(phone="010-1111-2222")], "Phone": [contact(phone="010-1111-2222")]}),
            write_case(self.base / "b.db", "B", {"USB": [contact(phone="010-3333-4444")]}),
        ]
        [entry] = correlate_case_databases(paths)["shared_contacts"]
        self.assertEqual((entry["scope_count"], entry["evidence_count"]), (1, 2))
        self.assertEqual({row["evidence"] for row in entry["occurrences"]}, {"PC", "Phone"})
        with open_case_database(paths[0]).connect() as connection:
            connection.execute("UPDATE evidence_source SET original_path = '/evidence/same'")
        self.assertEqual(correlate_case_databases(paths)["shared_contacts"], [])

    def test_a_value_in_many_records_of_every_case_is_marked_and_comes_last(self) -> None:
        many = [sms("1588-1234")] * COMMON_MIN_RECORDS
        report = self.compare({"A": [*many, sms("010-1111-2222")]}, {"B": [*many, sms("010-1111-2222")]})
        self.assertEqual(
            [(entry["value"], entry["common"]) for entry in report["shared_contacts"]],
            [("+821011112222", False), ("15881234", True)],
        )

    def test_limits_hold_per_kind_and_are_told(self) -> None:
        rows = [contact(phone=f"010-1111-{index:04d}") for index in range(5)]
        busy = [sms("010-1111-0000")] * (MAX_CONTACT_OCCURRENCES + 10)
        mails = [mail("a@example.com", "b@example.com")] * 3
        report = self.compare({"A": [*rows, *busy, *mails]}, {"B": [*rows, *mails]}, max_shared=3)
        self.assertEqual(report["summary"]["shared_contact_counts"], {"phone": 3, "mail": 2, "address": 0})
        self.assertTrue(report["summary"]["shared_contacts_truncated"] and report["summary"]["truncated"])
        self.assertEqual(report["shared_contacts_coverage"]["shared_value_totals"], {"phone": 5, "mail": 2, "address": 0})
        first = report["shared_contacts"][0]
        self.assertEqual(first["occurrence_count"], MAX_CONTACT_OCCURRENCES + 12)
        self.assertLessEqual(len(first["occurrences"]), MAX_CONTACT_OCCURRENCES)
        self.assertIn("CASE-1", {entry["case_id"] for entry in first["occurrences"]})

    def test_a_case_database_without_the_values_says_so(self) -> None:
        rows = {"A": [contact(phone="010-1111-2222")]}
        new = write_case(self.base / "new.db", "NEW", rows)
        old = write_case(self.base / "old.db", "OLD", rows, with_data=False)
        files_only = write_case(self.base / "files.db", "FILES", {"A": [("prefetch-entry", {"name": "x"})]})
        report = correlate_case_databases([new, old, files_only])
        states = {row["scope"]: row for row in report["shared_contacts_coverage"]["scopes"]}
        self.assertEqual(
            {scope: row["status"] for scope, row in states.items()},
            {"new.db:NEW": "compared", "old.db:OLD": "no-record-data", "files.db:FILES": "no-contact-records"},
        )
        self.assertIn("다시 처리하면", states["old.db:OLD"]["note"])

    def test_a_masked_value_is_counted_once_per_record(self) -> None:
        profile = [{"field_name": name, **browser_pii_value(name, value)} for name, value in (
            ("street-address", "서울시 강남구 테헤란로 1"), ("address-line1", "서울시 강남구 테헤란로 1"), ("tel", "010-5555-6666"),
        )]
        rows = [
            contact(name="가", phone="010-1111-222*", email="k***@example.com"),
            ("contact", {"phone_number": "010-****-4444", "phones": ["010 **** 4444", "010-****-5555"], "email": "Lee <l***@example.com>", "emails": ["L***@example.com"]}),
            ("browser-autofill", {"address_fields": profile}),
        ]
        report = self.compare({"A": rows}, {"B": [contact(phone="010-7777-8888")]})
        self.assertEqual([row["masked_value_count"] for row in report["shared_contacts_coverage"]["scopes"]], [2 + 3 + 2, 0])

    def test_cli_tells_the_count_what_it_means_and_what_was_masked(self) -> None:
        rows = [contact(phone="010-1111-2222"), form("tel", "010-3333-4444")]
        paths = [write_case(self.base / f"{name}.db", name, {name: rows}) for name in ("a", "b")]
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["cross-case-correlate", *map(str, paths)]), 0)
        self.assertIn("전화번호 1건", output.getvalue())
        self.assertIn("가려서 저장된 값은 비교하지 않습니다: 2개", output.getvalue())
        self.assertIn(SAME_VALUE_NOTE, output.getvalue())


if __name__ == "__main__":
    unittest.main()
