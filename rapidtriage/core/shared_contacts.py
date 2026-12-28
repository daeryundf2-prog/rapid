"""The same phone number, mail address or postal address in the records of two or more evidences.

Reads the artifact rows of case databases (contacts, calls, messages, mails, accounts, browser forms) and keeps
every value in a private SQLite file that disappears with the connection, so memory does not grow with the rows.
:func:`.cross_device.group_shared_indicators` then groups the values that stand in at least two evidences.

An equal value is an equal value: nothing here says that two records belong to one person.
"""

from __future__ import annotations

import json
import re
import sqlite3
import unicodedata
import zlib
from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from itertools import chain, zip_longest

from .case_db.base import CaseDatabaseError
from .case_db.helpers import SHARED_DETAILS_KEY
from .case_db.schema import (
    artifact_data_select_sql,
    artifact_row_data_json,
    list_tables,
)
from .case_db.superseded import EvidenceImports, whole_imports_sql
from .cross_device import group_shared_indicators
from .derived.engine import family_plans, iter_items, read_key
from .derived.normalize import EMAIL, clean, person_key, phone_e164
from .evidence_text import plain_text
from .triage_rules.catalog import load_catalog

__all__ = [
    "CONTACT_KINDS", "SAME_VALUE_NOTE", "ContactComparison", "address_value", "count_imports_once", "mail_values",
    "open_temporary_store", "phone_value",
]  # fmt: skip

CONTACT_KINDS = ("phone", "mail", "address")
MAX_CONTACT_OCCURRENCES = 50
"""Occurrences listed per value, shared evenly between its evidences; ``occurrence_count`` counts all."""
COMMON_MIN_RECORDS = 20
"""A value with at least this many records in every compared case is marked ``common``."""
SAME_VALUE_NOTE = "같은 값이 양쪽 기록에 있다는 뜻입니다. 같은 사람이라는 뜻은 아닙니다."
NOT_COMPARED = (
    "메시지와 메일의 본문, 문서와 파일 안에 적힌 번호와 주소",
    "가려서 저장된 값(브라우저에 입력한 양식 값, 별표 등으로 가려진 번호와 주소)",
    "끝이 잘린 값",
    "내선 번호가 붙은 전화번호와 글자가 섞인 전화번호",
    "표기가 다른 우편 주소(빈칸과 쉼표만 맞춰 봅니다)",
    "휴대폰 내보내기의 연락처와 위치 기록 밖에 있는 우편 주소",
)

_CACHE_KIB = 32 * 1024
_BATCH_ROWS = 5_000
_STORED_CHARS = 200
_CONTACT_FIELDS = (
    "phone_number", "phone", "phones", "email", "emails", "counterpart", "participants", "account_email", "account_emails",
    "account_identifier", "account_name",
)  # fmt: skip
_PHONE_FIELDS = frozenset({"phone_number", "phone", "phones"})
_PARTY_FIELDS = frozenset({"counterpart", "participants", "sender", "recipient"})
_NUMBER_RECORDS = frozenset({"mobile-call", "phone-link-call", "phone-link-message"})
"""Records whose parties are telephone numbers; in other messengers a bare run of digits can be an account number."""
_TEXT_MESSAGE_SERVICES = frozenset({"", "sms", "mms", "sms/mms", "rcs", "imessage", "messages"})
_EXPORT_FIELDS = {
    "mobile-contact": re.compile(r"phone|mobile|^tel|전화|휴대|mail|메일|address|주소"),
    "mobile-location": re.compile(r"^(?:address|주소)$"),
}
_FORM_FAMILY = "browser-autofill"
# WHY: evidence of a contact can be in these masked values; "secret-field-name" covers passwords, card and resident numbers.
_FORM_MASK_REASONS = frozenset({"personal-field-name", "personal-value-pattern", "form-input-default"})

_MASK = re.compile(r"[*＊•●○…]|\.{3}")
_BESIDE_MAIL = re.compile(r"[\w@*＊•●○…-]")
_DASH = re.compile(r"[\u2010-\u2015\u2212]")
_WHATSAPP = re.compile(r"(\d{7,15})@(?:s\.whatsapp\.net|c\.us)", re.IGNORECASE)
_NOT_MAIL_DOMAIN = re.compile(r"(?:@s\.whatsapp\.net|@[a-z]\.us|@lid|@broadcast|\.\d[^.]*)$", re.IGNORECASE)
_NUMBER = re.compile(r"\+?[\d\s().-]{3,30}", re.ASCII)
_BRACKETED_NUMBER = re.compile(r"[^\d+]*[<(]\s*(\+?[\d\s.-]{7,24})\s*[>)]\s*", re.ASCII)
# WHY: format of the Korean number plan (전기통신번호관리세칙): 010 and the old 01x mobiles, 02 and the area codes 031-064,
# 050x personal, 060, 070 and 080 numbers. Only these are read as Korean when no country is written.
_KOREAN_NUMBER = re.compile(
    r"010\d{8}|01[16-9]\d{7,8}|02\d{7,8}|0(?:3[1-3]|4[1-4]|5[1-5]|6[1-4])\d{7,8}|050\d{8,9}|0[68]0\d{7,8}|070\d{8}"
)
# WHY: most event-log artifacts name an account without a mail address or a mobile number; these need no JSON reading.
_ACCOUNT_VALUE = re.compile(r"@|\+\d[\d ().-]{6}|(?<![\w.-])(?:01[016-9]|8210)[\d ().-]{7}")


def _plain(text: str) -> str:
    """Digits, signs and dashes in their ASCII form, without the direction marks some phones store around a number."""
    if text.isascii():
        return text.strip()
    plain = _DASH.sub("-", unicodedata.normalize("NFKC", text))
    return "".join(ch for ch in plain if unicodedata.category(ch) != "Cf").strip()


def _korean(national: str) -> str | None:
    return phone_e164(f"+82{national[1:]}") if _KOREAN_NUMBER.fullmatch(national) else None


def phone_value(text: str, *, as_written: bool) -> str | None:
    """The comparison form of a phone number, or ``None``.

    ``+<country>`` stays as it is. ``0…`` numbers of the Korean number plan, ``0082…`` and the 12 digits ``8210…`` get
    ``+82``. Any other number (short, service, no country) is only its digits, and only with ``as_written``.
    """
    text = re.sub(r"^(?:tel|sms|smsto):", "", _plain(text), flags=re.IGNORECASE)
    whatsapp = _WHATSAPP.fullmatch(text)
    if whatsapp:
        # WHY: format of a WhatsApp JID: the number with its country code, without "+".
        text = f"+{whatsapp[1]}"
    bracketed = None if _NUMBER.fullmatch(text) else _BRACKETED_NUMBER.fullmatch(text)
    if bracketed:
        text = bracketed[1].strip()
    if not _NUMBER.fullmatch(text):
        return None
    digits = re.sub(r"\D", "", text)
    if text.startswith("+"):
        # WHY: the formats "+82 (0)10-1234-5678" and "+82 010-1234-5678" keep the national 0 behind the country code.
        return (_korean(digits[2:]) if digits.startswith("820") else None) or phone_e164(text)
    national = digits
    if digits.startswith("0082"):
        national = f"0{digits[4:].removeprefix('0')}"
    elif digits.startswith("8210") and len(digits) == 12:
        national = f"0{digits[2:]}"
    korean = _korean(national)
    if korean or not as_written:
        return korean
    return digits if 3 <= len(digits) <= 15 and len(set(digits)) > 1 else None


def mail_values(text: str) -> Iterator[str]:
    """The mail addresses of a text in lower case (domain and local part); one that is masked or cut is left out."""
    for match in EMAIL.finditer(text):
        before, after = text[: match.start()][-1:], text[match.end() :]
        if _BESIDE_MAIL.match(before) or _BESIDE_MAIL.match(after) or after.startswith("..."):
            continue
        address = match.group().strip("'")
        if not address.startswith("@") and not _NOT_MAIL_DOMAIN.search(address):
            yield person_key(address)


def address_value(text: str) -> str | None:
    """A postal address with each run of blanks and commas as one blank; needs a word, a number and two parts."""
    if _MASK.search(text):
        return None
    joined = re.sub(r"[\s,，、]+", " ", text).strip()
    if " " not in joined or not re.search(r"\d", joined) or not re.search(r"[^\W\d_]", joined):
        return None
    return joined


@dataclass(frozen=True)
class _Field:
    name: str
    semantic: str


@dataclass(frozen=True)
class _TypePlan:
    fields: tuple[_Field, ...]
    accounts_only: bool
    form: bool


@dataclass
class _CaseCount:
    scope: str
    artifact_rows: int = 0
    records_read: int = 0
    records_without_data: int = 0
    values: int = 0
    masked_values: int = 0
    evidences: set[int] = field(default_factory=set)

    def row(self) -> dict[str, object]:
        if self.values:
            status, note = "compared", ""
        elif not self.records_read:
            status, note = "no-contact-records", "이 케이스 DB에는 연락처, 통화, 메시지, 메일, 계정 기록이 없습니다."
        elif self.records_without_data == self.records_read:
            status = "no-record-data"
            note = "이 케이스 DB에는 기록의 상세 값이 없어 번호와 주소를 비교하지 못했습니다. 증거를 다시 처리하면 비교할 수 있습니다."
        else:
            status, note = "no-values", "이 케이스 DB의 기록에는 비교할 전화번호, 메일 주소, 우편 주소가 없습니다."
        return {
            "scope": self.scope,
            "status": status,
            "note": note,
            "evidence_count": len(self.evidences),
            "artifact_count": self.artifact_rows,
            "records_read": self.records_read,
            "records_without_data": self.records_without_data,
            "value_count": self.values,
            "masked_value_count": self.masked_values,
        }


def _type_plans() -> tuple[object, dict[str, tuple[_Field, ...]]]:
    catalog = load_catalog()
    plans: dict[str, tuple[_Field, ...]] = {}
    for family, plan in family_plans(catalog).items():
        people = [column for column in plan.columns if column.table == "people"]
        if not people:
            continue
        fields = {name: _Field(name, "person") for name in _CONTACT_FIELDS}
        for column in people:
            for name in column.candidates:
                fields.setdefault(name, _Field(name, column.semantic))
        plans[family] = tuple(fields.values())
    return catalog, plans


def _details(text: str) -> Mapping[str, object]:
    data = json.loads(text) if text else {}
    if not isinstance(data, Mapping):
        return {}
    shared, own = data.get(SHARED_DETAILS_KEY), data.get("details")
    return {**(shared if isinstance(shared, Mapping) else {}), **(own if isinstance(own, Mapping) else {})}


def open_temporary_store(schema: str) -> sqlite3.Connection:
    """A private SQLite database for rows that may not fit into memory."""
    # WHY: SQLite keeps a database without a name in a temporary file and deletes it when the connection closes.
    store = sqlite3.connect("", isolation_level=None)
    store.executescript(
        f"PRAGMA cache_size = -{_CACHE_KIB}; PRAGMA temp_store = FILE; PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF; {schema}"
    )
    return store


def count_imports_once(store: sqlite3.Connection, table: str, scope: int, columns: str) -> int:
    """Leave each record that several imports of one evidence gave once, from the latest of them; how many went.

    Records are the same when ``columns`` are. A value that one import holds three times and another once stays three times.
    """
    return store.execute(
        f"""
        DELETE FROM {table} WHERE rowid IN (
            SELECT id FROM (
                SELECT id, ROW_NUMBER() OVER (PARTITION BY evidence, {columns}, nth ORDER BY source DESC) AS place FROM (
                    SELECT rowid AS id, evidence, source, {columns},
                           ROW_NUMBER() OVER (PARTITION BY evidence, source, {columns} ORDER BY rowid) AS nth
                    FROM {table} WHERE scope = ? AND source IS NOT NULL
                )
            ) WHERE place > 1
        )
        """,
        (scope,),
    ).rowcount


class ContactComparison:
    """Collects the values of each case (:meth:`read_case`), then gives the shared ones (:meth:`result`)."""

    def __init__(self, check_cancel: Callable[[], None] = lambda: None) -> None:
        self._check_cancel = check_cancel
        self._catalog, self._plans = _type_plans()
        self._types: dict[str, _TypePlan | None] = {}
        self._evidences: list[dict[str, object]] = []
        self._cases: list[_CaseCount] = []
        self._store = open_temporary_store(
            """
            CREATE TABLE seen (
                kind TEXT, value TEXT, scope INTEGER, evidence INTEGER, citation TEXT, artifact_type TEXT,
                field TEXT, stored TEXT, source INTEGER, place TEXT
            );
            CREATE TABLE masked (value TEXT, scope INTEGER, evidence INTEGER, artifact_type TEXT, source INTEGER, place TEXT);
            """
        )

    def close(self) -> None:
        self._store.close()

    def _plan(self, artifact_type: str) -> _TypePlan | None:
        if artifact_type not in self._types:
            family = self._catalog.family_for(artifact_type)  # type: ignore[attr-defined]
            fields = self._plans.get(family or "", ())
            form = family == _FORM_FAMILY
            accounts_only = all(item.semantic == "account" for item in fields if item.name not in _CONTACT_FIELDS)
            self._types[artifact_type] = _TypePlan(fields, accounts_only, form) if fields or form else None
        return self._types[artifact_type]

    def _evidence_numbers(self, connection: sqlite3.Connection, scope: Mapping[str, str]) -> dict[object, int]:
        """Number of each evidence source; two imports of one evidence path are one evidence."""
        numbers: dict[object, int] = {}
        by_path: dict[str, int] = {}
        rows = (
            connection.execute(
                "SELECT id, citation_id, display_name, original_path FROM evidence_source WHERE case_id = ? ORDER BY id", (scope["case_id"],)
            ).fetchall()
            if "evidence_source" in list_tables(connection)
            else []
        )
        for row in [*rows, None]:
            path = str(row["original_path"] or f"#{row['id']}") if row is not None else ""
            if path not in by_path:
                by_path[path] = len(self._evidences)
                self._evidences.append(
                    {
                        **scope,
                        "evidence_id": str(row["citation_id"]) if row is not None else "",
                        "evidence": str(row["display_name"]) if row is not None else "",
                    }
                )
            numbers[row["id"] if row is not None else None] = by_path[path]
        return numbers

    def read_case(self, connection: sqlite3.Connection, scope: Mapping[str, str], artifact_rows: int) -> None:
        """Read one case, which holds ``artifact_rows`` artifact records."""
        if any(case.scope == scope["scope"] for case in self._cases):
            return
        case_id = scope["case_id"]
        count = _CaseCount(scope["scope"], artifact_rows)
        number = len(self._cases)
        self._cases.append(count)
        evidences = self._evidence_numbers(connection, scope)
        imports = EvidenceImports(connection, case_id)
        whole, params = whole_imports_sql(connection, case_id, "artifact")
        types = connection.execute(f"SELECT DISTINCT artifact_type FROM artifact WHERE case_id = ?{whole}", (case_id, *params)).fetchall()
        data = artifact_data_select_sql(connection)
        linked = "(SELECT normalized_path FROM file_record WHERE file_record.id = artifact.file_record_id) AS linked_file"
        seen: list[tuple[object, ...]] = []
        masked: list[tuple[object, ...]] = []
        read: Counter[tuple[int, str, object]] = Counter()
        bare: Counter[tuple[int, str, object]] = Counter()
        rows_read = 0
        for artifact_type in sorted(str(row[0]) for row in types):
            plan = self._plan(artifact_type)
            if plan is None:
                continue
            for row in connection.execute(
                f"SELECT citation_id, evidence_source_id, {linked}, {data} FROM artifact"
                f" WHERE case_id = ? AND artifact_type = ?{whole} ORDER BY id",
                (case_id, artifact_type, *params),
            ):
                rows_read += 1
                if rows_read % _BATCH_ROWS == 0:
                    self._check_cancel()
                evidence = evidences.get(row["evidence_source_id"], evidences[None])
                reading = (evidence, artifact_type, row["evidence_source_id"])
                read[reading] += 1
                try:
                    text = artifact_row_data_json(row)
                    if plan.accounts_only and not plan.form and len(text) > 2 and not _ACCOUNT_VALUE.search(text):
                        continue
                    details = _details(text)
                except (ValueError, zlib.error, CaseDatabaseError):
                    details = {}
                if not details:
                    bare[reading] += 1
                    continue
                source = (number, evidence, str(row["citation_id"]), artifact_type)
                imported = (row["evidence_source_id"], imports.artifact_place(row, text) if imports else "")
                found, hidden = self._row_values(artifact_type, plan, details)
                if found:
                    count.evidences.add(evidence)
                    count.values += len(found)
                    seen.extend((kind, value, *source, name, stored, *imported) for (kind, value), (name, stored) in found.items())
                count.masked_values += len(hidden)
                masked.extend((value, number, evidence, artifact_type, *imported) for value in hidden)
                if len(seen) + len(masked) >= _BATCH_ROWS:
                    self._save(seen, masked)
        self._save(seen, masked)
        count.records_read = sum(_per_evidence(read, read, max))
        count.records_without_data = sum(_per_evidence(read, bare, min))
        if imports:
            count.values -= count_imports_once(self._store, "seen", number, "kind, value, artifact_type, place")
            count.masked_values -= count_imports_once(self._store, "masked", number, "value, artifact_type, place")

    def _save(self, seen: list[tuple[object, ...]], masked: list[tuple[object, ...]]) -> None:
        self._store.execute("BEGIN")
        self._store.executemany("INSERT INTO seen VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", seen)
        self._store.executemany("INSERT INTO masked VALUES (?, ?, ?, ?, ?, ?)", masked)
        self._store.execute("COMMIT")
        seen.clear()
        masked.clear()

    def _row_values(
        self, artifact_type: str, plan: _TypePlan, details: Mapping[str, object]
    ) -> tuple[dict[tuple[str, str], tuple[str, str]], set[str]]:
        """The values of one record, and its masked ones; a value in two fields of the record is one value."""
        found: dict[tuple[str, str], tuple[str, str]] = {}
        masked = _masked_form_values(details) if plan.form else set()
        numbers = artifact_type in _NUMBER_RECORDS or (
            artifact_type == "mobile-message" and str(details.get("service") or "").strip().lower() in _TEXT_MESSAGE_SERVICES
        )
        for item in plan.fields:
            value = read_key(details, item.name)
            if value in (None, "", []):
                continue
            as_written = item.name in _PHONE_FIELDS or (numbers and item.name in _PARTY_FIELDS)
            for text in _texts(value, item.semantic, split=as_written):
                self._add(found, masked, item.name, text, as_written=as_written, account=item.semantic == "account")
        exported, raw = _EXPORT_FIELDS.get(artifact_type), details.get("raw")
        if exported and isinstance(raw, Mapping):
            for name, value in raw.items():
                if not exported.search(str(name)):
                    continue
                mail = re.search(r"mail|메일", str(name)) is not None
                postal = not mail and re.search(r"address|주소", str(name)) is not None
                number = not mail and not postal
                for text in _texts(value, "person", split=number):
                    known = self._add(found, masked, f"raw.{name}", text, as_written=number, account=False)
                    address = address_value(text) if postal and not known else None
                    if address:
                        found.setdefault(("address", address), (f"raw.{name}", text[:_STORED_CHARS]))
        return found, masked

    def _add(
        self,
        found: dict[tuple[str, str], tuple[str, str]],
        masked: set[str],
        name: str,
        text: str,
        *,
        as_written: bool,
        account: bool,
    ) -> bool:
        known = False
        if "@" in text:
            for value in mail_values(text):
                found.setdefault(("mail", value), (name, text if len(text) <= _STORED_CHARS else value))
                known = True
        if not known and any(ch.isdigit() for ch in text):
            number = phone_value(text, as_written=as_written)
            if number and not (account and number.startswith("+82") and not number.startswith("+821")):
                found.setdefault(("phone", number), (name, text[:_STORED_CHARS]))
                known = True
        if not known and _MASK.search(text) and ("@" in text or as_written):
            masked.update(_masked_values(text))
        return known

    def _pick_shared(self, limit: int) -> dict[str, int]:
        """Rank the values of two or more evidences into ``picked``, common ones last and ``limit`` of each kind; returns how many there are."""
        self._store.execute(
            """
            CREATE TABLE shared AS
            WITH per_evidence AS (
                SELECT kind, value, scope, evidence, COUNT(*) AS records FROM seen GROUP BY kind, value, scope, evidence
            ), per_scope AS (
                SELECT kind, value, scope, COUNT(*) AS evidences, SUM(records) AS records FROM per_evidence GROUP BY kind, value, scope
            )
            SELECT kind, value, COUNT(*) AS scopes, SUM(evidences) AS evidences, SUM(records) AS records,
                   COUNT(*) = :cases AND MIN(records) >= :common AS common
            FROM per_scope GROUP BY kind, value HAVING SUM(evidences) >= 2
            """,
            {"cases": len(self._cases), "common": COMMON_MIN_RECORDS},
        )
        self._store.execute(
            "CREATE TABLE picked (kind TEXT, value TEXT, place INTEGER, scopes INTEGER, evidences INTEGER, common INTEGER, PRIMARY KEY (kind, value)) WITHOUT ROWID"
        )
        self._store.execute(
            """
            INSERT INTO picked
            SELECT kind, value, ROW_NUMBER() OVER (ORDER BY common, scopes DESC, evidences DESC, records DESC, kind, value), scopes, evidences, common
            FROM (
                SELECT *, ROW_NUMBER() OVER (PARTITION BY kind ORDER BY common, scopes DESC, evidences DESC, records DESC, value) AS nth FROM shared
            ) WHERE nth <= ?
            """,
            (limit,),
        )
        return {**dict.fromkeys(CONTACT_KINDS, 0), **dict(self._store.execute("SELECT kind, COUNT(*) FROM shared GROUP BY kind"))}

    def _entries(self) -> list[dict[str, object]]:
        """The picked values as one indicator list per evidence, the input of ``group_shared_indicators``."""
        entries: dict[int, dict[tuple[str, str], dict[str, object]]] = {}
        for evidence, kind, value, citation, artifact_type, name, stored, records in self._store.execute(
            """
            SELECT evidence, kind, value, citation, artifact_type, field, stored, records FROM (
                SELECT s.*, p.place, p.evidences,
                       ROW_NUMBER() OVER (PARTITION BY p.place, s.evidence ORDER BY s.rowid) AS nth,
                       COUNT(*) OVER (PARTITION BY p.place, s.evidence) AS records
                FROM seen s CROSS JOIN picked p ON p.kind = s.kind AND p.value = s.value
            ) WHERE nth <= MAX(1, ? / evidences) ORDER BY evidence, place, nth
            """,
            (MAX_CONTACT_OCCURRENCES,),
        ):
            indicator = entries.setdefault(evidence, {}).setdefault(
                (kind, value), {"type": kind, "value": value, "count": records, "sources": []}
            )
            indicator["sources"].append(  # type: ignore[attr-defined]
                {"citation_id": citation, "artifact_type": artifact_type, "field": name, "stored_value": stored}
            )
        return [{"run_id": str(evidence), "indicators": list(indicators.values())} for evidence, indicators in sorted(entries.items())]

    def result(self, limit: int) -> tuple[list[dict[str, object]], bool, dict[str, object]]:
        """``(shared values, at most ``limit`` of each kind; whether that cut them; what was and was not compared)``."""
        totals = self._pick_shared(limit)
        picked = {(row[0], row[1]): row[2:] for row in self._store.execute("SELECT kind, value, place, scopes, evidences, common FROM picked")}
        _devices, groups = group_shared_indicators(
            self._entries(),
            max_sources_per_sighting=MAX_CONTACT_OCCURRENCES,
            source_fields=("citation_id", "artifact_type", "field", "stored_value"),
        )
        shared: list[tuple[int, dict[str, object]]] = []
        for group in groups:
            place, scopes, evidences, common = picked[(group["type"], group["value"])]
            by_evidence = [
                [{**self._evidences[int(sighting["run_id"])], **source} for source in sighting["sources"]] for sighting in group["sightings"]
            ]
            occurrences = [entry for entry in chain.from_iterable(zip_longest(*by_evidence)) if entry is not None]
            shared.append(
                (
                    place,
                    {
                        "kind": group["type"],
                        "value": group["value"],
                        "common": bool(common),
                        "occurrences": occurrences[:MAX_CONTACT_OCCURRENCES],
                        "occurrence_count": group["total_count"],
                        "scope_count": scopes,
                        "evidence_count": evidences,
                    },
                )
            )
        shared.sort(key=lambda item: item[0])
        coverage = {
            "note": SAME_VALUE_NOTE,
            "shared_value_total": sum(totals.values()),
            "shared_value_totals": totals,
            "common_min_records_per_case": COMMON_MIN_RECORDS,
            "max_occurrences_per_value": MAX_CONTACT_OCCURRENCES,
            "scopes": sorted((case.row() for case in self._cases), key=lambda row: str(row["scope"])),
            "not_compared": list(NOT_COMPARED),
        }
        return [entry for _place, entry in shared], max(totals.values()) > limit, coverage


def _texts(value: object, semantic: str, *, split: bool) -> Iterator[str]:
    for item in iter_items(value, semantic):
        # WHY: format of phone exports: they write several numbers of one contact into one cell, parted by ";", ",", "/" or a line break.
        parts = re.split(r"[;,/\r\n|]", str(item)) if split and "@" not in str(item) else [item]
        for part in parts:
            text = clean(part, max_chars=None)
            if text:
                yield plain_text(text)


def _per_evidence(
    read: Counter[tuple[int, str, object]], counted: Counter[tuple[int, str, object]], pick: Callable[[list[int]], int]
) -> Iterator[int]:
    """Of each type of record in an evidence, the largest or the smallest (``pick``) number that one import of it ``counted``."""
    numbers: dict[tuple[int, str], list[int]] = {}
    for evidence, artifact_type, source_id in read:
        numbers.setdefault((evidence, artifact_type), []).append(counted[evidence, artifact_type, source_id])
    return map(pick, numbers.values())


def _masked_values(text: str) -> set[str]:
    """The masked values of a field without blanks, dashes, brackets and letter case, so that two spellings are one value."""
    parts = [part for part in re.split(r"[\s<>,;]+", text) if "@" in part and _MASK.search(part)] or [text]
    return {re.sub(r"[\s()-]", "", part).casefold() for part in parts}


def _masked_form_values(details: Mapping[str, object]) -> set[str]:
    fields = details.get("address_fields")
    rows = (details, *(fields if isinstance(fields, list) else ()))
    return {
        str(row.get("value_sha256") or f"#{position}")
        for position, row in enumerate(rows)
        if isinstance(row, Mapping) and row.get("mask_reason") in _FORM_MASK_REASONS
    }
