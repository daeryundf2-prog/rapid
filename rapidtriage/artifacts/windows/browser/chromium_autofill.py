"""Chromium saved login, autofill, card and address rows."""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from contextlib import suppress
from pathlib import Path

from ....core.models import ArtifactRecord
from .form_values import BROWSER_MASKED_PREVIEW, browser_pii_value
from .row_records import BrowserRowContext, browser_row_record
from .values import (
    browser_flag,
    browser_int,
    chromium_time_to_iso,
    column_or_null,
    column_presence,
    select_columns,
    sqlite_table_columns,
    sqlite_table_exists,
    unix_seconds_to_iso,
    webkit_micros_to_iso,
)

CHROMIUM_ADDRESS_TOKEN_TYPES = {
    3: "NAME_FIRST",
    4: "NAME_MIDDLE",
    5: "NAME_LAST",
    7: "NAME_FULL",
    9: "EMAIL_ADDRESS",
    14: "PHONE_HOME_WHOLE_NUMBER",
    30: "ADDRESS_HOME_LINE1",
    31: "ADDRESS_HOME_LINE2",
    32: "ADDRESS_HOME_APT_NUM",
    33: "ADDRESS_HOME_CITY",
    34: "ADDRESS_HOME_STATE",
    35: "ADDRESS_HOME_ZIP",
    36: "ADDRESS_HOME_COUNTRY",
    60: "COMPANY_NAME",
    77: "ADDRESS_HOME_STREET_ADDRESS",
    79: "ADDRESS_HOME_SORTING_CODE",
    81: "ADDRESS_HOME_DEPENDENT_LOCALITY",
}


def _use_count(value: object) -> int | None:
    count = browser_int(value)
    return count if count is not None and count >= 0 else None


def chromium_login_reader(context: BrowserRowContext):
    def reader(connection: sqlite3.Connection, source: Path) -> list[ArtifactRecord]:
        if not sqlite_table_exists(connection, "logins"):
            return []
        columns = sqlite_table_columns(connection, "logins")
        wanted = (
            "origin_url", "action_url", "username_element", "username_value", "password_element", "signon_realm",
            "date_created", "blacklisted_by_user", "scheme", "password_type", "times_used", "display_name",
            "federation_url", "date_last_used", "date_password_modified", "date_synced",
        )
        select = ", ".join(column_or_null(columns, name) for name in wanted)
        password = column_presence(columns, "password_value")
        row_id = "id" if "id" in columns else "rowid"
        records = []
        for row in connection.execute(f"SELECT {row_id} AS source_rowid, {select}, {password} AS password_stored FROM logins ORDER BY date_created, {row_id}"):
            created_at = chromium_time_to_iso(row["date_created"])
            records.append(
                browser_row_record(
                    context,
                    "browser-login",
                    source,
                    timestamp=created_at,
                    timestamp_kind="created",
                    source_table="logins",
                    source_row_id=browser_int(row["source_rowid"]),
                    fields={
                        "origin": str(row["origin_url"] or ""),
                        "action_url": str(row["action_url"] or ""),
                        "signon_realm": str(row["signon_realm"] or ""),
                        "username": str(row["username_value"] or ""),
                        "username_element": str(row["username_element"] or ""),
                        "password_element": str(row["password_element"] or ""),
                        "display_name": str(row["display_name"] or ""),
                        "federation_url": str(row["federation_url"] or ""),
                        "date_created": created_at,
                        "date_last_used": webkit_micros_to_iso(row["date_last_used"]),
                        "date_password_modified": webkit_micros_to_iso(row["date_password_modified"]),
                        "date_synced": webkit_micros_to_iso(row["date_synced"]),
                        "times_used": _use_count(row["times_used"]),
                        "blacklisted_by_user": browser_flag(row["blacklisted_by_user"]),
                        "scheme": browser_int(row["scheme"]),
                        "password_type": browser_int(row["password_type"]),
                        "password_stored": browser_flag(row["password_stored"]),
                        "password_policy": "비밀번호 값은 수집·복호화하지 않음(저장 여부만 기록)",
                    },
                )
            )
        return records

    return reader


def chromium_web_data_reader(context: BrowserRowContext):
    def reader(connection: sqlite3.Connection, source: Path) -> list[ArtifactRecord]:
        return [
            *chromium_autofill_rows(context, connection, source),
            *edge_autofill_rows(context, connection, source),
            *chromium_credit_card_rows(context, connection, source),
            *chromium_address_rows(context, connection, source),
        ]

    return reader


def chromium_autofill_rows(context: BrowserRowContext, connection: sqlite3.Connection, source: Path) -> list[ArtifactRecord]:
    if not sqlite_table_exists(connection, "autofill"):
        return []
    records: list[ArtifactRecord] = []
    select = select_columns(connection, "autofill", ("name", "value", "count", "date_created", "date_last_used"))
    for row in connection.execute(f"SELECT rowid AS source_rowid, {select} FROM autofill ORDER BY date_created, rowid"):
        created_at = unix_seconds_to_iso(row["date_created"])
        name = str(row["name"] or "")
        records.append(
            browser_row_record(
                context,
                "browser-autofill",
                source,
                timestamp=created_at,
                timestamp_kind="created",
                source_table="autofill",
                source_row_id=browser_int(row["source_rowid"]),
                fields={
                    "field_name": name,
                    **browser_pii_value(name, row["value"], default_mask=True),
                    "use_count": _use_count(row["count"]),
                    "date_created": created_at,
                    "date_last_used": unix_seconds_to_iso(row["date_last_used"]),
                },
            )
        )
    return records


def edge_autofill_rows(context: BrowserRowContext, connection: sqlite3.Connection, source: Path) -> list[ArtifactRecord]:
    if not sqlite_table_exists(connection, "autofill_edge_field_values"):
        return []
    # Edge keeps per-form-field autofill values in its own tables; the
    # human label comes from autofill_edge_field_client_info.
    labels: dict[str, tuple[str, str]] = {}
    if sqlite_table_exists(connection, "autofill_edge_field_client_info"):
        info_select = select_columns(connection, "autofill_edge_field_client_info", ("field_id", "label", "domain_value"))
        for row in connection.execute(f"SELECT {info_select} FROM autofill_edge_field_client_info"):
            labels[str(row["field_id"] or "")] = (str(row["label"] or ""), str(row["domain_value"] or ""))
    select = select_columns(
        connection, "autofill_edge_field_values", ("field_id", "value", "count", "date_created", "date_last_used", "is_masked")
    )
    records: list[ArtifactRecord] = []
    for row in connection.execute(f"SELECT rowid AS source_rowid, {select} FROM autofill_edge_field_values ORDER BY date_created, rowid"):
        field_id = str(row["field_id"] or "")
        label, domain = labels.get(field_id, ("", ""))
        created_at = unix_seconds_to_iso(row["date_created"])
        value = browser_pii_value(label or field_id, row["value"], default_mask=True)
        if row["is_masked"] and not value["value_masked"]:
            value.update({"value_preview": BROWSER_MASKED_PREVIEW, "value_masked": True, "value_truncated": False, "mask_reason": "browser-masked-flag"})
        records.append(
            browser_row_record(
                context,
                "browser-autofill",
                source,
                timestamp=created_at,
                timestamp_kind="created",
                source_table="autofill_edge_field_values",
                source_row_id=browser_int(row["source_rowid"]),
                fields={
                    "field_name": label,
                    "field_id": field_id,
                    "domain": domain,
                    **value,
                    "use_count": _use_count(row["count"]),
                    "date_created": created_at,
                    "date_last_used": unix_seconds_to_iso(row["date_last_used"]),
                    "browser_masked_flag": bool(row["is_masked"]),
                },
            )
        )
    return records


def chromium_credit_card_rows(context: BrowserRowContext, connection: sqlite3.Connection, source: Path) -> list[ArtifactRecord]:
    last_four_by_id: dict[str, str] = {}
    if sqlite_table_exists(connection, "masked_credit_cards"):
        columns = sqlite_table_columns(connection, "masked_credit_cards")
        if "id" in columns and "last_four" in columns:
            for row in connection.execute("SELECT id, last_four FROM masked_credit_cards"):
                last_four_by_id[str(row["id"])] = str(row["last_four"] or "")
    records = chromium_local_card_rows(context, connection, source, last_four_by_id)
    return [*records, *chromium_server_card_rows(context, connection, source, {str(record.details["guid"]) for record in records})]


def chromium_local_card_rows(
    context: BrowserRowContext, connection: sqlite3.Connection, source: Path, last_four_by_id: Mapping[str, str]
) -> list[ArtifactRecord]:
    if not sqlite_table_exists(connection, "credit_cards"):
        return []
    columns = sqlite_table_columns(connection, "credit_cards")
    wanted = ("guid", "name_on_card", "expiration_month", "expiration_year", "date_modified", "origin", "use_count", "use_date", "nickname", "billing_address_id")
    select = ", ".join(column_or_null(columns, name) for name in wanted)
    number = column_presence(columns, "card_number_encrypted")
    records: list[ArtifactRecord] = []
    for row in connection.execute(f"SELECT rowid AS source_rowid, {select}, {number} AS number_stored FROM credit_cards ORDER BY rowid"):
        last_four = last_four_by_id.get(str(row["guid"]), "")
        modified_at = unix_seconds_to_iso(row["date_modified"])
        records.append(
            browser_row_record(
                context,
                "browser-credit-card",
                source,
                timestamp=modified_at,
                timestamp_kind="modified",
                source_table="credit_cards",
                source_row_id=browser_int(row["source_rowid"]),
                fields={
                    "guid": str(row["guid"] or ""),
                    "name_on_card": browser_pii_value("holder_name", row["name_on_card"], default_mask=True)["value_preview"],
                    "nickname": str(row["nickname"] or ""),
                    "expiration_month": browser_int(row["expiration_month"]),
                    "expiration_year": browser_int(row["expiration_year"]),
                    "card_number_masked": f"**** **** **** {last_four}" if last_four else "****",
                    "card_number_stored": browser_flag(row["number_stored"]),
                    "card_number_policy": "카드 번호는 수집·복호화하지 않음(마스킹)",
                    "origin": str(row["origin"] or ""),
                    "use_count": _use_count(row["use_count"]),
                    "use_date": unix_seconds_to_iso(row["use_date"]),
                    "date_modified": modified_at,
                },
            )
        )
    return records


def chromium_server_card_rows(
    context: BrowserRowContext, connection: sqlite3.Connection, source: Path, local_guids: set[str]
) -> list[ArtifactRecord]:
    """Cards kept in the Google account (``masked_credit_cards``); no ``credit_cards`` row exists for them.

    ``server_card_metadata.use_date`` is ``base::Time`` in microseconds since 1601, unlike the Unix seconds
    of ``credit_cards`` (payments_autofill_table.cc).
    """
    if not sqlite_table_exists(connection, "masked_credit_cards"):
        return []
    usage: dict[str, tuple[object, object]] = {}
    if sqlite_table_exists(connection, "server_card_metadata"):
        # WHY: a damaged page of the usage table leaves the use of a card unknown; the evidence rows stay.
        with suppress(sqlite3.DatabaseError):
            select = select_columns(connection, "server_card_metadata", ("id", "use_count", "use_date"))
            for row in connection.execute(f"SELECT {select} FROM server_card_metadata"):
                usage[str(row["id"])] = (row["use_count"], row["use_date"])
    select = select_columns(connection, "masked_credit_cards", ("id", "name_on_card", "last_four", "exp_month", "exp_year", "nickname"))
    records: list[ArtifactRecord] = []
    for row in connection.execute(f"SELECT rowid AS source_rowid, {select} FROM masked_credit_cards ORDER BY rowid"):
        server_id = str(row["id"] or "")
        if server_id and server_id in local_guids:
            continue
        use_count, use_date = usage.get(server_id, (None, None))
        records.append(
            browser_row_record(
                context,
                "browser-credit-card",
                source,
                timestamp=None,
                timestamp_kind="",
                source_table="masked_credit_cards",
                source_row_id=browser_int(row["source_rowid"]),
                fields={
                    "guid": server_id,
                    "name_on_card": browser_pii_value("holder_name", row["name_on_card"], default_mask=True)["value_preview"],
                    "nickname": str(row["nickname"] or ""),
                    "expiration_month": browser_int(row["exp_month"]),
                    "expiration_year": browser_int(row["exp_year"]),
                    "card_number_masked": f"**** **** **** {row['last_four']}" if row["last_four"] else "****",
                    "card_number_stored": False,
                    "card_number_policy": "카드 번호는 수집·복호화하지 않음(마스킹)",
                    "origin": "",
                    "use_count": _use_count(use_count),
                    "use_date": webkit_micros_to_iso(use_date),
                    "date_modified": None,
                },
            )
        )
    return records


def chromium_address_rows(context: BrowserRowContext, connection: sqlite3.Connection, source: Path) -> list[ArtifactRecord]:
    records: list[ArtifactRecord] = []
    if sqlite_table_exists(connection, "addresses"):
        tokens: dict[str, list[dict[str, object]]] = {}
        if sqlite_table_exists(connection, "address_type_tokens"):
            for row in connection.execute("SELECT guid, type, value FROM address_type_tokens ORDER BY guid, type"):
                if row["value"] in (None, ""):
                    continue
                type_id = browser_int(row["type"]) or 0
                name = CHROMIUM_ADDRESS_TOKEN_TYPES.get(type_id, f"TYPE_{type_id}")
                tokens.setdefault(str(row["guid"]), []).append(
                    {"type": type_id, "field_name": name, **browser_pii_value(name, row["value"], default_mask=True)}
                )
        select = select_columns(connection, "addresses", ("guid", "use_count", "use_date", "date_modified", "label", "record_type"))
        for row in connection.execute(f"SELECT rowid AS source_rowid, {select} FROM addresses ORDER BY rowid"):
            guid = str(row["guid"] or "")
            records.append(
                browser_row_record(
                    context,
                    "browser-autofill-address",
                    source,
                    timestamp=unix_seconds_to_iso(row["date_modified"]),
                    timestamp_kind="modified",
                    source_table="addresses",
                    source_row_id=browser_int(row["source_rowid"]),
                    fields={
                        "guid": guid,
                        "label": str(row["label"] or ""),
                        "record_type": browser_int(row["record_type"]),
                        "use_count": _use_count(row["use_count"]),
                        "use_date": unix_seconds_to_iso(row["use_date"]),
                        "date_modified": unix_seconds_to_iso(row["date_modified"]),
                        "address_fields": tokens.get(guid, []),
                    },
                )
            )
    elif sqlite_table_exists(connection, "autofill_profiles"):
        wanted = ("guid", "company_name", "street_address", "dependent_locality", "city", "state", "zipcode", "country_code", "date_modified", "use_count", "use_date")
        select = select_columns(connection, "autofill_profiles", wanted)
        for row in connection.execute(f"SELECT rowid AS source_rowid, {select} FROM autofill_profiles ORDER BY rowid"):
            fields = [
                {"field_name": name, **browser_pii_value(name, row[name], default_mask=True)}
                for name in wanted[1:8]
                if row[name] not in (None, "")
            ]
            records.append(
                browser_row_record(
                    context,
                    "browser-autofill-address",
                    source,
                    timestamp=unix_seconds_to_iso(row["date_modified"]),
                    timestamp_kind="modified",
                    source_table="autofill_profiles",
                    source_row_id=browser_int(row["source_rowid"]),
                    fields={
                        "guid": str(row["guid"] or ""),
                        "use_count": _use_count(row["use_count"]),
                        "use_date": unix_seconds_to_iso(row["use_date"]),
                        "date_modified": unix_seconds_to_iso(row["date_modified"]),
                        "address_fields": fields,
                    },
                )
            )
    return records
