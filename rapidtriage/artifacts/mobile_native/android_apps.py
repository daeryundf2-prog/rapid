"""Installed apps (``packages.xml``, ``package-restrictions.xml``) and the Play Store's record of apps (``localappstate.db``)."""

from __future__ import annotations

from collections.abc import Iterator

from ...core.models import ArtifactRecord
from .android_xml import XmlFormatError, android_xml
from .reader import Database, SourceFile, UnknownSchemaError, filled, integer, text_of
from .times import TimeCell, unix_time


def _hex_time(value: str | None) -> TimeCell:
    """Hexadecimal Unix milliseconds."""
    try:
        cell = unix_time(int(value or "0", 16))
    except ValueError:
        return TimeCell(raw=value, status="unreadable")
    return cell._replace(raw=value, encoding="unix-ms-hex") if cell.raw is not None else cell


def installed_packages(source: SourceFile) -> Iterator[ArtifactRecord]:
    root = android_xml(source.read_bytes("android-xml"))
    if root.tag != "packages":
        raise UnknownSchemaError("packages")
    names: set[str] = source.shared.setdefault(("packages", source.source.shared_root), set())  # type: ignore[assignment]
    for index, package in enumerate(root.iter("package")):
        name = package.get("name", "")
        names.add(name)
        installed, updated, code = (_hex_time(package.get(key)) for key in ("it", "ut", "ft"))
        path = package.get("codePath", "")
        yield source.row(
            "mobile-app",
            table="package",
            row_id=index,
            time=installed,
            time_column="it",
            time_kind="installed",
            event_type="installed-app",
            package=name,
            app_name="",
            version=package.get("version", ""),
            installed_at=installed.iso,
            updated_at=updated.iso or None,
            code_path_modified_at=code.iso or None,
            installer=package.get("installer") or None,
            install_initiator=package.get("installInitiator") or package.get("installOriginator") or None,
            code_path=path,
            app_origin="user" if path.startswith("/data/") else "system" if path else "unknown",
            install_state="installed",
            limitation_ko=None if installed.iso else "이 안드로이드 버전은 설치 시각을 packages.xml에 쓰지 않습니다. package-restrictions.xml의 행을 보세요.",
        )


def package_restrictions(source: SourceFile) -> Iterator[ArtifactRecord]:
    """Only the entries that say more than the defaults: a first install time, or an app removed for this user."""
    root = android_xml(source.read_bytes("android-xml"))
    if root.tag != "package-restrictions":
        raise UnknownSchemaError("package-restrictions")
    for index, package in enumerate(root.iter("pkg")):
        installed = _hex_time(package.get("first-install-time"))
        removed = package.get("inst") == "false"
        if not installed.iso and not removed:
            continue
        yield source.row(
            "mobile-app",
            table="pkg",
            row_id=index,
            time=installed,
            time_column="first-install-time",
            time_kind="installed",
            event_type="installed-app",
            package=package.get("name", ""),
            app_name="",
            installed_at=installed.iso,
            install_state="not-installed-for-user" if removed else "installed",
        )


def play_store_apps(db: Database) -> Iterator[ArtifactRecord]:
    db.require("appstate")
    installed = db.shared.get(("packages", db.source.shared_root))
    columns = ("package_name", "title", "first_download_ms", "last_update_timestamp_ms", "account", "install_reason", "auto_update", "desired_version", "last_notified_version")
    for row in db.select("appstate", columns, needed=("package_name", "first_download_ms")):
        first, updated = unix_time(row["first_download_ms"]), unix_time(row["last_update_timestamp_ms"])
        package = text_of(row["package_name"])
        state = "unknown" if not isinstance(installed, set) else "installed" if package in installed else "not-installed"
        yield db.row(
            "mobile-app",
            table="appstate",
            row_id=row["rowid"],
            time=first,
            time_column="first_download_ms",
            time_kind="downloaded",
            event_type="app-store-record",
            package=package,
            app_name=text_of(row["title"]),
            installed_at="",
            first_downloaded_at=first.iso or None,
            updated_at=updated.iso or None,
            account_name=text_of(row["account"]),
            install_state=state,
            deleted_state="deleted" if state == "not-installed" else None,
            install_state_basis_ko={
                "not-installed": "Play 스토어 기록에는 있으나 packages.xml의 설치 목록에 없습니다. 지운 앱으로 보이며, 지운 시각은 이 기록에 없습니다.",
                "installed": "packages.xml의 설치 목록에 있습니다.",
                "unknown": "이 추출본에서 packages.xml을 읽지 못해 지금 설치돼 있는지 알 수 없습니다.",
            }[state],
            raw_fields=filled({key: row[key] for key in ("install_reason", "auto_update", "desired_version", "last_notified_version")}),
        )


def android_accounts(db: Database) -> Iterator[ArtifactRecord]:
    """Accounts of the account manager. Passwords and tokens in the same database are not read."""
    db.require("accounts")
    for row in db.select("accounts", ("_id", "name", "type", "previous_name"), needed=("name", "type")):
        kind, name = text_of(row["type"]), text_of(row["name"])
        yield db.row(
            "mobile-account",
            table="accounts",
            row_id=integer(row["_id"]) if row["_id"] is not None else row["rowid"],
            event_type="account",
            service="Google" if kind == "com.google" else kind,
            account_type=kind,
            account_name=name,
            account_identifier=name,
            previous_name=text_of(row["previous_name"]) or None,
            risk_flags=["mobile-account"],
        )


__all__ = ["XmlFormatError", "android_accounts", "installed_packages", "package_restrictions", "play_store_apps"]
