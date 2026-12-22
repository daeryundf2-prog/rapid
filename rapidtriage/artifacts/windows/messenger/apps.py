"""The supported messenger apps: where each keeps its stores, and the read limits."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class MessengerLimits:
    """Caps of one collect (per app root unless noted)."""

    max_store_files: int = 400  # LevelDB/cache/db files read per store directory
    max_file_bytes: int = 64 * 1024 * 1024  # bytes read from one file
    max_app_bytes: int = 768 * 1024 * 1024  # bytes read for carving per app root
    max_rows_per_app: int = 50_000  # message/attachment/contact rows per app root
    max_sqlite_rows: int = 20_000  # rows read per SQLite table
    max_sqlite_tables: int = 200
    max_inventory_files: int = 20_000  # files walked for the inventory counts
    max_attachment_files: int = 2_000  # file-store files per app root
    max_hash_bytes: int = 64 * 1024 * 1024  # files above this are listed without a hash
    max_json_attempts: int = 300  # JSON decode attempts per blob
    max_json_window: int = 1024 * 1024  # characters one JSON fragment may span
    max_text_chars: int = 8_000  # stored message text
    max_store_list: int = 50  # stores listed on the inventory row
    max_deleted_keys: int = 200_000  # LevelDB tombstone keys remembered per store


DEFAULT_LIMITS = MessengerLimits()


@dataclass(frozen=True)
class AppSpec:
    app_id: str
    service: str
    label_ko: str
    # App roots relative to the user home (first existing ones are used).
    roots: tuple[tuple[str, ...], ...]
    leveldb: tuple[str, ...] = ()  # globs (relative to an app root) of LevelDB directories
    caches: tuple[str, ...] = ()  # globs of Chromium cache directories (JSON bodies)
    sqlite: tuple[str, ...] = ()  # globs of database files (plaintext → rows, else inventory)
    encrypted: tuple[str, ...] = ()  # globs of stores known to be encrypted (inventory only)
    file_stores: tuple[str, ...] = ()  # globs of directories holding files the app saved
    home_file_stores: tuple[tuple[str, ...], ...] = ()  # same, relative to the user home
    chat_logs: tuple[tuple[str, ...], ...] = ()  # home-relative dirs with Zoom saved chat logs
    version_dirs: tuple[tuple[str, ...], ...] = ()  # home-relative dirs whose ``app-x.y.z`` children name versions
    encryption_state: str = "plaintext-or-unknown"
    # ``CHAT_APP_PROFILES`` service whose message-table names drive SQLite table selection.
    profile_service: str = ""
    inventory_reason_ko: str = ""
    # R5 L1: app-specific SQLite join ("viber", "fb-msys") tried before the generic column mapping.
    sqlite_mapper: str = ""
    # R5 L1: root-relative key/config files listed by name, size and mtime only (never opened).
    key_files: tuple[str, ...] = ()


_ROAMING = ("AppData", "Roaming")
_LOCAL = ("AppData", "Local")
_PACKAGES = ("AppData", "Local", "Packages")
_CHROMIUM_LEVELDB = ("IndexedDB/*.leveldb", "Local Storage/leveldb")
_CHROMIUM_CACHE = ("Cache/Cache_Data", "Cache")

APPS: tuple[AppSpec, ...] = (
    AppSpec(
        app_id="teams-classic",
        profile_service="Microsoft Teams",
        service="Microsoft Teams (classic)",
        label_ko="Teams(클래식)",
        roots=((*_ROAMING, "Microsoft", "Teams"),),
        leveldb=_CHROMIUM_LEVELDB,
        caches=_CHROMIUM_CACHE,
        encryption_state="leveldb-plaintext",
    ),
    AppSpec(
        app_id="teams-new",
        profile_service="Microsoft Teams",
        service="Microsoft Teams (new)",
        label_ko="Teams(신규)",
        roots=((*_PACKAGES, "MSTeams_8wekyb3d8bbwe", "LocalCache", "Microsoft", "MSTeams"),),
        leveldb=("EBWebView/*/IndexedDB/*.leveldb", "EBWebView/*/Local Storage/leveldb"),
        caches=("EBWebView/*/Cache/Cache_Data",),
        encryption_state="leveldb-plaintext",
    ),
    AppSpec(
        app_id="slack",
        profile_service="Slack",
        service="Slack",
        label_ko="Slack",
        roots=((*_ROAMING, "Slack"), (*_PACKAGES, "91750D7E.Slack_8she8kybcnzg4", "LocalCache", "Roaming", "Slack")),
        leveldb=_CHROMIUM_LEVELDB,
        caches=_CHROMIUM_CACHE,
        version_dirs=((*_LOCAL, "slack"),),
        encryption_state="leveldb-plaintext",
    ),
    AppSpec(
        app_id="discord",
        profile_service="Discord",
        service="Discord",
        label_ko="Discord",
        roots=((*_ROAMING, "discord"), (*_ROAMING, "discordptb"), (*_ROAMING, "discordcanary")),
        leveldb=_CHROMIUM_LEVELDB,
        caches=_CHROMIUM_CACHE,
        version_dirs=((*_LOCAL, "Discord"),),
        encryption_state="leveldb-plaintext",
    ),
    AppSpec(
        app_id="telegram-desktop",
        profile_service="Telegram",
        service="Telegram Desktop",
        label_ko="Telegram Desktop",
        roots=(
            (*_ROAMING, "Telegram Desktop"),
            (*_PACKAGES, "TelegramMessengerLLP.TelegramDesktop_t4vj0pshhgkwm", "LocalCache", "Roaming", "Telegram Desktop UWP"),
        ),
        encrypted=("tdata",),
        file_stores=("tdata/user_data/cache", "tdata/user_data/media_cache"),
        home_file_stores=(("Downloads", "Telegram Desktop"),),
        encryption_state="encrypted-tdata",
        inventory_reason_ko=(
            "Telegram Desktop의 tdata(대화·캐시)는 로컬 키(key_datas)로 암호화되어 있어 본문을 읽지 않습니다"
            "(복호·암호 크래킹은 정책상 하지 않음). 계정 폴더·세션·캐시 파일 목록과 Downloads 저장 파일만 제공합니다."
        ),
    ),
    AppSpec(
        app_id="whatsapp-desktop",
        profile_service="WhatsApp",
        service="WhatsApp Desktop",
        label_ko="WhatsApp Desktop",
        roots=((*_ROAMING, "WhatsApp"), (*_PACKAGES, "5319275A.WhatsAppDesktop_cv1g1gvanyjgm", "LocalState")),
        leveldb=_CHROMIUM_LEVELDB,
        caches=_CHROMIUM_CACHE,
        sqlite=("*.db", "sessions/*/*.db", "sessions/*/*/*.db"),
        version_dirs=((*_LOCAL, "WhatsApp"),),
        encryption_state="mixed",
        inventory_reason_ko=(
            "WhatsApp Desktop은 msgstore.db가 없습니다. Electron판은 IndexedDB(LevelDB)에서 메시지 후보를 복구하고, "
            "신규(Store)판 세션 DB는 암호화되어 있어 존재·크기만 목록화합니다."
        ),
    ),
    AppSpec(
        app_id="skype",
        profile_service="Skype",
        service="Skype",
        label_ko="Skype",
        roots=(
            (*_ROAMING, "Microsoft", "Skype for Desktop"),
            (*_ROAMING, "Skype"),
            (*_PACKAGES, "Microsoft.SkypeApp_kzf8qxf38zg5c", "LocalState"),
        ),
        leveldb=_CHROMIUM_LEVELDB,
        sqlite=("*/main.db",),
        encryption_state="mixed",
    ),
    AppSpec(
        app_id="line",
        profile_service="LINE",
        service="LINE",
        label_ko="LINE PC",
        roots=((*_LOCAL, "LINE"),),
        sqlite=("Data/*.db", "Data/*.edb", "Data/*/*.db", "Data/*/*.edb"),
        encryption_state="encrypted-or-unknown",
        inventory_reason_ko=(
            "LINE PC 대화 DB는 암호화되어 있어 본문을 읽지 않습니다. 평문 SQLite가 있으면 행으로, 아니면 존재·크기만 목록화합니다."
        ),
    ),
    AppSpec(
        app_id="wechat",
        profile_service="WeChat",
        service="WeChat",
        label_ko="WeChat PC",
        # 3.x: Documents\WeChat Files\<wxid>\Msg; 4.x: Documents\xwechat_files\<wxid>\db_storage (both SQLCipher).
        roots=(("Documents", "WeChat Files"), ("Documents", "xwechat_files"), (*_ROAMING, "Tencent", "WeChat")),
        encrypted=("*/Msg/*.db", "*/Msg/Multi/*.db", "*/db_storage/*/*.db"),
        file_stores=("*/FileStorage/File/*", "*/msg/file/*"),
        encryption_state="encrypted-sqlcipher",
        inventory_reason_ko=(
            "WeChat PC의 Msg\\*.db는 SQLCipher로 암호화되어 있어 본문을 읽지 않습니다(키 추출·복호는 정책상 하지 않음). "
            "DB 목록과 FileStorage\\File에 저장된 주고받은 파일만 제공합니다."
        ),
    ),
    AppSpec(
        app_id="zoom",
        service="Zoom",
        label_ko="Zoom",
        roots=((*_ROAMING, "Zoom"),),
        sqlite=("data/*.db", "data/*/*.db"),
        chat_logs=(("Documents", "Zoom"),),
        encryption_state="mixed",
        inventory_reason_ko=(
            "Zoom 신규 버전의 *.enc.db는 암호화되어 있어 존재·크기만 목록화합니다. 평문 zoomus.db/zoommeeting.db 표와 "
            "Documents\\Zoom의 저장된 회의 채팅(meeting_saved_chat.txt)은 행으로 읽습니다."
        ),
    ),
    # --- R5 L1 (plan r5-residual; re-audit §3 items 12, 13, 27) --------------------------------
    AppSpec(
        app_id="viber",
        profile_service="Viber",
        service="Viber",
        label_ko="Viber PC",
        # %APPDATA%\ViberPC\<phone number>\viber.db (plaintext SQLite: Events, Messages, Contact, ChatInfo).
        roots=((*_ROAMING, "ViberPC"),),
        sqlite=("*/viber.db",),
        home_file_stores=(("Documents", "ViberDownloads"),),
        encryption_state="plaintext-sqlite",
        sqlite_mapper="viber",
        inventory_reason_ko="Viber PC 폴더는 있으나 viber.db에서 메시지 행을 찾지 못했습니다(DB 없음·빈 DB·미확인 스키마).",
    ),
    AppSpec(
        app_id="facebook-messenger",
        profile_service="Facebook Messenger",
        service="Facebook Messenger",
        label_ko="Facebook Messenger(데스크톱)",
        roots=((*_PACKAGES, "FacebookInc.Messenger_*", "LocalState"),),
        sqlite=("msys_*.db", "*/msys_*.db"),
        encryption_state="plaintext-or-unknown",
        sqlite_mapper="fb-msys",
        inventory_reason_ko=(
            "Facebook Messenger 데스크톱(2025-12 종료) msys_*.db는 스키마가 버전마다 크게 달라, messages·contacts·threads 표를 "
            "찾지 못하면 DB 목록·크기만 제공합니다(최선 노력 매핑)."
        ),
    ),
    AppSpec(
        app_id="signal",
        profile_service="Signal",
        service="Signal Desktop",
        label_ko="Signal Desktop",
        roots=((*_ROAMING, "Signal"),),
        encrypted=("sql/db.sqlite", "attachments.noindex"),
        key_files=("config.json",),
        encryption_state="encrypted-sqlcipher",
        inventory_reason_ko=(
            "Signal Desktop의 sql\\db.sqlite는 SQLCipher로 암호화되어 있고 첨부(attachments.noindex)도 암호화되어 있어 본문을 읽지 않습니다. "
            "키가 든 config.json은 열지 않고 존재·크기·시각만 적습니다(키 읽기·복호는 정책상 하지 않음)."
        ),
    ),
    AppSpec(
        app_id="qq",
        profile_service="QQ",
        service="QQ",
        label_ko="QQ/NTQQ",
        # Documents\Tencent Files\<QQ number>\Msg3.0.db (classic) and nt_qq\nt_db\*.db (NTQQ): both encrypted.
        roots=(("Documents", "Tencent Files"),),
        encrypted=("*/Msg3.0.db", "*/nt_qq/nt_db/*.db"),
        file_stores=("*/FileRecv",),
        encryption_state="encrypted-or-unknown",
        inventory_reason_ko=(
            "QQ의 Msg3.0.db와 NTQQ nt_db\\*.db는 암호화되어 있어 본문을 읽지 않습니다(키 추출·복호는 정책상 하지 않음). "
            "계정 폴더·DB 목록과 FileRecv(받은 파일) 목록만 제공합니다."
        ),
    ),
)
