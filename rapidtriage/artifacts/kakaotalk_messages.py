"""KakaoTalk PC message rows, app inventory and shared-picture rows (plan r2 §3.2 M2).

Runs inside the ``kakaotalk-windows`` provider. Decryption only uses key material the
parser already recovers from the evidence (registry ``DeviceInfo`` + user-id candidates,
stored pragma values, PK strings in collected memory dumps) or that the operator supplies
through the ``RAPIDTRIAGE_KAKAO_*`` environment variables of ``kakaotalk-decrypt``. There is
no password cracking and no key search: every candidate is a deterministic derivation of
recovered material, validated by the SQLite header of the first page.

Legacy (pre-2025-08) chat databases are SQLite pages encrypted with AES-128-CBC per 4 KiB
page (same key and IV for every page). Post-patch SQLCipher stores need a runtime key and
are reported as ``kakaotalk-app-inventory`` with the reason.

Decryption runs in-process with the pure-Python ``core.aes_cbc`` (about 1 MB/s). No external
program is started: ``openssl enc`` only takes a raw AES key on its command line (``-K``),
where any local process and EDR log could read it, so it is not used. Key bytes never reach
argv, logs, exception text or rows; failures map to fixed Korean reason codes.

Budget (one evidence root, all chat databases together): at most ``DECRYPT_LIMIT_BYTES`` per
database, ``DECRYPT_TOTAL_BYTES`` decrypted in total and ``DECRYPT_TIME_BUDGET_SECONDS`` of
decryption wall time; databases are skipped (status ``budget``) once a budget or the
``MESSAGE_ROW_LIMIT`` row budget is used up. Committed pages of the ``-wal`` file beside a
database are part of it and are read with the same key (``core.kakaotalk_wal``); an inventory
row says ``decrypted`` only when every database, page and row was read, else ``partial``.
The plaintext SQLite is a 0600 temporary file
that is deleted after reading (retried; a failed delete is disclosed as
``plaintext_temp_cleanup_failed``).
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import heapq
import math
import os
import re
import sqlite3
import tempfile
import time
import unicodedata
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from ..core.aes_cbc import aes_cbc_decrypt, aes_cbc_encrypt, decrypt_round_keys
from ..core.evidence_json import evidence_json
from ..core.kakaotalk import (
    CHATLOG_PATTERN,
    DEVICEINFO_FIELDS,
    KAKAOTALK_DEVICE_PRAGMA_KEY_HEX,
    build_candidate_key_materials_from_pk_candidates,
    build_candidate_key_materials_from_pragma_candidates,
    classify_kakaotalk_attachment,
    expand_kakaotalk_attachment_items,
    extract_deviceinfo_sets_from_native_hive,
    extract_stored_pragma_candidates_from_native_hive,
    extract_stored_pragma_candidates_from_reg_export,
    extract_user_id_candidates_from_native_hive,
    extract_user_id_candidates_from_reg_export,
    first_attachment_scalar,
    kakao_attachment_basenames,
    kakao_attachment_checksums,
    kakao_attachment_display_name,
    kakaotalk_flag_set,
    kakaotalk_profile_root,
    pkcs7_pad,
    scan_pk_candidates_from_file,
)
from ..core.kakaotalk_attachments import file_part, message_references
from ..core.kakaotalk_wal import WalResult, apply_wal, not_applied, scan_wal
from ..core.models import ArtifactRecord
from ..core.submission import compute_hashes
from ._shared import JSON_READ_ERRORS, read_numbers, unread_note
from ._walk import iter_evidence_paths

PARSER_VERSION = "kakaotalk-windows-messages-v2"
PROVIDER_NAME = "kakaotalk-windows-correlation"
SQLITE_HEADER = b"SQLite format 3\x00"
PAGE_SIZE = 4096
# Bounds (plan §3 common rules): candidate keys, decrypted bytes, rows.
KEY_CANDIDATE_LIMIT = 512
USER_ID_LIMIT = 20
PK_SCAN_FILE_LIMIT = 2
# Decryption budget (see the module docstring): per database, total per root, wall time.
DECRYPT_LIMIT_BYTES = 32 * 1024 * 1024
DECRYPT_TOTAL_BYTES = 128 * 1024 * 1024
DECRYPT_TIME_BUDGET_SECONDS = 300.0
DECRYPT_CHUNK = PAGE_SIZE * 64
TEMP_UNLINK_ATTEMPTS = 5
MESSAGE_ROW_LIMIT = 100_000
MESSAGE_TEXT_LIMIT = 4000
PREVIEW_LIMIT = 300
PICTURE_ROW_LIMIT = 20_000
PICTURE_HASH_LIMIT = 64 * 1024 * 1024
INVENTORY_DB_LIST_LIMIT = 50
PICTURE_LINK_LIST_LIMIT = 10
DELETED_TYPE_FLAG = 0x4000

PICTURE_SUFFIXES = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".heic", ".bmp", ".mp4", ".mov", ".m4v", ".cng"}
# "KakaoTalk_20250131_203825506_01.jpg": PC "save"/download name = local save time (ms) + sequence.
SAVED_NAME_RE = re.compile(
    r"^KakaoTalk_(?P<date>\d{8})_(?P<time>\d{6})(?P<ms>\d{3})?(?:_(?P<seq>\d{1,3}))?\.[A-Za-z0-9]+$",
    re.IGNORECASE,
)
RECEIVED_FOLDER_NAMES = {"카카오톡 받은 파일", "kakaotalk downloads", "kakaotalk received files"}
MAGIC_MIME = (
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"\x89PNG", "image/png"),
    (b"GIF8", "image/gif"),
    (b"BM", "image/bmp"),
)
STATUS_LABELS = {
    "decrypted": "복호 완료",
    "partial": "일부만 복호",
    "no-chat-database": "대화 DB 없음",
    "no-key-material": "복호 키 없음",
    "key-mismatch": "복호 키 없음",
    "size-cap": "크기 상한 초과",
    "budget": "복호 예산 소진",
    "error": "복호 오류",
}
# Fixed reason texts: exception text is never copied into rows (it can carry paths or key bytes).
REASON_TEXTS = {
    "stat-error": "DB 크기 확인 실패",
    "read-error": "DB 읽기 또는 임시 파일 쓰기 실패",
    "sqlite-error": "복호된 SQLite를 읽을 수 없음(손상 또는 키 불일치)",
    "format-error": "복호 데이터 형식 오류",
    "page-size-mismatch": "SQLite 헤더의 페이지 크기가 4096이 아님(페이지 단위 복호 가정과 다름)",
    "unexpected-error": "예기치 않은 복호 오류",
    "byte-budget": "전체 복호 바이트 예산 소진",
    "time-budget": "복호 시간 예산 소진",
    "row-budget": "메시지 행 상한 도달",
    "file-cap": "대화 DB 개수 상한 초과",
}
ENCRYPTED_DELETED_NOTICE = "[모두에게서 삭제한 메시지 — 앱이 본문을 암호문으로 바꿔 저장함, 본문 확인 못 함]"
TABLE_HINTS = ("chatlogs", "chat_logs", "chatlog", "messages", "message")
COLUMN_HINTS: dict[str, tuple[str, ...]] = {
    "id": ("logid", "log_id", "msgid", "msg_id", "id", "_id"),
    "chat": ("chatid", "chat_id", "roomid", "room_id"),
    "author": ("authorid", "author_id", "userid", "user_id", "sender", "senderid"),
    "type": ("type", "msgtype", "message_type"),
    "time": ("sendat", "send_at", "created_at", "createdat", "timestamp", "sent_at"),
    "text": ("message", "msg", "text", "body", "content"),
    "attachment": ("attachement", "attachment", "attachments"),
    "deleted": ("deleted", "isdeleted", "is_deleted", "deletedat", "deleted_at"),
    # WHY: Windows chatLogs schema (doi:10.13089/JKIISC.2023.33.1.51, section 3.3): 1 in this column means "deleted for everyone".
    "deleted_for_all": ("is_encrypt_delete_msg",),
}


@dataclass
class KeyMaterial:
    """Recovered key material (values stay in memory; rows only carry counts and hashes)."""

    user_ids: list[str] = field(default_factory=list)
    stored_pragmas: list[dict[str, str]] = field(default_factory=list)
    deviceinfo: dict[str, str] = field(default_factory=dict)
    pk_candidates: list[dict[str, object]] = field(default_factory=list)
    sources: list[Path] = field(default_factory=list)
    operator_supplied: bool = False
    candidates: list[dict[str, object]] = field(default_factory=list)
    deviceinfo_set_count: int = 0
    round_keys: dict[bytes, list[list[int]]] = field(default_factory=dict)

    def public_summary(self) -> dict[str, object]:
        return {
            "user_id_candidate_count": len(self.user_ids),
            "user_id_hashes": sorted({sha256_text(value) for value in self.user_ids})[:10],
            "deviceinfo_fields_present": sorted(self.deviceinfo),
            "deviceinfo_set_count": self.deviceinfo_set_count,
            "stored_pragma_candidate_count": len(self.stored_pragmas),
            "pk_candidate_count": len(self.pk_candidates),
            "operator_supplied": self.operator_supplied,
            "key_candidate_count": len(self.candidates),
            "values_redacted": True,
        }


@dataclass
class DatabaseResult:
    path: Path
    status: str
    reason: str = ""
    messages: list[dict[str, object]] = field(default_factory=list)
    matched: Mapping[str, object] | None = None
    decrypted_sha256: str = ""
    tried: int = 0
    truncated: bool = False
    reason_code: str = ""
    temp_cleanup_failed: bool = False
    message_row_total: int | None = None
    wal: WalResult = field(default_factory=WalResult)

    @property
    def fully_read(self) -> bool:
        return self.status == "decrypted" and not self.truncated and not self.wal.incomplete


@dataclass
class DecryptBudget:
    """Byte and wall-time budget shared by every chat database of one evidence root."""

    remaining_bytes: int = DECRYPT_TOTAL_BYTES
    deadline: float = 0.0

    @classmethod
    def start(cls) -> DecryptBudget:
        return cls(remaining_bytes=DECRYPT_TOTAL_BYTES, deadline=time.monotonic() + DECRYPT_TIME_BUDGET_SECONDS)

    def expired(self) -> bool:
        return time.monotonic() >= self.deadline


class DecryptBudgetExceeded(Exception):
    """Raised between chunks when the decryption wall-time budget runs out."""


def failed(path: Path, code: str, *, status: str = "error", matched: Mapping[str, object] | None = None) -> DatabaseResult:
    return DatabaseResult(path, status, reason=REASON_TEXTS[code], reason_code=code, matched=matched)


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()


# --- key material -------------------------------------------------------------------


def derive_deviceinfo_pragmas(deviceinfo: Mapping[str, str], *, pragma_key: bytes | None = None) -> list[dict[str, str]]:
    """Same pragma variants as ``core.kakaotalk.derive_pragma_candidates_from_deviceinfo`` (pure-Python AES)."""
    if not all(deviceinfo.get(name) for name in DEVICEINFO_FIELDS):
        return []
    key = pragma_key if pragma_key is not None else bytes.fromhex(KAKAOTALK_DEVICE_PRAGMA_KEY_HEX)
    prefix = "" if pragma_key is not None else "builtin-deviceinfo-key-"
    sys_uuid, hdd_model, hdd_serial = (deviceinfo[name] for name in DEVICEINFO_FIELDS)
    candidates: list[dict[str, str]] = []
    seen: set[str] = set()
    for seed_name, seed in (
        ("pipe", f"{sys_uuid}|{hdd_model}|{hdd_serial}".encode()),
        ("concat", f"{sys_uuid}{hdd_model}{hdd_serial}".encode()),
    ):
        payloads = [(f"{seed_name}-pkcs7", pkcs7_pad(seed, 16))]
        if len(seed) % 16 == 0:
            payloads.append((f"{seed_name}-nopad", seed))
        for payload_name, payload in payloads:
            encrypted = aes_cbc_encrypt(key, bytes(16), payload)
            encrypted_b64 = base64.b64encode(encrypted)
            for variant, pragma in (
                (f"{payload_name}-aes-ciphertext-base64", encrypted_b64.decode("ascii")),
                (f"{payload_name}-sha512-ciphertext-base64", base64.b64encode(hashlib.sha512(encrypted).digest()).decode("ascii")),
                (
                    f"{payload_name}-sha512-base64-ciphertext-base64",
                    base64.b64encode(hashlib.sha512(encrypted_b64).digest()).decode("ascii"),
                ),
            ):
                if pragma not in seen:
                    seen.add(pragma)
                    candidates.append({"variant": prefix + variant, "pragma": pragma})
    return candidates


def read_reg_export_deviceinfo_sets(path: Path) -> list[dict[str, str]]:
    from .kakaotalk_windows import extract_deviceinfo_sets, read_registry_export_lines

    return extract_deviceinfo_sets(read_registry_export_lines(path))


def gather_key_material(
    registry_paths: Sequence[Path],
    memory_paths: Sequence[Path],
    *,
    environ: Mapping[str, str] | None = None,
) -> KeyMaterial:
    env = os.environ if environ is None else environ
    material = KeyMaterial()
    user_ids: list[str] = []
    pragmas: list[dict[str, str]] = []
    for path in registry_paths:
        is_export = path.suffix.lower() == ".reg"
        if not is_export and path.name.upper() != "NTUSER.DAT":
            continue  # KakaoTalk keys live under HKCU.
        try:
            ids = extract_user_id_candidates_from_reg_export(path) if is_export else extract_user_id_candidates_from_native_hive(path)
            stored = (
                extract_stored_pragma_candidates_from_reg_export(path)
                if is_export
                else extract_stored_pragma_candidates_from_native_hive(path)
            )
            deviceinfo_sets = (
                read_reg_export_deviceinfo_sets(path) if is_export else extract_deviceinfo_sets_from_native_hive(path)
            )
        except (OSError, ValueError, UnicodeError):
            continue
        if ids or stored or deviceinfo_sets:
            material.sources.append(path)
        user_ids.extend(str(item.get("value") or "").strip() for item in ids)
        pragmas.extend(
            {"variant": str(item.get("variant") or "stored-pragma"), "pragma": str(item.get("value") or "").strip()}
            for item in stored
        )
        for deviceinfo in deviceinfo_sets:
            if all(deviceinfo.get(name) for name in DEVICEINFO_FIELDS):
                material.deviceinfo_set_count += 1
                if not material.deviceinfo:
                    material.deviceinfo = {name: str(deviceinfo[name]) for name in DEVICEINFO_FIELDS}
                pragmas.extend(derive_deviceinfo_pragmas(deviceinfo))
    operator_user = str(env.get("RAPIDTRIAGE_KAKAO_USER_ID") or "").strip()
    if operator_user:
        user_ids.insert(0, operator_user)
    operator_pragma = str(env.get("RAPIDTRIAGE_KAKAO_PRAGMA") or "").strip()
    if operator_pragma:
        pragmas.insert(0, {"variant": "operator-pragma", "pragma": operator_pragma})
    material.user_ids = list(dict.fromkeys(value for value in user_ids if value))[:USER_ID_LIMIT]
    material.stored_pragmas = [item for item in pragmas if item["variant"].startswith(("registry-", "stored"))]
    candidates: list[dict[str, object]] = []
    key_hex = str(env.get("RAPIDTRIAGE_KAKAO_KEY_HEX") or "").strip()
    iv_hex = str(env.get("RAPIDTRIAGE_KAKAO_IV_HEX") or "").strip()
    if key_hex and iv_hex:
        try:
            key, iv = bytes.fromhex(key_hex), bytes.fromhex(iv_hex)
        except ValueError:
            key = iv = b""
        if len(key) == 16 and len(iv) == 16:
            candidates.append(
                {"key": key, "iv": iv, "source": "operator-key-iv", "user_id_sha256": "", "pragma_variant": "", "key_derivation": "direct-key-iv"}
            )
    material.operator_supplied = bool(operator_user or operator_pragma or candidates)
    # Priority (truncated before building, so the cap never drops a better source):
    # operator key/IV, then memory PK strings, then pragma x user-id derivations.
    for path in list(memory_paths)[:PK_SCAN_FILE_LIMIT]:
        try:
            material.pk_candidates.extend(scan_pk_candidates_from_file(path))
        except OSError:
            continue
    candidates.extend(build_candidate_key_materials_from_pk_candidates(material.pk_candidates))
    candidates = candidates[:KEY_CANDIDATE_LIMIT]
    room = KEY_CANDIDATE_LIMIT - len(candidates)
    unique_pragmas = list({item["pragma"]: item for item in pragmas if item["pragma"]}.values())
    if room > 0 and unique_pragmas and material.user_ids:
        # Each pragma yields at most two keys per user id.
        pragma_room = math.ceil(room / (2 * len(material.user_ids)))
        built = build_candidate_key_materials_from_pragma_candidates(unique_pragmas[:pragma_room], material.user_ids)
        candidates.extend(built[:room])
    material.candidates = candidates
    return material


# --- decryption ---------------------------------------------------------------------


def find_matching_key(path: Path, material: KeyMaterial) -> Mapping[str, object] | None:
    try:
        with path.open("rb") as handle:
            first_block = handle.read(16)
    except OSError:
        return None
    if len(first_block) != 16:
        return None
    for candidate in material.candidates:
        key, iv = candidate.get("key"), candidate.get("iv")
        if not isinstance(key, bytes) or not isinstance(iv, bytes):
            continue
        round_keys = material.round_keys.get(key)
        if round_keys is None:
            round_keys = material.round_keys[key] = decrypt_round_keys(key)
        if aes_cbc_decrypt(key, iv, first_block, round_keys=round_keys) == SQLITE_HEADER:
            return candidate
    return None


def sqlite_page_size(first_blocks: bytes) -> int:
    """Page size from the SQLite header (bytes 16-17, big-endian; 1 means 65536)."""
    value = int.from_bytes(first_blocks[16:18], "big")
    return 65536 if value == 1 else value


def decrypt_pages_to_file(
    path: Path,
    key: bytes,
    iv: bytes,
    destination: Path,
    *,
    budget: DecryptBudget | None = None,
) -> str:
    """Decrypt every 4 KiB page into ``destination`` in-process; returns the plaintext SHA-256."""
    digest = hashlib.sha256()
    round_keys = decrypt_round_keys(key)
    with path.open("rb") as source, destination.open("wb") as target:
        while True:
            if budget is not None and budget.expired():
                raise DecryptBudgetExceeded
            chunk = source.read(DECRYPT_CHUNK)
            usable = len(chunk) - len(chunk) % 16
            if not usable:
                break
            chunk = chunk[:usable]
            output = b"".join(
                aes_cbc_decrypt(key, iv, chunk[offset : offset + PAGE_SIZE], round_keys=round_keys)
                for offset in range(0, len(chunk), PAGE_SIZE)
            )
            digest.update(output)
            target.write(output)
    return digest.hexdigest()


def remove_plaintext(temp_path: Path) -> bool:
    """Delete the plaintext temp file, retrying Windows sharing violations; True when it is gone."""
    for attempt in range(TEMP_UNLINK_ATTEMPTS):
        try:
            temp_path.unlink()
            return True
        except FileNotFoundError:
            return True
        except OSError:
            time.sleep(0.05 * (attempt + 1))
    return not temp_path.exists()


def decrypt_chat_database(
    path: Path,
    material: KeyMaterial,
    *,
    remaining_rows: int,
    budget: DecryptBudget | None = None,
) -> DatabaseResult:
    budget = budget if budget is not None else DecryptBudget.start()
    if not material.candidates:
        return DatabaseResult(path, "no-key-material")
    if remaining_rows <= 0:
        return failed(path, "row-budget", status="budget")
    matched = find_matching_key(path, material)
    if matched is None:
        return DatabaseResult(path, "key-mismatch", tried=len(material.candidates))
    key, iv = matched["key"], matched["iv"]
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            header = aes_cbc_decrypt(key, iv, handle.read(32))  # type: ignore[arg-type]
    except (OSError, ValueError):
        return failed(path, "stat-error", matched=matched)
    if size > DECRYPT_LIMIT_BYTES:
        result = DatabaseResult(path, "size-cap", matched=matched, reason=f"{size} > {DECRYPT_LIMIT_BYTES} bytes")
        result.reason_code = "size-cap"
        return result
    if sqlite_page_size(header) != PAGE_SIZE:
        return failed(path, "page-size-mismatch", matched=matched)
    if size > budget.remaining_bytes:
        return failed(path, "byte-budget", status="budget", matched=matched)
    if budget.expired():
        return failed(path, "time-budget", status="budget", matched=matched)
    budget.remaining_bytes -= size
    wal = scan_wal(path, page_size=PAGE_SIZE)
    wal_bytes = len(wal.pages) * PAGE_SIZE
    if wal_bytes > min(budget.remaining_bytes, DECRYPT_LIMIT_BYTES):
        wal = not_applied(wal, REASON_TEXTS["byte-budget"])
    else:
        budget.remaining_bytes -= wal_bytes
    handle_fd, temp_name = tempfile.mkstemp(prefix="rt-kakao-", suffix=".sqlite")  # created 0600
    os.close(handle_fd)
    temp_path = Path(temp_name)
    result = failed(path, "unexpected-error", matched=matched)
    try:
        plain_sha256 = decrypt_pages_to_file(path, key, iv, temp_path, budget=budget)  # type: ignore[arg-type]
        if wal.pages:
            round_keys = decrypt_round_keys(key)  # type: ignore[arg-type]
            apply_wal(
                path, temp_path, wal, page_size=PAGE_SIZE,
                decrypt_page=lambda page: aes_cbc_decrypt(key, iv, page, round_keys=round_keys),  # type: ignore[arg-type]
            )
        try:
            messages, total = read_chat_messages(temp_path, remaining_rows=remaining_rows)
        except sqlite3.DatabaseError:
            if not wal.pages:
                raise
            wal = not_applied(wal, "WAL을 반영하면 DB가 읽히지 않아 본 파일만 읽음")
            plain_sha256 = decrypt_pages_to_file(path, key, iv, temp_path, budget=budget)  # type: ignore[arg-type]
            messages, total = read_chat_messages(temp_path, remaining_rows=remaining_rows)
        if wal.pages:
            plain_sha256 = str(compute_hashes(temp_path)["sha256"])
        result = DatabaseResult(
            path, "decrypted", messages=messages, matched=matched, decrypted_sha256=plain_sha256,
            truncated=total > len(messages), message_row_total=total, wal=wal,
        )
    except DecryptBudgetExceeded:
        result = failed(path, "time-budget", status="budget", matched=matched)
    except OSError:
        result = failed(path, "read-error", matched=matched)
    except sqlite3.DatabaseError:
        result = failed(path, "sqlite-error", matched=matched)
    except (ValueError, UnicodeError):
        result = failed(path, "format-error", matched=matched)
    except Exception:  # one database must not abort the provider; exception text may carry key bytes
        result = failed(path, "unexpected-error", matched=matched)
    finally:
        result.temp_cleanup_failed = not remove_plaintext(temp_path)
    return result


# --- decrypted SQLite -> message dicts -------------------------------------------------


def pick_column(columns: Sequence[str], role: str) -> str:
    lowered = {column.lower(): column for column in columns}
    for hint in COLUMN_HINTS[role]:
        if hint in lowered:
            return lowered[hint]
    return ""


def pick_message_table(connection: sqlite3.Connection) -> tuple[str, list[str]]:
    tables = [str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
    ranked = sorted(
        tables,
        key=lambda name: next((index for index, hint in enumerate(TABLE_HINTS) if hint == name.lower()), len(TABLE_HINTS)),
    )
    for table in ranked:
        columns = [str(row[1]) for row in connection.execute(f"PRAGMA table_info({quote(table)})")]
        if pick_column(columns, "text") and (pick_column(columns, "time") or pick_column(columns, "author")):
            return table, columns
    return "", []


def quote(identifier: str) -> str:
    return '"' + identifier.replace('"', '""') + '"'


def epoch_to_iso(value: object) -> str:
    if isinstance(value, bool) or not isinstance(value, (int, float, str, bytes)):
        return ""
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return ""
    if not math.isfinite(number) or number <= 0:
        return ""
    if number > 1e14:
        number /= 1_000_000
    elif number > 1e11:
        number /= 1000
    try:
        return dt.datetime.fromtimestamp(number, tz=dt.timezone.utc).isoformat().replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return ""


def read_chat_messages(sqlite_path: Path, *, remaining_rows: int) -> tuple[list[dict[str, object]], int]:
    """The first ``remaining_rows`` messages by time, and how many the table holds."""
    connection = sqlite3.connect(f"{sqlite_path.resolve().as_uri()}?mode=ro&immutable=1", uri=True)
    try:
        table, columns = pick_message_table(connection)
        if not table:
            return [], 0
        mapping = {role: pick_column(columns, role) for role in COLUMN_HINTS}
        selected = ["rowid", *dict.fromkeys(column for column in mapping.values() if column)]
        order = mapping["time"] or "rowid"
        sql = f"SELECT {', '.join(quote(c) if c != 'rowid' else c for c in selected)} FROM {quote(table)} ORDER BY {quote(order) if order != 'rowid' else order}, rowid LIMIT ?"
        rows = connection.execute(sql, (max(remaining_rows, 0),)).fetchall()
        total = int(connection.execute(f"SELECT COUNT(*) FROM {quote(table)}").fetchone()[0])
    finally:
        connection.close()
    messages: list[dict[str, object]] = []
    for values in rows:
        record = dict(zip(selected, values))
        messages.append(
            {
                "table": table,
                **{role: record.get(column) for role, column in mapping.items() if column},
                "rowid": record["rowid"],
                "deleted_column": mapping["deleted"],
            }
        )
    return messages, total


def message_attachments(raw: object, message_type: int) -> tuple[list[dict[str, object]], dict[str, object]]:
    """Files of the message, and the links, mentions and reply target its text refers to."""
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw or "")
    if text.strip() in ("", "{}", "[]", "null"):
        return [], {}
    try:
        parsed = evidence_json(text)
    except JSON_READ_ERRORS:
        return [{"parse_error": True, "attachment_json_sha256": sha256_text(text)}], {}
    items = parsed if isinstance(parsed, list) else [parsed]
    out: list[dict[str, object]] = []
    references: dict[str, object] = {}
    for entry in items:
        if not isinstance(entry, Mapping):
            continue
        references.update(message_references(entry))
        files = file_part(entry)
        if not files:
            continue
        for item in expand_kakaotalk_attachment_items(files):
            out.append(
                {
                    "name": kakao_attachment_display_name(item),
                    "media_class": classify_kakaotalk_attachment(message_type, item),
                    "mime": str(first_attachment_scalar(item, "mt", "mime", "contentType") or ""),
                    "declared_size": first_attachment_scalar(item, "size", "s", "sl"),
                    "checksums": kakao_attachment_checksums(item),
                    "basenames": kakao_attachment_basenames(item)[:10],
                }
            )
    return out, references


def deletion_scope(message: Mapping[str, object]) -> str:
    """Who the message was deleted for, where the column that says so is a documented one."""
    if kakaotalk_flag_set(message.get("deleted_for_all")):
        return "모두에게서 삭제"
    if kakaotalk_flag_set(message.get("deleted")) and str(message.get("deleted_column") or "").lower() == "deleted":
        return "나에게서만 삭제"
    return ""


def deleted_state(message: Mapping[str, object], message_type: int | None) -> str:
    if kakaotalk_flag_set(message.get("deleted")) or kakaotalk_flag_set(message.get("deleted_for_all")):
        return "deleted"
    if message_type is None:
        return "확인 못 함(메시지 종류 값 손상)"
    if message_type >= DELETED_TYPE_FLAG:
        return "확인 필요(type ≥ 16384 표식)"
    return ""


# --- shared pictures -----------------------------------------------------------------


def classify_picture(path: Path) -> str:
    """``saved-file`` (KakaoTalk_<time>.ext), ``received-folder`` or ``app-cache``; "" = not a KakaoTalk picture."""
    if path.suffix.lower() not in PICTURE_SUFFIXES:
        return ""
    if SAVED_NAME_RE.match(path.name):
        return "saved-file"
    parents = [unicodedata.normalize("NFC", part).lower() for part in path.parent.parts]
    if any(part in RECEIVED_FOLDER_NAMES for part in parents):
        return "received-folder"
    if "appdata" in parents and any("kakaotalk" in part or part == "kakao" for part in parents):
        return "app-cache"
    return ""


def find_picture_paths(root: Path) -> Iterable[tuple[Path, str]]:
    """KakaoTalk pictures under ``root``: the first ``PICTURE_ROW_LIMIT`` by path (bounded heap, no full-tree sort)."""
    matches = (
        (str(path).lower(), path, kind)
        for path in iter_evidence_paths(root, "*")
        for kind in (classify_picture(path),)
        if kind and path.is_file()
    )
    for _key, path, kind in heapq.nsmallest(PICTURE_ROW_LIMIT, matches, key=lambda item: item[0]):
        yield path, kind


def sniff_mime(path: Path) -> str:
    try:
        with path.open("rb") as handle:
            header = handle.read(16)
    except OSError:
        return ""
    for magic, mime in MAGIC_MIME:
        if header.startswith(magic):
            return mime
    if header[:4] == b"RIFF" and header[8:12] == b"WEBP":
        return "image/webp"
    if header[4:8] == b"ftyp":
        brand = header[8:12]
        return "image/heic" if brand in (b"heic", b"heix", b"mif1") else "video/mp4"
    if path.suffix.lower() == ".cng":
        return "application/octet-stream"
    return ""


def saved_name_time(name: str) -> str:
    match = SAVED_NAME_RE.match(name)
    if not match:
        return ""
    try:
        moment = dt.datetime.strptime(match.group("date") + match.group("time"), "%Y%m%d%H%M%S")
    except ValueError:
        return ""
    if match.group("ms"):
        moment = moment.replace(microsecond=int(match.group("ms")) * 1000)
    return moment.isoformat(timespec="milliseconds")


def build_picture_entry(path: Path, kind: str) -> dict[str, object]:
    try:
        size = path.stat().st_size
    except OSError:
        size = 0
    hashes: Mapping[str, object] = {}
    if 0 < size <= PICTURE_HASH_LIMIT:
        try:
            hashes = compute_hashes(path)
        except OSError:
            hashes = {}
    lowered = str(path).lower()
    return {
        "path": path,
        "kind": kind,
        "size": size,
        "hashes": {key: str(value).lower() for key, value in hashes.items()},
        "mime": sniff_mime(path),
        "is_thumbnail": "thumb" in lowered or path.suffix.lower() == ".cng",
        "download_time": saved_name_time(path.name),
        "link": None,
    }


HASH_LIKE_RE = re.compile(r"[0-9a-f]{16,}")


def distinctive_name(name: str, checksums: Iterable[object] = ()) -> bool:
    """Basename linking only for names that identify one file: ``KakaoTalk_*`` or hash-like stems."""
    lowered = name.lower()
    stem = Path(lowered).stem
    if lowered.startswith("kakaotalk_") or HASH_LIKE_RE.search(stem):
        return True
    return bool(stem) and stem in {str(value).lower() for value in checksums}


def link_pictures(pictures: Sequence[dict[str, object]], messages: Sequence[Mapping[str, object]]) -> None:
    by_hash: dict[str, list[dict[str, object]]] = {}
    by_name: dict[str, list[dict[str, object]]] = {}
    for picture in pictures:
        for value in dict(picture["hashes"]).values():  # type: ignore[arg-type]
            by_hash.setdefault(str(value), []).append(picture)
        by_name.setdefault(Path(str(picture["path"])).name.lower(), []).append(picture)
    for message in messages:
        for attachment in message.get("attachments") or []:
            if not isinstance(attachment, Mapping):
                continue
            hits: list[tuple[dict[str, object], str]] = []
            for checksum in attachment.get("checksums") or []:
                hits.extend((picture, "checksum") for picture in by_hash.get(str(checksum).lower(), []))
            matched_ids = {id(picture) for picture, _method in hits}
            for name in attachment.get("basenames") or []:
                if not distinctive_name(str(name), attachment.get("checksums") or []):
                    continue
                hits.extend(
                    (picture, "basename") for picture in by_name.get(str(name).lower(), []) if id(picture) not in matched_ids
                )
            for picture, method in hits:
                link = {
                    "message_id": message.get("message_id"),
                    "conversation_id": message.get("conversation_id"),
                    "sender": message.get("sender"),
                    "timestamp": message.get("timestamp"),
                    "method": method,
                    "source_path": message.get("source_path"),
                }
                links = picture.setdefault("links", [])
                if not links or links[-1] != link:  # type: ignore[index]
                    links.append(link)  # type: ignore[union-attr]
                if picture["link"] is None or (method == "checksum" and picture["link"]["method"] != "checksum"):  # type: ignore[index]
                    picture["link"] = link
                local = message.setdefault("attachment_local_paths", [])
                if isinstance(local, list) and str(picture["path"]) not in local and len(local) < 10:
                    local.append(str(picture["path"]))


# --- rows ------------------------------------------------------------------------------


def message_details(
    message: Mapping[str, object],
    *,
    result: DatabaseResult,
    source_sha256: str,
) -> dict[str, object]:
    matched = result.matched or {}
    user_hash = str(matched.get("user_id_sha256") or "")
    numbers, unread = read_numbers(message_type=message.get("type"))
    message_type = numbers["message_type"]
    time_raw = message.get("time")
    timestamp = epoch_to_iso(time_raw)
    if not timestamp and time_raw not in (None, "", 0, "0"):
        unread = unread_note([*(unread.get("unread_fields") or ()), "timestamp"])  # type: ignore[misc]
    text_raw = message.get("text")
    stored_text = text_raw.decode("utf-8", errors="replace") if isinstance(text_raw, bytes) else str(text_raw or "")
    replaced = bool(stored_text) and kakaotalk_flag_set(message.get("deleted_for_all"))
    text = "" if replaced else stored_text
    author = str(message.get("author") if message.get("author") is not None else "")
    chat_match = CHATLOG_PATTERN.match(result.path.name)
    chat_id = str(message.get("chat") or (chat_match.group("chat_id") if chat_match else ""))
    attachments, references = message_attachments(message.get("attachment"), message_type or 0)
    direction = ""
    if user_hash and author:
        direction = "발신" if sha256_text(author) == user_hash else "수신"
    return {
        "service": "KakaoTalk PC",
        "conversation_id": chat_id,
        "sender": author,
        "direction": direction,
        "timestamp": timestamp,
        **({"timestamp_raw": str(time_raw)} if not timestamp and time_raw not in (None, "") else {}),
        "message_id": str(message.get("id") if message.get("id") is not None else message.get("rowid")),
        "message_type": message_type,
        **({"message_type_note_ko": "종류 값 없음(0은 기록된 값이 아님)"} if message.get("type") is None else {}),
        "message_text": text[:MESSAGE_TEXT_LIMIT],
        "message_text_preview": ENCRYPTED_DELETED_NOTICE if replaced else " ".join(text.split())[:PREVIEW_LIMIT],
        "message_text_truncated": len(text) > MESSAGE_TEXT_LIMIT,
        "message_text_sha256": sha256_text(text) if text else "",
        **(
            {"stored_ciphertext": stored_text[:MESSAGE_TEXT_LIMIT], "stored_ciphertext_sha256": sha256_text(stored_text)}
            if replaced
            else {}
        ),
        "attachment_name": ", ".join(str(item.get("name") or "") for item in attachments if item.get("name"))[:500],
        "attachments": attachments,
        "attachment_count": len(attachments),
        **references,
        "deleted_state": deleted_state(message, message_type),
        "deletion_scope": deletion_scope(message),
        "source_table": str(message.get("table") or ""),
        "source_rowid": message.get("rowid"),
        "source_path": str(result.path.resolve()),
        "source_sha256": source_sha256,
        "source_offset": None,
        "decrypted_sha256": result.decrypted_sha256,
        "key_source": str(matched.get("source") or ""),
        "key_derivation": str(matched.get("key_derivation") or ""),
        "pragma_variant": str(matched.get("pragma_variant") or ""),
        "matched_user_id_sha256": user_hash,
        "recovery_method": "decrypted-legacy-page-aes",
        "parser": "kakaotalk-windows-messages",
        "parser_version": PARSER_VERSION,
        "validation_required": True,
        "privacy_legal_warning": "카카오톡 대화 본문입니다. 법적 권한 범위 안에서만 열람·보고하십시오.",
        **unread,
    }


def inventory_reason(status: str, *, material: KeyMaterial, db_count: int, results: Sequence[DatabaseResult]) -> str:
    summary = material.public_summary()
    found = (
        f"사용자 ID 후보 {summary['user_id_candidate_count']}개, DeviceInfo {'있음' if material.deviceinfo else '없음'}, "
        f"저장 pragma 후보 {summary['stored_pragma_candidate_count']}개, PK 후보 {summary['pk_candidate_count']}개"
    )
    done = sum(1 for result in results if result.status == "decrypted")
    if status == "decrypted":
        return f"복호 완료 — 대화 DB {db_count}개 중 {done}개를 복구된 키 재료로 복호"
    if status == "partial":
        left = Counter(
            f"{STATUS_LABELS[result.status]}({result.reason})" if result.reason else STATUS_LABELS[result.status]
            for result in results
            if result.status != "decrypted"
        )
        gaps = [f"{label} {count}개" for label, count in left.items()]
        cut = [result for result in results if result.status == "decrypted" and result.truncated]
        if cut:
            read, total = sum(len(result.messages) for result in cut), sum(result.message_row_total or 0 for result in cut)
            gaps.append(f"메시지 상한으로 잘린 DB {len(cut)}개(메시지 {total:,}건 중 {read:,}건)")
        gaps.extend(
            f"{note} {count}개"
            for note, count in Counter(
                str(result.wal.row_fields()["wal_note_ko"]) for result in results if result.status == "decrypted" and result.wal.incomplete
            ).items()
        )
        return f"일부만 복호 — 대화 DB {db_count}개 중 {done}개 복호; {'; '.join(gaps)}"
    if status == "no-chat-database":
        return f"대화 DB 없음 — 카카오톡 흔적은 있으나 chatLogs_*.edb가 증거에 없음 ({found})"
    if status == "no-key-material":
        return f"복호 키 없음 — 키 재료 후보로 키를 만들 수 없음 ({found}; 사용자 ID와 DeviceInfo 또는 pragma가 함께 필요)"
    if status == "key-mismatch":
        tried = max((result.tried for result in results), default=0)
        return (
            f"복호 키 없음 — 키 후보 {tried}개가 모두 첫 페이지 SQLite 헤더와 맞지 않음 "
            f"({found}; 2025-08 이후 SQLCipher 형식이면 실행 중 메모리의 키가 필요)"
        )
    if status == "size-cap":
        return f"크기 상한 초과 — 키는 맞았으나 DB가 복호 상한({DECRYPT_LIMIT_BYTES // (1024 * 1024)} MB)보다 큼"
    if status == "budget":
        reasons = ", ".join(dict.fromkeys(result.reason for result in results if result.status == "budget"))
        return f"복호 예산 소진 — {reasons}(전체 {DECRYPT_TOTAL_BYTES // (1024 * 1024)} MB·{int(DECRYPT_TIME_BUDGET_SECONDS)}초)"
    errored = [result for result in results if result.status == "error"]
    reasons = ", ".join(dict.fromkeys(result.reason for result in errored if result.reason))
    return f"복호 오류 — 대화 DB {db_count}개 중 {len(errored)}개 오류({reasons}), 복호 완료 {done}개"


def overall_status(results: Sequence[DatabaseResult]) -> str:
    """Worst-first: an error anywhere outranks databases that did decrypt; ``decrypted`` means nothing was left out."""
    statuses = {result.status for result in results}
    if "decrypted" in statuses and "error" not in statuses:
        return "decrypted" if all(result.fully_read for result in results) else "partial"
    for status in ("error", "size-cap", "budget", "key-mismatch", "no-key-material"):
        if status in statuses:
            return status
    return "no-chat-database"


def inventory_record(
    profile: Path,
    results: Sequence[DatabaseResult],
    *,
    material: KeyMaterial,
    db_hashes: Mapping[Path, str],
) -> ArtifactRecord:
    status = overall_status(results)
    # The row path is a file (first chat DB of the profile, else the registry source with key material).
    anchor = results[0].path if results else profile
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="kakaotalk-app-inventory",
        path=str(anchor),
        supported=True,
        details={
            "service": "KakaoTalk PC",
            "profile_path": str(profile),
            "decryption_status": status,
            "status_label": STATUS_LABELS.get(status, status),
            "reason": inventory_reason(status, material=material, db_count=len(results), results=results),
            "chat_database_count": len(results),
            "decrypted_database_count": sum(1 for result in results if result.status == "decrypted"),
            "chat_database_status_counts": dict(Counter(result.status for result in results)),
            "message_row_count": sum(len(result.messages) for result in results),
            "message_row_total": sum(result.message_row_total or 0 for result in results),
            "message_rows_truncated": any(result.truncated for result in results),
            "wal_not_fully_applied_count": sum(1 for result in results if result.wal.incomplete),
            "chat_databases": [
                {
                    "path": str(result.path),
                    "sha256": db_hashes.get(result.path, ""),
                    "status": result.status,
                    "status_label": STATUS_LABELS.get(result.status, result.status),
                    "message_row_count": len(result.messages),
                    "message_row_total": result.message_row_total,
                    "reason_code": result.reason_code,
                    **result.wal.row_fields(),
                    "plaintext_temp_cleanup_failed": result.temp_cleanup_failed,
                }
                for result in results[:INVENTORY_DB_LIST_LIMIT]
            ],
            "chat_databases_truncated": len(results) > INVENTORY_DB_LIST_LIMIT,
            "key_material": material.public_summary(),
            "plaintext_temp_cleanup_failed": sum(1 for result in results if result.temp_cleanup_failed),
            "decrypt_backend": "in-process-pure-python",
            "policy": "복구된 키 재료의 결정적 유도만 시도(암호 크래킹·키 전수 탐색 없음)",
            "source_path": str(anchor),
            "source_offset": None,
            "recovery_method": "inventory",
            "parser": "kakaotalk-windows-messages",
            "parser_version": PARSER_VERSION,
        },
    )


def picture_record(picture: Mapping[str, object]) -> ArtifactRecord:
    path = Path(str(picture["path"]))
    hashes = dict(picture["hashes"])  # type: ignore[arg-type]
    link = picture.get("link") or {}
    links = list(picture.get("links") or [])  # type: ignore[call-overload]
    kind = str(picture["kind"])
    location_label = {"saved-file": "저장·다운로드 파일", "received-folder": "받은 파일 폴더", "app-cache": "앱 캐시"}[kind]
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="kakaotalk-shared-picture",
        path=str(path.resolve()),
        supported=True,
        details={
            "service": "KakaoTalk PC",
            "file_name": path.name,
            "download_location": str(path.parent),
            "location_kind": kind,
            "location_label": location_label,
            "download_time": picture.get("download_time") or "",
            "download_time_source": "파일 이름(현지 시각, 시간대 미상)" if picture.get("download_time") else "",
            **({"download_time_timezone": "local-unknown"} if picture.get("download_time") else {}),
            "mime": picture.get("mime") or "",
            "size": picture.get("size"),
            "sha256": hashes.get("sha256", ""),
            "sha1": hashes.get("sha1", ""),
            "md5": hashes.get("md5", ""),
            "is_thumbnail": bool(picture.get("is_thumbnail")),
            "linked_message_id": link.get("message_id") or "",  # type: ignore[union-attr]
            "conversation_id": link.get("conversation_id") or "",  # type: ignore[union-attr]
            "sender": link.get("sender") or "",  # type: ignore[union-attr]
            "message_time": link.get("timestamp") or "",  # type: ignore[union-attr]
            "link_method": link.get("method") or "",  # type: ignore[union-attr]
            "link_status": "메시지 연결됨" if link else "메시지 연결 없음",
            "linked_message_count": len(links),
            "linked_messages": links[:PICTURE_LINK_LIST_LIMIT],
            "source_path": str(path.resolve()),
            "source_offset": 0,
            "recovery_method": "file-inventory",
            "parser": "kakaotalk-windows-shared-pictures",
            "parser_version": PARSER_VERSION,
        },
    )


def collect_kakaotalk_message_rows(
    root: Path,
    *,
    app_databases: Sequence[Path],
    registry_paths: Sequence[Path],
    memory_paths: Sequence[Path],
    has_traces: bool,
    skipped_chat_databases: Sequence[Path] = (),
) -> list[ArtifactRecord]:
    """Message, app-inventory and shared-picture rows for one evidence root.

    ``skipped_chat_databases`` are over the file cap of the caller: they are counted and named, not read."""
    chat_dbs = [path for path in app_databases if CHATLOG_PATTERN.match(path.name)]
    pictures = [build_picture_entry(path, kind) for path, kind in find_picture_paths(root)]
    if not chat_dbs and not has_traces and not pictures:
        return []
    material = gather_key_material(registry_paths, memory_paths) if (chat_dbs or has_traces) else KeyMaterial()
    results: list[DatabaseResult] = []
    db_hashes: dict[Path, str] = {}
    remaining = MESSAGE_ROW_LIMIT
    budget = DecryptBudget.start()
    for db_path in chat_dbs:
        try:
            db_hashes[db_path] = str(compute_hashes(db_path).get("sha256", ""))
        except OSError:
            db_hashes[db_path] = ""
        result = decrypt_chat_database(db_path, material, remaining_rows=remaining, budget=budget)
        remaining -= len(result.messages)
        results.append(result)
    results.extend(failed(path, "file-cap", status="budget") for path in skipped_chat_databases)
    message_rows: list[dict[str, object]] = []
    for result in results:
        for message in result.messages:
            message_rows.append(message_details(message, result=result, source_sha256=db_hashes.get(result.path, "")))
    link_pictures(pictures, message_rows)
    records: list[ArtifactRecord] = [
        ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="kakaotalk-message",
            path=str(details["source_path"]),
            supported=True,
            details=details,
        )
        for details in message_rows
    ]
    by_profile: dict[Path, list[DatabaseResult]] = {}
    for result in results:
        by_profile.setdefault(kakaotalk_profile_root(result.path), []).append(result)
    for profile, profile_results in sorted(by_profile.items(), key=lambda item: str(item[0]).lower()):
        records.append(inventory_record(profile, profile_results, material=material, db_hashes=db_hashes))
    if not results and has_traces:
        anchor = material.sources[0] if material.sources else root
        records.append(inventory_record(anchor, [], material=material, db_hashes=db_hashes))
    records.extend(picture_record(picture) for picture in pictures)
    return records
