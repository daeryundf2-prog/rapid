"""Secret-bearing files: which are withheld, and the text policy for docs output, docs index and case DB."""

from __future__ import annotations

import re
from pathlib import Path

from .wallets import INDEXEDDB_EXTENSION, WALLET_EXTENSION_CONTAINERS, WALLET_EXTENSIONS

# Folder sequences (lower-cased path parts) whose files hold keys, seeds or credential blobs.
SECRET_STORE_SEQUENCES: tuple[tuple[str, ...], ...] = (
    ("bitcoin", "wallets"),
    ("electrum", "wallets"),
    ("electrum-ltc", "wallets"),
    ("exodus", "exodus.wallet"),
    ("ethereum", "keystore"),
    ("walletwasabi", "client", "wallets"),
    ("atomic", "local storage"),
    ("coinomi", "coinomi", "wallets"),
    ("monero", "wallets"),
    ("guarda", "local storage"),
    ("com.liberty.jaxx",),
    ("ledger live",),
    ("microsoft", "credentials"),
    ("microsoft", "vault"),
    ("microsoft", "protect"),
)
_SECRET_STORE_BY_FIRST: dict[str, list[tuple[str, ...]]] = {}
for _sequence in SECRET_STORE_SEQUENCES:
    _SECRET_STORE_BY_FIRST.setdefault(_sequence[0], []).append(_sequence)

# WHY: file format: leading blanks are matched within one line; across lines, a file of blank lines took hours.
SECRET_INI_LINE = re.compile(r"(?im)^([^\S\n]*(?:password|proxypassword|tunnelpassword|encryptedpassword|passphrase)\s*=).*$")
# A .reg saved-password value, including ``hex(1):`` data continued over ``\``-terminated lines.
SECRET_REG_LINE = re.compile(
    r'(?im)^([^\S\n]*"(?:password|proxypassword|tunnelpassword|encryptedpassword|passphrase)"\s*=)(?:[^\r\n]*\\\r?\n)*[^\r\n]*'
)
# WinSCP session sections (``[Sessions\name]`` / ``[Sessions]``) mark a WinSCP INI whatever the file is called (portable copies).
WINSCP_SESSION_SECTION = re.compile(r"(?im)^[^\S\n]*\[Sessions[\\\]]")
# FileZilla saved passwords (``<Pass encoding="base64">…</Pass>``) in site manager / recent-server exports.
FILEZILLA_PASS_START = re.compile(r"(?i)<Pass\b")
FILEZILLA_PASS_END = re.compile(r"(?i)</Pass\s*>")
# Any PEM/OpenSSH/PGP private key armour: RSA, EC, OPENSSH, ENCRYPTED, PGP … ``PRIVATE KEY( BLOCK)``.
PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN (?P<kind>[A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?)-----.*?(?:-----END (?P=kind)-----|\Z)", re.DOTALL
)
PPK_PRIVATE_LINES = re.compile(r"(?ims)^Private-Lines:\s*\d+\s*$.*?(?=^Private-MAC:|\Z)")
WITHHELD_TEXT = "(비밀 값이 든 파일 — 정책상 본문을 저장하지 않음)"
# OpenSSH default private key names (``id_rsa.pub`` etc. are public) and server host keys.
SSH_PRIVATE_KEY_NAMES = frozenset({"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk", "identity"})
SSH_HOST_PRIVATE_KEY = re.compile(r"^ssh_host_[a-z0-9]+_key$")
# Browser / mail / FTP credential stores withheld whole: Firefox/Thunderbird ``logins*.json`` (+ ``key3.db`` /
# ``key4.db`` / legacy ``signons.sqlite``), Chromium ``Login Data`` and FileZilla site lists.
SECRET_STORE_NAMES = frozenset(
    {"key3.db", "key4.db", "signons.sqlite", "login data", "login data for account", "sitemanager.xml", "recentservers.xml"}
)
LOGINS_JSON_NAME = re.compile(r"^logins[\w.-]*\.json$")
# Signal Desktop ``config.json`` holds the SQLCipher database key.
SIGNAL_CONFIG_PARENTS = frozenset({"signal", "signal beta"})
SECRET_FILE_SCAN_BYTES = 1024 * 1024


def is_secret_store_path(path: Path) -> bool:
    """A wallet store, browser wallet-extension store, Credentials/Vault/Protect file or private key."""
    parts = [part.lower() for part in path.parts]
    name = parts[-1] if parts else ""
    if name in SSH_PRIVATE_KEY_NAMES or name == "wallet.dat" or name.endswith(".ppk") or SSH_HOST_PRIVATE_KEY.match(name):
        return True
    if name in SECRET_STORE_NAMES or LOGINS_JSON_NAME.match(name):
        return True
    if name == "config.json" and len(parts) > 1 and parts[-2] in SIGNAL_CONFIG_PARENTS:
        return True
    parents = parts[:-1]
    for index, part in enumerate(parents):
        if part in WALLET_EXTENSION_CONTAINERS and index + 1 < len(parts) and parts[index + 1] in WALLET_EXTENSIONS:
            return True
        match = INDEXEDDB_EXTENSION.match(part)
        if match and match.group("id") in WALLET_EXTENSIONS:
            return True
        for sequence in _SECRET_STORE_BY_FIRST.get(part, ()):
            if tuple(parents[index : index + len(sequence)]) == sequence:
                return True
    return False


def _mask_filezilla_passwords(text: str) -> str:
    """``text`` with the content of each ``<Pass …>…</Pass>`` masked, read once from start to end."""
    kept: list[str] = []
    position = 0
    while (
        (start := FILEZILLA_PASS_START.search(text, position))
        and (opened := text.find(">", start.end()) + 1)
        and (end := FILEZILLA_PASS_END.search(text, opened))
    ):
        kept += (text[position:opened], "(비밀번호 값 — 저장하지 않음)")
        position = end.start()
        kept.append(text[position : end.end()])
        position = end.end()
    return "".join((*kept, text[position:]))


def redact_secret_store_text(path: Path, text: str) -> str:
    """Document text with secrets removed: secret-store files are withheld, saved-password lines of
    WinSCP ``.ini``/``.reg`` text, FileZilla ``<Pass>`` values and private-key blocks (PEM/OpenSSH/PGP/PuTTY)
    are masked."""
    if not text:
        return text
    if is_secret_store_path(path):
        return WITHHELD_TEXT
    redacted = text
    name = path.name.lower()
    # Saved-session INI files only (WinSCP.ini or any .ini with ``[Sessions\…]``): other documents keep their text.
    if name == "winscp.ini" or (name.endswith(".ini") and WINSCP_SESSION_SECTION.search(redacted)):
        redacted = SECRET_INI_LINE.sub(r"\1(비밀번호 값 — 저장하지 않음)", redacted)
    if name.endswith(".reg"):
        redacted = SECRET_REG_LINE.sub(r"\1(비밀번호 값 — 저장하지 않음)", redacted)
    redacted = _mask_filezilla_passwords(redacted)
    redacted = PRIVATE_KEY_BLOCK.sub(lambda match: f"[{match.group('kind')} — 본문 저장하지 않음]", redacted)
    return PPK_PRIVATE_LINES.sub("Private-Lines: (본문 저장하지 않음)\n", redacted)


def file_holds_store_secret(path: Path) -> bool:
    """A secret store (:func:`is_secret_store_path`) or a small text file whose secrets
    :func:`redact_secret_store_text` would mask (WinSCP INI/.reg passwords, FileZilla ``<Pass>``,
    private-key blocks): ``extract`` never copies such files verbatim."""
    if is_secret_store_path(path):
        return True
    try:
        if path.stat().st_size > SECRET_FILE_SCAN_BYTES:
            return False
        data = path.read_bytes()
    except OSError:
        return False
    if data[:2] == b"\xfe\xff":
        text = data.decode("utf-16", errors="replace")
    elif data[:2] == b"\xff\xfe" or (len(data) > 1 and data[1:2] == b"\x00"):
        text = data.decode("utf-16-le", errors="replace")
    else:
        text = data.decode("utf-8", errors="replace")
    return redact_secret_store_text(path, text) != text
