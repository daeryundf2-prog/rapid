"""Secret-bearing files: which are withheld, and the text policy for docs output and case DB."""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from pathlib import Path

from ....core.text_edits import Edit, EditedText, Stage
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
PRIVATE_KEY_START = re.compile(r"-----BEGIN (?P<kind>[A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?)-----")
PPK_PRIVATE_START = re.compile(r"(?im)^Private-Lines:[^\S\n]*\d+[^\S\n]*$")
PPK_PRIVATE_END = re.compile(r"(?im)^Private-MAC:")
# WHY: file format: a key body is base64 in lines of 64 to 76 characters. Copied into a script, a JSON value or a one-line
# preview its line ends become escapes, quotes or blanks. A run of hex digits is a hash, not a line of a key.
_KEY_GAP = r"(?:\\[nrt]|\\(?=\r?\n)|[\s\"',;>|#*]|\+(?=\s)){0,64}"
_KEY_LINE = re.compile(r"(?<![A-Za-z0-9+/=])(?![0-9A-Fa-f]+(?![A-Za-z0-9+/=]))[A-Za-z0-9+/=]{40,}")
_NEXT_KEY_LINE = re.compile(_KEY_GAP + r"(?![0-9A-Fa-f]+(?![A-Za-z0-9+/=]))[A-Za-z0-9+/=]{40,}")
_LAST_KEY_LINE = re.compile(_KEY_GAP + r"(?P<line>[A-Za-z0-9+/=]+)")
_KEY_FIELD = re.compile(_KEY_GAP + r"(?:Proc-Type|DEK-Info|Version|Comment|Charset|Hash|MessageID): ")
_KEY_FIELDS_CHARS = 600
_PLAIN_WORD = re.compile(r"[A-Za-z]?[a-z]*")
MASKED_PASSWORD = "(비밀번호 값 — 저장하지 않음)"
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


def _key_body_end(text: str, start: int) -> int:
    """Where the lines of a key body that begins at ``start`` end, for a block without its last line; ``start`` for none."""
    end = start
    if _KEY_FIELD.match(text, start) and (first := _KEY_LINE.search(text, start, start + _KEY_FIELDS_CHARS)):
        end = first.end()
    while line := _NEXT_KEY_LINE.match(text, end):
        end = line.end()
    last = _LAST_KEY_LINE.match(text, end)
    if last and not _PLAIN_WORD.fullmatch(last["line"]) and (end > start or (last.end() == len(text) and len(last["line"]) >= 8)):
        end = last.end()
    return end


def private_key_blocks(text: str, *, only_with_body: bool = False) -> Iterator[tuple[int, int, str]]:
    """``(start, end, kind)`` of the private key blocks in ``text``.

    A block without its last line goes as far as its body does: a script that looks for keys names the first line alone,
    and what follows it there is evidence. ``only_with_body``: the same for a first and a last line with no key between."""
    if "PRIVATE KEY" not in text:
        return
    heads = list(PRIVATE_KEY_START.finditer(text))
    following: dict[str, int] = {}
    next_of_kind = [0] * len(heads)
    for index in range(len(heads) - 1, -1, -1):
        next_of_kind[index] = following.get(heads[index]["kind"], len(text))
        following[heads[index]["kind"]] = heads[index].start()
    last_lines: dict[str, int] = {}
    done = 0
    for head, next_head in zip(heads, next_of_kind):
        if head.start() < done:
            continue
        kind = head["kind"]
        last_line = f"-----END {kind}-----"
        if -1 < last_lines.get(kind, 0) < head.end():
            last_lines[kind] = text.find(last_line, head.end())
        closed = last_lines[kind]
        if -1 < closed < next_head and not (only_with_body and not _KEY_LINE.search(text, head.end(), closed)):
            done = closed + len(last_line)
        else:
            done = _key_body_end(text, head.end())
            if done == head.end():
                continue
        yield head.start(), done, kind


def _private_key_edits(text: str) -> list[Edit]:
    return [(start, end, f"[{kind} — 본문 저장하지 않음]") for start, end, kind in private_key_blocks(text)]


def _ppk_edits(text: str) -> list[Edit]:
    edits: list[Edit] = []
    mac = 0
    for head in PPK_PRIVATE_START.finditer(text):
        if edits and head.start() < edits[-1][1]:
            continue
        if -1 < mac < head.end():
            found = PPK_PRIVATE_END.search(text, head.end())
            mac = found.start() if found else -1
        if mac > -1:
            edits.append((head.start(), mac, "Private-Lines: (본문 저장하지 않음)\n"))
        elif (end := _key_body_end(text, head.end())) > head.end():
            edits.append((head.start(), end, "Private-Lines: (본문 저장하지 않음)"))
    return edits


def _filezilla_edits(text: str) -> list[Edit]:
    """The content of each ``<Pass …>…</Pass>``, read once from start to end."""
    edits: list[Edit] = []
    position = 0
    while (
        (start := FILEZILLA_PASS_START.search(text, position))
        and (opened := text.find(">", start.end()) + 1)
        and (end := FILEZILLA_PASS_END.search(text, opened))
    ):
        edits.append((opened, end.start(), MASKED_PASSWORD))
        position = end.end()
    return edits


def _value_edits(line: re.Pattern[str]) -> Stage:
    return lambda text: [(match.end(1), match.end(), MASKED_PASSWORD) for match in line.finditer(text)]


def _winscp_ini_edits(text: str) -> Sequence[Edit]:
    return _value_edits(SECRET_INI_LINE)(text) if WINSCP_SESSION_SECTION.search(text) else []


def secret_store_stages(path: Path) -> tuple[Stage, ...]:
    """The replacements of :func:`redact_secret_store_text`, in their order."""
    if is_secret_store_path(path):
        return (lambda text: [(0, len(text), WITHHELD_TEXT)] if text else [],)
    stages: list[Stage] = []
    name = path.name.lower()
    # Saved-session INI files only (WinSCP.ini or any .ini with ``[Sessions\…]``): other documents keep their text.
    if name == "winscp.ini":
        stages.append(_value_edits(SECRET_INI_LINE))
    elif name.endswith(".ini"):
        stages.append(_winscp_ini_edits)
    elif name.endswith(".reg"):
        stages.append(_value_edits(SECRET_REG_LINE))
    return (*stages, _filezilla_edits, _private_key_edits, _ppk_edits)


def redact_secret_store_text(path: Path, text: str) -> str:
    """Document text with secrets removed: secret-store files are withheld, saved-password lines of
    WinSCP ``.ini``/``.reg`` text, FileZilla ``<Pass>`` values and private-key blocks (PEM/OpenSSH/PGP/PuTTY)
    are masked."""
    return EditedText(text, secret_store_stages(path)).shown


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
