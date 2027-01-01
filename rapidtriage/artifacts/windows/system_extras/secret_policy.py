"""Secret-bearing files: which are withheld, and the text policy for docs output and case DB."""

from __future__ import annotations

import re
from bisect import bisect_left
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
_KEY_KIND = r"(?P<kind>[A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?)"
PRIVATE_KEY_BLOCK = re.compile(rf"-----BEGIN {_KEY_KIND}-----.*?(?:-----END (?P=kind)-----|\Z)", re.DOTALL)
PPK_PRIVATE_LINES = re.compile(r"(?ims)^Private-Lines:\s*\d+\s*$.*?(?=^Private-MAC:|\Z)")
PRIVATE_KEY_START = re.compile(rf"-----BEGIN {_KEY_KIND}-----")
PRIVATE_KEY_END = re.compile(rf"-----END {_KEY_KIND}(?=-----)")
PPK_PRIVATE_START = re.compile(r"(?im)^Private-Lines:[^\S\n]*\d+[^\S\n]*$")
PPK_PRIVATE_END = re.compile(r"(?im)^Private-MAC:")
# WHY: format: a key body is base64, here in any run of it; the letter of a ``\\n`` before a run is not part of it.
_KEY_RUN = re.compile(r"(?<![A-Za-z0-9+/=])(?:(?<=\\)[nrt])?(?P<run>[A-Za-z0-9+/=]{12,})")
_KEY_LINE_CHARS = 32
_KEY_START_CHARS = 20
_KEY_REACH_CHARS = 2000
"""How far behind the last run of a key without a last line the next one is looked for."""
_RUN_GAP = re.compile(r"(?:\\+[nrt]|\s)*")
_HEX = re.compile(r"[0-9A-Fa-f]+")
_WORDS = re.compile(r"(?:[A-Z]?[a-z]+(?:[A-Z][a-z]+)*)?\d{0,4}")
_PPK_MASK = "Private-Lines: (본문 저장하지 않음)"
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


def _is_key_run(run: str, *, in_key: bool) -> bool:
    """Whether ``run`` is a piece of a key and no hash, path or name. ``in_key``: a whole line of the key was before it."""
    if _HEX.fullmatch(run) or all(_WORDS.fullmatch(part) for part in run.split("/")):
        return False
    if len(run) >= _KEY_LINE_CHARS:
        return True
    mixed = run != run.lower() and run != run.upper()
    return mixed and (in_key or (len(run) >= _KEY_START_CHARS and sum(not char.isalpha() for char in run) >= 2))


def _key_runs(text: str, head: tuple[int, int], stop: int) -> list[tuple[int, int]]:
    """Places of the key behind its first line ``head`` and before ``stop``, for a key without its last line.

    Each run of base64 is one, whatever stands between (the time of a log line, a quote, a damaged line); that is kept.
    Runs with nothing but blanks between are one place, and the first line belongs to a run right behind it."""
    places: list[tuple[int, int]] = []
    in_key = False
    reached = head[1]
    for found in _KEY_RUN.finditer(text, head[1], stop):
        start, end = found.span("run")
        if start - reached > _KEY_REACH_CHARS:
            break
        if not _is_key_run(found["run"], in_key=in_key):
            continue
        in_key = in_key or end - start >= _KEY_LINE_CHARS
        before = places[-1] if places else head
        if _RUN_GAP.fullmatch(text, before[1], start):
            places[-1:] = [(before[0], end)]
        else:
            places.append((start, end))
        reached = end
    return places


def private_key_places(text: str, *, only_with_body: bool = False) -> Iterator[tuple[int, int, str]]:
    """``(start, end, kind)`` of the private keys in ``text`` that is only shown, in rising order.

    Of a key without its last line only the key itself is one: a script that looks for keys names the first line alone,
    and what follows it there is evidence. ``only_with_body``: the same for a first and a last line with no key between."""
    if "PRIVATE KEY" not in text:
        return
    heads = list(PRIVATE_KEY_START.finditer(text))
    last_lines: dict[str, list[int]] = {}
    for found in PRIVATE_KEY_END.finditer(text):
        last_lines.setdefault(found["kind"], []).append(found.start())
    following: dict[str, int] = {}
    next_of_kind = [0] * len(heads)
    for index in range(len(heads) - 1, -1, -1):
        next_of_kind[index] = following.get(heads[index]["kind"], len(text))
        following[heads[index]["kind"]] = heads[index].start()
    done = 0
    for index, head in enumerate(heads):
        if head.start() < done:
            continue
        kind = head["kind"]
        ends = last_lines.get(kind, [])
        at = bisect_left(ends, head.end())
        closed = ends[at] if at < len(ends) else len(text)
        stop = heads[index + 1].start() if index + 1 < len(heads) else len(text)
        if closed < next_of_kind[index] and not (only_with_body and not _key_runs(text, head.span(), min(stop, closed))):
            done = closed + len(f"-----END {kind}-----")
            yield head.start(), done, kind
        else:
            yield from ((start, end, kind) for start, end in _key_runs(text, head.span(), stop))


def _private_key_edits(text: str) -> list[Edit]:
    return [(found.start(), found.end(), _key_mask(found["kind"])) for found in PRIVATE_KEY_BLOCK.finditer(text)]


def _shown_private_key_edits(text: str) -> list[Edit]:
    return [(start, end, _key_mask(kind)) for start, end, kind in private_key_places(text)]


def _key_mask(kind: str) -> str:
    return f"[{kind} — 본문 저장하지 않음]"


def _ppk_edits(text: str) -> list[Edit]:
    return [(found.start(), found.end(), f"{_PPK_MASK}\n") for found in PPK_PRIVATE_LINES.finditer(text)]


def _shown_ppk_edits(text: str) -> list[Edit]:
    heads = list(PPK_PRIVATE_START.finditer(text))
    ends = [found.start() for found in PPK_PRIVATE_END.finditer(text)] if heads else []
    edits: list[Edit] = []
    for index, head in enumerate(heads):
        stop = heads[index + 1].start() if index + 1 < len(heads) else len(text)
        at = bisect_left(ends, head.end())
        if at < len(ends) and ends[at] < stop:
            edits.append((head.start(), ends[at], f"{_PPK_MASK}\n"))
        else:
            edits += ((start, end, _PPK_MASK) for start, end in _key_runs(text, head.span(), stop))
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


def secret_store_stages(path: Path, *, only_shown: bool = False) -> tuple[Stage, ...]:
    """The replacements of :func:`redact_secret_store_text`, in their order.

    Text that is stored or copied loses all that follows the first line of a private key without a last line.
    ``only_shown``: text that is shown and not stored loses the key alone (:func:`private_key_places`)."""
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
    keys = (_shown_private_key_edits, _shown_ppk_edits) if only_shown else (_private_key_edits, _ppk_edits)
    return (*stages, _filezilla_edits, *keys)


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
