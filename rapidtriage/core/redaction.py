"""Remove identifying text from diagnostics that leave this PC.

The crash report export and the support bundle share this one scrubber. It removes
file paths and names, account and person names it can recognise, e-mail addresses,
tokens and keys, IP and hardware addresses. RapidTriage's own module paths and line
numbers stay, so a traceback is still useful.

Free text cannot be proven clean by patterns. When unsure this module removes: an
unquoted path swallows the rest of its line. The bundle's README tells the sender to
read the files before sending them.
"""

from __future__ import annotations

import getpass
import ipaddress
import os
import platform
import re
import sys
import sysconfig
import unicodedata
from collections.abc import Iterable, Mapping
from functools import lru_cache
from pathlib import Path

PATH = "<경로>"
FILE = "<파일>"
NAME = "<이름>"
EMAIL = "<이메일>"
SECRET = "<비밀값>"
TOKEN = "<토큰>"
VALUE = "<값>"
ADDRESS = "<주소>"
MAX_LINE_CHARS = 4000
MAX_DEPTH = 12

_PACKAGE_DIR = Path(__file__).resolve().parents[1]
_EXTENSIONS = (
    r"docx?|docm|xlsx?|xlsm|pptx?|pdf|hwpx?|hwt|rtf|odt|ods|txt|csv|tsv|md|eml|emlx|msg|pst|ost|mbox|"
    r"jpe?g|png|gif|bmp|tiff?|webp|heic|heif|psd|ai|mp4|m4v|mov|avi|mkv|wmv|3gp|ts|mp3|wav|m4a|aac|flac|ogg|amr|"
    r"zip|7z|rar|alz|egg|tar|gz|tgz|bz2|xz|cab|iso|e01|ex01|l01|aff4?|dd|raw|img|bin|vmdk|vhdx?|vdi|qcow2|ova|"
    r"evtx?|etl|db|db-wal|db-shm|sqlite3?|edb|mdb|accdb|dat|reg|lnk|pf|url|html?|mhtml?|xml|json|jsonl|ya?ml|ini|cfg|log|"
    r"exe|dll|sys|msi|bat|cmd|ps1|vbs|js|jar|apk|ipa|py|sql|bak|tmp|plist|vcf|ics|key|pem|pfx|p12"
)
_STOP = r"\"<>|\r\n\t\x00"
_REST = rf"[^{_STOP}:*?]*"

_FRAME = re.compile(r'^(?P<head>[\s|+]*)File "(?P<path>[^"]*)", line (?P<line>\d+)(?:, in (?P<name>[\w.<>]+))?\s*$')
_OWN_CODE = re.compile(r"^(?:.*/)?(rapidtriage(?:/[A-Za-z_][A-Za-z0-9_]*)*\.py)$")
_SITE_CODE = re.compile(r"^.*/(?:site|dist)-packages/((?:[A-Za-z0-9_.\-]+/)*[A-Za-z0-9_.\-]+\.py)$")
_OWN_MODULE = re.compile(r"(?<![\w/\\])rapidtriage(?:[\\/][A-Za-z_][A-Za-z0-9_]*)+\.py(?::\d+)?(?![\w\\/])")
_CRASH_ID = re.compile(r"crash-\d{8}T\d{6}Z-[0-9a-f]{8}")
_QUOTED = re.compile(r"""(?<![\w\\])(['"])((?:\\.|(?!\1)[^\\\n])*)\1(?!\w)""")
_PLAIN_QUOTED = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-]*|[\d.\-+%, ]*")
_API_PATH = re.compile(r"/api(?:/[^\s\"'<>,;?#)\x00]*)?(?:\?[^\s\"'<>\x00]*)?")
_API_KEEP = re.compile(r"/api(?:/[a-z\-]+)?|/api/[a-z\-]+(?:/(?:[a-z\-]+|\{[a-z_]+\}))*")
_URL = re.compile(r"\b[A-Za-z][A-Za-z0-9+.\-]{1,15}://[^\s\"'<>\x00]*")
_LOOPBACK_URL = re.compile(r"(https?://(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?)(?:[/?#].*)?", re.IGNORECASE)
_DRIVE_PATH = re.compile(rf"(?<![A-Za-z0-9])[A-Za-z]:[\\/]{_REST}")
_BACKSLASH_PATH = re.compile(rf"(?<![^\s'{_STOP}:*?])[^\s'{_STOP}:*?]*\\{_REST}(?::[\\/]{_REST})?")
_POSIX_PATH = re.compile(rf"(?<![\w.<>/~])~?/(?=[^\s/'{_STOP}]){_REST}")
_RELATIVE_PATH = re.compile(
    rf"(?<![^\s'()\[\],;={_STOP}:/])[^\s'()\[\],;={_STOP}:/]+/(?:[^'{_STOP}:/]*/)*[^\s'{_STOP}:/,;)]*(?:[^'{_STOP}:/]*?\.(?:{_EXTENSIONS})(?![A-Za-z0-9]))?",
    re.IGNORECASE,
)
_PLAIN_SLASH = re.compile(
    r"(?:application|text|image|audio|video|multipart|font|message)/[\w.+\-]+|[\d.,]+/[\d.,]+|and/or|n/a", re.IGNORECASE
)
_NAME_START = rf"(?<![^\s'()\[\]{{}},;={_STOP}:/\\*?])"
_FILE_NAME = re.compile(
    rf"{_NAME_START}[^\s'()\[\]{{}},;={_STOP}:/\\*?]+\.(?:{_EXTENSIONS})(?![A-Za-z0-9]|_[a-z])", re.IGNORECASE
)
_ANY_FILE_NAME = re.compile(rf"{_NAME_START}[^\s'()\[\]{{}},;={_STOP}:/\\*?]+\.[A-Za-z0-9]{{1,8}}(?![A-Za-z0-9])")
_OWN_FILE = re.compile(r"rapidtriage[a-z0-9.\-]*|runs(?:-[a-z\-]+)?\.jsonl?")
_EMAIL = re.compile(r"(?<![^\s<>\"'(),:;\\/|=\[\]\x00@])[^\s<>\"'(),:;\\/|=\[\]\x00@]+@[^\s<>\"'(),:;\\/|=\[\]\x00@]+")
_KEY_VALUE = re.compile(
    r"(?P<key>(?<![\w\-])[\w\-]*(?:token|secret|passw(?:or)?d|passphrase|pwd|api[_\-]?key|private[_\-]?key|access[_\-]?key|credential|session[_\-]?id)s?"
    r"|비밀번호|암호|토큰)(?P<mid>[\"']?\s*(?:[:=]|%(?:25)*3[AD])\s*)(?:[\"']?(?:bearer|basic|token)\s+)?(?P<value>\"[^\"]*\"|'[^']*'|[^\s\"'&,;}\]\x00]+)",
    re.IGNORECASE,
)
_HEADER_SECRET = re.compile(r"\b(authorization|(?:set-)?cookie)([\"']?\s*[:=]\s*)[^\r\n]+", re.IGNORECASE)
_OPTION_SECRET = re.compile(r"(--(?:auth-)?token|--password)([\s=]+)(\S+)", re.IGNORECASE)
_BEARER = re.compile(r"\b(bearer)\s+[\w.~+/=\-]+", re.IGNORECASE)
_KNOWN_KEY = re.compile(
    r"\b(?:(?:sk|pk|rk)[-_][\w\-]{10,}|gh[pousr]_\w{16,}|github_pat_\w+|glpat-[\w\-]+|hf_\w{16,}|(?:AKIA|ASIA)[0-9A-Z]{12,}"
    r"|AIza[\w\-]{20,}|xox[a-z]-[\w\-]+|eyJ[\w\-]+\.[\w\-]+(?:\.[\w\-]+)?)"
)
_LONG_WORD = re.compile(r"[A-Za-z0-9_\-+=]{20,}")
_LABELLED_SECRET = re.compile(r"(?<![\w\-])(?:tok|token|key|secret|pass(?:word)?)[-_](?=[\w\-]*\d)[A-Za-z0-9_\-]{6,}", re.IGNORECASE)
_PERCENT_TEXT = re.compile(r"(?<!\S)\S*(?:%[0-9A-Fa-f]{2}){2,}\S*")
_SID = re.compile(r"\bS-1-\d+(?:-\d+)+\b")
_MAC = re.compile(r"(?<![0-9A-Fa-f:\-])(?:[0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:\-])")
_IPV4 = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?!\.?\d)")
_IPV6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:%\w+)?(?![\w:])")
_KOREAN_NUMBER = re.compile(r"(?<!\d)(?:01\d[\- ]?\d{3,4}[\- ]?\d{4}|\d{6}-[1-8]\d{6})(?!\d)")
_LABELLED_NAME = re.compile(
    r"(?P<label>이름|성명|작성자|검토자|분석관|분석가|담당자|검사관|수사관|조사관|피의자|피해자|사용자|계정|소유자|의뢰인|대상자"
    r"|\b(?:user(?:[_ ]?name)?|owner|reviewer|examiner|analyst|actor|author|account|host(?:name)?|computer(?:[_ ]?name)?))"
    r"(?P<mid>[\"']?\s*[:=]\s*)(?P<value>\"[^\"]*\"|'[^']*'|[^\"',;|)\r\n\x00]+)",
    re.IGNORECASE,
)
_HONORIFIC = re.compile(r"[가-힣]{2,4}(?=\s*(?:님|씨)(?:[이의가은는을를께도]|(?![가-힣])))")
_PATH_PARTS = re.compile(rf"(?:(?<![A-Za-z0-9])[A-Za-z]:[\\/]|\\\\|~|(?<![\w.<>:/])/|(?<![^\s'{_STOP}:\\/*?])[^\s'{_STOP}:\\/*?]+[\\/])[^{_STOP}:*?]*")

_HOME_PARENTS = frozenset({"users", "home", "documents and settings", "사용자"})
_COMMON_PARTS = frozenset({
    "users", "user", "home", "public", "default", "admin", "administrator", "root", "runner", "guest", "test", "system", "local",
    "documents and settings", "program files", "program files (x86)", "programdata", "appdata", "windows", "system32", "syswow64",
    "onedrive", "rapidtriage", "사용자", "공용", "바탕 화면", "바탕화면", "문서", "다운로드", "사진", "동영상", "음악", "파일", "폴더", "새 폴더",
    "사건", "케이스", "증거", "증거물", "자료", "결과", "출력", "입력", "분석", "처리", "작업", "백업", "보고서", "원본", "사본", "복사본", "이미지", "메일",
    "테스트", "프로그램", "데이터", "로그", "임시", "검토", "이력서", "계약서", "경로", "이름", "오류", "실행", "저장",
})
_SURNAMES = "김이박최정강조윤장임한오서신권황안송전홍유고문양손배백허남심노하곽성차주우구민진지엄채원천방공현함변염여추도소석선설마길연위표명기반왕금옥육인맹제모탁국어은편용"
_KOREAN_NAME = re.compile(rf"(?<![가-힣])[{_SURNAMES}][가-힣]{{2}}(?![가-힣])")
_SENSITIVE_KEYS = ("token", "secret", "password", "credential", "cookie", "api_key", "apikey")
_NAME_KEYS = frozenset({"owner", "actor", "reviewer", "examiner", "user", "username", "hostname", "requested_by"})
_DIGEST = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_DIGEST_KEYS = ("hash", "sha256", "commit")
_VALUE_DIGEST_KEYS = frozenset({"value_hash", "row_hash"})


def machine_identity() -> list[str]:
    """Account and computer names of this PC and the configured reviewer."""
    names = [os.environ.get(key, "") for key in ("USERNAME", "USER", "USERDOMAIN", "COMPUTERNAME", "RAPIDTRIAGE_REVIEWER")]
    names.append(platform.node())
    try:
        names.append(getpass.getuser())
    except (ImportError, KeyError, OSError):
        pass
    try:
        names.append(Path.home().name)
    except RuntimeError:
        pass
    return [name for name in names if name]


@lru_cache(maxsize=1)
def _stdlib_dir() -> str:
    return str(Path(sysconfig.get_path("stdlib")).resolve()).replace("\\", "/") + "/"


def _slashes(path: str) -> str:
    return re.sub(r"\\+", "/", path)


def _code_path(path: str) -> tuple[str, bool]:
    """A traceback frame's path without its machine-specific folders; ``True`` for RapidTriage's own code."""
    if re.fullmatch(r"<[\w .]+>", path, re.ASCII):
        return path, False
    plain = _slashes(path)
    own = _OWN_CODE.match(plain)
    if own:
        return own.group(1), True
    site = _SITE_CODE.match(plain)
    if site:
        return f"site-packages/{site.group(1)}", False
    stdlib = _stdlib_dir()
    if plain.lower().startswith(stdlib.lower()):
        return f"python/{plain[len(stdlib):]}", False
    name = plain.rpartition("/")[2]
    if name.endswith(".py") and name[:-3] in sys.stdlib_module_names:
        return f"python/{name}", False
    return PATH, False


@lru_cache(maxsize=256)
def _own_source_line(module: str, number: int) -> str | None:
    """Line ``number`` of an installed RapidTriage module (``rapidtriage/core/x.py``)."""
    try:
        with (_PACKAGE_DIR.parent / module).open(encoding="utf-8") as stream:
            for index, line in enumerate(stream, 1):
                if index == number:
                    return line.strip()
    except (OSError, UnicodeDecodeError):
        pass
    return None


def _looks_like_token(word: str) -> bool:
    if re.fullmatch(r"[0-9A-Fa-f\-]{32,}", word):
        return True
    digits = sum(char.isdigit() for char in word)
    switches = sum(left.isdigit() != right.isdigit() for left, right in zip(word, word[1:], strict=False))
    if digits < 2 or digits == len(word):
        return False
    if any(char.isupper() for char in word) and any(char.islower() for char in word):
        return switches >= 3
    return switches >= 5 and any(len(part) >= 20 for part in re.split(r"[-_]", word))


class Scrubber:
    """Scrubs related texts together: a name learned from one of them is removed from all.

    ``known`` holds private values the caller knows exactly (case and person names).
    """

    def __init__(self, known: Iterable[str] = ()) -> None:
        self._names: set[str] = set()
        self._secrets = {value for key in ("RAPIDTRIAGE_AUTH_TOKEN", "RAPIDTRIAGE_TOKEN") if (value := os.environ.get(key))}
        self._pattern: re.Pattern[str] | None = None
        for name in (*machine_identity(), *known):
            self._add_name(name)

    def _add_name(self, name: str) -> None:
        name = unicodedata.normalize("NFC", str(name)).strip()
        if len(name) < 2 or name.lower() in _COMMON_PARTS or name.isdigit():
            return
        variants = {name, name.replace(" ", "")} if not name.isascii() else {name}
        if not variants <= self._names:
            self._names |= variants
            self._pattern = None

    def learn_path(self, path: str) -> None:
        """Remember the private parts of ``path``: the account folder, Korean names, distinctive folder names."""
        parts = [part.strip() for part in re.split(r"[\\/]+", unicodedata.normalize("NFC", path)) if part.strip()]
        for index, part in enumerate(parts):
            if index and parts[index - 1].lower() in _HOME_PARENTS:
                self._add_name(part)
                continue
            stem = re.sub(rf"\.(?:{_EXTENSIONS})$", "", part, flags=re.IGNORECASE)
            if not stem.isascii():
                self._add_name(stem)
                for name in _KOREAN_NAME.findall(stem):
                    self._add_name(name)
            elif len(stem) >= 5 and re.search(r"[a-z][A-Z]|[A-Za-z][ \-_]?\d{2}", stem):
                self._add_name(stem)

    def learn(self, text: str) -> None:
        for line in unicodedata.normalize("NFC", text).split("\n"):
            frame = _FRAME.match(line)
            if frame:
                plain = _slashes(frame.group("path"))
                account = re.match(r"^(?:[A-Za-z]:)?/(?:Users|home)/([^/]+)/", plain, re.IGNORECASE)
                if account:
                    self._add_name(account.group(1))
                continue
            for match in _PATH_PARTS.finditer(line[:MAX_LINE_CHARS]):
                if not _API_PATH.match(match.group()):
                    self.learn_path(match.group().rstrip("'"))

    def text(self, text: str) -> str:
        """``text`` without identifying values."""
        self.learn(text)
        lines: list[str] = []
        source: str | None = None
        for line in unicodedata.normalize("NFC", text).split("\n"):
            frame = _FRAME.match(line)
            if frame:
                path, own = _code_path(frame.group("path"))
                source = _own_source_line(path, int(frame.group("line"))) if own else None
                name = f", in {frame.group('name')}" if frame.group("name") else ""
                lines.append(f'{frame.group("head")}File "{path}", line {frame.group("line")}{name}')
                continue
            if source and line.strip() == source or not line.strip(" ^~|+-"):
                lines.append(line)
                continue
            source = None
            lines.append(self._line(line))
        return "\n".join(lines)

    def _line(self, line: str) -> str:
        if len(line) > MAX_LINE_CHARS:
            line = line[:MAX_LINE_CHARS] + " <줄 잘림>"
        line = line.replace("\x00", "")
        kept: list[str] = []

        def keep(text: str) -> str:
            kept.append(text)
            return f"\x00{len(kept) - 1}\x00"

        for secret in self._secrets:
            line = line.replace(secret, keep(TOKEN))
        line = _HEADER_SECRET.sub(lambda m: m.group(1) + m.group(2) + keep(SECRET), line)
        line = _KEY_VALUE.sub(lambda m: m.group("key") + m.group("mid") + keep(SECRET), line)
        line = _OPTION_SECRET.sub(lambda m: m.group(1) + m.group(2) + keep(SECRET), line)
        line = _BEARER.sub(lambda m: f"{m.group(1)} {keep(SECRET)}", line)
        line = _OWN_MODULE.sub(lambda m: keep(_slashes(m.group())), line)
        line = _CRASH_ID.sub(lambda m: keep(m.group()), line)
        line = _URL.sub(lambda m: keep(_scrub_url(m.group())), line)
        line = _API_PATH.sub(lambda m: keep(_scrub_api_path(m.group())), line)
        line = _EMAIL.sub(lambda m: keep(EMAIL), line)
        line = _QUOTED.sub(lambda m: f"{m.group(1)}{_scrub_quoted(m.group(2), keep)}{m.group(1)}", line)
        for pattern in (_DRIVE_PATH, _BACKSLASH_PATH, _POSIX_PATH):
            line = pattern.sub(lambda m: keep(PATH), line)
        line = _RELATIVE_PATH.sub(lambda m: _scrub_relative(m.group(), keep), line)
        line = _SID.sub(lambda m: keep(NAME), line)
        line = _MAC.sub(lambda m: keep(ADDRESS), line)
        line = _IPV4.sub(lambda m: _scrub_ip(m.group(), keep), line)
        line = _IPV6.sub(lambda m: _scrub_ip(m.group(), keep), line)
        line = _KOREAN_NUMBER.sub(lambda m: keep(VALUE), line)
        line = _KNOWN_KEY.sub(lambda m: keep(TOKEN), line)
        line = _LABELLED_SECRET.sub(lambda m: keep(TOKEN), line)
        line = _LONG_WORD.sub(lambda m: keep(TOKEN) if _looks_like_token(m.group()) else m.group(), line)
        line = _PERCENT_TEXT.sub(lambda m: keep(VALUE), line)
        line = _LABELLED_NAME.sub(lambda m: m.group("label") + m.group("mid") + keep(NAME), line)
        line = _HONORIFIC.sub(lambda m: keep(NAME), line)
        line = _FILE_NAME.sub(lambda m: m.group() if _OWN_FILE.fullmatch(m.group()) else keep(FILE), line)
        line = _ANY_FILE_NAME.sub(lambda m: m.group() if m.group().isascii() else keep(FILE), line)
        names = self._name_pattern()
        if names is not None:
            line = names.sub(lambda m: keep(NAME), line)
        while "\x00" in line:
            line = re.sub(r"\x00(\d+)\x00", lambda m: kept[int(m.group(1))], line)
        return line

    def _name_pattern(self) -> re.Pattern[str] | None:
        if self._pattern is None and self._names:
            alternatives = [
                rf"(?<![A-Za-z0-9\x00]){re.escape(name)}(?![A-Za-z0-9\x00])" if name.isascii() else re.escape(name)
                for name in sorted(self._names, key=len, reverse=True)
            ]
            self._pattern = re.compile("|".join(alternatives), re.IGNORECASE)
        return self._pattern

    def payload(self, value: object) -> object:
        """A copy of a JSON value with every string (and every key that may carry data) scrubbed.

        Digests of a single private value go too: a short name or number can be guessed from one.
        """
        self._learn_payload(value, 0)
        return self._payload("", value, 0)

    def _learn_payload(self, value: object, depth: int) -> None:
        if depth > MAX_DEPTH:
            return
        if isinstance(value, str):
            self.learn(value)
        elif isinstance(value, Mapping):
            for key, item in value.items():
                self._learn_payload(item, depth + 1)
                if str(key).lower() in _NAME_KEYS and isinstance(item, str):
                    self._add_name(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                self._learn_payload(item, depth + 1)

    def _payload(self, key: str, value: object, depth: int) -> object:
        if value is None or isinstance(value, (bool, int, float)):
            return value
        if depth > MAX_DEPTH:
            return VALUE
        if isinstance(value, Mapping):
            return {
                name if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_\-]*", name) else self.text(name): self._payload(name.lower(), item, depth + 1)
                for name, item in ((str(name), item) for name, item in value.items())
            }
        if isinstance(value, (list, tuple)):
            return [self._payload(key, item, depth + 1) for item in value]
        text = str(value)
        if key in _VALUE_DIGEST_KEYS:
            return VALUE
        if key.endswith(_DIGEST_KEYS) and _DIGEST.fullmatch(text):
            return text
        if text and text != "<redacted>":
            if any(word in key for word in _SENSITIVE_KEYS):
                return SECRET
            if key in _NAME_KEYS:
                return NAME
        return self.text(text)


def _scrub_url(url: str) -> str:
    loopback = _LOOPBACK_URL.fullmatch(url)
    return loopback.group(1) if loopback else ADDRESS


def _scrub_api_path(path: str) -> str:
    plain = path.partition("?")[0].rstrip("/.:")
    if _API_KEEP.fullmatch(plain) and (plain.count("/") <= 2 or "{" in plain):
        return plain
    head = re.match(r"/api/[a-z\-]+", plain)
    return f"{head.group() if head else '/api'}/…"


def _scrub_quoted(content: str, keep) -> str:
    if _PLAIN_QUOTED.fullmatch(content) and not _FILE_NAME.fullmatch(content) and not _looks_like_token(content):
        return content
    if re.fullmatch(r"\x00\d+\x00", content) or _PLAIN_SLASH.fullmatch(content) or _OWN_FILE.fullmatch(content):
        return content
    return keep(PATH if re.search(r"[\\/]", content) else VALUE)


def _scrub_relative(text: str, keep) -> str:
    """``text`` starts at a word with a slash and may run over spaces to a later slash or file name."""
    word, space, rest = text.partition(" ")
    if not _PLAIN_SLASH.fullmatch(word):
        return keep(PATH)
    return word + space + _RELATIVE_PATH.sub(lambda m: _scrub_relative(m.group(), keep), rest)


def _scrub_ip(text: str, keep) -> str:
    try:
        address = ipaddress.ip_address(text.partition("%")[0])
    except ValueError:
        return text
    return text if address.is_loopback or address.is_unspecified else keep(ADDRESS)


def scrub_text(text: str, known: Iterable[str] = ()) -> str:
    """``text`` without paths, names, e-mail addresses, tokens and IP addresses."""
    return Scrubber(known).text(text)
