"""The columns of phone exports: tables with Korean headings, cells that hold several people, and columns that state a direction.

What a cell does not settle stays open: a number whose meaning the format does not define gives no direction.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from .._shared import normalize_key, optional_text
from .helpers import is_email_address, is_phone_number, message_direction

_KOREAN = {
    "phonenumber": ("전화번호", "휴대폰번호", "휴대전화번호", "휴대전화", "휴대폰", "핸드폰", "핸드폰번호", "집전화", "회사전화", "직장전화", "자택전화",
                    "상대번호", "상대전화번호", "상대방번호", "상대방전화번호"),
    "name": ("이름", "성명", "상대이름", "상대방이름", "연락처이름", "저장명", "저장이름"),
    "party": ("상대", "상대방"),
    "timestamp": ("일시", "통화일시", "통화시각", "통화시작시간", "통화시작시각", "시작일시", "발생일시", "송수신일시", "수발신일시", "수신일시", "발신일시"),
    "date": ("날짜", "일자"),
    "time": ("시간", "시각"),
    "duration": ("통화길이", "통화초"),
    "endtime": ("종료시간", "종료시각", "종료일시", "통화종료시간"),
    "body": ("내용", "본문", "메시지", "문자내용", "메시지내용"),
    "sender": ("보낸사람", "발신자", "발신번호"),
    "recipient": ("받는사람", "받은사람", "수신자", "수신번호"),
    "deleted": ("삭제", "삭제여부", "삭제상태"),
    "email": ("이메일", "이메일주소", "전자우편"),
    "organization": ("회사", "소속"),
    "service": ("서비스", "앱", "앱이름"),
    "conversationname": ("대화방", "대화방이름", "채팅방"),
    "attachment": ("첨부", "첨부파일"),
}  # fmt: skip
KOREAN_COLUMNS = {heading: name for name, headings in _KOREAN.items() for heading in headings}
_KOREAN_WAYS = ("송수신", "송수신구분", "수발신", "수발신구분", "방향", "통화구분", "통화유형", "통화종류")
_WAY_COLUMNS = ("direction", "calltype", *_KOREAN_WAYS, "구분", "메시지구분", "folder", "폴더", "type", "messagetype", "status")

PARTY_COLUMNS = ("parties", "party")
_OWN = {"draft": "draft", "drafts": "draft", "임시보관함": "draft", "임시저장": "draft", "failed": "failed", "queued": "queued", "발신실패": "failed"}
OUTGOING = frozenset({"outgoing", "out", "outbound", "sent", "send", "sentbox", "outbox", "발신", "송신", "보냄", "보낸", *_OWN})
INCOMING = frozenset({"incoming", "in", "inbound", "received", "receive", "inbox", "수신", "받음", "받은"})
_MISSED = frozenset({"missed", "rejected", "declined", "blocked", "부재중", "부재", "거절", "차단", "voicemail"})
# WHY: format: words beside the one that states the way, as in "Incoming message" or "보낸 문자함".
_FILLERS = frozenset({"message", "messages", "sms", "mms", "call", "calls", "item", "items", "문자", "메시지", "통화", "전화"})
_KOREAN_TAIL = re.compile(r"(?<=[가-힣]{2})(?:문자함|메시지함|문자|메시지|통화|전화|함)$")
UNKNOWN = "unknown"

# WHY: format of Android (Telephony.TextBasedSmsColumns, CallLog.Calls): the "type" of a row of the tables sms and calls.
_ANDROID_SMS_COLUMNS = frozenset({"address", "body", "date", "type"})
_ANDROID_SMS_TYPES = {"1": "incoming", "2": "outgoing", "3": "draft", "4": "outbox", "5": "failed", "6": "queued"}
_ANDROID_CALL_COLUMNS = frozenset({"number", "date", "duration", "type"})
_ANDROID_CALL_TYPES = {"1": "수신", "2": "발신", "3": "부재중", "4": "음성 사서함", "5": "거절", "6": "차단", "7": "다른 기기에서 받음"}

_DELETED = frozenset({"yes", "y", "삭제", "삭제됨", "삭제함"})
_LIVE = frozenset({"no", "n", "정상", "미삭제", "활성"})

_ROLE = re.compile(r"\s*(?:(from|to|발신|수신)\s*:)?\s*(.*?)\s*", re.IGNORECASE)
_OWNER = re.compile(r"\((?:owner|소유자|본인|me|나)\)", re.IGNORECASE)
_PERSON_BREAK = re.compile(r"[\r\n;]+|\s+(?=(?:from|to)\s*:)", re.IGNORECASE)
# WHY: format: a number beside a name is one only in a form that a telephone network uses; "2024 동창회" and "kim1990" are names.
_NUMBER = re.compile(r"(?<![\w+])(?:\+\d[\d\-. ()]{6,20}\d|\(?0\d{1,3}\)?[\-. ]?\d{3,4}[\-. ]?\d{4}|1[5-9]\d\d-?\d{4}|82\d{9,10})(?!\w)")
_BARE_NUMBER = re.compile(r"\+?[\d\-. ()]{3,24}")
_ENTRY = re.compile(r"\s*(?:([^:@]{1,60}):)?\s*(.+?)\s*")
_PHONE_LABEL = re.compile(r"phone|mobile|\btel|cell|fax|휴대|전화|핸드폰|팩스", re.IGNORECASE)
_WHOLE_TIME = re.compile(r"\d{4}[-./년]\s*\d{1,2}[-./월]")
_CLOCK = re.compile(r"\d{1,2}:\d\d(?::\d\d)?")


@lru_cache(maxsize=4096)
def _column(key: str) -> str:
    return KOREAN_COLUMNS.get(key, "")


def _cell(row: Mapping[str, object], key: str) -> str:
    return optional_text(row.get(key)).strip()


@dataclass(frozen=True)
class PhoneTable:
    """What a CSV file of a phone holds: ``call``, ``message`` or ``contact``; ``dialled`` when its column 번호 is a telephone number."""

    kind: str
    dialled: bool = False

    def read(self, row: Mapping[str, object]) -> dict[str, object]:
        """``row`` (its keys normalized) with what its Korean headings say under the names that the readers know."""
        known = dict(row)
        for key, value in row.items():
            name = _column(key)
            if name == "phonenumber" and self.kind == "contact":
                known[name] = "; ".join(dict.fromkeys(filter(None, (_cell(known, name), optional_text(value).strip()))))
            elif name and known.get(name) in (None, ""):
                known[name] = value
        if self.dialled and not _cell(known, "phonenumber"):
            known["phonenumber"] = row.get("번호")
        self._call_time(known, _cell(row, "통화시간"))
        return known

    @staticmethod
    def _call_time(known: dict[str, object], text: str) -> None:
        """WHY: format: 통화시간 heads the length of a call in one export and the time of the call in another."""
        timed = any(_cell(known, key) for key in ("timestamp", "datetime", "starttime", "time"))
        if _WHOLE_TIME.match(text):
            known["timestamp"] = known.get("timestamp") or text
        elif text and not _cell(known, "duration") and (timed or not _CLOCK.fullmatch(text)):
            known["duration"] = text
        elif text and not timed and _cell(known, "duration"):
            known["time"] = text


def side_of(text: str) -> str:
    """``outgoing`` or ``incoming`` when the text of a direction or folder column says exactly that, else empty.

    A draft and a message that failed or waits are the owner's own, so the other side can only be the recipient."""
    whole = normalize_key(text)
    words = [_KOREAN_TAIL.sub("", word) for word in re.findall(r"[a-z]+|[가-힣]+", text.lower())]
    said = {whole} if whole in OUTGOING | INCOMING else {word for word in words if word not in _FILLERS}
    return "outgoing" if said and said <= OUTGOING else "incoming" if said and said <= INCOMING else ""


def stated_direction(row: Mapping[str, object], *, android: bool = True) -> tuple[str, str]:
    """``(direction, written)`` of a message: what its columns state, and when that stays unknown the text they hold.

    WHY: evidence: a word wins over a number, because 1 and 2 also stand for SMS and MMS; two columns that contradict
    each other settle nothing."""
    cells = [(key, text) for key in _WAY_COLUMNS if (text := _cell(row, key))]
    stated = [(side, text) for _key, text in cells if (side := side_of(text))]
    if len({side for side, _text in stated}) == 1:
        own = next((word for _side, text in stated if (word := _OWN.get(normalize_key(text)))), "")
        return own or stated[0][1], ""
    kind = _cell(row, "type")
    if not stated and android and kind in _ANDROID_SMS_TYPES and _ANDROID_SMS_COLUMNS <= row.keys():
        return _ANDROID_SMS_TYPES[kind], ""
    return UNKNOWN, "; ".join(dict.fromkeys(text for key, text in cells if stated or key != "status"))


def named_direction(row: Mapping[str, object]) -> str:
    """The direction of a message whose writer or reader the export names itself, as it is written there."""
    direction = message_direction(row)
    return direction or next((text for key in _WAY_COLUMNS if side_of(text := _cell(row, key))), "")


def parties(row: Mapping[str, object]) -> list[dict[str, str]]:
    """The people of a ``Party`` cell (``From: +821012345678 홍길동``) without the owner of the phone, each with ``role``, ``number`` and ``name``."""
    cell = next((text for key in PARTY_COLUMNS if (text := _cell(row, key))), "")
    people = []
    for line in _PERSON_BREAK.split(cell):
        found = _ROLE.fullmatch(line)
        if found is None or not found[2] or _OWNER.search(line):
            continue
        text = found[2]
        role = {"from": "from", "발신": "from", "to": "to", "수신": "to"}.get((found[1] or "").lower(), "")
        # WHY: format: the address of a WhatsApp account begins with a number but is one name.
        numbers = _NUMBER.findall(text) if "@" not in text else []
        if not numbers and _BARE_NUMBER.fullmatch(text) and is_phone_number(text):
            number, name = text, ""
        elif len(numbers) == 1:
            number = numbers[0].strip()
            name = re.sub(r"[<(\[]\s*[>)\]]", "", text.replace(numbers[0], "", 1)).strip(" ,-/")
        else:
            number, name = "", text
        people.append({"role": role, "number": number, "name": name})
    return people


def person_label(person: Mapping[str, str]) -> str:
    name, number = person["name"], person["number"]
    return f"{name} ({number})" if name and number and name != number else name or number


def in_one_line(values: Iterable[str]) -> str:
    return "; ".join(dict.fromkeys(filter(None, values)))


def call_direction(row: Mapping[str, object]) -> tuple[str, str]:
    """``(text, side)`` of a call: its type cell as written, or in words when it is a number that Android defines."""
    cells = [text for key in _WAY_COLUMNS if key != "folder" and (text := _cell(row, key))]
    text = next((cell for cell in cells if call_side(cell)), cells[0] if cells else "")
    if text.isdigit():
        known = _ANDROID_CALL_TYPES.get(text) if _ANDROID_CALL_COLUMNS <= row.keys() else None
        return known or f"알 수 없음 (값 {text})", call_side(known or "")
    # WHY: evidence: 영상통화 stands in a column of its own in some exports and must not hide 발신 beside it.
    kinds = [_cell(row, key) for key in ("통화종류", "통화유형") if _cell(row, key) != text]
    return " · ".join(filter(None, (text, *kinds))), call_side(text)


def call_side(text: str) -> str:
    words = {_KOREAN_TAIL.sub("", word) for word in re.findall(r"[a-z]+|[가-힣]+", text.lower())} - _FILLERS
    return "incoming" if words and words <= _MISSED | INCOMING else side_of(text)


def deleted_state(value: object) -> str:
    text = optional_text(value).strip()
    return "deleted" if text.lower() in _DELETED else "live" if text.lower() in _LIVE else text


def contact_entries(row: Mapping[str, object]) -> tuple[str, str]:
    """The telephone numbers and mail addresses of a contact's ``Entries`` cell (``Phone-Mobile: 010-1234-5678``).

    WHY: evidence: the cell also holds user IDs, birthdays and postcodes; only the label tells a telephone number."""
    phones: list[str] = []
    emails: list[str] = []
    for line in re.split(r"[\r\n;]+", optional_text(row.get("entries"))):
        found = _ENTRY.fullmatch(line)
        if not found:
            continue
        label, value = found[1] or "", found[2]
        if is_email_address(value):
            emails.append(value)
        elif is_phone_number(value) if _PHONE_LABEL.search(label) else not label and _NUMBER.fullmatch(value):
            phones.append(value)
    return in_one_line(phones), in_one_line(emails)


_TIMES = frozenset({"timestamp", "date", "datetime", "time", "starttime", "통화시간"})
_LENGTHS = frozenset({"duration", "durationseconds", "callduration", "통화시간"})
_NUMBERS = frozenset({"phonenumber", "phone", "number", "address", "번호", *PARTY_COLUMNS})
_TEXTS = frozenset({"body", "message", "messagetext", "messagebody", "text", "snippet", "content"})
_WRITERS = frozenset({"sender", "recipient", "from", "to"})
_NAMES = frozenset({"name", "displayname", "contactname", "fullname", "firstname", "lastname"})
_STATED_WAYS = frozenset({"direction", "calltype", "folder", *_KOREAN_WAYS})
# WHY: evidence: headings of ledgers, mail, tickets and telephone systems, which no table of a phone has.
_FOREIGN = frozenset({
    "subject", "제목", "cc", "bcc", "금액", "출금액", "입금액", "잔액", "amount", "balance", "price", "extension", "내선", "내선번호", "상담원", "담당자",
    "처리결과", "order", "orderid", "주문번호", "ticket", "ticketid",
})  # fmt: skip

_FILE_NAMES = {
    "message": ("sms", "mms", "message", "messages", "imessage", "imessages", "chat", "chats", "문자", "메시지", "대화"),
    "call": ("call", "calls", "calllog", "calllogs", "callhistory", "통화"),
    "contact": ("contact", "contacts", "addressbook", "phonebook", "연락처", "주소록", "전화번호부"),
    "": ("calendar", "일정", "캘린더", "note", "notes", "메모", "voicemail", "recording", "recordings", "녹음", "발송", "앱", "app", "apps"),
}
_WHOLE_NAMES = frozenset({
    "sms", "mms", "smsmms", "smsmessages", "mmsmessages", "messages", "message", "imessage", "chats", "calls", "call", "calllog", "calllogs", "callhistory",
    "contacts", "contact", "phonebook", "addressbook", "문자", "문자메시지", "문자내역", "문자기록", "문자목록", "메시지", "통화", "통화기록", "통화내역",
    "통화목록", "통화이력", "연락처", "연락처목록", "주소록", "전화번호부",
})  # fmt: skip


def standalone_phone_name(stem: str) -> bool:
    return re.sub(r"[^a-z가-힣]", "", stem.lower()) in _WHOLE_NAMES


def _kind_by_name(stem: str) -> str:
    words = re.findall(r"[a-z]+", stem.lower())
    kinds = {
        kind
        for kind, names in _FILE_NAMES.items()
        if any(name in words if name.isascii() else name in stem for name in names)
    }
    return kinds.pop() if len(kinds) == 1 else ""


def _fits(kind: str, columns: set[str], *, strict: bool) -> bool:
    timed, numbered = bool(columns & _TIMES), bool(columns & (_NUMBERS | _WRITERS))
    if kind == "message":
        return timed and numbered and bool(columns & _TEXTS) and (not strict or bool(columns & (_STATED_WAYS | _WRITERS)))
    if kind == "call":
        if columns & _TEXTS and columns & _WRITERS:
            return False
        return timed and numbered and (not strict or bool(columns & _LENGTHS and columns & _STATED_WAYS))
    return bool(columns & _NAMES and columns & {*_NUMBERS, "entries", "email", "mobile"})


def phone_table(name: str, rows: Sequence[Mapping[str, object]], *, alone: bool = False) -> PhoneTable | None:
    """What the CSV file ``name`` holds, by its name, its headings and its first ``rows``; None when that is open.

    WHY: evidence: ledgers, orders and logs have the columns date, number, type and text as well. A file outside an
    extraction (``alone``) counts only when its own name, its headings and a telephone number in it all say so."""
    if not rows:
        return None
    sample = [{normalize_key(key): value for key, value in row.items() if key} for row in rows[:200]]
    headings = set(sample[0])
    columns = headings | {column for heading in headings if (column := _column(heading))}
    if columns & _FOREIGN:
        return None
    stem = Path(name).stem
    kind = _kind_by_name(stem)
    if alone and not standalone_phone_name(stem):
        return None
    if not kind:
        if any(word in stem.lower() for word in _FILE_NAMES[""]):
            return None
        kind = next((each for each in ("message", "call") if _fits(each, columns, strict=True)), "")
    if not kind or not _fits(kind, columns, strict=False):
        return None
    others = [key for key in headings if _column(key) == "phonenumber" or key in PARTY_COLUMNS]
    dialled = not others and any(_NUMBER.fullmatch(_cell(row, "번호")) for row in sample)
    if alone:
        numbers = {
            key for key in headings
            if key in (_NUMBERS | _WRITERS | {"mobile"}) - {"번호"} or _column(key) in _WRITERS | {"phonenumber"}
        }
        if dialled:
            numbers.add("번호")
        if not any(_NUMBER.search(_cell(row, key)) for row in sample for key in numbers):
            return None
    return PhoneTable(kind, dialled)
