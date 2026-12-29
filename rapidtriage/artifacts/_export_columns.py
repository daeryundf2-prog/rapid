"""Exact column spellings for tabular exports. The input row remains the evidence."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping
from functools import lru_cache

from ._shared import normalize_key, optional_text
from ._written_time import is_clock_only, is_day_only, read_time

COLUMNS = {
    "name": "Name|이름|성명|연락처 이름|연락처명|氏名|名前|連絡先名",
    "displayname": "Display Name|표시 이름|표시명|表示名",
    "familyname": "성|姓",
    "phone": "Phone|Phone Number|Phone 1 - Value|전화번호|전화번호 1 - 값|전화|電話番号",
    "mobilephone": "Mobile Number|Cell Phone|Mobile|Mobile Phone|휴대폰|휴대폰 번호(기본)|휴대전화|휴대폰 번호|휴대전화 번호|핸드폰 번호|이동 전화|모바일 번호|携帯電話|携帯電話番号",
    "email": "Email|E-mail Address|Email 1 - Value|이메일|전자 메일|이메일 주소|이메일 1 - 값|전자 메일 주소|메일 주소|メールアドレス|電子メール",
    "organization": "Organization|Organization Name|소속|조직|직장|회사|조직명|会社名|組織",
    "timestamp": "Timestamp|Date Time|일시|날짜 및 시간|날짜와 시간|타임스탬프|日時|日付と時刻",
    "date": "Date|날짜|일자|日付",
    "time": "Time|시각|시간|時刻",
    "calltime": "Call Time|Call Date|Call Start Time|통화 일시|통화 시각|통화 날짜|통화일자|통화 날짜 및 시간|통화 시작 시간|통화 시작 시각|통화 시작 일시|통화 개시 시각|통화 개시 시간|통화 개시 일시|通話日時|発着信日時",
    "calltype": "Call Type|통화 유형|통화 타입|통화 종류|통화 구분|통화 상태|通話種別|通話タイプ|通話種類",
    "direction": "Direction|방향|수/발신|송/수신 구분|수/발신 여부|발/수신|발신/수신|수신/발신|송수신|수발신 구분|발신 구분|통화 방향|発着信|送受信|方向",
    "durationseconds": "Duration|Duration Seconds|Duration (s)|Duration (secs)|Call Duration (seconds)|통화 시간(초)|통화 시간(초 단위)|통화 시간(Seconds)|통화 시간(sec)|통화 시간(s)|통화 지속 시간(초)|지속 시간(초)|通話時間(秒)",
    "callduration": "Call Duration|통화 시간|통화 길이|통화 지속 시간|通話時間",
    "remotephone": "Remote Phone|상대방 번호|상대 번호|상대방 전화번호|相手の電話番号|相手番号",
    "remotename": "Remote Name|상대방 이름|상대 이름|상대방명|상대방|상대명|相手の名前",
    "sender": "Sender|From|보낸 사람|보낸 이|보낸이 이름|보내는 사람|발신자|발신인|송신자|송신인|差出人|送信者|送信元|発信者",
    "recipient": "Recipient|To|받은 사람|받는 사람|받는 이|수신자|수신인|받은 이|宛先|受信者|送信先",
    "fromphone": "From Phone|Sender Phone|발신 번호|발신 전화번호|발신자 번호|보낸 번호",
    "tophone": "To Phone|Recipient Phone|수신 번호|수신 전화번호|수신자 번호|착신 번호|착신 전화번호|받은 번호",
    "senttime": "Sent Time|Sent Date Time|보낸 시각|보낸 날짜|보낸 일시|보낸 시간|발신 일시|발송 일시|전송 일시|전송 시각|送信日時|送信時刻",
    "receivedtime": "Received Time|Received Date Time|받은 시각|받은 일시|받은 시간|수신 시각|수신 일시|수신 시간|수신 날짜|受信日時|受信時刻",
    "messagetext": "Message Text|Message|Body|Content|Text|내용|메시지|메세지|문자 내용|메시지 내용|메세지 내용|대화 내용|본문|メッセージ|本文|内容",
    "messageid": "Message ID|메시지 ID|문자 ID|メッセージID",
    "conversationid": "Conversation ID|Chat ID|대화 ID|채팅 ID|대화방 ID|채팅방 ID|チャットID",
    "chatname": "Chat Name|대화방 이름|채팅방 이름|대화방명|채팅방명|チャット名",
    "attachmentname": "Attachment|Attachment Name|첨부 파일명|첨부 파일 이름|添付ファイル名",
    "service": "Service|서비스|서비스명|サービス",
    "subject": "Subject|제목|메일 제목|件名",
    "cc": "Cc|참조|カーボンコピー",
    "bcc": "Bcc|숨은 참조|非表示の宛先",
    "starttime": "Start Time|시작 시간|시작 시각|시작 일시|시작일|開始日時|開始時刻",
    "endtime": "End Time|종료 시간|종료 시각|종료 일시|종료일|終了日時|終了時刻",
    "startdate": "Start Date|시작 날짜|시작 일자|開始日",
    "enddate": "End Date|종료 날짜|종료 일자|終了日",
    "location": "Location|장소|일정 장소|場所",
    "description": "Description|설명|説明",
    "title": "Title|일정 제목|일정명|페이지 제목|페이지명|タイトル|予定名",
    "url": "URL|방문 URL|웹 주소|웹 페이지 주소|방문 주소|ページURL",
    "browser": "Browser|브라우저|ブラウザ",
    "visitcount": "Visit Count|방문 횟수|방문 수|訪問回数|アクセス回数",
    "lastvisited": "Last Visited|Last Visit Time|마지막 방문|마지막 방문 시각|마지막 방문 일시|최근 방문 시간|마지막 방문 시간|방문 일시|방문 시각|방문 시간|最終訪問日時|訪問日時",
    "filename": "File Name|파일 이름|파일명|ファイル名",
    "filepath": "File Path|Path|파일 경로|파일 전체 경로|전체 경로|경로|ファイルパス|パス",
    "fileid": "File ID|파일 ID|ファイルID",
    "filesize": "File Size|Size|Size (Bytes)|크기|파일 크기|파일 크기(바이트)|파일 크기(Bytes)|파일 크기(B)|크기(바이트)|크기(Bytes)|크기(B)|サイズ|ファイルサイズ|サイズ(バイト)",
    "mimetype": "MIME Type|MIME 유형|MIME 형식|MIMEタイプ",
    "created": "Created|생성 일시|만든 날짜|생성 시간|作成日時",
    "modified": "Modified|수정 일시|수정한 날짜|수정 시간|更新日時",
    "deleted": "Deleted|삭제 여부|削除状態",
    "recordnumber": "Record Number|레코드 번호|레코드 넘버|レコード番号",
    "parentpath": "Parent Path|상위 경로|상위 폴더 경로|親パス",
    "accountid": "Account ID|계정 ID|사용자 ID|アカウントID",
    "accountname": "Account Name|계정 이름|계정명|アカウント名",
    "accountnumber": "Account Number|계좌 번호|계좌 No|口座番号",
    "bank": "Bank|은행|은행명|금융 기관|銀行名",
    "holder": "Account Holder|예금주|계좌주|口座名義",
    "transactiontime": "Transaction Date|Transaction Time|거래 일시|거래 일자|거래일|거래 시간|거래 시각|取引日時",
    "deposit": "Deposit|Credit|입금|입금(원)|맡기신 금액|입금액|입금 금액|입금 금액(원)|입금액(원)|入金額",
    "withdrawal": "Withdrawal|Debit|출금|출금(원)|찾으신 금액|출금액|출금 금액|출금 금액(원)|출금액(원)|出金額",
    "balance": "Balance|잔액|거래 후 잔액|잔액(원)|残高",
    "amount": "Amount|금액|거래 금액|거래 금액(원)|取引金額",
    "transactiontype": "Transaction Type|거래 구분|거래 유형|입출금 구분",
    "counterparty": "Counterparty|보낸분/받는분|받는분/보낸분|의뢰인/수취인|거래 상대방|거래 상대",
    "counterpartyaccount": "Counterparty Account|상대 계좌번호|상대방 계좌번호|상대 계좌",
    "memo": "Memo|메모|적요|송금 메모|거래 내용|기재 내용|摘要",
    "organizer": "Organizer|주최자",
    "attendees": "Attendees|참석자",
    "eventid": "Event ID|이벤트 ID|이벤트 식별자|イベントID",
    "eventrecordid": "Event Record ID|이벤트 레코드 ID|레코드 ID|イベントレコードID",
    "provider": "Provider|원본|공급자|이벤트 원본|ソース|プロバイダー",
    "channel": "Channel|채널|로그 이름|채널 이름|ログ名|チャネル",
    "level": "Level|수준|이벤트 수준|レベル",
    "computer": "Computer|컴퓨터|컴퓨터 이름|コンピューター",
    "taskcategory": "Task Category|작업 범주|タスクのカテゴリ",
    "user": "User|사용자|ユーザー",
    "timecreated": "Time Created|발생 일시|이벤트 발생 시간|이벤트 일시|イベント日時",
    "appname": "App Name|앱 이름|앱명|アプリ名",
    "packagename": "Package Name|패키지 이름|패키지명|パッケージ名",
    "version": "Version|버전|バージョン",
    "installed": "Installed|Install Date|설치 일시|설치 날짜|설치일",
    "latitude": "Latitude|위도|緯度",
    "longitude": "Longitude|경도|経度",
    "mediapath": "Media Path|미디어 경로|メディアパス",
    "bytesreceived": "Bytes Received|수신 바이트|受信バイト数",
    "bytessent": "Bytes Sent|송신 바이트|전송 바이트|送信バイト数",
}


def _spelling(text: str) -> str:
    label = unicodedata.normalize("NFKC", text).lower()
    return "".join(char for char in label if not char.isspace() and char not in "-_./()[]")


_LOOKUP = {_spelling(label): field for field, labels in COLUMNS.items() for label in labels.split("|")}
_TIME = "timestamp date time created"
_PARTIES = "sender recipient fromphone tophone senttime receivedtime messagetext messageid attachmentname"
_FIELDS = {
    "contact": "name displayname familyname phone mobilephone email organization accountname accountnumber",
    "call": "mediapath name displayname phone mobilephone remotephone direction calltype calltime callduration durationseconds sender recipient fromphone tophone remotename",
    "message": f"{_PARTIES} subject direction chatname conversationid phone mobilephone remotephone remotename service appname deleted",
    "mail": f"{_PARTIES} subject cc bcc deleted",
    "calendar": "title subject startdate enddate starttime endtime location messagetext description organizer attendees",
    "file": "filename filepath fileid filesize mimetype modified deleted recordnumber parentpath",
    "media": "filename filepath filesize mimetype mediapath name phone mobilephone remotephone remotename direction sender recipient fromphone tophone senttime receivedtime",
    "browser": "url title subject lastvisited visitcount browser",
    "account": "accountid accountname service phone mobilephone email",
    "bank": "accountnumber bank holder transactiontime transactiontype deposit withdrawal balance amount counterparty counterpartyaccount memo messagetext description sender recipient remotename",
    "event": "eventid eventrecordid provider channel level computer taskcategory user timecreated messagetext description",
    "app": "appname packagename version installed",
    "location": "latitude longitude location",
    "search": "filename filepath filesize title subject messagetext modified deleted url",
    "srum": "appname bytesreceived bytessent user",
}
_ALLOWED = {kind: set(f"{fields} {_TIME}".split()) for kind, fields in _FIELDS.items()}
_ALLOWED["ntfs"] = _ALLOWED["file"]
_ALLOWED[""] = set(_TIME.split())
_TARGET = {
    "ntfs": {"filepath": "path"},
    "call": {"calltime": "timestamp", "mobilephone": "phone"},
    "message": {"phone": "address", "mobilephone": "address"},
    "account": {"mobilephone": "phone"},
    "browser": {"subject": "title"},
    "calendar": {"subject": "title", "messagetext": "description"},
    "bank": {"transactiontime": "timestamp", "messagetext": "memo", "description": "memo", "remotename": "counterparty"},
    "event": {"messagetext": "message", "description": "message"},
    "srum": {"appname": "app"},
    "search": {"messagetext": "content", "subject": "title"},
}


@lru_cache(maxsize=2048)
def column(label: str) -> str:
    return _LOOKUP.get(_spelling(label), "")


def header_like(cells: list[str]) -> bool:
    return len({column(cell) for cell in cells if column(cell)}) >= 2


# WHY: format: a column of days and one of clocks can have the same heading as a column of whole times.
_HALVES = {
    **{("call", field): ("date", "time") for field in ("calltime", "starttime")},
    ("bank", "transactiontime"): ("date", "time"),
    ("calendar", "starttime"): ("startdate", "starttime"),
    ("calendar", "endtime"): ("enddate", "endtime"),
}
_SERIALS = {_spelling(label) for label in ("번호", "순번", "연번", "No", "No.", "#")}
_KIND_COLUMNS = {_spelling(label) for label in ("구분", "유형", "종류")}
_GOODS = re.compile("운송장|송장|주문|상품|배송|품목")
CALL_TYPES = {
    "발신": "outgoing", "수신": "incoming", "부재중": "missed", "거절": "rejected", "수신거절": "rejected", "수신거부": "rejected",
    "발신전화": "outgoing", "발신통화": "outgoing", "건전화": "outgoing", "수신전화": "incoming", "수신통화": "incoming", "받은전화": "incoming",
    "부재중전화": "missed", "부재중통화": "missed", "発信": "outgoing", "着信": "incoming", "不在着信": "missed",
}  # fmt: skip
DIRECTIONS = {
    "발신": "outgoing", "송신": "outgoing", "보낸": "outgoing", "보냄": "outgoing", "수신": "incoming", "받은": "incoming", "받음": "incoming",
    "送信": "outgoing", "発信": "outgoing", "受信": "incoming", "着信": "incoming",
}  # fmt: skip


def _written(value: object) -> str:
    return "".join(optional_text(value).split())


def _field(key: str, value: object) -> str:
    """The field of one cell: its heading, except where the heading has two meanings and only the value tells which."""
    field = column(key)
    if field == "callduration" and not _written(value).isdigit() and read_time(optional_text(value).strip())[0]:
        # WHY: evidence: exports write either how long or when the call was under 통화 시간; a value with a date is no length.
        return "calltime"
    if not field and _spelling(key) in _KIND_COLUMNS and _written(value) in {"입금", "출금", "이체"}:
        return "transactiontype"
    if not field and _spelling(key) in _KIND_COLUMNS and (_written(value) in CALL_TYPES or _written(value) in DIRECTIONS):
        return "direction"
    return field


def _lists_people(row: Mapping[str, object], keys: set[str]) -> bool:
    """A number or address alone also stands in logins, orders and enquiries; a list of contacts names them or holds nothing else."""
    return bool(keys & {"name", "displayname", "organization"}) or all(
        column(key) in _ALLOWED["contact"] - _ALLOWED[""] or _spelling(key) in _SERIALS for key in row
    )


_CALL = {"calltype", "calltime", "callduration", "durationseconds"}
_NUMBERS = {"phone", "mobilephone", "remotephone"}
_AMOUNTS = {"deposit", "withdrawal", "balance", "amount"}
_CLOCKS = {"timestamp", "date", "time"}


def _family(row: Mapping[str, object], keys: set[str], stated: set[str], source: str) -> str:
    """``keys``: the fields the headings name; ``stated``: those that this row fills.

    An empty cell of another kind of record (a call length, a file) decides nothing, but a row of a table that lacks its
    text, subject or length stays a row of that table. ``source``: the kind that the name of the file states.
    """
    parties = keys & {"sender", "recipient", "fromphone", "tophone"}
    talk = "messagetext" in keys and bool(parties or keys & {"direction", "conversationid", "chatname", *_NUMBERS})
    person = bool(stated & {"name", "displayname", "familyname"} and stated & {"phone", "mobilephone", "email"})
    if keys & {"eventid", "eventrecordid"} and (
        stated & {"provider", "channel", "timecreated"} or (not talk and (stated & {"eventid", "eventrecordid"} or keys & {"provider", "channel"}))
    ):
        return "event"
    if source == "mail" and parties and not stated & _CALL:
        return "mail"
    if source == "contact" and person and not talk and not stated & {*_CALL, *_AMOUNTS}:
        return "contact"
    if ("accountnumber" in keys and (keys & {*_AMOUNTS, "holder", "bank", "transactiontime"} or not person)) or (
        "transactiontime" in keys and keys & _AMOUNTS
    ):
        return "bank"
    if keys & {"startdate", "starttime"} and keys & {"subject", "title", "location", "enddate"} and not stated & {
        "calltype", "calltime", "callduration", "remotephone",
    }:
        return "calendar"
    if stated & {"startdate", "starttime"} and stated & {"subject", "title"} and stated <= _ALLOWED["calendar"]:
        return "calendar"
    if {"messageid", "attachmentname"} <= stated and keys & {"sender", "recipient", "messagetext"}:
        return "message"
    if talk and source == "message":
        return "message"
    said = talk and "messagetext" in stated and source != "call"
    if stated & _CALL and not (said and not stated & {"calltype", "calltime"} and parties & stated):
        return "call"
    if parties and (stated & {"subject", "cc", "bcc"} or keys & {"cc", "bcc"}) and source != "call" and not keys & {"conversationid", "chatname"}:
        return "mail"
    if keys & _CALL and (source == "call" or (not talk and source != "contact" and stated & _NUMBERS and (stated & _CLOCKS or not person))):
        return "call"
    if parties and "subject" in keys and not keys & {"conversationid", "chatname", "deleted", "direction", "service", "remotephone"}:
        return "mail"
    if keys == {"date", "user", "messagetext"}:
        return "message"
    if "messagetext" in keys and any(_GOODS.search(key) for key in row):
        # WHY: evidence: 내용 of a parcel or an order is what it contains, not words that somebody sent.
        return ""
    if talk:
        return "message"
    for have in (stated, keys):
        if "mediapath" in have:
            return "media"
        if have & {"filename", "filepath"} or ({"name", "filesize"} <= have and not have & {"phone", "mobilephone", "email"}):
            return "file"
        if "url" in have:
            return "browser"
        if "packagename" in have:
            return "app"
        if {"latitude", "longitude"} <= have:
            return "location"
        if have & {"accountid", "accountname"}:
            return "account"
        if "direction" in have and have & {"sender", "recipient", "fromphone", "tophone", *_NUMBERS}:
            return "call"
        if have & {"phone", "mobilephone", "email"} and _lists_people(row, have):
            return "contact"
    return ""


class ExportFields(dict[str, object]):
    def __init__(self, row: Mapping[str, object], family: str, fields: dict[str, object]) -> None:
        super().__init__(fields)
        self.source = row
        self.family = family


def export_fields(row: Mapping[str, object], family: str = "", *, english: bool = False, source: str = "") -> dict[str, object]:
    fields = {normalize_key(key): value for key, value in row.items()}
    ascii_only = all(key.isascii() for key in row)
    call_aliases = {"durationsecs", "durations", "calldurationseconds", "callduration", "calldate", "calltime", "callstarttime"}
    has_call_alias = ascii_only and any(_written(fields.get(key)) for key in call_aliases if key in fields)
    if ascii_only and not english and (family or not has_call_alias):
        return fields
    headings = {field for key, value in row.items() if (field := _field(key, value))}
    # WHY: schema probes pass empty cells for a known family.
    pairs = [(key, _field(key, value)) for key, value in row.items() if family or _written(value)]
    keys = {field for _, field in pairs if field}
    family = family or _family(row, headings, keys, source)
    if ascii_only and not (
        family in {"bank", "calendar", "mail"}
        or (family == "contact" and fields.keys() & {"phone1value", "email1value"})
        or (family == "call" and has_call_alias)
    ):
        return fields
    allowed = _ALLOWED.get(family, set())
    targets = _TARGET.get(family, {})
    if not family or not any(field in allowed and (ascii_only or not key.isascii()) for key, field in pairs):
        return ExportFields(row, "", fields) if not ascii_only else fields
    pending: dict[str, list[object]] = {}
    exact_chat = family == "message" and len(row) == 3 and keys == {"date", "user", "messagetext"}
    for key, field in pairs:
        if family in {"file", "search", "ntfs"} and field == "name" and "filename" not in keys and keys & {"filepath", "filesize", "parentpath"}:
            field = "filename"
        if family == "contact" and field == "name" and "familyname" in keys:
            field = "firstname"
        if family == "app" and field == "name" and "appname" not in keys:
            field = "appname"
        if family == "call" and field == "starttime" and not keys & {"calltime", "timestamp", "date", "time"}:
            field = "calltime"
        if halves := _HALVES.get((family, field)):
            text = optional_text(row[key]).strip()
            field = halves[0] if is_day_only(text) else halves[1] if is_clock_only(text) else field
        if exact_chat and field == "user":
            field = "sender"
        if field in allowed or field in {"firstname", "appname"}:
            target = targets.get(field, field)
            if field == "mobilephone" and target != field and "phone" in keys:
                target = field
            pending.setdefault(target, []).append(row[key])
    for target, values in pending.items():
        # WHY: two different source columns are not evidence for choosing either one over the other.
        if target == "memo":
            values = [" / ".join(dict.fromkeys(optional_text(value).strip() for value in values))]
        if not _written(fields.get(target)) and len(set(map(_written, values))) == 1:
            fields[target] = values[0]
    return ExportFields(row, family, fields)
