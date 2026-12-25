"""Names, limits and code tables of the phone databases that are read directly."""

from __future__ import annotations

PARSER = "mobile-native-artifacts"
PARSER_VERSION = "mobile-native-v3"
KIND = "mobile-native"

MAX_ROWS_PER_TABLE = 500_000
MAX_TEXT_CHARS = 64_000
MAX_FILE_BYTES = 128 * 1024 * 1024
MAX_EXPORT_BYTES = 256 * 1024 * 1024

NO_SOURCE_NOTICE = "휴대폰 원본 데이터베이스 없음(전체 파일시스템 추출본·암호 없는 iTunes 백업)"

# WHY: format: https://developer.android.com/reference/android/provider/Telephony.TextBasedSmsColumns (MESSAGE_TYPE_*)
SMS_BOXES: dict[int, tuple[str, str]] = {
    1: ("incoming", "received"),
    2: ("outgoing", "sent"),
    3: ("draft", "draft"),
    4: ("outgoing", "outbox"),
    5: ("outgoing", "failed"),
    6: ("outgoing", "queued"),
}
# WHY: format: https://developer.android.com/reference/android/provider/Telephony.BaseMmsColumns (MESSAGE_BOX_*)
MMS_BOXES: dict[int, tuple[str, str]] = {code: SMS_BOXES[code] for code in (1, 2, 3, 4, 5)}

# WHY: format: Android ``CallLog.Calls`` TYPE_* -> (direction, status, Korean label)
CALL_TYPES: dict[int, tuple[str, str, str]] = {
    1: ("incoming", "answered", "수신"),
    2: ("outgoing", "dialed", "발신"),
    3: ("incoming", "missed", "부재중"),
    4: ("incoming", "voicemail", "음성사서함"),
    5: ("incoming", "rejected", "거절"),
    6: ("incoming", "blocked", "차단"),
    7: ("incoming", "answered-externally", "다른 기기에서 받음"),
}

# WHY: format: Said on every row whose format only ALEAPP describes.
SAMSUNG_BASIS_KO = "삼성이 공개하지 않은 형식이라 공개 도구 ALEAPP의 설명을 따라 읽었고, 삼성 휴대폰 원본으로 확인하지 못했습니다."
