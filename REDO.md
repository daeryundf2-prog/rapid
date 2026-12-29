# 내보내기 표의 머리글과 값

바탕 커밋은 `6f8663d76b1d3c04fb3104438ed9a71bcb713e8d`이다. 아래 결과는 모두 합성 입력을 사용한 구현 검증이다. 실제 기기나 도구의 내보내기 정확도, 증거 복구율, 출시 적합성을 확인하는 시험은 아니다.

## 영어 열을 읽던 위치

경로의 기준은 `rapidtriage/`다. CSV 열과 JSON 객체 키를 필드로 읽는 곳, 파일이 어떤 종류인지 먼저 판단하는 곳을 함께 적었다.

| 대상 | 바탕에서 판정하거나 값을 읽는 곳 | 영어 열 예와 변경 범위 |
|---|---|---|
| 공통 | `artifacts/_shared.py:normalize_key`, `_export_rows.py:ExportRows`, `_text_encoding.py`, `_written_time.py:DayMonthOrder` | 키의 문자와 숫자, 인코딩, 날짜 순서. 새 표 입력은 `artifacts/_export_tables.py`, 언어별 대응은 `artifacts/_export_columns.py`에 모았다. |
| 모바일 입구 | `artifacts/mobile/collector/provider.py:_collect_file`, `collector/snapshot.py`, `collector/exports.py:collect_mobile_export`, `loaders.py:load_rows,looks_like_row,flatten_mapping` | CSV 머리글과 JSON 단일 객체·목록·래퍼. 바탕의 모바일 표 입력은 CSV와 JSON 계열뿐이었다. |
| 모바일 공통 판정 | `mobile/helpers.py:normalize_keys,first_value`, `mobile/detect.py:detect_artifact_type`, `mobile/constants.py`, `mobile/gates.py`, `mobile/vendor/export_manifest.py` (모두 `artifacts/` 아래) | 행 분류, 필수 열 후보, 스키마 표본. 새 `classify_export`가 기존 영어 판정을 먼저 쓴다. |
| 연락처 | `artifacts/mobile/normalize.py:normalize_contact,person_name` | Name, Display Name, First Name, Last Name, Phone, Mobile, Email, Organization |
| 통화 | 같은 파일의 `normalize_call`, `helpers.py:duration_fields` | Call Type, Number, Phone, Direction, Duration, Duration Seconds |
| 문자·메신저 | 같은 파일의 `normalize_message`, `helpers.py:message_direction`, `detect.py:detect_chat_service`, `loaders.py:_message_rows`, `messengers/`의 서비스별 검토 함수 | Sender, From, Recipient, To, Body, Message, Text, Address, Chat ID, Message ID. 앱별 고유 JSON 구조와 검토 규칙은 유지했다. |
| 시각 | `artifacts/mobile/times.py:ExportTimes`, `constants.py:TIMESTAMP_KEYS` | Timestamp, Date + Time, Sent Time, Received Time, Last Visited. 기존 시각 판독기에 연결했다. |
| 방문 기록 | `artifacts/mobile/normalize.py:normalize_browser` | URL, Title, Browser, Visit Count, Last Visited |
| 파일·미디어 | 같은 파일의 `normalize_file,normalize_media` | File Path, File Name, Size, MIME Type, Media Path |
| 앱·계정·위치 | 같은 파일의 `normalize_app,normalize_account,normalize_location` | Package Name, Account ID, Email, Latitude, Longitude. 금융 계좌번호는 별도 `mobile-bank` 행에 보관한다. |
| 건강·화면 시간 | 같은 파일의 `normalize_health,normalize_screen_time` | Steps, Heart Rate, Foreground Time 등 전용 규칙은 유지했다. |
| 메일·일정·계좌 | `artifacts/cloud/mail.py:normalize_cloud_mail,mail_time_fields`, `artifacts/email_pst/pffexport.py:pffexport_appointment,pffexport_contact`, `email_pst/readpst.py` | Subject, From, To, SentDateTime 등. 바탕에는 범용 모바일 메일·일정·금융 계좌 표가 없어 `normalize_mail,normalize_calendar,normalize_bank`를 추가했다. 전용 메일 저장소와 일정 포맷은 그대로다. |
| 클라우드 | `artifacts/cloud/values.py:_csv_rows,first_value`, `classification.py:detect_export_type,detect_row_export_type`, `collection.py:collect_cloud_tabular_rows,collect_cloud_json_payload`, `activity.py`, `messages.py`, `files.py` | MessageText, Sender, FileName, FileId, Size, Name, Email. 서비스 범위와 감사 로그의 독자적인 판정은 유지했다. |
| 이벤트 로그 | `artifacts/windows/eventlog/constants.py:EVENT_IDENTITY_KEYS`, `exports.py:mapping_has_event_identity,collect_csv_events,iter_json_rows`, `json_export_stream.py`, `normalize.py:details_from_mapping` | Event ID, Record ID, Provider, Channel, Time Created, Level, Computer. 신원 검사와 값 판독에 같은 대응을 쓴다. |
| 파일 시스템 | `artifacts/windows/filesystem/imports.py:_import_rows,build_filesystem_record,build_index_export_record`, `mftecmd_exports.py`, `values.py:exported_file_path` | FileName, ParentPath, RecordNumber, FileSize. 파일 목록의 공통 열을 연결했다. |
| 검색 인덱스·사용량 | `artifacts/windows/search_index/exports.py:build_search_index_entry`, `execution/srum_export.py:srum_export_row_has_required_columns,build_srum_record,srum_export_counters`, `windows/row_values.py` | ItemPath, FileName, Contents, App, BytesSent, BytesReceived. 사용량의 출처 열 이름도 보존한다. |

별도 계약도 확인했다. `core/cross_tool/datasets.py:iter_rows`와 `field_aliases.py`는 외부 비교용 키다. `core/files/known_good.py`, `core/indicators/ti_feeds.py`, `core/sqlite_wal/trusted_diff.py`는 각각 해시 목록, 지표, 참조 결과를 읽는다. `artifacts/windows/browser/ai_export_rows.py`는 서비스별 JSON 구조를 읽는다. `core/artifact_export.py`의 XLSX 작성과 `core/docs/office_text.py`의 본문 추출은 표 행 수집과 별개다. 이들 계약과 원본 DB, 복구 엔진, 화면은 변경하지 않았다.

## 읽는 규칙과 범위

- `COLUMNS`가 한국어·영어·일본어 대응표다. 유니코드 NFKC 적용 후 소문자로 통일하고 공백과 지정한 구분 기호를 없앤 뒤 전체 이름을 대조한다. 괄호 안 단위는 남긴다. `통화 시간(초)`는 초로 읽고 `통화시간(ms)`는 초로 읽지 않는다.
- 언어별 이름이 같아도 표의 종류와 허용된 열이 맞아야 한다. `이름`은 연락처에서 사람 이름이고 파일 경로와 함께 나오면 파일명 후보다. `번호`만으로 전화번호나 레코드 번호를 만들지 않는다. 같은 필드를 가리키는 서로 다른 번역 열이 충돌하면 임의 선택하지 않는다. 원래 영문 키가 있으면 그 값을 우선한다.
- 번역한 행의 `raw`에는 원래 머리글과 값이 남는다. 이벤트는 `data`에 남는다. 기존 영어 모바일 행의 `raw`는 호환성을 위해 종전의 키 표기를 유지한다. 어떤 형식의 행인지 판정할 수 없으면 수집 결과에 임의 유형을 부여하지 않는다.
- 한국어 오전·오후와 점으로 구분한 날짜는 기존 시각 규칙을 쓴다. 시간대가 없으면 현지 시각으로 두고 한국 시간대를 가정하지 않는다. `3분 20초`는 200초다. 통화의 발신·수신·부재중·거절은 각각 outgoing, incoming, missed, rejected다. `010`과 국제 표기의 휴대전화는 원문 옆에 `phone_number_e164`를 만든다. 계좌번호와 금액은 문자 표기를 유지하며 통화나 거래 방향을 유추하지 않는다.
- 모바일 수집은 기존 획득 폴더 판정 후 수행한다. 클라우드의 일반 표는 확인된 내보내기 범위에서만 처리한다. 파일 시스템·검색·이벤트 등은 각 수집기의 경로 조건을 따른다. UTF-8, UTF-8 BOM, CP949, UTF-16을 판독한다. BOM 없는 UTF-16은 구분 기호와 바이트 순서가 드러나는 경우 판독한다.
- 표 위의 빈 줄과 한 셀짜리 제목을 건너뛴다. HTML은 정적인 행·셀, XLSX는 각 시트의 평면 표와 저장된 수식 결과를 읽는다. 스크립트나 수식을 실행하지 않는다. XLSX 압축 해제 크기 합계 상한은 128 MiB다. 다단 머리글, 세로 병합, 화면에서만 보이는 숫자 서식, 암호화된 통합 문서와 독점 획득 파일은 검증 범위 밖이다.

## 공개 근거

[연락처 CSV 도움말](https://support.google.com/contacts/answer/15147365?hl=ko)의 전화번호 값과 라벨 구분, [기기 통화 기록 도움말](https://support.google.com/phoneapp/answer/2811854?hl=ko)의 한국어 통화 구분, [통화 기록 필드 명세](https://developer.android.com/reference/android/provider/CallLog.Calls)의 통화 유형과 초 단위, [일정 CSV 도움말](https://support.google.com/calendar/answer/37118?hl=ko)의 분리된 날짜·시간 열을 참고했다. [포렌식 보고서 항목](https://www.mobiledit.com/forensic-express-details)과 [보고서 출력 형식](https://forensic.manuals.mobiledit.com/MM/outputs-reports-exports-and-backups)은 연락처·통화·메시지의 의미와 표 형식을, [이벤트 로그 예시](https://learn.microsoft.com/ko-kr/troubleshoot/system-center/scom/troubleshoot-agent-connectivity-issues)는 한국어 필드 표기를 확인하는 데 썼다. 공개 자료로 제품별 한국어 헤더 전체를 확인할 수는 없었다. 대응표는 지원하는 입력 표기이며 특정 제품 버전에서 그대로 나온다는 보증은 아니다.

## 영어 입력 50개

바탕과 구현 커밋 `9a70257f2`에서 50/50 일치했다. `tests/export_column_comparison.py`의 합성 입력을 같은 경로에 차례로 만들었다. 모바일 38건과 이벤트 4건은 수집된 레코드 전체, 파일 시스템 2건과 검색 2건은 각 레코드 생성 함수 결과, 클라우드 4건은 범위가 정해진 행 정규화 결과를 비교했다. 키를 정렬한 JSON의 SHA-256 전체를 대조하고 아래에는 앞 12자리만 실었다. 경로가 결과에 포함되므로 다른 환경에서는 두 판을 같은 경로에서 다시 대조한다.

| 번호 | 입력 | 머리글 | 바탕 | 새 판 | 판정 |
|---:|---|---|---|---|---|
| 1 | contacts.csv | Name, Phone | `8ccf26b88c99` | `8ccf26b88c99` | 일치 |
| 2 | contacts.json | Display Name, Email | `d78af5d52b5a` | `d78af5d52b5a` | 일치 |
| 3 | contacts.csv | First Name, Last Name, Mobile | `26a859b8736e` | `26a859b8736e` | 일치 |
| 4 | contacts.json | Full Name, Phone Number | `a63baa10a28c` | `a63baa10a28c` | 일치 |
| 5 | contacts.csv | Contact Name, Mobile Phone | `f4619ff9f14a` | `f4619ff9f14a` | 일치 |
| 6 | contacts.json | Given Name, Family Name, E-mail Address | `1e62056dc861` | `1e62056dc861` | 일치 |
| 7 | contacts.csv | Name, Cell Phone, Organization | `1c630f10cf0a` | `1c630f10cf0a` | 일치 |
| 8 | calls.json | Number, Duration | `37296f0587ff` | `37296f0587ff` | 일치 |
| 9 | calls.csv | Phone, Call Type | `ee3085a81ce4` | `ee3085a81ce4` | 일치 |
| 10 | calls.json | Phone Number, Duration Seconds | `b3b89fbf7fbf` | `b3b89fbf7fbf` | 일치 |
| 11 | calls.csv | Name, Number, Type | `fbe2c6d39c1e` | `fbe2c6d39c1e` | 일치 |
| 12 | calls.json | CallType, Remote, Date | `503b323c9721` | `503b323c9721` | 일치 |
| 13 | calls.csv | Direction, Duration, Timestamp | `adfa3602db66` | `adfa3602db66` | 일치 |
| 14 | calls.json | Phone, Answered, Time | `51686d3fe19e` | `51686d3fe19e` | 일치 |
| 15 | sms.csv | Sender, Recipient, Message | `dabc69c93aa0` | `dabc69c93aa0` | 일치 |
| 16 | sms.json | From, To, Text, Time | `0af2f5b0715a` | `0af2f5b0715a` | 일치 |
| 17 | sms.csv | Address, Body, Date | `50de95786812` | `50de95786812` | 일치 |
| 18 | sms.json | Direction, Content | `7275aae6b1f9` | `7275aae6b1f9` | 일치 |
| 19 | sms.csv | Author, Message Text, Chat ID | `afb8dd6af5bd` | `afb8dd6af5bd` | 일치 |
| 20 | sms.json | Date, User, Message | `5dea71fdfdd9` | `5dea71fdfdd9` | 일치 |
| 21 | sms.csv | From Phone, To Phone, Message Body | `1e8983274987` | `1e8983274987` | 일치 |
| 22 | sms.json | Sender, Message, Attachment Name | `958ceaa6c48f` | `958ceaa6c48f` | 일치 |
| 23 | sms.csv | Sender, Body, Message ID, Status | `434e473f50ee` | `434e473f50ee` | 일치 |
| 24 | sms.json | Sender, Text, Date, Time | `a5d77952d1f0` | `a5d77952d1f0` | 일치 |
| 25 | files.csv | File Name, Size | `ad5505dd1e1b` | `ad5505dd1e1b` | 일치 |
| 26 | files.json | File Path, File Size | `2f4611b17112` | `2f4611b17112` | 일치 |
| 27 | files.csv | Path, SHA256 | `402d108f4595` | `402d108f4595` | 일치 |
| 28 | files.json | Original Path, MD5 | `ca9029f68f28` | `ca9029f68f28` | 일치 |
| 29 | history.csv | URL, Title | `13604d2bd56c` | `13604d2bd56c` | 일치 |
| 30 | history.json | URI, Visit Count | `8b7bc14c952a` | `8b7bc14c952a` | 일치 |
| 31 | history.csv | Download URL, Browser | `42d92c72534f` | `42d92c72534f` | 일치 |
| 32 | history.json | URL, Last Visited | `c6dddeeee779` | `c6dddeeee779` | 일치 |
| 33 | accounts.csv | Account ID, Account Name | `abc071a7c229` | `abc071a7c229` | 일치 |
| 34 | accounts.json | User ID, Service | `f8d6eb275a44` | `f8d6eb275a44` | 일치 |
| 35 | apps.csv | Package Name, App Name, Version | `9e1791e5f96a` | `9e1791e5f96a` | 일치 |
| 36 | apps.json | Bundle ID, Application | `b121ef549414` | `b121ef549414` | 일치 |
| 37 | media.csv | Media Path, MIME Type | `909cd095cd86` | `909cd095cd86` | 일치 |
| 38 | media.json | Media File Name, Width, Height | `ed8e93cab42e` | `ed8e93cab42e` | 일치 |
| 39 | events.csv | Event ID, Channel | `b20b3c25392f` | `b20b3c25392f` | 일치 |
| 40 | events.json | EventRecordID, Provider | `4f5be61c21f9` | `4f5be61c21f9` | 일치 |
| 41 | events.csv | Time Created, Event ID, Computer | `683f8b093be9` | `683f8b093be9` | 일치 |
| 42 | events.json | EventID, Level, Task | `dbc73bf307f5` | `dbc73bf307f5` | 일치 |
| 43 | mft.csv | File Name, Record Number | `e2f4a2441aab` | `e2f4a2441aab` | 일치 |
| 44 | mft.json | File Path, File Size | `86de28fd5e9e` | `86de28fd5e9e` | 일치 |
| 45 | search.csv | ItemPath, Title | `acb718562e0b` | `acb718562e0b` | 일치 |
| 46 | search.json | FileName, Size | `ee9538f577d2` | `ee9538f577d2` | 일치 |
| 47 | cloud-mail.csv | Subject, From, To | `342e933cf523` | `342e933cf523` | 일치 |
| 48 | cloud-mail.json | Sender, Subject, SentDateTime, Body | `88aa9e1759da` | `88aa9e1759da` | 일치 |
| 49 | cloud-file.csv | FileName, FileId, Size | `e5150d8313e9` | `e5150d8313e9` | 일치 |
| 50 | cloud-message.json | ChatId, MessageText, Sender | `d20923b960c2` | `d20923b960c2` | 일치 |

## 한국어 입력 60개

`tests/test_export_columns.py`에 명시한 기대 필드와 값, 원래 행을 검사했다. `tests/test_export_tables.py:test_file_matrix`는 같은 행을 실제 파일에 기록하고 수집기를 거쳐 유형, 필드 값, 원래 행, 건수까지 다시 검사했다. CSV는 CP949, JSON은 UTF-16, HTML은 UTF-8 BOM, XLSX는 통합 문서다. 형식별 15개씩 총 60/60 통과했다. 다른 인코딩, 일본어, 혼합 열과 충돌, 숫자·방향의 개별 시험은 이 수에 넣지 않았다.

| 번호 | 형식 | 머리글 | 필드 | 기대값과 일치한 결과 |
|---:|---|---|---|---|
| 1 | CSV | 이름 · 전화번호 | `mobile-contact.contact_name` | `A` |
| 2 | JSON | 성명 · 전화 번호 | `mobile-contact.phone_number` | `01000000000` |
| 3 | HTML | 연락처 이름 · 휴대폰 | `mobile-contact.contact_name` | `A` |
| 4 | XLSX | 표시 이름 · 전자 메일 주소 | `mobile-contact.email` | `x@test.invalid` |
| 5 | CSV | 이름 · 이메일 | `mobile-contact.email` | `x@test.invalid` |
| 6 | JSON | 이름 · 휴대 전화 번호 · 소속 | `mobile-contact.organization` | `T` |
| 7 | HTML | 이름 · 핸드폰 번호 | `mobile-contact.phone_number` | `01000000000` |
| 8 | XLSX | 이름 · 이동전화 | `mobile-contact.phone_number` | `01000000000` |
| 9 | CSV | 성명 · 메일 주소 | `mobile-contact.email` | `x@test.invalid` |
| 10 | JSON | 이름 · Phone 1 - Value | `mobile-contact.phone_number` | `01000000000` |
| 11 | HTML | 통화 시간(초) · 전화번호 | `mobile-call.duration_seconds` | `200` |
| 12 | XLSX | 통화시간 （초） · 상대방 번호 | `mobile-call.duration_seconds` | `0` |
| 13 | CSV | 통화일시 · 통화 유형 | `mobile-call.timestamp` | `2026-12-29T00:05:00` |
| 14 | JSON | 통화 시각 · 상대 번호 | `mobile-call.timestamp` | `2026-12-29T12:05:00` |
| 15 | HTML | 통화시간(s) · 이름 | `mobile-call.contact_name` | `A` |
| 16 | XLSX | 통화 구분 · 상대방 전화번호 | `mobile-call.phone_number` | `01000000000` |
| 17 | CSV | 일자 · 시각 · 통화 종류 | `mobile-call.timestamp` | `2026-12-29T15:04:00` |
| 18 | JSON | 통화 유형 · 통화 시간 | `mobile-call.duration_seconds` | `200` |
| 19 | HTML | 보낸 사람 · 내용 | `mobile-message.sender` | `A` |
| 20 | XLSX | 받은 사람 · 메시지 | `mobile-message.recipient` | `B` |
| 21 | CSV | 보낸이 · 받는 사람 · 메시지 내용 | `mobile-message.message_text` | `T` |
| 22 | JSON | 발신자 · 수신자 · 문자 내용 | `mobile-message.recipient` | `B` |
| 23 | HTML | 발신 번호 · 수신 번호 · 본문 | `mobile-message.sender` | `X` |
| 24 | XLSX | 송신자 · 전송 일시 · 내용 | `mobile-message.timestamp` | `2026-12-29T15:20:00` |
| 25 | CSV | 보낸 시각 · 보낸 사람 · 내용 | `mobile-message.timestamp` | `2026-12-29` |
| 26 | JSON | 수신 일시 · 받는 이 · 본문 | `mobile-message.timestamp` | `2026-12-29T08:00:00` |
| 27 | HTML | 채팅방 이름 · 대화 내용 | `mobile-message.conversation_title` | `T` |
| 28 | XLSX | 대화방명 · 내용 · 메시지 ID | `mobile-message.message_id` | `M` |
| 29 | CSV | 서비스 · 보낸 사람 · 내용 | `mobile-message.service` | `S` |
| 30 | JSON | 발신인 · 내용 · 첨부 파일명 | `mobile-message.attachment_name` | `a.txt` |
| 31 | HTML | 전화번호 · 내용 | `mobile-message.counterpart` | `01000000000` |
| 32 | XLSX | 날짜 · 시간 · 발신자 · 내용 | `mobile-message.timestamp` | `2026-12-29T03:00:00` |
| 33 | CSV | 메일 제목 · 보낸 사람 · 본문 | `mobile-mail.subject` | `S` |
| 34 | JSON | 제목 · 받는 사람 · 내용 | `mobile-mail.body` | `T` |
| 35 | HTML | 제목 · 보낸 사람 · 참조 | `mobile-mail.cc` | `C` |
| 36 | XLSX | 제목 · 수신자 · 숨은 참조 | `mobile-mail.bcc` | `D` |
| 37 | CSV | 일정 제목 · 시작 일시 · 종료 일시 | `mobile-calendar.end_time` | `2026-12-30` |
| 38 | JSON | 제목 · 시작 날짜 · 시작 시간 | `mobile-calendar.start_time` | `2026-12-29T14:00:00` |
| 39 | HTML | 일정명 · 시작일 · 장소 | `mobile-calendar.location` | `X` |
| 40 | XLSX | URL · 제목 | `mobile-browser.title` | `S` |
| 41 | CSV | 웹 주소 · 방문 횟수 | `mobile-browser.visit_count` | `2` |
| 42 | JSON | 방문 URL · 방문 일시 | `mobile-browser.timestamp` | `2026-12-29` |
| 43 | HTML | 방문 주소 · 브라우저 | `mobile-browser.browser` | `T` |
| 44 | XLSX | 파일명 · 크기 | `mobile-file.file_name` | `a.txt` |
| 45 | CSV | 파일 경로 · 파일 크기(바이트) | `mobile-file.size` | `10` |
| 46 | JSON | 파일 이름 · 전체 경로 | `mobile-file.file_path` | `/a.txt` |
| 47 | HTML | 이름 · 크기(B) | `mobile-file.file_name` | `a.txt` |
| 48 | XLSX | 경로 · MIME 유형 | `mobile-file.mime_type` | `text/plain` |
| 49 | CSV | 계정 ID · 서비스 | `mobile-account.account_identifier` | `T` |
| 50 | JSON | 계정명 · 이메일 | `mobile-account.account_name` | `T` |
| 51 | HTML | 계좌 번호 · 은행명 | `mobile-bank.account_number` | `000-000` |
| 52 | XLSX | 계좌번호 · 예금주 | `mobile-bank.holder` | `A` |
| 53 | CSV | 거래 일시 · 입금액(원) | `mobile-bank.deposit` | `100` |
| 54 | JSON | 거래 일자 · 출금 금액 | `mobile-bank.withdrawal` | `100` |
| 55 | HTML | 거래일 · 거래 후 잔액 | `mobile-bank.balance` | `100` |
| 56 | XLSX | 계좌번호 · 거래 금액 | `mobile-bank.amount` | `100` |
| 57 | CSV | 앱 이름 · 패키지 이름 | `mobile-app.app_name` | `T` |
| 58 | JSON | 패키지명 · 버전 | `mobile-app.version` | `2` |
| 59 | HTML | 위도 · 경도 | `mobile-location.longitude` | `1.0` |
| 60 | XLSX | 미디어 경로 · 파일 크기 | `mobile-media.media_path` | `/a` |

## 모호한 입력 30개

각 조합의 값을 합성 문자열 `123`으로 채웠다. 단독일 때 행 유형과 시각을 부여하지 않아야 한다. 같은 조합을 `파일명=file.txt`, `파일 크기(바이트)=1`과 섞으면 파일명·크기가 유지되고 연락처 이름과 전화번호가 생기지 않아야 한다. 두 경우 모두 원래 열과 값을 대조했다. 30개 조합에서 잘못된 배정은 0건이었다. 추가로 `이름,파일 경로,번호`의 이름은 파일명, `이름,이메일,번호`의 번호는 원래 열로만 남음을 확인했다.

| 번호 | 머리글 | 단독 분류 | 파일 표에 추가 | 오배정 |
|---:|---|---|---|---:|
| 1 | 이름 | 미분류 | 파일 유지 | 0 |
| 2 | 번호 | 미분류 | 파일 유지 | 0 |
| 3 | 이름 · 번호 | 미분류 | 파일 유지 | 0 |
| 4 | 순번 · 내용 | 미분류 | 파일 유지 | 0 |
| 5 | 성명 · 일시 | 미분류 | 파일 유지 | 0 |
| 6 | 이름 · 주소 | 미분류 | 파일 유지 | 0 |
| 7 | 제목 · 내용 | 미분류 | 파일 유지 | 0 |
| 8 | 날짜 · 시간 | 미분류 | 파일 유지 | 0 |
| 9 | 발신 | 미분류 | 파일 유지 | 0 |
| 10 | 수신 | 미분류 | 파일 유지 | 0 |
| 11 | 부재중 | 미분류 | 파일 유지 | 0 |
| 12 | 거절 | 미분류 | 파일 유지 | 0 |
| 13 | 시간 · 방향 | 미분류 | 파일 유지 | 0 |
| 14 | 전화번호부 · 이름 | 미분류 | 파일 유지 | 0 |
| 15 | 전화번호(끝 네 자리) | 미분류 | 파일 유지 | 0 |
| 16 | 메시지 수 | 미분류 | 파일 유지 | 0 |
| 17 | 통화시간(분) | 미분류 | 파일 유지 | 0 |
| 18 | 통화시간(ms) | 미분류 | 파일 유지 | 0 |
| 19 | 수신 횟수 | 미분류 | 파일 유지 | 0 |
| 20 | 방문 수 · 제목 | 미분류 | 파일 유지 | 0 |
| 21 | 이름 · 메일 개수 | 미분류 | 파일 유지 | 0 |
| 22 | 발신자 수 · 내용 | 미분류 | 파일 유지 | 0 |
| 23 | 통화 시간대 | 미분류 | 파일 유지 | 0 |
| 24 | 번호 · 계좌 개수 | 미분류 | 파일 유지 | 0 |
| 25 | 거래 번호 · 날짜 | 미분류 | 파일 유지 | 0 |
| 26 | 이벤트 수 · 수준 | 미분류 | 파일 유지 | 0 |
| 27 | 수신 동의 · 본문 | 미분류 | 파일 유지 | 0 |
| 28 | 작성자 · 내용 | 미분류 | 파일 유지 | 0 |
| 29 | 사용자 · 이름 | 미분류 | 파일 유지 | 0 |
| 30 | 항목 번호 · 설명 | 미분류 | 파일 유지 | 0 |

## 재현과 시험 범위

바탕의 패키지 소스와 스키마는 작업 폴더 안에 `git archive`로 따로 풀었다. `tests/export_column_comparison.py`의 첫 인자는 해당 판의 `rapidtriage/`가 있는 폴더, 둘째는 합성 입력만 쓰는 동일한 작업 디렉터리다. 두 번 출력한 TSV를 `cmp`로 비교했다. 실행 환경은 로컬 지정 인터프리터, `PYTHONPATH=$PWD`, 브라우저 비활성화, 순차 저우선순위 실행이다.

`unittest` 관련 시험 179개가 통과했다. 다음은 `tests.` 아래에서 선택한 모듈과 클래스다.

- 모바일과 형식 검증은 `test_export_tables`, `test_export_columns`, `test_mobile_export_decoding.NormalizerTests`, `test_mobile_export_decoding.ExportLoadingTests`, `test_mobile_row_attribution`, `test_mobile_source_evidence`, `test_mobile_export_times`, `test_rapidtriage_mobile_export`를 실행했다.
- 이벤트와 파일 검증은 `test_localized_event_exports`, `test_eventlog_export_completeness`, `test_localized_file_exports`, `test_mftecmd_exports`, `test_mft_export_deleted_state`, `test_d12_srum.SrumExportCountersTests`를 실행했다. 네이티브 확장이 없어 이벤트 시험은 Python 엔진을 썼다.
- 클라우드와 시각 검증은 `test_localized_cloud_exports`, `test_cloud_export_values`, `test_rapidtriage_cloud_export`, `test_export_written_times`를 실행했다.

전체 시험과 실제 자료 검증은 실행하지 않았다. 이 결과는 열 이름과 값 처리에 한정된다.
