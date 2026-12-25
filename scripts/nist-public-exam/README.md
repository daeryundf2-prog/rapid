# 공개 NIST 이미지로 래피드 채점하기

NIST CFReDS의 두 공개 사건으로 래피드 결과를 채점하는 방법입니다. 자료는 모두 공개 시험용이고, 나오는 이름과 계정은 가상 인물의 것입니다.

기준 결과는 커밋 `ad3aad57f`(2026-12-25)에서 쟀습니다.

| 시험 | 맞음 | 알리고 못 함 | 말없이 빠짐 | 틀림 |
|---|---:|---:|---:|---:|
| Data Leakage Case, 57문항 | **56** | 0 | 1 (49번) | 0 |
| 같은 시험, 해시 확인을 끄면 | 55 | 1 (1번) | 1 (49번) | 0 |
| Hacking Case, 31문항 | **30** | 1 (31번) | 0 | 0 |
| 같은 시험, 해시 확인을 끄면 | 29 | 2 (1·31번) | 0 | 0 |

"해시 확인을 끄면"은 두 시험의 1번만 바꿔 센 값입니다. 끄고 전체를 다시 돌리지는 않았습니다.

## 1. 준비

- 래피드 체크아웃과, 래피드가 쓰는 Python 3.12 환경(`pyewf`, `dissect.ntfs` 포함)
- Rust 엔진: `python scripts/build-native-accel.py`로 빌드하고 `python -m rapidtriage doctor`에서 "E01 추출"이 `rust`인지 확인합니다. 공간 절약 실행과 압축 파일 대조에 꼭 필요합니다.
- Sleuth Kit(`icat`, `tsk_recover`): 압축 파일 대조와 51번 보충 확인에 씁니다.
- `pdftotext`(poppler): 정답 PDF를 읽습니다. 없으면 다른 PC에서 `pdftotext -layout answers.pdf answers.txt`로 만든 글을 `--answers`에 줍니다.
- 디스크:
  - 이미지 약 9.3GB
  - 결과: PC 이미지는 전체 추출이면 약 26GB, `--save-space`면 약 10GB입니다. Hacking Case는 약 3GB입니다.
  - 래피드는 여유가 20GiB 가까이로 줄면 추출을 멈춥니다. 결과 크기에 20GiB를 더해 비워 두십시오.

아래 명령의 `CHECKOUT`, `IMAGES`, `OUT`은 각자의 폴더로 바꿉니다. `python`은 래피드의 Python입니다.

## 2. 이미지 받기

```
python download.py IMAGES
```

받은 뒤 크기와 SHA-1을 확인합니다. 이미 받은 것만 확인하려면 `--check-only`를 붙입니다.

주소의 앞부분은 다음과 같습니다.
- Data Leakage: `https://cfreds-archive.nist.gov/data_leakage_case/`
- Hacking Case: `https://cfreds-archive.nist.gov/images/`

| 저장 이름 | 주소 뒷부분 | 바이트 | SHA-1 |
|---|---|---:|---|
| `dlc/cfreds_2015_data_leakage_pc.E01` | `images/pc/`+같은 이름 | 2,147,463,521 | `72432916933f5a309a8c456b40c9601d1f8d2a4f` |
| `dlc/cfreds_2015_data_leakage_pc.E02` | `images/pc/`+같은 이름 | 2,147,452,984 | `0caf4261ed8432a8b3baa019b1b28fdf96f79130` |
| `dlc/cfreds_2015_data_leakage_pc.E03` | `images/pc/`+같은 이름 | 2,147,469,124 | `be836c891736c4c0c2253c6803399bf0f2a599ba` |
| `dlc/cfreds_2015_data_leakage_pc.E04` | `images/pc/`+같은 이름 | 1,382,823,825 | `9159bffd56097495f73fbbf967b75eb288b1e3de` |
| `dlc/rm2.E01` | `images/rm%232/cfreds_2015_data_leakage_rm%232.E01` | 255,051,328 | `2228554cd6fdd3c85bb80e0a0cd7f21a2364dc99` |
| `dlc/rm3.E01` | `images/rm%233/cfreds_2015_data_leakage_rm%233_type3.E01` | 94,594,894 | `75c106fdb2fd2f8068190e951589ff1f9860257e` |
| `dlc/answers.pdf` | `leakage-answers.pdf` | 1,083,100 | `c4d1f3c6ac8828d70c339938bb4e60cd2d6d5b3d` |
| `hc/4Dell Latitude CPi.E01` | `4Dell%20Latitude%20CPi.E01` | 671,094,597 | `ff2bedb4ab9ee139cd4403b2e3424df368673fe2` |
| `hc/4Dell Latitude CPi.E02` | `4Dell%20Latitude%20CPi.E02` | 419,384,951 | `3b68105b2b6220258f89151d22ce914981aa0929` |
| `hc/TestAnswers.pdf` | `TestAnswers.pdf` | 66,916 | `be8658bc1d98fdbb43ae4372fff0d22112619616` |

- Data Leakage E01의 SHA-1은 NIST의 `hash_values.html`에 실린 값과 같습니다. PDF 두 개와 Hacking Case E01의 값은 우리가 받은 파일에서 계산한 것입니다.
- E01 안의 디스크 내용 해시는 다음과 같고, 정답지와 일치합니다.

| 이미지 | MD5 | SHA-1 |
|---|---|---|
| Data Leakage PC | `a49d1254c873808c58e6f1bcd60b5bde` | `afe5c9ab487bd47a8a9856b1371c2384d44fd785` |
| RM#2 | `b4644902acab4583a1d0f9f1a08faa77` | `048961a85ca3eced8cc73f1517442d31d4dca0a3` |
| RM#3 (type3) | `df914108fb3d86744eb688eba482fbdf` | `7f3c2eb1f1e2db97be6e963625402a0e362a532c` |
| Hacking Case | `aee4fcd9301c03b3b054623ca261959a` | 정답지에 없음 |

## 3. 래피드 돌리기

```
python run_images.py --rapid CHECKOUT --images IMAGES --out OUT --save-space
```

스크립트가 부르는 명령은 다음과 같습니다. 환경 변수는 `RAPIDTRIAGE_NO_BROWSER=1`, `TZ=UTC`, `PYTHONPATH=CHECKOUT`입니다.

```
# RM#3, RM#2, PC (파일만 바꿈)
python -m rapidtriage run IMAGES/dlc/rm3.E01 --mode fraud --read-only --verify-image-hash \
  --skip-task kakaotalk-windows --skip-task kakaotalk-macos --no-case-db --output-dir OUT/run-rm3

# Hacking Case: 모드가 다르고, 통합 검색을 채점하므로 케이스 DB를 만든다(--no-case-db 없음)
python -m rapidtriage run "IMAGES/hc/4Dell Latitude CPi.E01" --mode hacking --read-only --verify-image-hash \
  --skip-task kakaotalk-windows --skip-task kakaotalk-macos --output-dir OUT/run-hc
```

- **`--verify-image-hash`를 켰습니다.** 끄려면 `--no-verify-hash`를 붙입니다. 128MiB 이하인 RM#3은 이 옵션과 상관없이 비교합니다.
- **그 밖의 옵션은 모두 기본값입니다.** `--docs-index`, `--carve`, `--extract`는 쓰지 않았습니다.
- **시간(참고):** RM#3 6초, RM#2 1분, PC 14분, Hacking Case 3분이었습니다. 부하와 기계에 따라 크게 달라집니다.

### 건너뛴 확장자 (`--save-space`, PC 이미지에만)

기준 결과는 디스크를 아끼려고 PC 이미지에서 아래 확장자의 파일 53,531개(15.5GB)를 꺼내지 않고 쟀습니다. 래피드 코드는 그대로 두고, Rust 추출 엔진에 넘기는 "건너뛸 확장자" 목록만 늘렸습니다.

```
.exe .dll .sys .mui .cat .mum .manifest .winmd .pyc .ttf .ttc .fon .cab .7z .wim .ngr .imd .lex .msi .msp .nlp .lib
.chm .h1s .hxs .pnf .ax .ocx .ime .cpl .tlb .drv .dic .xrm-ms .acm .gpd .ppd .icm .icc .mzz .wmv .mpg .potx .tbl .dlm .am .csd
.nls .pak .mof .sdi .lng .hyp .msstyles .ntf .bpl .aux
```

- 영향을 받는 문항은 51번 하나입니다. 휴지통의 `.exe` 항목이 빠져 14개 중 13개만 나옵니다. 확인 방법은 51번에 있습니다.
- 디스크가 넉넉하면 `--save-space` 없이 돌리십시오. 그쪽이 더 완전한 시험입니다. 다만 이 판은 그렇게 재 보지 않았습니다.

## 4. 채점

```
python score_dlc.py --rapid CHECKOUT --pc OUT/run-pc --rm2 OUT/run-rm2 --rm3 OUT/run-rm3 --answers IMAGES/dlc/answers.pdf --json dlc.json
python score_hc.py --rapid CHECKOUT --run OUT/run-hc --json hc.json
```

`ad3aad57f`를 위 명령대로 돌렸을 때 나와야 하는 출력입니다.

- **Data Leakage:** `맞음` 55, `확인 필요` 2(49번과 51번). 51번을 보충 확인하면 맞음이 되어 56입니다.
- **Hacking Case:** `맞음` 30, `알리고 못 함` 1(31번).

이 스크립트들은 채점에 쓴 것을 나중에 정리한 것입니다. 정리한 뒤 전체 처리를 다시 하지는 않았고, 다음까지 확인했습니다.
- RM#2와 RM#3은 `run_images.py`로 새로 돌렸습니다.
- PC는 필요한 단계만 나눠 돌린 결과를 합쳐 57문항이 모두 기대대로 나왔습니다. 1번만은 PC의 해시 확인을 켜지 않아 '알리고 못 함' 쪽을 확인했습니다.
- Hacking Case는 파일 일부로 28문항이 맞음으로 나왔습니다. 보고서를 읽는 1, 30, 31번은 정리한 뒤 확인하지 못했습니다.
- 압축 파일 대조는 Hacking Case에서 두 엔진 2,203/2,203을 다시 확인했습니다. `--fs`와 PC 이미지는 다시 돌리지 않았습니다.
- 윈도우와 리눅스에서는 돌려 보지 않았습니다.

### 네 가지 판정

| 판정 | 뜻 |
|---|---|
| **맞음** | 기본 처리 결과에 정답 값이 있음. 정리된 행이 아니라 본문 검색으로 찾아야 해도 맞음 |
| **알리고 못 함** | 답은 없지만, 못 했다는 사실이나 답을 볼 수 있는 기능을 결과가 알림 |
| **말없이 빠짐** | 답도 없고 알림도 없음 |
| **틀림** | 정답과 다른 값을 답으로 냄 |

- 여러 부분으로 된 문항은 가장 나쁜 부분을 따릅니다.
- 문서나 코드에만 적힌 한계는 '알림'이 아닙니다. 보고서, 화면에 나오는 행, 처리 안내에 있어야 합니다.
- 정답지와 원자료가 다르면 원자료를 따릅니다. 그런 곳은 표에 적었습니다.

### 스크립트가 하는 것과 사람이 하는 것

- 스크립트는 정답 값이 있으면 `맞음`, 없으면 `확인 필요`를 냅니다. 1번과 Hacking Case 31번만 `알리고 못 함`도 냅니다.
- **스크립트는 '틀림'과 '말없이 빠짐'을 판정하지 않습니다.** `확인 필요`는 사람이 결과를 열어 위 네 가지로 정합니다.
- `스크립트가 읽지 못함`이라고 나오면 래피드의 필드 이름이 바뀌었을 수 있습니다. 결과가 나빠졌다고 보기 전에 행을 직접 확인하십시오.
- **우리가 사람 눈으로 판정한 문항:** Data Leakage 1, 14, 39, 49, 51, 54, 57과 Hacking Case 1, 15, 31입니다. 표에 '사람'이라고 적었습니다. 일부는 지금 스크립트가 같은 근거를 자동으로 찾지만, 문구가 바뀌면 다시 사람이 봐야 합니다.

### 결과 파일 보는 법

- 행: `OUT/run-…/artifacts/rapidtriage-artifacts-<수집기>.jsonl`. 아래 표의 `수집기: 유형`이 파일과 `artifact_type`입니다.
- 보고서: `rapidtriage-run-report.md`
- 파일 목록: `rapidtriage-files.json`의 `candidates`와 `inventory`
- 레지스트리는 `RegBack`과 `repair` 폴더의 백업을 빼고 봅니다.

## 5. Data Leakage Case, 문항별

시각은 모두 UTC입니다. 정답 PDF는 대부분 현지 시각(UTC-4)이므로 4시간을 더합니다. 6번과 10번은 PDF가 서머타임을 빼고 적어 5시간을 더합니다. 58~60번은 서술형이라 채점하지 않습니다.

| 번호 | 문항과 정답 | 볼 곳 | 우리 판정 |
|---:|---|---|---|
| 1 | 이미지 해시, 취득 해시와 같은가: 2절의 값, 같음 | 보고서 1절 `해시 확인`(PC, RM#2, RM#3) | 맞음(사람). 해시 확인을 끄면 알리고 못 함 |
| 2 | 파티션: 2,048부터 204,800섹터, 206,848부터 41,734,144섹터, 둘 다 NTFS. PDF의 활성 파티션 표시는 원자료와 다름 | `rapidtriage-e01.json`의 `partition_table` | 맞음 |
| 3 | OS: Windows 7 Ultimate 6.1.7601, 소유자 informant, `C:\Windows`, 설치 2015-03-22 14:34:26 | windows-registry: windows-os-version | 맞음 |
| 4 | 시간대: Eastern, UTC-5, 서머타임 +1 | windows-registry: windows-timezone | 맞음 |
| 5 | 컴퓨터 이름: INFORMANT-PC | windows-registry: windows-computer-name | 맞음 |
| 6 | 계정과 로그온 수: informant 10, admin11 2, ITechTeam 0, temporary 1. 마지막 로그온 03-25 14:45:59, 03-22 15:57:02, 없음, 03-22 15:55:57 | windows-os-account: windows-sam-account | 맞음 |
| 7 | 마지막 로그온 사용자: informant | 6번과 같음 | 맞음 |
| 8 | 마지막 종료: 2015-03-25 15:31:05 | windows-registry: windows-control-set | 맞음 |
| 9 | DHCP: 10.11.11.129, 255.255.255.0, 이름 서버·게이트웨이 10.11.11.2, localdomain, DHCP 서버 10.11.11.254 | windows-registry: windows-network-interface | 맞음 |
| 10 | 설치 프로그램 9개와 버전: Office 2013, Chrome, Google Update Helper, Apple Application Support, Bonjour, Apple Software Update, Google Drive, .NET 4, Eraser | windows-registry: windows-installed-program | 맞음 |
| 11 | 실행 기록: PDF 표의 시각 41개 | windows-execution, windows-prefetch: prefetch-file | 맞음, 41/41 |
| 12 | 전원과 로그온: PDF 표의 이벤트 36개. PDF의 4637은 원자료에서 4634 | eventlog: eventlog-event (`Security.evtx`) | 맞음, 36/36 |
| 13 | 브라우저: IE 11.0.9600.17691, Chrome 41.0.2272.101 | windows-os-version의 `internet_explorer_version`, windows-installed-program | 맞음 |
| 14 | 브라우저 기록 경로 11개 | browser 행의 `source_path` | 맞음(사람). 핵심인 Chrome `History`와 `WebCacheV01.dat`가 출처로 나오면 맞음으로 셈. 11개 중 5개는 행이 없음 |
| 15 | 방문한 페이지: PDF 표 74개 | browser: browser-history, browser-visit, browser-download | 맞음, 73/74. 빠진 1개(현지 11:09:01)는 PDF가 이동 전 시각을 적은 것 |
| 16 | 검색어 28개 | browser: browser-search | 맞음, 28/28 |
| 17 | 탐색기 검색어: `secret`, 03-23 18:40:17 | windows-registry: registry-user-activity (`wordwheel-query`) | 맞음 |
| 18 | 메일 프로그램: Outlook 2013 | windows-installed-program, windows-execution: userassist-schema-entry | 맞음 |
| 19 | 메일 파일: `…\AppData\Local\Microsoft\Outlook\iaman.informant@nist.gov.ost`. PDF의 폴더(`Microsoft\Office`)는 틀림 | email: email-container-inventory | 맞음 |
| 20 | 메일 계정: iaman.informant@nist.gov | 19번과 같음 | 맞음 |
| 21 | 메일 12통의 제목과 보낸 시각(`score_dlc.py`의 `MAILS`) | email: email-message, windows-search-index: email-message | 맞음. 11통은 OST, 지워진 `It's me`는 검색 색인 |
| 22 | USB 2개: `4C530012450531101593`(첫 연결 03-23 18:31:10, 재부팅 뒤 03-24 13:38:00), `4C530012550531106501`(03-24 13:58:32, 13:58:33, 볼륨 `IAMAN $_@`) | windows-registry: windows-usb-device, windows-mounted-device. windows-system: usb-setupapi-device(이 로그는 현지 시각) | 맞음 |
| 23 | 이름 바꾸기: 저널 기록 48개(`RENAMES`) | windows-filesystem: usn-record | 맞음, 48/48 |
| 24 | 네트워크 드라이브: `\\10.11.11.128\secured_drive` | windows-registry: registry-user-activity | 맞음 |
| 25 | RM#2에서 연 폴더: `E:\Secret Project Data`와 하위 5개 | windows-shellbags: shellbag-entry | 맞음. PDF의 시각 일부는 상위 폴더 행의 시각과 최근 순서를 함께 봐야 나옴 |
| 26 | RM#2에서 연 파일: `winter_whether_advisory.zip`, 03-24 14:01:23. 그 안의 `ppt` 14:01:29 | recent-files: jumplist-entry | 맞음 |
| 27 | 네트워크 드라이브에서 연 폴더: `Common Data`, `Past Projects`, `Secret Project Data`와 하위, `V:\…\final` | shellbag-entry, jumplist-entry | 맞음. 시각은 25번과 같은 주의 |
| 28 | 네트워크 드라이브에서 연 파일: `(secret_project)_pricing_decision.xlsx` 03-23 20:26:53, `[secret_project]_final_meeting.pptx` 20:27:33 | jumplist-entry, recent-shortcut, windows-registry: registry-office-mru | 맞음 |
| 29 | 클라우드 흔적: Google Drive, iCloud 설치 | cloud-sync, windows-installed-program, userassist-schema-entry | 맞음 |
| 30 | 드라이브에서 지운 파일 2개, 03-23 20:42:17. 수정 시각은 `happy_holiday.jpg` 01-29 20:35:14, `do_u_wanna_build_a_snow_man.mp3` 01-30 16:49:20. PDF는 두 수정 시각을 바꿔 적음 | cloud-sync: cloud-sync-event (`delete`) | 맞음 |
| 31 | 드라이브 계정: iaman.informant.personal@gmail.com, 03-23 20:05:32 | cloud-sync-event (`sign-in`) | 맞음 |
| 32 | CD 굽기 방법: 두 유형 모두, 이벤트 4건. PDF의 이벤트 번호 113은 원자료에서 133 | eventlog-event (`System.evtx`) | 맞음 |
| 33 | 굽기 시각: 03-24 19:47:47, 19:56:11, 20:24:46, 20:41:21 | 32번, registry-key-tree-node `…\CD Burning` | 맞음 |
| 34 | CD에 구운 파일 20개(`BURNED`) | usn-record의 `file_path`, `…\Burn\Burn\…` | 맞음, 20/20 |
| 35 | CD에서 연 파일: `D:\de\winter_whether_advisory.zip`, Penguins, Koala, Tulips | recent-shortcut, jumplist-entry | 맞음 |
| 36 | 사직서 DOCX의 시각: 만듦 03-24 18:48:40, 수정·접근·기록 변경 18:59:30(`$STANDARD_INFORMATION`과 `$FILE_NAME` 모두), 문서 안 18:32와 18:59 | `rapidtriage-files.json`의 `fs_*_at`, `fn_*_at`, generic-documents | 맞음 |
| 37 | 사직서 인쇄: XPS로, 03-25 15:28:34 | registry-user-activity, 파일 목록 | 맞음. 레지스트리 시각은 1초 이른 15:28:33 |
| 38 | Thumbcache 위치: 32, 256, idx. PDF의 `thumbcache_64.db`는 디스크에서 `thumbcache_96.db` | windows-system: thumbnail-cache-file | 맞음 |
| 39 | Thumbcache 속 기밀 문서 그림 | windows-system: thumbcache-entry | 맞음(사람). informant의 그림 든 항목 380개로 셈. **그림의 내용이 PDF와 같은지는 보지 않음** |
| 40 | 스티키노트 파일: `StickyNotes.snt` | generic-documents: sticky-note | 맞음 |
| 41 | 스티키노트 내용: "Tomorrow… Everything will be OK…" | 40번과 같음 | 맞음 |
| 42 | 윈도우 검색: 켜져 있음, `Windows.edb` | windows-registry: windows-service-config (`WSearch`), windows-search-index: windows-search-edb-file | 맞음 |
| 43 | 색인된 자료: IE 기록, Outlook, 사용자 파일, 시작 메뉴, 스티키노트 | windows-search-index 유형별 개수: 파일 364, 페이지 46, 메모 1, 메일 17 | 맞음 |
| 44 | 색인 속 IE 기록: PDF의 시각 46개 | windows-search-indexed-page | 맞음, 46/46 |
| 45 | 색인 속 메일: PDF의 시각 16개 | windows-search-index: email-message | 맞음, 16/16 |
| 46 | 색인 속 바탕화면 파일: PDF의 시각 23개 | windows-search-indexed-file | 맞음, 23/23 |
| 47 | 쉐도 복사본: `{9b365826-…}`, 03-25 14:57:27 | windows-filesystem: vss-shadow-copy | 맞음 |
| 48 | 복사본 속 드라이브 파일: `snapshot.db` 20,480바이트와 `sync_config.db` 11,264바이트는 복사본에만 있음. `sync_log.log`는 다름. 만듦 03-23 20:02:51, 수정 20:47:55와 20:47:56 | windows-filesystem: vss-file | 맞음 |
| **49** | 옛 `snapshot.db`의 지워진 `cloud_entry` 행 2개 (아래 참고) | vss-file의 `extracted_path`, 보고서 | **말없이 빠짐**(사람) |
| 50 | 복사본에 OST가 없는 이유: `FilesNotToSnapshot`의 `OutlookOST` | windows-registry: windows-backup-exclusion | 맞음 |
| 51 | 휴지통 14개: 4개는 03-24 19:51:47, 10개는 20:11:42 | windows-filesystem: recycle-bin-entry | 맞음(사람). `--save-space`면 13개만 나옴 (아래 참고) |
| 52 | 03-25의 안티포렌식 (아래 참고) | usn-record, browser, windows-prefetch, cloud-sync | 맞음 |
| 53 | RM#2에서 지운 파일 17개 | `run-rm2/_e01/fs/_deleted_mft` | 맞음, 17/17 |
| 54 | RM#2의 안티포렌식: 빠른 포맷 | RM#2 보고서 2절의 "빠른 포맷" | 맞음(사람). 문구는 "빠른 포맷을 했거나 …때 남습니다"로 단정하지 않음 |
| 55 | RM#2로 옮긴 파일 17개 | 53번, file-signature-mismatch 15행 | 맞음 |
| 56 | CD에서 숨긴 파일 17개 | `run-rm3/_e01/fs/_deleted_mft` | 맞음. RM#2의 같은 파일과 SHA-1이 17/17 같음 |
| 57 | CD의 안티포렌식: 포맷, 복사, 삭제 | RM#3 보고서 2절의 "파일 17개를 복구" | 맞음(사람) |

### 49번

- **정답:** `do_u_wanna_build_a_snow_man.mp3`와 `happy_holiday.jpg`의 지워진 행입니다. 꺼낸 파일의 0x702와 0x77A 근처에 남아 있고, 파일 이름은 오프셋 1836과 1956에 있습니다.
- **맞음:** 지워진 두 행의 파일 이름이 결과 행으로 나옵니다. 30번의 로그 행은 답으로 치지 않습니다. 문항이 로그는 지워졌다고 가정합니다.
- **알리고 못 함:** 꺼낸 옛 파일의 내용이나 DB의 지워진 행을 읽지 않았다고 보고서나 `vss-file` 행이 알립니다.
- **말없이 빠짐:** 둘 다 아닙니다. `ad3aad57f`는 옛 DB를 꺼내지만 이 안내가 없습니다. 이후 판에서 안내나 행이 생기면 판정이 바뀝니다.

### 51번

`--save-space`로 돌렸으면 `$IJEMT64.exe` 하나만 빠져야 합니다. 아래로 빠진 두 파일을 `icat`으로 채워 수집기만 다시 돌립니다. 14개가 나오면 맞음입니다.

```
python check_recycle_bin.py --rapid CHECKOUT --pc OUT/run-pc --image IMAGES/dlc/cfreds_2015_data_leakage_pc.E01 --work 빈폴더
```

### 52번

모두 나와야 맞음입니다.
- 검색어 `anti-forensic tools`, `eraser`, `ccleaner`와 두 프로그램의 내려받기 주소
- 설치와 실행: 14:50:14, 14:57:56, 15:13:30, 15:15:50, 15:18:29
- Eraser로 지운 파일 9개의 이름 바꾸기 기록: 15:13:39~15:13:49 (그림 8개와 IE 설치 파일)
- 설치 파일 2개(`ccsetup504.exe`, `Eraser 6.2.0.2962.exe`)의 삭제: 15:15:45
- 구글 드라이브 로그아웃: 15:22:47

지운 메일은 정답지가 21번과 45번을 보라고 하므로 거기서 셉니다.

## 6. Hacking Case, 문항별

시각은 UTC입니다. 정답지는 현지 시각(UTC-5)이므로 5시간을 더합니다. '검색'은 정리된 행이 아니라 통합 검색으로 본문에서 찾는 문항입니다.

| 번호 | 문항과 정답 | 볼 곳 | 우리 판정 |
|---:|---|---|---|
| 1 | 이미지 해시: MD5 `aee4fcd9…959a`, 같음 | 보고서 1절 `해시 확인` | 맞음(사람). 해시 확인을 끄면 알리고 못 함 |
| 2 | 운영체제: Windows XP | windows-registry: windows-os-version | 맞음 |
| 3 | 설치: 2004-08-19 22:48:27 | 2번과 같음 | 맞음 |
| 4 | 시간대: Central, UTC-5 | windows-timezone | 맞음 |
| 5 | 등록된 소유자: Greg Schardt | windows-os-version | 맞음 |
| 6 | 컴퓨터 이름: N-1A9ODN6ZXK4LQ | windows-computer-name | 맞음 |
| 7 | 도메인: EVIL | eventlog: eventlog-event, 번호 3260 | 맞음 |
| 8 | 마지막 종료: 2004-08-27 15:46:33 | windows-control-set | 맞음 |
| 9 | 계정 수: 5 (`repair\sam` 제외) | windows-os-account: windows-sam-account | 맞음 |
| 10 | 주 사용자: Mr. Evil | 9번과 같음, 로그온 15회 | 맞음 |
| 11 | 마지막 로그온: Mr. Evil | 9번과 같음, 08-27 15:08:23 | 맞음 |
| 12 | 소유자와 Mr. Evil을 잇는 파일: `Look@LAN\irunin.ini` | 검색 `Schardt` | 맞음 |
| 13 | 네트워크 카드: Xircom CardBus Ethernet 100 + Modem 56, Compaq WL110 | registry-network-card | 맞음 |
| 14 | IP와 MAC: 192.168.1.111, 0010a4933e09 | 검색, `irunin.ini` 본문 | 맞음 |
| 15 | Look@LAN 설치 때 쓴 카드: Xircom | registry-network-card, windows-installed-program | 맞음(사람). 아래 참고 |
| 16 | 해킹 프로그램 6개 이상: Cain & Abel, Ethereal, 123 Write All Stored Passwords, Anonymizer, CuteFTP, Look@LAN, NetStumbler | windows-installed-program | 맞음, 7개 모두 |
| 17 | SMTP 주소: whoknowsme@sbcglobal.net | 검색, `AGENT.INI`. email-client-account에도 나옴 | 맞음 |
| 18 | 뉴스 서버: news.dallas.sbcglobal.net | 17번과 같음 | 맞음 |
| 19 | 이 설정이 있는 프로그램: Outlook Express, Forte Agent | email-client-account, windows-installed-program | 맞음 |
| 20 | 뉴스그룹 5개 이상 | 파일 목록의 `.dbx` 이름, email-clients | 맞음 |
| 21 | mIRC 설정: user=Mini Me, email=none@of.ya, nick=Mr, anick=mrevilrulez | 검색, `mirc.ini` | 맞음 |
| 22 | IRC 채널 3개 이상 | 파일 목록 `mIRC/logs/`, 12개 | 맞음 |
| 23 | 가로챈 자료 파일: `interception` | network-capture: network-capture-file, 패킷 459개 | 맞음 |
| 24 | 피해자 기기: Windows CE (Pocket PC) | network-capture HTTP 요청의 `user_agent` | 맞음 |
| 25 | 피해자가 본 사이트: mobile.msn.com, Hotmail | HTTP 요청의 `host`와 주소 | 맞음 |
| 26 | 웹메일 주소: mrevilrulez@yahoo.com | 검색, `ShowLetter[1].htm` | 맞음 |
| 27 | 야후 메일 사본 이름: ShowLetter[1].htm | 파일 목록 | 맞음 |
| 28 | 휴지통 실행 파일 수: 4 | 파일 목록 `RECYCLER/…/Dc1.exe`~`Dc4.exe` | 맞음 |
| 29 | 정말 지워졌나: 아니요 | recycle-bin-entry 4행, 본문 상태 `present` | 맞음 |
| 30 | 파일시스템이 삭제로 보고한 수: 3 | 파일 목록 `_deleted_mft/`, 보고서 | 맞음 |
| 31 | 바이러스가 있나: 있음 | 보고서의 "악성코드를 검사하지 않았습니다" | 알리고 못 함(사람). 정답지는 어떤 파일인지 적지 않음 |

**15번:** 정답지는 MAC 앞자리로 제조사를 찾습니다. 래피드에는 MAC과 카드 이름을 바로 잇는 값이 없습니다. Look@LAN 설치(08-25 15:56) 전에 기록된 카드가 Xircom(08-19)뿐이고 Compaq은 08-27에 기록됐으므로 맞음으로 셌습니다. 더 엄하게 보면 '말없이 빠짐'이라고 할 수도 있습니다.

## 7. NTFS 압축 파일 2,203개 대조

예전 판은 Hacking Case의 압축 파일 2,203개 중 212개의 끝부분을 틀리게 꺼냈습니다. 크기는 같아서 해시로만 드러납니다.

```
python compare_compressed.py --rapid CHECKOUT "IMAGES/hc/4Dell Latitude CPi.E01" 63 --fs OUT/run-hc/_e01/fs
python compare_compressed.py --rapid CHECKOUT IMAGES/dlc/cfreds_2015_data_leakage_pc.E01 206848
```

- 이름 없는 `$DATA`에 압축 표시가 있는 파일을 `$MFT`에서 모두 찾습니다. 각각을 `icat -o <섹터> <이미지> <MFT 번호>`의 SHA-256과 비교합니다.
- `python`과 `rust`는 두 추출 엔진으로 읽은 값, `extracted`는 실제로 꺼낸 파일입니다.
- **기대값:** Hacking Case는 `compressed` 2,203이고 세 항목 모두 2,203입니다. PC 이미지는 11, 11, 11입니다.
- 다른 파일이 있으면 이름을 적고 종료 코드 1로 끝납니다.

압축되지 않은 파일까지 보려면 `tsk_recover -a -o 63 <이미지> <폴더>`로 꺼낸 11,305개를 `run-hc/_e01/fs`와 경로별로 비교합니다. 경로는 대소문자를 무시하고 맞춥니다. 우리 결과는 빠진 파일 0, 다른 파일 0이었습니다. 이 비교는 스크립트에 넣지 않았습니다.

## 8. 다시 잴 때 주의

- 나빠진 문항부터 보십시오. 새 기능이 생기면서 예전의 "못 읽었습니다" 안내가 사라지면 '알리고 못 함'이 '말없이 빠짐'으로 바뀔 수 있습니다. 49번이 그 경우입니다.
- 래피드의 `scripts/public-nist-leakage-answers.py`는 274항목을 따로 셉니다. `ad3aad57f`에서 271개를 찾았고 틀림은 0입니다. 이 값은 다음 두 가지를 감안한 것입니다.
  - 맥과 리눅스에서는 UserAssist 13개를 모두 '없음'으로 셉니다. 경로를 `\informant\`로만 찾기 때문이라, 그 줄을 `/`도 받게 고친 사본으로 쟀습니다.
  - 나머지 3개는 `--docs-index`로 만든 파일이 있어야 합니다. 우리는 켜지 않았습니다. 그 파일이 없으면 스크립트가 멈추므로 빈 파일(`{}`)을 두고 돌렸습니다.
