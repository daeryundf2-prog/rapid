# Rapid 프로젝트 상태

기준: 2026-12-22, 로컬 브랜치 `saessak/rapid-9b-r16`(main `34f7ebe0` 이후 9점 개선 라운드 1–16 반영, 푸시하지 않음). 아래 "최근 반영" 목록은 2026-12-07 main 기준입니다.

이 문서는 현재 상태만 적습니다. 지난 기록은 `CHANGELOG.md`와 git 이력을 보십시오.

## 구성

- `rapidtriage/` — Python 본체. 수집기(collectors), 아티팩트 파서, 케이스 DB, FastAPI 서버(`rapidtriage/api/app/`), CLI.
- `engines/rust/` — Rust 가속 엔진. EVTX, 레지스트리, NTFS, E01 추출, 메모리 잔재 스캔, 근사 중복 텍스트, 지표 매칭, 파일 수집. 빠지면 같은 결과를 Python 엔진이 냅니다.
- `frontend/` — React 19 콘솔(v2). 빌드 결과는 `rapidtriage/web/static/v2/`에 커밋합니다.
- `dashcam_tools/` — 블랙박스 영상 이름 바꾸기·STT 도구(`dashcam-*` 명령).

## 최근 반영 (2026-11-27 이후 merge된 PR 77개)

- 통합: #203, #209, #215
- 콘솔 디자인·접근성: #98~#109, #121, #224, #236, #245
- 원격(LAN) 사용: 경로 제한, 작업자 기록, 대기 제한(#89~#105)
- Rust 엔진 확대: 메모리 잔재 스캔(#120), 근사 중복 텍스트(#213), 정렬 인덱스(#230)
- 수집 속도: #256, #257
- 증거 무결성: 케이스 무결성(#248), 재처리 북마크 이월(#221), E01 원본 NTFS 시각 복원
- 케이스 메모: 추가만 가능한 노트·결정·남은 일, 인용 행 검증(#211)

## 검증

- CI(`.github/workflows/rapidtriage-ci.yml`): 우분투·윈도우 × Python 3.11·3.12 테스트, Rust 엔진별 Python 대비 차이 검사, 프론트 검사, 릴리스 패키지 검사. 2026-12-07 main 최신 커밋 기준 23개 검사 통과. 이 로컬 브랜치는 CI를 거치지 않았습니다.
- 로컬 전체 실행(2026-12-22, macOS arm64, Rust 확장 미빌드): `python -m unittest discover -s tests` 5,004개 실행·OK(건너뜀 191, 예상 실패 5). 콘솔 Vitest 242개 파일 2,350개 통과, `npm run lint`·`tsc --noEmit`·`scripts/check_comments.py`·`ruff check rapidtriage tests scripts` 통과, headless Chromium 보고 흐름 4경로 통과(일괄 포함 500 `bulk-write-committed` 복구 포함). vulture는 이번에 실행하지 않았습니다.
- 합성 검토 표시 50,000건(`frontend/e2e/report-scale.spec.ts`, headless Chromium, 3회 중앙값, 공유 기기): 검토 보드 열기 약 4.1초, '관련 있음 40,000건 보고서에 포함' 약 2.5초, 새로 고친 뒤 서버가 알려 준 되돌리기 약 2.8초(2026-12-22 r16, 기기 부하 평균 4–8에서 r15 빌드와 번갈아 잼; 같은 때 r15 빌드는 3.6·3.0·2.5초로 차이는 잡음 범위). 보드를 열 때 review-map 요청 10개로 약 50 MB를 받습니다. 실제 사건 규모와 Windows에서는 재지 않았습니다.
- 증거 기록(case.json, 보고서 내보내기와 manifest, 감사 영수증, 추출·내보내기·아티팩트 manifest, 진행·제어 파일, 분류 결과, 해시 세트, 카빙 기록, 검색 색인)은 `rapidtriage/core/atomic_files.py`로 같은 폴더 임시 파일 + fsync + `os.replace` + 폴더 fsync로 바꿔 씁니다(macOS의 `os.fsync`는 디스크 캐시까지 비우지 않습니다). case.json 쓰기와 그 감사 영수증은 CLI와 서버가 같은 프로세스 간 잠금(`flock`/`msvcrt`) 안에서 씁니다. case.json + 판정 DB 두 단계 저장의 대기 기록(v2)은 경로를 담지 않고 case.json 자기 위치에서 파생하며, 다이제스트와 SHA-256으로 이 case.json에 묶여 있지 않거나 심볼릭 링크면 읽지 않고 옆에 따로 둡니다. 읽기는 잠금을 기다리지 않고 판정 DB가 커밋한 상태를 답합니다. Windows에서는 실행하지 않았습니다.
- 16라운드: 아티팩트 records JSONL, 백업·columnar·NTFS manifest, 사례 목록(case catalog), 작업 상태(jobs), E01/raw 단계 체크포인트, 교차 도구 템플릿, 제출 묶음·사례·오류 기록 zip, 아티팩트 내보내기 xlsx, 카빙 추출 파일도 `atomic_files`로 옮겼습니다. `tests/test_atomic_evidence_writes.py`가 `rapidtriage/` 모든 모듈에서 `write_text`/`write_bytes`/쓰기 모드 `open`·`fdopen`·`ZipFile`/`os.replace`·`os.rename`/`Path.replace`·`rename`을 찾고, 이유를 적은 예외 34곳(덧붙이기 전용 기록, 지우는 임시 작업 파일, 배타 생성, 옆으로 옮기기, 이름이 나중에 정해지는 zip, E01 대량 추출) 밖의 것은 실패시킵니다. 이 검사가 보지 못하는 것: `shutil` 복사, 이름으로 여는 SQLite DB, 외부 라이브러리가 이름으로 쓰는 파일(columnar 벤치마크의 pyarrow Parquet). 텍스트는 모든 플랫폼에서 UTF-8·`\n`으로 쓰고, case.json은 바이트로 써서 쓴 바이트와 해시가 Windows에서도 같습니다(Windows 줄바꿈 변환은 시험에서 흉내 냈고 Windows에서 실행하지는 않았습니다). case.json·대기 기록이 심볼릭 링크(Windows는 재분석 지점)면 기다리지 않고 바로 거절하고 화면은 409로 이유를 보입니다. 사례 목록은 프로세스 간 잠금 안에서 읽고-바꾸고-저장합니다.

## 실사용 테스트 준비

1. `pip install -e ".[full,test]"` — E01 직접 읽기(`native-e01`), 썸네일(`web`) 포함.
2. `python scripts/build-native-accel.py` — Rust 엔진 빌드. 저장소는 ASCII 경로에 두십시오(한글 경로에서는 링커가 실패).
3. `rapidtriage doctor` — `native-engines`에 "Python으로 처리" 항목이 없고 E01 도구가 OK인지 확인.
4. 다른 PC에서 콘솔을 열 때는 `RAPIDTRIAGE_ALLOWED_HOSTS=<서버 IP>`를 함께 지정합니다.

## 남은 일

- 대형 모듈 분할: `rapidtriage/artifacts/windows/eventlog.py`(약 1.07만 줄) 등. 열린 PR이 정리된 뒤 진행합니다.
- 상용 주장 차단 유지: `commercial_claim_allowed=false`. 외부 기준 도구 대비 차이 검증(trusted diff)과 서명은 아직 없습니다.
