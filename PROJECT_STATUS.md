# Rapid 프로젝트 상태

기준: 2026-12-20, 로컬 브랜치 `saessak/rapid-9b-r14`(main `34f7ebe0` 이후 9점 개선 라운드 1–14 반영, 푸시하지 않음). 아래 "최근 반영" 목록은 2026-12-07 main 기준입니다.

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
- 로컬 전체 실행(2026-12-20, macOS arm64, Rust 확장 미빌드): `python -m unittest discover -s tests` 4,967개 실행·OK(건너뜀 191, 예상 실패 5). 콘솔 Vitest 242개 파일 2,348개 통과, `npm run lint`·`tsc --noEmit`·`scripts/check_comments.py`·`ruff check rapidtriage tests scripts` 통과, headless Chromium 보고 흐름 3경로 통과. vulture는 이번에 실행하지 않았습니다.
- 합성 검토 표시 50,000건(`frontend/e2e/report-scale.spec.ts`, headless Chromium, 3회 중앙값, 공유 기기): 검토 보드 열기 약 8–13초, '관련 있음 40,000건 보고서에 포함' 약 8.4초, 새로 고친 뒤 서버가 알려 준 되돌리기 약 7.2초(2026-12-20 r14, 기기 부하로 편차 큼). 실제 사건 규모와 Windows에서는 재지 않았습니다.
- case.json·보고서 내보내기·감사 영수증은 같은 폴더 임시 파일 + fsync + `os.replace`로 바꿔 씁니다. case.json 쓰기는 CLI와 서버가 같은 프로세스 간 잠금(`flock`/`msvcrt`)을 잡고, case.json + 판정 DB 두 단계 저장은 대기 기록으로 중단 뒤 다음 접근 때 맞춥니다(합성 충돌 시험 2건). Windows에서는 실행하지 않았습니다.

## 실사용 테스트 준비

1. `pip install -e ".[full,test]"` — E01 직접 읽기(`native-e01`), 썸네일(`web`) 포함.
2. `python scripts/build-native-accel.py` — Rust 엔진 빌드. 저장소는 ASCII 경로에 두십시오(한글 경로에서는 링커가 실패).
3. `rapidtriage doctor` — 엔진 7/7, E01 도구가 OK인지 확인.
4. 다른 PC에서 콘솔을 열 때는 `RAPIDTRIAGE_ALLOWED_HOSTS=<서버 IP>`를 함께 지정합니다.

## 남은 일

- 대형 모듈 분할: `rapidtriage/artifacts/windows/eventlog.py`(약 1.07만 줄) 등. 열린 PR이 정리된 뒤 진행합니다.
- 상용 주장 차단 유지: `commercial_claim_allowed=false`. 외부 기준 도구 대비 차이 검증(trusted diff)과 서명은 아직 없습니다.
