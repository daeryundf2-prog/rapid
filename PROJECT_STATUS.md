# Rapid 프로젝트 상태

기준: 2026-12-07, main `34f7ebe0` (#211 케이스 메모 merge 시점)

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

- CI(`.github/workflows/rapidtriage-ci.yml`): 우분투·윈도우 × Python 3.11·3.12 테스트, Rust 엔진별 Python 대비 차이 검사, 프론트 검사, 릴리스 패키지 검사. PR에서는 우분투 Python 3.12, 프론트, 계약 검사를 돌리고(Rust 엔진은 `engines/`가 바뀌었을 때), 합치기 전에 `windows-check` 라벨로 윈도우 Python 3.12를, 릴리스 전에 손으로 23개를 모두 돌립니다. 단계는 `docs/rapidtriage-quality-checks.md`의 "CI stages"에 있습니다.
- 로컬 전체 실행: `python -m unittest discover -s tests` (약 4,500개). 그다음 `ruff check rapidtriage tests scripts`와 `vulture rapidtriage tests scripts --min-confidence 80`도 실행합니다.

## 실사용 테스트 준비

1. `pip install -e ".[full,test]"` — E01 직접 읽기(`native-e01`), 썸네일(`web`) 포함.
2. `python scripts/build-native-accel.py` — Rust 엔진 빌드. 저장소는 ASCII 경로에 두십시오(한글 경로에서는 링커가 실패).
3. `rapidtriage doctor` — 엔진 7/7, E01 도구가 OK인지 확인.
4. 다른 PC에서 콘솔을 열 때는 `RAPIDTRIAGE_ALLOWED_HOSTS=<서버 IP>`를 함께 지정합니다.

## 남은 일

- 대형 모듈 분할: 카카오톡 모듈(`rapidtriage/core/kakaotalk.py`, 약 6,800줄 등)만 남았습니다. 나머지는 주제별 패키지로 나눴습니다.
- 상용 주장 차단 유지: `commercial_claim_allowed=false`. 외부 기준 도구 대비 차이 검증(trusted diff)과 서명은 아직 없습니다.
