# Rapid 전체 Moonshot — 기준선 조사 (미완료)

대상: `daeryundf2-prog/rapid`의 `origin/main` `32dbd1cb218e1f6f86c57ebb1bbdbae66e6eeb8a`. macOS arm64, Python 3.12, 합성 입력만 사용. 아래는 개선 후 수치가 아니라 초기 관측이다. 비교할 수 없는 지표는 0으로 치환하지 않았다.

| 목표 | 초기 관측 | 개선 후 | 완료 기준 및 남은 검증 |
|---|---|---|---|
| 증거 정확성 | 등록 수집기 키 44개 중 스냅샷 교체 픽스처 **31/44 (70.5%)**. 10개는 전체 파일 해시를 싣지 않는 유형으로 분류만 되고 3개는 이 행렬 밖. `tests/invariants` **124개 실행: 91개 통과, 33개 예상 실패, 예기치 않은 실패·오류 0**. | 미착수 | 31/44는 세 불변식 전부의 완전한 가족 커버리지 수치가 아니다. 실제 가족·등록 키를 매핑하고 행→출처·provenance·스냅샷 관측을 각각 채운다. 실패 0 및 모든 예상 실패 수정 또는 연결된 결함으로 정당화. |
| 검토 상태 무결성 | 기존 검토 편집 속성 검사 **4/4**, 재수입 소유·런 ID와 버전 체인의 속성 검사 **2/2**, 재생 이관 검사 **2/2** 통과. 합성 런에서 입력 동일·변경 후 재개와 요약 바이트 동일·변경 후 재수입을 직접 확인: 각 전이 **판정 10/10, 메모 10/10, 북마크 1/1, 보고 표시 10/10**, 손실 0. 기존 재생 이관은 검토 표시 **10/10**, 북마크 **1/1**; 엔진 요청을 바꾼 재생은 엔진 정보가 다른 검토 표시 **2/2** 이관. | 미착수 | 재수입 변경 사례는 같은 의미의 요약을 다른 바이트로 직렬화한 경우다. 실제 수집 결과가 바뀐 재수입, 서로 다른 케이스 병합, 폴백의 네 검토 필드 전수 및 경로별 상태 머신은 아직 미검증. |
| 수집 속도 | 최신 `main` 실측 1회 **385.15초**, 100,023개 합성 파일 / 645,893,272 논리 바이트. 완료 51단계, 설정상 건너뜀 3단계, 경고 단계 1개(요약 경고 2건·파서 오류 0건). 산출물 64개, 아티팩트 81,997행, 타임라인 83,776행. 이전 브랜치의 510초·280.2초 등은 환경/조건이 달라 분리했다. | 미착수 | 현재 측정으로 10배 목표는 **38.52초 이하**(반올림; 비교는 38.515초). 동일 경계 반복·비교 후보·시간 필드 외 바이트 동일성과 읽기 바이트·파일 open·디렉터리 walk는 미확인. 이전 기본 동시성 36파일 비교의 129개 중 3개 비동일은 통과 증거가 아니다. |
| 콘솔 | 정적 기능맵 **1,043개 항목 = 조작 685, 패널 312, 다이얼로그 30, 화면 16**. 프로젝트 색상 토큰 검사 **7개 모드, 실패 0, 누락 0**. | 미착수 | 정적 맵과 토큰 검사는 실제 브라우저 조작이나 렌더링을 증명하지 않는다. 이 세션의 native Eval에 browser 프리루드가 없어서 실제 조작 수/콘솔 오류, 키보드, 320·390·768px, 렌더링 대비와 독립 시각 검토 미검증. |
| Windows 경로 | 기존 좁은 Python 테스트 **3/3 통과**(드라이브 루트, 대소문자 구분 디렉터리, DOS 8.3 별칭). Windows `ntpath`를 주입한 확장 경로 변환 **3/3 통과**(드라이브, UNC, 이미 접두사 있음). | 미착수 | 4개 경로 범주에서 좁은 시뮬레이션 증거만 있다. 전체 Python 스위트와 실제 Windows I/O·볼륨 동작은 돌리지 않았다. macOS 통과를 Windows 통과로 세지 않는다. |

## 재현 범위

- 정확성: `flock /tmp/saessak-rapid-suite.lock env RAPIDTRIAGE_NO_BROWSER=1 PYTHONDONTWRITEBYTECODE=1 uv run --no-project --python 3.12 --with pyyaml --with fastapi --with httpx --with hypothesis python -m unittest discover -s tests/invariants` (테스트 시간 3.954초). 픽스처와 등록·분류 숫자는 `tests/invariants/test_collector_snapshots.py`의 `CASES`, `_builtin_providers()`, `NO_FILE_DIGEST`에서 집계. `unittest expectedFailure` 33개는 실제 실패가 없다는 뜻이 아니다.
- 상태/Windows: 같은 Python 환경에서 `tests.test_property_review_versions`, `tests.test_property_import_revisions`, `ReplayHandOffTests.test_replay_carries_review_decisions_and_verifies_source_image`, `ReplayHandOffTests.test_replay_on_another_native_engine_carries_review_decisions`, `CollectPathTests.test_case_distinct_physical_entries_and_legacy_windows_glob`, `RapidTriageE01Tests.test_native_walk_dedupes_dos_aliases_and_keeps_dos_only_names`, `WindowsRootRulesTests.test_drive_root_overlaps_every_folder_on_its_drive`. 별도 관측은 `tests.test_d26_submission`의 합성 선택을 `run`/`run --resume`과 `/api/runs/import`로 실행하고 `review_mark`·`rapidtriage-case.json`의 실제 값을 비교했다. 변경 입력 재개는 기존 증거를 손대지 않고 별도 텍스트 하나를 추가했다. 확장 경로는 `rapidtriage.core.extraction_failures.extended_length_path`를 `os.name='nt'`, `os.path=ntpath` 조건에서 합성 입력 3개로 실행.
- 콘솔: `jq`로 `frontend/feature-map.json`의 `features`를 집계하고 `npm run check:contrast`로 CSS 토큰을 검사했다. Native Eval 브라우저는 미제공. 설치된 Chrome을 기존 Playwright로 헤드리스 실행하도록 구성했으나 초기 서버 시도는 테스트 실행 전에 실패했다. 작업 디렉터리와 누락된 `uvicorn`을 확인한 뒤 실제 서버 실행기에서 `spawn … ENOENT`를 재현했다. `uv run` 종료와 함께 사라지는 임시 Python 경로를 하위 프로세스에 넘긴 것이 원인이다. 실제 브라우저 검사는 아직 0건 실행(합격 0건이라는 뜻이 아님).
- 속도: `moonshot/ds-collect` `7bf85bfb:MOONSHOT-REPORT.md` §§1, 3, 5, 8 및 `shared/moonshot-codex1-report.md`의 과거 값과 구분한다. 지시서의 생성기로 공용 경로에 합성 트리를 한 번 만들었다(EVTX 65,536레코드와 슬랙 41개, 페이지파일 256 MiB). 디스크 확인 후 공유 잠금 아래 `/usr/bin/time -p`로 Python 3.12 `python -m rapidtriage run … --mode fraud --read-only`의 0 종료까지 측정. 새 출력 폴더, 코드 기본 경로, 별도 파일시스템 캐시 초기화 없음, Rust 모듈은 설치되어 있지 않아 Python 폴백. 로그/결과는 `.git/moonshot-baseline/{corpus.json,default.stderr,output/rapidtriage-run-summary.json}`.

## 다음 단계와 제한

- 디스크 확인 당시 약 140GB 가용. `gh pr list`는 CLI 인증이 없어 실행 결과를 얻지 못했다. 지시서의 #215, #249, #250과 겹치는 변경은 피한다.
- 로컬 Astra 작업 세션은 도구 입력 오류로 시작되지 않아 HEAD에서 조사만 진행했다.
- `subtract-before-you-add`: 브라우저 확인에는 새 브라우저나 제품 테스트를 추가하지 않고, 기존 Playwright 시나리오와 설치된 Chrome을 재사용했다. `attack-the-premise`: 서버가 Python까지 도달한다는 가정을 점검해 작업 폴더에서 실행기가 해석되지 않는 경우를 먼저 분리했다. 실행기를 올바른 폴더에서 직접 돌린 뒤 사라진 Python 경로까지 확인했다.
- 실제 콘솔 측정과 I/O 계측을 마치기 전에는 개선 순위를 확정하지 않았다. 제품 코드 변경·푸시 없음.
