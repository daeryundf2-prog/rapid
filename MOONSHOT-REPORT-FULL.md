# Rapid 전체 Moonshot — 기준선과 개선 기록

대상: `daeryundf2-prog/rapid`의 `origin/main` `32dbd1cb218e1f6f86c57ebb1bbdbae66e6eeb8a`. macOS arm64, Python 3.12, 합성 입력만 사용. 비교할 수 없는 지표는 0으로 치환하지 않았다.

| 목표 | 초기 관측 | 개선 후 | 완료 기준 및 남은 검증 |
|---|---|---|---|
| 증거 정확성 | 등록 수집기 키 44개 중 스냅샷 교체 픽스처 **31/44 (70.5%)**. 10개는 전체 파일 해시를 싣지 않는 유형으로 분류만 되고 3개는 이 행렬 밖. `tests/invariants` **124개 실행: 91개 통과, 33개 예상 실패, 예기치 않은 실패·오류 0**. | 미착수 | 31/44는 세 불변식 전부의 완전한 가족 커버리지 수치가 아니다. 실제 가족·등록 키를 매핑하고 행→출처·provenance·스냅샷 관측을 각각 채운다. 실패 0 및 모든 예상 실패 수정 또는 연결된 결함으로 정당화. |
| 검토 상태 무결성 | 기존 검토 편집 속성 검사 **4/4**, 재수입 소유·런 ID와 버전 체인의 속성 검사 **2/2**, 재생 이관 검사 **2/2** 통과. 합성 재개·재수입 표본은 각각 저장된 **판정 10/10, 메모 10/10, 북마크 1/1, 보고 표시 10/10** 보존. Prefetch 증거를 하나 추가한 런도 새 파일 수집을 확인했고, 아티팩트 **38→35**, 타임라인 **18→19**로 바뀐 결과를 재수입한 뒤 검토 값 손실 **0**. 기존 재생 이관 검토 표시 **10/10**, 북마크 **1/1**; 엔진 요청 변경 재생은 검토 표시 **2/2** 이관. | 미착수 | Prefetch 실험은 추가 경로의 수집과 기존 검토 값 보존을 확인한 것이며, 다른 아티팩트 행 수 감소 원인은 조사하지 않았다. 새 결과에서 모든 기존 검토가 올바른 행에 붙는지, 케이스 간 병합, 폴백의 네 필드 전수 및 경로별 상태 머신은 미검증. |
| 수집 속도 | 최신 `main` 실측 1회 **385.15초**, 100,023개 합성 파일 / 645,893,272 논리 바이트. 완료 51단계, 건너뜀 3단계, 파서 오류 0건, 요약 경고 2건. 별도 I/O 관측: 합성 트리 **open 시도 435,363번**, **디렉터리 scandir 10,767번**, 전체 경로에서 Python 읽기 **5,446,092,639 단위**(이진 바이트+텍스트 문자). 두 실행 모두 아티팩트 81,997행, 타임라인 83,776행, 문서 3,000건, 파일 후보 8,011건. | 미착수 | 10배 목표 **38.515초 이하**. 계측 실행은 424.33초로 별도 표시하며 시간 기준에 포함하지 않는다. 읽기 단위는 커널·외장 HDD의 물리 읽기 바이트가 아니다. 비교 후보와 시간 필드 외 바이트 동일성 미검증. |
| 콘솔 | 헤드리스 Chrome에서 기능맵 **5/685개(0.73%)**의 조작 결과를 기록. 320·390·768px 파일/팔레트 **6/6**, 키보드 **2/2**, 390·768px 화면 이탈 검사 **2/2** 통과. 검색 HTTP **404 총 3건**. 320·390px 하단 라벨 겹침. 정적 대비 7개 모드 실패 0·누락 0. | 기능 ID **183/685(26.7%)** 조작 성공. 원래 검색 HTTP 404 **3→0건**, 합성 런 접수의 조기 요청 409 **6→0건**. Playwright 키보드·폭·상태줄 **8/8**, 320/390px 상태줄 겹침 **5→0쌍 / 3→0쌍**, 메뉴 선택 **0/2→2/2**. | **502개 ID**는 성공 근거가 없다. 최소 1개는 항상 비활성이다. 확대 검증의 색인 원본 미리보기 403 **2건**, 전 화면 WCAG 대비 검증이 남아 있다(토큰 7개 모드·렌더 표본 4개 폭 통과). |
| Windows 경로 | 기존 좁은 Python 테스트 **3/3 통과**(드라이브 루트, 대소문자 구분 디렉터리, DOS 8.3 별칭). Windows `ntpath`를 주입한 확장 경로 변환 **3/3 통과**(드라이브, UNC, 이미 접두사 있음). | 미착수 | 4개 경로 범주에서 좁은 시뮬레이션 증거만 있다. 전체 Python 스위트와 실제 Windows I/O·볼륨 동작은 돌리지 않았다. macOS 통과를 Windows 통과로 세지 않는다. |

## 재현 범위

- 정확성: `flock /tmp/saessak-rapid-suite.lock env RAPIDTRIAGE_NO_BROWSER=1 PYTHONDONTWRITEBYTECODE=1 uv run --no-project --python 3.12 --with pyyaml --with fastapi --with httpx --with hypothesis python -m unittest discover -s tests/invariants` (테스트 시간 3.954초). 픽스처와 등록·분류 숫자는 `tests/invariants/test_collector_snapshots.py`의 `CASES`, `_builtin_providers()`, `NO_FILE_DIGEST`에서 집계. `unittest expectedFailure` 33개는 실제 실패가 없다는 뜻이 아니다.
- 상태/Windows: 같은 Python 환경에서 `tests.test_property_review_versions`, `tests.test_property_import_revisions`, `ReplayHandOffTests.test_replay_carries_review_decisions_and_verifies_source_image`, `ReplayHandOffTests.test_replay_on_another_native_engine_carries_review_decisions`, `CollectPathTests.test_case_distinct_physical_entries_and_legacy_windows_glob`, `RapidTriageE01Tests.test_native_walk_dedupes_dos_aliases_and_keeps_dos_only_names`, `WindowsRootRulesTests.test_drive_root_overlaps_every_folder_on_its_drive`. 별도 관측은 `tests.test_d26_submission`의 합성 선택을 `run`/`run --resume`과 `/api/runs/import`로 실행하고 `review_mark`·`rapidtriage-case.json`의 실제 값을 비교했다. 변경 입력 재개는 기존 증거를 손대지 않고 별도 텍스트 하나를 추가했다. 확장 경로는 `rapidtriage.core.extraction_failures.extended_length_path`를 `os.name='nt'`, `os.path=ntpath` 조건에서 합성 입력 3개로 실행.
- 콘솔: 초기 시도는 테스트가 시작되기 전에 서버 실행 오류였다. 폴더와 `uvicorn`을 확인한 뒤, 살아 있는 `uv run` 내부에서 테스트를 실행해 임시 Python 경로 소멸 문제를 해소했다. 기존 Playwright `a11y.spec.ts`·`narrow-widths.spec.ts`와 `files.json`·`palette-search.json` 시나리오를 설치된 Chrome의 깨끗한 헤드리스 컨텍스트에서 구동했다. 증거는 `.git/moonshot-baseline/{console-lived-env.json,console-scenarios.json,chrome-*-files/}`. 정적 대비 체크는 `npm run check:contrast`이며 실제 렌더 대비와는 별개다.
- 속도: `moonshot/ds-collect` `7bf85bfb:MOONSHOT-REPORT.md` §§1, 3, 5, 8 및 `shared/moonshot-codex1-report.md`의 과거 값과 구분한다. 지시서의 생성기로 공용 경로에 합성 트리를 한 번 만들었다(EVTX 65,536레코드와 슬랙 41개, 페이지파일 256 MiB). 디스크 확인 후 공유 잠금 아래 `/usr/bin/time -p`로 Python 3.12 `python -m rapidtriage run … --mode fraud --read-only`의 0 종료까지 측정. 새 출력 폴더, 코드 기본 경로, 별도 파일시스템 캐시 초기화 없음, Rust 모듈은 설치되어 있지 않아 Python 폴백. 로그/결과는 `.git/moonshot-baseline/{corpus.json,default.stderr,output/rapidtriage-run-summary.json}`.
- I/O: 과거 `run_io.py`의 Python open/read 계측만 재사용하고 지문 상한을 바꾸는 진입점은 실행하지 않았다(현재 기본값 5,000 유지). `os.scandir`를 같은 프로세스에서 관찰했다. 합성 루트 경로 아래와 전체를 구분한 `.git/moonshot-baseline/io.json`에 전체 open 시도 436,919회, 전체 scandir 10,854회도 보존했다. Rust/C 내부 I/O, mmap, OS 캐시는 이 수치가 계측하지 않는다. 같은 건수는 바이트 동일성의 대체 증거가 아니다.

## 다음 단계와 제한

- 디스크 확인 당시 약 140GB 가용. `gh pr list`는 CLI 인증이 없어 실행 결과를 얻지 못했다. 지시서의 #215, #249, #250과 겹치는 변경은 피한다.
- 로컬 Astra 작업 세션은 도구 입력 오류로 시작되지 않아 HEAD에서 조사만 진행했다.
- `subtract-before-you-add`: 브라우저 확인에는 새 브라우저나 제품 테스트를 추가하지 않고, 기존 Playwright 시나리오와 설치된 Chrome을 재사용했다. `attack-the-premise`: 서버가 Python까지 도달한다는 가정을 점검해 작업 폴더에서 실행기가 해석되지 않는 경우를 먼저 분리했다. 실행기를 올바른 폴더에서 직접 돌린 뒤 사라진 Python 경로까지 확인했다.
- 개선 순서의 첫 목표는 **콘솔**이다. 이번 기준선에서 ID별로 실행이 확인된 조작 5/685(0.73%)와 오류 3건은 목표에서 큰 확인된 차이다. 속도는 현재 385.15초 대 목표 38.515초, 증거 정확성은 현 스냅샷 픽스처 31/44가 확인됐다. 서로 다른 지표나 미측정을 같은 성공률로 합산하지 않는다. 콘솔이 끝나기 전 다른 목표의 구현에 들어가지 않는다. 제품 코드 변경·푸시 없음.

## 콘솔 우선 조사 — 검색 오류 원인

- 헤드리스 Chrome의 HTTP 응답까지 기록했다. 세 화면 폭 모두 `palette-search`에서만 `POST /api/runs/:id/search/query`가 404를 반환한다. 증거: `.git/moonshot-baseline/console-diagnostics.json`.
- 같은 합성 입력의 API 관측에서 인덱스 상태 조회 200, 인덱스 쿼리 404, 기존 스캔 검색 200이었다. `routes_search_index.py:236–243`은 인덱스가 없으면 404를 반환하고, `frontend/src/features/search/rows.ts:143–161`은 쿼리 문법이 인덱스에 맞으면 실제 인덱스 가용성을 먼저 확인하지 않고 요청한 뒤 404에서 스캔한다. 검색 화면 전환이 성공해도 브라우저 오류가 남는 이유다.
- 수정 전 확인할 계약: 인덱스 없는 런에서 기존 스캔으로 바로 검색하고, 쓸 수 있는 인덱스는 빠른 페이지 경로를 유지하며, 인덱스가 이후 생성·제거되는 경우와 실제 오류의 구분을 보존한다. 404를 로그에서 숨기거나 API 오류를 성공으로 바꾸는 것은 해결로 세지 않는다.
- 320·390px의 하단 상태 표시 겹침은 캡처에서 확인했다. 아직 제품 코드는 바꾸지 않았고 레이아웃 원인과 수정 후 전체 화면 검증은 남았다.

### 콘솔 — 확인된 개선 및 남은 범위

- `attack-the-premise`: 상태 조회를 먼저 기다리면 정상 검색까지 멈췄고, 대기를 빼자 실제 브라우저에서 색인 POST 404가 상세 상태 응답보다 먼저 나왔다. 런 목록의 캐시를 사용한 다음 접근은 표본의 404를 없앴지만, 독립 리뷰에서 조회 사이에 색인이 생기면 캐시가 결과 페이지마다 다른 경로를 고를 수 있음을 확인해 그 구현 전체를 제거했다.
- `subtract-before-you-add`: 색인 파일을 실제로 확인하는 기존 서버 쿼리가, 콘솔이 헤더로 요청한 경우에만 `index-unavailable`을 알려준다. 콘솔은 기존 원본 스캔을 쓰며 상태 조회를 먼저 기다리지 않는다. `blast-radius`: 일반 호출의 404/409, 색인 결과, 검색량 제한과 진짜 오류는 그대로 둔다. 실 API의 양쪽 응답, 이전 서버 번들의 기본 404와 프런트의 기존 404 처리·새 신호 처리, 실제 헤드리스 Chrome을 확인했다.
- 모바일 시간대 메뉴는 statusbar가 위로 열린 메뉴를 자르는 문제가 있었다. 기존 팝오버를 하단 바 자체에 맞추고, 좁은 폭에서만 바가 메뉴를 자르지 않게 했다. 기존 번들에서 메뉴 항목의 viewport ratio는 320/390px 모두 **0**, 새 번들에서는 두 폭 모두 포커스·표시·선택·포커스 복귀를 확인했다. 768px에서는 기존 탐색 힌트가 잘리는 현상이 남았으나 기록 이름과 실제로 겹치지는 않는다.
- 키보드 테스트는 행 번호 대신 `invoice-wire-transfer.txt`라는 실제 판정 가능한 샘플 행에 도달해 `R`을 누른다. 이전 실행은 결과 도착 전에 이동하거나 `pointer: ""`인 `incident-notes.log`를 골라 저장 요청을 기다렸다. 변경 뒤는 결과와 포커스를 확인하고 판정 응답의 성공까지 검증했다.
- 검증: 실제 Vite 번들 빌드, TypeScript, 관련 Vitest 6개 파일 **53/53**, API 유닛/통합 **11/11**, Playwright **8/8**, `check_comments.py`, `git diff --check`, `check:contrast` 통과. 렌더 스냅샷 진단은 파일 화면의 320·390·768·1440px에서 대비 경고 0건, 1440px 텍스트 겹침 후보 1건(다른 열 텍스트를 덮는 실제 픽셀은 확인하지 못함). TypeScript 7 전용 no-excuse 감사는 레포의 5.9 환경에서 실행되지 않았다.
- 세부 증거: `.git/moonshot-baseline/{console-unchanged-control.json,console-base-menu.json,console-opt-in-keyboard.json,console-opt-in.json,console-opt-in-*-files/}`. 기능맵 전수 검증은 페이지를 열거나 메뉴 존재만 확인하는 방식이 아니라, 실동작 뒤의 목적지·테마·패널 변화가 검증된 ID만 누적한다. 클립보드·외부 연동은 공유 호스트 경계가 확인되기 전 실행하지 않는다.
- `a7b0401a`에서 조작 검증을 **44→54/685**로 늘렸다. 추가 검증은 뷰어 팝업 열기·원래 창 복귀(동일 파일과 팝업 종료 확인), 테마 메뉴의 실제 모드 전환, 서로 다른 분석 실행 대화상자 7개를 열고 취소하는 흐름이다. 실제 분석 실행으로 세지 않았다. 근거: `.git/moonshot-baseline/console-opt-in-dialogs.json`. 강화한 키보드·시간대 회귀 검사 **3/3**도 별도로 통과했다(`console-opt-in-precise.json`).
- 추가 **54→56/685**: 팔레트에서 특정 합성 파일의 메모·이력 패널과 태그 관리 대화상자를 각각 열었다. 편집·저장까지는 검증하지 않았다. 근거: `.git/moonshot-baseline/console-opt-in-review.json`.
- 추가 **56→64/685**: 케이스 생성·전환·불러오기·연결·삭제 확인·빠른 런 대화상자 열기와 시작 화면의 생성/취소. 삭제·가져오기·실행은 확정하지 않았다. 근거: `.git/moonshot-baseline/console-opt-in-intake.json`.
- 추가 **64→66/685**: 합성 원본 파일 다운로드의 실제 파일명·크기(200 B)와, 팔레트 날짜 입력의 타임라인 전환 및 구간 파라미터 적용을 확인했다. 근거: `.git/moonshot-baseline/console-opt-in-download.json`.
- 추가 **66→67/685**: 합성 파일 메모를 저장하고 검토 이력에 표시된 뒤, 페이지를 새로 열어 입력창에서도 같은 값을 확인했다. 이번 실행에서 다운로드 파일명·크기는 확인했으나 완료 안내 문구를 기다리는 별도 단언은 실패했다. 다운로드 자체는 앞 실행의 확인을 사용했다. 근거: `.git/moonshot-baseline/console-opt-in-{download,note}.json`.
- 추가 **67→73/685**: 팔레트에서 통합 보기 여섯 표 각각으로 이동하여 URL과 표 제목이 일치함을 확인했다. 같은 실행에서 다운로드·메모 등 기존 67개도 통과했다. 근거: `.git/moonshot-baseline/console-opt-in-derived.json`.
- 추가 **73→84/685**: 빠른 런 고급 옵션 열기, 체크박스 5개, 입력 5개의 동작을 확인했다. 초안 값만 변경했고 런을 실행하지 않았다. 근거: `.git/moonshot-baseline/console-opt-in-runoptions.json`.
- 추가 **84→85/685**: 접수 화면의 아티팩트 범주 카드를 접거나 펼치는 동작을 확인했다. 그 안의 `category-card.combobox.select-id`는 기능맵이 `action`으로 분류하지만 실제 DOM에 `aria-disabled=true`이며 `all` 외 선택지가 없다. `frontend/src/features/dashboard/cards.tsx:366–375`에서 비활성이 고정되고 `onChange`도 동작하지 않는다. 이 ID를 분모에 유지했으며 성공 조작으로 세지 않았다. 근거: `.git/moonshot-baseline/console-feature-availability.json`. 이 ID까지 성공 조작으로 요구하려면 접수 요약이 여러 증거 소스를 어떻게 나눠 보여 줄지 제품 동작을 정해 구현해야 한다. 비활성 상태와 사유를 검증하는 것으로 대신하려면 완료 기준 변경이 필요하다.
- 추가 **85→98/685**: 합성 케이스 마법사의 사건 정보, 증거 초안·해시 입력·증거 추가·단계 이동을 조작했다. 이전 단계로 돌아와 입력값이 남는 것도 확인했다. 데이터 제출이나 실제 해시 검증으로 세지 않았다. 근거: `.git/moonshot-baseline/console-wizard.json`.
- 추가 **98→104/685**: 팔레트 조건 열기와 확장자·경로 필터 칩 생성, 시작·종료 입력값, 판정 상태 토글을 확인했다. 근거: `.git/moonshot-baseline/console-filters.json`.
- 추가 **104→108/685**: 태그 입력, 기간 프리셋, 조건 칩으로 패널 열기·칩 제거를 확인했다. `attack-the-premise`: 두 셀렉터 시도의 차이를 실제 접근성 스냅샷으로 확인했으며 태그 입력만 `combobox`, 확장자는 `textbox`였다. `subtract-before-you-add`: 제품 UI나 자동화 드라이버에 우회 로직을 두지 않고, 생성기가 이미 알고 있는 해당 항목의 셀렉터를 정정했다. `blast-radius`: 기존 기능 ID 전부와 분모 685를 유지했고, 기존 드라이버로 이전 ID를 사용해 태그 칩 생성과 제거를 확인했다. 근거: `.git/moonshot-baseline/console-filter-{role-probe,final}.json`. TypeScript·빌드·맵/필터 Vitest 21/21 통과.
- 추가 **108→116/685**: 보고서 내보내기 대화상자의 항목·형식·제목·사건 번호·분석관을 조작했고, 취소와 산출물 페이지 전환을 확인했다. 실제 파일 내보내기는 이 수치에 넣지 않았다. 근거: `.git/moonshot-baseline/console-report-draft.json`.
- 추가 **116→118/685**: 내보내기 대화상자와 팔레트 양쪽에서 합성 런 검증 패키지를 받았다. 다운로드된 두 JSON을 실제로 읽고 각각 해당 합성 런 ID를 확인했다. 근거: `.git/moonshot-baseline/console-report-download.json`.
- 추가 **118→122/685**: 합성 파일 하나를 팔레트에서 보고서로 표시하고 저장 응답과 후보 1건을 확인했다. 보고서 HTML, 제출 JSON(정확히 1건), 리뷰어 ZIP의 선택 증거 JSON에 동일 파일이 들어 있었다. 근거: `.git/moonshot-baseline/console-report-mark-final.json`.
- 추가 **122→130/685**: 통합 보기 그래프/원본 행 전환, 원본 행으로 점프한 뒤 같은 레코드 키에 포커스 복원, 출처 유형 필터 적용/해제, 정렬, 검색어의 URL 반영, 다른 표로 옮길 때 검색 초기화를 확인했다. 근거: `.git/moonshot-baseline/console-derived-panel.json`.
- 추가 **130→131/685**: 팔레트 이동 11개와 탐색 단계 전환을 URL·목적지 렌더링으로 확인했다. 기존 검증과 겹친 11개는 다시 세지 않았고, 처리 화면에서 파일/미디어 화면으로 이동한 명령만 새로 세었다. 근거: `.git/moonshot-baseline/console-navigation.json`.
- 추가 **131→137/685**: 숨긴 계열 표시와 트리 검색, 패널 접기/펴기, 크기 열 숨기기/복원, 열 필터 입력 행을 확인했다. 두 실행에서 각각 통과한 조작만 합쳤으며, 재실행에서는 빈 계열 초기 표시 타이밍 때문에 검색·표시의 초기 상태 단언이 통과하지 않았다. 근거: `.git/moonshot-baseline/console-tree-columns{,-final}.json`.
- 추가 **137→152/685**: 검색 옵션의 질문 팩, 검색 방식, 거리·경로·확장자, 검색 범위와 키워드 팩, OCR 포함/known-good 숨기기, 검색 저장·기본값·닫기를 확인했다. OCR 선택은 옵션 변경만 검증했으며 OCR 실행을 검증한 것은 아니다. 근거: `.git/moonshot-baseline/console-search-options.json`.
- 추가 **152→160/685**: 색인 빌드, 검색 칩 선택/제거, 함께 보기, AND/OR, 비교 표와 영역 건수 클릭을 확인했다. `attack-the-premise`: 모호한 파일명이나 파일시스템 역할 대신 접근성 스냅샷의 행 키로 텍스트 문서 행을 식별했다. 조작 자체는 **8/8**인데 같은 세션에서 `/source-metadata`, `/source-preview` 응답 403이 각각 1건 나와 오류 0 요건은 미충족이다. 근거: `.git/moonshot-baseline/console-search-documents.json`, `console-search-snapshot.stdout`.
- 403 재현에서 색인 작성기 `rapidtriage/core/search_index/build.py:1024–1063`가 증거 루트 접두사를 떼어 표시용 `path`만 저장하고, `engine.py:1689`가 이를 `path`로 내보냈다. 콘솔 `frontend/src/features/grid/columns/search.ts:114,150`은 그 값을 원본 경로로 재사용했다. 실응답은 가상 증거 경로를 호스트 절대 경로로 해석해 허용 루트 안 후보가 0개라고 기록했다(`console-search-denials.json`). 접근 제한은 변경하지 않았다. 표시 경로와 원본 증거 식별자를 분리한 뒤, 지원 중인 색인에서도 원본이 올바른 루트에 연결되는지 별도 검증해야 한다.
- 추가 **160→173/685**: 태그 관리에서 합성 태그의 작성자·이름·설명·색·단축키 입력, 실제 저장, 이름 편집, 삭제 확인 취소, 삭제·닫기를 검증했다. 이 실행에서는 브라우저·HTTP 오류가 없었다. 근거: `.git/moonshot-baseline/console-tag-manager-final.json`.
- `subtract-before-you-add` / `blast-radius`: 표시 경로를 그대로 두고 별도 원본 경로를 색인에 저장하는 후보는 API 회귀의 사전 403을 없앴고 헤드리스 재현도 2→0이었지만 채택하지 않았다. 독립 코드 리뷰에서 구버전 증분 쓰기 시 원본 칸 유실, 인용·복사 경로 변질, ZIP 멤버의 잘못된 원본 선택을 확인했다. 보안 리뷰는 새 필드가 낡거나 현재 런 출력으로 허용되지 않은 경로를 노출할 수 있다고 지적했다. 소스·번들 전체를 원복했으며 이 후보의 통과를 현재 브랜치에 합산하지 않았다.
- 추가 **173→174/685**: 합성 폴더로 케이스 실행을 제출했고 새 런과 사건 번호가 접수 화면에 나타났다. 완료 전 `/analyses`, `/summary`, `/review-counts`를 각각 두 번 읽어 409를 받았다. 런이 끝나기 전에 준비되지 않은 읽기를 요청하는 생명주기 결함으로 구분했다. 근거: `.git/moonshot-baseline/console-intake-submit-final.json`.
- 접수 409 **6→0**. `subtract-before-you-add`: 별도 폴러·재시도·API 변경 없이 기존 런 목록에 있는 출력 준비 상태를 조회 조건에 사용했다. `blast-radius`: 라이브 트리를 계속 읽고, 완료 후 요약·분석 목록·검토 건수를 읽는다. 독립 리뷰의 이력 오알림·중복 폴러·미완료 단계 표시 지적을 반영했다. 최종 Chrome은 새 런 접수부터 요약 HTTP 성공과 처리 문제 카드까지 오류 0을 확인했다(`console-intake-store-ready.json`); TypeScript·관련 Vitest **58/58**, Biome, Vite 빌드, `check_comments.py`, `git diff --check` 통과.
- 추가 **174→176/685**: 케이스 전환에서 방금 만든 합성 런을 선택해 같은 런 주소와 사건 번호를 확인했고, 그 런의 삭제 확인만 열었다가 취소했다(런 삭제 없음). 이 흐름에서 콘솔·HTTP 오류 0. 근거: `.git/moonshot-baseline/console-picker.json`. 최종 브랜치의 기존 케이스 접수·완료·새로고침 Playwright **1/1**도 통과했다.
- 접수 회귀 검사를 `frontend/e2e/case-intake.spec.ts`에 유지했다. 같은 검사가 이전 번들에서는 조기 409 **10건**으로 실패했고, 수정 번들에서는 **0건**, 접수·완료·새로고침 **1/1**로 통과했다. 위 **6→0**은 별도 합성 드라이버의 같은 시나리오 비교다. 근거: `.git/moonshot-baseline/console-intake-regression-red.txt`, 로컬 테스트 커밋 `37028723`.
- 추가 **176→181/685**: 합성 케이스 메모 입력, 작성자, 저장 후 다시 열기, 삭제 및 이력을 확인했다. 해당 브라우저 흐름 오류 0. 근거: `.git/moonshot-baseline/console-case-memo-diagnostic.json`.
- 추가 **181→183/685**: 잘못된 타임라인 시각의 오류 표시 및 올바른 시각 입력의 범위 적용, 막대를 키보드로 선택해 범위 적용을 확인했다. 접수 변경 뒤 관련 분석 보완 Vitest도 **10/10** 통과했다. 근거: `.git/moonshot-baseline/console-timeline-controls.json`.
