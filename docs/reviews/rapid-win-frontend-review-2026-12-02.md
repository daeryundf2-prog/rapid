# RapidForensic v2 Windows 테스트 및 리뷰 — 2026-12-02

기준: `win/qc-review-20261202`, `bab95812dc51da4f5a0cf88b3dda6d15df5b5dd0`. [Windows 11 빌드 `26200.9974`](evidence-2026-12-02/00-windows-release.log), 네이티브 Node `24.13.1`·npm `11.8.0`, Python `3.12.8`·pytest `7.4.4`, Microsoft Edge `158.0.4370.45`([환경 로그](evidence-2026-12-02/00-environment.log)). 이전 [같은 PC의 점검 기록](#이전-윈도우-점검과-비교)은 다른 커밋과 원격 macOS 서버 조합이므로 현재 실행 증거로 세지 않았다.

**Engineering Baseline:** Windows에서 타입·Biome·대비·빌드, 콘솔/API 부분집합 30건, Edge Playwright 접수 1건을 통과했다. 설치된 Edge에서도 합성 폴더 선택 → 분석 → 탐색·한글 검색 → 원본/ZIP 다운로드 → HTML 보고서를 완료했다. 다만 Windows Vitest 전체 실행은 **1,735건 통과·31건 시간 초과**로 실패했다. 실제 UI에서 재현한 주된 문제는 확장자 쉼표 입력 손실과 보고서 제목 입력의 접근성 라벨 누락이다.

**Release Evidence: 미충족.** 이번 입력은 합성 TXT와 기존 테스트 픽스처다. 실제 Windows 11 E01/Ex01의 전체 흐름, trusted tool 행 단위 대조, 대용량 측정 및 독립 릴리스 검토를 대신하지 않는다. 기존 엔지니어링 비교 실적과 남은 릴리스 조건은 [`PROJECT_STATUS.md:7–13`](../../PROJECT_STATUS.md#L7-L13) 참조.

## 실행 결과

Windows가 UNC 경로에서 `cmd.exe`의 작업 디렉터리를 유지하지 못하고, Vite 기본 빌드는 `rapidtriage/web/static/v2`를 비우고 다시 쓴다. Windows 명령은 지급 워크트리 `HEAD`에서 추출한 동일 커밋의 격리 NTFS 사본에서 실행했다. 워크트리의 Linux용 `node_modules`는 1차 체크아웃을 가리켜 Windows에서 재사용하지 않았다. 실제 워크트리의 lane 완료 명령은 별도의 WSL 실행으로 구분한다. [실행 기록](evidence-2026-12-02/commands.md).

| 실행 | 결과 | 증거 |
|---|---|---|
| Windows `npm ci --no-audit --no-fund` | 127개 설치, 38.747초. Node 버전이 잠금 파일의 `jsdom` 등 일부 패키지 권장 범위보다 낮아 `EBADENGINE` 경고 | [프론트 로그](evidence-2026-12-02/01-frontend-windows.log) |
| Windows `npm run typecheck` | 통과, 53.568초 | [프론트 로그](evidence-2026-12-02/01-frontend-windows.log) |
| Windows `npm test` | **실패**. `CI=1`, `VITEST_MAX_WORKERS=8`에서 163개 파일 중 155 통과·8 실패, 1,766건 중 1,735 통과·31 실패. 실패 31건 모두 기본 5초 테스트 제한 초과(명령 482.545초). 그 전 두 차례는 명령 전체 시간 제한에서 중단 | [완주 로그](evidence-2026-12-02/13-vitest-windows.log), [부분 1](evidence-2026-12-02/01-frontend-windows.log), [부분 2](evidence-2026-12-02/08-frontend-windows-remaining.log) |
| Windows `npm run lint` | 통과, 6.015초. Biome 540개 파일, 경고 8건, 자동 수정 없음 | [정적 검사 로그](evidence-2026-12-02/12-frontend-windows-static.log#L1-L228) |
| Windows `npm run check:contrast` | 통과, 1.472초. 7개 모드의 정의된 대비·색 구분 기준에서 실패 0·누락 토큰 0. 모든 화면의 WCAG 인증은 아님 | [대비 로그](evidence-2026-12-02/12-frontend-windows-static.log#L229-L2140) |
| Windows `npm run build` | 통과, 11.345초. Vite 511개 모듈, 카탈로그 174개 계열·164개 규칙 생성, `CasePicker`의 동적 청크 분리 비적용 경고 1건 | [빌드 로그](evidence-2026-12-02/12-frontend-windows-static.log#L2141-L2239) |
| Windows `npm run e2e -- case-intake.spec.ts --grep Q-X1: --workers=1 --retries=0 --reporter=line` | 서버 기동·1건 수집 후 브라우저 시작 실패. 잠금된 Playwright가 요구하는 `chromium_headless_shell-1243`가 없어 테스트 본문은 미실행(31.385초). 전체 실행 대신 TXT 폴더의 케이스 접수 1건을 선택 | [기본 E2E 로그](evidence-2026-12-02/04-e2e-windows.log) |
| 설치된 Windows Edge로 같은 Playwright Q-X1 1건 (임시 설정) | **1 passed**(38.2초; 명령 40.096초). 케이스 만들기·TXT 폴더 분석·접수 카드·메모·새로고침 유지. 기본 Chromium 결과와 별개 | [Edge E2E 로그](evidence-2026-12-02/10-e2e-windows-edge.log) |
| Windows `python -m pytest -p no:cacheprovider -v --durations=8 …` | **30 passed**, 경고 1건(Starlette TestClient의 `httpx` 향후 전환 안내), pytest 106.23초 / 명령 109.454초 | [명령·30개 결과·소요 시간](evidence-2026-12-02/02-pytest-windows.log) |
| WSL lane 완료 명령: `npm run typecheck && npm test && npm run lint` | **통과**. 지급 워크트리에서 Node `22.22.2`·`CI=1`·워커 1로 실행. 타입 검사·Biome 통과, Vitest 1,763 통과·0 실패·3 건너뜀(162 파일 통과, 1 파일 건너뜀), 전체 515.974초, 종료 코드 0 | [단일 워커 완료 로그](evidence-2026-12-02/18-lane-check-wsl-serial.log) |
| WSL 초기 완료 명령 | 워커 4에서는 Vitest 1,741 통과·22 시간 초과·3 건너뜀, 종료 코드 1로 lint까지 진행하지 못했다. 앞선 두 실행은 명령 전체 제한에서 중단됐다. Windows 결과와 별개 | [워커 4](evidence-2026-12-02/15-lane-check-wsl-supported.log), [85초 제한](evidence-2026-12-02/03-lane-check-wsl.log), [355초 제한](evidence-2026-12-02/07-lane-check-wsl-final.log) |

**pytest 선정:** 마커 없이 파일 4개와 노드 5개를 지정했다. `test_search_api.py`는 색인 수명주기·검색/필터·이력, `test_run_stage_progress.py`는 처리 단계와 진행량, `test_rapidtriage_source_paths.py`는 원본 경로 매핑, `test_rapidtriage_korean_report.py`는 한글 보고서·포함 필터·해시를 검사한다. `test_rapidtriage_api.py`의 노드 5개는 폴더 런·없는 경로 큐잉 거부·선택 추출/ZIP·북마크와 보고서·SQLite 재개 상태를 보완한다. TestClient 및 기존 합성 픽스처의 검증 범위이며, 제품의 모든 수집기나 독립 파서 판독 정확도를 검사하지 않았다.

**Windows Vitest 실패 분류 (중간, 테스트 게이트):** 기본 5초 시간 초과가 `DataGrid` 15, `artifactGrid` 4, `rangeSelectionAnnounce` 4, `App` 2, `CaseDashboard` 2, `selectionScope` 2, `responsiveColumns` 1, `cardMap` 1건이다. `CI=1`, `VITEST_MAX_WORKERS=8`, 같은 잠금 파일에서 `npm test`로 재현했다. 파일별 jsdom 준비 비용과 워커 경합의 영향을 의심해, 같은 제한으로 그리드 파일 세 개를 워커 1개에서 재실행했다. **42 통과·1 시간 초과**(148.484초); 앞서 실패한 범위 선택·반응형 열은 이번에는 통과했지만, [`DataGrid.test.tsx:177`](../../frontend/src/features/grid/DataGrid.test.tsx#L177)의 클릭·수식키 선택 검사가 5.076초에 실패했다. 이 결과는 실행 조건이 일부 실패에 영향을 준다는 근거이지, 모든 실패 원인이나 제품의 회귀 여부를 확정하지 않는다. [단일 워커 진단 로그](evidence-2026-12-02/16-vitest-windows-diagnostic.log).

**WSL 워커 조건 비교:** 이 레인의 다른 검사와 겹치지 않게 Node 22.22.2에서 앞서 시간 초과한 `DataGrid` 클릭·수식키 선택과 다중 페이지 범위 선택 각 1건을 실행했다. 원래 5초 제한에서 **2건 통과, 필터 밖 36건 제외**(23.365초). 이어 지정 명령 전체를 단일 워커로 돌려 통과했다. 이 결과는 WSL에서 워커/동시 검사 조건이 결과에 영향을 준다는 근거이며, Windows Vitest에서 관찰한 31건 시간 초과를 번복하지 않는다. [표본 로그](evidence-2026-12-02/17-wsl-serial-diagnostic.log), [전체 로그](evidence-2026-12-02/18-lane-check-wsl-serial.log).

## 실제 Windows Edge 흐름

설치된 Edge `158.0.4370.45`의 별도 headed 프로필, Windows 네이티브 Python 서버(`127.0.0.1` 동적 포트), `ko-KR`, 라이트 테마에서 실행했다. Desktop CSS 1440×900, 좁은 창 모의 CSS 390×844, DPR 약 1이다. 경로 마스크는 제품 화면 요소가 아니다. [흐름 로그](evidence-2026-12-02/09-edge-windows-flow.log) 종료 코드 0, 46.95초. 브라우저 `pageerror`는 관찰된 것이 없었고 전체 콘솔 로그를 검사한 것은 아니다.

| 순서 | 동작과 확인한 결과 | 캡처 |
|---|---|---|
| 1. 증거 선택 | 시작 화면 → 케이스 없이 빠른 런 → 찾아보기 → 합성 `사건 증거` 폴더 선택. 입력은 한글·공백이 있는 이름의 UTF-8 TXT와 기존 Tier 0 `hello.txt`; 출력은 증거 밖. 이 합성 사례에서만 읽기 전용 옵션을 해제해 추출을 검사 | [시작](evidence-2026-12-02/edge-01-landing.png), [선택](evidence-2026-12-02/edge-02-selection.png) |
| 2. 분석 | `POST /api/runs` 202 → `beede2fa7f72` `completed`. 처리 계획 화면 58개 태스크(완료 54, 건너뜀 4, 실패 0); 런 요약 JSON의 `outputs` 읽음. 화면 하단에 별도 검색 색인 진행이 표시됨 | [처리](evidence-2026-12-02/edge-03-process.png) |
| 3. 탐색·원본 | 파일 목록의 행을 클릭하고 Enter → 원본 뷰어에서 두 줄을 표시. `더보기 → 원본 열기`에서 `한글 파일.txt`로 받았고 다운로드 바이트 SHA-256이 원본과 일치 | [탐색](evidence-2026-12-02/edge-04-explore.png) |
| 4. 전역 검색 | 상단에 `invoice`, `한글검색`을 각각 입력 후 Enter. 각 GET `/search` 200, 두 요청 모두 대상 TXT가 그리드에 표시. 검색 옵션의 확장자 입력에서 F4 재현 | [한글 검색](evidence-2026-12-02/edge-05-search.png), [확장자 입력](evidence-2026-12-02/edge-06-search-options.png) |
| 5. 선택 추출 | 전체 파일 두 행 체크 → `도구 더보기 → 추출` → ZIP 내려받기. `POST /extract` 200, 선택/추출 2/2·건너뜀 0. 한글 파일의 manifest 해시와 ZIP 내부 파일 바이트 해시를 원본에 대조 | [추출 결과](evidence-2026-12-02/edge-07-extract.png) |
| 6. 보고 | 행 메뉴에서 `보고서 포함 표시` → 보고 미리보기 1건 → HTML 내보내기. `POST /case-report` 200; `rapidtriage-case-report.html` 16,454바이트, 다운로드 본문에 한글 제목과 파일명 존재. 보고서 생성 후 원본 TXT 해시 불변. 모달 제목 입력의 접근성 라벨 누락(F5) | [미리보기](evidence-2026-12-02/edge-08-report-preview.png), [모달](evidence-2026-12-02/edge-09-report-dialog.png), [저장 이력](evidence-2026-12-02/edge-10-report-done.png) |
| 7. 좁은 창 | 390×844에서 탐색 그리드와 한글 파일명 렌더, 문서 전체 `scrollWidth=390`. 하단 상태 영역 겹침은 F8에 기록. 터치 기기나 시스템 배율 테스트는 아님 | [390px 탐색](evidence-2026-12-02/edge-11-narrow.png) |

## 프론트 리뷰

**심각도:** 높음 = 조사 판단이나 런 무결성에 영향을 줄 수 있음, 중간 = 기능·접근에 실질적인 제한이 있으나 우회 가능, 낮음 = 안내·문서 불일치 중심. **소스 추적**은 조건과 코드 경로가 확인됐다는 뜻이며 실제 브라우저 재현 횟수에 포함하지 않는다.

| ID · 심각도 | 발견과 재현 절차 | 근거 · 권고 |
|---|---|---|
| F1 · **높음** · 소스 추적 | **검색 1,000건 상한이 전체 결과처럼 보일 수 있다.** 작은 일치 행 1,001개 이상을 가진 합성 런에서 공통 키워드를 전역 검색하고, 화면 건수·부분 검색 표시를 실제 일치 수와 비교한다. 시간 예산 소진이 아니라 결과 건수 상한에만 닿는 경우를 분리한다. | v2는 `GET /search`의 최대 1,000개를 받아 `rows.length`를 총건수로 쓰고 `payload.truncated`로만 부분 표시한다. 서버는 결과를 자르지만 `truncated`는 시간 예산 상태다. 별도 `POST /search/query`의 커서는 이 UI에 연결되지 않는다. [`collections.ts:938–984`](../../frontend/src/api/collections.ts#L938-L984), [`search.py:174–181,297–301`](../../rapidtriage/core/search.py#L174-L181), [`GridToolbar.tsx:351–403`](../../frontend/src/features/grid/GridToolbar.tsx#L351-L403). 상한과 계속 검색 가능 여부를 별도 표기할 것. |
| F2 · **높음** · 소스 추적 | **일부 CP949 원본 미리보기가 한글을 경고 없이 잃을 수 있다.** 같은 한글 문장을 담은 짧은 CP949 `.bat`와 UTF-8 텍스트를 합성 폴더에 넣고 뷰어 표시를 원본 바이트와 비교한다. UTF-8 TXT 통과를 ANSI 통과로 확대하지 않는다. | 문서 파서 목록 밖의 작은 텍스트를 UTF-8 `errors="ignore"`로 읽고 성공 미리보기로 반환한다. 원본 뷰어는 이 텍스트를 사용한다. 원본을 다운로드했을 때 바이트가 바뀐다는 주장은 아니다. [`runops.py:1182–1217`](../../rapidtriage/api/app/runops.py#L1182-L1217), [`SourceView.tsx:72–80,121–136`](../../frontend/src/features/viewer/views/SourceView.tsx#L72-L80). 미리보기와 원본 텍스트의 디코딩 정책 및 오류 안내를 일치시킬 것. |
| F3 · **높음** · 소스 추적 | **빠른 런 제출 응답 대기 중 중복 실행 위험.** 격리된 합성 입력에서 런 생성 응답이 지연될 때 실행을 두 번 눌러 POST 수와 생성된 런 ID를 확인한다. 실제 중복 생성은 이번에 재현하지 않았다. | 열린 런의 실행 상태는 막지만 요청 자체가 pending인지 제출 핸들러에서 확인하지 않는다. 자동 출력 경로는 런 ID별이므로 동일 출력 폴더 중복 방지와도 다른 문제다. [`RunDialog.tsx:35–56,79–86,153–168`](../../frontend/src/features/case/RunDialog.tsx#L35-L86), [`jobs.py:518–536,2473–2486`](../../rapidtriage/core/jobs.py#L2473-L2486). 응답을 받기 전에 버튼·Enter 제출 모두 잠글 것. |
| F4 · **중간** · **Edge 재현** | **확장자 쉼표가 입력 중 사라진다.** `검색 옵션 → 확장자 (쉼표로 구분)`에 `pdf,docx`를 한 키씩 입력하면 `pdfdocx`로 남아 다른 필터가 된다. | [화면](evidence-2026-12-02/edge-06-search-options.png), [로그 `EXTENSION_INPUT`](evidence-2026-12-02/09-edge-windows-flow.log). `onChange`가 빈 토큰을 제거하고 `join`으로 값을 다시 쓴다. [`SearchOptionsPopover.tsx:199–213`](../../frontend/src/features/case/SearchOptionsPopover.tsx#L199-L213). 편집 중 원문을 보존하고 적용 시 파싱할 것. |
| F5 · **중간** · **Edge 재현** | **보고서 제목 입력에 접근 가능한 라벨이 없다.** `보고 → 보고서 내보내기`에서 제목 라벨은 눈에 보이지만 입력의 `labels.length`가 0이고, `보고서 제목 (선택)` 이름으로 접근성 역할 `textbox`가 검색되지 않았다. | [모달](evidence-2026-12-02/edge-09-report-dialog.png), [로그 `REPORT_LABEL`](evidence-2026-12-02/09-edge-windows-flow.log). 소스에서는 배경 제목과 입력이 같은 ID를 사용한다. [`ReviewReportStage.tsx:385–388`](../../frontend/src/features/stages/ReviewReportStage.tsx#L385-L388), [`ReportDialog.tsx:131–136`](../../frontend/src/features/case/ReportDialog.tsx#L131-L136). 입력 ID를 분리할 것. |
| F6 · **중간** · 소스 추적 | **읽기 전용 런에서 선택 추출이 실행 가능해 보인다.** 기본 체크를 유지하여 합성 폴더를 분석한 뒤 파일을 선택해 추출 버튼·사유·ZIP 사용 가능 여부를 확인한다. | v2는 원본 경로·선택 수 등으로 버튼 활성 여부를 판단한다. 서버는 읽기 전용에서 복사를 건너뛰고 UI는 최대 세 건의 영문 `read-only` 사유와 비활성 ZIP을 표시한다. [`runForm.ts:22–38`](../../frontend/src/features/case/runForm.ts#L22-L38), [`gridCommands.ts:388–403`](../../frontend/src/features/grid/gridCommands.ts#L388-L403), [`extract.py:126–136`](../../rapidtriage/core/extract.py#L126-L136), [`DataGrid.tsx:1818–1847`](../../frontend/src/features/grid/DataGrid.tsx#L1818-L1847). 정책은 유지하고 실행 전에 안내할 것. |
| F7 · **중간** · 소스 추적 | **일부 응답 실패·지연의 상태 안내가 부족하다.** 승인된 테스트 환경에서 보고 후보 조회만 실패시켜 `보고`와 내보내기 모달을 비교한다. 원본 조회를 지연시켜 로딩이 끝나는 조건과 실패 시 시각 안내도 확인한다. | 보고 단계는 조회 실패/대기를 빈 배열로 계산해 `포함한 항목이 없습니다`를 띄울 수 있고, 모달의 실패는 `확인 중`으로 남는다. 공통 클라이언트에 기본 요청 기한이 없고, 뷰어는 대상 변경·이탈 때만 abort한다. 원본 다운로드 실패 안내는 라이브 영역에만 간다. [`ReviewReportStage.tsx:349–365,508–513`](../../frontend/src/features/stages/ReviewReportStage.tsx#L508-L513), [`ReportDialog.tsx:45–55,88–90`](../../frontend/src/features/case/ReportDialog.tsx#L45-L55), [`client.ts:82–116`](../../frontend/src/api/client.ts#L82-L116), [`useAsync.ts:40–63`](../../frontend/src/features/viewer/useAsync.ts#L40-L63), [`Viewer.tsx:254–272`](../../frontend/src/features/viewer/Viewer.tsx#L254-L272). 대기·실패·확정 0건을 분리하고 복구 행동을 알릴 것. |
| F8 · **중간** · **Edge 관찰** | **좁은 창에서 하단 상태 텍스트가 겹친다.** 보고서 저장 뒤 CSS 너비 390px로 줄이고 `탐색`으로 돌아가면 `완료`, `오류 0`, `기록 이름 미지정`이 겹친다. 토스트 세 개가 하단을 가린다. 문서 수준 가로 오버플로는 0px였다. | [390px 하단](evidence-2026-12-02/edge-11-narrow.png), [상태 바 레이아웃](../../frontend/src/app/shell.css#L747-L767). 상태 항목을 재배치하고 좁은 창에서 쌓이는 알림을 줄일 것. |
| F9 · **중간** · **Edge 관찰** | **선택 추출의 진입과 결과 건수를 찾기 어렵다.** 1440px에서 뷰어를 연 채 두 행을 체크하면 그리드 실폭 때문에 추출이 하단 `…` 안에 들어간다. ZIP 버튼에 접근하며 그리드가 가로로 밀리면 파일명뿐 아니라 툴바·추출 건수 왼쪽도 잘린다. 실제 추출 및 ZIP 다운로드는 성공했다. | [선택/추출 캡처](evidence-2026-12-02/edge-07-extract.png), [`grid.css:153–168`](../../frontend/src/features/grid/grid.css#L153-L168), [`DataGrid.tsx:1818–1847`](../../frontend/src/features/grid/DataGrid.tsx#L1818-L1847). 추출 버튼에 텍스트 진입점을 제공하고 결과 요약을 그리드의 가로 스크롤과 분리할 것. |
| F10 · **낮음** · **Edge 관찰** | **보고 미리보기의 긴 경로가 한글 열을 누른다.** 한글·공백 이름의 파일을 포함한 뒤 보고를 열면 1440px에서도 `판정 없 / 음`, `한글 파 / 일.txt`처럼 짧은 값이 잘게 끊긴다. | [미리보기](evidence-2026-12-02/edge-08-report-preview.png), [`stages.css:536–565`](../../frontend/src/features/stages/stages.css#L536-L565). 경로 열을 제한하고 상태·파일명 열의 최소 폭을 확보할 것. |
| F11 · **낮음** · **Edge 관찰** | **백그라운드 작업과 사용자 상태가 섞여 보인다.** 처리 화면에서 런 `완료` 직후 하단의 `search-index · 38%`와 `분석 취소`를 보면 어느 작업을 취소하는지 알기 어렵다. 보고 포함 1건 확인·HTML 저장 뒤에도 `케이스 DB 준비 중…` 토스트가 캡처에 남았다. | [처리 하단](evidence-2026-12-02/edge-03-process.png), [저장 알림](evidence-2026-12-02/edge-10-report-done.png). 후속 색인 작업의 한국어 이름과 취소 범위를 밝히고 진행 알림은 확정 상태로 갱신할 것. 캡처 이후에도 무기한 남는지는 확인하지 않았다. |
| F12 · **낮음** · **Edge 관찰** | **검색 범위 및 OCR 체크박스가 전폭 막대로 표시된다.** 전체 검색 옵션을 열면 라벨 위의 긴 막대처럼 보여 토글임을 알아보기 어렵다. | [검색 옵션 오른쪽](evidence-2026-12-02/edge-06-search-options.png), [`SearchOptionsPopover.tsx:186–197`](../../frontend/src/features/case/SearchOptionsPopover.tsx#L186-L197). 라벨 옆에 일반적인 체크박스 형태로 배치할 것. |

**유지할 부분:** 소스상 케이스 마법사가 IME 조합 중 Enter를 제출로 처리하지 않고 단계 이동 시 포커스를 옮긴다([`CaseWizard.tsx:179–184,285–294`](../../frontend/src/features/case/CaseWizard.tsx#L285-L294)). 공통 다운로드 헬퍼가 RFC 5987 `filename*`을 먼저 읽고, JSON 오류 메시지를 풀어 표시한다([`client.ts:66–79,123–143`](../../frontend/src/api/client.ts#L123-L143)). CSV는 Excel용 UTF-8 BOM/CRLF를 사용하는 구현이다([`csv.ts:126–135`](../../frontend/src/features/review/csv.ts#L126-L135)). 이 세 가지 소스 근거는 IME, 모든 응답 인코딩 및 Excel 실사용을 검증했다는 뜻이 아니다.

**독립 리뷰:** 두 리뷰어가 소스/명세를 별도로 대조했고, 별도 두 리뷰어가 캡처 11장과 실제 흐름 로그에서 레이아웃·한글 줄바꿈과 상태·행동을 독립 확인했다. 위 발견을 반영했으며 스크린샷 마스크와 실제 겹침을 구분했다. 단위 접근성 검사는 실제 화면의 키보드 이동 전체나 스크린리더, 화면에서 합성된 대비를 입증하지 않는다.

## 전체 기능: 체크리스트·명세 대비

기준: [Windows QC 체크리스트](../rapidforensic-core-flow-windows-qc-checklist.md), [한글 기능 명세](../rapidforensic-feature-spec-ko.md). 문서상 기능 노출, 합성 검증 및 실제 증거 검증을 분리했다.

| 영역 | 이번 커버리지 | 제품·검증 간격 / 심각도 · 확인 절차 |
|---|---|---|
| 입력·분석 §1–2 / 명세 §4–6 | Windows pytest로 완료 런, 없는 루트의 큐잉 전 거부, WSL형 경로 매핑 계약 및 진행률 테스트. 실제 Edge는 승인된 합성 폴더만 대상 | **중간 · 소스 추적:** 케이스 마법사의 실행 사전 확인은 상세 이미지 식별 응답과 별개다. E01 파티션 입력 칸은 있지만 형식별 도구 부족/추천 파티션을 연결한 선택 경로는 확인되지 않았다. 승인된 실제 이미지로 접수 → 지원·도구·파티션 정보 → 처리 근거를 확인할 것. UNC·장치 경로는 의도적 거부로 문서와 구분해야 한다. [`CaseWizard.tsx:69–82`](../../frontend/src/features/case/CaseWizard.tsx#L69-L82), [`RunOptionsFields.tsx:101–110`](../../frontend/src/features/case/RunOptionsFields.tsx#L101-L110), [`routes_meta.py:169–183`](../../rapidtriage/api/app/routes_meta.py#L169-L183), [`local_paths.py:38–54`](../../rapidtriage/core/local_paths.py#L38-L54). |
| 이미지·수집기 §1–2 / 명세 §6.1–6.13 | 이미지 복구 및 수집기 정확도 판정 제외 | **높음 · 릴리스 증거 공백:** E01/Ex01·RAW/split·가상 디스크·ISO/DMG/WIM/SWM, VSS, 파티션과 보존/재개를 실제 테스트하지 않았다. RAW 추출 단계는 일반 런과 달리 checkpoint/resume를 지원하지 않는 계약이다. 승인된 코퍼스에서 Windows 11 전체 볼륨을 처리하고 EVTX·Registry·MFT/USN·Prefetch·ESE 등을 trusted tool의 행/필드와 대조해야 한다. UI의 ‘완료’는 파서 정확도나 삭제 행 복구를 증명하지 않는다. [`source.py:61–80,190–236`](../../rapidtriage/core/run/source.py#L61-L80), [`PROJECT_STATUS.md:7–13`](../../PROJECT_STATUS.md#L7-L13). |
| 추출 §3 / 명세 §4·6.1 | Windows API 선택 추출·ZIP·SHA-256 계약 통과. 문서/파일 전체 카테고리·특수 파일시스템 속성 검증 아님 | **중간 · 소스 추적:** v2 그리드 선택 복사는 CLI의 전체 카테고리/종류 추출과 같지 않다. 경로·해시·크기·mtime은 복사 manifest에 남지만 대상 행 locator는 해당 entry에 보존되지 않는다. 같은 파일에 다른 행 두 개를 선택해 ZIP의 manifest에서 파일과 locator를 비교할 것. F6도 참조. [`reviewActions.ts:299–319`](../../frontend/src/features/grid/reviewActions.ts#L299-L319), [`extract.py:156–175`](../../rapidtriage/core/extract.py#L156-L175). |
| 검색·원본 뷰어 §4–5.1 / 명세 §4.3·7.2 | Windows pytest에서 별도 색인 API와 SQLite 재개 상태를 검증. UI의 범위와 다름 | **높음 · 소스 추적:** 전역 검색의 1,000건 상한(F1) 외에도, v2 원본 텍스트는 읽은 범위에서의 기존 검색어 강조에 그친다. SQLite 표 페이지와 `/source-search`의 현재 파일 검색·resume token·인용은 별개다. 앞쪽이 아니라 뒷부분에만 hit가 있는 파일/SQLite로 UI와 API를 비교하고, hit를 보고 근거로 저장할 수 있는지 확인할 것. [`SourceView.tsx:19–55,121–141`](../../frontend/src/features/viewer/views/SourceView.tsx#L19-L55), [`routes_media.py:225–253`](../../rapidtriage/api/app/routes_media.py#L225-L253), [`SqliteView.tsx:175–203`](../../frontend/src/features/viewer/views/SqliteView.tsx#L175-L203). |
| 리뷰·보고 §5.2·10 / 명세 §4.4·8–11 | 북마크/포함 플래그, 한글 보고서, 포함 필터 및 해시를 Windows pytest로 검증 | **중간 · 소스 추적:** 미리보기 문구는 내보낸 파일에 후보를 모두 포함한다고 하지만, v2는 500건까지만 요청한다. 500/501개의 표시된 합성 항목으로 보고서, 리뷰어 ZIP, 제출 JSON을 비교하면 경계 공개 여부를 확인할 수 있다. 추가로 모든 보고 항목에 parser version·offset/table/key·limitation이 동일하게 필수라고 볼 수 없다. [`ReviewReportStage.tsx:544–548`](../../frontend/src/features/stages/ReviewReportStage.tsx#L544-L548), [`exports.ts:114–132`](../../frontend/src/features/case/exports.ts#L114-L132), [`submission.py:35–48`](../../rapidtriage/core/submission.py#L35-L48), [`runops.py:696–713`](../../rapidtriage/api/app/runops.py#L696-L713), [`case_report.py:155–206`](../../rapidtriage/core/case_report.py#L155-L206). |
| UI 안내 §6 / 명세 §4·7 | 문서와 현재 UI 단계/단축키를 대조 | **낮음 · 문서 불일치:** 구 체크리스트의 `분석/추출/검색` 세 카드와 `Alt+R/X/I`를 현재 v2에서 그대로 찾으면 오판한다. 접수·처리·탐색·검토·보고 5단계가 현재 모델이고, 판정은 `R/X/I`, 보고 포함은 `Shift+R`, 단계는 `Alt+1…5`다. QC 문서를 v1/v2로 분리할 것. [`stages.ts:28–69`](../../frontend/src/features/stages/stages.ts#L28-L69), [`command.ts:37–68`](../../frontend/src/contracts/command.ts#L37-L68). |

### 이전 윈도우 점검과 비교

`rapid-windows-check-report.md`(2026-11-28)는 Windows Edge ↔ 원격 macOS, 기준 `7c7adda`다. 거기서 한글·공백 파일명 다운로드와 없는 경로 큐잉을 문제로 기록했다. 이번에는 v2 원본 열기가 `한글 파일.txt`를 이름·해시 그대로 내려받았고, 없는 경로의 큐잉 전 거부 테스트는 Windows에서 통과했다. v2 뷰어의 직접 원본 다운로드는 `baseName` 경로이고, 공통 다운로드 파서의 별도 `filename*` 경로는 소스·단위 테스트 범위로 구분한다. 원격 경로 UX·탭별 토큰과 원격 서버에서 동일한 재현 여부는 이번 네이티브 loopback에서 검사하지 않았다.

## 미검증 범위

- **실제 증거·릴리스:** E01/Ex01 획득/분할 세트·암호화·손상·다중 파티션, 모든 이미지 어댑터와 실제 Windows/macOS 수집기, 독립 trusted-tool 대조, EWF 원본 해시·판독 정확도, 외부 증거 및 승인 필요. 대용량 `100k/1M/10M` 행, 수십 GB 이상, 취소 후 재개, p95/RSS 및 네이티브 잠금/권한을 실행하지 않았다.
- **일반 운영:** Windows 125%/150% 시스템 배율, 1366×768 실 화면, NVDA/고대비 모드·전체 키보드 순회, IME 실입력·OCR 한국어 정확도, 한국어 CP949 실사용, PDF/Word/Excel 실제 열기, UNC·장경로·ADS·reparse, 직접 E01 실행, 동시 검토/장시간 네트워크 오류 복구를 실행하지 않았다. 브라우저 CSS 뷰포트는 OS 배율이나 보조기기 검사를 대신하지 않는다.
- **검사 경계:** 전체 pytest, 전체 Playwright, 활성 콘텐츠 실증 및 실제 증거 샌드박스 회귀를 실행하지 않았다. 이번 워크트리의 제품·검증 도구 코드를 변경하지 않았으므로 저장소의 검증 도구 변경 전용 전수 검사들은 적용하지 않았다.
- **추가 시각 검사:** 별도 OMP 렌더 검사 도구의 브라우저/컴퓨터 prelude가 없어 그 도구의 전체 reflow/painted-contrast 검사는 실행하지 않았다. 설치된 Edge 캡처·DOM 관찰·두 독립 화면 리뷰와 프로젝트 토큰 대비 검사를 별도 증거로 남겼다.

**완료 검사:** 요청한 리뷰와 로그·캡처를 보존했고, 지정 WSL 명령은 Node 22.22.2와 단일 워커에서 종료 코드 0을 확인했다. 이는 WSL 완료 검사 통과이며 Windows Vitest 실패나 Release Evidence 공백을 해소하지 않는다. 제품 및 테스트 소스와 테스트 시간 제한은 변경하지 않았다. 푸시·PR·머지를 하지 않았다.
