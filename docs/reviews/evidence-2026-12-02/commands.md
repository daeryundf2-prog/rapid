# 실행 기록: RapidForensic Windows QC

검사 기준은 지급 워크트리의 `bab95812dc51da4f5a0cf88b3dda6d15df5b5dd0`이다. 명령의 `$QC`는 이 검사만 사용한 Windows NTFS 임시 디렉터리이고, `$QC_EVIDENCE`는 그 안의 캡처 디렉터리다. 사용자명과 토큰은 증거에서 마스킹했다. 캡처는 앱 화면만 저장한다. 다운로드와 런 DB는 임시 디렉터리에만 두었다.

## 1. 같은 소스의 Windows 사본 준비

지급 워크트리에서 실행:

```bash
/mnt/c/Windows/System32/cmd.exe /d /c ver
git status --short --branch
git rev-parse HEAD
git archive --format=zip HEAD frontend rapidtriage tests scripts README.md pyproject.toml hatch_build.py dashcam_tools > "$QC/source.zip"
```

PowerShell에서 `Add-Type -AssemblyName System.IO.Compression.FileSystem` 후 `[IO.Compression.ZipFile]::ExtractToDirectory`로 `$QC\native-repo`에 풀고, `node -v`, `node -p process.platform`, `npm -v`, `python --version`, `python -m pytest --version`, Edge 파일 버전을 읽었다. 워크트리와 Windows 사본의 `frontend/package-lock.json`은 `cmp`로 비교했다. [환경 출력](00-environment.log), [Windows 빌드 번호](00-windows-release.log). GNU tar로 DrvFS에 직접 풀려던 첫 시도는 POSIX 모드/mtime 보존을 지원하지 않아 중단하고 Windows ZIP 추출을 사용했다. 기본 Vite 빌드는 정적 v2 디렉터리를 비우고 새로 쓰므로 실행 위치는 반드시 사본이어야 한다.

## 2. Windows 프론트 및 pytest

[windows-checks.ps1](windows-checks.ps1)의 `frontend` 모드는 `npm ci --no-audit --no-fund` 후 다음 명령을 각각 실행한다. `pytest` 모드의 파일·노드 선택, 인자 및 소요 시간은 [pytest 로그](02-pytest-windows.log) 첫 줄과 마지막 줄에 있다. `RAPIDTRIAGE_STATE_PATH`, `RAPIDTRIAGE_CASES_DB`, `TEMP`/`TMP`를 이 검사에만 지정했다.

```powershell
# Set-Location "$env:QC\native-repo\frontend"
npm run typecheck
npm test
npm run lint
npm run check:contrast
npm run build
```

첫 프론트 실행은 145초 제한에서 타입 검사 이후 중단됐다([로그](01-frontend-windows.log)). `frontend-remaining` 모드(`VITEST_MAX_WORKERS=2`)도 430초 제한에서 Vitest가 끝나지 않아 남은 정적 검사를 시작하지 못했다([로그](08-frontend-windows-remaining.log)). `frontend-static` 모드에서 Biome·대비·빌드를 각각 실행했고([로그](12-frontend-windows-static.log)), `frontend-unit` 모드에서는 `CI=1`, `VITEST_MAX_WORKERS=8`로 `npm test`만 실행했다([로그](13-vitest-windows.log)). 빌드 `prebuild`에 Windows Python 경로를 넘겼다. 초기 출력 수집 시도에서 PowerShell 작업과 연결한 정규식 오류가 있었고, 확인 가능한 테스트 출력·종료 코드가 없었으므로 결과로 세지 않았다. 보존한 텍스트 로그의 명령·테스트 결과·소요 시간은 변경하지 않았고, 임시 경로·토큰 및 실패 시 화면 본문의 민감 경로만 가렸다.

시간 초과 여부를 재확인하기 위해 Windows에서 원래 5초 제한을 유지하고 아래 세 파일만 워커 1개(`CI=1`, `VITEST_MAX_WORKERS=1`)로 돌렸다. [진단 출력](16-vitest-windows-diagnostic.log). 전체 Vitest를 대체하는 결과가 아니다.

```powershell
npm test -- src/features/grid/rangeSelectionAnnounce.test.tsx src/features/grid/responsiveColumns.test.tsx src/features/grid/DataGrid.test.tsx
```

## 3. Playwright

```powershell
npm run e2e -- case-intake.spec.ts --grep Q-X1: --workers=1 --retries=0 --reporter=line
```

기본 설정 그대로 Windows Python 서버와 기존 TXT 폴더 케이스 한 건을 사용했다. [기본 로그](04-e2e-windows.log)에서 `chromium_headless_shell-1243`가 없어 테스트 본문이 실행되지 않음을 확인했다. `--grep Q-X1:`은 해당 본문 한 건만 선택한다(이미지/미디어 생성 spec과 샘플 케이스는 제외). 새 Chromium을 설치하지 않고 [임시 설정](e2e-edge.config.cjs)에서 기존 스펙·서버는 유지하고 브라우저 채널을 `msedge`로 바꿔 별도 실행했다.

```powershell
node node_modules/@playwright/test/cli.js test --config "$env:QC/tmp/e2e-edge.config.cjs" case-intake.spec.ts --grep Q-X1: --workers=1 --retries=0 --reporter=line
```

[Edge E2E 로그](10-e2e-windows-edge.log). 두 자동 실행은 `CI=1`, 포트 8791 사전 확인, 서버 재사용 금지, 각각 별도 케이스 DB를 사용한다.

## 4. 설치된 Windows Edge 사용자 흐름

[edge-flow.mjs](edge-flow.mjs)를 Windows 임시 디렉터리 `$QC\tmp`에 복사한 뒤 Windows Node에서 실행한다. 테스트용 토큰은 매번 메모리에서 임의 생성해 loopback 서버와 전용 Edge 프로필에만 사용한다. 실제 Edge는 Playwright `channel: 'msedge'`로 **headed** 모드에서 시작한다. 스크린샷은 계정 경로에 마스크를 적용하고, 페이지 상태와 HTTP 상태 및 다운로드 재검증은 텍스트 로그에 기록한다.

```powershell
$env:RAPIDTRIAGE_PYTHON = (Get-Command python.exe).Source
node "$env:QC\tmp\edge-flow.mjs"
```

노드 러너의 서버 진입점은 `python -X utf8 -u -c 'import sys; from rapidtriage.cli import web_main; sys.exit(web_main())' --host 127.0.0.1 --port <동적 포트>`다. 분석 입력·출력 루트와 런 저장소를 별도로 설정한다. 입력에는 Tier 0 `hello.txt`와 한글·공백 파일명, 한글 본문을 가진 합성 TXT 파일을 쓴다. 분석 후 선택 추출까지 확인하기 위해 이 작은 합성 런의 읽기 전용 옵션만 해제한다. 기존 케이스·Windows 사용자 홈·다른 인스턴스는 증거로 사용하지 않는다.

[첫 실행](05-edge-windows-first.log)은 찾아보기 루트 버튼의 전체 경로 라벨을 짧은 이름으로 가정하여 멈췄다. [두 번째 실행](06-edge-windows.log)은 원본 열기·한글 다운로드·영어/한글 검색을 확인한 뒤, 그리드 실폭에 따라 추출이 `도구 더보기`에 들어간 것을 확인했다. 두 타임아웃 모두 제품 기능이 실패했다는 증거가 아니다. [본 흐름 로그](09-edge-windows-flow.log)는 실제 메뉴를 따라 실행한 결과다.

## 5. 지급 워크트리의 lane 명령 (WSL, Windows 네이티브 결과와 별도)

```bash
# 실물 의존성은 별도 Linux 임시 npm ci --offline --no-audit --no-fund로 준비.
# 검사 동안만 이 워크트리의 심볼릭 링크를 격리 의존성으로 향하게 하고 끝나면 원래 링크로 복원.
cd /home/dori/wt-winreview/frontend && npm run typecheck && npm test && npm run lint
```

[85초 제한 첫 로그](03-lane-check-wsl.log), [355초 제한 두 번째](07-lane-check-wsl-final.log). 별도 npm 임시 디렉터리의 [Node 22.22.2 설치](11-node-runtime-wsl.log) 뒤 처음에는 로그인 셸이 PATH를 덮어써 [중단](14-lane-check-wsl-node22.log)했다. 이후 `BASH_ENV`에서 임시 Node 경로를 앞에 두고 실제 로그인 셸의 버전을 먼저 출력한 뒤 `CI=1`, `VITEST_MAX_WORKERS=4`로 위 명령을 그대로 실행했다([로그](15-lane-check-wsl-supported.log)). 1차 체크아웃의 의존성이나 캐시에 쓰지 않았다. WSL 결과는 Windows 런타임 증거로 계산하지 않는다.
워커 4 실행은 타입 검사 통과, Vitest 22건 시간 초과로 종료 코드 1이었다. 그 실행에서 `&&` 오른쪽의 WSL `npm run lint`는 시작하지 않았다.

이 레인의 Windows 검사와 겹치지 않게 WSL Node 22.22.2, `CI=1`, `VITEST_MAX_WORKERS=1`에서 기존 제한으로 두 사례를 확인했다([표본 로그](17-wsl-serial-diagnostic.log)).

```bash
npm test -- src/features/grid/DataGrid.test.tsx src/features/grid/rangeSelectionAnnounce.test.tsx -t "a click moves the cursor without ticking the box|loads the pages a range spans and selects the whole range"
```

표본 2건 통과 뒤 같은 단일 워커 조건으로 위 lane 완료 명령 전체를 실행했다. Vitest에 필터·타임아웃 변경을 주지 않았다. [완주 로그](18-lane-check-wsl-serial.log): 타입 검사·Biome 통과, Vitest 1,763건 통과·3건 건너뜀, 전체 515.974초, 종료 코드 0. 실행 뒤 원래 `frontend/node_modules` 심볼릭 링크를 복원했다.
