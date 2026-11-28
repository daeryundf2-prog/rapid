# 현장 기록: 살아 있는 윈도우 C 드라이브 전수 수집 (2026-11-28)

실제 업무용 윈도우 PC의 C 드라이브 전체를 대상으로 seizure(전수 수집) 런을 돌린 기록이다.
시험용 합성 자료가 아니라 사람이 쓰는 PC이고, 읽기 전용·추출 꺼짐으로 돌렸다.

## 환경

| 항목 | 값 |
|---|---|
| 대상 | 윈도우 11 C 드라이브 전체 (476GB 중 242GB 사용) |
| 접근 경로 | WSL2 의 `/mnt/c` (drvfs). 윈도우가 살아 있는 상태의 라이브 파일시스템 |
| 출력 | 다른 물리 디스크(E:)의 `rapid-cases/c-drive-20261128-2125` |
| 모드 | seizure · read_only · extract 꺼짐 · carve 꺼짐 |
| 버전 | main 7c7adda + 증거 식별 탐색 상한(#97) |

## 시간 (8시간 5분 경과 시점 스냅샷, 아직 진행 중)

- 시작 2026-11-28 12:25:47Z, 스냅샷 20:31:03Z → **경과 8시간 5분**
- 그룹 25개 중 완료 7 · 부분 5 · 건너뜀 3 · 대기 9 · 실행 1
- 태스크 54개 중 완료 31 · 실패 9 · 건너뜀 4 · 대기 9 · 실행 1
- 아티팩트 파일 79개 / 1.34GB, 아티팩트 행 **251,931건**

오래 걸린 태스크 (초):

| 태스크 | 시간 | 행 |
|---|---:|---:|
| 미디어 이미지 | 8,722 | 53,007 |
| 카카오톡 메모리 분석(덤프·hiberfil·pagefile) | 4,927 | 12 |
| 입력 지문 | 3,238 | — |
| 실행 흔적(PCA·BAM·Amcache) | 2,171 | 0 |
| 레지스트리 | 2,162 | 805 |
| ShellBags | 2,156 | 1 |
| Windows 시스템 | 1,925 | 1,312 |
| 이메일(PST·ICS 포함) | 1,640 | 22,609 |
| 이벤트 로그 | 919 | 1,764 |
| 클라우드 내보내기 | 667 | 80 |

읽을거리:

- **입력 지문에만 54분**이 든다. 런을 시작하자마자 54분 동안 화면에는 아무 결과도 없다.
- **미디어 이미지 2시간 25분**이 단일 태스크로 가장 길다. 53,007건을 모았지만 그동안 다른 그룹은 멈춰 있다.
- **카카오톡 메모리 분석 1시간 22분에 결과 12건.** hiberfil·pagefile 를 훑는 비용이 산출물과 맞지 않는다. 선택 옵션이어야 한다.
- ShellBags 36분에 1건, 실행 흔적 36분에 0건 — 둘 다 아래 2번 문제로 중간에 끊겼다.

## 이슈

### 1. 증거 식별이 대상 전체를 훑어 런 생성이 막힌다 (해결, PR #97)

`POST /api/runs` 가 60초 안에 응답하지 않았다. `discover_snapshot_candidates` 가 `rglob("*")` 로
C 드라이브 전체를 걷고 있었다. 탐색 항목 예산 5,000개를 둬서 수 초로 줄였다.

### 2. 한 경로를 못 읽으면 수집기 전체가 실패한다 (미해결, 가장 큰 문제)

실패 9건의 내용이 모두 "경로 하나 접근 불가"다. 그 한 건 때문에 그 수집기가 모은 **나머지 전부가 버려진다**.

| 실패한 태스크 | 멈춘 이유 |
|---|---|
| 브라우저(캐시·WebCache 포함) | `/mnt/c/Users/CodexSandboxOffline/AppData/Local/Microsoft/Edge/User Data` 권한 없음 |
| Prefetch | `/mnt/c/Windows/Prefetch` 권한 없음 |
| OS 계정 | `.../CodexSandboxOffline/AppData/Local/Microsoft/Windows/UsrClass.dat` 권한 없음 |
| 실행 흔적(PCA·BAM·Amcache) | `.../CodexSandboxOffline/.../PowerShell/PSReadline` 권한 없음 |
| 최근 파일·LNK | `.../CodexSandboxOffline/AppData/Roaming/Microsoft/Windows/Recent` 권한 없음 |
| Windows 검색 색인 | `/mnt/c/ProgramData/Microsoft/Search/.../Windows.edb` 권한 없음 |
| 메일 클라이언트 | `.../CodexSandboxOffline/AppData/Local/Microsoft/Windows Live Mail` 권한 없음 |
| 카카오톡 (Windows) | `.../Daeryun/AppData/Local/Packages/Microsoft.LockApp_...` 권한 없음 |
| 원격 접속 | `[Errno 5] Input/output error` (파일 하나) |

브라우저 수집 결과는 **0건**이다. 이 PC 에는 실제 브라우저 기록이 많은데, 쓰지 않는 다른 사용자 프로필
하나가 ACL 로 막혀 있다는 이유로 전부 날아갔다. 라이브 윈도우에서 다른 사용자 프로필과
`C:\Windows\Prefetch`, `Windows.edb` 가 막히는 것은 예외가 아니라 정상이다.

고칠 방향: 경로 단위로 `PermissionError`·`OSError` 를 삼키고 "못 읽은 경로" 목록으로 기록한 뒤 계속한다.
태스크는 `partial` 로 끝내고, 못 읽은 경로 수를 처리 문제에 올린다. 지금처럼 태스크 전체를 실패시키지 않는다.

### 3. 라이브 시스템에서 잠긴 파일은 기록으로 남아야 한다

레지스트리 하이브·이벤트 로그·검색 색인은 윈도우가 쥐고 있어 라이브에서는 못 읽는 것이 많다.
지금은 그냥 실패로만 남는다. "잠겨 있어 못 읽음(볼륨 섀도우 복사본에서 읽어야 함)"과
"권한 없음"과 "손상"은 분석관에게 뜻이 전혀 다르다. 세 가지를 구분해 적어야 한다.

### 4. 순차 실행이라 긴 태스크 하나가 전체를 붙잡는다

미디어 이미지 2시간 25분, 카카오톡 메모리 1시간 22분 동안 다른 그룹은 대기 상태다.
무거운 태스크(미디어, 메모리 카빙)를 기본에서 빼거나 뒤로 미루면 첫 결과가 훨씬 빨리 나온다.

### 5. 파싱 잡음

- 이벤트 로그: XML 11건이 `not well-formed` 로 깨졌다. 로그 이름이 아니라 앱 리소스 XML
  (`CalendarEventColorPickerDropdownView.xml`)을 이벤트 로그로 읽으려 했다. 대상 선별이 느슨하다.
- 미디어 플레이어: 빈 사용자 프로필의 `NTUSER.DAT` 를 하이브로 읽으려다 "regf 아님" 3건.
- AI 에이전트 수집기(claude-code 24건, omp-pi 8건): `line-size-limit` 로 긴 줄을 건너뛴다.
  건너뛴 줄 수가 아니라 건너뛴 사실만 남아 재현이 어렵다.

## 재현

```bash
rapidtriage web --host 127.0.0.1 --port 8766 --token <토큰>
curl -X POST -H "X-RapidTriage-Token: <토큰>" -H "Content-Type: application/json" \
  -d '{"root":"/mnt/c","mode":"seizure","output_dir":"/mnt/e/rapid-cases/c-drive","read_only":true,"extract":false,"wait":false}' \
  http://127.0.0.1:8766/api/runs
```

진행 상황은 출력 폴더의 `rapidtriage-run-progress.json` 에 그대로 남는다. 위 표는 그 파일에서 뽑았다.

## 다음

1. 이슈 2(경로 하나로 수집기 전체 실패)를 먼저 고친다. 라이브 윈도우에서는 거의 모든 수집기가 이 상황을 만난다.
2. 이슈 3(잠김·권한·손상 구분)과 5(대상 선별)를 같이 다룬다.
3. 런이 끝나면 전체 소요 시간과 파일 인벤토리·타임라인 단계 수치를 이 문서에 덧붙인다.
