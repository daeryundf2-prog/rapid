# Rapid 수집 속도 2차 — 제공자 재순회와 파일 헤드 통합 (lane speed-th2)

작성 2026-12-05, 같은 날 review 후속으로 갱신. 워크트리
`/Users/shinyoohag/omp-dori-sandbox/work/speed-ds2`.
PR #257(`speed/ds-io2`)의 코드 커밋은 `f0251c26`, `435ca297`, `f48f84d7`(§7-4 되돌림),
`8d8f1c91`(리뷰 P2-2·P3-2·P3-3 수정), `5eb26785`(주석), `bdfbacb0`(리뷰 P1-1 수정)이고,
푸시 전 로컬 head는 `bdfbacb0`이다(`origin/speed/ds-io2`는 아직 `5eb26785`).
이 보고서는 그 위의 커밋 `f478d6e0`·`e37514d4`(`origin/speed/ds-io2-report` 계열)에 담겼고,
이번 갱신 커밋도 같은 브랜치에 있다.
코퍼스 `/Users/shinyoohag/omp-dori-sandbox/work/moonshot-corpus/tree`
(100,023 파일, 243 디렉터리, 논리 645,893,272 B — 1차와 같은 트리).
실행 조건: `--mode fraud`, Python 3.12.12(`work/codex/rvf-254/.venv`), Rust 모듈 없음,
컬렉션 인덱스 기본값(꺼짐) = 제품 기본 경로, `RAPIDTRIAGE_NO_BROWSER=1`, `PYTHONDONTWRITEBYTECODE=1`.
계측 `tools/perf/run_io.py`(main에 있음), 비교 `tools/perf/compare-trees.py`, atime 고정
`tools/perf/freeze-atimes.py` — 뒤 둘은 1차 헬퍼라 이 워크트리에만 복사했다(커밋 안 함).
무거운 실행은 모두 `/Users/shinyoohag/omp-dori-sandbox/work/codex/bin/flock /tmp/saessak-rapid-suite.lock`로 감쌌다.

---

## 1. 결과 요약

§7-1(`files` 단계 이중 open 통합)은 리뷰 수정 뒤에도 남아 PR의 성과다. §7-4(KakaoTalk finder
재순회)는 리뷰 P2-1·P3-1 뒤 `f48f84d7`에서 되돌렸으므로(§2) 최종 코드의 성과가 아니다.
아래는 base `cdf5acbe`와 최종 head `5eb26785`의 전체 코퍼스 결정적 카운터다(P1-1 수정
`bdfbacb0`은 정상 경로의 open 수를 바꾸지 않는다 — §3).

| 지표 | cdf5acbe (2차 시작) | 최종 head `5eb26785` | 시작 대비 |
|---|---|---|---|
| open 시도 전체 | 418,958 | 326,956 | **−92,002 (−22.0%)** |
| 그중 증거 경로 open | 417,370 | 325,365 | **−92,005 (−22.0%)** |
| 반복 open(같은 경로 재open) | 318,230 | 226,228 | −92,002 |
| `files` 단계 증거 open | 192,228 | **100,223** | **−92,005 (−47.9%)** |
| `artifacts` 단계 증거 open | 217,143 | 217,143 | 0 |
| `docs` / `fingerprint` 증거 open | 3,001 / 4,998 | 3,001 / 4,998 | 0 / 0 |
| `open_paths_distinct` | 100,726 | 100,726 | 0 |
| Python 읽기(바이트) | 5,192,909,106 | 5,191,446,056 | −1,463,050 (−0.03%) |
| `os.scandir` | 4,750 | 4,782 | +32 |
| `os.stat` | 358,252 | 358,254 | +2 |
| `os.lstat` | 452,060 | 452,070 | +10 |
| 벽 초 / CPU 초 | 419.2 / 386.6 | 393.0 / 369.9 | 참고용 |

- 증거에서 파생된 필드(카테고리·시그니처·해시·중복 그룹·후보/inventory 행)는 base와
  최종 head가 하나도 다르지 않다(§2·§3 동등성, §5).
- scandir가 base 수준(4,750 → 4,782)으로 돌아온 것은 §7-4 되돌림의 대가다. 공유 스냅샷의
  −2,900 scandir은 `rglob`의 행 집합을 바꾸지 않고는 유지할 수 없다는 것이 리뷰 결론이다.
- 읽기 바이트가 1.46 MB 줄어든다: 모호 확장자 파일마다 probe 16 B + signature 4 KiB 대신
  한 번의 4 KiB read가 되기 때문이다(약 92,000 × 16 B).
- HDD 추정(1차와 같은 모델: open 횟수 × 10 ms + 논리 입력 645,893,272 B / 150 MB/s):
  4,194 s → 3,274 s **(−920 s, −22.0%)**.

각 항목은 §7-1을 `f0251c26` → `435ca297`(전/후), §7-4를 `cdf5acbe` → `f0251c26`(전/후)로
쟀고, 같은 코드 대조 쌍(각 쌍의 after를 같은 조건에서 다시 실행)에서 `open_attempts_evidence`가
**정확히 재현**됐다(±0). 리뷰 수정(`8d8f1c91`) 뒤 base `cdf5acbe`를 두 번 다시 돌려
`open_attempts_evidence` 417,370·`files` 단계 192,228·scandir 4,750이 정확히 재현됨도
확인했다(§5). 벽 초는 이 장비에서 지표가 아니다(같은 코드가 437.8 s부터 595.2 s까지 나왔고,
계측 중 다른 레인이 전체 테스트 스위트를 돌리고 있었다).

**리뷰 후속(2026-12-05).** 독립 리뷰 rvf-257이 §7-4와 §7-1의 P2/P3를 지적했고, 수정 레인
fix-257(`speed/ds-io2-fix1`, `FIX-REPORT.md`)이 반영했다. §7-4의 KakaoTalk finder 교체는
`root.rglob`으로 되돌렸다 — 공유 스냅샷은 루트 밖 파일 링크, `rapidtriage-run*` 폴더 안 파일,
walk 뒤 생긴 파일을 빼서 `rglob`과 다른 경로 집합을 돌려준다(P2-1, P3-1). §7-1은 매직 탐침이
필요한 확장자에서만 walk 중 헤드를 읽고(P2-2), PE `e_lfanew` seek를 한 open 안에 유지하도록
(P3-3) 좁혔다. 재리뷰 rvf-257b가 §7-1의 읽기 실패 경로(P1-1)와 리터럴 링크 회귀 테스트
(P3-2)를 더 지적했고, `bdfbacb0`이 실패 경로를 base 의미로 되돌렸다 — 정상 경로의 open 수는
그대로다(§3).

**1차 표와 절대값을 비교하지 않는다.** 1차 계측은 `bd68f7bd`(리뷰 수정 커밋 2개 이전)와
`uv run --no-project` 인터프리터였고, 이번은 `cdf5acbe`(리뷰 수정 포함)와 `rvf-254/.venv`다.
실제로 두 실행의 차이는 제가 건드리지 않은 번들에 몰려 있다(예: `artifacts|media-image` open
35,009 → 25,009, `artifacts|kakaotalk-memory` lstat 195,159 → 51). 1차와 같은 인터프리터
(`uv run --offline --no-project --python 3.12 ...`)로 현재 코퍼스에서 kakaotalk-memory
제공자만 따로 재보니 근거 open이 여전히 5회(1차 표는 5,008회)여서, 원인은 인터프리터가 아니라
1차가 계측한 코퍼스·도구 상태 쪽이다. 그래서 이 보고서의 판단은 **이 워크트리 안의 쌍 비교**에
둔다.

---

## 2. §7-4 제공자 재순회 (커밋 `f0251c26`, 이후 `f48f84d7`에서 되돌림)

**이 항목은 최종 PR 코드에 없다.** 리뷰 rvf-257의 P2-1·P3-1이 공유 스냅샷이 `rglob`과 다른 행
집합을 준다는 것을 보였고(루트 밖 파일 링크, `rapidtriage-run*` 폴더 안 파일, walk 뒤 생긴
파일이 빠진다), 수정 커밋 `f48f84d7`이 네 finder와 `profile.dat` 조회를 `root.rglob`으로
되돌렸다. 최종 head의 `kakaotalk.py`는 base `cdf5acbe`와 diff가 0줄이고, scandir는 base
수준(4,750 → 4,782)이다. 아래 값은 되돌림 전 `f0251c26`에서의 계측이다.

### 변경 (되돌림 전)

`kakaotalk-memory` 제공자가 패턴 6개에 대해 파일마다 `root.rglob(...)`로 근거 트리 전체를 다시
순회했다(`find_kakaotalk_key_store_files` ×2, `find_chatlog_databases` ×2,
`find_kakaotalk_edb_databases`, `profile.dat` 조회 ×2). 100,023 파일 코퍼스에서 제공자 하나가
디렉터리 243개를 **2,929회** 나열했다.

네 finder를 `rapidtriage/core/files.py::iter_evidence_paths(root, pattern)`로 바꿨다. 이 함수는
실행 범위 근거 캐시가 이미 걸어 둔 스냅샷 한 번에서 같은 패턴 일치 경로를 돌려주고
(`_cached_evidence_paths`), 다른 수집기 순회와 같이 실행 산출물 폴더를 가지치기한다.

브리프의 원문 항목(`kakaotalk_memory.is_near_kakaotalk_evidence`의 파일별
`path.parent.iterdir()` 메모이제이션)은 **이 코퍼스에서 실행되지 않는다**: 원시 덤프 접미사
(`.dmp`/`.dump`/`.raw`/`.mem`) 파일이 0개라 `classify_raw_dump`가 호출되지 않고, 3.12의
`pathlib.Path.iterdir()`는 `os.scandir`가 아니라 `os.listdir`라 이 계측의 syscall도 아니다.
그래서 같은 항목의 실측 비용인 rglob 재순회를 공유 스냅샷으로 바꿨다 — 브리프가 허용한
"공유 스냅샷 walk" 경로다.

### 카운터 (되돌림 전 커밋의 전/후, 전체 코퍼스)

| 단계 | open 전/후 | 증거 open 전/후 | scandir 전/후 | stat 전/후 | lstat 전/후 | 읽기 MB 전/후 |
|---|---|---|---|---|---|---|
| artifacts | 217,642/217,648 | 217,143/217,143 | **4,034/1,106** | 281,662/281,627 | 267,318/267,318 | 2,017.3/2,017.3 |
| files | 192,238/192,237 | 192,228/192,228 | 244/244 | 24,070/24,054 | 175,940/175,940 | 107.4/107.4 |
| 합계 | 419,008/419,010 | 417,370/417,370 | **4,750/1,844** | 358,424/358,354 | 456,732/456,742 | 5,195.9/5,195.9 |

제공자별: `artifacts|kakaotalk-memory` scandir **2,929 → 1** (남은 1은 임시 디렉터리 정리의
`os.walk`). 남은 artifacts 단계 scandir는 다른 제공자들이 **각자 한 번씩** 하는 walk다:
`windows-os-account` 732 = 488(공유 스냅샷을 만드는 최초 호출) + 244(`sorted_evidence_files`
최초 채우기), `recent-files` 195, `macos-unified-log` 170. `recent-files`는 `rglob("*.lnk")`를
부분 루트에서 2회 직접 돌려 스냅샷을 우회한다(제공자 단독 실측). `iter_evidence_paths`로 바꾸면
줄지만 실행 산출물 가지치기·링크 가드라는 의미 변화가 붙고, 얻는 것은 이 단계 syscall의 0.3%
미만이라 "equally simple"에 해당하지 않는다고 보고 손대지 않았다.

### 동등성

방법: 같은 절대 출력 경로(`output/io2-run`), 같은 코퍼스, 실행 사이 atime 고정.
(A) `cdf5acbe` vs `f0251c26`, (B) `f0251c26`을 같은 조건에서 두 번(대조군).
`compare-trees.py`가 다른 파일과 **모든** 다른 필드 경로를 나열한다.

두 쌍 모두 다른 파일은 **같은 9개**이고 파일 집합이 동일하다(only_left/only_right 0):
`artifacts/rapidtriage-artifacts-browser.json`(+`.jsonl`), `rapidtriage-case.db`,
`rapidtriage-files.json`, `rapidtriage-run-audit.json`, `rapidtriage-run-checkpoints.json`,
`rapidtriage-run-progress.json`, `rapidtriage-run-summary.json`,
`rapidtriage-sqlite-fts-optimization.json` — 1차 보고서와 같은 집합이다.

(A)만의 추가 필드 경로는 정확히 1개다: `rapidtriage-run-audit.json`의
`.provenance.options.tool_build.package_source_sha256`(바뀐 소스의 다이제스트). (B) 대조군에는
그 필드가 없다(같은 코드). 그 밖의 모든 필드 경로 집합은 (A)·(B)가 **완전히 동일**하다:
`candidates[*].source_file_atime`, browser 아티팩트의 `artifact_record.artifact_id`와
`details.history[*].sqlite_snapshot.files[*].st_ctime_ns`, 감사 `modified_at`/`sha256`/`size`,
체크포인트·요약·FTS 영수증의 연쇄 해시(`*_hash`, `evidence_refs`, `tracked_outputs`),
`run-progress.json`의 `_owner.pid`, `case_db.size_bytes`.

⇒ 시간·신원 파생 필드를 제외하면 §7-4는 산출물을 바꾸지 않는다. 이 코퍼스에는 실행 산출물
폴더 안이나 근거 루트 밖으로 나가는 링크가 없어 `iter_evidence_paths`의 가지치기·링크 가드가
매치 집합을 바꾸지 않는다(가지치기는 `test_run_output_directory_is_not_searched`가 고정한다).

⇒ 이 동등성 쌍이 통과한 것은 이 코퍼스에 루트 밖 파일 링크·`rapidtriage-run*` 폴더 안 파일·
walk 뒤 생긴 파일이 없어서다. 리뷰의 합성 fixture에서는 `rglob`과 행 집합이 달라졌고, 그래서
`f48f84d7`이 되돌렸다. `tests/test_kakaotalk_rglob_finders.py`가 최종 `rglob` 행 집합을 고정한다
(base `cdf5acbe`에서 3 passed, 되돌림 전 `435ca297`에서 3 failed).

---

## 3. §7-1 `files` 단계 이중 open 통합 (커밋 `435ca297`, `8d8f1c91`·`bdfbacb0` 수정)

### 변경

증거 파일 1개가 `files` 단계에서 두 번 열렸다: (1) `classify_file_categories`의 카테고리 매직
탐침(모호/미지 확장자, 코퍼스 `.bin` 92,000개 → 16바이트 읽기), (2) `apply_file_signature_profile`
의 서명 헤드 읽기(건너뛰기가 아닌 모든 파일 → 4,096바이트). 100,023 파일 코퍼스(제품 fraud
카테고리)에서 이 두 경로가 **192,228회** 열었다.

`rapidtriage/core/files.py`에 `scan_file_head`를 넣어 **한 번의 앞부분 읽기로 두 결과를 모두**
만든다:
- 매직: `category_magic_from_head`(기존 `probe_category_magic`의 판정을 그대로 함수로 뺀 것)이
  같은 바이트에서 카테고리 매직을 계산한다. PE는 16바이트 창을 넘으면 같은 open에서 seek하고,
  4 KiB 창을 넘으면 서명 4바이트만 다시 읽는다(기존 탐침과 정확히 같은 I/O 모양).
- 서명: `signature_scan_from_head`가 같은 바이트로 `file-signature-mismatch` 판정
  (status·detected·expected·risk_flags와 검사/건너뜀/빈 파일/읽기 오류 집계)을 만든다.
  판정 branch 순서와 집계는 기존 `check`와 한 코드만 쓰도록 `apply_file_signature_profile`의
  `check`를 `tally(SignatureScan)` 구조로 바꿨다(동작 변화 없음).

`scan_file_candidates`는 `signature_sink`(path → `SignatureScan`)를 채우고
`apply_file_signature_profile`은 `precomputed=sink`로 그 결과를 쓰며 **다시 읽지 않는다**.
4 KiB 헤드를 파일별로 기억하는 방식은 코퍼스에서 377 MB이라 쓰지 않았다 — 남기는 것은 판정
결과뿐이다.

**리뷰 수정(P2-2, 커밋 `8d8f1c91`).** 처음 판은 `signature_sink`가 있으면 확장자와 무관하게
모든 파일에 `scan_file_head`를 불렀다. 그래서 inventory가 꺼진 좁은 호출(CLI `files --category`,
timeline, incremental delta)이 base가 열지 않던 파일을 4 KiB 읽었고(atime까지 옮긴다), 동일 크기
중복 해시 대상은 walk와 해시용 결합 읽기에서 두 번 열렸다. 지금은 매직 탐침이 필요한 확장자
(`MAGIC_PROBE_EXTENSIONS` 또는 미지 확장자)에서만 walk 중 헤드를 읽고, 알려진 확장자는
sink에 넣지 않아 서명 패스가 base대로 읽는다.

**리뷰 수정(P3-3, 같은 커밋).** `read_current_head` 재호출 대신 `open_content` 한 open으로
읽고 그 handle을 `category_magic_from_head`에 넘겨, `e_lfanew`가 4 KiB 창 밖이어도 파일을 다시
열지 않는다(리뷰의 P3-3).

**재리뷰 수정(P1-1, 커밋 `bdfbacb0`).** 병합 read의 실패를 하나의 `try`로 묶으면서 읽기 실패의
의미가 base와 달라졌다. base는 탐침(16 B)과 서명 헤드(4 KiB)를 서로 다른 open으로 읽었으므로
(a) 16 B 뒤·4 KiB 안의 EIO는 탐침 매직을 남기고 서명만 read-error가 되며, (b) `e_lfanew`(4 KiB
밖)의 EIO는 서명을 head 바이트 그대로 남긴다. 이제 `scan_file_head`가 (b)의 seek 실패는 매직만
잃고(내부 `except OSError`), read 자체가 실패하면 open이 성공했을 때만 base처럼 탐침을 다시
읽는다. open이 아예 실패하면 base의 탐침도 같은 이유로 실패하므로 재시도를 하지 않아 open 수가
base를 넘지 않는다. 정상(읽기 성공) 경로의 open 수는 변하지 않는다.

**리뷰 수정(P3-2, 같은 커밋).** Python <3.12의 리터럴 패턴 캐시 분기
(`_literal_matches_like_pathlib`)가 `directory / pattern`마다 실행 산출물 가지치기와
`RootLinkGuard`를 적용하도록 고쳐, 캐시 on/off가 같은 행 집합을 준다. base의 캐시 분기는 루트
밖으로 나가는 파일 링크를 포함했다(3.10/3.11 한정, 3.12는 이 분기를 쓰지 않는다). 회귀 테스트
`test_cached_literal_pattern_drops_an_out_of_root_link`는 fixture의 `Users/c`에 루트 안 파일을
하나 두어야 base에서 실패한다(재리뷰 P3-2가 이 사실을 지적했다).

**게이트**: 컬렉션 인덱스가 있으면(인덱스는 이미 메모리 스냅샷에서 헤드를 답한다) 또는
known-good 피드 인자가 있으면(피드가 후보 전체를 해시한다) 통합 경로를 쓰지 않고 1차 코드
그대로 돈다. 알려진 확장자의 동일 크기 중복 후보는 walk에서 헤드를 읽지 않으므로(P2-2)
그 파일들은 1차의 결합 읽기(`hash_cache.read_head_and_hashes`)로 해시된다 — 1차의 해시 결합은
유지된다.

### 카운터 (전/후, 전체 코퍼스)

| 지표 | cdf5acbe | 최종 head `5eb26785` | delta |
|---|---|---|---|
| `files` 단계 증거 open | 192,228 | **100,223** | **−92,005 (−47.9%)** |
| `artifacts` 단계 증거 open | 217,143 | 217,143 | 0 |
| 증거 경로 open 합계 | 417,370 | 325,365 | −92,005 (−22.0%) |
| open 시도 합계 | 418,958 | 326,956 | −92,002 |
| 반복 open(같은 경로 재open) | 318,230 | 226,228 | −92,002 |
| Python 읽기(바이트) | 5,192,909,106 | 5,191,446,056 | −1,463,050 (−0.03%) |

읽기 바이트가 1.46 MB 줄어든다: 모호 확장자 파일마다 probe 16 B + signature 4 KiB 대신 한 번의
4 KiB read가 되기 때문이다(약 92,000 × 16 B). 초기 판(`435ca297`)이 4.2 MB 늘렸던 것은 P2-2
이전에 알려진 확장자의 중복 해시 대상까지 walk에서 읽었기 때문이고, P2-2가 그 open들을 없앴다.

`files` 단계 증거 open은 `tools/perf/run_io.py`의 단계별 카운터로 **192,228 → 100,223**
(−92,005, −47.9%)이다. 합성 fixture에서 `run_files_scan`을 직접 비교하면(리뷰 재현
`files_equivalence.py`·`perf_opens.py`) payload가 base와 `jq -S` 동일하고, 증거 open은
755/546/347/539/519 → 750/541/347/444/449로 전부 base 이하다(§5). 즉 후보·inventory 행의
카테고리와 `file_signature` 판정이 같다.

### 동등성

(A) base `cdf5acbe` vs 최종 head, (B) base `cdf5acbe`를 같은 조건에서 두 번(대조군). 방법은
§7-4와 같다(같은 절대 출력 경로, 같은 코퍼스, 실행 사이 atime 고정, `compare-trees.py`).

(A)에서 다른 파일은 6개다: `rapidtriage-files.json`, `rapidtriage-run-audit.json`,
`rapidtriage-run-checkpoints.json`, `rapidtriage-run-progress.json`,
`rapidtriage-run-summary.json`, `rapidtriage-sqlite-fts-optimization.json`.
`rapidtriage-files.json`은 `SOURCE_FILE_ATIME`(직전 실행이 읽으면서 옮긴 호스트 시각)만 다르고,
나머지는 `package_source_sha256`(코드가 다르므로), 출력 파일의 호스트 mtime, 그 sha/size를
chain한 해시·`_owner.pid`만 다르다. 증거에서 파생된 필드(카테고리·시그니처·해시·중복 그룹·
후보/inventory 행)는 하나도 다르지 않다.

(B) 대조군도 digest 기준 **정확히 같은 6개** 파일에서만 달라진다. ⇒ §7-1은 증거 산출물을
바꾸지 않는다.

---

## 4. §7-5 fingerprint sha256 재사용 — 하지 않음

`build_run_input_fingerprint`는 파일당 sha256을 새로 계산한다(`FINGERPRINT_FILE_LIMIT=5000`,
코퍼스 open 5,003). `files` 단계는 중복 후보 7,998개를 md5/sha1/sha256으로 해시한다.
실측(이 워크트리의 전/후 산출물 `rapidtriage-run-fingerprint.json` × `rapidtriage-files.json`):
지문이 해시한 5,000개 파일과 후보의 해시 대상 7,998개의 **교집합이 0개**다(지문은 walk 순서 앞
5,000개, 해시 대상은 별도 무리). 즉 재사용으로 줄어드는 open은 0회이고, 해시 캐시 회계
(스테일 정리·hit/miss·이벤트 순서)를 건드릴 위험만 남는다 — "trivially safe"가 아니라 하지 않았다.

---

## 5. 검증한 것 / 하지 않은 것

한 것:
- 전체 코퍼스 계측: §7-4 전/후 + 대조(3회), §7-1 전/후 + 대조(3회), 리뷰 수정 뒤 base 2회 +
  최종 head 1회(§3 동등성; base 두 번의 결정적 카운터가 정확히 재현됐다). 각 쌍의
  `compare-trees.py`로 129개 출력 파일의 전 필드 비교와 필드 경로 집합 비교(A vs B).
- 리뷰 재현: `rvf-257-repro` 5종(`kakao_finders.py`, `kakao_inspect.py`,
  `literal_path_py311.py`, `files_equivalence.py`, `perf_opens.py`)과 `rvf-257b-repro` 2종
  (`eio_partial_read.py`, `literal_guard_test_strength.py`)을 base·최종 head 트리에서 다시 돌렸다.
  `kakao_finders`·`kakao_inspect` JSON은 바이트 동일, `perf_opens`는 양쪽 10/120,
  `files_equivalence`는 5개 시나리오 payload가 `jq -S` 동일이고 증거 open은
  755/546/347/539/519 → 750/541/347/444/449로 base 이하, `eio_partial_read`는 기본·카테고리
  한정 호출 모두 base와 바이트 동일이다(§3). `literal_guard_test_strength`·`literal_path_py311`은
  리터럴 캐시가 루트 밖 링크를 제외하는 의도된 차이 하나뿐이다(§3 P3-2, 3.10/3.11 한정).
- 회귀 테스트가 수정 전 코드에서 실제로 실패하는지 확인: EIO 부분 읽기 테스트는
  `5eb26785`에서 실패(1 failed), 리터럴 링크 테스트는 base `cdf5acbe`에서 실패(1 failed).
- 스코프 테스트: `test_collect_files_head_scan`(10) + `test_kakaotalk_rglob_finders`(3) +
  `test_rapidtriage_evidence_path_cache`(14) = 27 passed. 재리뷰 rvf-257b의 영향 모듈 75개
  subset은 914 passed / 14 skipped / 34 xfailed(66.6 s), 이 레인이 같은 취지의 59개 파일 subset
  + `tests/invariants`를 수정 뒤 다시 돌려 825 passed / 11 skipped / 34 xfailed(62.0 s).
- 전체 파이썬 테스트 스위트 `python -m unittest discover -s tests`(리뷰 수정 전): **4345개,
  실패 0**(skipped 174, expected failures 40). 오류 2개는 `tests/test_garden_python.py`의 ruff
  게이트 테스트로, `rvf-254/.venv`에 `ruff` 실행 파일이 없어(`python -m ruff` → `RuffNotFound`)
  나는 환경 오류다. §7-4-only 워크트리(`/tmp/speed-ds2-io1`)에서 같은 2개가 같은 이유로 실패하는
  것을 확인했다 — 변경과 무관.
- `ruff check rapidtriage tests scripts`(ruff 0.16.10), `scripts/check_comments.py --base cdf5acbe`,
  `git diff --check`.

하지 않은 것:
- 외장 HDD 실측(추정 모델만), Windows 실제 볼륨, E01/Ex01 증거, 컬렉션 인덱스 기본값 전환.
- §7-2(pagefile 다중 스캔), §7-3(인덱스 기본값), §7-6(제공자 프로세스 풀), §7-7(parity 비교기
  수정): 브리프대로 메이린 몫.
- `tools/perf/compare-trees.py`·`compare-db.py`·`freeze-atimes.py`: 1차 헬퍼라 이 워크트리에
  복사만 했고 커밋하지 않았다(계측 도구).
- 계측 중 다른 레인의 전체 테스트 스위트가 같은 장비에서 돌았다(공유 장비). 벽 초는 그 영향을
  받지만 결정적 카운터는 아니다(같은 코드 대조 쌍이 이를 증명한다).

---

## 6. 남은 병목과 다음 사람에게

1. `files` 단계는 이제 탐침이 필요한 파일당 1회 연다(192,228 → 100,223). 남은 것은
   (a) 해시 대상의 두 번째 open(1차 결합 읽기), (b) `windows-filesystem`이 같은 4 KiB 헤드를
   다시 읽는 몫(§7-3 컬렉션 인덱스가 푸는 문제), (c) `pagefile.sys` 다중 스캔(§7-2, 메이린).
2. `artifacts` 단계 scandir는 §7-4 되돌림으로 base 수준(최종 4,782, base 4,750; +32는 실행
   간 변동)으로 돌아왔다. base의 내역은 `kakaotalk-memory`의 `rglob` 재순회 2,929 +
   제공자별 walk다: `windows-os-account` 732
   = 488(공유 스냅샷을 만드는 최초 호출) + 244(`sorted_evidence_files` 최초 채우기),
   `recent-files` 195, `macos-unified-log` 170. `recent-files`는 `rglob("*.lnk")`를 부분 루트에서
   2회 직접 돌려 스냅샷을 우회한다(제공자 단독 실측). `iter_evidence_paths`로 바꾸면 줄지만 실행
   산출물 가지치기·링크 가드라는 의미 변화가 붙고, 얻는 것은 이 단계 syscall의 0.3% 미만이라
   "equally simple"에 해당하지 않는다고 보고 손대지 않았다 — 이 판단은 §7-4 되돌림 뒤에도 같다.
3. `is_near_kakaotalk_evidence`의 파일별 `iterdir()` 메모이제이션은 이 코퍼스에서 실행되지
   않는다(원시 덤프 접미사 0개). 실제 코퍼스에 `.dmp`/`.raw`가 있으면 다시 볼 가치가 있다.
4. 측정 원본과 비교 헬퍼는 이 워크트리에만 있고 저장소 트리에는 없다: `output/`은 `.gitignore`
   대상이고(`output/io{1,2}-*.json`, `output/io{1,2}-diff-{A,B}.json`, 페어 스크립트
   `output/io1-pair.sh`·`io2-pair.sh`·`io2-control.sh`), `tools/perf/compare-trees.py`·
   `compare-db.py`·`freeze-atimes.py`는 미추적 파일이다. 트리에서 그대로 재현할 수 있는 것은
   `tools/perf/run_io.py`(main에 있음)로 같은 코퍼스를 다시 계측하는 일뿐이다.
   `io1-pair.sh`의 before 워크트리는 `/private/tmp/speed-ds2-io1`(`f0251c26`의 detached
   worktree)이다. 지워졌다면
   `git worktree add /private/tmp/speed-ds2-io1 f0251c26`으로 다시 만든다.

## 7. 커밋

| SHA | 브랜치 | 내용 |
|---|---|---|
| `f0251c26` | `speed/ds-io2` (PR #257) | §7-4: KakaoTalk finder 4종을 `iter_evidence_paths` 공유 스냅샷으로 — `f48f84d7`에서 되돌림 |
| `435ca297` | `speed/ds-io2` (PR #257) | §7-1: 카테고리 매직과 서명 헤드를 한 번의 open으로 |
| `f478d6e0` | `speed/ds-io2-report` | 이 보고서(`SPEED-REPORT2.md`); `435ca297` 위에 있고 그 사본의 커밋 SHA 오류를 고친 판 |
| `f48f84d7` | `speed/ds-io2` (PR #257) | 리뷰 P2-1·P3-1: KakaoTalk finder를 `root.rglob`으로 되돌림 + `test_kakaotalk_rglob_finders.py` |
| `8d8f1c91` | `speed/ds-io2` (PR #257) | 리뷰 P2-2·P3-2·P3-3: walk 헤드 read 축소, `e_lfanew` 한 open, 리터럴 캐시 링크 가드 |
| `5eb26785` | `speed/ds-io2` (PR #257) | 병합 read 주석 정정(동작 변화 없음) |
| `e37514d4` | `speed/ds-io2-report` | 이 보고서의 사실 정정(커밋 수·브랜치·미추적 계측 도구) |
| `bdfbacb0` | `speed/ds-io2` (PR #257, 로컬 head) | 재리뷰 P1-1·P3-2: 병합 read 실패 경로를 base 의미로, 리터럴 링크 회귀 테스트 강화 |

위 코드 커밋 6개가 PR #257을 이루고 로컬 head는 `bdfbacb0`이다(`origin/speed/ds-io2`는 아직
`5eb26785`). 이 보고서는 `origin/speed/ds-io2-report` 계열(`f478d6e0`, `e37514d4` + 이번 갱신)에
담겼고, 같은 파일의 오류판(`f478d6e0` 시점)이 PR 트리에도 들어 있다 — PR에서 보고서를 빼거나
수정판으로 바꾸는 결정은 리드 몫이다. 문서 자체의 SHA를 적으면 자기참조가 되므로 적지 않는다.
