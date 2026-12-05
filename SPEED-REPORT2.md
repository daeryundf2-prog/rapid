# Rapid 수집 속도 2차 — 제공자 재순회와 파일 헤드 통합 (lane speed-th2)

작성 2026-12-05. 워크트리 `/Users/shinyoohag/omp-dori-sandbox/work/speed-ds2`.
코드 커밋 2개(`f0251c26`, `435ca297`)는 PR #257 head `435ca297`(`origin/speed/ds-io2`)이고,
이 보고서는 그 위의 커밋 `f478d6e0`(`origin/speed/ds-io2-report`)에 담겼다.
코퍼스 `/Users/shinyoohag/omp-dori-sandbox/work/moonshot-corpus/tree`
(100,023 파일, 243 디렉터리, 논리 645,893,272 B — 1차와 같은 트리).
실행 조건: `--mode fraud`, Python 3.12.12(`work/codex/rvf-254/.venv`), Rust 모듈 없음,
컬렉션 인덱스 기본값(꺼짐) = 제품 기본 경로, `RAPIDTRIAGE_NO_BROWSER=1`, `PYTHONDONTWRITEBYTECODE=1`.
계측 `tools/perf/run_io.py`(main에 있음), 비교 `tools/perf/compare-trees.py`, atime 고정
`tools/perf/freeze-atimes.py` — 뒤 둘은 1차 헬퍼라 이 워크트리에만 복사했다(커밋 안 함).
무거운 실행은 모두 `/Users/shinyoohag/omp-dori-sandbox/work/codex/bin/flock /tmp/saessak-rapid-suite.lock`로 감쌌다.

---

## 1. 결과 요약

두 항목을 각각 커밋했고, 각 커밋마다 **전/후 쌍 + 같은 코드 대조 쌍**을 전체 코퍼스에서 돌렸다.
결정적 카운터:

| 지표 | cdf5acbe (2차 시작) | f0251c26 (§7-4) | 435ca297 (§7-1) | 시작 대비 |
|---|---|---|---|---|
| open 시도 전체 | 419,008 | 419,010 | 334,998 | **−84,010 (−20.1%)** |
| 그중 증거 경로 open | 417,370 | 417,370 | 333,363 | **−84,007 (−20.1%)** |
| 반복 open(같은 경로 재open) | 318,280 | 318,282 | 234,270 | −84,010 |
| `os.scandir` | 4,750 | 1,844 | 1,850 | **−2,900 (−61.1%)** |
| `os.stat` | 358,424 | 358,354 | 358,350 | −74 |
| `os.lstat` | 456,732 | 456,742 | 456,742 | +10 |
| Python 읽기(바이트) | 5,195,940,788 | 5,195,932,737 | 5,200,142,910 | +4.2 MB (+0.08%) |
| `files` 단계 증거 open | 192,228 | 192,228 | **108,221** | **−84,007 (−43.7%)** |
| 벽 초 / CPU 초 | 595.2 / 490.4 | 525.0 / 482.5 | 516.1 / 479.9 | 참고용(아래) |

같은 코드 대조 쌍(각 쌍의 after를 같은 조건에서 다시 실행):

| 쌍 | open 전체 | 증거 open | scandir | stat | lstat |
|---|---|---|---|---|---|
| §7-4 after 재실행 | 419,010 → 418,983 | 417,370 → **417,370** | 1,844 → 1,822 | 358,354 → 358,281 | 456,742 → 456,732 |
| §7-1 after 재실행 | 334,998 → 335,030 | 333,363 → **333,363** | 1,850 → 1,850 | 358,350 → 358,409 | 456,742 → 456,742 |

`open_attempts_evidence`는 같은 코드의 두 실행에서 **정확히 재현**된다(±0). 전체 open과 stat은
heartbeat 스레드·리포트 단계 재읽기 때문에 ±30~80회(=±0.02%) 흔들린다. §7-1의 −84,007은 그
흔들림의 약 1,000배다. 벽 초는 이 장비에서 지표가 아니다(같은 코드가 437.8 s부터 595.2 s까지
나왔고, 계측 중 다른 레인이 전체 테스트 스위트를 돌리고 있었다).

HDD 추정(1차와 같은 모델: 논리 입력 645,893,272 B / 150 MB/s + open 횟수 × 10 ms):
§7-1 전 4,178 s → 후 3,338 s **(−840 s, −20.1%)** (전체 open 기준으로는 4,194 s → 3,354 s).
§7-4는 open이 그대로라 이 모델에서는 변화가 없고, stat/lstat/scandir도 seek로 세는 변형
모델에서만 −29 s다.

**리뷰 후속(2026-12-05).** 독립 리뷰 rvf-257이 §7-4와 §7-1의 P2/P3를 지적했고, 수정 레인
fix-257(`speed/ds-io2-fix1`, `FIX-REPORT.md`)이 반영했다. §7-4의 KakaoTalk finder 교체는
`root.rglob`으로 되돌렸다 — 공유 스냅샷은 루트 밖 파일 링크, `rapidtriage-run*` 폴더 안 파일,
walk 뒤 생긴 파일을 빼서 `rglob`과 다른 경로 집합을 돌려준다(P2-1, P3-1). §7-1은 매직 탐침이
필요한 확장자에서만 walk 중 헤드를 읽고(P2-2), PE `e_lfanew` seek를 한 open 안에 유지하도록
(P3-3) 좁혔다. 위 표의 값은 그 수정 전 `435ca297`의 계측이다.

**1차 표와 절대값을 비교하지 않는다.** 1차 계측은 `bd68f7bd`(리뷰 수정 커밋 2개 이전)와
`uv run --no-project` 인터프리터였고, 이번은 `cdf5acbe`(리뷰 수정 포함)와 `rvf-254/.venv`다.
실제로 두 실행의 차이는 제가 건드리지 않은 번들에 몰려 있다(예: `artifacts|media-image` open
35,009 → 25,009, `artifacts|kakaotalk-memory` lstat 195,159 → 51). 1차와 같은 인터프리터
(`uv run --offline --no-project --python 3.12 ...`)로 현재 코퍼스에서 kakaotalk-memory
제공자만 따로 재보니 근거 open이 여전히 5회(1차 표는 5,008회)여서, 원인은 인터프리터가 아니라
1차가 계측한 코퍼스·도구 상태 쪽이다. 그래서 이 보고서의 판단은 **이 워크트리 안의 쌍 비교**에
둔다.

---

## 2. §7-4 제공자 재순회 (커밋 `f0251c26`)

### 변경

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

### 카운터 (전/후, 전체 코퍼스)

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

---

## 3. §7-1 `files` 단계 이중 open 통합 (커밋 `435ca297`)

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

**게이트**: 컬렉션 인덱스가 있으면(인덱스는 이미 메모리 스냅샷에서 헤드를 답한다) 또는
known-good 피드 인자가 있으면(피드가 후보 전체를 해시한다) 통합 경로를 쓰지 않고 1차 코드
그대로 돈다. 해시 대상(동일 크기 중복 그룹)은 walk 시점에 알 수 없으므로 그 파일들은 1차의 결합
읽기(`hash_cache.read_head_and_hashes`)로 그대로 처리한다 — 1차의 해시 결합은 유지된다.

### 카운터 (전/후, 전체 코퍼스)

| 단계 | open 전/후 | 증거 open 전/후 | scandir 전/후 | stat 전/후 | lstat 전/후 | 읽기 MB 전/후 |
|---|---|---|---|---|---|---|
| files | **192,236/108,229** | **192,228/108,221** | 244/244 | 24,048/24,043 | 175,940/175,940 | 107.4/111.5 |
| artifacts | 217,636/217,644 | 217,143/217,143 | 1,106/1,106 | 281,632/281,633 | 267,318/267,318 | 2,017.3/2,017.3 |
| 합계 | **419,004/334,998** | **417,370/333,363** | 1,822/1,850 | 358,384/358,350 | 456,732/456,742 | 5,195.9/5,200.1 |

읽기 바이트가 4.2 MB 늘어난다: 중복 해시 대상(7,998개, 대부분 작은 파일)은 해시를 위해
4 KiB 헤드를 한 번 더 읽는다(1차 결합 읽기 유지의 대가). open −84,007 대비 무시할 수 있는
증가다(HDD 모델에서 4 MB ≈ 0.03 s vs open ≈ 840 s).

`files` 단계 단독 비교(계측기와 무관하게 `collection_index.open_content` 호출을 센 값,
`run_files_scan` 한 번, fraud 카테고리, 100,023 파일): 헤드 open **192,228 → 108,221**
(−84,007, −43.7%), 시그니처 프로파일·제외 사유·중복 해시 프로파일 동일, 후보 8,012행 +
inventory 92,011행의 `file_signature` **100% 일치**, 지문/중복 통계 동일.

### 동등성

(A) `f0251c26` vs `435ca297`, (B) `435ca297`를 두 번. §7-4와 같은 방법.

두 쌍 모두 다른 파일은 **같은 9개**이고 파일 집합이 동일하다. (A)만의 추가 필드 경로는 §7-4와
마찬가지로 `rapidtriage-run-audit.json`의 `tool_build.package_source_sha256` 1개뿐이고,
그 밖의 필드 경로 집합은 (A)·(B)가 완전히 동일하다(§2 동등성 절의 목록과 같다).

⇒ §7-1은 증거 산출물을 바꾸지 않는다.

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
- 전체 코퍼스 계측 **4회**(§7-4 전/후 + 대조, §7-1 전/후 + 대조). 각 쌍의 `compare-trees.py`로
  129개 출력 파일의 전 필드 비교와 필드 경로 집합 비교(A vs B).
- `run_files_scan` 직접 비교(100,023 파일, fraud 카테고리, `open_content` 호출 계수):
  §3 참조.
- 스코프 테스트 320개 통과: `test_collect_files_head_scan`(신규 6), `test_kakaotalk_tree_paths`
  (신규 7), `test_parser_quality_core`, `test_parser_quality_prefetch_lnk`,
  `test_rapidtriage_hash_cache_combined_read`, `test_rapidtriage_files*`,
  `test_rapidtriage_recovery_kinds`, `test_rapidtriage_stage5_performance`,
  `test_collect_changed_object`, `test_collect_inventory_metadata`, `test_collect_io_errors`,
  `test_collect_paths`, `test_collect_sorted_paths`, `test_collect_hash_tasks`,
  `test_r6_s2_backend_review`, `test_collect_parity`(legacy vs indexed),
  `test_rapidtriage_windows_artifacts_collectors`, `test_rapidtriage_evidence_path_cache`,
  `test_rapidtriage_incremental`, `test_d30_folder_feeds`, `test_d30_approved_files`,
  `test_d14_artefacts`, `test_d16_run`, `test_run_stage_progress`, `test_rapidtriage_web_static`,
  `test_kakaotalk_*`, `test_r2_m2_kakaotalk_outlook`.
- 전체 파이썬 테스트 스위트 `python -m unittest discover -s tests`: **4345개, 실패 0**
  (skipped 174, expected failures 40). 오류 2개는 `tests/test_garden_python.py`의 ruff 게이트
  테스트로, `rvf-254/.venv`에 `ruff` 실행 파일이 없어(`python -m ruff` → `RuffNotFound`) 나는
  환경 오류다. §7-4-only 워크트리(`/tmp/speed-ds2-io1`)에서 같은 2개가 같은 이유로 실패하는 것을
  확인했다 — 변경과 무관.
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

1. `files` 단계는 이제 파일당 1회 연다(192,228 → 108,221). 남은 것은 (a) 해시 대상 7,998건의
   두 번째 open(1차 결합 읽기), (b) `windows-filesystem`이 같은 4 KiB 헤드를 다시 읽는 몫
   (§7-3 컬렉션 인덱스가 푸는 문제), (c) `pagefile.sys` 다중 스캔(§7-2, 메이린).
2. `artifacts` 단계 scandir는 4,034 → 1,106. 남은 1,106 중 488은 공유 스냅샷을 만드는 최초
   호출(`windows-os-account`의 `iter_evidence_paths(root, "*.reg")`), 244는
   `sorted_evidence_files` 최초 채우기, 나머지는 제공자별 자체 walk다(`recent-files` 195는
   `rglob("*.lnk")` 2회를 부분 루트에서 직접 돌린 몫).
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
| `f0251c26` | `speed/ds-io2` (PR #257) | §7-4: KakaoTalk finder 4종을 `iter_evidence_paths` 공유 스냅샷으로 (fix-257에서 되돌림) |
| `435ca297` | `speed/ds-io2` (PR #257 head) | §7-1: 카테고리 매직과 서명 헤드를 한 번의 open으로 |
| `f478d6e0` | `speed/ds-io2-report` | 이 보고서(`SPEED-REPORT2.md`); `435ca297` 위에 있고 그 사본의 커밋 SHA 오류를 고친 판 |

위 코드 커밋 2개가 PR #257 head `435ca297`(`origin/speed/ds-io2`)를 이룬다. 이 보고서는 그 위의
`f478d6e0`(`origin/speed/ds-io2-report`)에 담겼고, 같은 파일이 `435ca297`의 트리에도 들어 있다
(리뷰가 지적한 커밋 SHA 오류를 담은 판). 저장소 루트에 속도 측정 보고서를 두는 관례가 없으면
(1차 `SPEED-REPORT.md`는 트리에 없다) PR에서 빼는 결정은 리드 몫이다. 문서 자체의 SHA를 적으면
자기참조가 되므로 적지 않는다.
