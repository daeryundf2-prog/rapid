# Rapid 수집 속도 — 외장 HDD·입출력 문샷 (lane speed-th)

작성 2026-12-05. 워크트리 `/Users/shinyoohag/omp-dori-sandbox/work/speed-ds`, 브랜치 `speed/ds-io`
(origin/main `3ba662e5`에서 분기). 로컬 커밋만, 푸시 없음.
코퍼스 `/Users/shinyoohag/omp-dori-sandbox/work/moonshot-corpus/tree`
(100,023 파일, 논리 645,893,272 B, 할당 949,796,864 B — 메이린 기준선과 같은 트리).
실행 조건: `--mode fraud --read-only`, Python 3.12, Rust 모듈 없음, `RAPIDTRIAGE_COLLECTION_INDEX=0`
(제품 기본 경로). 계측 도구 `tools/perf/run_io.py`, 비교 도구 `tools/perf/compare-trees.py`·
`tools/perf/compare-db.py`, atime 고정 `tools/perf/freeze-atimes.py`(모두 이 브랜치에 추가).

---

## 1. 결과 요약

결정적 카운터(같은 입력·같은 코드에서 재현됨):

| 지표 | 기준선 (HEAD `3ba662e5`) | 변경 후 (`bd68f7bd`) | 차이 |
|---|---|---|---|
| open 시도 전체 | 436,909 | 433,934 | **−2,975 (−0.7%)** |
| 그중 증거 경로 open | 435,363 | 432,373 | −2,990 |
| `os.stat` | 704,584 | 480,466 | **−224,118 (−31.8%)** |
| `os.lstat` | 1,782,988 | 563,879 | **−1,219,109 (−68.4%)** |
| `os.scandir` 호출 | 5,746 | 5,758 | +12 |
| Python 읽기(바이트) | 5,217,678,481 | 5,215,963,471 | −1.7 MB |
| syscall(open+stat+lstat+scandir) | 2,930,227 | 1,484,037 | **−1,446,190 (−49.4%)** |
| HDD 추정 (open+bytes만) | 4,357.9 s | 4,328.0 s | −29.9 s (−0.7%) |
| HDD 추정 (stat/lstat/scandir도 seek로) | 29,291 s | 14,829 s | **−14,462 s (−49.4%)** |

HDD 추정 = `논리 입력 645,893,272 B / 150 MB/s + open 횟수 × 10 ms`(주인님 지시 모델).
아래 행은 같은 10 ms를 `stat`/`lstat`/`scandir`에도 적용한 변형이다. HDD에서 각 syscall은 seek이므로
두 값을 나란히 둔다. **10분의 1 목표(HDD 436 s)는 달성하지 못했다** — 이유는 §7.

벽 시간은 이 장비에서 지표로 쓸 수 없다(같은 코드로 1.8배 차이):

| 실행 | 코드 | 벽 s | CPU s |
|---|---|---|---|
| 최초 기준선 | HEAD | 424.7 | 389.8 |
| 전/후 쌍의 before | HEAD | 232.7 | 219.6 |
| 전/후 쌍의 after | `bd68f7bd` | 302.1 | 264.1 |
| 같은 코드 대조(after 재실행) | `bd68f7bd` | 268.4 | 255.5 |
| 같은 코드 대조(출력 경로 동일) | `bd68f7bd` | 376.8 | 349.7 |

즉 같은 코드가 232.7 s에서 424.7 s까지 나왔다(pagefile 스캔의 페이지 캐시 상태가 지배).
이 환경에서 벽 초는 ±30~80% 흔들리므로, 이 보고서의 판단은 결정적 카운터에 둔다.

기준선 재현성: 메이린의 계측 기준선(`.git/moonshot-baseline/io.json`)은 증거 open 435,363회,
계측 전체 424.33 s였다. 이 워크트리의 첫 계측 실행은 **증거 open 435,363회**, 424.7 s로 일치한다.
(두 계측 도구는 서로 다른 지점을 세므로 scandir·읽기 단위 수치는 도구 간에 비교하지 않는다.)

---

## 2. 계측 방법 (`tools/perf/run_io.py`)

- `builtins.open`/`io.open`/`os.stat`/`os.lstat`/`os.scandir`를 한 번만 감싸고, 호출을 **단계**
  (`RunProgress.begin_stage`)와 **제공자 스레드 이름**(`rapidtriage-provider-<kind>`)에 귀속한다.
- 열린 스트림은 얇은 프록시로 감싸 `read`/`readline`/`readinto`/이터레이션의 바이트·문자를 센다.
- 중복 open(같은 경로 재open), 단계별 벽·CPU(`time.process_time`)도 기록한다.
- `--trace-stack N`: 모든 계측 호출의 호출 스택 N프레임을 파일:함수:줄로 집계한다(§7의 근거).
- 본체는 `tests.test_collect_parity.run_case`(engine `legacy`)를 그대로 사용: 시계·RSS·부팅 ID를
  고정하고 출력 129개 파일의 sha256과 감사를 함께 만든다.
- 전/후는 **출력 디렉터리 절대 경로를 동일하게** 유지한다(경로 문자열이 해시에 들어가는 필드가
  같아지도록). 코퍼스 atime은 고정값(2035-01-01T00:00:00Z)으로 맞춘다. 단 APFS는 읽으면 atime을
  갱신하고 `os.utime`은 ctime을 갱신하므로, `source_file_atime`과 ctime 파생 값은 같은 코드의 두
  실행에서도 달라진다(§5의 대조 실행이 이를 증명한다).

```sh
python tools/perf/run_io.py --root <corpus>/tree --output output/baseline-run \
  --json output/io-full-after.json --mode fraud --trace-stack 5
python tools/perf/freeze-atimes.py <corpus>/tree   # 두 실행 사이에 같은 atime 값으로
python tools/perf/compare-trees.py <before-dir> <after-dir> --limit 5000
python tools/perf/compare-db.py <before-dir>/rapidtriage-case.db <after-dir>/rapidtriage-case.db
```

---

## 3. 기준선 단계·제공자 (HEAD 1회 계측)

| 단계 | 벽 s | CPU s | open | 증거 open | scandir | stat | lstat | 읽기 MB |
|---|---|---|---|---|---|---|---|---|
| artifacts | 162.9 | | 232,576 | 232,146 | 5,010 | 632,935 | 1,648,655 | 2,033 |
| files | 21.3 | | 195,225 | 195,218 | 244 | 19,011 | 120,860 | 109 |
| persist | 15.8 | | 113 | 0 | 0 | 220 | 851 | 200 |
| indicators | 15.7 | | 49 | 0 | 0 | 196 | 808 | 200 |
| timeline | 4.6 | | 49 | 0 | 0 | 235 | 1,638 | 200 |
| derived | 4.0 | | 62 | 0 | 0 | 143 | 403 | 200 |
| triage-flags | 4.1 | | 74 | 0 | 1 | 142 | 403 | 200 |
| docs | 1.0 | | 3,007 | 3,001 | 244 | 9,009 | 3,266 | 2 |
| fingerprint | 0.6 | | 5,003 | 4,998 | 18 | 5,006 | 30 | 8 |
| report | 0.0 | | 730 | 0 | 228 | 37,572 | 5,595 | 2,063 |
| 합계 | 232.7 | 219.6 | 436,909 | 435,363 | 5,746 | 704,584 | 1,782,988 | 5,218 |

(`report`의 0.0 s는 단계 경계 뒤에 일어난 산출물 재읽기·감사 작성 몫이 마지막 단계 버킷에 붙기
때문이다. `persist`/`timeline`/`indicators` 등의 200 MB는 단계별 산출물 재읽기다.)

증거 open 상위(코퍼스): `files` 195,218 → `windows-filesystem` 100,027 →
`generic-documents` 92,016 → `media-image` 35,009 → `kakaotalk-memory` 5,008 → `fingerprint` 4,998.
읽기 상위: `kakaotalk-windows` 537.1 MB, `eventlog` 536.9 MB, `windows-filesystem` 382.9 MB,
`kakaotalk-memory` 272.7 MB, `memory-volatility` 268.4 MB.

`files` 단계 open 195,225의 구성(부분 코퍼스 trace, 2,000 파일):

| 호출 경로 | open | 해석 |
|---|---|---|
| `files.py:probe_category_magic:2611` ← `classify_file_categories` | 1,839 | 모호한 확장자의 카테고리 판정 매직 탐침 |
| `files.py:check` ← `read_current_head` | 1,996 | 확장자/헤더 서명 검사(파일당 1회) |
| `normalized_text_for_duplicate_candidate` | 60 | 근사 중복 텍스트 |
| `build_duplicate_content_groups` ← `compute_hashes_cached` | 55 | 동일 크기 그룹 해시 |

즉 파일당 두 번 여는 짝은 **카테고리 매직 탐침 + 서명 헤더**이고, 동일 크기 중복 해시는
코퍼스에서 2,990건뿐이다(§7-1).

---

## 4. 적용한 변경 (커밋 `bd68f7bd`)

1. **`files` 단계: 동일 크기 중복 해시를 서명 검사와 같은 open에서.**
   `apply_file_signature_profile`이 `hash_targets`(= `duplicate_hash_targets(visible_candidates)`)를
   받아, 그 파일들은 헤더를 읽은 스트림을 이어서 md5/sha1/sha256까지 계산하고
   `hashes_out`에 넘긴다. `build_duplicate_content_groups`는 그 값을 `hash_cache.store_hashes`로
   기록한다. `store_hashes`는 `compute_hashes_cached`와 **같은 회계**(스테일 정리, hit/miss 카운터,
   캐시 이벤트, 저장 키)를 수행하므로 해시 캐시 매니페스트·이벤트 순서·중복 그룹이 바뀌지 않는다.
   컬렉션 인덱스가 있거나 known-good 피드가 후보를 이미 해시한 실행에서는 이 경로를 쓰지 않는다.
   효과(코퍼스): `files` open 195,225 → 192,237(−2,988), 읽기 -1.7 MB.
2. **`windows-filesystem`: `$MFT`/`$UsnJrnl`이 아닌 경로를 이름으로 먼저 건너뛰고, 레코드마다
   반복하던 `path.resolve()`를 소스 파일당 1회로.**
   `collect_native_ntfs_artifacts`는 이전에 모든 파일에 `is_file()`(stat 1회)와 `path.resolve()`
   (경로 구성요소마다 lstat)를 수행했고, `build_native_mft_record`/`build_native_usn_record`는
   레코드마다 소스 경로를 다시 `resolve()`했다. 소스 파일당 1회 계산한 문자열을 넘긴다.
   효과(코퍼스): `windows-filesystem` stat −221,171, lstat −1,186,229; 전체 stat −224,118,
   lstat −1,219,109.

인덱스 경로(`RAPIDTRIAGE_COLLECTION_INDEX=1`)는 두 변경의 영향을 받지 않는다(변경 1은 인덱스가
없을 때만, 변경 2는 동작이 동일한 이름 선판정).

---

## 5. 동등성 증명 (타이밍·경로 필드 제외)

방법: 같은 절대 출력 경로, 같은 코퍼스, atime 고정. (A) HEAD vs `bd68f7bd`,
(B) **같은 코드로 두 번**(대조군). `tools/perf/compare-trees.py`가 다른 파일과 **모든** 다른 필드
경로를 나열한다. 두 변경(§4의 1·2)은 한 커밋으로 함께 들어갔으므로 결합 상태로 검증했다 —
변경별 단독 검증이 아니다.

부분 코퍼스(2,000 파일): (A)·(B) 모두 다른 파일 6개로 **집합이 같다.** (A)만의 추가 필드는
정확히 1개 — `rapidtriage-run-audit.json`의 `.provenance.options.tool_build.package_source_sha256`
(변경한 소스의 다이제스트). 나머지 차이는 대조군에도 똑같이 있다: `candidates[*].source_file_atime`,
출력 파일 `modified_at`, `run-progress.json`의 `_owner.pid`, 그리고 감사·체크포인트·FTS 영수증의
연쇄 해시(`tracked_outputs` 등).

전체 코퍼스(100,023 파일): (A)에서 다른 파일 9개 — `artifacts/rapidtriage-artifacts-browser.json`
(+`.jsonl`), `rapidtriage-case.db`, `rapidtriage-files.json`, `rapidtriage-run-audit.json`,
`rapidtriage-run-checkpoints.json`, `rapidtriage-run-progress.json`, `rapidtriage-run-summary.json`,
`rapidtriage-sqlite-fts-optimization.json`. (B) 같은 코드 대조는 **같은 9개 파일**에서 달라진다
(only-left/right 0). 파일별로 (A)만의 필드와 (B)만의 필드를 세면:

- (A)만: `tool_build.package_source_sha256` 1개(변경한 소스의 다이제스트).
- (B)만: `run-summary.json`의 `case_db.size_bytes` 1개(SQLite 파일 크기의 실행 간 변동).
- 그 밖의 모든 다른 필드 경로는 (A)·(B)가 **동일한 집합**이다: `candidates[*].source_file_atime`,
  browser 아티팩트의 `artifacts[*].artifact_record.artifact_id`(내용 파생 `artifact-<sha256[:24]>`)와
  `details.history[*].sqlite_snapshot.files[*].st_ctime_ns`, 감사 `modified_at`/`sha256`/`size`,
  체크포인트 `*_hash`/`size_bytes`/`evidence_refs`, 요약·FTS 영수증의 연쇄 해시,
  `run-progress.json`의 `_owner.pid`.

사건 DB는 바이트 동일이 불가능하다(SQLite 내부 배치가 실행마다 달라 A·B 모두에서 달라진다).
대신 행 단위로 비교했다(`tools/perf/compare-db.py`, FTS 가상 테이블 제외 51개 표):

| 쌍 | 다른 표 | 내용 |
|---|---|---|
| (A) before vs after | `artifact` 1행/84,094행, FTS shadow 2개 | 그 1행에서 달라진 열은 `data_blob` 하나(ctime 파생 상세 JSON) |
| (B) after vs after-again | `artifact` 1행/84,094행, FTS shadow 2개, `sqlite_stat1` | 같은 1행, `sqlite_stat1`은 ANALYZE 통계 |

즉 사건 DB는 84,094개 아티팩트 행 중 정확히 1행(브라우저 SQLite 스냅샷, ctime 포함)만 달라지고,
그 원인은 (B)에도 그대로 나타난다. 그 밖의 120개 출력 파일은 바이트 동일이다.

---

## 6. 전체 코퍼스 전/후 (계측)

| 지표 | before | after | 대조(after 재실행, 같은 출력 경로) |
|---|---|---|---|
| 벽 s | 232.7 | 302.1 | 376.8 |
| CPU s | 219.6 | 264.1 | 349.7 |
| open 전체 | 436,909 | 433,934 | 433,947 |
| 증거 open | 435,363 | 432,373 | 432,373 |
| stat | 704,584 | 480,466 | 480,528 |
| lstat | 1,782,988 | 563,879 | 563,879 |
| scandir | 5,746 | 5,758 | 5,758 |
| 읽기(바이트) | 5,217,678,481 | 5,215,963,471 | 5,215,955,267 |
| HDD 추정(open+bytes) | 4,357.9 s | 4,328.0 s | 4,328.2 s |
| HDD 추정(+stat/lstat/scandir) | 29,291 s | 14,829 s | 14,835 s |

단계별: `artifacts` stat 632,935 → 411,764, lstat 1,648,655 → 462,426;
`files` open 195,225 → 192,237, stat 19,011 → 16,051, lstat 120,860 → 87,970.
after와 대조 실행의 차이는 heartbeat 스레드 open 몇 건과 CPU 노이즈뿐이고(open 433,934 vs 433,947,
stat +62, lstat 동일), 벽 시간만 74 s 벌어졌다 — 같은 코드의 실행 간 변동이다.

---

## 7. 남은 병목과 인계 목록 (메이린)

1. **`files` 단계의 이중 open(코퍼스 약 92,000건) — 이번 변경이 건드리지 못한 짝.**
   `classify_file_categories`의 매직 탐침(부분 코퍼스 1,839/2,000)과 서명 검사 헤더(1,996/2,000)가
   같은 파일의 앞부분을 각각 읽는다. 올바른 수정은 두 패스를 **한 번의 open·4 KiB 헤드로 합치는 것**
   (`run_files_scan` + `apply_file_signature_profile`; 후자는 `windows-filesystem`과 공유).
   4 KiB를 파일별로 기억하면 코퍼스에서 377 MB이므로 메모(記事) 방식은 답이 아니다.
   HDD 920 s, SSD에서는 작지만 서명 탐침 자체가 CPU를 쓴다.
2. **pagefile.sys(256 MB) 다중 스캔.** 코퍼스 읽기: `kakaotalk-windows` 537.1 MB +
   `kakaotalk-memory` 272.7 MB + `memory-volatility` 268.4 MB. 부분 코퍼스(2,000 파일 + 같은 256 MB
   pagefile, 트리 267 MB)에서도 이 셋이 1,074 MB를 읽었고 artifacts 단계는 벽 103.7 s / CPU 104.2 s
   (전체 120.1 s)였다. 네 소비자가 한 번의 세그먼트 스트림을 공유하도록 재구성하는 다중 파일
   정확성 작업이 필요하다(Rust memscan으로도 읽기 횟수는 그대로).
3. **단계 사이 4 KiB 헤드 공유.** `windows-filesystem`이 파일당 4 KiB를 읽어 382.9 MB, `files` 서명
   검사가 같은 바이트를 다시 읽는다. 컬렉션 인덱스가 이걸 한다(opt-in, `RAPIDTRIAGE_COLLECTION_INDEX=1`;
   기본값은 Windows parity 승인 대기, 커밋 `3a586009`).
4. **제공자별 트리 재순회.** `kakaotalk-memory`는 `is_near_kakaotalk_evidence`에서 파일마다
   `path.parent.iterdir()`를 호출한다(`rapidtriage/artifacts/kakaotalk_memory.py:210`): 코퍼스·부분
   코퍼스 모두 3,905 scandir(상한 256개 사용). `windows-os-account` 732, `recent-files` 195,
   `macos-unified-log` 244, `report` 228. 공유 스냅샷 walk로 답할 수 있는 호출들이다.
5. **fingerprint 해시 미공유.** `build_run_input_fingerprint`는 파일당 sha256만 계산하고 기본
   상한이 5,000 파일이라 `truncated=true`로 끝난다(코퍼스 open 5,003). `files` 단계는 md5/sha1/sha256을
   따로 계산한다. sha256을 세션 캐시로 넘기면 중복 계산이 준다.
6. **제공자 프로세스 풀(기본값 아님).** `moonshot/ds-collect`의 `RAPIDTRIAGE_PROVIDER_PROCESSES`는
   122.9 s를 냈지만 해시 캐시 hit 카운터 1건이 달라 기본값이 아니다. 워커가 부모 캐시 조회 이력을
   이어받으면 해결된다(기존 문샷 보고서 §3 접근 6).
7. **`tests/test_collect_parity.py:104`의 `cross_revision=True` 비교가 항상 실패한다.**
   감사는 `run_tool_build_identity`가 만든 항목(`selected`/`executed`/`executed_fallback_reason` 추가,
   실행 시 `active` 삭제)을 비교하는데 `run.engine_statuses()`는 그 키가 없는 원시 항목을 돌려준다.
   그래서 `tools/perf/bench_collect.py --baseline-checkout`을 쓸 수 없다. 이 보고서는
   `run_case(..., cross_revision=False)` + 필드 단위 비교로 우회했다(§5).
8. **벽 시간 계측 자체가 이 장비에서 신뢰할 수 없다**(§1: 같은 코드 424.7 s / 232.7 s). 실장비
   HDD 측정은 메이린의 외장 디스크에서 해야 한다. 이 워크트리에서는 결정적 카운터만 쓴다.

---

## 8. 검증한 것 / 하지 않은 것

한 것:
- 계측 기준선 2회(424.7 s / 232.7 s)와 메이린 기준선과의 open 수치 일치 확인.
- 부분 코퍼스 (A) 전/후, (B) 같은 코드 대조 실행 + 전 필드 비교.
- 전체 코퍼스 (A) 전/후, (B) 같은 코드 대조 실행 + 전 필드 비교.
- 스코프 테스트 172개: `tests.test_collect_changed_object`, `test_rapidtriage_files_signature`,
  `test_rapidtriage_files_denisting`, `test_rapidtriage_files`, `test_rapidtriage_recovery_kinds`,
  `test_rapidtriage_stage5_performance`, `test_rapidtriage_windows_artifacts_collectors`,
  `test_collect_parity`(legacy vs indexed Python parity 포함) — 전부 통과.
- `ruff check`, `python -m compileall`, `scripts/check_comments.py`, `git diff --check`.

하지 않은 것:
- 전체 테스트 스위트(1,763개), 프론트엔드/브라우저 검사.
- Windows 실제 볼륨, E01/Ex01 증거, 외장 HDD 실측(추정 모델만).
- 컬렉션 인덱스 기본값 전환(승인 대기), 제공자 프로세스 풀.
