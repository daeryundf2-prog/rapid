# FIX-257 — PR #257 리뷰 지적 수정 (speed 2차, lane fix-257)

- 워크트리 `/Users/shinyoohag/omp-dori-sandbox/work/speed-fix257`, 브랜치 `speed/ds-io2-fix1`.
  기준 PR head `435ca297`(`origin/speed/ds-io2`), base `cdf5acbe`. 푸시 없음.
- 리뷰 `rvf-257.md`(VERDICT: fix-first)와 재현 스크립트 `rvf-257-repro/`를 그대로 다시 돌렸다.
  base 트리 `/tmp/rvf257-base`(`git archive cdf5acbe`), 수정 전 head 트리 `/tmp/rvf257-head435`
  (`git archive 435ca297`), 수정 트리는 이 워크트리. 합성 데이터만 사용.
- 헤비 실행은 모두 `flock /tmp/saessak-rapid-suite.lock`로 감쌌다. Python은
  `work/codex/rvf-254/.venv/bin/python`(3.12.12), ruff는 `work/moonshot-ds/.venv/bin/ruff`(0.16.10).

## 커밋 (모두 `speed/ds-io2-fix1`, 히스토리 재작성 없음)

| SHA | 내용 |
|---|---|
| `f48f84d7` | P2-1·P3-1: KakaoTalk finder 4종을 `root.rglob`으로 되돌림 + 회귀 테스트, f0251c26의 "same matched paths" 주장 정정 |
| `8d8f1c91` | P2-2: walk 헤드 read를 매직 탐침이 필요한 확장자로 한정 · P3-3: PE `e_lfanew` seek를 한 open 안에 · P3-2: 리터럴 캐시 패턴에 링크 가드·가지치기 · 회귀 테스트 |
| `5eb26785` | 병합 read 주석을 P2-2 이후 동작에 맞춤 (동작 변화 없음) |
| (이 문서 커밋) | `FIX-REPORT.md` 추가 — 브랜치 마지막 커밋 |

## P2-1 · P3-1 — KakaoTalk finder가 base `rglob`과 다른 경로 집합을 돌려줬다

**발견(리뷰).** `f0251c26`이 finder 4종 + `profile.dat` 조회 2곳을 `files.iter_evidence_paths`로
바꿨다. 그 함수는 (a) `rapidtriage-run*` 폴더와 등록된 `mobile-inner`를 가지치기하고, (b) 루트
밖으로 나가는 링크를 `RootLinkGuard`로 제외하며, (c) run 캐시 안에서는 walk 시점 스냅샷·stat
memo로 답한다. 그래서 루트 밖 파일 링크, `rapidtriage-run*` 폴더 안 파일, walk 뒤 생긴 파일이
base의 `rglob` 결과에서 빠졌다. f0251c26의 커밋 메시지는 "same matched paths"라고만 적었다.

**변경.** `rapidtriage/core/kakaotalk.py`를 `cdf5acbe` 상태로 되돌렸다 — 5개 호출부가 다시
`root.rglob(...)`이고, 동등성 근거가 없는 경우를 위한 fallback은 이 형태가 가장 확실하다
(브리프의 "fall back to rglob for that case"). PR 테스트
`tests/test_kakaotalk_tree_paths.py`(스냅샷 wiring 고정)는 그 wiring과 함께 제거하고,
`tests/test_kakaotalk_rglob_finders.py`가 PR 본문이 약속한 행 집합 자체를 고정한다.

**재현 (`kakao_finders.py`, 합성 트리: 루트 밖 파일 링크 3개 + `rapidtriage-run-20250101/` +
walk 뒤 추가/크기 변경 파일).**

| 트리 | scope | key_store | chatlog | edb | profile.dat |
|---|---|---|---|---|---|
| base `cdf5acbe` | no_scope | 4 | 6 | 7 | 2 |
| base | scope_first(캐시 on) | 4 | 6 | 7 | 2 |
| base | scope_after_new_file | 5 | 6 | 7 | 1 |
| head `435ca297` | no_scope | 2 | 4 | 5 | 1 |
| head | scope_first | 2 | 4 | 5 | 1 |
| head | scope_after_new_file | **2** | 4 | 5 | 1 |
| fixed | 위 3개 | base와 동일 | base와 동일 | base와 동일 | base와 동일 |

- 수정 트리는 base와 `kakao_finders.json`이 **바이트 동일**(`diff` 0). head는 3개 scope 모두
  base와 다르고, `scope_after_new_file`에서 walk 뒤 생긴 파일을 세지 않는다(P3-1).
- `kakao_inspect.py`(같은 fixture, `run_kakaotalk_key_store_inspect` summary): base
  `key_store_file_count 5 / parse_error_count 5 / chat_database_count 6`,
  head `3 / 3 / 4`, fixed는 base와 값 동일.
- `literal_path_py311.py`(Python <3.12 분기 흉내)는 P3-2 항목으로 아래에 적는다.

## P2-2 — 알려진 확장자 파일을 walk에서 읽어 open이 늘었다

**발견(리뷰).** `scan_file_candidates.classify_and_build`가 `signature_sink`가 있으면 확장자와
무관하게 모든 파일에 `scan_file_head`를 불렀다. inventory가 꺼진 호출은 base가 열지 않던
증거 파일을 열고(atime 변경), 중복 해시 대상은 walk와 해시용 결합 읽기에서 두 번 열렸다.

**변경.** walk 중 헤드 read를 카테고리 매직 탐침이 필요한 확장자
(`MAGIC_PROBE_EXTENSIONS` 또는 미지 확장자)로 한정했다. 알려진 확장자는 sink에 넣지 않아
서명 패스가 base대로 읽는다. `classify_and_build`는 탐침이 필요할 때만 결과를
`classify_file_categories(magic_probe=...)`로 넘긴다(탐침이 `None`을 돌려준 경우에도 재탐침 없음).

**재현 (`perf_opens.py`, audit hook으로 센 증거 경로 open).**

| 배치 | base `cdf5acbe` | head `435ca297` | fixed |
|---|---|---|---|
| narrow-no-inventory (`.dll` 100 + `.pdf` 10, fraud 카테고리, inventory off) | 10 | 110 | **10** |
| duplicates-inventory (같은 내용 `.jpg` 50쌍 + 단일 20, inventory_all_files) | 120 | 220 | **120** |

**재현 (`files_equivalence.py`, 혼합 fixture, 5개 시나리오 payload + 증거 open).**

| 시나리오 | base open | head open | fixed open | payload |
|---|---|---|---|---|
| default-inventory | 755 | 957 | 750 | base == head == fixed |
| default-no-inventory | 546 | 748 | 541 | base == head == fixed |
| fraud-like-no-inventory | 347 | 559 | 347 | base == head == fixed |
| fraud-like-inventory | 539 | 559 | 444 | base == head == fixed |
| name-filter-inventory | 519 | 534 | 449 | base == head == fixed |

fixed는 5개 시나리오 모두 base 이하이고, `jq -S`로 비교한 payload(base 대비)는
base·head·fixed가 모두 동일하다(변이 필드 제거 후 dict 동등). 즉 모호 확장자 절감은 유지되고
알려진 확장자·중복 대상의 추가 open만 사라졌다.

## P3-3 — PE `e_lfanew`가 4 KiB 창 밖이면 open이 1회 늘었다

**변경.** 병합 read를 `collection_index.read_current_head` 대신 `open_content` 한 open으로
읽고, 같은 handle을 `category_magic_from_head`에 넘겨 PE 서명 4바이트를 그 open 안에서 읽는다.
`category_magic_from_head`의 `path=` 재open 분기는 dead code가 되어 삭제했다.

**재현** (`tests/test_collect_files_head_scan.py::KnownExtensionOpenTests::
test_a_pe_signature_past_the_read_window_is_read_in_one_open` + 리뷰 `files_equivalence.py`의
`pe-ffd`/`pe-2000`/`pe-10000`/`pe-trunc` × 4개 모호 확장자): head `435ca297`는 `.dat` 파일당
2 open(4 KiB read + `e_lfanew` 재open), fixed는 1 open. payload는 세 트리 모두 동일.

## P3-2 — Python <3.12 리터럴 패턴 캐시가 링크 가드를 건너뛰었다

**변경.** `_literal_matches_like_pathlib`가 `directory / pattern`마다 `_relative_has_tool_output_dir`
와 `RootLinkGuard(root).allows(...)`를 적용한다. 캐시 답이 가지치기·가드를 건너뛰지 않으므로
캐시/비캐시가 같은 행 집합이 된다. (정확히는 base의 *버그 있는 캐시 분기*를 uncached walk에
맞춘 것이므로, 3.10/3.11 + 루트 밖 링크 + 리터럴 패턴에서만 base와 의도적으로 달라진다.
3.12에서는 이 분기가 쓰이지 않아 산출물이 base와 같다.)

**재현 (`literal_path_py311.py`, 3.12에서 `<3.12` 분기 흉내).**

| 트리 | cache_off | cache_on |
|---|---|---|
| base `cdf5acbe` | `Users/a/.../users/profile.dat` | 위 + `Users/a/profile.dat` + `Users/c/KakaoTalk/profile.dat`(루트 밖 링크) |
| head `435ca297` | base와 동일 | base와 동일(결함은 PR 이전부터 있음) |
| fixed | cache_off = base와 동일 | 위 + `Users/a/profile.dat` 만 (루트 밖 링크 제외) |

fixed의 `cache_on`은 루트 밖 링크 한 줄만 base와 다르고, 그 줄은 원래 uncached walk가 버리는
행이다(`tests/test_rapidtriage_evidence_path_cache.py::
test_cached_literal_pattern_drops_an_out_of_root_link`가 고정).

## P3-4 — `SPEED-REPORT2.md`의 사실 오류

- 커밋 SHA 오류(`b5e266a9`)와 "세 커밋" 주장: 보고서는 코드 커밋 2개 + 보고서 커밋 1개로
  이루어지고, 보고서를 담은 커밋은 `f478d6e0`(`origin/speed/ds-io2-report`)이며 같은 파일이
  PR head `435ca297`의 트리에도 들어 있다. 이 사실과 브랜치를 표에 명시했다.
- 계측 원본/헬퍼: `output/`은 `.gitignore` 대상이고 `tools/perf/compare-trees.py`·`compare-db.py`·
  `freeze-atimes.py`는 미추적이라 트리에서 재현할 수 없다는 점을 §6-4에 적었다.
- 리뷰 후속(§7-4 되돌림, §7-1 축소) 문단을 §1에 추가했다.
- 이 수정은 워크트리 `/Users/shinyoohag/omp-dori-sandbox/work/speed-ds2`의 보고서에만 반영했다
  (커밋 `e37514d4`, 브랜치 `speed/ds-io2` = `origin/speed/ds-io2-report` 계열). PR 브랜치
  `speed/ds-io2-fix1`에는 보고서를 추가·수정하지 않았다. 다만 PR head `435ca297`의 트리에는
  오류판 `SPEED-REPORT2.md`가 들어 있으므로, PR에서 빼는 결정(삭제 커밋)은 리드 판단이 필요하다.

## 게이트

| 검사 | 결과 |
|---|---|
| 리뷰가 지목한 영향 모듈 75개 파일 unittest (flock 아래) | **835 passed**(skipped 14, expected failures 1), 65.0 s |
| `python -m unittest discover -s tests` (flock 아래, 13m) | **4345 tests**: 오류 2건은 `tests/test_garden_python.py`의 ruff 게이트가 `rvf-254/.venv`에 ruff 실행 파일이 없어 나는 환경 오류(`RuffNotFound`, 보고서 §5와 동일). ruff가 있는 `moonshot-ds/.venv` python으로 같은 파일을 다시 돌려 **8 passed** → 실패 0 |
| `ruff check rapidtriage tests scripts` (0.16.10) | All checks passed |
| `scripts/check_comments.py --base cdf5acbe` | rc 0 (`{"directive-or-notice": 4, "why": 27}`) |
| `vulture rapidtriage tests scripts --min-confidence 80` | 0건 |
| `compileall -q rapidtriage tests scripts` | rc 0 |
| `git diff --check` | 깨끗함 |

## 검증

- 리뷰 재현 5종(`kakao_finders.py`, `kakao_inspect.py`, `literal_path_py311.py`,
  `files_equivalence.py`, `perf_opens.py`)을 base/head/fixed 세 트리에서 다시 돌렸다. 결과는
  위 항목별 표와 같다.
- 회귀 테스트가 수정 전 head에서 실제로 실패하는지 `/tmp/rvf257-head435`(+새 테스트 파일 복사)에서
  확인했다: 신규 테스트 6건 실패(`10 vs 110`, `220 open`, `4 vs 2 open`, profile.dat 스냅샷 호출,
  finder 행 집합, 리터럴 링크).
- 전체 코퍼스 계측(`tools/perf/run_io.py --mode fraud`, 100,023 파일): 아래. base를 두 번
  돌려 같은 코드 대조를 만들었고, 산출물 트리 필드 비교로 수정의 증거/판정 차이가 0임을 확인했다.

재현 산출물(휘발성): `/tmp/fix257-repro/*.json`(리뷰 재현 3트리), `/tmp/fix257-io-base.json`·
`/tmp/fix257-io-base2.json`(base 계측), `/tmp/fix257-io-fix.json`(fixed 계측),
`/tmp/fix257-io-out`(base 산출물 tree), `/tmp/fix257-tree-fix`(fixed 산출물 tree),
`/tmp/fix257-treediff.py`(필드 비교 스크립트).

검증하지 않은 것:
- Windows 실제 볼륨(junction, NTFS 대소문자 무시 + `rglob`), Python 3.10/3.11 실측 — P3-2는
  3.12에서 `<3.12` 분기를 흉내 낸 것뿐이고, 실제 3.11 실행은 하지 않았다.
- 외장 HDD·E01/Ex01 증거·실제 Windows 증거 코퍼스. 계측 코퍼스는 보고서와 같은 합성 트리다.
- 계측 중 다른 레인과 같은 장비를 썼다(벽 초는 참고용, 결정적 카운터는 open 수다).

## 전체 코퍼스 카운터

`tools/perf/run_io.py --mode fraud`, 코퍼스 `moonshot-corpus/tree`(100,023 파일), 같은 출력
경로 `/tmp/fix257-io-out`, `flock` 아래에서 base `cdf5acbe`와 수정 head를 순서대로 돌렸다.
base를 두 번(bg_3, bg_6) 돌려 증거 open 417,370·scandir 4,750·files 단계 192,228이 두 번 모두
보고서의 `cdf5acbe` 값과 **정확히 같음**을 확인했다(표는 산출물 트리를 남긴 bg_6 실행).

| 지표 | base `cdf5acbe` | fixed `5eb26785` | delta |
|---|---|---|---|
| open 시도 전체 | 418,958 | 326,956 | **−92,002 (−22.0%)** |
| 증거 경로 open | 417,370 | 325,365 | **−92,005 (−22.0%)** |
| 반복 open(같은 경로 재open) | 318,230 | 226,228 | −92,002 |
| `os.scandir` | 4,750 | 4,782 | +32 |
| `os.stat` | 358,252 | 358,254 | +2 |
| `os.lstat` | 452,060 | 452,070 | +10 |
| Python 읽기(바이트) | 5,192,909,106 | 5,191,446,056 | −1,463,050 (−0.03%) |
| `files` 단계 증거 open | 192,228 | **100,223** | **−92,005 (−47.9%)** |
| `artifacts` 단계 증거 open | 217,143 | 217,143 | 0 |
| `docs` / `fingerprint` 단계 증거 open | 3,001 / 4,998 | 3,001 / 4,998 | 0 / 0 |
| `open_paths_distinct` | 100,726 | 100,726 | 0 |
| 벽 초 / CPU 초 | 419.2 / 386.6 | 393.0 / 369.9 | 참고용 |

- PR head `435ca297`의 `files` 단계는 108,221이었다(보고서). fixed는 그보다 **7,998 더 적다** —
  알려진 확장자 중복 해시 대상(7,998개)을 walk에서 더 이상 읽지 않기 때문이다. 증거 open은
  base보다 −92,005이고, `artifacts`/`docs`/`fingerprint` 단계는 변화가 없다.
- `os.scandir`는 finder 되돌림 때문에 PR head(1,850)에서 base 수준(4,782)으로 돌아온다. 이는
  P2-1의 대가다(스냅샷을 쓰지 않으므로 디렉터리를 다시 나열한다). PR의 −2,900 scandir 절감은
  base `rglob`의 행 집합을 바꾸지 않고는 유지할 수 없다는 것이 리뷰의 결론이다.
- 읽기 바이트는 base보다 1.46 MB 줄었다: 모호 확장자 파일마다 probe 16 B + signature 4 KiB
  대신 한 번의 4 KiB read가 되기 때문이다(약 92,000 × 16 B).
- 산출물 digest(`output_digests`, 129개): base와 6개 파일에서만 다르다 —
  `rapidtriage-run-audit.json`(체크아웃 소스 `package_source_sha256` 포함),
  `rapidtriage-run-progress.json`(`_owner.pid`), `rapidtriage-run-summary.json`/
  `run-checkpoints.json`/`rapidtriage-sqlite-fts-optimization.json`(감사 출력의 해시 chain),
  `rapidtriage-files.json`(직전 실행이 읽으면서 옮긴 evidence `source_file_atime`). 이 6개는
  보고서 §2가 (A)/(B) 쌍에서 나열한 것의 **부분집합**이다. 아래에 필드 경로 비교를 덧붙인다.

필드 경로 비교(base 실행 산출물 vs fixed 실행 산출물, 같은 절대 출력 경로
`/tmp/fix257-io-out`): 129개 파일 중 JSON 필드 차이가 있는 파일 6개, sqlite case DB 차이 0,
나머지 바이너리 파일 차이 0. 차이 경로는 다음뿐이다.

| 파일 | 차이 경로 | 수 | 성격 |
|---|---|---|---|
| `rapidtriage-files.json` | `candidates[*].source_file_atime`, `inventory[*].source_file_atime` | 5,006 | 직전 실행이 읽으면서 옮긴 evidence atime(호스트 시각) |
| `rapidtriage-run-audit.json` | `integrity.generated_outputs[*].modified_at` | 127 | 출력 파일의 호스트 mtime |
| `rapidtriage-run-audit.json` | `provenance.options.tool_build.package_source_sha256` | 1 | 체크아웃 소스 digest(코드가 다르므로 당연히 다름) |
| `rapidtriage-run-audit.json` | `integrity.generated_outputs[*].sha256`/`size` | 5 | 내용이 달라진 출력(아래 chain 파일들)의 digest·크기 |
| `rapidtriage-run-checkpoints.json` | `*_hash`, `evidence_hash`, `row_hash`, `size_bytes` chain | 135 | 위 digest(소스 sha·출력 sha)를 chain한 값 |
| `rapidtriage-run-summary.json` | `*_hash`, `evidence_refs`, `size_bytes` chain | 45 | 위와 같은 chain |
| `rapidtriage-sqlite-fts-optimization.json` | `*_hash`, `evidence_hash`, `row_hash`, `sha256`, `size_bytes` | 15 | 위와 같은 chain |
| `rapidtriage-run-progress.json` | `_owner.pid` | 1 | 실행 프로세스 pid |

증거에서 파생된 필드(카테고리·시그니처·해시·중복 그룹·후보/inventory 행 자체)는 하나도 다르지
않다. **같은 코드 대조**(base `cdf5acbe`를 두 번: bg_3 vs bg_6)도 digest 기준 **정확히 같은 6개
파일**에서만 달라진다(`['rapidtriage-files.json','rapidtriage-run-audit.json',
'rapidtriage-run-checkpoints.json','rapidtriage-run-progress.json',
'rapidtriage-run-summary.json','rapidtriage-sqlite-fts-optimization.json']`). 따라서
base vs fixed의 차이는 모두 실행 정체성(소스 digest·pid)·호스트 시각(atime/mtime)과 그 chain이며,
수정이 만든 증거/판정 차이는 0이다.

## 다음 사람에게

- PR 브랜치에 남은 `SPEED-REPORT2.md`(오류판) 처리만 리드 결정이 필요하다.
- `speed/ds-io2`(=`origin/speed/ds-io2-report` 계열)에 보고서 수정 커밋 `e37514d4`가 있다.
