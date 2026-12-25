# 액션 API v1: 콘솔과 AI 에이전트가 함께 쓰는 선택·표시 경로

분석관이 콘솔에서 하는 "이 행 전후를 모두 검토 필요로 표시"와, AI 에이전트에게 맡기는 "A를 분석해라", "B와 관련된 것을 모두 체크/태그해라"는 같은 API를 탄다. 콘솔의 **관련 항목 표시** 대화상자와 **선택 항목 분석** 명령이 이 API를 호출한다.

- 인증: 다른 API와 같은 `X-RapidTriage-Token` 헤더. 사람별 토큰(`RAPIDTRIAGE_TOKENS_FILE`)을 쓰면 에이전트는 `agent:<이름>=<토큰>` 줄의 자기 토큰을 쓴다.
- 카탈로그: `GET /api/actions` (버전, 액션 목록, 선택 형식). 에이전트는 이것부터 읽는다.
- 상한: 한 번에 표시할 수 있는 행은 10,000건. 넘으면 아무것도 바꾸지 않고 422로 이유를 돌려준다.
- 오류: 모두 한국어 `detail`.
- 모르는 칸(`event_types`를 `event_type`으로 쓴 것 등)이나 빈 조건 값(`""`, `[]`, `[" "]`)이 있으면 422로 거절한다. 조건이 빠진 채 더 넓은 행이 선택되지 않게 한다.

## 선택(selection)

`selection`에는 아래 셋 중 **하나만** 넣는다.

| 형식 | 예 | 뜻 |
|---|---|---|
| `rows` | `{"rows": [{"collection": "timeline", "locator": "/events/12"}, {"collection": "artifacts", "kind": "browser", "locator": "/artifacts/3"}]}` | 화면에 보이는 행 그대로(로케이터는 콘솔 URL의 `row=` 값과 같다) |
| `timeline` | `{"timeline": {"from": "2026-04-18T14:00:00+09:00", "to": "2026-04-18T15:00:00+09:00", "contains": "invoice", "event_types": ["file-created"]}}` | 타임라인 시간 범위, 요약·경로·이벤트 유형의 문구, 이벤트 유형. 모두 생략하면 타임라인 전체 |
| `related` | `{"related": {"relation": "time_window", "anchor": {"collection": "timeline", "locator": "/events/12"}, "window_s": 300}}` | 기준 행과 관련된 타임라인 행 |

`related.relation`:

- `time_window`: 기준 시각 ±`window_s`초(기본 300초).
- `same_path`: 경로가 같은 행(대소문자·`/`와 `\` 무시).
- `same_name`: 파일 이름이 같은 행.

기준은 타임라인 행(`anchor`)이거나, 다른 화면의 행이면 그 행의 값(`at`: ISO 시각, `path`: 경로)을 직접 보낸다. `at`에는 오프셋(`Z`, `+09:00`)이 있어야 한다. 기준 시각의 시간대를 알 수 없으면(오프셋 없는 `at`, 시간대 불명인 행) UTC로 추측하지 않고 422로 거절한다. 분석 응답의 `time_range`도 시간대 불명인 행은 빼고 계산한다.

## 분석: `POST /api/runs/{run_id}/actions/select`

아무것도 바꾸지 않는다.

```bash
curl -s -H "X-RapidTriage-Token: $TOKEN" -H "Content-Type: application/json" \
  -d '{"selection": {"related": {"relation": "time_window", "anchor": {"collection": "timeline", "locator": "/events/12"}, "window_s": 600}}, "sample": 5}' \
  http://127.0.0.1:8765/api/runs/$RUN/actions/select
```

응답(요지):

```json
{
  "total": 18, "limit": 10000, "over_limit": false,
  "by_collection": {"timeline": 18},
  "time_range": {"first": "2026-04-18T14:01:07+00:00", "last": "2026-04-18T14:57:58+00:00"},
  "by_source": {"artifacts": 14, "files": 4},
  "by_event_type": {"file-created": 4, "process-execution": 2},
  "top_paths": [{"path": "...", "count": 3}],
  "sample": [{"locator": "/events/12", "timestamp": "...", "event_type": "...", "summary": "..."}]
}
```

## 체크·태그: `POST /api/runs/{run_id}/actions/mark`

```json
{
  "selection": {"related": {"relation": "same_name", "anchor": {"collection": "timeline", "locator": "/events/12"}}},
  "mark": {"status": "needs-review"},
  "dry_run": true,
  "actor": {"kind": "agent", "name": "triage-bot"}
}
```

- `dry_run`은 기본 `true`다. JSON 불리언만 받는다(`"false"`, `0` 같은 값은 422로 거절하고 아무것도 적용하지 않는다). 미리보기 응답은 분석 응답과 같은 건수·분포를 준다. 사람이 확인한 뒤 `false`로 다시 보내 적용한다.
- 분석과 미리보기 응답의 `outputs_id`를 적용 요청에 그대로 보낸다(메모의 `outputs_id`도 같다). 로케이터는 결과 파일 안의 위치라서, 그 사이 같은 폴더를 다시 처리했으면 같은 위치가 다른 행이다. 값이 다르면 409로 거절하고 아무것도 저장하지 않는다. 보내지 않으면 이 확인을 하지 않는다.
- 미리보기도 적용과 같은 검사를 거친다. 적용 때 거절될 요청(`tag_ids`와 다른 표시를 섞은 경우, 런에 없는 행 로케이터, 케이스에 없는 태그 id, 빈 `tag_ids`/`add_tags`만 있는 표시)은 미리보기에서도 같은 상태 코드와 문구로 거절된다. 미리보기는 케이스 DB를 만들지 않는다. 케이스 DB가 아직 없으면 런 출력 행으로 로케이터를 확인한다.
- `mark`에는 `status`(`relevant` 관련 있음, `needs-review` 재검토, `excluded` 제외(보고서에서도 빠짐), `unreviewed` 미검토), `add_tags`(태그 이름 추가), `tag_ids`(케이스 태그 id), `include_in_report`, `note` 중 필요한 것을 넣는다. `tag_ids`는 다른 표시와 함께 보낼 수 없다(검토 일괄 표시와 같은 규칙).
- 적용은 런의 케이스 DB(`POST /api/case-db/review-batch`)를 그대로 쓴다. 케이스 DB가 아직 없으면 콘솔의 첫 표시처럼 만든다.
- `actor.kind = "agent"`이면 검토 이력의 작성자가 `agent:<name>`으로 남는다(이름이 비면 `agent:unnamed`). 사람(`human`)은 서버의 `RAPIDTRIAGE_REVIEWER`, 그것이 없으면 `name`, 그것도 없으면 `local-user`로 남는다. `actor`를 생략하면 이름 없는 사람이다. 행의 이전 작성자를 물려받지 않는다.
- 사람(`human`)의 `name`은 `agent:`로 시작할 수 없다(422). 사람의 표시가 에이전트 표시로 기록되지 않게 막는다.
- 사람별 토큰(`RAPIDTRIAGE_TOKENS_FILE`)이 있으면 토큰이 작성자를 정한다. `agent:` 토큰은 `actor`와 상관없이 그 토큰 이름(예: `agent:triage-bot`)으로 남는다. 사람의 토큰은 `human`이면 그 사람 이름(`name`은 무시), `agent`이면 `agent:<name>@<사람 이름>`으로 남아 누가 돌린 에이전트인지 보인다(표시 이력·감사 기록도 같은 이름). 에이전트 `name`에는 `@`를 쓸 수 없다(422). 응답의 `actor.kind`는 기록된 작성자 기준이다.

적용 응답에는 `updated_count`와 `case_id`가 더해진다. 표시 이력은 `GET /api/runs/{run_id}/review-history?collection=timeline&locator=/events/12`로 본다.

본문에 `memory: {"text": "...", "claim_level"?, "session_ref"?}`를 넣으면 적용할 때 선택 행을 근거로 하는 결정(`decision`) 메모를 표시와 **같은 트랜잭션**에 남긴다(아래 "케이스 메모"). 표시가 실패하면 메모도 없고, 메모가 실패하면 표시도 없다. 미리보기는 메모 문구를 같은 규칙으로 검사만 하고(`memory.would_write`) 아무것도 쓰지 않는다. 선택이 200행을 넘으면 앞 200행만 근거로 두고, 선택식과 전체 건수를 메모 이력(`payload`)에 남긴다. 적용한 태그는 이름이 아니라 id(`tag_ids`)로 남는다. 표시 이력의 각 항목에는 그 판정 버전을 근거로 쓴 메모 ID(`memory_refs`)가 붙는다.

## 케이스 메모: 세션을 이어 가는 분석 메모

여러 세션에 걸친 작업(1일차 USB, 2일차 브라우저, 3일차 보고서)에서 에이전트가 매번 런을 처음부터 다시 찾지 않도록, 찾은 것·정한 것·남은 일을 런 케이스 DB(`<출력 폴더>/rapidtriage-case.db`)에 적어 두고 다음 세션 시작에 짧게 읽는다. 측정(합성 케이스 3세션)에서 프롬프트 토큰이 25–29% 줄었다.

- **메모는 분석 메모(작업 기록)이지 증거가 아니다.** 행의 판정은 검토 표시(`review_mark`)만 정본이다. 메모상 사실(`fact`)은 근거 행의 로케이터와 쓸 당시 행 SHA-256(`core.case.source_row_sha256`, 북마크와 같은 행 해시), 이벤트 유형·시각, 그때의 판정과 판정 버전에 묶인다.
- 종류(`kind`): `fact`(메모상 사실, 근거 행 1개 이상 필수), `decision`(결정), `open_item`(남은 일), `hypothesis`(가설, 보고서에서는 "의심 후보"). `claim_level`: `observed`(관찰), `heuristic`(추정), `analyst-judgement`(분석관 판단). 사실에는 `observed`·`heuristic`만 쓴다(CHARTER의 주장 수준). 해석은 결정이나 가설로 적는다. 생략하면 사실 `observed`, 가설 `heuristic`, 나머지 `analyst-judgement`.
- **고쳐 쓰지 않는다.** 정정은 새 항목의 `supersedes`(이전 항목은 `superseded`), 취소는 `withdraw`(사유 필수)다. 삭제 API는 없다. 테이블은 append-only 트리거로 막혀 있고 상태(`state`)와 닫힌 시각·사람·사유만 바뀐다. 쓰기마다 `audit_event`(`memory.created`, `memory.superseded`, `memory.withdrawn`, `memory.done`, `memory.reopened`, `memory.source-relinked`)가 남아 보고서의 감사 해시체인에 들어간다. `audit_event`도 덮어쓰는 삽입(`INSERT OR REPLACE`)을 거절한다.
- 트리거는 API 경로를 막을 뿐, 케이스 DB 파일에 직접 쓸 수 있는 사람은 트리거부터 지울 수 있다. 그래서 보고서와 `verify`가 메모를 작성 당시 기록과 대조한다: 본문·작성자·작성자 종류·종류·주장 수준·작성 시각·주장하는 시각 범위·세션·대체한 메모·근거 행이 `memory.created` 감사 행과 다르면 `audit-mismatch`, 상태가 메모 이력(`case_memory_event`)으로 설명되지 않으면 `state-unrecorded`, 감사 행만 있고 메모가 없으면 `entry-missing`이다. 막지는 못하고, 감사 행은 그대로 둔 채 메모만 고친 경우를 드러낸다. 메모와 감사 행을 함께 고치면 이 대조로는 보이지 않는다. 그때는 이전에 반출한 보고서의 감사 해시체인과 비교해야 한다.
- 작성자는 표시와 같은 규칙으로 정한다(`actor`, 사람별 토큰이 우선, `agent:<이름>[@사람]`, 이름에 `@` 불가, 사람 이름에 `agent:` 불가).
- 외부 호출이 없다. LLM 요약·외부 임베딩을 쓰지 않는다. 검색은 SQLite FTS5다.

### 세션 시작: `GET /api/runs/{run_id}/memory/brief?budget_tokens=2000`

남은 일 → 결정 → 메모상 사실 → 가설 순으로, 묶음 안에서는 최신순으로 싣는다. 사실에는 근거 행의 로케이터·이벤트 유형·시각을 함께 보여 준다(예: `recent-shortcut-target-created`는 대상 파일 생성 시각이지 열람 시각이 아니다). 예산(기본 2,000, 500–4,000 추정 토큰, 글자당 0.85토큰)을 넘는 항목은 한 줄(`<ID> · 종류 · 앞 60자`)로 줄이고, 그래도 넘으면 `omitted_count`로만 센다. 대체·철회·완료 항목은 수만 센다. 근거 행의 판정이 메모를 쓴 뒤 바뀌었으면 `stale: [{citation_id, locator, was, now, by, at}]`와 텍스트 머리의 경고로 알린다.

응답: `{brief_id, text, estimated_tokens, entries, full_entries, one_line_entries, omitted_count, stale, counts}`. `brief_id`는 항목의 본문·작성 정보·상태와 근거 행의 현재 판정·버전에서 나온다. 같으면 텍스트가 바이트 단위로 같다. 세션 첫 턴에 `text`를 넣고 세션 동안 바꾸지 않으면 프롬프트 캐시가 유지된다. 세션 중간에 바뀐 것만 보려면 `?since=<brief_id>`를 보낸다: `{unchanged, changes_since: [...], text: 변경 알림}`(메모 생성·대체·철회·완료와 근거 행 판정 변경). 판정 변경은 그 브리프 때와 지금의 판정이 다를 때만 싣는다. 근거 행을 다시 표시했어도 판정이 그때와 같으면(예: relevant → excluded → relevant) `brief_id`만 바뀌고 `changes_since`는 비어 있다. `since`가 `brief_id` 형식(`mb-<숫자>-<숫자>-<해시>`, 숫자는 ASCII 18자리까지)이 아니면 422다.

변경 알림의 `text`도 요청한 예산에 맞춘다. `omitted_count`는 텍스트에서 생략한 변경 건수이며, `changes_since`에는 전체 변경 목록을 담는다.

### 보고서 전 재확인: `GET /api/runs/{run_id}/memory/{citation_id}?verify=true`

서버가 근거 행을 런 출력에서 다시 읽어 행마다 `row_check: {status: ok|hash-mismatch|row-missing|unresolved, current: {summary, event_type, row_time, row_sha256}}`와 현재 판정(`verdict_now`, `verdict_changed`)을 준다. `verify.ok`가 거짓이면 `verify.warnings`가 이유다. 메모가 작성 당시 감사 기록과 맞지 않으면 `{type: audit-mismatch|state-unrecorded}`도 들어간다. 보고서에 쓸 사실은 메모를 그대로 옮기지 말고 이 호출로 확인한다. `select`로 다시 찾지 않아도 된다.

### 세션 끝: `POST /api/runs/{run_id}/memory`

```json
{
  "entries": [
    {"kind": "fact", "text": "SanDisk Ultra Fit(S/N 4C53…) 최초 연결 04-20 14:03(현지 시각, 오프셋 없음)",
     "sources": [{"collection": "timeline", "locator": "/events/16825"}]},
    {"kind": "decision", "text": "Logitech 수신기는 일반 주변기기라 표시하지 않음"},
    {"kind": "open_item", "text": "Samsung Flash Drive(04-22) 파일 열람 흔적 확인"},
    {"kind": "fact", "text": "E:\\반출\\고객명단_2026.xlsx 대상 파일 생성 14:09(열람 시각 아님)",
     "sources": [{"collection": "timeline", "locator": "/events/16830"}], "supersedes": "RUN-…-MEM-0004"}
  ],
  "actor": {"kind": "agent", "name": "triage-bot"},
  "session_ref": "2026-12-01-day2"
}
```

- **dry_run 없이 바로 적용한다.** 판정을 바꾸지 않고, 항목은 철회할 수 있기 때문이다(표시의 `dry_run` 기본값과 다른 유일한 예외).
- 근거 행 로케이터는 콘솔 `row=` 값과 같다(`/events/N`은 0부터, 케이스 DB 행 id가 아니다). 런에 없는 행은 `mark`와 같은 상태 코드·문구로 거절한다. 케이스 DB가 없으면 첫 표시처럼 만든다.
- 상한: 한 번에 50건, 항목당 근거 200행, 본문 1,000자(NFC로 저장). 넘으면 422(한국어 `detail`).
- 본문·사유·`session_ref`의 줄바꿈 CRLF는 LF로 저장한다. 그 밖의 제어 문자와 글자 방향 제어 문자(U+202A–U+202E, U+2066–U+2069)는 422다. 공백과 폭 없는 문자만 있으면 빈 본문으로 본다. `valid_from`이 `valid_to`보다 늦으면 422다(오프셋 없는 시각은 UTC로 읽는다). 검색어 `q`에 제어 문자가 있어도 422다.
- 거절 문구 예: "사실(fact)에는 근거 행이 하나 이상 필요합니다.", "철회 사유(reason)를 입력하세요.", 닫힌 항목을 다시 대체·철회하면 409 "이미 닫힌 메모 항목입니다(…)".

### 그 밖의 호출

| id | 호출 | 뜻 |
|---|---|---|
| `memory-search` | `GET /api/runs/{run_id}/memory?q=설계도면&kind=fact&state=active&limit=20` | 3자 이상은 trigram 색인(조사 붙은 낱말도 찾음, SQLite < 3.34는 unicode61), 1–2자는 본문 부분 문자열. `state=all`이면 닫힌 항목까지. 응답의 `search_mode` |
| `memory-withdraw` | `POST …/memory/{citation_id}/withdraw` `{reason, actor}` | 철회(삭제 아님) |
| `memory-done` / `memory-reopen` | `POST …/memory/{citation_id}/done` · `/reopen` `{note?, actor}` | 남은 일 완료·다시 열기 |
| `memory-case` | `GET /api/cases/{case_id}/memory?state=active` | 워크스페이스 케이스에 연결된 런들의 메모를 런별 출처(`run_id`, `run_case_id`)와 함께 합친다. 읽기 전용(쓰기는 런 단위). 케이스 DB를 읽지 못한 런은 그 런의 `error`에 이유를 적고, 나머지 런의 메모는 그대로 싣는다 |

### 보고서와 감사

- 케이스 보고서(`POST /api/runs/{run_id}/case-report`)에 `"include_case_memory": true`를 보내면 끝에 **"부록. 분석 메모(참고)"**가 붙는다. 기본은 빠진다. 부록은 A. 메모상 사실(근거 행 n건), B·C. 분석관 해석(결정, 가설=의심 후보), D. 남은 일로 사실과 해석을 나눈다. 항목마다 작성자(기록된 그대로, 에이전트는 `agent:<이름>[@사람]`), 작성 시각(UTC), 주장 수준, 근거 행(로케이터, 이벤트 유형, 시각, 행 해시 앞 16자, 재확인 결과, 판정)을 적는다. 대체·철회된 항목은 싣지 않고 개수만 적는다. 재확인에서 해시 불일치·행 없음·판정 변경이 나오거나 메모가 감사 기록과 맞지 않으면(위 `audit-mismatch` 등, 숨겨진 항목 포함) "경고"에 적는다.
- 케이스 DB 보고 반출(`POST /api/case-db/report-export`)도 `include_case_memory: true`면 `case_memory`(항목, 닫힌 항목 수, 판정 변경 경고, 같은 부록 markdown)를 준다. 이 경로는 런 출력을 읽지 않으므로 행 해시 재확인은 하지 않는다. 메모의 `memory.*` 감사 행은 옵션과 상관없이 `audit_integrity` 해시체인에 들어간다.
- 재처리(`run --replay-audit`)는 표시처럼 활성 메모를 새 런의 케이스 DB로 옮긴다. 근거 행은 내용으로 다시 찾아 새 로케이터에 잇고(`source-relinked` 이벤트), 못 찾은 행은 `unresolved`로 남긴다(원래 로케이터·해시 유지). 같은 내용의 행이 여러 개면 두 런의 복사본 위치가 같을 때만 그 로케이터를 유지하고, 아니면 `row-ambiguous`로 `unresolved`가 된다. 결과는 `rapidtriage-review-carryover.json`의 `case_memory`에 있다. 옮기지 못한 활성 메모가 하나라도 있으면(케이스 DB 없음, 원본 케이스 모호, 기록 실패) 종료 코드는 1이다. 옮기는 메모도 쓰기 규칙을 다시 거치므로, 지금 규칙에 맞지 않는 이전 메모(글자 방향 제어 문자, 뒤집힌 시각 범위)는 `replay-memory-failed`와 그 사유로 남는다. 원본 폴더가 읽기 전용이어도 메모와 검토 표시를 모두 읽어 옮긴다. 원본 케이스 DB의 표시를 읽지 못하면 `case_db_marks`에 `case-db-marks-unreadable`로 남기고 CLI가 따로 경고한다(표시 0건으로 넘어가지 않는다).

### MCP

Rapid에는 MCP 서버가 없다. 에이전트는 위 HTTP 호출을 그대로 쓴다(`X-RapidTriage-Token` 헤더, 원격 호출 없음). 나중에 얇은 stdio 어댑터를 둔다면 도구는 1:1로 대응한다: `rapid_memory_brief`=`memory-brief`, `rapid_memory_search`=`memory-search`, `rapid_memory_get`=`memory-get`, `rapid_memory_write`=`memory-write`, `rapid_memory_withdraw`=`memory-withdraw`, `rapid_memory_done`=`memory-done`, `rapid_select`=`select`, `rapid_mark`=`mark`.

### 에이전트 작업 순서(권장)

1. 세션 시작: `GET /api/actions` → `GET …/memory/brief`. 브리프 텍스트를 첫 턴에 넣는다.
2. 작업: `select`/`mark`. 표시와 함께 이유를 남길 때는 `mark.memory`.
3. 보고서용 사실: `GET …/memory/{id}?verify=true`로 근거 행을 확인한다.
4. 세션 끝: 찾은 사실(근거 행 포함), 결정, 남은 일을 `POST …/memory`. 틀린 메모는 `supersedes`나 `withdraw`로 고친다.

로컬 임베딩(의미 검색)은 넣지 않았다. 항목이 수천 건을 넘거나 의미 검색이 필요해지면 선택 extra(`rapidtriage[memory-embed]`, 로컬 ONNX 모델, `HF_HUB_OFFLINE=1`)로 `case_memory_vec(entry_id, model, dim, vector)`를 더하는 자리가 `core/case_db/case_memory/` 모듈 설명에 있다.

## 위임 지시를 호출로 옮기는 법

| 지시 | 호출 |
|---|---|
| "4월 18일 14시대를 분석해라" | `select` + `timeline: {from, to}` |
| "이 이벤트 앞뒤 5분을 모두 검토 필요로 체크해라" | `mark` + `related: {relation: time_window, anchor, window_s: 300}` + `mark.status: needs-review`, 먼저 `dry_run: true` |
| "invoice_071.pdf와 관련된 것을 모두 태그해라" | `mark` + `related: {relation: same_name, path: "invoice_071.pdf"}` + `mark.add_tags: ["송금 정황"]` |
| "이 목록(로케이터 여러 개)을 보고서에 넣어라" | `mark` + `rows` + `mark.include_in_report: true` |
| "어제 작업을 이어서 하라" | `memory-brief`로 시작, 끝에 `memory-write` |
| "보고서에 넣을 사실을 근거와 함께 정리하라" | 메모상 사실마다 `memory-get?verify=true`, 보고서는 `case-report` + `include_case_memory: true` |

## 아직 없는 것

- 사람별 토큰 없이 토큰 하나를 쓰면 사람/에이전트를 토큰으로 구분하지 않는다. `actor.kind`는 요청이 밝히는 값이다.
- 묶음 단위 되돌리기가 없다. 되돌리려면 같은 선택으로 이전 상태를 다시 표시한다.
- `related`는 타임라인 행을 모은다. 같은 해시 전파는 기존 `propagate_by_hash`(파일 행)를 쓴다.
