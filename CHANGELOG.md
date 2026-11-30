# Changelog

## Unreleased

### Added

- Console verdict keys (design-viewer-keys F15–F26): R/I/X/B, the batch bar, the row menu and
  the viewer header act on one scope (`reviewScope`: two or more selected rows, else the
  viewer's row) that the status bar names before and announces after; after a verdict the
  list moves on (판정 후 이동: 다음 행 · 다음 미판정 행 · 그대로, in `?` and the palette), and
  `Z` puts the last batch back (status / report flag / tags as they were). J/K work while the
  viewer has focus, Esc in the viewer returns to the same grid row. The status bar shows where
  you are, the verdict scope and the keys usable now (from the command registry); grid
  timings moved behind 진단; at 390 the run status and error count never clip and the timezone
  sits in a menu. Viewer: four verdict buttons with key caps under a full-width title (the
  duplicate status chip is gone), timeline events with a source record open on the record
  (메타) first, modes the row cannot show fold into 쓸 수 없는 보기 n, the hex view fits 16 bytes
  in the default width (character column behind 문자 열 when narrow), a 2px hex cursor and a
  polite cursor read-out with signature/record edges; pivots ±5분 · 같은 대상 · 같은 원본 파일
  have keys Alt+T · Alt+A · Alt+S (`frontend/src/commands/verdict.ts`).
  Review follow-ups (#106): Z sends the version its verdict wrote as `expected_version`, so a
  row another examiner changed since opens the conflict prompt instead of being overwritten
  ("lee가 바꾼 n건은 그대로 둠"; the undo entry is used up either way), and a verdict saved
  through the conflict prompt leaves a Z barrier; the advance after a verdict follows the next
  row by key (no skipped rows on a filtered or status-sorted list); a verdict on a selection
  judges only the rows the list shows ("숨은 선택 n건 제외"); a failed write puts the selection
  and cursor back; "불러온 마지막 행" when the list stopped at unloaded rows; Alt+letter keys
  never fire inside text entry; the hex read-out says "값 0x51"; the timeline 같은 원본 파일
  count uses the list's path rule.
  Z in the review history (#106 re-review): a Z write sends `undo_of_version` per target and its
  `review_mark_history` row records `kind = "undo"`, `undone_version` / `undone_reviewer` (the
  verdict it cancelled) and `restored_version` / `restored_reviewer` / `restored_at` (the verdict
  it put back, with its original author; schema extension, no backfill; `review-history` returns
  them, the review map names `undo_of`); the actor stays whoever pressed Z. `undo_of_version` must
  be the mark's current version, else 422 and nothing is written; "내 판정으로 바꾸기" after a Z
  conflict is an ordinary write. 메모·이력 and the 검토 보드 판정자 tooltip say "kim v2 취소 →
  lee v1 판정(…) 복원 (되돌린 사람 kim)"; the Z help says the undo list is per tab and lost on
  refresh (`docs/rapidtriage-user-guide.md`, `tests/test_review_undo_history.py`).
  While the viewer pane is a 36px rail (collapsed, or the viewer in its own window), the toast
  stack sits left of it: an error toast (it stays until closed) covered the rail's
  되돌리기 button and took its clicks (e2e Q-A3; `viewer-families.spec.ts` checks the button stays
  clickable under a toast).
- Console review board and report (design review F12/F13/F14/F16/F21): the
  review map returns each mark's `reviewer`, `created_at`, `updated_at` and
  `change_count` (file targets also `file_modified_at`); review and
  review-batch writes take an optional `expected_updated_at` per target and
  answer 409 `review-conflict` with the current mark (status, reviewer,
  updated_at) instead of overwriting another examiner's decision; a batch is
  all-or-nothing (one transaction). The console sends the version it read and
  asks "○○가 HH:MM에 ‘재검토’로 바꿈 — [내 판정으로 바꾸기] [그대로 두기]".
  The 검토 보드 shows 판정 · 보고서 · 대상 · 사건 시각 · 판정 시각 · 판정자 ·
  출처 · 경로 · 메모, with a 판정자 filter ("이름 없음" for empty/`web-ui`/
  `local-user`). The 보고 page is a checklist, a preview of the included items
  and one primary export; the run's output files fold into a closed section
  (`tests/test_review_mark_conflict.py`).
  Review follow-ups: the version token is the mark's history version
  (`version` in the review map and in every write answer, with
  `previous_version`; requests send `expected_version`, 0 = no mark), not the
  `updated_at` clock text, so two writes in one clock tick no longer share a
  token (`expected_updated_at` is still honoured for older clients). The
  console pins the version when an edit begins (note form, 메모·이력 panel, the
  row drawn in the viewer or grid), so a review-map reload while typing gives a
  409 instead of a silent overwrite; its own tag writes and answered conflicts
  do not conflict with themselves. `review_mark` gains `status_by` /
  `status_at` (who set the verdict and when; migrated from
  `review_mark_history`), which the 판정자 / 판정 시각 columns, the 판정자 filter
  and the conflict prompt use instead of the last writer of a note, tag or
  report flag. A 409 lists what changed since (`current.changes`: actor, time,
  fields) and the prompt shows the stored verdict, tags and note beside the
  examiner's unsaved note. The 보고서 column filter matches 포함 / 미포함
  exactly; the report preview drops the 판정자 column the exported report does
  not carry.
- Console 접수 = 사건 개요 (design overhaul F6–F9): an evidence integrity seal
  in the top bar after the case picker (깨짐 / 미검증 / 검증 중 / 대조 일치 with
  the SHA-256 prefix / 계산만 됨, shape + word, compact on phones; nothing for
  caseless runs or folder evidence) with per-evidence hashes and 검증 실행; a
  먼저 할 일 list (hash, processing problems, unreviewed indicator candidates,
  관련 있음 not in the report); key numbers that name what they count; activity
  by date from the timeline histogram with the busiest day opening the
  timeline; statuses with their subject (처리 / 처리 오류 / 사건); the settings
  snapshot folded to one line; detail cards in balanced columns, folded by
  default on a first visit.
- Console verdict keys (design-viewer-keys F15–F26): R/I/X/B, the batch bar, the row menu and
  the viewer header act on one scope (`reviewScope`: two or more selected rows, else the
  viewer's row) that the status bar names before and announces after; after a verdict the
  list moves on (판정 후 이동: 다음 행 · 다음 미판정 행 · 그대로, in `?` and the palette), and
  `Z` puts the last batch back (status / report flag / tags as they were). J/K work while the
  viewer has focus, Esc in the viewer returns to the same grid row. The status bar shows where
  you are, the verdict scope and the keys usable now (from the command registry); grid
  timings moved behind 진단; at 390 the run status and error count never clip and the timezone
  sits in a menu. Viewer: four verdict buttons with key caps under a full-width title (the
  duplicate status chip is gone), timeline events with a source record open on the record
  (메타) first, modes the row cannot show fold into 쓸 수 없는 보기 n, the hex view fits 16 bytes
  in the default width (character column behind 문자 열 when narrow), a 2px hex cursor and a
  polite cursor read-out with signature/record edges; pivots ±5분 · 같은 대상 · 같은 원본 파일
  have keys Alt+T · Alt+A · Alt+S (`frontend/src/commands/verdict.ts`).

- `omp-pi` collector for oh-my-pi (omp), pi, senpi and OmO: session JSONL
  under `<home>/agent/sessions` (subagent transcripts included, linked by
  `parent_session`), sessions in other folders recognized by their `session`
  header (string `id`, `cwd` and `timestamp`, strict UTF-8), omp
  `history.db` prompt history, `logs/omp.*.log` (`agent-log` rows in the
  timeline), model names from `config.yml`, `settings.json` and
  `models.yml`/`models.json`, and pi-family `mcp.json` in `agent-mcp`.
  omp's `attribution` (`user` or `agent`) is exported on user and developer
  rows, so an agent-written prompt is not read as typed by a person; rows on
  abandoned branches carry the flag `off-active-branch`, and `model_change`
  applies along the entry tree. See `docs/ai-agent-artifacts.md`
  (`tests/test_ai_agents.py`).
- Action API v1 (`docs/ai-action-api.md`): `GET /api/actions` (catalog),
  `POST /api/runs/{run}/actions/select` (analyse a selection: count, time span,
  sources, event types, top paths, samples; read-only) and
  `POST /api/runs/{run}/actions/mark` (check or tag every row of a selection;
  `dry_run` defaults to true and takes only a JSON boolean; a preview refuses
  what an apply would refuse -- mixed `tag_ids`, unknown rows or tag ids, an
  empty tag list -- and never builds the case DB). A selection is explicit row locators, a timeline
  window/text filter, or the timeline rows related to an anchor (same time
  window, same path, same file name). Marks go through the run's case DB
  review batch; `actor.kind = "agent"` records the reviewer as
  `agent:<name>`, an unnamed person as `RAPIDTRIAGE_REVIEWER` or `local-user`
  (never the row's previous reviewer), and a `human` name cannot start with
  `agent:` (422). Row ordinals in locators are ASCII digits (at most 12).
  Above 10,000 rows nothing is applied (Korean 422)
  (`tests/test_console_actions_api.py`).
- `GET /api/runs/{run}/timeline-histogram` takes `from`/`to` and buckets only
  that window, with finer buckets.
- Console: a time overview strip above the timeline grid (click or drag a bar
  to zoom, `[` / `]` previous / next range, `-` widen, a typed time opens the
  30 minutes around it); the command palette opens the timeline at a typed
  date or date-time and lists runnable commands before disabled ones;
  "선택 항목 분석…" and "관련 항목 표시…" open one dialog over the action API that
  also shows the request an agent would send.
- AI usage coverage matrix (`docs/ai-usage-coverage-matrix.md`, Korean, with
  the GitHub appendix `docs/ai-usage-coverage-github.md`): AI usage
  setups by category (web chat, desktop apps, browser AI, IDEs, CLI agents,
  harnesses, orchestrators, messenger agents, cloud agents, local LLMs, API and
  automation, image and voice generation, mobile), the traces each leaves, the
  primary source for each path, what Rapid collects today and the ordered list
  of next collectors. The appendix lists the repositories the matrix links to
  and the non-excluded ones with 5,000+ stars (1,561 of 10,406 surveyed, no
  descriptions); `scripts/ai-usage-github-appendix.py` holds the searches and
  classification rules and regenerates the full list outside Git.
- Browser history and memory URL classification recognise more web AI
  services: Microsoft 365 Copilot (`copilot.cloud.microsoft`), `copilot.com`,
  NotebookLM (`notebooklm.google.com`), 뤼튼, CLOVA X, 에이닷, Kimi, Qwen,
  Doubao, ChatGLM, Genspark, Manus and Felo. Both collectors now read one host
  table (`rapidtriage/core/ai_service_domains.py`), so memory strings also
  classify Google AI Studio, Grok, Mistral Le Chat, DeepSeek, Meta AI,
  Character.AI, You.com and Phind, which only browser history knew before.
  Browser history also counts `m365.cloud.microsoft/chat` (only the `/chat`
  path: the host also serves Office on the web) as Microsoft 365 Copilot.
- Local LLM inventory names Jan (its data folder on Windows, macOS and Linux
  and `~/.jan`, not any `jan/data` folder), AnythingLLM, Msty, AI:GO, LocalAI,
  Open WebUI, text-generation-webui and KoboldCpp data folders, matches Windows
  paths with either separator, and reads `.jsonl` chat logs one message per
  line: a Jan `messages.jsonl` line becomes a user or assistant prompt
  candidate at the line's byte offset (`tests/test_ai_service_domains.py`).
- `cataly-hub` collector for the Cataly agent hub (github.com/vntrevx/Cataly):
  the store `cataly.db` (and `backup/cataly-v*.db`) read from a private
  snapshot with its WAL -- lanes with state, outcome, thread, open and close
  times, worktrees, model, OMP session and Cataly's spend estimate, lane
  history, requests (IDs, message references, times and open/closed state;
  the owner's message text is not read), questions and answers, stream jobs
  (program only), hosted OMP sessions and events -- plus `logs/events.jsonl`,
  `logs/hub.log`, session stderr `logs/**/*.err`, `config.toml` (models,
  token and voice key file paths, job programs; relay owner IDs are omitted),
  the OMP overlay, launchd/systemd service definitions (program and env file
  path, no arguments), install records and the presence of token files (never
  read). Lanes and requests open and close in the timeline, events and hub log
  lines too. Any XDG base is recognized, so several hubs on one account are
  found. A document that does not parse leaves a note instead of stopping the
  collector. References to a private chat (a Telegram chat whose ID is the
  user's, a Slack direct message) are left empty in `thread`,
  `source_message`, `origin` and job `destinations`. See
  `docs/ai-agent-artifacts.md` (`tests/test_ai_agent_cataly.py`).
- AI-agent row redaction also masks Telegram bot tokens (including inside a
  Bot API `/bot<token>/` URL) and Discord bot tokens.
- `dori-state` collector for the dori lead harness
  (github.com/sisyphuslabs/dori-superagent): the harness store in `.dori`
  (lanes with their event log, brief titles, messages queued for agent
  sessions, review verdicts, backlog items, hourly-loop runs, loop and duty
  pauses, session migrations, roles, telemetry install ID, `config.json` key
  names) and the dori-mode skill state in `.dori/state` (lanes with title,
  state, model, working folder, thread, omo session, open and close times and
  state history, lane reports, checkpoints and usage, worklog events, lessons,
  the Slack thread ledger and the Telegram offset), plus dori LaunchAgents
  (program only, no arguments) and the presence of `secrets.env` and its
  `secrets.env.bak*` copies (never read). Brief text, done signals, hook argv,
  `agentCommand` arguments, commit identities and the telemetry key are not
  exported. Messenger message text is exported on purpose as personal data,
  through the usual redaction and length limit. Owner IDs are not exported:
  references to a private chat (a Telegram chat whose ID is the user's, a
  Slack direct message) are left empty in lane `thread` and worklog and
  backlog `source_message`, dropped from `evidence` and `remote_effects`
  lists, and a Slack thread ledger entry in a direct-message channel has an
  empty `channel`. A plist that does not parse leaves a note instead of
  stopping the collector. Lanes and backlog items open and close in the
  timeline, the other records are one event each. See
  `docs/ai-agent-artifacts.md` (`tests/test_ai_agent_dori.py`).
- Cataly lane history entries are now `status-changed` events in the
  timeline, the event kind dori lane history uses.
- Memory residue scan in one pass, with a Rust engine (`rapid-memscan`,
  default `auto`). The KakaoTalk memory carve, SQLCipher probe and key-store
  check read hiberfil.sys/pagefile.sys/swapfile.sys (and dumps over the
  in-memory cap) once per run instead of three times, keep each segment in
  memory instead of a temporary file, and look up every pattern once per
  segment. The Rust engine (`rapid_memscan_native`, built by
  `scripts/build-native-accel.py`) reads and decompresses hiberfil
  compression sets on several threads (`RAPIDTRIAGE_MEMSCAN_THREADS`) and finds
  every pattern in one Aho-Corasick pass, without the GIL; it gives the
  analyses the same segments, statuses and offsets as the Python engine, so
  rows and artifact ids are unchanged. Rows of a Rust pass carry
  `native_memscan_engine*` (not part of the artifact id); why Python runs is
  in `rapidtriage doctor` and the run audit only. Evidence is read with
  positional reads, not memory-mapped (an I/O error ends the source, never
  the process). `RAPIDTRIAGE_MEMSCAN_ENGINE` pins the engine;
  `scripts/memscan-benchmark.py` times both
  (`docs/architecture/memscan-rust-engine.md`,
  `tests/test_memscan_rust_parity.py`).
- A failed collection records why it failed, not just the exception name: every
  `parser_errors` entry carries `reason` (`locked`, `permission`, `io`,
  `corrupt`, `unknown`), decided from the exception type, `errno` and Windows
  `winerror` (never from the message text, which Windows localizes). A locked
  file also carries the next action — read it from a volume shadow copy — and
  the per-kind summary, the artifact step and the run summary's `processing`
  block count the failures per reason (`parser_error_reasons`), so 잠긴 하이브
  12건 no longer sits in the same bucket as 12 corrupt files
  (`GET /api/runs/{id}/problems` groups them apart;
  `tests/test_collector_error_reasons.py`).
- `herdr-sessions` collector for the herdr agent terminal multiplexer
  (github.com/herdrdev/herdr): panes from `session.json`, its
  `session-snapshots/` and `session-backups/` recovery copies and named
  sessions (workspace, tab, working folder, worktree, detected agent, the
  agent session ID or session file the pane reported, the launch and resume
  program only and `--env-file` paths; other arguments can hold unlabelled
  credentials and are not exported), pane screen history from
  `session-history.json` as counts and a SHA-256 by default (the text, redacted
  whole and then its most recent 8,192 characters, only with the collector
  option `pane_history_text`), pane spawn and exit, workspace, tab, save and
  API events and warnings from `herdr*.log`, installed plugins,
  storage-related settings and the last agent-detection rule check. The pane's
  agent session ID is `session_id`, the key to the Claude Code and Codex rows.
  Recovery copies take their time from the file name (`layout-preserved`);
  names are matched without letter case and an out-of-range name keeps its row
  untimed. See `docs/ai-agent-artifacts.md` (`tests/test_ai_agent_herdr.py`).
- `orca-bots` collector for Orca Bots (github.com/stablyai/orca): bot records
  from the profile state (`profiles/<id>/profile-state.db`, legacy
  `orca-data.json`) and the bot homes in `.orca/bots` (name, agent and model,
  permission mode, the Slack, Linear and GitHub channels it takes requests
  from, its chat session; members counted only), `SOUL.md`, `MEMORY.md` and
  `memory/*.md` as size, line and character counts and SHA-256 (text only
  with the collector option `bot_memory_text`, then with the usual redaction
  and length limit), the `MEMORY.md` change history with who made each change
  (added and removed line counts; the lines only with `bot_memory_text`), work
  items with their status, links (pull requests, URLs, files, dispatches) and
  history from `bot-items.sqlite`, conversation-to-task links from
  `bot-work.sqlite`, bot requests with their outcome and worker dispatches with
  their worktree (also as `cwd`, the key to the Claude Code or Codex session)
  from `orchestration.db`, background look-around and tidy-up runs and
  suggestions, and Orca Cloud traces: linked accounts from
  `orca-profile-index.json` and the session, connector key and Linear token
  files by name and seal format only. See `docs/ai-agent-artifacts.md`
  (`tests/test_ai_agent_orca.py`).

### Changed

- Console colour modes: the top bar's 색상 모드 menu (keyboard: Tab, Enter or
  ↓, arrows, Enter) and a 화면 설정 dialog (radio group, also `app.settings`
  in the palette) offer 시스템 설정 따르기 (the default: the OS light/dark
  preference, followed live), 다크, 라이트, 고대비 다크, 고대비 라이트 (text
  ≥ 7:1, lines and focus ≥ 4.5:1, a 3 px focus ring), 색약 안전 (verdict,
  danger, warn and accent colours ΔE00 ≥ 20 apart under deuteranopia and
  protanopia) and 저조도 (dim, warm, low-blue neutrals for night sessions).
  The choice is remembered per browser (`rapidtriage.v2.theme`, applied
  before first paint, also in the viewer window); print stays light. Every
  mode is a complete token block with the same meanings, and verdicts keep
  their glyphs. `npm run check:contrast` now checks every mode and every
  status × status, × danger/warn/accent and × `--ok`/tag pair under normal,
  deutan, protan and tritan vision at ΔE00 ≥ 11 (1 above the floor; review
  #99 P3), plus the per-mode contrast and the dim limits; the dark and
  light palettes were retuned to that margin
  (`frontend/src/tokens/tokens.test.ts`, `shell/settingsOverlay.test.tsx`).
  The palette's 테마 전환 keeps working (다크 ↔ 라이트); 기본(다크)으로 되돌리기
  became 시스템 설정 따르기. The gate also checks the text on component
  tints (status badges, text selection, the viewer's search hit, hex and
  table highlights; review #109): 저조도 search hits and selection use a
  20 % tint (the 35 % hit was 3.7:1 on the viewer pane), badges a 12 % tint
  (16–18 % left light and print 정보 badges at 4.4:1 and high-contrast badges
  under 7:1). The viewer window follows an OS light/dark change at once
  while 시스템 설정 따르기 is on, and the folded tree strip keeps the nav
  surface in 고대비 라이트 as in 라이트
  (`frontend/src/features/viewer/popout/popout.test.tsx`).
- Console verdicts and type (design PR ①, F1–F5): every review verdict has one
  glyph, a shape plus a short word (◆ 관련, ◐ 재검토, ⊘ 제외, a bookmark
  ribbon for 북마크, a page for 보고서), shared by the grid, cards, thumbnails,
  messages, menus and status chips (`components/VerdictGlyph.tsx`). The grid
  shows it in a fixed slot of the sticky select column, so narrow panes,
  390 px and 200 % zoom never hide it; rows, cards, thumbnails and chat
  bubbles lose their verdict background tint. 관련 있음 is magenta instead of
  the error red, 제외 a neutral grey, and `npm run check:contrast` now also
  checks that the five status colours stay apart from each other and from
  danger, warn and accent under deuteranopia and protanopia (Machado 2009,
  CIEDE2000 ≥ 10; ≥ 20 for normal vision), from each other under tritanopia
  (≥ 10), and that `--ok` and the tag colours are no near-twin of a status
  (≥ 10; dark 재검토, `--ok` and tags 3/4/6 and light `--ok` and tags 3/7
  moved slightly). The viewer's status chip shows the glyph too, and a row
  marked only by a 북마크 tag shows the ribbon in cards, thumbnails and chat
  as in the grid. A click on a row moves the cursor
  without ticking its checkbox (selecting is the checkbox, Space, Ctrl-click
  or Shift-click), and the cursor row has a 2 px accent ring that also shows
  on selected rows; the row menu's 선택 행 OCR 실행 acts on the right-clicked
  row unless the ticked rows include it, like its review items. The select
  column is 62 px, so 1280 px beside the viewer still shows 크기. Body, panel
  and dialog text is 14 px, table cells stay
  13 px, titles step 14, 18 and 24 px (`--fs-table`, `--fs-figure` added),
  the dark surfaces are further apart and input borders are at least 3:1
  (`frontend/src/tokens/tokens.test.ts`, `components/VerdictGlyph.test.tsx`).
- Console frame and small screens (design overhaul ②, F23/F24/F29): no stage
  rail before a case is open; on the timeline and search the evidence tree
  starts folded to a 36 px strip that names the current location
  (펼치기/접기 buttons and Alt+0 on wide windows too; the choice is pinned per
  collection kind; file views and the review board's panel start open); 0-row families such as 이벤트 로그
  fold into "결과 없는 계열 n개", and a domain no longer reads 0 over a child
  with rows. Panes scroll instead of clipping (the tree at 768 px hid its last
  domains and the 결과 없는 계열 toggle). On phones a row tap opens the detail
  as a full-width screen with 목록으로 (focus returns to the row), 뷰어 열기 is
  a bar under the list instead of a button over the rows, and a focused global
  search takes the whole top bar. The landing is no longer a card: one primary
  케이스 만들기, the other starts grouped, and each recent case leads with its
  case number and full name, then last activity, then the evidence path
  (`frontend/src/shell/treeDrawer.test.tsx`, `features/case/Landing.test.tsx`,
  `features/tree/domainMapping.test.ts`).
- Console tables read without opening rows: the timeline's 요약 column is now
  대상 (file name, URL host and path, executable or key from the event's
  fields, no "Artifact event: <family>" prefix; the original summary is the
  tooltip). Search shows the match context with the hit marked (never the
  record's JSON), which field matched (본문/이름/경로/메타), Korean source and
  type labels. In the default column set, a column whose loaded rows are all
  empty or all the same value is hidden and named once above the table
  ("모든 행 같은 값: 일치 = invoice", "불러온 n행 기준" on paged lists); a
  click shows it again. Files mark acquisition-copy times with "사본" and the
  수정 header says so; the NTFS run link moved from the header to that note.
  Paths keep the last two folders and the file name and elide the middle,
  without a gap. 선별 column headers read 판정. The timeline overview strip
  labels each day (or clock-aligned hour), names its whole span in the
  display zone, and the histogram view bins days and labels bars in the
  display zone instead of UTC; server buckets that straddle a display-zone
  midnight (coarse UTC day buckets) stay as the server's own bars so a bar's
  count equals its click filter. The 대상 value (copy, filter, sort, CSV)
  stays the whole URL with its query, the full executable path and the full
  registry key with its hive; only the cell shortens it. Hidden same-value
  and empty columns still go to the selection CSV, and a column with an
  active filter or sort is never auto-hidden.

- Rust engines are installed and used by default. The EVTX decoder,
  registry hive reader, $MFT/$UsnJrnl parser and E01 extraction default to
  `auto` (`RAPIDTRIAGE_*_ENGINE`, `--eventlog-evtx-engine`,
  `--registry-engine`): the Rust build when it loads and was built from the
  checkout's Rust sources, else Python with a warning logged once and the rows
  of `python` (a requested `rust` logs a notice; the rows name only the engine
  used and requested). A build carries the
  digest of its crate's sources (`SOURCE_DIGEST`, compiled in by
  `scripts/build-native-accel.py`); a build whose digest is not the
  checkout's, or that has none, is stale and refused even when its version
  string matches (an installed wheel ships no sources and keeps its engines).
  `rapidtriage doctor` reports each engine (`native-engines`: Rust or Python
  for a run's rows, file, version, why Python; NTFS rows are always Python's
  because the run collector reads Python-only fields, Rust serves the NTFS
  metadata analysis). The start scripts install the engines
  (`scripts/install-native-engines.py`: build with cargo whenever it is
  available, also over a loading build, since cargo rebuilds only what
  changed; else copy them from a CI wheel with `-NativeWheel`/`--native-wheel`
  when one does not load; else warn and go on). `scripts/build-native-accel.py`
  builds every engine with `--locked` for the running interpreter
  (`PYO3_PYTHON`, tagged file names) and replaces `build-rapid-ntfs.py` and
  `build-e01-extract-native.py`; a wheel built after it is platform-tagged and
  carries the engines (`hatch_build.py`; on macOS tagged for
  `MACOSX_DEPLOYMENT_TARGET`, else rustc's default, e.g. `macosx_11_0_arm64`,
  not the build machine's OS version). CI builds the wheels per OS and Python,
  installs each outside the checkout and fails unless every engine loads and
  is the default; the Windows 3.12 test job runs the whole suite on the Rust
  engines. Artifact ids leave out the engine provenance keys, so both engines
  give the same id. Rows decoded from a registry hive by the ShellBags,
  execution (Amcache, ShimCache, BAM/DAM, UserAssist), SAM and media-player
  collectors carry `native_registry_engine*` like `registry-hive` rows, and the
  run audit records every engine (`tool_build.native_engines`: requested and
  active engine, why Python, loaded file, sha256, version, source digest)
  (`tests/test_native_engines.py`, `tests/test_native_engines_parity.py`,
  `tests/test_registry_engine_provenance.py`,
  `tests/test_native_engine_scripts.py`).
- Native engine follow-ups: a stale build's reason now also says that,
  without cargo, the wheel must come from the CI run of the checked-out
  commit (the Windows quickstart says the same for `-NativeWheel`; another
  commit's wheel built from other Rust sources is refused as stale).
  `--replay-audit` warns, without stopping, when an engine recorded in
  `tool_build.native_engines` now runs another engine (`active`) or another
  build (`sha256`), like it already warned for another package digest. The
  EVTX entry of `tool_build.native_engines` now follows the eventlog option
  `--eventlog-evtx-engine` over `RAPIDTRIAGE_EVTX_ENGINE`, as the decoder
  does, so the audit names the engine the EVTX rows got and a replay no
  longer warns about an EVTX switch that did not happen. Why a
  requested engine fell back (a stale or missing build, an unknown value, a
  Python-only NTFS consumer, a Rust NTFS error) is no longer a row field
  (`native_registry_engine_notice_ko`, `native_evtx_engine_notice_ko`,
  `native_mft_engine_notice_ko`, `native_usn_engine_notice_ko`): the same
  evidence and code give the same rows whatever builds the installation has.
  It is logged once (console) and the run audit keeps it
  (`tool_build.native_engines` `fallback_reason`); doctor shows it as before;
  E01 extraction keeps its notice in run metadata and run warnings. Rows of a
  `rust` request that fell back keep `native_*_engine` = `python` and
  `native_*_engine_requested`. Known limit: registry rows written by the Rust
  engine before this change carried `native_registry_engine_notice_ko` (empty
  when Rust ran), so `--resume` over such an output keeps those rows as they
  are (a replay carries their review decisions since the row match leaves the
  engine keys out, see Fixed). The stale-build
  tests no longer leave a cached stale NTFS/E01 load behind for later tests
  under pytest (`tests/test_native_engines.py`, `tests/test_d16_run.py`,
  `tests/test_native_engines_parity.py`: a run with every build refused as
  stale writes the rows of a fresh-build run apart from the engine keys).
- Console layout: toolbar buttons no longer wrap their label ("조건" split
  into two lines at 390 px), a narrow timeline keeps 요약 next to 시각, the
  stage rail is 48 px on phones, 실행 is icon-only there so the global search
  shows its placeholder, 보고 › 내보내기 buttons share one width, and a dialog
  hides the floating 뷰어 열기 handle. Selected rows, the current stage, case,
  analysis card and review-marked thumbnails or messages are a tonal wash (with
  a check for the current case) instead of a coloured side stripe. The 조건
  row wraps onto a second line in a narrow pane (viewer open at 1440 px, a
  zoomed time range, phones) instead of clipping 조건 지우기, the count and 열
  설정; the 조건 button ellipsises its applied summary
  (`frontend/src/features/filters/filterRowLayout.test.ts`).
- Remote use, path confinement (remote review R1, R2, R10): `rapidtriage web
  --remote` -- and any other non-loopback bind, `--host 0.0.0.0
  --auth-token` and `--allow-remote-without-auth` included -- refuses to
  start without `RAPIDTRIAGE_ANALYSIS_ROOTS` and
  `RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS`, or when an output root is, contains or
  lies inside an evidence root (compared case-insensitively by drive or UNC
  share and folder names on Windows, so a drive or share root overlaps every
  folder on it). With them set, `POST /api/runs`
  (`root`, `rules`, `known_good_hash_feeds`, `output_dir` -- also the default
  output folder next to the evidence), retry, `/api/evidence/identify`,
  `/api/collect/plan`, `/api/commercial-readiness` and the ti-enrichment
  `ti_feed` paths outside the roots are 422; output folders (runs,
  `/api/runs/import`, `/api/sample-case/run`) must be under an output root
  and outside every evidence root (422); runs registered earlier or imported
  reach only their roots inside the lists (`source-file` 403; 404 when a
  drive-letter path also maps into a root as a recorded evidence path and is
  not found there, as on Windows hosts), and writes
  into a run output folder outside the output roots or inside an evidence
  root (extract, notes, reports, bookmarks, analyses, search) are 403;
  `GET /api/browse` without `scope` lists only the roots (no home folder, no
  drive list). These routes now also refuse `~`, relative and UNC paths
  (422) as the case routes already did. The console picker shows such a
  listing as a root list
  (`tests/test_rapidtriage_remote_path_confinement.py`,
  `frontend/src/features/case/BrowsePanel.test.tsx`).
- Sample case overwrite (`POST /api/sample-case/run`, `rapidtriage sample
  --overwrite`) deletes only an earlier sample folder (marker
  `.rapidtriage-sample-case`; `rapidtriage-sample-expected.json` alone no
  longer counts, so a sample made before the marker existed is refused and
  must be deleted by hand); any other non-empty folder is refused instead of
  deleted recursively. With the output roots set the API default is
  `<first output root>/rapidtriage-sample`.
- Run evidence walks skip a symlink or junction that resolves outside the
  run root, so the analysis server's own files are no longer indexed (docs
  index, case DB) through a link inside collected evidence.
- Case DB and case catalog paths (`/api/case-db/*`, `/api/case-catalog*`,
  `/api/runs/{run}/case-db/ensure`, review tools; security audit GAP-1): the
  allowed roots no longer include the server's working directory or all of
  `~/.rapidtriage` -- only `~/.rapidtriage/cases`, `RAPIDTRIAGE_CASE_DB_ROOTS`
  entries (now parsed like the server root lists: absolute local folders
  only), `create_app(case_db_roots=)` and run output folders (inside the
  output roots when set). The default catalog
  `~/.rapidtriage/case-catalog.json` stays usable, also when named
  explicitly. A case DB name must end in `.db`, `.sqlite` or `.sqlite3`, a
  catalog name in `.json`, and neither may start with `.`; a path inside an
  evidence root is refused (403) even under `RAPIDTRIAGE_CASE_DB_ROOTS` or
  `RAPIDTRIAGE_CASE_DB_UNRESTRICTED`, and `rapidtriage web --remote` refuses
  to start when a `RAPIDTRIAGE_CASE_DB_ROOTS` entry overlaps an evidence root.
- `case-db/import-run` and `case-catalog/add-run` `run_output` (GAP-2): an
  output path (under the output roots, outside every evidence root), so a run
  made before the roots were set cannot be re-imported; every refusal --
  outside, missing, not a summary, invalid -- is one 422 with the same text
  (no file-existence answer). With server roots set, an import opens, hashes
  and text-extracts only the outputs, documents and evidence source under the
  run's allowed roots. `load_run_summary` reads only a regular file of at most
  64 MiB.
- GET routes no longer write into a run output folder outside the output
  roots or inside an evidence root (#91 re-review B4, GAP-3):
  `submission-manifest`, `validation-package` (and `/file`),
  `case-report/file[/{format}]`, `reviewer-bundle/file` and
  `extract/{name}/file` are 403 for such a run, and `source-thumbnail`
  renders it in memory without caching. `extract/{name}/file` refuses `.` and
  `..` (400) and zips only a folder directly under `extract/` (GAP-9).
- Root overlap checks (start-up and per request) also catch case-insensitive
  and Unicode NFC/NFD spellings of an evidence folder (existing folders are
  compared by file identity) and Windows `\\?\`, `\\?\UNC\` and `\\.\`
  resolved forms (#91 re-review B2)
  (`tests/test_remote_followup_paths.py`).

### Fixed

- Review writes and the integrity seal (Codex audit 2026-11-29 #1, #2, #6, #7, #8, #9).
  A run's seal speaks only for the evidence the run processed: a run linked by force to
  evidence at another path, or whose citation the case cannot resolve, reads 해시 미검증
  with the reason, and the registered evidence's own check is listed separately instead of
  showing its match as the run's (#1; the old fallback to every evidence item of the case is
  gone). A match is labelled with the algorithm the expected value was compared with
  (`hash_compared_algorithm`, stored with the outcome; e.g. "대조 일치, MD5 9d5ed678"), and the
  other digests in the details read as computed values (#9). A Z write must restore exactly
  the state before the version it undoes; a different requested status answers 422 before any
  row is written, so the history never credits a verdict the write did not store (#2). The
  mark version is monotonic across every persisted change: a cleared or assignment-only mark
  keeps its version (listed in the review map's `hidden`), so a stale assignment write answers
  409 (#6) and Z can undo a clear (#8). Renaming an applied tag appends a history version to
  each mark that carries it and the console re-reads the review map, so an edit read before
  the rename answers 409 instead of creating a second tag with the old name (#7)
  (`tests/test_audit_1129_integrity_review.py`, `frontend/src/features/case/integrity.test.ts`).
- Run import provenance and confinement (Codex audit 2026-11-29 items 3–5).
  Re-importing a run folder whose summary changed replaced the registered
  summary and transition log without naming who imported the new bytes. Each
  import now records the server actor, the summary's SHA-256 and byte count; a
  re-import of changed bytes keeps the first import's owner, times and
  transition log, appends `job-reimported` with `prior_summary_sha256`, and
  keeps the replaced summary in the append-only `runs-import-revisions.jsonl`
  beside `runs.json` (`RunJobStore.import_revisions`); re-importing the same
  bytes records nothing (a run imported before digests were recorded cannot be
  compared: its next import is a revision with `prior_summary_sha256: null`).
  `POST /api/runs/import` now rechecks the
  `rapidtriage-run-summary.json` inside the named folder like the case-DB and
  catalog importers (a link out of the output roots or into evidence, or a
  folder under the summary's name, is 422)
  and both it and `load_run_summary` read only a regular file up to 64 MiB
  (`rapidtriage/core/run_summary_file.py`). `GET /api/case-catalog` and
  `POST /api/case-catalog/add-run` without `catalog` resolve the default
  catalog through the same evidence-root check as a named one (403 inside
  evidence), and `--remote` refuses to start when the server account's default
  catalog lies inside an evidence root
  (`tests/test_run_import_confinement.py`).
- Merge audit 2026-11-29 group B (`tests/test_audit_1129_engine.py`):
  - #10 `artifact_record.artifact_id` scheme is `content-sha256-v3`. PR #113 removed the
    decoder-engine keys (`native_*_engine*`) from the id material but kept writing
    `content-sha256-v2`, so rows a Rust engine touched changed id under an unchanged scheme.
    Only those rows differ between v2 and v3; `scripts/artifact-id-rekey.py` lists each such
    stored row's v2 and v3 id and which one it holds (`rekey_artifact_ids`).
  - #11 the run audit's `tool_build.native_engines` no longer says `active: rust` after a Rust
    engine failed on the input and Python redid it: each entry has `selected` (build + request)
    and `executed` (the engine that processed the run's input: the E01 extraction, with
    `executed_fallback_reason`; `null` where rows carry the engine). `--replay-audit` compares
    the engine that ran (old audits: their `active`).
  - #12 the Pillow decoders (shim and OpenCV fallback) scale 16-bit grayscale to 8 bits before
    converting it, so its colour signature and average hash are no longer clipped to white.

- A web-only install (`pip install -e ".[web]"`, the start scripts) had no
  Pillow: `source-thumbnail` answered 503 and, without OpenCV, every image
  became `media-image-unreadable` with "손상·절단 가능성". Pillow `>=13` (the
  oldest release pip-audit reports clean; it needs Python 3.11, so a 3.10
  `.[web]` install fails on purpose and the start scripts look for 3.11+) is
  now in the `web` extra (and `full`, `test`). Without any decoder an image is
  `media-image` with `decode_status: decoder-unavailable` and the reason
  "썸네일 꺼짐(Pillow 없음) … 픽셀 무결성(손상 여부)은 검사하지 않았습니다" —
  `media-image-unreadable` with the structure scan's finding when the
  container is truncated; `rapidtriage doctor` has a `web:thumbnails`
  check, the thumbnail grid and the image viewer say 썸네일 꺼짐 instead of a
  decoding failure. `media.py` looks for Pillow again on each image while it
  is missing, so a server started before Pillow was installed decodes
  previews as soon as it is there (it already served thumbnails)
  (`tests/test_web_pillow.py`, e2e `review-tools.spec.ts`).
- Pillow on evidence images (review of the above): one image over Pillow's
  decompression-bomb limit raised out of the EXIF fallback and dropped every
  image and video record of the run; the fallbacks now catch it. Records and
  previews no longer decode images over 64 Mpx (or Pillow's own limit when
  lower): the size is read from the header first, the record keeps it
  (`dimension_source: image-header`) with `decode_status: decoder-pixel-limit`,
  metadata only — a 160 KB PNG of 15000×11000 cost ~1.5 GB — and the PNG EXIF
  fallback no longer calls `getexif()` (which decodes the canvas) past it.
  WebP sizes come from the RIFF header (`VP8 `/`VP8L`/`VP8X`) and Pillow never
  opens a WebP above the ceiling: its opener commits the W×H×4 canvas (a 3 KB
  lossless 9000×9000 file held ~650 MB; the other formats allocate nothing on
  open, measured at 9000×9000). `Image.open` is limited to JPEG, PNG, GIF, BMP,
  TIFF and WebP (a renamed XBM/TGA/EPS gets 415 from `source-thumbnail`). The
  mac/Linux start and smoke scripts take the first Python 3.11+ among `python3`,
  `python3.20` … `python3.11` and `python`, and refuse an older existing venv.

- "다시 실행" (fresh retry) of a run whose known-good feed or rule file sat in
  its own output folder was refused with 422: the retry writes a sibling
  folder, so the approved feed fell outside the new run's folders. A retry
  copies those paths unchanged, so a retry (fresh or "이어서 실행") may now read
  the stored paths in the output folder of any run in its retry chain
  (`retry_of_run_id` back to the first request, as requested and as resolved)
  while that folder still passes the output-folder check; a stored path
  outside every approved folder, or an old folder now outside the output
  roots, is still 422 (D30 #19,
  `tests/test_rapidtriage_remote_path_confinement.py::RetryInputFileTests`).
- A rule file or known-good feed named through another spelling of an allowed
  folder was refused with 422: `evidence/demo.csv` for `Evidence/demo.csv` on
  a case-insensitive volume (the same file). The root check still compares
  path components first; when that fails, the components after the part the
  path shares with a root's own spelling are probed top-down with `lstat`
  (never followed) — a link there is refused as before, so nothing outside
  the roots is followed (no network share is reached before the refusal) —
  and the first directory the filesystem reports as the same directory as the
  root (`os.path.samefile`) places the path under that root. The path is
  stored in the root's spelling, evidence roots and output folders
  (`checked_local_path`) included. A separate look-alike folder
  (case-sensitive volume) is still refused (D30 #18,
  `tests/test_rapidtriage_remote_path_confinement.py::SameFolderSpellingTests`,
  `::OutsideLinkRepointTests`).
- A file link inside the evidence root (`sample.zip` -> `bytes.bin` in the
  same folder) dropped out of the collectors' file list when it moved to the
  stat-free walk (#111): the archive inventory found nothing under the alias
  name, and the resume fingerprint stayed the same when the alias was added.
  `iter_evidence_files` lists a file link again when its target is a regular
  file inside the root and outside run-output folders (links out of the root,
  to a folder or nowhere stay skipped), and the fingerprint records each
  link's `link_target`, so adding, removing or retargeting an alias blocks
  reuse (D30 #11, `tests/test_rapidtriage_evidence_path_cache.py::InRootFileAliasTests`).
- Two collectors walking the same root at once inside a run: the walk that
  started first and finished last replaced the run's file list (a file the
  other walk had already published disappeared from later collectors), and
  every walk wrote its `lstat` results into the shared stat memo while it ran,
  so one path could answer `stat` from one walk and `lstat` from another (sizes
  1 and 3 for the same file). The first finished file list and snapshot are
  the run's (a later walk returns the published one), and a snapshot walk
  keeps its `lstat` results to itself until it is adopted (D30 #10,
  `tests/test_rapidtriage_evidence_path_cache.py::ConcurrentWalkPublicationTests`).
- Past the 200 listed parser-error rows every further row was counted under
  the reason of the last listed one (200 corrupt + 1 permission + 1 locked
  summed as `corrupt: 202`, and the VSS next action was lost). The absorbing
  entry now also keeps `truncated_row_error_reasons` (`{reason: count}`) and
  the reason counts read it; older outputs count as before (D30 #14,
  `tests/test_collector_error_reasons.py::RowReasonTests::test_reasons_beyond_the_listed_rows_keep_their_own_counts`).
- A browser database that does not exist was counted as `corrupt` in the
  run's parser-error reasons (the row's Korean `reason` text was no code, so
  the row fell back to "reached the data and could not parse it").
  `browser-parse-error` rows now carry `reason_code`, classified from the
  exception where it was caught (missing → `io`, ACL → `permission`, a Win32
  sharing violation → `locked`), and a row naming an `OSError` class in
  `error_type` without any code is no longer called corrupt (D30 #13,
  `tests/test_collector_error_reasons.py::RowReasonTests`).
- Collector error reasons read each code in its own number space: a busy
  SQLite DB (`SQLITE_BUSY`/`LOCKED`) was `corrupt` and is now the new reason
  `busy` (no shadow-copy advice), a closed pipe (`EPIPE`, errno 32) was
  `locked` with the VSS next action and is now `io`, a bad gzip/zip/tar
  stream was `io` and is now `corrupt`, and a parser-error row with a Win32
  `winerror` beside the mapped `EACCES` follows the `winerror` (32/33
  `locked`, 1392/1393 `corrupt`) as exceptions already did (D30 #15,
  `tests/test_collector_error_reasons.py::SourceSpecificCodeTests`).
- `DELETE /api/runs/{id}` on a queued or running run returned 204 and dropped
  it from the store while its worker kept writing: the run's status answered
  404 and its output folder stopped counting as busy, so another run could be
  queued into it. The store now refuses (`RunControlConflict`, HTTP 409 "대기·진행
  중인 런은 목록에서 지울 수 없습니다…"); a finished run is removed as before (D30 #12,
  `tests/test_remote_followup_actor.py::RemovedRunsLogTests`).
- A case DB holding two acquisitions answered a search of the first with the
  second's rows under the first's pointers (FTS read the newest
  `evidence_source`). Each `run.imported` audit event now records the
  `evidence_source` it created and the run output files it read; the index
  serves a run only from the import whose output files are the run's, and a
  DB that cannot prove that (several older imports, or a single one of
  another root) falls back to the scan of the run's own outputs (D30 #1,
  `tests/test_rapidtriage_search_index.py::CollectionAttributionTests`).
- `--replay-audit` warned about another native engine build (`빌드 SHA-256
  기록 …, 현재 …`) for an engine whose build made no row on either side: an
  engine pinned to `python` (the audit still records the loaded build) and
  NTFS, whose run collectors are Python-only. The build is now compared only
  when the recorded or the current engine is `rust`; a switch between engines
  (`active`) still warns
  (`tests/test_d16_run.py::RunAuditReceiptTests::test_replay_engine_differences_ignores_builds_no_row_used`).
- `python -m pytest tests` stopped at collection (`No module named
  'evtx_engine_corpus'`): `tests/test_eventlog_lone_surrogates.py` and
  `tests/test_evtx_engine_rows_diff.py` imported the shared EVTX corpus by
  bare name, which resolved only after `tests/test_evtx_engine_diff.py` had put
  `tests/` on `sys.path`. The three modules now import `tests.…` like the rest
  of the suite, and `test_evtx_engine_diff.py` no longer edits `sys.path`.
- A replay (`--replay-audit`) on an installation that decodes EVTX or registry
  hives with another engine than the audited run did (Rust vs Python, a stale
  build) did not carry the review decisions on the rows that name their engine
  (`eventlog-file`, `registry-hive`, ShellBags, execution, SAM rows): the row
  match compared the `native_*_engine*` keys and reported `row-changed`. The
  match now leaves those keys of the row's `details` out, as artifact ids do
  (evidence values nested deeper, such as EventData names, still count); this
  also carries decisions on registry rows written before the engine notice
  left rows
  (`tests/test_d26_submission.py::ReplayHandOffTests::test_replay_on_another_native_engine_carries_review_decisions`,
  `…::test_carry_match_leaves_out_only_the_row_engine_keys`).
- `rapidtriage run ROOT --replay-audit ROOT/rapidtriage-run-<mode>/rapidtriage-run-audit.json`
  without `--output-dir` (or with the audited folder as `--output-dir`)
  replayed into the audited run's own folder: the run rebuilt its case DB and
  audit before the carry read them, so the examiner's review marks were gone
  (0 of 10 left, exit 0). A replay now writes only into a new or empty folder:
  an output folder that already holds files (the audited folder, the folder an
  audit handed over alone records, a copy) stops it before anything is written,
  asking for another `--output-dir`; `--print-plan` still previews
  (`tests/test_d16_run.py::RunAuditReceiptTests::test_replay_writes_only_into_an_empty_or_new_folder`).
- A replay carried a case-JSON bookmark by its pointer alone: when the audited
  output had been rewritten after the bookmark was saved (another row now at
  that pointer), the replay saved the note and report flag on that other row
  with a fresh digest. A bookmark whose saved `row_sha256` no longer matches the
  row at its pointer is now not carried (`original-row-stale` in
  `rapidtriage-review-carryover.json`)
  (`tests/test_d26_submission.py::ReplayHandOffTests::test_stale_bookmark_is_not_carried`).
- `windows-os-account-summary` rows from `.reg` exports could differ between
  runs on the same evidence. Merging account hints for
  `windows-account-lifecycle` copied each hint shallowly, so it wrote the
  other keys' `raw_fields` and `sam_binary_fields` (for example the
  `Users\<RID>` key's F/V) into the account's first hint, which the summary
  row had already yielded; whether the written row had them depended on when
  the run's writer thread serialized it (`artifact_id` too).
  The merge now deep-copies, so each summary hint keeps only its own key's
  values on every path (web runs, CLI `run`, `artifacts`); lifecycle rows are
  unchanged
  (`tests/test_rapidtriage_windows_artifacts.py::test_windows_os_account_reg_export_rows_do_not_change_after_yield`).
- A run's `rules` file and its `known_good_hash_feeds` were taken from
  anywhere on the server when neither root list was set (and from any
  evidence root otherwise): the rule file is read and parsed, and every feed's
  bytes are copied into the run output folder
  (`rapidtriage-known-good-feeds/<sha256>`), where the output-file API hands
  them to whoever holds a token. `POST /api/runs`, `POST
  /api/cases/{id}/runs` and retry now take these two only from under the run's
  own evidence root or output folder, `RAPIDTRIAGE_ANALYSIS_ROOTS` or
  `RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS` (422 with a Korean reason, no run
  created), and only files their reader parses: rule files `.yaml`, `.yml`,
  `.json`, `.yar`, `.yara`; feeds `.txt`, `.hash`, `.hashes`, `.md5`,
  `.sha1`, `.sha256`, `.csv`, `.json`, `.zip` or a folder of them (400
  otherwise). The CLI is unchanged: it reads the examiner's own files
  (`tests/test_rapidtriage_remote_path_confinement.py`).
- `wait: true` on `POST /api/runs` and `POST /api/cases/{id}/runs` ran the
  whole run inside a request thread, so 40 concurrent requests exhausted the
  server's thread pool and `/api/health`, `/` and the run list stopped
  answering (remote-use review R3). The run now goes through the run worker
  pool (`RAPIDTRIAGE_RUN_WORKERS`, default 2) and the request awaits it
  without a thread for at most `RAPIDTRIAGE_RUN_WAIT_SECONDS` (default 60);
  past that it answers with the run still `queued`/`running` and
  `wait_timed_out: true` (`tests/test_rapidtriage_run_wait.py`).
- Image viewer readings (메이린 adversarial review 2026-11-29; labels and
  derived values only — new runs add `color_signature`, so `parser_version`
  becomes media-image-v6 and the content-hash `artifact_id` of media rows
  changes; `frontend/src/features/viewer/views/imageLabels.test.tsx`,
  `tests/test_image_viewer_labels.py`):
  - `ocr_plan.status: queued-not-run` (set at parse time) read as "no OCR
    sidecar"; the OCR panel now says OCR 미실행 when no OCR ran, and OCR
    실행됨 — 텍스트를 찾지 못했습니다 when a 처리-stage OCR batch ran and found
    nothing.
  - `visual_classification` (a 0.45 dimension rule) read as a plain label; the
    caption and the 메타 tab show `… 추정 (신뢰도 0.45, 크기·채널 규칙)`
    below 0.8.
  - Equal pHashes (brightness only) put a blue and a red gradient in one
    similarity bucket. media-image-v6 adds a derived `color_signature` (mean
    RGB of the 2×2 quadrants); `GET /media/similar` items carry `color_match`
    and `similarity` (`same-hash` · `phash-and-color` · `phash-color-differs`
    · `phash-only`); every pHash match reads 검증 필요 and only the same
    SHA-256 reads 같은 해시, the bucket caption says pHash만 — 검증 필요, and
    the `media.phash_dup_cross_folder` flag (v2) keeps every pair (greyscale
    and sepia copies differ in colour) with the colour reading as `color_check`.
  - `source_file_mtime` was labelled 취득 사본 수정 시각 and shown as raw UTC
    text beside a KST grid; it now reads 파일 수정 시각(파일 시스템 mtime,
    분석한 파일 기준 — 사본이면 복사 시각일 수 있음) as a time with its zone,
    UTC and the 수정 kind.
- Remote-use follow-ups, availability (`tests/test_remote_followup_robust.py`):
  - Request bodies had no size cap (audit GAP-6): a few 65 MiB JSON bodies
    were read and parsed whole. Bodies are now capped at 8 MiB
    (`RAPIDTRIAGE_MAX_BODY_BYTES`); `POST /api/hash-sets` keeps its own 50 MB
    cap. An oversized `Content-Length` gets 413 before authentication; a body
    without one gets 413 once it passes the cap.
  - A non-ASCII `X-RapidTriage-Token` header in single-token mode was a 500
    that wrote a crash report and returned its server path, without a token
    (audit GAP-7). The token is now compared as SHA-256 digests of the header
    bytes: 401.
  - `/openapi.json`, `/docs`, `/docs/oauth2-redirect` and `/redoc` were open
    without a token (audit GAP-8); with API auth on they now need it (401).
    Local no-auth mode keeps them open.
  - `rapidtriage web` raises the soft open-file limit toward the hard limit
    (at most 8192, POSIX) and prints it, and runs uvicorn with
    `limit_concurrency` (`RAPIDTRIAGE_LIMIT_CONCURRENCY`, default 1000 and at
    most half the open-file limit), a 5 s keep-alive timeout and a 10 s
    graceful-shutdown timeout. With the 256 limit of a macOS terminal about
    245 idle LAN connections stalled the server (audit GAP-10).
  - SIGTERM / Ctrl-C waited for every `wait: true` request to reach its
    limit (60 s), and Ctrl-C then ran every queued run before the process
    exited (PR #89 review P2). A stop signal now answers waiting requests at
    once with the run's current status, and on shutdown queued runs are
    marked `interrupted` (`job-interrupted-shutdown`) without running.
  - A `wait: true` run that ended just after the wait limit was answered as
    `completed` with `wait_timed_out: true` and no `summary` (PR #89 review
    P3). The status is now read after the wait and `wait_timed_out` follows it.
  - The first `GET /api/cases/{id}/tags` of a case could fail with
    `database is locked` (500) while another examiner was writing: the
    system tags were read and then inserted in a deferred transaction (PR #90
    review). They are now created under `BEGIN IMMEDIATE`.
- Review marks and tags under concurrent users (remote-use review R4): two
  people tagging one row at once lost tags, and concurrent marks on a new row
  created several `review_mark` rows (each with its own citation id). Marks
  and tag batches (and tag deletion) now read and write under `BEGIN
  IMMEDIATE`, `add_tags` merges inside that transaction, case DB connections
  wait up to 30 s for the write lock, and `idx_review_mark_case_target` is
  UNIQUE. Opening an older case DB for writing merges its duplicate marks
  first: the first mark keeps its citation id and takes the newest mark's
  fields and tags (only live tags, so a tag removed or deleted after the race
  does not come back), and a `review.duplicates-merged` audit event lists the
  removed citation ids and the dropped tags (`tests/test_review_mark_atomic.py`).
- Who did what on a shared server (remote-use review R5, R12): the web API
  recorded the name each browser sent (`web-ui` by default) and ignored
  `RAPIDTRIAGE_REVIEWER`. `RAPIDTRIAGE_TOKENS_FILE` now gives each person
  (or `agent:<name>`) a token, and the token decides the author of review
  marks, tags, notes, baselines and case audit entries; client `reviewer` /
  `actor` / `author` names are display values then. Without the file
  `RAPIDTRIAGE_REVIEWER` is the server's author for web writes. Runs record
  `owner` (create, import, retry), cancel and plan control log their actor
  (the control file keeps `actor: web` and adds `by`; the run plan and report
  name that person), run notes record `updated_by`, and removing a run
  leaves a `removed_runs` record in `runs.json`. The action API's `actor`
  follows the token (an `agent:` token is always that agent; a person's agent is
  `agent:<name>@<person>`). The tokens file cannot be combined with a single
  token or disabled auth, is never printed, and tokens are compared as
  SHA-256 digests in constant time. A UTF-8 BOM is skipped, a name cannot
  contain `@` (nor can an action API agent name), and `rapidtriage web` warns
  when other accounts can read the file or a token is shorter than 24
  characters (`tests/test_user_tokens_actor.py`).
- Writes that still recorded nobody on a shared server (remote-use audit
  GAP-5) now record the server's actor (the per-user token's name, else
  `RAPIDTRIAGE_REVIEWER`, else `local-user`): report bookmarks carry
  `created_by` / `updated_by` and every `review_history` entry its `actor`
  (the bookmark's audit record too), and bookmark writes are serialized so two
  people editing at once no longer drop a change; the case report's audit and
  export manifest and the reviewer bundle's audit and manifests record
  `generated_by` (the client's `investigator` stays a display field), and a
  regenerated report or bundle keeps the one it replaces under
  `rapidtriage-case-report-history/<UTC time>/` or
  `rapidtriage-reviewer-bundle-history/<UTC time>/` instead of overwriting it
  (`GET …/reviewer-bundle/file` serves the last built bundle and builds one
  only when none exists, so a download is not a new version). One run's report
  and bundle generation runs one request at a time, so two people generating
  at once both succeed and every kept version is whole; a download that
  re-exports a missing report format keeps the report's `generated_by`. The
  history folders grow by one version per generation with no limit or
  automatic cleanup (a few hundred KB per version on synthetic runs); the
  server never reads them back, so old `<UTC time>/` folders can be deleted by
  hand;
  the original export manifest records `requested_by`; search history records
  the searcher instead of `local-user`; editing or deleting a run saved search
  is an `audit_event` (`search.saved.update` / `.delete`, the deleted row kept
  in its parameters), and a case-DB saved search saved again under the same
  name keeps its original `created_by` (the change is an audit event);
  hash sets record `uploaded_by` and a deletion appends to
  `hash-sets-deleted.jsonl`; analyses and index builds record `requested_by`
  and cancels `cancel_requested_by`; case-DB `import-run` / `ensure` audit the
  actor. The run pipeline's own case-DB import still audits `local-user`
  (`tests/test_remote_followup_actor.py`).
- Per-user tokens follow-ups (PR #92 review P3): the server re-reads
  `RAPIDTRIAGE_TOKENS_FILE` when it changes, so adding a person or removing
  their line (revoking the token) needs no restart; an edit that fails
  validation (or a deleted file) keeps the last good set and logs a warning
  naming the line, never a token. A token holding `" #"` (a trailing comment
  that became part of the token) is warned about. `GET /api/whoami` returns
  the name the server records for the caller (`actor`, `source`: `token`,
  `env` or `null`, `per_user_tokens`; never the token), and the console's
  status bar shows it ("기록 이름 kim"). Run removal records moved from
  `runs.json` to the append-only `runs-removed.jsonl` beside it, so
  `runs.json` no longer grows with every removal; an existing `removed_runs`
  list moves there on the next start (`tests/test_remote_followup_actor.py`).
- Snapshot discovery during evidence identification no longer reports
  "not-detected" (탐지 안 됨) when its 5,000-entry budget cut the walk: a VSS
  export folder past the budget then reads `unknown-scan-limit`
  ("알 수 없음 (탐색 제한)"), `snapshot_workflow` carries `scan_truncated`,
  `scanned_entries` and `scan_entry_budget`, and a `탐색 제한` warning shows in
  `POST /api/evidence/identify` and `rapidtriage evidence`. The walk reads
  folders entry by entry (`os.scandir`), so one folder of 200k files stops at
  the budget too, and run creation (`POST /api/runs`, case runs) no longer
  identifies folder evidence at all (`tests/test_rapidtriage_evidence.py`,
  `tests/test_rapidtriage_api.py`).
- Browser storage (Local Storage, IndexedDB) matches AI service hosts only at
  a host boundary, so GitHub Copilot storage (`api.githubcopilot.com`) is no
  longer labelled Microsoft Copilot and `box.ai` / `bayou.com` no longer read
  as Grok / You.com. The AI-uplift `supported_ai_services` list no longer
  repeats a service per host; its manifest hash changes with it
  (`tests/test_ai_service_domains.py`).
- "더 보기" in the console's text view decoded the original as UTF-8 only, so
  a CP949, UTF-16 or UTF-32 file turned into replacement characters once
  expanded. It now decodes in the order of the server preview
  (`core/doc_text.decode_text_bytes`): BOM (UTF-8, UTF-32, UTF-16), BOM-less
  UTF-16, UTF-8, then CP949. A character cut by the 2 MB cap is dropped instead
  of switching the encoding (`tests/test_source_text_redaction.py::DecodeTextPrefixTests`).
- The console's text views past the preview, "더 보기" and the first 2 MB of a
  text file over the extraction limit, read the raw bytes of `source-file`, so
  a BitLocker recovery password, a saved WinSCP/FileZilla password or a private
  key that the text preview masks showed in clear. They now read the new
  `GET /api/runs/{run}/source-text?path=…&max_bytes=…` (at most 2 MB), which
  decodes and redacts on the server exactly as the preview does
  (`core/docs.redact_document_text`). A secret the cap cuts in two is not shown
  in part: the text ends before it. The response's `redacted` flag puts a note
  over the text saying that secrets are masked. Only 원본 열기 (`source-file`)
  still hands out raw bytes (`tests/test_source_text_redaction.py`,
  `frontend/src/features/viewer/views/fallbacks.test.tsx`).
- `source-preview` masked secrets only in files of the listed text and
  document kinds. A JSON or XML file, a text file of another extension
  (`.ps1`, `.reg`, …), an e-mail body or subject and a ZIP entry's text came
  back with BitLocker recovery passwords, private keys and saved passwords in
  clear. Every textual preview now goes through `core/docs.redact_document_text`.
  JSON and XML are masked in the text, then in each parsed string, so `\u`
  escapes and character references are masked too. E-mail bodies are masked
  before they are cut to the preview length. The payload carries `redacted`,
  and the source, document and e-mail views show the same note as the other
  text views. Secret-store files (`logins.json`, …) come back withheld instead
  of parsed (`tests/test_source_text_redaction.py::PreviewRedactionTests`).
- An SVG shown in the console's image view or thumbnail grid was a `blob:` URL
  in the console's own origin, so "open image in new tab" ran the evidence's
  script with access to the console. It is now a `data:` URL, whose origin is
  opaque. 원본 열기 hands the browser the original as
  `application/octet-stream` (`frontend/src/features/viewer/views/fallbacks.test.tsx`,
  `frontend/src/features/viewer/Viewer.test.tsx`).
- The timeline merged an offset-free local wall clock with a UTC instant
  whose digits matched. A registry row with the local-unknown installation
  time `2024-11-03T01:30:00` and the key LastWrite `2024-11-03T01:30:00Z`
  became one `local-unknown` event labelled `installed, last-written`, and
  the known UTC instant disappeared. Same-instant merges now compare the time
  basis as well as the digits: a UTC instant and an offset-free
  `local-unknown`/`exif-local`/`local`/`device-local` wall clock stay two
  events with their own labels and zones, in either order. Times with explicit
  offsets for one UTC instant still merge. A row's own `timestamp` or
  `timeline_events` item that declares no zone and repeats the text of a mapped
  field verbatim takes that field's zone instead of the UTC default, so it
  still joins that event (`tests/test_d27_timeline.py::TimeBasisMergeTests`).
- Timeline key-row citations did not name their input file. Two registry
  exports passed to one `timeline` run whose rows share a key LastWrite each
  contributed row 0, and both `details.key_rows` entries read
  `(artifacts_windows-registry, 0)`, so neither value could be traced back to
  its file. Every artifact event's `details.source_record`, each
  `details.key_rows` entry and each `details.also_in` entry now also carry
  `input_file`, the timeline input the row was read from
  (`tests/test_d27_timeline.py::KeyRowCitationTests`).
- The timeline Markdown report stated "모든 이벤트 시각은 UTC ISO 8601" and
  `summary.timezone.note` began "모든 이벤트 시각은 UTC로 저장합니다" even when
  events were offset-free local wall clocks (`timezone=local-unknown`), so the
  header and the rows disagreed about which times carry an offset. The storage
  line is now counted from the report's own rows: UTC instants with `+00:00`,
  offset-free local wall clocks kept as their original text (not UTC), or both.
  `summary.timezone` adds `utc_event_count`, `local_wall_clock_event_count`
  and `local_wall_clock_by_timezone`; its `storage` is `UTC`,
  `UTC+local-wall-clock` or `local-wall-clock`, and its `display`/`note` say
  the same. The run report's disclosure section says offset-known times are
  UTC and adds the wall-clock count when there is one. Rows without an offset
  keep their caveat; one without a local label now gets one too
  (`tests/test_d27_timeline.py::ReportTimeBasisTests`).
- A Taskband Favorites or FavoritesResolve value holding exactly 4,096 pins
  (the frame cap) followed by its proper end was labelled
  `partial`/`frame-cap`, the same as a value with 4,097 pins, because the cap
  was checked before the end marker. **Output change:** such values are now
  `decoded` with `end_status` `terminator` or `end-of-value`; `frame-cap` is
  reported only when another frame follows
  (`tests/test_taskband_featureusage.py::TaskbarProviderTests::test_clean_end_at_exactly_the_frame_cap_is_complete`).
- Journald marked an entry with sequence number 0, or with a monotonic time of
  2^55 or more, as fully `parsed` with no limitation, although systemd's
  entry check rejects both. **Output change:** such entries are `partial` and
  carry `invalid-sequence-number` (citing header offset +16) or
  `monotonic-out-of-range` (+32). The raw values and a valid UTC time are kept
  (`tests/test_journald.py::JournalTests::test_sequence_and_monotonic_validity_are_checked_separately`).
- A lastlog row could name a single account for a UID that two accounts share
  when the passwd file exceeded the 4 MiB lookup cap and the second alias lay
  past it; the summary still read `parsed` with `capped=false`. A truncated
  passwd file now names nobody, and lastlog rows and their summary carry
  `account_lookup` (`complete`, `truncated` or `unavailable`), separate from
  the record scan's `capped`. **Output change:** `user` is empty on every
  lastlog row when passwd exceeds 4 MiB; new `account_lookup` field
  (`tests/test_linux_login_accounting.py::LinuxLoginAccountingTests::test_truncated_passwd_never_settles_a_shared_uid`).
- KnowledgeC exported the string value of every known `/app/` stream as the
  subject app's `bundle_id` before consulting stored identifiers, so a
  `/app/webUsage` page URL became the bundle ID even when the linked metadata
  stored `ZBUNDLEID=org.example.browser`. Stored identifiers (object, then
  structured metadata) now come first, and the value names the app only on
  `/app/inFocus`, `/app/usage`, `/app/activity` and `/app/mediaUsage`.
  **Output change:** `/app/webUsage` and `/app/intents` rows without a stored
  identifier have an empty `bundle_id`; a bundle-ID value that disagrees with
  a stored identifier adds the warning `subject-bundle-conflict`
  (`tests/test_knowledgec.py::KnowledgeCTest::test_value_names_the_subject_only_for_streams_whose_payload_is_the_app`).
- A Codex rollout that repeated the same prompt in two turns, with a replay
  (`response_item`) recorded only in the second turn, lost the first turn's
  prompt and exported two rows for the second turn (wrong time, working
  directory and source line). Replays were matched by role and text across the
  whole file. They are now matched only within the same turn, identified by the
  `turn_context` record's `turn_id` when recorded. **Output change:** such
  prompts keep their own turn's row; when one turn holds more progress copies
  than replays, the unpaired copy carries the new flag
  `replay-pairing-ambiguous`
  (`tests/test_ai_agents.py::AgentTests::test_replay_matching_stays_within_the_source_turn`).
- Coding-agent transcript timestamps with an out-of-range UTC offset minute
  (`2024-01-01T12:00:00+01:60`, `-00:60`) were rolled over by the
  date parser into a different, apparently exact UTC instant
  (`2024-01-01T10:00:00+00:00`). RFC 3339 §5.6 limits the offset to hours
  00-23 and minutes 00-59. **Output change:** such rows keep `timestamp_raw`,
  leave `timestamp_utc` empty and carry `timestamp-not-normalized`
  (`tests/test_ai_agents.py::AdversarialAgentTests::test_out_of_range_offsets_are_not_normalized`).
- Native E01 extraction (Python and Rust engines) lost one of two entries in
  an NTFS directory whose names differ only in case (`Foo.txt` and `foo.txt`:
  POSIX namespace, case-sensitive directories). The walk listed the names and
  looked each one up again by name; NTFS looks names up case-insensitively,
  so both names reached the same record. The other record was never
  extracted, one twin's name could hold the other twin's content, and the
  loss was counted in `alias_skips` as if it were an 8.3 alias. Both engines
  now follow each directory entry by its own MFT reference (dissect
  `IndexEntry.dereference`; Rust `Ntfs::directory_entries`), so every record
  is extracted once under its own name; a twin the output drive folds onto
  another name gets the `<stem>~mft<record>[-n]<extension>` name and is
  listed in `output_name_collisions`. A DOS 8.3 alias of a record already
  listed under its long name is still skipped and counted in `alias_skips`,
  and a record named only in the DOS namespace is still recovered. The
  priority pass expands `Users/*` the same way. **Output change:** images
  with case twins recover more files and report fewer `alias_skips`. The Rust
  extension ABI is now 5 (an older build, which loses twins, is refused). On
  a drive that folds case (Windows, default macOS), a parallel Rust copy that
  meets a twin reruns sequentially
  (`tests/test_e01_extract_rust_parity.py::CaseTwinTests`).
- Native E01 extraction (Python and Rust engines) wrote two distinct NTFS
  records to one output file and counted both: names equal after
  `_safe_component` cut them at 180 characters (or replaced characters), or
  names the output drive folds together (`é.txt` composed and decomposed on
  APFS, case twins on Windows/macOS), left only the later body while
  `files`/`bytes` counted two. A source entry named `_deleted_mft` also made
  the deleted-record sweep fail the whole extraction. Each (output folder,
  MFT record) pair now gets its own name: the first record in walk order
  keeps it, later ones become `<stem>~mft<record>[-n]<extension>` (the
  extension kept), checked against the names given in this run and against
  what the output drive resolves before writing; nothing is overwritten or
  merged. **Output change:** `extract_e01_native` returns
  `output_name_collisions` (status, kind, output path, source name and path,
  MFT segment and sequence; first 1,000), the recovered manifest carries it as
  `native_output_name_collisions`, stats add `name_collision_renames` and
  `name_collisions_unresolved`, and the run warns when either is non-zero. The
  Rust extension ABI is now 4 (older builds are refused). The parallel Rust
  copy falls back to the sequential walk when two planned names meet on the
  drive
  (`tests/test_e01_extract_rust_parity.py::OutputNameCollisionTests`).
- With the Rust EVTX engine, the eventlog-file row counted chunks handed to
  the Python decoder (`native_evtx_engine_python_fallback_chunk_count`) but
  not why or where. One valid non-ASCII ANSI string gave a count of 1 and no
  way to find the record. The row now adds
  `native_evtx_engine_python_fallback_reason_counts` (per bounded reason
  code: `non-ascii-ansi-string`, `surrogate-character-reference`,
  `element-nesting-too-deep`, `unrecognized-native-reason`) and cites the
  first switch with `native_evtx_engine_python_fallback_first_reason`,
  `…_first_chunk_index`, `…_first_chunk_offset`, `…_first_record_offset`
  (absolute) and `…_first_record_id` (`null` when nothing switched). These
  are separate from `native_fallback_record_count`, which counts records
  read by the legacy token scan. **Output change:** new eventlog-file fields
  on Rust-engine runs only; event rows are unchanged
  (`tests/test_evtx_engine_diff.py::ProviderEngineSwitchTests::test_python_fallback_cites_reason_and_first_record`).
- The Rust EVTX engine spelled some finite doubles differently from Python's
  `repr`. When a value lies exactly halfway between its two shortest
  round-trip spellings, CPython keeps the even last digit and Rust rounded up:
  `2**50 + 0.25` became `1125899906842624.3` instead of `1125899906842624.2`.
  This changed the string-valued `data` field, the rendered event XML and JSON
  row bytes (`python_float_repr`, shared by `real_text` and
  `push_json_float`). The Rust formatter now breaks those ties to even. A
  13-million-double fuzz against CPython 3.12 (random bits, subnormals, short
  mantissas, parsed decimals, f32 widenings and 2 million exact midpoints)
  shows no differences. **Output change** for the Rust engine
  only: affected Real32/Real64 values and JSON floats now have Python's text
  (`tests/test_evtx_engine_diff.py::ProviderEngineSwitchTests::test_real64_ties_spell_like_python_repr`,
  `evtx_binxml::tests::float_repr_breaks_shortest_ties_to_even_like_python`).
- Console list APIs on large cases (`view=list`, row index of large `files` /
  `timeline` outputs, `/tree` and filter caches): the row index now exists only
  when `json.load` reads the same rows (every element and member is parsed and
  the bytes between them checked once per file revision), so a corrupt or split
  line fails like the full parse instead of serving rows at shifted positions.
  Indexes, kind-filter matches and head-scan values are keyed by the file
  revision `(device, inode, size, mtime)`, re-check it on every read (a file
  replaced or appended to meanwhile falls back to the full parse) and are
  bounded in memory; the file is no longer memory-mapped. `sort=timestamp` on
  the timeline is the console's own evidence-time order (wall clocks of
  undetermined zone apart, 100 ns ticks, events without a time first in `desc`;
  `tests/fixtures/timeline-sort-parity.json` pins it for both sides).
  `view=list` names every value it leaves out (`raw.nested`,
  `pagination.<manifest>`), keeps lists of flat records (Prefetch volumes,
  attachments) that grid columns read, and the viewer says when a row's full
  record is not loaded yet and does not copy it as the record
  (`tests/test_console_api_review.py`).
- On Windows an analysis could vanish from the analysis list for one read. The
  state reader treated the sharing error raised while another thread
  `os.replace`d `analysis.json` (a heartbeat or progress write) as "no state".
  `GET …/search/index` then reported the previous build as `ready` instead of
  `build-failed-swap`. State reads now retry that error the way state writes
  already do (`tests/test_rapidtriage_analyses.py::StateReadRetryTests`).
- One EVTX record holding a character reference to a lone UTF-16 surrogate
  (`&#xD800;`, found in damaged logs) or one JSON export row with a `"\ud800"`
  escape made the whole streamed eventlog collection fail (`failed-isolated`,
  no rows), because UTF-8 output cannot hold a surrogate. The reference is now
  kept as its text `&#xd800;` (as invalid character references already were),
  and the JSON escape as its text `\ud800`. The row discloses this with
  `evtx_lone_surrogate_references` / `export_lone_surrogate_escapes` and the
  caution labels `lone-surrogate-character-reference` /
  `lone-surrogate-json-escape`. No text is dropped
  (`tests/test_eventlog_lone_surrogates.py`).
- EVTX structural scanners read the chunk free-space offset from byte 44, which
  holds the last-event-record offset, instead of byte 48 (chunk header layout:
  libyal libevtx "Windows XML Event Log (EVTX) format", section "Chunk header").
  As a result the last live record of every chunk was labelled slack. Affected:
  the Python scanner in `rapidtriage.core.native_accel`,
  `rapidcore::evtx::scan_evtx` / `rapidcore_native.scan_evtx`, and
  `rapid-worker evtx-scan` / `parse --kind evtx-records`. All of them now read
  the last record offset from byte 44 and free space from byte 48, and fall
  back to byte 44 when byte 48 is zero, as the BinXML decoder already did.
  **Output change:** these scans now report more `allocated` /
  `allocated-or-live-record` records and fewer slack or recovery candidates.
  On the 500,000-record profiling log the count goes from 497,500 allocated +
  2,525 slack to 500,000 + 25. The BinXML event collector
  (`collect_native_evtx_events`) read byte 48 already and its rows are
  unchanged.
- Native E01 extraction names files and directories with a Win32 device name
  (`CON`, `nul.txt`, `COM1.log`, ...) with a leading `_` on Windows, where the
  plain name opened the device instead of a file in the extraction folder.
  **Output change (Windows only):** such entries are now recovered as
  `_CON`, `_nul.txt`, ... Other platforms keep the names.
- The recovered-root manifest of E01/disk-image extractions lists files depth
  first with names sorted instead of in the output drive's listing order, so
  its first 5,000 entries (and the inventory fingerprint) no longer depend on
  the order files were created in on drives that list in creation order
  (exFAT, tmpfs). **Output change:** manifest entry order.
- Merge audit 2026-11-29 group D (`tests/test_audit_1129_collectors.py`):
  - #13 `cataly-hub` reads store text columns as bytes and decodes them, so an
    event text with an embedded NUL is no longer cut at the NUL and a store
    row has the same `text` and `text-length-limit` flag as its
    `events.jsonl` copy.
  - #14 a dori launchd `agent-service` names `Program` when set (launchd runs
    it with `ProgramArguments` as argv), else the first `ProgramArguments`
    entry.
  - #15 a dori migration journal is an unfinished move: its timeline event is
    `started` (the journal's `at`), no longer `migrated`.
    **Output change:** `agent-migration` timeline label.
  - #16 evidence identification marks a snapshot candidate count that hit the
    50-candidate cap with another candidate past it as `scan_truncated: true`,
    with `scan_stop_reason` (`candidate-limit` or `entry-budget`).
  - #17 dori brief (`.migrate-<ms>`, `.handoff`) and `*.noverdict.txt` name
    markers match in any case, as discovery does; the lane key keeps its
    spelling.

### Added

- The console viewer shows a file in a view of its own type instead of a hex
  dump. A PDF renders as pages in the browser's PDF viewer, from the bytes of
  `GET /api/runs/{run}/source-file`, whether or not text could be extracted; a
  toggle switches to the extracted text, which comes first when the search
  keywords hit it. A file named `.pdf` without the `%PDF-` header is reported as
  such and not framed; only its first 1 KB is read to tell. The frame always
  gets the bytes as `application/pdf`, so an HTML polyglot starting with
  `%PDF-` never runs as a page. The PDF is fetched once per file and kept across
  the toggle until the viewer closes. An image the browser cannot decode (TIFF,
  ...) falls back to the server's JPEG preview, and media it cannot play says
  so. A plain-text file over the server's extraction limit opens as text from
  its first 2 MB. A type with no viewer keeps the hex grid under a notice with
  its format, MIME type and size. Each of these states offers 원본 열기. No API
  change.

- The `macos-unified-log` collector extracts log, activity, signpost and trace
  events from stored tracev3 chunksets in offline evidence. Calibrated events
  appear on the timeline with source offsets. Compressed blocks, damaged
  records and missing format strings carry explicit coverage information.
  [Formats, limits and synthetic example](docs/rapidtriage-macos-unified-log.md)

- The `macos-knowledgec` collector reads system and per-user KnowledgeC
  activity streams, including committed WAL rows. It retains raw time values
  alongside UTC timestamps and flags unknown streams.
- The `linux-journald` collector reads persistent systemd journals in regular
  and compact layouts. Entries carry source offsets and raw clock values.
  Field DATA hashes are recomputed (Jenkins or keyed SipHash-2-4) and
  mismatches are flagged. Undecodable fields and damaged structures carry
  diagnostics. Both collectors are selectable in run plans and contribute
  events to the timeline.
- Explorer taskbar records from NTUSER hives and `.reg` exports, on both
  registry engines: `execution-feature-usage` rows now carry the user, the
  value name and the raw key LastWrite FILETIME, and report a count only for an
  integer value within the DWORD range; `registry-taskband-pin` rows resolve
  Favorites item ID lists and FavoritesResolve Shell Links;
  `registry-taskband-summary` discloses each value's walk (undecoded frames,
  why it stopped, caps).
  **Output change:** a registry row whose own timestamp restates its key-scoped
  LastWrite now joins the single per-key timeline event instead of adding one
  event per value (affects `registry-known-dll`, `registry-network-share`,
  registry `execution-pca`, `execution-feature-usage`, `registry-taskband-pin`,
  `ssh-known-host`, `desktop-wallpaper` and enabled `startup-item` rows;
  artifact rows are unchanged). Every key-scoped timeline event now lists the
  rows it stands for in `details.key_rows` (artifact type, output, row index,
  value; up to 1,000, then `key_rows_truncated`) with the full
  `details.key_row_count`.
- Linux login accounting in `linux-system`: utmp, wtmp, btmp (live and
  uncompressed rotations) and sparse lastlog in the 384/292-byte glibc x86
  layouts, with per-file `linux-login-accounting-summary` rows for damage,
  truncation, caps, unknown layouts and compressed rotations. See
  `docs/rapidtriage-parser-coverage.md`.
- Opt-in Rust EVTX chunk decoder (`rapidcore_native.EvtxChunkDecoder`),
  selected with `RAPIDTRIAGE_EVTX_ENGINE=rust` or
  `--eventlog-evtx-engine rust`. The default stays Python. Rows are identical to
  the Python decoder's (`tests/test_evtx_engine_diff.py`). See
  `docs/architecture/rust-bootstrap.md`.
- Opt-in Rust engine for the native E01 -> NTFS file extraction
  (`RAPIDTRIAGE_E01_EXTRACT_ENGINE=rust`, built with
  `python scripts/build-e01-extract-native.py`): its own EWF v1 reader and
  parallel copies (`RAPIDTRIAGE_E01_EXTRACT_THREADS`), with the tree and stats
  of the Python engine (`tests/test_e01_extract_rust_parity.py`). It hands the
  image to the Python engine, and records why, when it fails, when the output
  drive nears its free-space reserve, when corrupt metadata asks for a read
  over 256 MiB, and on Windows without long-path support when an output path
  reaches 248 characters. Parallel copies whose targets meet on the output
  drive (names equal after sanitizing, case or Unicode normalization) are redone
  sequentially. Segment sets the Rust EWF reader does not take (Ex01, damaged
  chunk tables) and chunks that fail their checksum are read through pyewf.
- Indicator extraction can use a Rust worker for URLs, IPv4 addresses and hashes. Set `RAPIDTRIAGE_RUST_INDICATORS=1` to enable it. The worker reads JSONL artifact record streams itself, applying the Python field policy, and returns only scalar fields with candidates. Rows and Unicode text outside its exact subset go to Python. Other outputs send ASCII scalar fields in batches. The indicator output and run disclosures record worker use and fallback; after a worker failure Python resumes from the last applied checkpoint. [Build and validation instructions](docs/architecture/rust-indicators.md)
- Opt-in Rust $MFT / $UsnJrnl:$J parser (`engines/rust/crates/rapid-ntfs`,
  module `rapid_ntfs_native`), selected with `RAPIDTRIAGE_NTFS_ENGINE=rust` for
  the NTFS-meta analysis. The default stays Python. Rows are identical to the
  Python parser's (`tests/test_rapid_ntfs_parity.py`); a missing or stale
  build, a Rust error, or a consumer that reads Python-only fields (hashes,
  attribute-list resolution, USN cursor window) falls back to Python and
  records why in `native_mft_engine*` / `native_usn_engine*` run metadata.
  Build with `python scripts/build-rapid-ntfs.py`. See
  `docs/architecture/rapid-ntfs.md`.
- With the Rust EVTX engine selected, event and detection rows are walked for
  BitLocker recovery passwords in Rust
  (`rapidcore_native.redact_recovery_passwords_in`). Any string that could hold
  one still goes through the Python `redact_recovery_passwords`, so the output
  is identical (`tests/test_evtx_engine_rows_diff.py`). About 10× faster per
  full-detail row: 580–670 µs down to 50–65 µs.
- With the Rust EVTX engine selected, the eventlog stage folds and strips
  per-type/per-file constant blocks (`artifact_type_profiles`) in Rust
  (`rapidcore_native.profile_observe_details`, `profile_common`,
  `profile_strip_level`), and readers of that eventlog output expand rows with
  `profile_merge`. Equality stays type-strict (`True` ≠ `1` ≠ `1.0`, `-0.0` ≠
  `0.0`), key order and object identity are kept, and anything other than plain
  JSON values goes to the Python code, so profiles and JSONL bytes are identical
  (`tests/test_evtx_engine_rows_diff.py`). On 50,000 events, compaction CPU
  went from 6.4 s to 1.6 s.
- With the Rust EVTX engine selected, the eventlog stage writes its JSONL rows
  with `rapidcore_native.dump_json_row`: the text of
  `json.dumps(ensure_ascii=False, separators=(",", ":"), default=json_default)`,
  including Python float `repr`, `NaN`/`Infinity`, big ints and `default=`
  conversions. Subclasses of str/int/float/list/tuple/dict, non-str keys, lone
  surrogates, deep nesting and errors go to `json.dumps`
  (`tests/test_evtx_engine_rows_diff.py`). About 2.8× faster per row.
- With the Rust EVTX engine selected, triage-detail event rows are projected in
  Rust (`rapidcore_native.EventlogTriageProjector`, the port of
  `triage_eventlog_details`): same keys, order, values and types; values it
  cannot reproduce exactly (subclasses, custom objects, lone surrogates in
  bounded text) go to the Python function
  (`tests/test_evtx_engine_rows_diff.py`). About 2× faster per row (18–23 µs
  down to 9–10 µs).
- Five evidence collectors for AI coding agents: `claude-code`, `codex-cli`,
  `gemini-cli`, `editor-chat` (Cursor and VS Code-family chat storage) and
  `agent-mcp` (MCP server configuration). Dated messages, tool calls and tool
  results appear in the timeline. Secrets are redacted before output, SQLite
  is read from a verified private snapshot, and rows without a recorded
  version carry `version-unknown`. See `docs/ai-agent-artifacts.md`.
