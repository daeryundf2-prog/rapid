# Changelog

## Unreleased

- Rapid 0.2.2 integrates the January changes with 0.2.1. Resume earlier runs to refresh affected parsers and rebuild the search index.

### Added

- New English aliases are considered after existing mobile row rules, and unknown units stay unassigned.
- Cloud export roots recognize localized mail, message, file and account columns while keeping the original row.
- File lists, search index exports and usage counters share localized table parsing and retain the recorded column names.
- Event log tables recognize localized identities, times and provider fields in CSV, JSON, HTML and XLSX.
- Mobile imports read XLSX worksheets and HTML tables and skip title and blank lines before a table header.
- Korean call durations, directions and outcomes are interpreted and domestic mobile numbers carry a separate international form.
- Mobile exports recognize Korean and Japanese columns in context and keep the source row, including unknown headings.

- `LICENSE` states that Rapid is not open source and that its copyright belongs to yohak2; the wheel and
  the Windows bundle carry it.
- The third-party notice also lists the Rust crates and C++ libraries compiled into Python packages, the PDF character maps
  and SQLite, and says where the source of an LGPL library is. A package whose inner code has an unknown
  or disallowed licence stops the release. `docs/rapidtriage-third-party-licenses-ko.md` lists what others made.
- The Windows bundle leaves out the parts of pyarrow for cloud storage and remote transfer, which Rapid does not use (28 MB).
- An image of which only one of several partitions was processed no longer reads as complete. When a partition of
  2 GB or more with a known file system or encryption was left out, the run is `일부 완료`, and 처리 문제, the limits
  of the report and 분석 못 한 데이터 name its number, size, file system and start sector. EFI, reserved and recovery
  partitions do not count, and a run whose start sector was given stays complete with the others in its limits.
- The console has a dialog for hash lists (`해시 목록`): upload a text, CSV or NSRL list, see how much of
  it was read, search the open run for its files or hide them from the search results.
- The comparison of cases (교차 케이스, `cross-case-correlate`) also lists the same phone number, mail
  address or postal address in two or more cases or evidences, with the stored value and a link to the
  record on each side. `+82 10-1234-5678` and `01012345678` are one number. An equal value does not say
  that it is the same person, and the result says so.
- A browser or other SQLite database that was copied while a write was unfinished is read instead of
  being refused as damaged. The unfinished write is undone on a private copy, and only when its journal
  is shown to belong to that database; else the stored state is read. The row, the SQLite view, 처리 문제
  and the report say which, with the row counts that differ. The evidence is not changed.
- Network and application usage of `SRUDB.dat` (sent and received bytes per program and user) reaches
  the timeline, the rule for large uploads and the tree. The check for unread evidence covers the whole
  disk, not its first 20,000 files.
- `--resume` keeps the results of an E01 or raw image with more than 5,000 files, and a case DB left by a
  power failure is repaired instead of blocking every later run in that folder. Large disks start fewer
  collector processes.
- `e01-hash` says whether the hash stored in an E01 is that of its content, and why when it could not compare.
  A part of another image among the segments shows there.
- An E01 whose disk could not be hashed at intake is reported as not hashed. A damaged start of an
  exported event log is told, and documents of the user come before installed ones in the first look.
- `scripts/public-image-eval.py` compares a Rapid run of a public disk image with Sleuth Kit
  and independent parsers in one command, and `scripts/public-nist-leakage-answers.py` checks
  a run of the NIST Data Leakage image against NIST's published answers, with times, senders,
  recipients and paths: 441 of 504 items found, 36 missing, 27 wrong. In 26 of the 63 the published
  text has a slip or differs from the evidence. 379 published values are not compared. An earlier
  count, 274 of 274, left most times and names out. `docs/public-image-validation.md` lists all of it.
- Outlook PST and OST files are read without any external tool: ANSI and Unicode PST, and the OST
  of Outlook 2013 and later. Messages, attachments, embedded mails, calendar items (with changed
  occurrences), contacts and distribution lists appear as rows, every item and its attached
  documents are searchable, and a row opens in the viewer as a mail. Each row names the mailbox,
  folder and node id. Mails that are still stored but in no folder list are marked `orphan`; free
  space is not searched. Damage costs only the damaged item and is counted and named in the mail
  container row and the run warnings. `RAPIDTRIAGE_EMAIL_EXTERNAL_TOOLS=1` still switches to an
  installed pffexport or readpst; the statuses `tool-missing` and `disabled` are gone, and the
  string inventory (`email-mailbox`) of a PST/OST is written only when the file cannot be read.
- The console explains failures and gives support without a terminal. A failed, interrupted or
  partial run shows its Korean cause and next action in the run list, the intake page and the
  processing page, with the code and the recorded error text folded; a run with errors or warnings
  shows their count, linked to 처리 문제. The top bar's colour menu is now 설정: colour mode, reviewer
  name, the usage-record switch with its state, version, the Korean manual and 지원 파일 받기
  (`GET /api/support-bundle`). The first verdict or note without a reviewer name asks for it once.
  New runs check the output folder first and show the reason beside the field. The report dialog
  offers every template with its limits (`GET /api/case-report/templates`), 감정서 초안 included, and
  the reviewer bundle's SHA-256 is shown where it is made. `GET /api/runs` adds `problem_counts`;
  `failure` is also set for partial and interrupted runs. 처리 문제 counts each item by its own level:
  a failed result check is an error, and notices are no longer counted as warnings.
- The viewer finds a word in a whole text file, not only in the 2 MB it shows
  (파일 전체에서 찾기), with progress, cancel and resume; a hit opens in hex at its
  byte offset. `GET /source-search` decodes text files over 2 MB as the viewer
  does (UTF-8, CP949, UTF-16/32), returns byte offsets in the source and masked
  snippets, and names guessed encodings and undecodable bytes. The same release
  fixes console navigation: byte offsets open in hex, mixed artifact rows are
  restored by identity, viewer history survives a grid refresh, deleting a case
  no longer reports an error, the case wizard keeps processing groups, detections
  open their event, and stopped runs show what they finished.
- A run in which a stage failed or was cut short is 일부 완료 everywhere: run list, console, reports and
  the command line, also after the run is reopened, resumed or imported. One sentence names the stage
  and what the results lack, for example that the browser traces are missing or that search works
  without an index. Runs recorded before this change are read the same way. A missing optional tool
  stays a notice. `rapidtriage run` still exits 0 for such a run (130 after a cancel, 1 for a carve step
  that skipped input); scripts read `outcome` in `rapidtriage-run-plan.json`. Resuming after a failed
  collector now rebuilds the timeline and indicators that lacked its rows.
- A finished run folder can be opened from another path or under another name: its files are read from
  where it is now, and verdicts and notes made on it are shown. They follow what the folder itself
  records, so verdicts of a different run are never attached; the intake page names verdicts in the
  folder that could not be assigned (`other_cases` in `GET /api/runs/{id}/review-counts`).
- A single case can be removed from the case list (케이스 지우기, `DELETE /api/cases/{id}`). Only the case
  record and its links to runs go; the dialog lists the evidence and result folders that stay, the
  runs keep their verdicts, and the removal is written to the case audit trail. A case with a run or
  an evidence hash in progress is not removed.
- Step messages, problem details and plan notes that older runs recorded in English, and common file
  and database errors, are shown in Korean. The recorded files keep their text.
- FAT12, FAT16, FAT32 and exFAT partitions of E01 and raw images (USB sticks, SD cards, dashcam
  cards) are extracted without Sleuth Kit, also when the media has no partition table or the raw
  image is split into parts. Raw images with an NTFS partition no longer need Sleuth Kit either.
  Korean long names, 8.3 names (read as code page 949, in the case Windows recorded), volume label and
  file times are kept. Deleted files are recovered on the assumption that their content was stored in
  the next free clusters and are marked as such. Files of a quick-formatted stick, or of a folder whose
  parent is gone, are found in the free space. Logical drives of an extended partition are listed. Damaged entries (looping or shared
  cluster chains, sizes past the volume, unreadable sectors) are skipped, counted and named in the
  warnings. A BitLocker To Go stick is named as encrypted: only its unencrypted reader files are there.
- Mails that Windows Search indexed are read from `Windows.edb` (Windows 7 to 10) and `Windows.db`
  (Windows 11), so a mail deleted from the mailbox can still be found: subject, sender, recipients,
  sent and received time, folder, conversation, attachment names and sizes, and the beginning of the
  body (up to 1,024 characters). The rows are ordinary mail rows with their own node,
  이메일 사본(Windows 검색 색인), and say that they come from the index; the same mail in a PST or OST
  is not hidden and not matched. Calendar items and contacts of the index are counted, not listed.
  What could not be read of an index is counted in the notes of the collector.
- Files and folders that Windows Search indexed are listed one by one instead of as text fragments:
  path, size, created, modified and accessed time, time of indexing, owner, kind and the beginning of
  the text. When the evidence is a whole volume, files that are no longer in it get a node of their
  own, 지금 증거에 없는 파일, and only their times go on the timeline. Other volumes, folders left empty,
  triage collections and incomplete extractions are not judged. Web pages (Internet Explorer, Edge)
  and Sticky Notes of the index are listed too. Text fragments of `Windows.edb` appear only when its
  table cannot be read. At most 50,000 files that the evidence still holds and 100,000 other files
  are listed per index, and the notes give the number left out.
- The log of the older Google Drive client (`sync_log.log` of Google Drive and Backup and Sync, with
  rotated files) gives rows for account sign-in and sign-out, files appearing, renamed or deleted in
  the sync folder, finished uploads, downloads and deletions, sharing set and ended, and uploads without a
  recorded end, with the log's own time zone, the file's MD5 and modified time where logged. Lines in
  an unknown format are counted on the client's inventory row.
- The FAT and exFAT reader was compared with Sleuth Kit on 17 public images of real sticks, camera cards
  and test volumes (7,363 files). From the NIST Data Leakage media it returns all 5 documents of the
  exFAT stick and all 17 deleted documents of the quick-formatted FAT32 stick, equal by SHA-1. See
  `docs/public-image-validation.md` for the differences.
- Files deleted from a FAT or exFAT volume are marked as deleted in the file list, timeline and case
  database, with their old path and stored times. Deleted files whose content is gone are listed with
  name, size and times. An old name left by a rename is not counted as a deleted file.
- FAT times carry no time zone. The file list, timeline, report and console show them as written
  (현지(미확정)) and never shift them, and a last access is shown as a date.
- UDF and ISO 9660 discs (E01, raw and `.iso`) are extracted without external tools. Files deleted or
  renamed on a CD-R written like a USB stick, or left out of a later session, are recovered from the
  records the disc still holds, with name, times and content as they were. From the NIST Data Leakage
  CD-R all 17 deleted documents are recovered, equal by SHA-1. Discs with a sparing table (some CD-RW,
  DVD-RW and DVD-RAM) are refused with the reason.
- A word in the name of a case or output folder no longer makes evidence of unrelated files. In a case called "AnyDesk" every file was
  listed as a remote control trace; the same held for local AI programs, web server logs and a few Windows collectors. A note says how many files were not taken for such
  traces and which folder to choose when it is part of the evidence.
- An ISO file stored on an ISO 9660 disc could make an earlier session, or a folder, look like the newest state of the disc:
  deleted files were listed as existing and newer ones as deleted, or files as renamed that never were.
- An image that lacks the end of its disc is told. Its files are read as before, but deleted files can then
  look like existing ones, and later files are absent. The run is `일부 완료` and names what is not certain:
  records behind the last file table of a CD-R, a last ISO 9660 session whose folders are not in the image,
  or an image shorter than the disc states.
- The run report names the partitions of an image that were not extracted. An image with NTFS and
  FAT partitions still extracts the NTFS one unless a start sector is given.
- 메일 is an entry of its own in the console tree and a tile on the intake page. It counts every
  message once (EML, MBOX, MSG, mails in a ZIP, PST/OST, mail programs, cloud exports) and opens exactly
  those rows. The list shows 시각, 보낸 사람, 받는 사람, 제목, 첨부 and 폴더; several recipients read
  `이영희 외 3명` with the whole list in the tooltip. The viewer is titled by the subject and shows the
  date in the display time zone, with the header as written below it. A search hit in a mail is named
  by its subject and typed 메일; a hit in an attachment is named by the file, with the mail's subject
  as its source. The repeated subject column, the 문서/메일 색인 entry under 메신저·메일 and the
  conversation block of a single mail are gone.
- The search index now holds the text of PST/OST items and their attachments. Rebuild the index of
  an existing case (색인 만들기); older indexes are reported as stale.
- An attachment of a mail (EML, MBOX, MSG, mails in a ZIP, PST/OST) can be saved from the mail view
  with 저장, and so can the attachments of a mail or MSG file that is attached to it. The whole
  attachment is written under its own name, its SHA-256 is shown after saving, and the
  export is recorded in the case's audit events. Outlook attachments over 1 MB are no longer refused;
  the limits are 1 GB per Outlook attachment, 256 MB per EML or MBOX message and 64 MB per attached
  MSG file.
- The mail list opens in time order, oldest first, also when mails of several sources are mixed
  (`GET /artifacts?sort=timestamp` accepts several `kind`). Time conditions now also apply to EML,
  MBOX and PST/OST mails.
- The intake overview shows tiles only for questions with records. The others are named in one line,
  기록 없음, and those whose source was not processed, or only in part, in a second one, 처리하지 않음.
- Alternate data streams of NTFS images are recovered without Sleuth Kit, up to 1 MB each and
  50,000 per partition. `Zone.Identifier` rows (where a file was downloaded from) now also appear
  for E01 and raw images read by the built-in reader. Streams of deleted files are not recovered,
  and streams over a limit or that cannot be read are counted in the warnings.
- Files that exist on an NTFS image read without Sleuth Kit show the created, modified, accessed and
  changed times of the original in the file list, the timeline and the reports, to 100 ns, instead of the
  time of the extracted copy. A file whose record cannot be read still says that its time is that of
  the copy. A verdict made on such a file follows it when an older run is processed again.
- The change journal of an NTFS image (`$UsnJrnl`) is extracted in a normal run. Renames of documents,
  pictures, videos, archives, mails and databases are found in the whole journal, the newest 5,000 per
  volume; of other changes the first 5,000 records are listed, as before. From the NIST Data
  Leakage PC all 48 renames of the answer key are listed.
- The file list of 전체 처리, which covers the `Users` folder, now has the deleted files that were in it
  or whose folder is unknown, and with Sleuth Kit also the recorded times, alternate streams, empty files
  and files with long paths. The list of a 복구 run had only the Recycle Bin; it now has the deleted files
  of every folder.
- Linux package history: installs, upgrades and removals from the `apt` and `dnf` logs, with the command and
  user where recorded.
- Linux systemd timers, and password settings from `shadow` (method, last change, expiry; never the hash).
- macOS shell history with session, installed software history, and login items (all versions up to macOS 13 and
  later) with program, developer and state.
- macOS FSEvents logs: paths with their change flags. The format holds no time.
- LZ4 in the macOS unified log and the systemd journal, and Zstandard in the journal (needs Python 3.14 or the
  package `backports.zstd`).
- `case-db --rebuild-search-indexes` also brings a case database of an older version up to date.
- `case-restore --force`.
- `rapidtriage report-numbers REPORT.md --case … --manifest … --run-summary …`
  checks a case report's numbers against the records it was made from
  (`rapidtriage/core/report_number_check.py`). The count and size lines the
  generator writes from records must equal them (a difference names the line
  and the record and exits 1); every other number in the prose is listed as
  `typed` when no record carries it, for a person to check. The idea follows
  autoresearcher's `ars paper check-numbers`
  (https://github.com/betive37/autoresearcher, Apache-2.0); no code is copied.
- `scripts/third-party-notices.py` writes the third-party licence notice of a distribution
  (Python packages, console packages and fonts, Rust crates) and fails on an unknown or
  disallowed licence.
- Near-duplicate text grouping of the files stage has a Rust engine
  (`rapid-textdup`, module `rapid_textdup_native`, default `auto`,
  `RAPIDTRIAGE_TEXTDUP_ENGINE` pins it). It ports CPython 3.12
  `difflib.SequenceMatcher` line for line and returns the same linked pairs as
  the Python reference (`files.python_near_duplicate_pairs`), so the group rows,
  `group_fingerprint` and the duplicate manifest hash are byte-identical. Whole
  stage, process CPU: 200 mixed 4 KiB texts 44.0 s → 0.61 s (0.21 s wall on 8
  threads), 200 logs of one format 389.9 s → 9.2 s (2.5 s wall), 30 mixed
  32 KiB texts 98.3 s → 1.9 s (0.8 s wall). The comparison now gives
  `ratio()` at most 2^30 characters per run (`len(left) + len(right)` per pair,
  in pair order, the same on both engines); pairs past it are not linked and
  `fuzzy_text_duplicate_profile` discloses them (`budget_exhausted`,
  `budget_skipped_pair_count`, `truncated`, `truncation_reasons`) with the
  characters used and the engine that ran (`engine`, `engine_requested`,
  `engine_fallback_reason`). No measured corpus reaches the budget. See
  `docs/architecture/textdup-rust-engine.md`, `tests/test_textdup_rust_parity.py`
  (20,000 fuzzed pairs bit-identical to `difflib`) and
  `scripts/textdup-benchmark.py`.
- `rapidtriage verify <bundle.zip | output folder | audit.json>` recomputes the recorded file
  hashes and the audit hash chain offline and prints a Korean line per item. It checks integrity,
  not who made the deliverable. Reviewer bundles record `member_hashes`; the archive's SHA-256 is
  in `<bundle>.zip.sha256` and the `X-RapidTriage-SHA256` download header.
- The artifact viewer uses `rapidcore_native` to build JSONL sort indexes and
  scan eligible whole-kind path and time filters. Set
  `RAPIDTRIAGE_VIEWER_SCAN_ENGINE=python` to use the reference scanner. Ready
  sort responses identify the engine that built the index.
  [Viewer scan behavior and benchmarks](docs/architecture/viewer-jsonl-scan.md)
- Case memory for multi-session work: examiners and agents keep notes in the run's case
  DB. A note is a fact, a decision, an open item or a hypothesis. A fact cites at least one
  run row, recorded with its locator, row SHA-256 and the row's verdict and verdict version
  at that moment. Notes are append-only: a correction supersedes the old note and a
  withdrawal needs a reason; nothing is deleted. Every write leaves a `memory.*` audit row in
  the report's hash chain. `GET /api/runs/{id}/memory/brief` gives a session-start summary
  (default 2,000, at most 4,000 estimated tokens). The same `brief_id` returns byte-identical
  text, `since` lists only what changed, and a cited row whose verdict is no longer the one it
  had when the note was written is flagged (a row re-marked back to that verdict is not).
  `memory/{id}?verify=true` re-reads the cited rows (digest and current verdict). Search uses
  trigram FTS, or a substring scan for 1-2 characters. An applied `actions/mark` can write
  its decision in the same transaction (`memory`). Review history lists the notes citing
  each verdict. `/api/cases/{id}/memory` merges the notes of a workspace case's linked runs.
  `run --replay-audit` carries active notes and re-links their rows by content, or leaves
  them `unresolved`; a duplicated row keeps its pointer only when both runs hold the same
  copies. The replay exits 1 when an active note cannot be carried (the carryover record
  gives the reason). The case report and the case-DB report export add an opt-in
  "분석 메모(참고)" appendix that keeps facts apart from analyst interpretation. Local only:
  no LLM summaries or embeddings. See `docs/ai-action-api.md` (#211).
- The app keeps a log file (`RapidTriage/logs/rapidtriage.log` in the app data folder, at most five
  files of 2 MB) with the traceback of a failed run. A failure names its cause and next step in
  Korean (`failure` on the run, in API 500 answers and on the command line).
  `rapidtriage support-bundle` and `GET /api/support-bundle` write one scrubbed ZIP for support,
  with no evidence content or evidence file names.
- Prefetch uses the staged rapid-memscan XPRESS Huffman decoder for bounded MAM streams. The Python decoder remains available through `RAPIDTRIAGE_MEMSCAN_ENGINE=python`. The run audit's `memscan` entry reports `segment_scan` and `prefetch_xpress` separately; a residue pass the Rust engine fails partway is recorded only as its Python redo, with the failure as fallback reason, as its rows say.
- The streaming Prefetch, registry, recent-files and shellbags collectors can use rapidcore for JSONL encoding and profile folding. Select the Python writer with `RAPIDTRIAGE_ROW_ENGINE=python`. A kernel that fails at run time hands the rest of the collection to the Python writer; the artifact summary (`row_kernel_fallback_reason`) and the run audit's `row-pipeline` entry (`executed`, fallback counts) record it. A value a kernel declines (outside the exact JSON shapes it reproduces) is written by the Python reference within the Rust writer and is not counted as a fallback.
- Self-contained Windows bundle `rapidtriage-<version>-windows-x64.zip`
  (`scripts/build-windows-bundle.py`): unpack it and start `start-rapidtriage.bat`; no Python,
  internet or administrator rights needed. `check-rapidtriage.bat` checks the files and runs
  doctor. `installer.iss` builds a per-user installer from it.
- `rapidtriage --version`; `/api/health` and doctor show the version too.
- Mails (EML, EMLX, mbox) and documents inside ZIP files are read without unpacking them: mail
  rows, search text, timeline events and the viewer use the path `archive.zip::member`. What a ZIP
  keeps unread (encrypted, damaged, over a limit or nested archives) is reported.
- Outlook MSG files (mails dragged out of Outlook) and OFT templates are read as mails instead of as
  loose strings: subject, sender and recipients with their SMTP addresses, times, transport headers,
  text, HTML and RTF body, attachments with SHA-256, embedded messages, calendar items, contacts and
  tasks, from Unicode and ANSI files (the row says when a code page was guessed). They are searchable
  with their attached documents, and the viewer opens the file as a mail while hex and download keep
  the original bytes. MSG files attached to other mails are read too, and MSG, PST and OST files
  inside a ZIP are read without unpacking it, up to 256 MB each. Damage costs only the damaged part
  and is named in the row and the run warnings; a file that is no Outlook item keeps its string
  inventory. Task rows, of mailboxes too, have status, dates, owner and progress. OLE documents (DOC,
  XLS, PPT, HWP) go through the same reader, which now stops at looping sector chains and folders.
- The text of mail attachments is searchable, including documents in attached ZIP files. The report
  counts the attachments and says why the others were not read.
- `ntfs-meta` works without Sleuth Kit: a built-in reader extracts `$MFT`, `$UsnJrnl:$J` and
  `$LogFile` from raw and E01 images. Before, only the boot sector was read.
  A run that read only the start of a large `$MFT` or USN journal now warns and names this analysis.
- The `herdr-sessions` collector reads terminal layouts, named sessions and recovery
  copies. Each pane identifies its workspace, tab, working directory, worktree and
  detected agent from `session.json`, its `session-snapshots/` and `session-backups/`
  copies and named sessions. The session ID or session-file path links it to its transcript.
  Launch and resume records export the program and any `--env-file` paths. Other
  arguments stay private. Recovery copies use the time in their filename and carry
  `layout-preserved`. Name matching ignores case, and a copy with an out-of-range
  timestamp retains an untimed row. Pane history from `session-history.json` defaults
  to counts and SHA-256.
  With `pane_history_text`, the collector redacts the whole text before retaining its
  last 8,192 characters. It also reports pane starts and exits, workspace, tab, save
  and API events, warnings, plugins, storage settings and the last detection-rule
  check. See `docs/ai-agent-artifacts.md` (#87).
- Mail and rows inside Takeout and other export ZIPs are read up to 200,000 messages per mbox
  (was 50; 200 for a loose mbox) and 200,000 CSV or JSON rows; CP949 and UTF-16 files are read,
  with the encoding on each row. SRUM is read up to 1,000,000 rows (was 20,000).
- A file that could not be read, or was cut at a limit, appears with its Korean reason and next
  step as a `collection-error` row, in the run summary and in the report.
- The `orca-bots` collector reads `profiles/<id>/profile-state.db`, legacy
  `orca-data.json` and bot homes in `.orca/bots`. Records cover bot identity, agent,
  model, permission mode, request channels, chat session and member count.
  `bot-items.sqlite` supplies item status, links and history, `bot-work.sqlite`
  links conversations to tasks, and `orchestration.db` supplies requests, outcomes
  and worker dispatches with their worktree (`cwd`). Background look-around and
  tidy-up runs and suggestions are included. `SOUL.md`, `MEMORY.md` and `memory/*.md`
  yield size, line and character counts and SHA-256. Memory revisions identify their
  editor and added/removed line counts. The `bot_memory_text` option enables redacted,
  length-limited text. Cloud-profile records identify linked accounts from
  `orca-profile-index.json` and the name and seal format of session, connector and
  service credential files. Worker arguments, environment and
  credential contents stay private. Both agent collectors include their text opt-ins
  in the collection cache key. See `docs/ai-agent-artifacts.md` (#88).
- The media-image collector reads the steganography and authenticity windows once per
  image. The optional Rust scanner in `rapid-collect` counts byte frequencies and
  searches for embedded signatures and metadata hints. `RAPIDTRIAGE_MEDIASCAN_ENGINE`
  accepts `auto` (default), `python` or `rust`. Doctor reports the build, and the run
  receipt records which backend processed the images. See the
  [media scan engine notes](docs/architecture/media-scan-rust-engine.md).
- `POST /api/run-output-check` names the output folder a run would use, whether it can be written
  and how much space is free. A run start refuses an unwritable folder the same way.
- Collection can share one file index among a run's stages and providers. Set
  `RAPIDTRIAGE_COLLECTION_INDEX=1` to opt in. Its default scanner is Python,
  and `RAPIDTRIAGE_COLLECT_ENGINE=rust` selects the optional native scanner.
  The default run still uses the original Python walk, as do writable runs with
  their own output inside evidence. Runs isolate their caches, verify file identity
  before reading, retain partial directory results and report changed inputs. Reads
  and full-file hashes are deferred until needed. A resume reads changed evidence in full.
- Korean user manual (`docs/rapidtriage-user-guide-ko.md`), served at `/manual` while Rapid runs,
  without a token or internet. `scripts/build-user-manual.py` builds the page.
- `GET` and `PUT /api/telemetry/settings` show and change local usage recording. An environment
  variable that decides it locks the setting.
- Console 계열 개요 (craft-study S1) on the 접수 dashboard, under 날짜별 활동: one small multiple
  per artifact family (browser, EVTX …; files and documents as themselves) — name, timeline event
  count, one mini bar per day (month / bucket past that) on the case's common axis (display zone;
  neighbouring bars merge into spans when the column cannot hold one 2 px bar each — 390 px,
  200 % zoom, 240 buckets), bar heights per family (said in the heading), verdict glyph counts of
  its artifact / file / document marks ("n+" when the review map was truncated), the busiest
  bucket ("가장 붐빈 시각 … · n건") whose first three events unfold (the largest family's open;
  the rest load when opened), 이 계열만 (its tree node) and 타임라인에서 보기 (that family's events
  in its busiest span — the timeline total equals the bar's count); 결과 없는 계열 is the evidence
  tree's own empty set (the same count as its toggle), and families with records but no timed
  event fold into the same line.
  `GET /api/runs/{id}/timeline-histogram` takes `group=kind` (the default response is unchanged):
  the same buckets with `sources` / `by_source` keyed by an artifact event's `details.kind`
  (files / docs keep their source), up to 64 named families, plus `group` and `other_sources`
  (the families folded into `__other__`). `GET /api/runs/{id}/timeline` takes the row condition
  `family` (repeatable, at most 512; the same keys — `row_conditions.event_family`), which the
  timeline route keeps as URL `family=` with a 계열 chip; the other listings answer it with the
  strict-filter 422. 날짜별 활동 shares the `group=kind&instants=1` response with 계열 개요;
  both count only events their time filters can select and show omitted wall-clock counts
  (`rapidtriage/api/app/timeline_hist.py`,
  `rapidtriage/api/app/row_conditions.py`, `frontend/src/features/dashboard/FamilyOverview.tsx`).
- Console detail head (craft-study S3): under the viewer header, the row's place in the list on
  screen under the current conditions ("5 / 720", "+" when the count is a lower bound — unloaded
  pages, or filters run on the loaded pages; ↑ ↓ run K / J and keep the keyboard focus — the same
  buttons stay while the grid lists rows, aria-disabled with the reason at an end) and one line
  of its verdict — glyph · verdict · who set it · when (display zone) · 변경 n회; a verdict Z put
  back names that verdict's author and time (when the record has them) and who pressed Z; a
  bookmark or report flag says when the mark last changed (마지막 변경, no name) — that unfolds
  into the mark's change history (GET /review-history by the mark's own case-DB target, or by a
  run-output row's locator when it has no active mark; loaded only when unfolded). The verdict
  facts are the case-DB mark the grid lays over the row (`fields.reviewMark`, from GET
  /review-map; never listed as a record field); a verdict or bookmark this console wrote and the
  map has not read back says "저장 확인 중" instead of naming anyone
  (`frontend/src/features/viewer/DetailContext.tsx`).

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

### Changed

- The viewer opens every row on its content. 헥스 and 메타 are the last two tabs, a decoded record has its
  own 기록 tab, and the summary, the source path and the verdict's author moved below the content. A file
  with no view says what it is and why it is not shown instead of listing bytes. A PDF opens fitted to
  the pane's width, and where the browser's PDF view is off its extracted text shows at once.
- `body_sha256` of HTML mail in EML, EMLX and mbox files and in cloud mail exports differs from earlier releases: the
  text it is taken from has character references (`&nbsp;`) decoded and no comments, scripts or style sheets. Compare a
  hash cited in an earlier report with a run of that release. PST, OST and MSG rows are not affected.
- 파일이 많은 증거를 더 빠르고 적은 메모리로 처리합니다. 수집기 여러 개가 같은 폴더를 동시에 훑던 것을
  한 번으로 줄였고, 파일 앞부분은 여덟 개씩 미리 읽습니다. 파일 목록과 타임라인 이벤트는 메모리 대신
  출력 폴더의 임시 파일에 두고, 단계가 끝나면 지웁니다. 16 MB가 넘는 문서 본문은 최대 네 개의 연결이
  나누어 색인합니다. 검색 결과와 출력 행은 이전과 같습니다. 실행, 파일 시스템, 메일 행도 Rust로
  기록합니다(`RAPIDTRIAGE_ROW_ENGINE=python`으로 끔). numpy가 CPU 수만큼 예약하던 메모리는
  스레드 하나 몫으로 줄였습니다(`OPENBLAS_NUM_THREADS`를 정하면 그 값을 씁니다).
- 실행 중인 단계가 최근 1분의 속도와 그 단계의 남은 시간을 보여 줍니다. 전체 수를 모르거나 진행이 멈추면
  남은 시간을 적지 않습니다. `rapidtriage run`은 콘솔에서 이 내용을 한 줄로 보여 주고, 진행 파일은
  실행 중인 작업의 `phase`에 수치를 적습니다.
- 콘솔의 질문 항목(실행, 삭제·은닉, 문서, 다운로드 등)과 접수 화면의 타일은 숫자만큼의 행을 그대로 엽니다. 삭제·은닉은
  삭제된 파일을 하나씩 한 번만 세어 먼저 보여 주고, 휴지통과 숨은 스트림은 그 아래에 둡니다. 다운로드 항목은 브라우저
  다운로드와 인터넷에서 받은 표시(Zone.Identifier)를 함께 엽니다. 손상된 기록만 있으면 0건 옆에 그렇다고 적습니다.
  API는 `/tree`의 `questions`와 `/files?scope=deleted`, 파일 출력은 `summary.deleted_file_count`를 더했습니다.
- 콘솔의 모든 경로는 `증거 이름 › \증거 안의 위치`로 나오고, 삭제된 파일은 삭제되기 전의 이름과 위치로 적습니다. 경로 복사,
  인용, 목록 CSV, 보고서 초안도 같은 경로를 씁니다. 추출한 파일이 이 PC의 어디에 있는지는 메타 탭의 추출 사본 위치에서 봅니다.
  결과 파일에 저장되는 경로와 번호는 그대로입니다. 파일 목록의 삭제 전 경로 열은 경로 열과 같아져 없앴습니다.
- 보고서 내보내기 창은 분석관 이름을 미리 채우고, 끝나면 닫힙니다. 만든 파일은 내보내기 이력에 표시됩니다.
- 처리 중 생긴 오류, 경고, 한계는 처리 화면의 처리 문제 한 곳에 한 번씩만 나오고, 보고서와 같은 문장으로 적습니다. 첫 화면과
  접수 화면의 먼저 할 일은 같은 건수를 쓰고 그 목록으로 갑니다. 접수 화면의 공개 사항 카드는 이 목록으로 옮겨 없앴습니다.
- 문서 목록은 메일과 문서(DOCX, HWP, PDF, XLSX 등)를 먼저, 텍스트와 로그를 뒤에 보여 줍니다. 건수는 그대로입니다.
  API는 `/docs?order=documents-first`를 더했고, 주지 않으면 이전 순서입니다.
- 전체 아티팩트 엑셀의 첫 열은 증거 경로이고, 이 PC의 추출 사본 위치는 마지막 열입니다. 고른 행을 추출한 목록 파일에는
  `evidence_path`를 더했습니다.
- 케이스 만들기의 마지막 단계는 모드, 출력 폴더, 읽기 전용, 증거 표만 보여 주고 처리 그룹과 입력 종류는 고급 옵션에 둡니다.
  찾아보기는 드라이브 목록에서 시작하고, 증거 종류는 고른 파일에 맞춰 바뀝니다.
- 증거 해시는 기본으로 계산하고 진행률과 남은 시간을 보여 줍니다. 다른 처리 작업이 도는 동안에도 새 케이스와 처리 작업을 넣을 수 있고,
  차례가 되면 시작합니다. 케이스 폴더와 출력 폴더도 찾아보기로 고릅니다.
- 출력 드라이브의 공간이 부족하거나, 쓸 수 없거나, 경로가 너무 길거나, 이미 처리 결과가 있는 폴더이면 시작 전에 이유를 알려 줍니다.
  이미지의 파일을 다 꺼내지 못한 처리 작업은 완료가 아니라 일부 완료이고, 꺼내지 못한 개수와 이유를 화면과 보고서에 적습니다.
- 메타 탭의 항목 이름과 값, 뷰어의 한계 안내를 한국어로 적습니다. 콘솔 전체에서 분석관과 검토자라는 말만 씁니다.
- 문서 검색과 문서 목록에 DOCM, DOTX, DOT, XLSM, XLT, PPTM, PPSX, PPS, HWT가 들어갑니다. XLSB와 NXL은 본문을 읽지 않는다는
  표시와 함께 목록에 나옵니다.
- API access fixes. `GET /api/runs/{id}/report` (the text report) needs the `export` grant with case grants and
  leaves a download record, like the other report files. `source-hex-range` download records name the `offset` and
  `length`, so each range read is its own record. A retry ("이어서 실행"/"처음부터 다시") of a case run is linked to the
  same case and evidence, and a run linked to a case after it ran in its default folder records that folder; both
  stayed out of the case before and were refused under case grants. Term counts, hash lookups, row selection and
  mark previews work for a run whose output folder may not be written. With case grants, a caller without a grant on
  a run gets the same refusal as for any run, never that run's output folder. A case folder (`case_root`) must be
  an allowed output folder (422 at case creation, not later at every case run).
- A list or search condition that is sent without a usable value (`extension=`, `weekday=,`, `source=,`) is a 422, and so are
  unknown run ids of `GET /api/ioc/cross-device`. They were dropped before, and every row was shown as if it had matched.
  Unknown search sources, review statuses and verification statuses are refused; they gave 0 hits. `docs` is accepted
  for `documents`.
- The fingerprint, docs, files and timeline stages can
  now be cancelled while they run: they keep what they had (`plan_status: partial`),
  `--resume` rebuilds them, and progress shows file counts. Binary checks, SQLite header and
  freelist reads, browser AI storage and large JSON/JSONL event log exports no longer load
  the whole file.
- The run report, timeline report, case report (Markdown, HTML, DOCX, PDF), 감정서 draft and reviewer
  bundle page are written in Korean and use the console's words for modes, warning levels and steps
  (`전체 처리`, `알림`, `누락 위험 점검`). Processing warnings left out of a report are counted. JSON
  and CSV keep their field names and codes.
  "Validated" now needs a comparison with another tool: its name, its version and the SHA-256 of its
  output file, which is hashed again. Rapid's own fixtures, benchmarks and outputs no longer count,
  and a carved file whose signature or length matched is `partial`. `validated_missing` says in
  Korean what is absent.
- The console shows less at once. 접수 leads with 먼저 할 일, 브리핑 and 사건 개요, then the
  case cards (증거 소스, 케이스 요약 노트 and 키워드 일치 start folded), and its header
  links the number of processing warnings to 처리. 처리 lists what went wrong before the plan and
  folds a plan whose every task finished; a failed, partial or cancelled task keeps it open.
  보고 is one page without a left panel, and 내보내기 이력 lists every file in the run's output
  folder, 전체 아티팩트 included, not only this session's. 보고서용 열로 보기 is in 열 설정, and
  the case picker starts, imports, switches and deletes cases.
- `near:(a, b, n)` search walks the two phrases' hits in text order and stops at the first
  pair within `n` words, instead of indexing every word of each candidate row. Results are
  unchanged (`tests/test_search_query.py` compares it with the word-index definition);
  on a synthetic 48-document index, a repeated-word query went from 154 ms to 11 ms.
- 제품 표기를 Rapid로 통일.
- E01/Ex01 images are extracted in-process with `pyewf` and the Rust engine alone.
  `dissect.ntfs` (AGPL-3.0-or-later) is no longer installed by `native-e01` or `full`;
  `native-e01-reference` installs it as a comparison and fallback engine. `rapidtriage doctor`,
  the evidence check and run records name the engine that was used. Without `dissect.ntfs`, a run
  that would reach the output drive's free-space reserve extracts the priority Windows sources
  and reports how many entries it skipped.
- The API refuses a request with no `Host` header (403), the same as a host outside
  `RAPIDTRIAGE_ALLOWED_HOSTS`. A 500 response gives the `crash_id` only; the crash
  report's local path is no longer sent to the client (read it through
  `/api/crash-reports/{crash_id}`).
- Case reports state the tool version and source digest, the engines that ran, the source hash,
  time zones, caps and truncations, and failed, partial and skipped steps. A value with no record
  is written as "알 수 없음(기록 없음)". The 감정서 draft states only recorded facts and says when a
  list is cut to 50 items. The reviewer bundle uses the real run summary and says that it holds no
  evidence files.
- PDF reports wrap by measured width, so hashes and long Korean lines no longer run off the page.
  Tables are drawn as tables in HTML, DOCX and PDF.
- `qc-runs/` (May 2026 macOS QC records) and `SPEED-REPORT2.md` are removed; they held
  local machine paths. `PROJECT_STATUS.md` now describes the current state only.
- Starting Rapid twice on one port ends the second start with a message before it opens the run
  list. The browser opens once the server answers.
- Image arrays read pixels through Pillow's `get_flattened_data` when it exists
  (`getdata` is deprecated for removal in Pillow 14).
- The source launcher uses pip and the internet only when the installed version or a dependency
  does not match.
- Several Python parsers avoid repeated work; output is byte-identical (old-vs-new
  parity tests `tests/test_perf_parity_*.py`). ESE string scans stop at their cap
  instead of decoding the whole 8 MiB window (1.19 s → 0.002 s per scan). MFTECmd
  CSV/JSON imports reuse successful source hashes while the file version matches.
  ODL keyword filtering lowercases the log once (52 MiB: 5.5 s → 0.7 s).
  Mail headers reuse their parsed values for the lifetime of each message.
  Takeout and ShellBags reuse resolved source paths. WebCache checks the current
  cache directory for each content file. Mobile rows reuse path lookups within
  each row and own editable copies of the cached schema matrix. APK string pivots
  lowercase each entry once.

- A run no longer writes its output inside the evidence folder. `--allow-output-in-evidence`
  (`allow_output_in_evidence`) overrides this for a run that is not read-only.
- Case DBs have schema version 2. An older DB is backed up beside itself (`.schema-v1-<time>.bak`)
  and upgraded in one transaction; a DB from a newer version is refused and left unchanged.
- The gallery supports adjustable tile sizes, keyboard navigation and verdicts,
  including clearing a judged selection before advancing. It pages automatically up to
  a bound, identifies the last loaded tile and loads further pages on request. Videos
  use first-frame posters in a separate queue. The server limits frame size, decode
  time and simultaneous decodes and caches posters under the run output. An unavailable
  poster leaves a placeholder without downloading the full video (#149, #151).
- README starts with a Korean section for analysts. The English guide no longer describes screens
  that were removed.
- A run on a disk image takes less time, with the same rows. On evidence with more than 5,000 files the
  collectors run in several worker processes; their number follows the memory of the PC (two with 8 GB, six
  with 16 GB) and the memory cap. `RAPIDTRIAGE_ARTIFACT_PROCESSES=0` keeps them in one process, `1` always
  uses workers. A collector whose worker process crashes is reported as failed; the others finish.
- Web shell candidates, browser summaries and user profile rows keep their `artifact_id` when the same image
  is run again, and a decision on them carries over: times and file numbers of the extracted copy no longer
  count (`content-sha256-v4`). Other rows keep their id; decisions of earlier runs still match. For image
  evidence `source_accessed_at`, `source_metadata_changed_at` and `profile_modified_at` are no longer shown:
  they were the times RapidTriage read and created the copy.
- Common row and viewer actions, including citation copying, remain on the first menu
  level. Advanced actions open a submenu that retains the same target. The search
  field, tree filter, help and run controls identify their scope (#148). Artifact
  rows from a shared file display the line or value that distinguishes the record.
  Cron entries show the execution account and schedule, and service commands render
  as readable text (#147).
- Document listings show page, word and extracted character counts. Character-count
  sorting and filtering distinguish measured zero from unknown, including scanned
  PDFs and workbooks containing only numbers. Sheet names remain searchable (#152).
- Mobile message previews retain the export path, row index, raw timestamp and
  timezone certainty. Explicit fields determine sender and recipient. Parsed recorded
  times can enter the timeline, with unzoned local times identified. Media cue seeks
  require a valid in-range time, playback waits for the examiner, and failed previews
  offer the original. Review totals include bookmarks marked for the report (#139).
- The timeline histogram uses two keyboard endpoints anchored to time and reports
  a failed load. Shift selection in the grid fetches pages spanning up to 5,000
  rows and reports the actual selection. Changing the selection or listing, or a
  page failure, cancels the pending range. The grid command module also drops an
  unused import (#143, #144, #145).
- Console time ranges follow the case, not the clock (craft-study S2): the 조건 panel's
  오늘 / 최근 1 · 7 · 30일 ended now, so on a past case (events 2026-10-18 … 26 opened on
  11-29) every one of them selected nothing. On the timeline listing they are replaced by 사건
  전체 · 가장 붐빈 날 · 첫 활동 날 · 마지막 활동 날 with their event counts and one chip per
  active day; every listing keeps 커서 ±5분 / ±1시간 / ±1일 around the grid's focused row (exact
  instants like the viewer's ±5분 pivot, its zone named; none for a wall clock of undetermined
  zone or a row the grid no longer shows). The other listings say why the case ranges are the
  timeline's: their days are timeline events' days, and files / documents / artifacts filter on
  their own row times. The days are the display zone's (when the server buckets cross local
  midnight the panel says so and offers the buckets, with their exact edges), the range chip
  keeps the zone ("시간 2026-10-22 00:00 ~ 23:59 KST"), and the counts come from
  `GET /api/runs/{id}/timeline-histogram?instants=1` — new opt-in: only the events a time
  condition can select, so with no other condition a range's count is the timeline list it opens
  (the counts are the whole case's; other conditions still narrow the list); the zone-undetermined wall
  clocks it leaves out are reported as `zone_undetermined_events` and named under the ranges (the
  default response is unchanged). A pressed range clears on a second press; a cursor range stays
  pressed on the instant it was applied to while the narrowed list moves the cursor
  (`frontend/src/features/filters/caseRanges.ts`, `CaseQuickRanges.tsx`,
  `rapidtriage/api/app/timeline_hist.py`).
- Event-log rows (#154): default (triage) EVTX event rows keep `timestamp_source`, and
  detection rows from native EVTX copy `evtx_binxml_status`, `evtx_channel_hint_source` and
  `timestamp_source`, so the viewer can say whether the provider/channel/EventID and the time
  came from the decoded System section. Those rows' `artifact_id` changes. `run --replay-audit`
  of an audit written before this still carries review decisions: the carry match leaves these
  three keys out when the original row lacks them (when both rows carry one, it still counts;
  `rapidtriage/core/review_carryover.py` `ADDED_PROVENANCE_DETAIL_KEYS`).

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
- Case reports read like a report. They name the evidence, then list the findings by time or tag, each with its
  place inside the evidence, KST and UTC times, state, key values, excerpt or picture, verdict and citation, then
  the limits that bear on them and an empty conclusion. Processing record, program, every recorded limit, hashes
  and file locations are in appendices. An empty cover field is a blank line, filled from the case when it has a
  value. Limits are Korean sentences; a key without one is listed as 내부 코드 in the appendix. The automatic run
  report and the page of the reviewer bundle follow the same layout.

- Report files print properly: A4 with the case number, report number and page count on every page, table headers
  that repeat, headings and pictures that stay with their table, and Korean fonts inside the PDF. The Word file
  uses styles, so it can be edited as a whole. The export dialog offers PDF first and always asks for the
  organisation and the client.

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

- NTFS timestamp mismatches of operating system and program folders (`Windows`, `Program Files`,
  `ProgramData` and similar) have their own list, 타임스탬프 불일치(운영체제·프로그램 폴더).
  Installers and updates keep old creation times there, so on an ordinary PC those rows hid the
  few that matter. 타임스탬프 불일치 now shows the other files, plus any system file with a wiped
  or future time. User profiles of Windows XP and of `Windows.old`, the recycle bin and files
  whose full path is unknown also stay in that list. Creation, modification or access times
  before 1980 are a new reason, 지워진 시각(1601년 부근), which wiping tools leave behind; for
  deleted files look in 타임스탬프 불일치(삭제된 레코드). The notable-item rules do not use this
  split and still check every folder. Finished analyses stay as they were; run the NTFS metadata
  analysis again to split them.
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

### Removed

- The document index file: `rapidtriage run --docs-index`, `docs --index-output`, `docs-index-search`, the API option
  `docs_index` and its search route. The commands name the case search (`rapidtriage case-search` or the console) and end
  with exit code 2. Earlier results with `rapidtriage-docs-index.json` still open, resume and verify; a resume that reads
  the documents again removes the file.
- The `analysis` block of search results (groups, entities, graph, timestamp list, workbook, review queue, duplicate
  groups), `rapidtriage search --no-analysis` and the `analysis` query parameter. Hits, filters, warnings and coverage
  notes are unchanged.
- API routes without a caller: `case-catalog`, `case-catalog/add-run`, `case-db/import-run`, `case-db/review`,
  `case-db/search`, `crash-reports` (3), `evidence/formats`, `evidence/identify`, and under `runs/{id}`
  `columnar-artifacts`, `flags`, `flags/row`, `indicators/ti-enrichment`, `outputs/{name}`, `outputs/{name}/preview`,
  `report` and `search/saved`. Use `case-db/review-batch`, `case-db/ensure`, `outputs/{name}/file`, `support-bundle`, or
  the commands `case-search`, `case-catalog` and `indicators --ti-feed`.
- The string inventory of `$LogFile` in `windows-filesystem` (parser v11); the `ntfs-meta` analysis decodes `$LogFile`. The
  `columnar` extra no longer installs `duckdb`.
- The developer package `rapidtriage/validation` with its four scripts and their CI step. The commands `known-answer-qc`,
  `cross-tool-validate` and `image-workflow-validate` are unchanged.
- `rapidtriage-portable.zip`: it held no program. The Windows bundle replaces it.
- Everything that only described or graded the product itself: 27 commands
  (`commercial-readiness`, `forensic-validation-*`, `confidence-dashboard`,
  `parser-explainability`, `validation-diff-runners`, `final-qc-report`,
  `rearchitecture-status`, `enterprise-policy`, `taxonomy-audit`,
  `large-case-readiness`, `stress-plan`, `sqlite-fts-benchmark`,
  `browser-stress`, `macos-live-smoke`, `columnar-benchmark`,
  `columnar-convert`, `normalize`, `plugins`, `e01-smoke`, `e01-known-answer`,
  `usn-state-replay-template`), 7 API routes that returned fixed readiness
  text, the readiness manifests of a release, and 173 finished plans, trackers
  and screenshots under `docs/`. Collection, parsing, hashes, audit records,
  warnings and stored cases are unchanged. `rapidtriage --help` now lists the
  commands in Korean in the order of an examination and leaves out release
  checks, which still run. The run and timeline reports are in Korean, name
  collectors without rows on one line and put warnings first; the summary and
  timeline JSON keep their fields, while step warning messages are Korean.

- Console parts an examination does not need: 먼저 볼 것, 계열별 원시 집계 and 날짜별 활동 on
  접수, the cards 아티팩트 범주 · 계열별 행 수 · 케이스 처리 세부 · 태그 및 리뷰 상태 · 시작할 곳 and
  the card menu (숨기기), 행(카드) 보기 (Alt+Shift+5), 클래식 분할 (`), 기준선 저장·비교 in the
  histogram, 환경 점검, 화면 설정 (the colour mode menu stays), 수집 계획 미리보기, the
  AI에게 맡기기 text, the list footer's 진단 and the key hints on the landing and status bar. A
  saved link with `view=cards` opens the column view. `rapidtriage doctor` and
  `rapidtriage collect-plan` are unchanged.
- API routes only those parts called: `GET /api/runs/{run_id}/artifact-family-counts`,
  `GET /api/runs/{run_id}/histogram`, `GET /api/runs/{run_id}/issues` (use `/problems`),
  `GET|POST /api/cases/{case_id}/histogram-baselines`, `GET /api/collect/profiles` and
  `POST /api/collect/plan`. Baselines already saved in a case database stay in it.
- Root-level legacy scripts outside the package: the old dashcam renamer and
  ingester (`dashcam-rename` and `dashcam-ingest` replace them), `hash_videos.py`,
  `requirements-rename-dashcam.txt` (the `[dashcam]` extra replaces it) and the
  unrelated macOS cleaner (`mac-clean.sh`, its plan and README). Also the one-off
  screenshot scripts `frontend/rt-shot*.mjs` (they carried a hard-coded, no longer
  valid session token) and `frontend/e2e/shots.mjs`, and the unused compatibility
  constants `EVENT_ID_CATEGORIES` and `TIMESTAMP_EVENT_NAMES`.
- 44 helper functions that no code, test, script or string lookup referenced,
  including the unused ShellItem name decoders in `shellitem.py` (ShellBags
  decodes names with `shellbags.decode_shell_item_entry`; Taskband keeps
  `iter_shellitems`). No parser output changes.
- The legacy v1 console (`rapidtriage/web/static/*.js`, `*.css`, `index.html`), its
  `/legacy` and `/assets` mounts and the `RAPIDTRIAGE_CONSOLE` switch. It was kept at
  `/legacy` for one release after the redesigned console became the default; the
  console at `/` (and `/v2`) is unchanged. `rapidtriage doctor` now checks the
  committed console bundle (`v2/index.html`), and the validation package's
  recommended commands build the console instead of syntax-checking `app.js`.
  Known-answer evidence for #79 now points at the console's virtualized grid
  (`frontend/src/features/grid/DataGrid.tsx`); #105 no longer lists the v1 file.

### Fixed

- Windows Search keeps indexed files with unknown presence when the original drive or the extent of the
  copy is unknown. A caller with verified full-volume copies can pass their exact roots and original drive
  letters to `WindowsSearchIndexProvider(verified_volumes={root: "D:"})`. Extraction errors prevent a
  missing-file finding. An ordinary folder scan defaults to unknown.
- New artifact JSONL streams store the original zero-based ordinal in `_rapid_jsonl_index`. Readers check
  it before reopening a citation. Older streams can be checked against the saved preview only. Keep the
  summary and stream together. If a record is missing, preserve both files and check the original source.
- ZIP searches and case imports keep the exact spelling of member and file names. Hash-based tag propagation
  starts from the rows carrying each tag. Selection CSV files keep the original row pointer under
  `원본 행 위치` alongside the physical offset.
- Mail summaries distinguish creation, receipt and sending. Date-only records remain eligible for overlapping
  time windows without acquiring an assumed UTC instant. File comparison preserves 100 ns differences.
- Windows collectors keep separate stream copies when NTFS attribute numbers repeat. They report damaged
  inputs and distinguish file modification times from events in WER, Defender and firewall logs. Registry,
  task, USB and program activity records use the original key, user and path where available.

- The lists of archives, pictures, documents and other files in the console show and sort by the file time
  the evidence keeps, also for a file taken out of an image; a time without a zone (FAT) stays unmoved. Only
  where the evidence gives none is the time of the copy shown, marked `사본` in the cell and in the CSV.
  A run made by a version that did not record where its file times come from keeps that mark. The artifact
  workbook holds the same times as the lists and says beside each where it comes from. A run without a case
  database shows the times of its own file listing. PowerShell history, WebCache, BITS, Defender, Superfetch,
  ETL, scheduled task, hosts and other rows dated by their file follow the same rule, and the date and text
  filters and the order of these lists use the time that is shown. A kind of more than 200,000 rows is still
  ordered by the stored time. A file whose own name holds `::` no longer gets the time of another file.
- The 특이사항 rules that compare a file time (archives, pictures, documents, shortcuts, USB) use the time the
  evidence keeps, not that of the copy, which could flag the moment of the analysis. Without such a time
  the rule does not compare, and the run says how many rows that was, by the Korean name of the rule. It says
  so separately when the file listing was cut at its limit, not read to the end or lacks the file. A web page
  taken out by Sleuth Kit is likewise not compared with the web log, and the time of its extraction is no
  longer given as the time of the page.
- A run that finished its stages but met evidence it could not open or found damaged is shown as 일부 in the
  console, in the report and by `rapidtriage run` and `run-plan`, not as 완료, and 처리 문제 and the report name
  the file. That covers folders and files that do not open, damaged documents, ZIP, EGG, ALZ and ISO files,
  Outlook mailboxes and items, pictures, shortcuts, Jump Lists, Prefetch files, registry hives and event logs,
  and zeroed pictures and videos. Damage inside a RAR, 7z or video file is not detected.
- A file of 0 bytes is shown as an empty file, not as damaged, and does not make a run 일부. The `._name`
  companions macOS writes on other volumes stay in the file list and are not read as documents, mail or
  archives, so they cause no damage warnings. A Python `.egg` is read as the ZIP file it is, and a PDF whose
  page list is empty is not called damaged.
- A systemd journal entry with a value that could not be decoded makes the run 일부 and names the file. When the
  value is packed with Zstandard and this installation cannot unpack it, the message says that, not damage.
- The count of files that did not open is right for more than 200 refused documents, and an empty file whose
  path is too long to write out is not called unreadable.
- What a run could not read is no longer reported as finished or absent. An event log, `.evt` file or
  Recycle Bin record that is refused or damaged, and a folder that cannot be opened, are named in the
  report, in 처리 문제 and in 분석 못 한 데이터. An event log with zeroed blocks is said to be read in
  part, not to have shortened values. Items in the case report say which part could not be read.
  A run with such a file is not called `전부 완료`.
- The case report dates a picture, an archive, a Recycle Bin record without a deletion time and other
  records that only have the time of their file by the time in the evidence. When only the time of the
  analysed copy is known, the report says so and does not sort by it.
  The lists of the console name that time `파일 수정(사본 기준)`.
- File times of FAT and exFAT volumes are shown in the viewer as recorded, without a time zone, as the
  list and the report show them. They were moved by nine hours in Korea.
- The search of the console reads documents to their end. It stopped after 65,536 characters, so a word
  late in a chat export or a log gave no result. The search index of an earlier run has to be rebuilt.
- KakaoTalk exports that are read as documents only are named instead of `해당 기록을 찾지 못했습니다`;
  bytes without a mail header are no longer listed as a mail; addresses in the program's own format
  notes are no longer listed as addresses of the evidence; one unreadable picture no longer closes the
  gallery.
- `rapidtriage verify` calls the search index and analyses made by the console unverified, not a failure.
  A case report writes the marks it was made from to `rapidtriage-review-records.json`, so
  `report-numbers` can check its counts, and calls their number `표시한 항목 수`.
- Every report format, also the hash list and the summary, says beside an item that its file could not be copied in
  full from the evidence, with the listed size. This holds for records and archive members in such a file too.
- `report-numbers` no longer fails an unedited report because a download, a synced file or a mail attachment has
  another size than the file its record is in. The count of bookmarks has one name, `북마크한 항목 수`; reports with
  the earlier name are still read.
- Documents of 0 bytes are listed also when a run reads one folder of an image (seizure mode), and are counted as
  such instead of as possible scans.
- A run time slot of a Prefetch file that holds no readable time is named in its place in the report and the list,
  and the states of logon sessions and event records are shown in Korean.
- A case DB whose stored schema version is not a plain number (`v2`, ` 2`) is refused as an unsupported case DB
  and left unchanged, instead of ending with an unexplained error or being read as another version.
- An evidence folder whose path is longer than the system allows is counted as an unread folder
  (`directory-unreadable`) and the other files are processed, instead of ending the run without any result.
  The message for a path that is too long no longer names Windows on other systems and says that the
  evidence folder may be the long one.
- A named pipe, socket or device file with a document name is listed in the documents with the reason why its
  content was not read, instead of stopping the documents stage for good while it waits for the pipe.
- After a `--resume` that took in changed evidence, the file list passes its own output schema again: its rows can
  be bookmarked in the console and with `case`, and a bookmark whose file moved to another row follows it instead
  of keeping the position that now holds another file.
- A result file of a run, scan or report (`rapidtriage-files.json` and the others, also `rapidtriage-timeline.json`,
  the timeline report and `rapidtriage-run-report.md`) is written beside and put in place when it is complete: a run
  again or a `--resume` into a finished folder that fails on a full disk or is stopped leaves the earlier complete
  file, not a cut one, and a first run leaves no empty file.
- With `--extract`, a copy whose path in the output folder would be longer than the system allows is left out
  with the reason `destination-path-too-long` and its path length in the extract list, and the other files are
  copied, instead of ending the run without a summary or report. A full disk still stops the extraction.
- `case-backup` refuses a SQLite file that is no case DB (for example an evidence database with its `-wal`)
  before it is opened for writing; before, the backup went ahead and the `-wal` was written into the evidence file.
  A case DB in WAL mode on read-only media (a write-protected disk or share) is still backed up. When the read-only
  check of a refused WAL database made SQLite write its index (`-shm`) beside it, the refusal names that file.
- A resumed run lists a newly unreadable file and names unreadable folders just as a first run does. Its audit verifies without temporary copies.
- `rapidtriage bundle` into the folder of a finished bundle keeps that bundle until the new one is complete: a
  rebuild that fails part way (full disk) leaves the earlier bundle as it was, and its folder still verifies. This
  holds too when a member cannot be set aside because a program holds it open (a PDF in a viewer on Windows).
- Stored results of the photo, mobile export, adb backup and browser readers corrected below are made again on the
  next `--resume`.
- A full Telegram Desktop export (`result.json`) gives its owner (`personal_information`) as a `mobile-account` row with
  the phone number, not as one more contact, and contacts are named from `first_name` and `last_name`.
- The WAL frame preview of the SQLite viewer says which frames SQLite applies (`committed`, column `SQLite 적용`): frames
  after the last commit frame belong to a write that never finished and are not applied even when their checksum holds.
  Before, they read as valid frames only. A preview that stops before the end of the WAL leaves them `미확인`.
- Rule `mobile.call_to_unsaved_number` (v3) takes the sender of an incoming message and the recipient of an outgoing
  one as the other side, so texts from saved contacts no longer make the phone's own number an unsaved one. A message
  with both numbers and no direction has no other side; the `counterpart` of `mobile.deleted_calls_sms` follows the same rule.
- Rule `mobile.deleted_calls_sms` (v2) reads a Deleted column of an export as the flag it is: `Yes`, `true` and `1`
  are deleted messages and calls, `Not deleted`, `No`, `0`, `Undeleted` and `Intact` are not. Before, it missed the first
  and flagged `Not deleted`.
- adb backups (`.ab`): the row counts of a database member include its `-wal` (and `-journal`) from the same
  backup when the database is unpacked for the app readers, so a WhatsApp `msgstore.db` with its messages in the WAL
  no longer reads 0 rows. A count made without a companion that is in the backup names it in
  `companion_members_not_counted`.
- Deleted rows read back from the free pages of a browser `History` database say when the reading limits (20 rows,
  20 cells per page, 10 free-list trunks) stopped the recovery: every `sqlite-deleted-record` row carries
  `recovery_limits` with the free pages not examined and the cells not read, and the collection notes say it too.
  Free pages that a damaged free-page list keeps out of reach (a wrong count in the header, a loop) are not called a
  reading limit: they are `freelist_damage` with their count and the damage found, and the note says so.
- A photo whose GPS position has no N/S or E/W reference is no longer put in the northern and eastern half of the
  world: it has no latitude, longitude or map marker (`gps-hemisphere-unknown`), and the stored degrees stay in
  `coordinate_degrees_without_hemisphere`.
- Telegram Desktop exports: a pinned-message notice (and every other service message that names a message) keeps
  its own number as `message_id`; the message it pinned is `reply_to_message_id`. Before, the notice took the
  number of the pinned message, so one conversation had two messages with that number.
- A mobile export (Cellebrite, Oxygen and other CSV or JSON reports) saved in cp949 or UTF-16 keeps its message text:
  the encoding is found as for the other exports (UTF-16 by its mark, UTF-8, then cp949) and named in
  `source_encoding` of the source row. A file that fits none of them is read with U+FFFD and says so in
  `source_read_errors`; before, both were read as UTF-8 without a word, and UTF-16 split one message into several.
  UTF-8 text with a damaged byte is not taken for cp949 (an accented letter is a cp949 character too): it stays
  UTF-8 with U+FFFD for the damaged byte and says so, in mobile exports and in SRUM and Windows Search exports.
  A UTF-16 export copied one byte short stays UTF-16: its records are read whole, and the single byte at its end is
  left out and named; before, it was read as UTF-8 and each record split into several rows.
- A photo whose GPS time is damaged (an hour of 4294967295) no longer stops the photo collection: its GPS time is
  left unread (`gps-timestamp-unreadable` in `parse_notes`) and the photos after it are read. A file that a media
  reader still cannot take is named with its error in the collection notes, and the next file is read; a file
  that cannot be read, or that changed while it was read, gets its `collection-error` row as in other collectors.
- An event-log record with a built-in detection row beside it (System 104, BITS, 7045, 4104 and the
  others) is counted and flagged once by the triage rules, not twice.
- A BAM/DAM row read from the Windows 10 1709–1803 key `Services\bam\UserSettings` cites that key, not the
  `State\UserSettings` key of later versions that is not in the hive.
- A scheduled task file that is present but damaged or unreadable is no longer reported as missing from the
  Tasks folder (`TaskCache에는 있으나 작업 파일이 없음`): the TaskCache check says the file is there and could
  not be read.
- A pre-Vista `.evt` record with an invalid UTF-16 character in one of its strings no longer ends the reading
  of the log: the character is shown as `�`, the record keeps the stored bytes of that string, and the
  records after it are read. The default event-log collection keeps that mark and those bytes on the event row too.
- A Windows 2003–7 ShimCache whose header counts more entries than its table holds is decoded: its entries
  keep their times and cache order, and `cache_decode_status` is `fewer-entries-than-header`.
- A scheduled task, service or 4698 command written as `%APPDATA%`, `%LOCALAPPDATA%`, `%TEMP%`, `%PUBLIC%`,
  `%USERPROFILE%` or `%ProgramData%` counts as the user-writable folder it names, as its expanded path does. The
  folders the rules leave out (`%LOCALAPPDATA%\Microsoft\OneDrive` and the other per-user updaters) are left out in
  that form too, so such an autostart is no longer flagged only because it is stored as a variable.
- A Defender MPLog copied with one stray byte at its end, or holding an invalid UTF-16 character, gives its
  events instead of none; every MPLog has a file row with its line and event counts and what was replaced.
- The `path` of a Defender MPLog line runs to the end of its field: `C:\Program Files\Vendor Tool\agent.exe`
  instead of `C:\Program`.
- Chrome, Edge, Opera and the other Chromium profiles of Windows XP/2003 (`Documents and Settings\<user>\Local
  Settings\Application Data\…`) are collected like those of later Windows versions.
- Every action of a scheduled task is judged, not only the first: an action appended to a benign task gets
  the task's risk flags and `accounts.task_suspicious`, which names that action's command.
- A SRUM row whose `TimeStamp` holds OLE date 0 (the "no date" value) or a date before 1900 has no record
  time (`not-decoded`) instead of 1899-12-30; the stored value stays in `row_fields`.
- The 34 rules whose results the Windows fixes above change (an event judged once, damaged task files, every task
  action, the user-folder variables) cite a raised version (`<rule id>@<version>`), so flags made before and after
  these fixes can be told apart.
- A folder of the evidence that cannot be listed no longer ends the macOS Unified Log collection: the folders after
  it, the other `.logarchive` folders and the `timesync` files of the same store are read, and the folder is a
  `read-error` row with `unread_directory`.
- A systemd unit file or drop-in that is an absolute link (`systemctl link`, `Alias=`) is followed inside the
  evidence, not on the analysis machine: the unit's row cites the evidence file and names the link in
  `unit_link_path` and `unit_link_target`. A link whose target is not in the evidence is a `link-target-missing`
  row instead of the analysis machine's file of the same path.
- An account with two lines in `/etc/shadow` shows the first one, which is the one a login uses (glibc, pam_unix),
  not the last: an empty password followed by a locked line is `empty` with `login-without-password`. The later
  lines are named in `shadow_duplicate_lines` with the flag `duplicate-shadow-entry`.
- The Linux collector reads the shell history, SSH keys and user systemd units of every home that `/etc/passwd`
  names (`www-data` in `/var/www`, a database account in `/var/lib/…`), not only of `/home/*` and `/root`; their
  rows carry the account name. A home that is an absolute link is followed inside the evidence.
- A Linux log beyond the read limit (`auth.log`, `secure`, `audit.log`, `dpkg.log`, apt and yum logs, plain or
  compressed) keeps its last 100,000 lines and 16 MiB, not its first: a login that ends a run of failed logins is
  no longer the line that is cut. The row of the limit names the first line read (`first_line_read`,
  `first_line_read_time`, `kept_rows: newest`) and every row keeps its line number in the file. `wtmp` and `btmp`
  keep their newest 10,000 records the same way (`kept_rows`, `earliest_read_at` in the summary).
- A pending at(1) job (`/var/spool/cron/atjobs`, `/var/spool/at`) is no longer read as a crontab, which put a
  download command in the schedule column and dropped its risk flags. Each command of the job is a cron row with
  parser `linux-at-job`, the run time of the job name (`scheduled_at`), its queue and number, and the uid, gid and
  account from atrun's header; the at output spools are not read as crontabs.
- A launchd plist (LaunchAgents, LaunchDaemons) that cannot be parsed is a `plist-unreadable` row, and its
  launch-agent row is `unreadable` with `run_at_load` and `disabled` unknown (`null`) instead of a plist that
  starts nothing. White space before the XML header, which launchd accepts, no longer stops the reading.
- FSEvents logs of macOS 14 and later (`3SLD` pages) are read: paths, flags, event and node identifiers, and the
  record's added 4-byte value as `v3_unknown_value`. They had zero records (`unsupported-page`).
- A journald entry-array slot that points at a later, valid entry no longer hides the intact entries between: the
  slots kept are the longest run whose offsets grow, and only the slot out of order is an `invalid-entry-order` row.
- A systemd service whose `ExecStart` comes from a drop-in names that file in `exec_start_files`, and every unit
  row has the SHA-256 of each drop-in it read (`drop_in_sha256`, in the order of `drop_in_files`); the row cited
  the unit file alone, which does not hold that command.
- A system account (`daemon`, `mail`, …) whose shell field is empty, which is `/bin/sh`, is listed with
  `interactive-shell` like one with a written login shell; it was left out of the account list.
- A sudo log line is read in the order sudo writes its fields: a working folder named `x ; COMMAND=…` no longer
  replaces the command and empties the run-as user.
- A systemd service with `User=0` gets `runs-as-root` and the score of one with `User=root`.
- A syslog line of Dec 31 written late, after a line of Jan 1, no longer counts as a second year change:
  `years_before_last_line` of the lines before it is one year, not two (BSD-time logs: `auth.log`, `yum.log`).
- An `authorized_keys` line whose option names the key type (`command="…/ssh-ed25519-audit"`) keeps its
  `key_sha256`; it was empty.
- A user timer in a home that starts a system-wide user unit (`/usr/lib/systemd/user`, `/etc/systemd/user`) shows
  that unit's command in `exec_start`, as systemd's user manager joins both places; a unit of the home still wins.
- A FSEvents log whose gzip stream is damaged before its first page is `damaged-compression` with no records, and
  one that unpacks to no FSEvents pages is `unrecognized-content`; neither offers text found in its compressed
  bytes as paths or strings.
- The crontabs of macOS are read: the users' tables (`/usr/lib/cron/tabs`, a link to `/private/var/at/tabs`) and
  `/etc/crontab` give `macos-cron-entry` rows (`macOS 예약 작업(cron)` in the tree) with the risk flags of Linux cron
  rows, and the rule `antiforensics.linux_autorun_runs_something_changeable` (version 3) judges them too.
- A sudo command whose arguments hold ` ; TTY=… ; USER=… ; COMMAND=…` stays a run command with its real run-as user;
  it was read as refused, with the fake fields. A line that a folder holding ` ; USER=` makes readable in more than
  one way leaves the run-as user and the folder empty, lists the readings (`run_as_candidates`, `cwd_candidates`) and
  has the risk flag `sudo-fields-ambiguous`, instead of taking the first one.
- journald entry-array slots that go backwards to something that is not an entry are left out one by one; a run of
  them no longer outnumbers the intact entries before and drops those as `invalid-entry-order`.
- A healthy compressed log that unpacks past 1 GiB is no longer called damaged (`damaged-compression`): its row is
  `unpacked-size-limit`, says that the kept lines end where unpacking stopped and that the lines after it were not
  read, gives no line count of the file, and the cut piece of a line at the stop is not a line. A damaged log's limit
  row no longer calls the end of what could be unpacked the file's last lines.
- On a disk that ignores case (macOS, Windows), a systemd unit link or a passwd home that differs from an evidence
  folder only in case (`/OPT/App`, `/Var/WWW` for `opt/app`, `var/www`) no longer reaches that folder; Linux names
  are compared as stored, so such a link is missing and such a home has no files, as on the evidence system.
- A job of `/etc/crontab` on a macOS volume is one `macos-cron-entry` row; the Linux collector no longer reads that
  file too, which gave a second `linux-cron-entry` row and a second hit of the autorun rule.
- A macOS cron job that runs a file of `/Users/Shared` or `/private/var/tmp` has `user-writable-exec-path` and meets
  the autorun rule, as a LaunchAgent running it does; macOS cron rows used the folders of Linux (`/home`, `/dev/shm`).
- An at job written by at 3.1.14 or later (RHEL 10, current Debian) no longer has the two lines of at's here-document
  (`${SHELL:-/bin/sh} << 'marcinDELIMITER…'` and the closing delimiter) as scheduled commands with risk scores.
- Volatility 2 `netscan`: an IPv6 endpoint written without brackets (`:::0` of every TCPv6 listener,
  `::1:5357` of a loopback connection) is read as `[host]:port`, so these rows are no longer flagged
  `external-network-connection`.
- Volatility process start and exit times (`CreateTime`/`ExitTime`, Volatility 2 `Start`/`Exit` and
  `Time created`/`Time exited`) and socket creation times (`Created`) are read into `created_at` and
  `exited_at` in UTC and appear in the timeline, instead of staying only in the original row (`raw`).
- A minidump with a stream that points past the end of the file (a cut copy) keeps its header time, process
  ID and the other streams; the lost stream is named in `minidump.unreadable_streams` and the row is flagged
  `minidump-stream-unreadable`, instead of the whole parse being dropped as `minidump-header-truncated`.
- A memory dump that cannot be opened gives an unreadable-source row (`collection-error`) instead of a dump
  row that says no indicators were found. A read error during the scan is kept in `read_errors` and flagged
  `memory-dump-read-error`, and the recommendation says that the unread part was not searched.
- A public IPv4 address after `@` is an indicator: the target of `ssh root@203.0.113.50`, `scp … admin@…:/tmp/`
  and of a URL with credentials was dropped as a version string (`ip:version-like`).
- A `--rules` rule with a `date` condition matches an artifact row by the time the timeline takes from it
  when the row has no modified, visit, start, end or `timestamp` time: a mail by its sent time, a Volatility
  process by its start. Before, these rows never matched a dated rule.
- A URL with lower-case percent-encoding that begins with `d`, `s`, `u` or `x` (`%d0%bf` of Cyrillic and other
  UTF-8 text) or with the IIS `%uXXXX` encoding is an indicator, not a printf template (`url:format-template`).
- A URL with a pair of parentheses in its path (`https://evil.example/invoice(1).exe`) is listed whole instead
  of cut before `(` into a URL that is not in the evidence. A URL written inside parentheses still ends before `)`.
- A text TI feed (`--ti-feed list.txt`) reads an address range (`203.0.113.0/24`, which then matches the IP
  indicators inside it), a hosts-file line (`0.0.0.0 evil.example`, the name only) and a line with a `#` comment
  as what they hold, instead of loading each whole line as a domain that never matches. A feed value no
  indicator can equal is counted in `skipped_value_count` of the feed source, with samples, instead of being
  counted as a loaded indicator.
- A value listed by two TI feeds (or twice in one) keeps its first listing and names the others in
  `ti_enrichment.other_feed_rows`; `feed_conflict` says when their severity or classification differ. Before,
  the last feed silently replaced the first, `malicious-c2` by `benign-cdn` included.
- Volatility JSON and JSON Lines saved by PowerShell are read: UTF-8 with a byte order mark (`Out-File -Encoding
  utf8`) and UTF-16 (`vol … -r json > pslist.json` in Windows PowerShell 5.1) gave no rows, and a JSON Lines
  file with a mark lost its first row.
- Volatility 3 `windows.netstat` output gives `memory-network` rows like `netscan` instead of being skipped
  without notice; Linux and macOS `pslist` rows take the process name from `COMM` and the offset from
  `OFFSET (V)`, and Volatility 2 `psscan`/`netscan` rows the offset from `Offset(P)`.
- A URL recovered from memory or a pagefile is a search query only on a search engine's result page (the
  engines and fields that browser history reads) or as a prompt to an AI service. `?p=4512` of a blog post was a
  search term that raised the dump's risk, and any host containing `google.` was a search engine.
- A URL recovered from memory that is longer than the 248 characters kept as its value is marked
  `value_truncated` with its `source_length` (`source_length_is_minimum` when it runs past the bytes read),
  instead of standing as a shorter URL with nothing to say that it was cut.
- An Apache or nginx access-log field with an escaped quote (`\"`) is read to its real end: a User-Agent such as
  `Mozilla/5.0 \"x\" () { :; }; /bin/bash -c powershell whoami` was cut at the first `\"`, and the request lost
  its `powershell`, `whoami` and `shell` flags in the suspicious-request and webshell counts.
- A mail `Date` whose zone names no offset (minutes over 59 such as `+0960` or `-0075`, or hours over 23) keeps
  its clock without a zone, as an unknown zone does. `+0960` was read as +10:00 and `-0075` as -01:15, a UTC time
  the mail never stated; `+2400` gave no time at all.
- A Volatility `netscan` peer in IPv6 unique-local space (`fd12:…`, `fc00::/7`) or an IPv4-mapped private address
  (`::ffff:192.168.1.10`) is local, as `192.168.1.10` and `fe80::` are, and no longer flagged
  `external-network-connection`.
- A `--rules` `date` condition reads a time without an offset in the zone of its field (the row's
  `<field>_timezone`, else the zone the timeline gives the field). A mail `Date` without a zone, an installation
  date or a USB connection time of unknown zone is no longer compared as UTC, which matched or missed a dated rule
  by up to 14 hours; the row's next time of known zone is used, and a row with none does not match.
- A TI feed address range that holds private, reserved or other non-global addresses (the bogons `10.0.0.0/8`,
  `172.16.0.0/12` and `192.168.0.0/16` that FireHOL level1 lists next to attacker networks, or `0.0.0.0/0`) is
  not loaded and is counted in the feed source's `skipped_range_count` with samples and a note, and a range never
  matches a non-global address. Every private address of the evidence was a high-severity TI hit.
- A text TI feed line gives one value, its first word (a hosts-file line its names); a `;` or `//` comment is
  dropped like a `#` comment, and other text after the value is counted in `ignored_text_count` with samples.
  Every word was loaded, so `paypal.com` of `phish-login.example ; impersonates paypal.com` became a malicious
  feed domain and a high-severity TI hit.
- A TI match names every feed listing that matches the indicator, not only the closest: an address listed exactly
  by one feed (`benign-cdn`) and inside a range of another (`malicious-c2`), or a URL and its host, give the
  other listings in `ti_enrichment.other_feed_rows` with their `value` and `matched_on`, and `feed_conflict` says
  when they disagree. The range's judgement was dropped without notice.
- A chat link with parentheses in its path (`<https://en.wikipedia.org/wiki/Foo_(bar)|Foo>`) gives the URL without
  its label; the label after `|` was joined to the URL indicator, with or without the native worker.
- Volatility 2 times written with `--tz` are read: `2024-03-01 18:15:00 KST+0900` by its offset, and a time that
  names its zone without an offset (`… KST`) as a clock of unknown zone (`created_at_timezone: local-unknown`,
  `created_at_zone_name`) that the timeline shows as such. Both were dropped without notice; a time cell that
  still cannot be read is named in `time_unparsed`.
- A minidump whose MiscInfo stream lies past the end of the file, or whose module list or other stream the end
  of the file cuts, names that stream in `minidump.unreadable_streams` (with `available_bytes`, or
  `read_count`/`stated_count` of the modules) and is flagged `minidump-stream-unreadable`. The lost process ID and
  creation time and the missing modules were not mentioned.
- Baidu (`www.baidu.com/s?wd=…`, `m.baidu.com/s?wd=…`) is a search engine again for URLs recovered from memory,
  and browser history reads its search words; it was lost when the memory URL classes took the engines of browser
  history.
- An `.eml` that starts with a UTF-8 byte order mark, empty lines or a `>From ` line is read as the mail it is, in the
  mail list, the document search and the viewer. A file is called a damaged mail only when it has no header and its bytes
  are not text; a text without headers is listed with its body.
- A verdict on a row of a Google Takeout, iCloud or Microsoft 365 export, or on the export archive itself, stays when only
  the program's own manifest, its hashes and its list of open checks changed.
- A verdict on a row that records neither a name nor a time (a process of a memory image, an SSH key) stays when a newer
  reading adds fields: the new row has to hold every value of the old one, be the only one that could be meant on both
  sides, and the file has to have as many such rows as before. Otherwise the verdict is counted and named as not carried
  over, as for a memory connection whose address text changed (`45.33.32.9` to `45.33.32.9:443`, `::1:5357` to
  `[::1]:5357`).
- A systemd journal or a macOS Unified Log file that is refused, cut or damaged is named in the report and in 처리 문제 with
  the reason, and the run is `일부`, not `전부 완료` / `이상 없음`. One read up to a limit of the program is named with the
  number of records read.
- A systemd unit link whose target is not in the evidence (`/run/…`, `/snap/…`) is noted as `링크 대상이 증거에 없음`; it no
  longer counts as a damaged file and no longer makes the run `일부`.
- A TI feed line such as `192.168.1.10/32` is that address, not a range, so a private one is loaded as the note on ranges
  says. `rapidtriage indicators --ti-feed` prints for each feed how many indicators were compared and how many ranges,
  values and lines were not used, and names the indicators that feeds judge differently. An indicator in the case report
  carries the same, when its run holds that output.
- What is not known is no longer shown as known. Event records of a log with a damaged file signature are
  `활성 여부 미상` in the timeline and the report, not recovered or inactive records. The viewer shows a file
  with a very long path with the times of the evidence, not with the time its copy was recovered. A deleted
  file whose location may be in a damaged line of the recovery log says so, and a mailbox item that two
  folders claim names both folders instead of a damaged folder table.
- A value that was not read is no longer shown as another value. Windows Prefetch: a damaged first run slot does not
  make the second run the last one, the hash comes from the header and not from the file name, a file of unknown version
  is no execution, and load order, reference counts and volume tables say when they are incomplete. Shortcuts and Jump
  Lists: an icon, an argument, a cut relative path or a path list cut at the reading limit is not the target, a folder is
  not an opened document, and scanned candidates are not counted as decoded entries. ShellBags: a cut name ends in `…` in
  every path below it, files and keys without a number are not opened folders, and one exported key is one row. Recycle Bin:
  a folder that cannot be listed gives `unlisted` instead of a missing `$R` file, and an unread size is empty, not 0.
- Times: a date without a clock time and a time that cannot be read are counted apart instead of being placed at midnight
  or left out, an end date covers the whole day in every filter, and `--resume` collects a file whose time changed again.
- NTFS, registry and event log: damaged names and unread parts of a hive or `$UsnJrnl` are named with their place, a list
  that was not decoded to its end is not called complete, and a chunk written as the format says gives no warning.
- Browser hosts with an IPv6 address, mail and cloud hosts, Viber counterparts, repeated chat texts, iOS backup lists
  without a `Files` table, search hits inside one archive and Windows Search items of a renamed file are told apart.
- A submitted copy that changed while it was read is left out with its reason, and a copy that lost data says so.
- The document list of an image copied with Sleuth Kit also holds its documents of 0 bytes.
- Stored results of the corrected readers are made again on the next `--resume`. A search index of an earlier version
  answers no query until it is built again, instead of finding nothing in `data.<field>:`.
- A verdict on a file as a whole (Prefetch file, shortcut, Jump List, hive, event log) stays with its row when a later
  version records more of the file. When a value itself reads differently, the run says how many verdicts to look at again.
- A verdict stays with its row when only the version of a parser changed. It was lost for rows without a name of their own,
  such as SRUM and Windows Search candidates, and for nearly every row of cloud exports.
- The number check of a report (`report-numbers`) no longer passes what it did not compare. It reads the
  sizes of the hash list, the number of folder items and values with a space before the unit; a size
  without its citation, or of an item without a recorded size, is `incomplete`. Large whole numbers are
  compared exactly, and the size of a document in a ZIP is not compared with that of the ZIP. Rows of the
  hash list name their citation.
- A report says how many bookmarks it was made from instead of calling all of them reviewed, and calls the
  size of a split image a subtotal while the size of a part is unknown.
- Files get the same NTFS times whichever list was opened first, a file deleted by its MFT record is also in
  the list of deleted files, and an exported `$MFT` is not shown as the source image of a file.
- The folder tree opens a folder whose name ends with a space, an absolute path below a folder with a letter
  such as `ß`, and each of two folders that differ only in case on a medium that keeps them apart.
- 미할당 공간 counts and opens only carved matches found in free space, not those inside files. A carve made
  before this version has no such record; run it again to tell them apart. Its rows say where they were found
  (`찾은 곳`, `deletion_state=`).
- Conversations of two messenger accounts, or of two messengers, with the same number are two conversations.
- A list across several kinds counts unreadable rows once and keeps skipping to the requested row after a
  short page. An extraction with a long name can be downloaded and is in the export history.
- A record is no longer shown with facts of another one. Registry values are read from the selected key;
  a folder name shared by two profiles gives no SID; NTFS times join only the volume of their `$MFT`; a
  mailbox item keeps its own folder, size and time; a jump list time belongs to the first link of its
  stream; a recycled file whose owner is not known stays a candidate of every matching `$I`; a link in a
  template profile or in a copied Office `Recent` folder is not an opened document.
- What cannot be tied to one record is kept and named instead of guessed: Viber rows without a usable
  event id (`연결되지 않은 행`), mails that only the folder list still names, event records of a log with a
  damaged file signature, and mail recipients without a name or address.
- One damaged row no longer stops a run: an impossible UTC offset, an indexed drive root and an odd name in
  the deleted-file folder. A resume after an interruption rebuilds the file rows, and a cut result is
  collected again before new evidence is merged into it.
- An extraction keeps every selected file when two names become one, or when a file has the name of the
  manifest. The viewer opens a file whose name ends with a space or looks like a ZIP address, and the
  report says that a document of a ZIP has the hash of its archive.

- The report screen shows a verdict that was still being saved when the screen was opened, and a report asked for at that moment waits
  for the verdict instead of leaving it out. A verdict that cannot be stored stops the export with a message.
- A note of an indicator or file comparison that was left out of the report no longer appears in the report or the
  reviewer bundle. A report or bundle made before still holds it: make it again. An indicator marked for the report is
  in it with a file it was found in; before, it stopped the report.
- The report says when a file of a reviewed item changed after processing or review, with the sizes and hashes that
  differ. Files that cannot be compared are counted once.
- A search with a date finds every row of a merged event, and says when rows may be missing. An index made before
  must be rebuilt; the search says so.
- The content type filter of the timeline keeps file and document events.
- Phone contacts with a column such as `Mobile` or with a first and a last name are read. A run made before needs
  `--resume` and a new index.
- A timeline event of Amcache cites the row that has its time. A run made before needs `--resume`.
- `case-search`, `case-db-report`, `case-export-uco` and `cross-case-correlate` refuse the case database as their output.
- A verdict goes only to the row that the list on screen highlights and the viewer shows. A screen without a list
  (통합 보기, 레지스트리 탐색기, 사용자 행위, 설치 프로그램, 히스토그램) judges nothing and says so; the map and the chat
  judge the photo or message opened there and mark it. After 뒤로, 앞으로 and Alt+← the list goes to the row that the
  viewer shows, also far down a long list, and the keys go on from there. The viewer and its separate window show a
  verdict as soon as it is given, their buttons do what the keys do, `Z` takes back tags as well, also from the
  separate window, no longer stops at a change that cannot be undone, and undoes a
  verdict given while the list was still loading. The text of a pressed verdict button stays
  readable under the pointer. A command typed by its whole name in the palette says why it cannot run.
- The comparison of cases counts a record once when its evidence was processed again, also when a newer version
  wrote the record differently, and a masked value once per record. The media and time sections of the case report
  leave such repeated rows out too. Hiding known-good files in the search (a hash list or the list given at
  processing) also hides the document, mail, media, OCR and metadata rows of the same file, in results and counts; a
  hash list hides the whole file when any of its rows holds the hash. A search index built before this release has to
  be built again for that.
- The console shows, filters, copies and exports integers above 2^53 (file IDs, USNs, 64-bit SQLite values, message
  IDs) with every digit. The CSV of selected rows says which times are those of the analysed copy, as the screen
  does, and gives exact file sizes. A photo that records its time zone is listed in the display zone.
- An evidence file that a collector opens and cannot read (locked by another program, no permission, a
  read error) is named with its reason in 처리 문제 and in the report, and the step ends as partly done.
  This includes collectors that skip such a file without a word. An evidence file that ends early or is
  damaged in part (event log, registry hive, Prefetch, SRUM and search index, mail file) is treated the
  same way, and a limit of the program is stated with the number of records read. Sectors of an E01 that
  are damaged or were unreadable at the acquisition are stated with the files on them in both reports. A
  cited file without a hash stays in the submission report with the reason, and the workbook cover counts
  values that the results hold only in part.
  A file of a known kind that does not begin as its format does, a cut shortcut or jump list and an event
  log zone that fails its checksum are named too. A file that cannot be opened counts against the step
  that needs it, and one picture of that kind no longer ends the collection of pictures. A folder of the
  evidence that cannot be opened is named and leaves the run partial. Notes show the place in the
  evidence. The sample case has whole files.
  Each loss is told once and without internal names. A hive of a running computer whose last changes are
  only in its log files, an empty jump list, a returned mail with a shortened copy and a PDF with bytes
  after its end are no damage. A file that is in use or refused is told as such by every collector.
  Amcache, the Linux journal and logins, pictures and Outlook items join the named kinds. A damaged file
  table of a FAT card is read from its second copy, and an image whose partition table, boot sector or
  first $MFT record is lost stops with that reason.
  A file that another program holds no longer ends the collector for the files behind it, an empty file is no
  damaged one, and message catalogs named `.msg`, the records of the recycle bin and the update files of Windows
  are not taken for damaged evidence.
  A resumed run reads the evidence from the start when a folder of it could not be opened, and reads again only
  the steps with a file that could not be read when nothing else is missing.
- Results without a chosen output folder go under the case folder, else under `Documents\RapidTriage` of
  the user, no longer beside the evidence. The dialog names the folder and its free space before the
  start, and warns when the folder of an image file is chosen. The command line follows the same rule;
  `--resume` without a folder stops when an earlier version left results beside the evidence and names them.
- The viewer and the UWP package rows show the times a file or folder has in the image. A time that is
  not known there is shown as `알 수 없음`, never as the time of the extracted copy.
- A SQLite database without a file extension (Chrome `History`, `Cookies`, `Web Data`) opens as a table.
- A picture or message chosen again after `Alt+Left` is the one the next verdict goes to. `Z` twice takes
  back two verdicts of one row, and tagging a row from its menu leaves the ticks of other rows. A late
  answer to `Z` leaves the cursor and the ticks the examiner has set since as they are.
- `rapidtriage --version` prints the version.
- A second start of the Windows bundle opens the running console in the browser again. The bundle holds a one-page
  guide for the first use (`처음 쓰는 분께.txt`), and is not built when a file names a folder of the computer it is
  built on or an engine names another commit.
- The free space asked for before a run follows the results measured on public disk images: four times the
  size of an E01 or 1.5 times the disk inside it, whichever is less, and 20 GB. The dialog always shows it. A run that ran out of space says so with the
  number of files left in the image, and `이어서 실행` continues a stopped one once there is space.
- A record of a folder (an app package, a logon session of the evidence folder) goes into the report with
  the reason why it has no hash, instead of stopping the report. A missing file still stops it.
- A database read beside a journal that was not applied is listed as such, not as a damaged file.
- The file view of an event log, shortcut, jump list, prefetch file or registry hive has a button to the
  records read out of it.
- `--resume` and 이어서 실행 read the evidence from the start when a file was added, changed, renamed or deleted, and say so.
  Since 2026-09-12 they collected only the changed files of evidence with up to 5,000 files and merged the rows. Files outside
  the chosen kinds, and records that need several files, were lost or wrong in such results. The console, the problem list and
  the report name them, and a resume reads their evidence again.
- With `--carve`, a `--resume` on changed evidence carves from the start instead of ending with an error. The report and the
  problem list say so, and name the files that the carving before could not read and that are gone now. A damaged checkpoint,
  other options and extracts of an earlier carving still stop the run, and so do files that cannot be read when no other file changed.
- `rapidtriage run` refuses an output folder that holds the results of an earlier run, finished or not, as the console does.
  It used to replace them without a word. Add `--resume` to go on, `--output-dir` for another folder, or `--overwrite` to
  replace them. A script that processes the same evidence twice into one folder needs `--overwrite`.
- A verdict is refused when any byte of the output files changed since the screen was opened. Of files above 1 MiB only parts
  were compared, so two rows that changed places could go unnoticed and the verdict could be stored on the other one.
- `rapidtriage run` stops with a message when it is given a ZIP, TAR, 7z or another file that it cannot open as evidence. It
  used to end with 0 files.
- A run that ended as 일부 완료 and during which the clock of the PC was set back is no longer said to have been processed again
  in its folder; the reason that is given is the real one.
- When a run stops in the output folder of a finished one, the automatic report no longer calls the folder complete, and the
  case report and 처리 문제 say why the run stopped and which steps did not end. The lists of the console show the finished run
  as 다시 처리하다 멈춤 until a run in that folder ends (`plan_outcome` is `rerun-stopped`, or `rerun-running` meanwhile).
  A run whose output folder cannot be read or no longer holds its results is shown as 상태 확인 못함 (`state-unknown`), with what to check.
- Created and accessed times of files copied to a USB stick or CD are on the timeline. They were left out as impossible, because the
  newest modification time was taken for the time of the acquisition. Only times before 1980 and more than a day after the start
  of the run are left out now.
- Every row gives a file the modification time that the file list gives it; only the document rows keep the time of the copy, marked as such. ZIP, picture, signature and about 90 other kinds of
  rows took the time of the extracted copy, for FAT with the time zone of the examining PC. A time without a zone is marked
  `local-unknown`, and the time of a copied evidence folder is marked as that of the copy.
  The lists, the selection CSV and the Excel export of the console no longer call such a time that of the copy; in results of
  an earlier version they still do (`file_times_recorded` of a run).
- A split RAW image or E01 with a missing part is read only up to that part, and the part is named in the report and in 처리 문제. The
  Sleuth Kit fallback put the later parts in the wrong place. E01 files are read in the order of the numbers they state themselves.
- An E01 with a damaged or cut file is read with all its files as before. The run is now partly done and names the file, and says that
  files behind it can be absent or have wrong content; when the tables hold as much as the image states, there is only a note.
- RAW parts have no header, so nothing says for sure that one was cut. They are all read as before; when the image is shorter than it
  states, or records something at another place, the run is partly done and says that files can have wrong content. When only the sizes
  are uneven and nothing in the image proves them whole, a note says so.
- `--resume` reads the rows with such times again. A verdict on a row that is not found again is listed for the examiner.
- `$LogFile` without a `$MFT` is read by the NTFS meta analysis, and the check for unread evidence names it and 20 more file names
  that a collector knows but had not read.
- Saved logins of Chrome up to version 40 and icons stored by old versions no longer have a time in 1601.
- The path check of run outputs applies to every way an imported run is read.
- A note names the CSV and JSON tables that were read as MFT or USN records only because a folder above them has "mft" or "usn" in
  its name, also one of the examining PC. Rows of an unrelated table there are no file records.
- The Recycle Bin folder is read on Linux and macOS also when it is spelled `$RECYCLE.BIN`.
- A compressed Prefetch file left undecoded by the run's 256 MiB limit is no longer called damaged; it is marked
  `run-budget-exhausted`, its state not checked. AnyDesk and TeamViewer run times no longer disappear when the Prefetch
  step used up that limit. The overview calls these files 읽지 못한 프리패치.
- A ShimCache of Windows 10 or 11 with a later entry at offset 0x80 is no longer read as one of Windows 8.1, which lost its
  first entries and gave wrong times.
- The artifact workbook gives each recorded detail its own column instead of one cell of program text; when a type has
  more than 256 details, the rarer ones share one cell. Its cover no longer calls every time UTC; it says that rows may
  differ and names the time zone of the evidence.
- Importing a run under a case ID with a space or another special character no longer fails with "case not found". A case ID
  that would be stored like the one of another case ("CASE#1" and "CASE-1") is refused with the name of that case.
- A judged row no longer comes back to a filtered list for a moment while its verdict is being stored, and a tag key
  pressed again while the lists reload is no longer lost.
- A ShimCache with a damaged header size keeps its entries, order and times, and its rows say so.
- Damaged download records of a browser database no longer cost its visits, in the rows and on the timeline.
- `timeline-export --reviewed-status` stops with an explanation instead of returning no events or all of them.
- Reports of runs with very many photos or videos keep the program version, engines and source hash.
- The SHA-256 in a usage-record export made on Windows matches the exported events file.
- On Windows, `pffexport.exe` and `readpst.exe` get their own arguments. A tool that ends without writing a file counts as
  failed, and the built-in reader reads the mailbox.
- Firefox downloads appear in the profile summary on Windows and macOS, and on the macOS timeline. Unreadable download
  details are reported and the history stays. Firefox visits are no longer on the Windows timeline twice; the Firefox
  summary row is now `browser-history-downloads`.
- Download end times of Chrome 16 to 25 are no longer shown as dates in 1601.
- A Thunderbird message cut by the read limit is marked as cut (`message_truncated`).
- A run folder that was processed again and stopped before its case DB step is imported again when it is opened. The import
  records what the output files held (size and SHA-256 of the whole file), not only their paths.
  Verdicts follow the records whose name, times and values are unchanged; `import_result.review_marks` counts the others.
  An import of an earlier version counts as current only when the run's own
  records, or a comparison of every row with the files, prove it.
- A verdict on a row of output files that were replaced since is refused (409) and nothing is stored. The answers of
  `case-db/ensure` and `review-map` carry `outputs_id`; `case-db/review-batch` accepts it and refuses other files,
  as do `actions/mark` and `memory`. `outputs_confirmed` of `review-map` says whether the case DB holds the present files.
- A case-database import of a run whose evidence file can no longer be read keeps the hashes the run recorded for it,
  so hash search, tag propagation by hash and the report's source hashes find the file again.
- A review tag over 60 characters or with a control or format character is refused with 422, as when a tag is made,
  instead of being dropped from the mark; the action API's `dry_run` preview refuses it too. A row id written with
  leading zeros (`007`) is refused instead of storing a second mark the console never shows.
- `case-db-report-export` with `include_all` leaves out marks set back to their defaults, as the board and the run
  submission do.
- An E01/Ex01 set of more than one segment is no longer reported as fully hashed in preflight when only the first segment
  file was hashed; the full-source hash slot stays pending.
- Sleuth Kit reads a split raw image only up to its first missing part, as the built-in reader does, and the run warnings
  name the parts left out; before, parts after the gap were joined at the wrong offsets. A stage folder an earlier
  version recovered that way is moved aside and recovered again, and the validation plan's Sleuth Kit commands read the
  same parts.
- NTFS volumes with more than 1,000 output-name collisions list each renamed file under its own path in
  `existing_files.jsonl`, so it keeps its own `$MFT` times.
- Event log rows flag encoded PowerShell as Windows starts it (`powershell.exe -nop -w hidden -enc`, `-e`, `-ec`, `pwsh`)
  and `vssadmin.exe delete shadows`, quoted or not, in the built-in detection, the `suspicious-term` flags and the
  execution `suspicious-command` flags.
- Event messages rendered from a manifest or catalog show FormatMessage line breaks and tabs (`%n`, `%t`, `%r`) as spaces
  and drop printf formats (`%1!s!`), instead of printing them as text.
- EventData values from an XML event export keep their leading and trailing spaces, as the EVTX reader does, so a file
  name ending in a space is shown as recorded.
- The cloud API check "responses are hashed, or dry run" fails a live collection in which no request returned a response.
- Slop-audit fixes (2026-12-25), each with a regression test:
  - Shell shortcuts (`shell-shortcut`) no longer cite `artifact_type:recent-shortcut` in their uplift `source_refs`.
  - A registry hive string pivot reports `string_limit_reached` when the 250-string cap was hit, also when a filtered
    password was among them. Deleted-cell rows describe the whole-hive cell walk instead of the old 16 MiB / 500-record
    scanner (`large_data_controls.reader`, limits `null`). `.reg` exports disclose their depth row caps, key budget,
    oversized values and decoder errors in the registry summary (`reg_export_depth`).
  - `Windows.edb` inventory rows carry `modified_at` as ISO text instead of epoch seconds.
  - `benchmark --root` computes records per second and stress guidance from the files under the root
    (`metrics.evidence_file_count`), not from `--file-count`.
  - The custody validation plan's `external_blocker_catalog` lists custody blockers, not the source-provenance list.
    The audit-chain plan marks database append-only protection ready when the `audit_event` triggers exist.
  - A case catalog run record keeps `output_dir` when the summary has no `outputs.summary`. Intake rows with an empty
    staged or original path no longer raise contamination warnings about the working directory. A validation warning
    with a lone surrogate no longer fails the warning manifest hash.
  - KakaoTalk local media signatures read 16 bytes instead of the whole file; two different userdirs no longer pick
    the first one silently: the error names both accounts and asks for `--userdir`. A ZIP NSRL RDS feed is counted in
    the files-stage known-good profile.
  - The files scan's top-level #77 gate is the duplicate assessment's own gate, as on resume. The silent-failure
    detector is part of the review workflow stage. Streaming-parser rows read the extract step counts.
  - Review carryover opens case DBs on Windows network shares (`file:////server/share` URIs). The email
    deleted-folder rule uses the acquisition time the run's case DB records when run as an analysis.
    `summarize-smoke.py` fails a damaged smoke JSON check instead of crashing before writing the summary.
  - EVTX chunk header checksums cover bytes 0-120 and 128-512 as the format defines; intact chunks read `matched`
    instead of `present-unmatched-or-algorithm-variant` and no longer raise `evtx-chunk-checksum-unmatched`. Fully
    decoded live records are no longer `validation_required` with the `native-record-validation-required` blocker. A
    JSON export holding one event object under `events` gives that event, and a catalog provider named `Any` applies
    only to that provider (no wildcard).
  - Volatility netscan rows with an IPv6 loopback or unspecified address (`::`, `::1`, `[::1]:443`) are local, not
    `external-network-connection`.
  - Manifest hashes change for newly written rows: the iOS backup parser manifest's `backup_scope.risk_flag_counts`
    holds the scope profile's counts (it was always `{}`), and the cloud export import manifest's
    `provider_strategy.expected_source_pivots` / `source_scope_blockers` hold the strategy profile's pivots and
    blockers (they were always `[]`).
  - The Prefetch execution depth manifest counts every referenced path, not the 200 kept inline. The SRUM database
    row discloses how many row candidates it emits (`native_srum_row_candidates_emitted`, at most 20) and whether it
    left some out (`native_srum_row_candidates_truncated`).
  - `GET /api/runs` names the evidence system's IANA time zone (`evidence_timezone`) when the registry zone name is a
    known Windows zone (the map now covers the common CLDR names), and the console uses it as the default display zone
    and for the CSV "가정: 증거 시간대" column. An unknown name leaves the default at local time; no fixed offset that
    ignores daylight saving is guessed. The paginated `bounded_dom_window_contract` checks the 1000-row page limit, and
    a thumbnail whose cache write fails no longer leaves a `.tmp` file in the output's thumbs folder.
  - Console: AXIOM-preset analysis grids keep their catalogue family columns (타임스탬프 불일치 and others); a
    `Windows.edb` page candidate without candidates is titled by its file; plan polls send the console session
    header; a 404 from `/analyses` shows the server's reason instead of "이 서버는 분석 작업을 지원하지 않습니다";
    the viewer window follows tag and verdict changes of its row; a timeline event's source record is reloaded after
    a re-import; a confirmation that cannot be shown cancels 모두 취소 / 런 취소; Home and End work in the row menu;
    the case picker reads 일부 완료 for a partial run; a digest copy that failed says so. The never-sent
    "손상된 지표 n개 제외" notice is gone.
- Mobile exports: the message id, reaction and media reference of a row no longer change from run to run. A row with
  both a guid and a ROWID takes the guid, and a Telegram message with a file and a thumbnail takes the file. Before,
  the choice depended on the process hash seed, so `message_id`, `media_reference`, their SHA-256 values, the media
  links and the sealed manifests could differ between runs of the same evidence.
- Telegram Desktop messages with a link, mention or formatting have their plain text as `message_text` (and in its
  preview and SHA-256), not the JSON of the export's `text` array.
- Mobile timeline: a message id repeated in another conversation no longer takes that conversation's media link status
  (links are matched on conversation and message id; each link row now also carries `conversation_id`), and messages
  past the 100-link cap show `not-evaluated-link-cap` instead of `unresolved-candidate`.
- Mobile exports cut by the per-source row cap are marked `coverage_status: partial`, warn how many rows were not
  processed, and set `truncated_by_row_cap` only when rows were actually dropped. Rows that were merely not classified
  no longer count as a cap truncation, and dropped rows are no longer reported as unclassified.
- `kakaotalk-decrypt` tries every stored `dev_id` pragma of a `.reg` export or hive, not only the first; a current
  `dev_id` listed after an older one was skipped and the database reported as not decrypted.
- `kakaotalk-decrypt --write-decrypted` names each decrypted database after its path under the input folder, so
  `chatLogs_<id>.edb` files of two accounts or profiles no longer overwrite each other.
- `kakaotalk-collect-windows` lists files it could not copy (for example locked ones) in `collection_metadata.json`
  and the result (`copy_failures`, `copy_failure_count`) and reports `collected-partial` instead of `collected`.
- The Windows profile inferred for the KakaoTalk users folder keeps non-ASCII names: `C:\Users\Kim민수` is no longer
  read as `C:\Users\Kim`, and a fully Korean profile name is found.
- File times of FAT, exFAT and ISO 9660 images extracted with Sleuth Kit were called UTC, so Korean local times were
  nine hours off in the timeline and the report, and the day of the last access became midnight UTC. They are the times
  the volume records now, as with the built-in reader: a zone only where exFAT records one. Affected were raw, split and
  virtual disks on a computer with Sleuth Kit, and E01 images with `RAPIDTRIAGE_E01_ENGINE=external` or where the
  built-in reader could not be used; `--resume` corrects earlier results.
- A mail date with a 12-hour clock (`Jan 15, 2024, 1:30:00 PM UTC` in an export, `1:30:00 PM +0900` in a header) was read
  as the morning and lost its zone. Mail files, mail folders and cloud exports show the afternoon now.
- Verdicts, notes and bookmarks go along to new results of a folder only when the evidence is proven the same: nothing wrote to
  the evidence files between the two runs or during them. All others are listed in the report stage as 다시 확인할 이전 판정, each
  with the reason and the row at its place now; the examiner attaches or sets aside each one. None is deleted. A report,
  a submission and the exports hold only the attached ones, and the report says how many are listed.
  Decisions made with an earlier version are listed once after the first new run, because it recorded no state of the evidence.
  The same holds for a run with `--replay-audit`, which carries a note only when every row it cites is found.
- A report says when the evidence was written to after the run, and a note in it cites its row where the present results hold it.
- A case search by verdict says how many verdicts on earlier results it leaves out.
- An image that changed since the last run is read from the start on `--resume` and `--overwrite`, and so is, once, an image processed
  by an earlier version. The files taken out of it before are moved to `<folder>-previous-<n>`. Where a change cannot be told, the
  results say so.
- A bookmark on a file of a recovery run, or on a document when a `desktop.ini` was among the hits, was refused with a schema error.
- A resumed run that collects a kind again with a newer parser keeps review marks and bookmarks on their artifact rows
  when the evidence is unchanged and the recorded names, times and values of the row agree. A mark whose row cannot be
  told for certain, or whose recorded value was corrected, is listed as not carried over.
- A time without a known zone is listed under `from`/`to` when every UTC offset puts it inside, in the lists, the
  timeline, the action API and the search. The lists count the rows only their zone decides about as `time_undecided_rows`,
  the search names their number for the asked range.
- A review mark no longer waits while an import into the same case database hashes files and extracts texts. If the
  database stays locked, the mark is refused with 503 and what to do, not with an error 500.
- Another USB stick at the same drive letter is no longer processed into the output folder of the first one. Files with
  another time are compared by content; the output folder check names how many it could not compare.
- A message without a time zone no longer hides that the messages around it run backwards; comparisons its missing zone
  leaves open are counted in the run warnings.
- A OneDrive folder in the evidence ended the whole run, because it carries a reparse point that is no link. Its files
  are read and counted now.
- One unreadable `$R` file emptied the whole Windows file system kind. Its row stays with the state 읽지 못함, and the
  number of such files is named. Two recovered Recycle Bin entries of one name claim no body; the candidates are listed.
- The program of a jump list was emptied when its shortcut names the folder with `%windir%` or `%ProgramFiles%`.
- An American zone name (`CST`, `EST`, `PST`) in a mobile or cloud export cell is not read as US time, because other
  countries use the same names: the wall clock stays, with `zone-name-unresolved`. A numeric offset still decides, and the
  Date header of a mail follows RFC 5322.
- Three people in one participant cell with commas and semicolons became two; a list that does not settle what its comma
  means carries `participants_status`.
- A Windows 7 sticky note whose text is cut off in the file says so, with both sizes.
- A Google Drive permission change without a sharing state in the log is a permission change, not a share.
- Search: counting several queries in one `search/count` request no longer adds the regex hits of an
  earlier query to a later one or fails on the second query with a hidden hash set or a review condition.
  An incremental index update changes `index.generation` in query and count answers, so result pages,
  cursors and counts from before the update are no longer mixed with newer ones (the console asks to search
  again). `around:` uses every time of the reference row (and warns past 256 separate windows), `gap:` says
  when more than 500 gaps were cut (`histogram.gaps_truncated`), and `data.<field>:` warns that letters
  outside A-Z keep their case.
- Case search: matches are ranked within every 500 of a source, and every page reads the rows the first page scanned
  (kept in the cursor), so a page no longer repeats or skips rows of the page before, also past the first 500 rows. In a
  search by review status, rows marked between two pages still move the pages after them.
  A 1-2 character keyword that was looked up in only the first 200,000 documents now marks the
  documents source as partially searched.
- Running again into the folder of an earlier run: a rebuilt `docs-extract`/`files-extract` manifest no longer lists every
  file as `destination-exists` and drops the earlier digests; the earlier copies move to `<folder>-previous-<n>` with
  their manifest rewritten to the moved paths (`moved_from`, `moved_to`), and fresh copies are hashed; a run without
  extraction leaves such a folder in place, with a warning, when it cannot be moved. Skipping only one
  of the two extract tasks no longer copies both. Before Sleuth Kit extracts an E01 or raw image into a folder that holds
  files of the built-in readers, these and the records about them move to `native-partial-<n>`; files whose tool no record
  names move to `earlier-partial-<n>` and are called unknown. A Sleuth Kit result stays where it is.
- The console refuses a new run into a folder with the results of a run that failed or was killed, as it does for a
  finished one, unless overwriting is asked for.
  A queued or running job no longer shows the progress and outputs of the earlier run in its folder.
- Checked against the published answers of the NIST "Data Leakage Case" (Windows 7), a run now also lists:
  what was in a Recycle Bin that has been emptied, Sticky Notes of Windows 7 (`StickyNotes.snt`),
  documents opened in Office (`Office\Recent\*.LNK`), searches made in Internet Explorer and Firefox, Office
  files and archives behind a text, sound, video or OneNote extension, the service pack and Internet
  Explorer version, volume labels with their serial numbers, and the files that shadow copies and backups
  leave out.
- A `$R` file of the Recycle Bin is no longer called the content of the deleted file when it is empty, holds only
  zeros, has another size than recorded, or lies in space that other files use now. The timeline, the run report and
  the case report say which of these it is, and whether other files use all or a part of that space. An emptied folder is
  named by its recovered files, and a file the image extraction cut is an incomplete copy, not an empty one.
  A header that belongs to the newer file is not a sign of a disguise. Content that was itself deleted and recovered is
  named also for an item still in the bin, and a folder that only recovered files brought back is not called there again.
- A database page of `Windows.edb`, `WebCacheV01.dat`, `SRUDB.dat` or a Windows Mail store that other data was written
  over is reported as unreadable, and each of them says how many of its pages have no checksum.
- A run says when a copied evidence folder has a `$MFT` but no change journal (`$UsnJrnl`), and names a file system
  it cannot read instead of reporting that `ewfmount` failed.
- The artifact workbook writes a whole number past 15 digits as text also when the source stored it as a decimal number;
  Excel showed zeros for its last digits.
- A OneDrive or Google Drive folder that holds the evidence copy made every database of the evidence a sync database, and
  named a Google Drive database after OneDrive. Only the evidence side of the path counts now,
  also when the evidence folder is a part of the client's own folder (`DriveFS`, `OneDrive\settings`).
- Participant names with a comma were split: "Kim, Minsu; Lee, Young" gave four people. Names beside `;`, `|` or a line
  break, quoted names, and names a JSON export lists one by one now stay whole. Mail addresses and phone numbers are
  still split at every comma.
- An E01 image whose media cannot be decoded is no longer shown as hashed ("계산만 됨"): the evidence says that the
  media hash could not be computed (`hash_status` `media-not-hashed`) and why. Evidence registered earlier is shown the same way.
- E01 and raw images read with Sleuth Kit: without a named partition the EFI partition is no longer taken when a larger one
  has a name that does not tell its type, and a large partition with a Korean or unreadable name wins over a small
  "Basic data partition". A result an earlier version took from the EFI partition is refused instead of continued.
- Alternate data streams over the size limit are named in the extraction warnings, also by the built-in reader.
- `dashcam-ingest`: the partition table of an E01 is read (cards with an MBR were always "not found"); a clip that could not
  be moved, was not read to its end, or is missing after the copy counts as a failure (exit code 1); a recovered clip is no
  longer left a second time under `_stage`, where the renamer took it again.
- One number of more than 4,300 digits in an exported JSON file (event log, `$MFT`/`$UsnJrnl`, SRUM, Windows Search,
  Volatility, phone export and others) lost the rest of the file, for some kinds the rest of the step. The row stays now,
  and the number is kept as text. The same goes for an infinite number, and for such a number in a CSV cell.
- A cut or damaged AI chat export (`conversations.json`, `.jsonl`) was left out without a word. The messages before the
  break are kept, and a `collection-error` row names the file. A cut `$MFT` or `$UsnJrnl` JSON export keeps its rows too.
- Dropbox history events whose name RapidTriage does not know were left out. They are listed as 알 수 없는 동작 with
  their path and time, and the client's inventory row counts them by name.
- The volume label of an exFAT or FAT card and `$BadBlockFile` of a Mac volume were listed as empty files.
- The run report names the links that carving did not follow because they lead out of the evidence.
- A collector that made no rows but left a note, for example about an export file of unknown format, was reported as
  "checked, nothing found", and only the technical report showed the note. Every report shows it now, and the collector
  is listed with 0 rows instead.
- With an old SQLite library (3.38, for example in Python 3.11.0) some damage of a database went unnoticed, because its
  quick check does not see it. The full check is used there.
- Damage in a SQLite database with a text order of its own (Android `LOCALIZED`, `PHONEBOOK`) went unnoticed, and rows
  behind it were missing without a notice.
- Windows event rows named the wrong thing. Runs made before keep their values: analyze the evidence again or
  use `--resume` to correct them (`parser_version` `eventlog-normalized-v22` or later).
  - Print jobs (PrintService 307) showed the job number as the document and the document as the printer.
  - A cleared log (104) was always named "System".
  - USB driver events (DriverFrameworks 2004, 2101, 2105) that are written when a device is plugged in were worded as
    stopped or removed. The wording follows the request codes of the event now.
  - Logons of exported JSON, CSV and EvtxECmd logs named the computer account, so logon and logoff did not meet.
  - The user SID could be the empty `S-1-0-0` or that of the service writing the log, and the process ID that of the
    writing service. `record_user_sid` and `record_process_id` keep the writer's.
- PCA records of failed installers were labelled "실행", and those of blocked drivers "설치 관련".
- Windows 11 was reported as "Windows 10 Pro", the name Windows itself keeps in the registry. `os_name` goes by the
  build number; `product_name` stays as stored.
- UserAssist run counts of Windows XP and 2003 were 5 too high. `run_counter_raw` keeps the stored number.
- Korean wireless network names stored in CP949 were garbled. `ssid_hex` keeps the stored bytes.
- The registration time of a scheduled task was missing from the timeline.
- Compressed IndexedDB values of Chromium browsers lost part of their text without a word about it.
- A jump list of a 32-bit program could name the 64-bit folder, or the reverse. Without proof of the folder the path is
  shown as `application_path_candidate`.
- Shortcuts without LinkInfo showed a relative target path although the link holds the absolute one.
- Firefox history showed 0 for typed counts and visit durations it does not record.
- The administrators group was not recognised on Windows versions that translate its name.
- Attachments inside an alternative, a signed mail or a mail that is only a file were missing from Thunderbird, Windows
  Mail, Live Mail and `readpst` rows, and a forwarded message had size 0. Such rows now list what the `.eml` rows list.
- A phone call, location or other mobile row whose time names no offset was shown as UTC, nine hours late in Korea. It
  is marked as a local time of unknown zone now. Cellebrite times such as `1/15/2024 1:30:00 AM(UTC+0)` are converted;
  day and month are read only when a date in the same file settles their order. A date and a time in two columns are one
  time, and a zero, a nine-digit number or unreadable text is no time (`timestamp_raw`, `timestamp_status`).
- Telegram exports use the exact UTC times beside the local ones, also for edits.
- A Microsoft Graph mail with `hasAttachments` ended the read of its export file. Graph mail rows show the sent time,
  addresses and body as text. Azure rows name the account, not the caller's IP address, and what was done. A cell
  `False` is no deletion, and a Teams message with a reaction is not an edited one. Mail of a Takeout ZIP is on the
  timeline.
- Two messenger messages with the same text, sender and second, or of a store without time zones, became one row.
- Calendar events without a time zone were stored as UTC times, all-day events by guess, and events before 2000 without
  a time.
- Character references in HTML mail and HTML documents (`&#50504;`) are read, and style sheets and scripts are no text.
- MP4 times written on the Unix epoch were read as 1958. The duration of a streamed or cut WAV file is that of the
  sound in the file.
- A resumed run kept wrong rows of an earlier version. `--resume` collects a kind again when the version of any parser
  its rows come from has changed, for every collector (Windows, KakaoTalk, mail, mobile, macOS, plugins and so on).
  The first resume after this update collects every kind again. Rows and search indexes of finished runs keep the old
  values until then.
- A desktop messenger message kept both in a SQLite table and in the LevelDB of the same app was listed twice.
- Times the evidence records without a time zone were read as UTC after the parser and shown 9 hours late in KST:
  network profile connections, USB first install (SetupAPI), task registration, antivirus detections, saved KakaoTalk
  pictures. Lists, the record view, the selection CSV, citations, the map and 사용자 행위 now show them as written,
  marked 현지(미확정), and time conditions do not decide them as UTC.
- The search index stored such times as UTC, so an afternoon entry was found by a night search. They are kept as
  written (`ts_wall`), time conditions leave them out and the search says how many. This includes times of the Windows
  activity history (`ActivitiesCache.db`) that are stored as text without an offset. An index built earlier has to be
  rebuilt; the console asks for it.
- 특이사항 read message times without an offset as UTC: afternoon messages were a night burst and night messages were
  not. Hours are read as written now, and `incident_window.zone_undetermined_times` counts times of unknown zone that
  may or may not lie in the incident window.
- A date without a time of day (install date, FAT access date, password change) was an event at midnight and moved to
  the day before in some time zones. It stays that date, and hour conditions do not match it.
- `timeline-export --end 2025-05-30` left out all of that day but its first instant.
- An event type condition missed a time that was merged into another event of the same instant (a file created and
  modified at once), and the timeline report counted it only once.
- Local times of the search index were an hour off for half of the year when the evidence zone has daylight saving.
- The run count of 설치 프로그램 added Prefetch and UserAssist, which count the same runs. Each source has its own
  number now (`run_counts`); `run_count` is `null` when several sources state one.
- Calls and places of mobile exports were missing from the timeline.
- Mobile and cloud exports read a time cell the same way. `10:30 PM` and mail dates are read. `5/1/2024` is read when
  another time of the same file shows whether the day or the month comes first. A day without a clock stays a day.
  Mobile exports also join a date and a clock from two columns, and a cell with an offset or a Unix time comes before a
  local clock beside it. A time that is not certain keeps the text of the cell and says why.
- AI conversation exports that start with a byte order mark gave no messages.
- A date without a time of day counted as midnight in the message, cloud and logon rules of 특이사항. It is no night
  activity now, and lies in the incident window only when the whole day does.
- 특이사항 and the run briefing say how many times could not be placed in or out of the incident window. A time that
  several rules ask about counts once.
- Time filters of a column header used UTC days beside times shown in KST. They follow the time zone shown, and times
  of undetermined zone are compared as written.
- The case report no longer calls a bookmarked UTC time undetermined, and Microsoft 365 audit rows exported with few
  columns are read as UTC.
- The case report says when a bookmarked time has no offset or is only a date, and the CASE/UCO export no longer
  writes such a date as `xsd:dateTime`.
- One damaged row number in a SQLite evidence file (browser history, messenger) made rows disappear without a notice.
  Every row SQLite can still read is kept now, also rows that only an index holds and rows with one unreadable value,
  and a damaged table is always named. `WITHOUT ROWID` tables are read on both sides of the damage.
- A healthy database with a computed column was reported as read in part although no collector reads that column.
- Carving left out the end of a ZIP archive longer than the carving limit (50 MB by default) and still reported
  complete coverage. Further candidates reach the end of the archive now.
- Carving stopped altogether, or read files of the analysis PC, at a Windows junction that leads out of the evidence.
  The junction is not entered now and is listed in `skipped_links`.
- A very long web log line, or a FileZilla settings file with many unfinished password tags, held the analysis for
  seconds to minutes.
- `POST /actions/select` and `/actions/mark` selected the whole timeline when a condition name was mistyped
  (`event_type`) or its value was blank. Unknown keys and blank conditions are refused with a 422 now.
- 관련 항목 표시 around a row whose time zone is unknown read its clock as UTC and marked rows of another hour.
  It is refused now; send `at` with an offset.
- Searching inside a source file, `source-search` and 관련 항목 표시 missed Korean stored as separate jamo
  (macOS file names, for example) while the search index found it. Both forms match now; offsets and
  snippets are still those of the stored text.
- `review:`, `tag:` and `note:` searches left out marks on timeline rows without a word, and read a case
  database that could not be opened as a case without marks. The search names the number of marks it
  cannot show, and answers 503 when the case database is unreadable. An outdated search index is a 409.
- A common regular expression (`\w+@\w+`) on a long unbroken run of characters held `/search` far past its time
  limit. The limit holds now; rows it could not check to the end are counted (`scanned.*.unchecked_rows`)
  and the result is marked as cut by time. The proximity search of long documents is faster.
- Search index: 대소문자 구분 with 단어 단위 also returned rows that hold the word only in another case, and
  `near:` ignored the option. An end time with milliseconds could miss the row of exactly that time. A hash
  list that runs out of time answers 503 with the reason instead of an internal error.
- `/api/ioc/cross-device` with a blank `run_ids` compared every run; it is refused now.
- The table list of a KakaoTalk memory database counted the rows of another table when a table name holds a quotation mark.
- `cloud-collect` sent the body of a POST request on to another server when the next page's address named one.
  It stops there now and records the reason.
- `cloud-collect` recorded a redirected response, for example a sign-in page, as data of the requested address.
  `redirected_responses` names the real address, and an HTML page after a redirect counts as an error.
- One refused address ended a whole `cloud-collect` run and left the responses received so far without a hash
  record. Only that request fails now, and the manifest is checked before the first request is sent.
- `cloud-collect` into a folder with responses of an earlier collection mixed both. Such a folder is refused.
- Raw, split and virtual disks extracted with Sleuth Kit had no `Zone.Identifier` rows (where a file was downloaded
  from), no zero-byte files and none of the files with very long paths, without a word about it. They are recovered as
  for E01 images now, and `--resume` adds them to an earlier extraction. What cannot be read is named in the run report.
- A file Sleuth Kit could not copy in full was listed as a complete file, often with 0 bytes. Its row now says that the
  content was not read and gives the size in the file system, and the run report counts and names such files.
- A second image extracted into the same output folder (E01, raw, virtual disk) was mixed with the files of the first.
  It is refused now, as is another partition of the same image, also when no partition was named, when the first
  extraction was cut off, or when another extraction tool picks another one; choose an empty output folder. Resuming
  the same image works as before. When the image itself has changed, the earlier result is moved to
  `<folder>-previous-1` first.
- Large raw and virtual disks stopped after one hour. The time limit grows with the size, as for E01 images.
- A virtual disk extraction stopped when a tool printed a character that is not UTF-8. The KakaoTalk for Mac reader did
  the same at a damaged table name.
- A virtual disk could name any file of the analysis PC, or a network address, as its parent and have it read as evidence.
  Such a disk is refused with the reason, as is one with a missing parent file or a VMDK descriptor line that cannot be
  interpreted.
- `dashcam-ingest` skipped the videos of a second card whose folder and file names were those of the first, and reported
  success. Each card keeps all its files now (`DCIM`, `DCIM-2`). Deleted files of an E01 image are recovered as well, a
  failed copy ends with an error code, and folder import in the window works again.
- The cover of the artifact workbook names the examined image instead of its extraction folder, and states the SHA-256
  the run recorded for it. It always said `미확인` before. It does not call the hash verified.

- Security: a line break or markup in evidence text (a PowerShell script, a mail subject) added rows to the timeline
  report or an image link to it. Paths and summaries are encoded as in the run report, and so are collection notes that
  name an evidence path.

- Security: a direction control in a file name (U+202E) reversed what a report shows after it, up to the SHA-256 on the
  same line. Reports print it as `[U+202E]`; the JSON files keep the name as it is. The carving lists, the computer
  name and time zone read from the registry, and the image extraction notes of the run report follow the same rule.
- A line of an analyst note that starts with a no-break or ideographic space, or follows a bare CR, no longer becomes a
  heading or list entry of the report. A name with U+FFFE or U+FFFF no longer makes the DOCX report unreadable.

- The HTML viewer of `kakaotalk-macos-report` shows at most 5,000 messages and 20 cut tables, and now says so with the
  totals and the file that holds the rest.

- Security: `scripts/kakaotalk_zip_to_report.py` wrote chat text such as `=HYPERLINK(…)` as a live formula into its
  workbook. Its XLSX and CSV files, and the hash list of a KakaoTalk collection, now follow the rules of the other exports.
  The workbook also keeps every digit of long log IDs, and one control character in a message no longer stops the report:
  `control_char_cells` and `cut_text_cells` on the Summary sheet count the changed cells.

- A run into an output folder that holds the results of another evidence source is refused. Both used one case
  DB before: the case search and the review board of the second run showed rows and verdicts of the first, and the
  first run listed the files of the second. A folder another run is writing into is refused too. A case DB that
  is already mixed is still readable; its search names the evidence sources. With case grants, a run whose folder
  another evidence source wrote into is not opened; a run that was cancelled or refused before it wrote does not count,
  and evidence of the same case may share a folder. On a server with case grants, a run into a folder that holds
  evidence of another case is refused at the start (409), where it finished before and could not be opened.
- Report, reviewer bundle and submission manifest stop with the reason when the case DB cannot be read. They were
  written without the marked items before.
- A run is imported into its case DB as a whole or not at all. An import that stopped was taken for a finished one:
  searches found nothing in the part that was missing. `case-db/ensure` completes such an import and keeps the
  verdicts made on it. Requests at the same time import once.
- `case-search` with a review status, verification status or metadata condition finds rows behind the first 500 hits.
- Searches name what they could not read: damaged run outputs, outputs an import could not read, and sources
  that were not searched to the end. The command line prints these warnings.
- A result file that lost rows no longer looks like a smaller result: pages carry `unreadable_rows` and `truncated`,
  and `matched` is empty. Analysis rows without their file answer 404.
- A copied, moved or renamed run folder is searched through its own case DB and search index, also on a computer
  without the evidence and when the folder was made on Windows. The review board of a renamed folder shows its
  verdicts; they were missing before. A search that has to read the documents again says how many it could not read.
  A case with verdicts comes before the empty one that earlier versions made for the new name. After a resume
  with other rules, another mode or another program version, case search shows a row once when both imports hold it with
  the same values, and says how many it left out (`same_row_in_later_import_count`). Rows that differ, and rows only the
  earlier import holds, are all shown. Both imports stay in the case DB.
- A rows file that ends between two rows is noticed by its recorded row count: the search index, the import into the case
  DB, the search without an index and the cover of the artifact export name the output. Totals of such an index are not called exact.
- `source-search` reads a text file in its own encoding (UTF-8, CP949, UTF-16 with a byte order mark) and names it
  (`text_encoding`). Korean words in CP949 files were not found. A word that the end of a byte window cuts is found too,
  and a file that mixes code pages is read line by line.
- The SQLite viewer, its search and `source-read` show SQLite's own row number when a table has a column named `rowid`,
  and stored infinities as `Infinity` and `-Infinity`; they were shown as empty.
- The input inventory of the run audit counts a file once when links inside the evidence lead to it again. A link to a
  parent folder counted one file 33 times. `inventory_inside_link_count` says how many links there are.
- A search cut at its limit shows the first hits of the file. With several words, hits of the first word used up the limit
  and earlier hits of the others were left out.
- The hash cache section of a run's file list and of a file's metadata names only files of that evidence. On a server it also named files
  of cases processed before.
- A submission manifest is not built from a case report that is being written. The hash list of an artifact export is
  not served until the export is finished. A case report or artifact export that fails or is cancelled leaves the previous
  one as it was, also when a program holds one of its files open on Windows. What a killed server left of one is removed
  by the next one an hour later. An unchanged submission manifest is not written again, so the file shown is the file downloaded.
- The Markdown and HTML case reports have the same bytes, and so the same hash, on Windows as on other systems.
- A run goes on when the run list cannot be saved between two steps, and a cancel request then still reaches it.
  Cancelling a finished run changes nothing.
- A second `rapidtriage web` on another port does not start while a server uses a run list in the same folder. It marked the
  running runs as interrupted, and the two servers overwrote each other's list.
- The case catalog keeps cases that are added at the same time, exports the summary of every run, and does not
  replace a case by an import that lacks some of its runs. Two case numbers that are stored under one id
  (`2026/1`, `2026-1`) are not joined; the id shown in the list means the case it is shown for.
- A run that could not be recorded in its case is cancelled, and the answer names it.
- The input inventory of an audit receipt leaves out files that a link reaches outside the evidence, and counts such links.
- One damaged value, page or file no longer hides the readable evidence around it.
  - A SQLite database with damaged pages lost every row of the table, for Skype and other messengers without
    any notice. The rows before, between and after the damage are read now, and a `collection-error` row names
    the table, the number of rows read, and that the rest could not be checked.
  - A web address that is not valid UTF-8, or text in a number column, emptied the whole Chrome, Firefox or
    Safari history. Only that value is affected now (undecodable bytes show as `�`).
  - A number that cannot be read (visit count, size, duration, state, KakaoTalk message type) is empty with
    `unread_fields` and 확인 못 함, no longer 0.
  - A JSON file nested too deeply or a cut property list emptied all rows of its kind (file system, system,
    media, KakaoTalk for Mac, cloud, event logs, memory). It is named as unread now. A collector that still
    stops early keeps the rows it found: `collection_status` is `unreadable-partial`, no longer `failed-isolated`.
  - A web log line with a very long address took minutes.
- A database of a few kilobytes can no longer fill memory and disk: columns that SQLite computes from an
  expression are left empty and named in a `collection-error` row, and one value is limited to four times the
  size of its file. Stored values are read as before.
- A second ISO, DMG or WIM image processed into the same output folder showed files of the first one as its
  own. The folder holds only the files of the current image now. Tool messages with file names in another
  encoding no longer end the extraction, and a stopped tool keeps what it had printed.
- Carving says what it did not search. A file longer than the scan cap (256 MB), or one in which the candidate
  cap was reached, is listed in `partly_searched` with the searched range; `search_coverage` is `partial`, and
  the run report names the files. The carving of the console reports the same. `status` keeps its meaning (read or write failures).
- Carving no longer follows links that lead out of the evidence folder. They are listed in `skipped_links`.
- An ordinary ZIP counts as one carving candidate, not one per file inside, and no longer uses up the candidate
  cap. Documents stored inside a ZIP are still found. Archives with thousands of files are searched in seconds.
- HTML, PDF, INI, `.reg`, McAfee and `apt` files with long repetitive content are read in one pass. Files of
  some 100 KB took from ten seconds to hours. The extracted text is the same.
- The viewer could open the bytes of another ZIP member when the raw name of one equalled the unreadable form of
  the other. It opens the member that was listed.
- An Android backup that states a huge name or attribute header is refused at 16 MB, with the members before it
  kept. One megabyte of backup could take gigabytes of memory.
- A run folder copied or moved elsewhere opens with **불러오기** again. Its files, timeline and artifact rows were
  refused (403) because the recorded output paths still named the old place. Copies already in the list open after a restart.
- **전체 아티팩트 내보내기** could take rows from a file outside the run folder when an imported run named one.
  Such an output, or one whose rows file lies outside, is left out and named on the cover.
- An artifact export that failed while it was saved (full disk) was offered as the finished workbook. The earlier
  workbook now stays, and a workbook that does not match its hash list is refused (409).
- On a server with case grants, an imported run whose summary named the evidence of another case opened that
  evidence, or rows of its outputs, to people without a grant for it. Only the linked evidence and the run's own
  output folder are read there.
- An output that is missing, cut off or outside the run folder is listed under 처리 문제 (`output-unreadable`) and
  greyed out in the tree with the reason. It was shown as 0 rows without a problem, and a cut-off one broke the tree.
- 설치 프로그램 and 사용자 행위 leave the count open when an output they join cannot be read in full. Their answers name
  it (`unreadable_outputs`), and the registry explorer no longer says that such a run has no registry keys. The two
  tables and the tree show 확인 못 함 with the reason, not "no rows", and the tables load every row, not the first 250.
- A missing or cut rows file is also noticed for outputs over 1 MB, which a browser history of a few hundred rows
  reaches. The tree counted all of its rows and 처리 문제 was empty.
- A sorted list, and a list of flagged rows, no longer show an exact count when rows of the file could not be read. The
  note below the list says so, not that a limit was reached.
- Lists over several artifact kinds, and 같은 원본 파일 in the viewer, no longer show an exact count when rows of a
  result file could not be read. One kind without its rows file no longer stops the list of the others.
- The console's search sends every option to the source scan, stays with the index or the scan it started on, and names
  a damaged index. Operators and field conditions (`review:`, `near:`, `AND`) are refused with a reason where only the
  scan is available. An index of an earlier version shows the request to rebuild it.
- Tables of a SQLite file whose name starts with `sqlite` but not `sqlite_` (`sqlitebackup`) are listed and searched.
- Security: an install now needs Starlette 1.11.2 or newer (1.7.0, the last one, on Python 3.10). With a version
  before 1.0.1 a crafted `Host` header skipped the token check (CVE-2026-48710). The check itself no longer depends
  on that header. The Windows bundle already had 1.11.2.
- Security: with per-user tokens, every file taken from the server is recorded in `evidence-downloads.jsonl` beside
  the run list (time, person, run, file, and which attachment of a mail). Wrong tokens are counted in the program log. A shared token shorter than
  24 characters gets a warning at start.
- Security: the run list, its logs and the workspace case database can be read by the server's account only (macOS,
  Linux). Files of an earlier version are narrowed when they are opened.
- The support bundle also removes secrets written with an encoded separator (`token%3D…`).
- Two extractions requested in the same moment shared one folder, and the record of the first was replaced.
  Each extraction has its own folder and record now.
- After a verdict key the cursor stays on the judged row. It moved to the next row, so `R` followed by `Shift+R` put the
  neighbouring item into the report. `판정 후 이동` in the key help still offers the next row; a stored choice is kept.
  Several selected rows stay selected for the next key too, until the cursor goes to another row.
- The run report lists carving with its status and count again, also when it was only partly done. A run made on Windows and
  opened on Linux or macOS shows Windows paths, and its on-demand image tree is found.
- A document marked in the 문서 list shows the file's own time and whether it was deleted in the report, not the time of our copy.
- Folders copied out of an image kept no time of their own, yet the user profile row showed the time of
  the copy as `profile_modified_at`, and web shell candidates showed access and change times of the copy.
  These fields are empty for image input now.

- Rapid starts from a folder with Korean characters in its path on Python 3.11.
- `rapidtriage verify` on a run folder no longer ends in 실패 because the analyst marked a row after the run. The case database,
  which takes every mark and note, is named as not checkable; a changed or missing result file still fails.
- One user folder that cannot be read no longer ends a collector: the next user is collected and
  the folder is reported.
- Mails appear in the timeline. Mail headers and bodies stored as Korean bytes without a charset
  label are readable, and named or inline parts without `Content-Disposition` count as attachments.
- **Results of earlier runs can differ from a new run on the same evidence.** Many values were checked
  against their format specifications and corrected; the entries below name them. What to do:
  - Process a case again, or use `--resume`, when it relies on file system times and paths, registry, SRUM,
    ShimCache, Amcache, Linux, macOS or mobile rows. `--resume` now builds the derived outputs of another
    program version again, so the first resume after an update takes longer. Rows it keeps are named in the
    report and in `disclosures.reused_from_other_builds`; run without `--resume` to collect them again.
  - Case databases imported earlier miss some search hits. The search says so; run
    `case-db --rebuild-search-indexes` (or resume the run). Verdicts and bookmarks stay on their rows.
    Do not import the run again for this.
  - Search indexes built earlier are shown as outdated and have to be rebuilt.
  - `case-restore` refuses a backup whose SHA-256 does not match its manifest, or that has none
    (exit code 2). It restored such a file before. `--force` restores it anyway.
  - The custody hashes of evidence rows and `markdown_sha256` in case reports differ from older exports.
  - Existing `carve` checkpoints keep their old results. Carve again to get the corrected ones.
  - Rule files with unknown keys are refused, and YARA rules the program cannot apply are named as skipped.
  - A flag names the version of its rule; corrected rules have a higher version than in older runs.
  - Native engines have to be rebuilt with the program. An older build is not used; Python does the work.
- Validation helpers no longer pass wrong results. **Checks that passed before can fail now.**
  - `trusted-diff`: two tools that agree on a result the manifest rules out (a recovered `must_not_recover`
    item, an `error` for `must_list_metadata`) fail. Sizes written as `100.0` are compared; they were read
    as missing. The same SHA-256 in upper case is no longer a mismatch.
  - `build-evidence-bundle`: later segments of a split image (`.E02`, `.Ex02`, `.002`) block like the first
    one; schema copies are typed `schema`.
  - `normalize-trusted-export`: a path that starts with a quote no longer swallows the rows behind it, a
    blank status is counted, and a file that is not UTF-8 is an error result, not a traceback.
  - `image-workflow-validate`: rows behind the 50,000 row cap were dropped without notice; such a comparison
    now has the status `incomplete-row-cap-reached`.
- SQLite search in the source viewer and `source-search` finds text in columns of any declared type
  (`LONGVARCHAR`, `VARCHAR(255)`, `INTEGER`, `BLOB`, ...) and in every column of a wide table. It missed them
  and reported a full scan. One text value that is not UTF-8 no longer ends the search.
  `source-search` reports `truncated` when its row limit left rows unread.
- A resumed SQLite search returns every hit once. With several tables cut at the row limit, or two hits in
  one row, hits were lost. **An older `sqlite_resume_token` is refused with 400; repeat the search.**
- Search offsets and snippets are right in text that contains `İ` (U+0130).
- The two SQLite WAL byte orders were swapped in `sqlite-wal-preview` and the source viewer.
- Case notes, bookmarks and carried review marks cite the row the grid shows when the records file holds a
  damaged line; they could cite and hash the row next to it.
- A sorted, filtered artifact page past the 2,000,000 row cap reports its total as unknown and `truncated`; it
  showed the partial count as exact. The console toolbar shows "n건 이상".
- The cross-device indicator comparison works when one run's indicators file is damaged, and
  `devices[].indicators_status` tells a missing or unreadable file from a run without indicators.
- Commands given a copied or moved run folder read and write that folder. They read the original run's files,
  and `search-index` and `run-attach-validation-diff` wrote into it. The search index of an imported copy is no
  longer built from the original's outputs.
- NTFS times and paths. Paths use the long name and are no longer taken from a folder whose entry was
  reused. File sizes, record numbers and attributes of `$MFT` and change journal rows are right, records
  behind damage are read, and a deleted entry is no longer reported because of an old copy of a live name.
  "Time stomping" is only claimed when the change journal shows that the times were set after the file was
  made. Before, nearly every installed Windows file was flagged. Without the journal the field is empty.
- NTFS alternate streams are listed for folders too, and a scan that ended early says so. The extracted copy
  of a file whose end was never written holds zeros there, as Windows reads it, so its hash can change.
- Imported MFTECmd files: deleted and existing files were the wrong way round. `$MFT`, `$J` and `$I30`
  exports are recognised by their columns and keep path, times and reasons.
- ShimCache: the caches of Windows XP to Server 2008 R2 are decoded, and a cache that stops at a damaged entry
  is marked. Amcache shows the file's own times and says when its SHA-1 covers only the start of a file.
- SRUM: application and user are resolved or marked as unresolved, times have a time zone, and every table gets
  a share of the row limit. Values of SRUM and Windows Search databases that could not be decompressed are
  marked instead of shown as text. Exports in other encodings are read.
- Text found by scanning a whole hive no longer borrows a user, time or hash from its neighbours.
- The user activity view separates opened folders and traces that a program existed from executions. A file's
  modified time is no longer shown as the time of an action, or as the last run of an installed program.
- Registry: deleted values no longer show data that belongs to a live value, and a hive with changes still in
  its log is marked. The USB dates "installed" and "first installed" were swapped. Daylight saving rules,
  recent-document order and `.reg` text are read correctly. Current hives come before those of `Windows.old`.
- System accounts from `.reg` exports: boot, shutdown and logon times are right; damaged values are named.
- Scheduled tasks show whether the task, not only its trigger, is enabled, with user, privilege level and
  repetition. Damaged task files are reported. Counts of Defender settings, firewall log lines, BITS links
  and web requests cover everything that was read, not only the listed samples. Thumbnail caches
  of Windows 10 and 11 that gave no rows are read, with up to 5,000 entries each instead of 200.
- Event logs: more records with damaged neighbours are read, record gaps are counted per computer, a second
  copy of a log is not counted twice, and message texts use the right values. Fields that were never set are
  left out instead of shown empty.
- Linux: line numbers, years of log lines, failed and refused logins, `sudo` details, audit command lines, SSH
  key fingerprints, and systemd units with their overrides are read correctly. Cut or damaged logs are reported.
- macOS: launch items show how they start and for whom. The unified log reads compressed records and shows level
  and library; at the row limit it says which period was read. Of the systemd journal and KnowledgeC the
  newest entries are read, not the oldest.
- Privacy permissions on macOS: "limited" and "unknown" are no longer shown as "not allowed".
- Browsers: history times of Internet Explorer have the right meaning, card rows stored by the Google account,
  Firefox cookie expiry and full download paths are shown, and a damaged database no longer hides the profile.
  A user name is no longer taken from the folder the evidence was copied to.
- Mail: Korean mail in extended encodings, unknown encodings, attachments without a name and items enclosed in
  Outlook mail are shown. A mail with an impossible date no longer hides its folder. Attachment numbers can
  shift. Text of a mailbox with more than 25 mails says how many were not read.
- Mobile and cloud exports: damaged files keep the rows before the break and are reported. Direction, duration
  and service stay empty when the source does not state them. Full Telegram exports, Android secondary users and
  text message databases in `adb` backups are read.
- Photos and videos: XMP and IPTC dates, heights below sea level and unset durations are right.
- Documents: more PDF, RTF, HWP/HWPX, Excel and PowerPoint files give their text, and the result says what is
  missing. Tracked-change authors, comments, embedded objects and earlier PDF versions are listed. A damaged
  part no longer hides the rest.
- Archives: RAR, 7z and ZIP files with hidden file names are recognised, damaged ISO images and archive images
  are marked as partial, and ZIP times are no longer shown as UTC because their zone is not recorded.
- E01 images: more than 99 segments, damaged parts and sectors the acquisition could not read are recognised
  and listed; they read as zeros without a word before. `e01-hash` keeps the container hashes when a segment
  is missing, and fails when a file changes while it is read.
- Disks: a damaged partition table is replaced by its backup copy. Logical partitions, 4,096-byte sectors and
  images of a single volume are read. VHD and VHDX disks that hold only changes name their parent.
- Extraction reports files that are shorter than listed and names that could not be recovered. No file is
  overwritten by another one of the same name.
- Carving: adjacent videos are separate files, RAR 4 archives are found, and the deletion state is only claimed
  where the source shows it.
- SQLite: deleted rows with long values, UTF-16 text and negative row numbers are recovered; WAL frames are
  checked, and a deleted-row comparison no longer matches different rows.
- Timeline: times without a zone are no longer treated as UTC in the time analysis. `timeline-export` states how
  many events matched and refuses a time bound it cannot read. Merged events count all their rows.
- Indicators no longer list values of the loaded rules or hashes of the program's own settings. Hashes with a
  label in mail and documents are found, links in `<…|…>` form are cut correctly, and a domain matches only itself
  and its subdomains. STIX and MISP type names are understood.
- Known-good lists: files that NSRL marks as malicious are no longer hidden.
- Flags: rules that could not judge anything are listed with the reason instead of looking like a clean result.
  No rule claims a missing file when the file list is incomplete.
- Case search and run search find words inside other words, more fields and Korean text in either Unicode form.
  They say why a result is incomplete, and count all rows of a hash.
- Reports, exports and histories say how many rows they leave out, and write "not recorded" instead of an
  assumed value. The Excel export marks cells it had to cut and outputs it could not read.
- Case data: decisions and bookmarks stay on their evidence row after a resume. Two programs no longer overwrite
  each other's case file (HTTP 409). A backup includes the latest changes. Importing a run with a damaged output
  keeps the rest and names what is missing. A bookmark address must be a valid JSON pointer.
- The audit trail records its state at every export and backup, and reports when an earlier entry was changed,
  added or removed afterwards.
- Input lists, evidence hashes and check times belong together, and folders that could not be read are counted.
- Comparisons with other tools: rows without a common field, equal names alone, or an empty reference no longer
  pass. Comparisons that were cut are a warning. **Results that passed before can fail now.**
- Readiness and validation outputs no longer say "validated" or "passed" where no check ran.
- Files whose names are not valid Unicode no longer stop a run. They are shown as `%udXXX`, and rows, exports and
  the console can open them.
- `cloud-collect` stops at a cut or unreadable page and reports it.
- Event logs no longer crash the program on Python 3.11.0–3.11.4. `mmap.find` in those releases
  reads one byte past the searched range (CPython gh-105235), which killed the process on an
  undamaged EVTX whose last 64 KiB chunk was preallocated and empty, on records whose declared
  size runs past the file, and on some `.evt`, PDF, JPEG and HEIC files.
- A result of the search index opens its source again: since the index was introduced, opening one
  answered "증거 루트 밖" for every kind of evidence. Existing indexes work without a rebuild. A path
  outside the evidence stays refused.
- Mails of a cloud export mailbox had their time only as header text, so they took part in no time
  order or time condition.
- A mailbox in a cloud export ZIP inside its extracted folder, and a Thunderbird folder named
  `x.mbox`, are read by one collector only; their messages were listed twice.
- One damaged NTFS record that asks for an absurdly large read no longer stops the extraction of a
  whole E01 image. The record is skipped, counted (`refused_reads`) and named in the run's warnings.
- EVTX records decoded without the Rust engine's object model no longer take a template from the
  previous chunk. Records of different chunks whose templates sit at the same offset showed the
  first chunk's channel and other template fields.
- The EVTX grammar profile names and counts `unsupported-template-token` and
  `definition-unsupported-token` warnings; such rows no longer claim known token coverage.
- Account fields decoded from a `.reg` export of the SAM hive read the V value at the right
  offsets. `profile_path` held the logon script, `logon_script` the home drive, `home_drive` the
  home directory and `workstations` the profile path. Native hives were not affected.
- A Wi-Fi profile whose `useOneX` is `false` or `0` is no longer flagged `wifi-enterprise-profile`.
- Browser rows count storage context profiles, extension manifests, cache signatures, SQLite
  schemas and session structures in functional profile 47; the counts were always 0.
- Console: "레코드 JSON 복사" works; it was always disabled. A report flag that was just switched off stays
  off when the verdict of the row is cleared.
- `dashcam-rename --roi` applies to one call only instead of adding the region to the vendor profile
  for later calls in the same process.

- An exported crash report no longer carries paths, names, e-mail addresses and tokens from the
  exception text. A CLI command no longer marks the active runs of a running server as
  interrupted. A damaged run list is kept aside instead of overwritten, and a run whose state
  cannot be saved no longer stays "running".
- Run search `re:` terms no longer match at the guard's internal slice boundaries
  (`rapidtriage/core/search_index/regex_guard.py`). Each 384-character window is now
  searched in place on the whole row (`pos`/`endpos`), so `^`, `\b` and lookbehinds see the
  real text before it (`^foo` and `\bfoo` used to match 256 characters into a long row), and
  a match whose `$`, `\Z`, `\b`, `\B` or lookahead may have read the window end is only
  accepted after the next window or a re-match with one more slice of text confirms it
  (`x$` used to match in the middle of a row). Snippet highlighting matches its window the
  same way. A row longer than the 64 KB regex cap without a match before the cap was
  silently a non-match; it is now counted as partly checked: `search/query` reports
  `truncated` with a warning and `search/count` sets `count_exact: false`.

- `case-backup` includes verdicts that were still in the WAL, and `case-restore` checks the content
  it restored. Case DBs open from folders with `#`, `%` or `?` in their name.
- PDF text of composite (Type0) fonts without a `/ToUnicode` CMap is recovered where a
  standard or the embedded font defines it (`rapidtriage/core/pdf_cid.py`), instead of
  being dropped: predefined CJK CMaps (`UniKS-UCS2-H` and the other `Uni*-UCS2/UTF16/UTF8/UTF32`,
  `KSC-EUC`, `KSCms-UHC`, `90ms-RKSJ`/RKSJ, `EUC`, `GB-EUC`, `GBK-EUC`, `GBK2K`, `B5pc`,
  `ETen-B5`, `HKscs-B5`) decode their codes with the stdlib codec; `Identity-H/V` fonts of an
  `Adobe-Korea1/KR/Japan1/GB1/CNS1` collection map CIDs through Adobe's
  `Adobe-<ordering>-UCS2` CMaps (PDF 32000-1 §9.10.2; bundled from
  adobe-type-tools/mapping-resources-pdf, BSD-3-Clause, `core/pdf_cid_maps/`); other
  `Identity-H/V` fonts read the embedded program — TrueType/OpenType Unicode `cmap`
  subtables through `/CIDToGIDMap`, `post` 2.0 glyph names, name-keyed CFF charset names
  (Adobe Glyph List forms only). Glyphs none of these maps stay out of the text and the
  document says so: `text_reason`/warning `glyph-only: … 글리프 N개 …` on `ok` and `no-text`
  rows. RapidTriage's own case report PDF (`UniKS-UCS2-H`) is now searchable in docs.

- `enterprise-policy` reported telemetry as disabled while local usage recording was on. It now
  reports the real state and that nothing is uploaded; the control `telemetry_disabled` is now
  `telemetry_uploads_disabled`.
- Rows read from SQLite cite the hash of the copy they were read from, and name the WAL when it was
  read too. A registry hive, cloud-sync database or iOS `Manifest.db` that cannot be read gives an
  error row instead of being dropped or listed as encrypted.
- Private SQLite copies stay off the evidence volume: with no other temporary folder they go to a
  folder inside the run output that is removed afterwards.
- The server's search index does not open documents outside the allowed roots and counts those it
  left out. Case DB import records encrypted and unsupported documents as not indexed.
- Private snapshot copies of evidence (large MBOX, Volatility, APK and archive inputs, synthetic
  media, MFT/USN exports) go outside the run's evidence root also when the run builds no
  collection index, which is the default. Before, only the file's own folder was avoided, so a
  live triage of `C:\Users` could write the copies to a TEMP folder inside the evidence tree.
  The run's scratch folder (next to its output) is a candidate as well; with no folder outside
  the evidence root a large input is refused with `no-scratch-space`, as in indexed runs.

- `GET /api/runs/{id}/validation-package/file` serves the package the last
  `GET …/validation-package` wrote and builds one only when none exists, like
  `reviewer-bundle/file`. The console's export click fresh-hashed the evidence source twice
  (a 2 GiB synthetic image: about 15 s per click before, about 7 s after).

- An incremental search-index refresh counts an analysis the way the full build and the stale
  check do. An analysis left `running` by a restarted server is served as failed with its
  flushed rows, so the refresh now indexes those rows and clears the "색인에 없는 분석 결과"
  warning. An analysis that another live server still runs, or whose `analysis.terminal.json`
  exists but cannot be read at that moment, keeps its earlier rows.

- Case DB review marks refuse a target row of another case and an unsupported target type,
  in single and batch marks and in tag batches. They refuse review and verification statuses
  outside the supported lists, keep a bare-string tag or keyword as one term, and read marks
  back with the same case-id normalization as writes. Undo restores the tags that the undone
  version changed. `case-review --status` help lists the accepted statuses.

- Collectors emit exactly one `collection-error` row (reason `unreadable` with errno,
  `changed during collection`, or `no-scratch-space`) for each file they cannot read and keep
  collecting the rest: one unreadable PST/EML/MBOX/RDP/APK/`.reg` no longer aborts a provider,
  and macOS LaunchAgent and Docker config files no longer become rows with empty hashes.
  Large MBOX and Volatility exports spill to a private temporary copy instead of being read
  whole into memory; the Windows hosts parse is capped at 4 MiB with the full file still
  hashed. Without a temporary folder outside the evidence root, snapshots stay in memory up
  to 64 MiB (larger APKs are hashed without parsing).

- Console HTML pages send a strict Content-Security-Policy (`default-src 'self'`, inline
  scripts allowed only by the sha256 read from the served `index.html`, `style-src 'self'`,
  `blob:` only for evidence images, media and the PDF frame, `object-src 'none'`,
  `frame-ancestors 'self'` so a `blob:` PDF frame that inherits the policy still renders;
  other responses deny framing). `/source-file` serves script-capable evidence (HTML,
  JavaScript, XML, CSS, unknown types) as `application/octet-stream`.

- Report `max_items` defaults to the 5,000 cap everywhere (API requests, `GET
  /submission-manifest`, the CLI and core functions), so callers that omit it are no longer
  refused past 500 items. Console and server time filters treat '현지(미확정)' wall clocks
  alike: never inside an absolute range, matched by clock and weekday filters on the written
  time; native filter scans no longer decide row times. Local-time display reads the browser
  zone once instead of building a formatter per cell.

- Security: `kakaotalk-sqlcipher-probe --export-opened-dir` no longer runs shell commands
  hidden in an evidence `.edb` file name. The database is copied to a fixed temporary name
  and opened by argument, sqlcipher runs with `-batch -bail`, and a malformed key or path
  is refused and recorded as `refused-unsafe-script-value`.

- Security: the SQLite viewer stops evidence queries after a 15-second budget, so an endless
  recursive VIEW no longer holds a request thread: preview and table pages return HTTP 422.
  A file search gives each table or view 5 seconds: one that returns no row in that time is
  skipped and listed (`sqlite_skipped_tables`) and the search continues with the next table;
  a table still returning rows stops the search with a resume token at its next row. In
  previews a row count that takes longer than 3 seconds is skipped and marked
  (`row_count_status`), and the totals report it (`preview_row_count` null,
  `uncounted_table_count`) instead of counting 0.

- Security: the artifact XLSX keeps evidence text such as `=HYPERLINK(…)` as literal cell
  text, including the title and header rows, and its cover sheet states how many cells had
  control characters such as NUL removed. The KakaoTalk CLI CSVs prefix formula-like cells
  with `'` as the console CSV export already does, with the same digit rule.

- Security: OCR decodes only JPEG/PNG/GIF/BMP/TIFF/WebP images whose header size is within
  the 64M-pixel limit and skips others with a recorded reason; OpenCV's own decode ceiling
  (`OPENCV_IO_MAX_IMAGE_PIXELS`) is set to the same limit when `rapidtriage` is imported.
  Legacy `search_mode=regex` applies the search page's regex guard, so `(a+)+$` gets HTTP
  400 instead of hanging the scan.

- Security: `cloud-collect` sends only standard content headers (Accept, Content-Type,
  User-Agent, …) after a redirect or next-page link changes origin, masks every other
  header in `rapidtriage-cloud-collect.json`, and refuses an HTTPS-to-HTTP loopback hop
  unless `--allow-insecure-http` is set. URL redaction across collectors is one routine that
  masks user:password (up to the last `@`) and compound credential parameter names
  (`x-api-key`, `private_token`, `accessToken`, `authkey`, `PHPSESSID`, …) while keeping
  evidence keys such as `keyword`.

- Security: XML parsing rejects any DOCTYPE inside the parser, so a UTF-16 document can no
  longer expand internal entities. Crash reports are owner-only (folder `0700`, files `0600`
  on macOS/Linux, older reports tightened without following symlinks) and only the newest
  200 are kept; a failed prune never blocks writing the report. Every console response
  carries `nosniff`, `no-referrer`, `X-Frame-Options: DENY` and `frame-ancestors 'none'`.
  With server roots configured, source-file and preview refusals no longer reveal whether a
  file outside the roots exists or where its path resolves.

- Security: an imported run's outputs, extracts, search index and validation package live in
  the folder its summary was imported from; the summary's `output_dir` can no longer make the
  console read or write run outputs elsewhere (also through symlinked outputs or `extract`),
  and a run imported before the summary location was recorded is refused (403, re-import
  message) by every per-run route until it is re-imported. Evidence
  source roots of an imported run are still taken from its summary in local mode and limited
  to the configured roots in remote mode. macOS KakaoTalk detection runs `sqlcipher` on a
  private copy, so a WAL-mode store no longer gets a `-shm` file next to the evidence.

- Security: deleting or emptying `RAPIDTRIAGE_TOKENS_FILE` refuses every per-user token. A
  non-ASCII per-user token matches the bytes a client sends for it (as the single token
  already did; a warning says browsers cannot send it), and a token with surrounding spaces
  or control characters is refused at load or startup. xsqlite export file names are path-safe from
  evidence table names, the Windows ADS scan passes its root to PowerShell through an
  environment variable, FastAPI's own OpenTelemetry is off, the API no longer accepts the
  `testserver` Host, and CI runs with `contents: read` with pip-audit failing the build.

- Artifact collectors hash exactly the bytes they parse, so a file replaced during collection
  can no longer produce rows paired with another version's hash; indexed runs record a
  "changed during collection" row. Thumbnails, viewer hashes, hex-range citations and
  validation-package hashes follow a file rewritten in place with its timestamp restored.

- Timeline: an offset-free time whose source cannot state its zone (WER text, candidate SQLite
  and notification times, undeclared row times) is no longer shown as UTC; it keeps its original
  text, is marked "시간대 미확정", sorts after UTC events and is left out of the earliest/latest
  range. Formats that are UTC by definition (registry, NTFS/USN, SRUM, BAM, EVTX) stay UTC.
  Run search through the case DB index finds keywords
  inside a word (`송금` in `홍길동이송금했다`), and fuzzy and regex modes match the scan.

- Case notes, processing snapshots and audit receipts are written atomically; concurrent
  saves no longer fail with 500 and a damaged notes file is an error, not "no notes". Run list
  APIs return a 250-row page without `limit` and accept 1–1000 (`limit=0` gets 422). Report
  exports carry up to 5,000 items instead of skipping above 500, a citation without a hash
  says so, and the Report page keeps a hash-mismatch warning visible while the review list
  fails (from the 새싹 rapid-9b lane). The case report labels a copy's modified time as the
  copy's. Console grids reuse one timestamp formatter per zone.

- The report grid opens the draft preview for a single selected row and shows the row that
  the CSV will contain, even when the grid cursor remains on a different row.

- The Report page distinguishes a failed review-list request from an empty one,
  and retries the checklist and preview without navigating away.

- Case-report downloads verify the served bytes against the stored export hash manifest.
  A missing variant is restored only if its hash matches the recorded generation; an
  older report without a usable manifest or an exact match needs explicit regeneration.
  Restoring a variant does not rewrite the existing manifest or audit record.
  Downloads use private server temporary storage, so an existing report stays
  downloadable from a read-only run volume.
  macOS downloads also check the temporary directory's ACL before writing a
  private copy; a directory with an extended ACL is rejected despite mode
  `0700`. Run-owned report restoration is unchanged.

- Artifact time sorting, report rows, and EVTX timeline citations no longer treat
  offset-free supplemental 100 ns text as a confirmed replacement for a recorded
  UTC instant. The EVTX timeline also ignores precision text for a different
  instant and cites the field it actually used. If exact text matches recorded
  native FILETIME ticks, it still takes precedence over a legacy partial EVTX
  row's unverified display time.

- An analysis whose result file cannot be written or closed ends as failed,
  exposes only the previously flushed rows, and releases its worker slot so
  the same analysis can be run again without restarting the server.
  If the terminal state cannot be saved, the job is not reported as complete
  and the last readable checkpoint is kept.
  If file sharing blocks replacement, a separate atomic checkpoint records
  the terminal state and its published rows for the workbench, review marks,
  and search indexing.
  Image previews and OCR retries can still use OCR rows published before a
  batch failed; an unreadable batch does not hide older readable results.
  Artifact export writes the generation audit with the workbook and manifest,
  independently of saving the job's terminal status.
  Bulk review reuses one checkpoint per analysis, and an incremental search
  refresh keeps previously indexed rows if the analysis state is unavailable.
  A targeted refresh of a usable existing index reads only the requested
  checkpoints; an unrelated damaged checkpoint no longer blocks that update.
  With automatic indexing enabled and no search build in progress, a failed
  or cancelled analysis adds any confirmed rows to the run's existing index.
  The originating app must opt in; shutdown and failed terminal saves do not
  schedule automatic indexing.

- The Rust E01 extraction no longer hands the whole image back to the Python engine when one
  output path is too long on Windows without the long-path opt-in: a directory from 248
  characters or a file from 260 counts as a per-file error, exactly as the Python engine does,
  and the walk goes on.
- The Rust E01 extraction copies on one thread when the first segment sits on a drive Windows
  reports as incurring a seek penalty (a hard disk); `RAPIDTRIAGE_E01_EXTRACT_THREADS` still
  wins. On a split image on an HDD, parallel copies read about 2.6 MB/s while one thread
  finished the extraction in 39 minutes.

- A run search (`GET /api/runs/{id}/search`, scan and case-DB FTS backends) gave a
  document hit `pointer: ""` when the run's own keywords had not matched that
  document (listed in `rapidtriage-docs.json` `candidates` but not `results`). The
  console refused to mark it ("출처 위치를 알 수 없는 행은 표시할 수 없습니다") and the hit
  carried the `source-pointer-required` blocker, though the case DB can locate it.
  Such a hit now points at its docs candidate (`/candidates/<n>`); hits the run's
  keywords matched keep `/results/<n>`. The console sends a document hit's
  `/candidates/<n>` as a docs locator, never as the files row with the same
  ordinal. In the sample case the fourth "powershell" hit is one of these documents
  only where the file system lists `incident-notes.log` last (APFS), so the
  keyboard-loop E2E (Q-A1) failed on macOS but not on Linux CI; it now also waits
  for the search rows before pressing J, so J x3 always reaches the fourth hit.
- Replay carries a whole-row bookmark across reordered source rows when the saved digest identifies one row. A nested bookmark follows only while its saved pointer still holds the digest, because the digest covers the sub-object and not its event. Ambiguous matches and unreadable outputs stay in the carryover report. Each output is indexed once per collection, so checking that exactly one replay row matches costs one pass over the rows rather than one pass per bookmark.
- Rendered EVTX messages preserve literal pipes and leading field names in grid previews.
- EVTX categories, summaries, message templates, catalog messages, identity fields and built-in detections match exact provider names (case-insensitive; an export's `-` placeholder counts as no provider). Known manifest GUIDs identify nameless records, and the channel stands in only when neither is recorded, so similarly named providers keep their own descriptions. Message catalog files must key each provider by its exact name: compact spellings and keys without letters or digits (such as `*`) no longer match.
- Replay keeps review decisions on older JSON/CSV/XML export rows after the provider GUID is recorded, only when the retained source column (or, for full-detail XML rows, the serialized System/Provider element) holds the same GUID. Triage-mode XML rows cannot prove it and are reported as changed.
- Case memory follow-ups (#211 review). `memory/brief?since=` answers 422 instead of 500 to an
  id whose numbers are not ASCII digits or exceed 18 digits. Note text, reasons and
  `session_ref` keep CRLF as LF instead of refusing it, refuse bidirectional override and
  isolate characters, and count text of only zero-width characters as empty; `valid_from` after
  `valid_to` and a control character in the search `q` are 422. `write_entries` validates its
  drafts itself and audits the text it stores, so a replay no longer carries an older note that
  breaks these rules (it is reported `replay-memory-failed` with the reason). `audit_event`
  refuses a replacing insert. The case report and `memory/{id}?verify=true` warn when a note no
  longer matches its `memory.created` audit row (`audit-mismatch`: text, author, creation time,
  claimed range, superseded note or cited rows), its state has no event (`state-unrecorded`) or
  an audited note is gone (`entry-missing`): an edit of the case DB file that leaves the audit row
  alone shows; one that rewrites both does not. `/api/cases/{id}/memory` reports a run whose case
  DB cannot be read on that run and still lists the other runs' notes. Replay reads review marks
  from a read-only original folder (they were silently skipped) and reports
  `case-db-marks-unreadable` when the database cannot be read.
- The inventory list has one name, 후보 외 파일(인벤토리), in the tree, the folder explorer's
  scope select and empty-list note, the `fs-tree` scope error and the 통합 보기 table (it was also
  기타 파일(인벤토리), 기타 파일 and 파일(인벤토리)). A run
  without files whose output recorded an empty inventory says "이 런에 기록된 후보 외 파일이
  없습니다" instead of "no inventory in this output": `/tree` keeps the `files` node whenever
  `inventory_count` is recorded (#224 review).

- The console status bar drew "기록 이름 …" (the server's recording name) and
  the status hint's divider over the run facts "완료 · 오류 n": at 390 px once
  the verdict-key status hint and zone menu sat in the same bar, and from 721
  to about 840 px whenever the server names someone (a token owner or
  `RAPIDTRIAGE_REVIEWER`). The run facts never shrink below their status,
  "오류 n" and action, so nothing draws over them (F22); the recording name
  yields instead and ends in "…", its
  tooltip naming it in full. On phones (≤ 720 px) it folds into a person
  button named "기록 이름 …" whose popover shows the name and what it means;
  below 480 px "연결됨" keeps only its dot on screen to make room (screen
  readers still read it). The zone menu and that popover now open above the
  bar instead of being cut off by it
  (`frontend/e2e/workbench.spec.ts`, status bar at 390, 721, 768 and 1280
  with and without a recording name, all six colour modes).
- While a run was running, stopped (중단됨/취소됨), failed or the server was
  unreachable, the console status bar's wider run facts pushed the zone,
  "기록 이름", the connection state — and at 360–430 px even 취소 / 이어서
  실행 — off the bar's right edge, where it cut them away; at 390 px "연결
  끊김" read as "연결". The bar now folds lower-priority facts first as it
  narrows: the plan line ("그룹 · 태스크 · 실행 중: …") yields with "…" at any
  width; below 1280 px the zone select becomes the zone menu and a stalled
  run's heartbeat age moves into the "응답 없음" tooltip; below 1024 px the
  run id, elapsed time and 진행 상세… step aside; on phones "서버 재시작" steps
  aside and 취소 / 이어서 실행 / 재시도 show as icon buttons with their names.
  A stalled run shows "응답 없음" instead of a progress bar that no longer
  moves. A running analysis's chip ("분석: 카빙 · 40% · …") yields the same
  way: only its text ends in "…" (its 분석 보기 / 분석 취소 buttons never
  shrink, so they no longer draw under 기록 이름 or the zone), its progress
  bar, the run's progress bar and the key hint step aside, and the bar folds
  one step earlier beside it: below 1440 px the zone select becomes the zone
  menu; below 1280 px the chip shows 분석 보기 as its spinner and 분석 취소 as
  a stop icon, and the zone and "연결됨" keep their clock and dot; on phones
  only 분석 보기's spinner stays (분석 취소 is in the command palette and the
  job's 처리 card). The run's status, "오류 n", its action, "기록 이름" (at
  least "기록 이름 k…"), the zone and a written "연결 끊김" stay on the bar at
  every width, no two of its buttons or icons overlap, and the zone menu and
  the 기록 이름 popover open above an open tree or viewer drawer
  (`frontend/e2e/workbench.spec.ts`, running, stalled, interrupted,
  cancelled, failed, completed, offline, and with a running analysis beside
  a completed, running, stalled or offline run at 360–1440 px; menus over an
  open viewer drawer at 390 and 768).
- Console status badges (정상·경고·오류·정보) on a hovered table row or a
  selected row fell under the mode's text minimum: their 12 % tint was
  transparent, so a hovered row (surface-2) darkened or lightened it — light
  정보 4.03:1, 저조도 정보 4.30:1, 고대비 다크 6.15–6.83:1, 고대비 라이트
  5.98–6.69:1. The tint is now mixed over the panel surface, so a badge reads
  the same on every background, and `npm run check:contrast` checks badges on
  all four surfaces and selected rows. Printing in 저조도 no longer carries its
  lighter 20 % search-hit and selection tints onto paper: the print block sets
  every token a mode block sets (`frontend/src/tokens/tokens.test.ts`).
- The filesystem tree's `후보 외 파일(인벤토리)` badge now matches its list of
  scanned non-candidates. An empty inventory is shown with a reason when empty
  nodes are revealed. The default `전체 파일` candidate list and scan totals are unchanged.
- Unified Search marks old Office text indexes stale and rebuilds affected DOCX
  and spreadsheet body text from available evidence without rewriting the case DB.
- The default media profile uses native WebP dimensions to enforce pixel limits
  and permits OpenCV decoding of in-limit WebP files even without Pillow.
- Binary property-list previews show each path to a shared container while
  keeping cycle, redaction and traversal limits in effect.

- Integration of #122, #123, #125, #131, #150 and #154: `--replay-audit` restores
  the media hash profile a run records (old audits replay the full profile;
  other collector options are still refused); evidence rows carry one
  `hash_compared_algorithm` (null without a comparison); the image header and
  pixel guard applies in both media hash profiles; media checkpoints written
  before the derived-media changes are recollected on resume; the native
  Windows fingerprint listing keeps the same in-root file aliases as the walk;
  the viewer's verdict history reloads when a hidden (assignment-only) mark
  changes; the histogram's `instants=1` and `group=kind` combine.

- Independent integration review follow-ups: indexed media digests read through the
  collection's checked descriptor; replay preserves decisions on unchanged media when
  only a legacy poster diagnostic was absent. Byte-capped media keeps header dimensions
  without opening the pixel decoder. An explicit pre-run memory opt-out no longer prevents
  resume reuse of completed file stages; coverage warnings still name the omission.
  Intake pivots include fractions of the final second, full-detail EVTX rows verify
  System time against the stored field, and XLSX phonetic annotations remain searchable
  without being presented as cell values.

- Second integration review (rvf-215) follow-ups: a same-process resume rehashes media,
  posters and subtitles whose content fingerprint changed even when size and mtime were
  kept (also across consecutive resumes and for names containing a backslash), and the
  hash-cache manifest no longer fails while another job hashes. Default-mode and detection
  EVTX rows keep `record_header_filetime`, so header-time provenance shows in the viewer.
  An NTFS name with an unpaired UTF-16 surrogate is listed as `~ntfs~utf16le-<hex>` and
  stays readable instead of failing the whole image; the live fingerprint listing keeps
  its truncation marker when an alias vanishes, with a bounded buffer and a disclosed
  reason on a later enumeration error. A DOCX, XLSX or PPTX whose text holds a secret in
  any reading order is shown as main's redacted flat text with the notice "비밀값이 있어
  추적 삭제·셀 위치를 구분해 표시하지 않습니다(삭제된 텍스트 포함)"; documents without a secret
  keep tracked-deletion labels and cell addresses. A search rebuild that cannot re-extract
  an older Office body indexes the case-DB body and says why. Plist previews stopped by a
  size or cycle guard say so, still withhold a secret, and parse errors no longer quote
  decoded values. Cursor ± ranges include the whole final millisecond again, quick-range
  bounds stay inside the histogram's 1980–2100 window, and the media-image artifact JSON
  records the default hash profile.

- 파일 후보로 뽑히지 않은 삭제 파일도 관련 있음, 제외, 재검토로 표시할 수 있습니다. 검토 보드와 보고 화면은 메일과 흔적을 저장 파일
  이름 대신 제목으로, 시각과 함께 적습니다.
- Third integration review (rvf-215b) follow-ups: an XLSX whose workbook index
  (`xl/workbook.xml` or `xl/_rels/workbook.xml.rels`) is malformed, declares a DTD, uses
  an unknown encoding, fails its CRC, has a damaged LZMA stream, or carries an unsupported
  compression method or encryption flag keeps its worksheet text, labelled by part name,
  instead of failing the whole document; when another part only the labelled layout
  reads is unreadable the same way, the document keeps main's flat text. When a secret
  is found only in another reading order and the flat redaction masks nothing, the notice says
  "비밀값으로 보이는 값이 있어 … 그 값이 가려지지 않았을 수 있습니다" instead of claiming a
  secret was handled.

- Fourth integration review (rvf-215c) follow-up: an XLSX part only the labelled layout
  reads (the workbook index, a worksheet part without the `sheet` prefix) that a damaged
  central directory declares past the member size limit, or that pushes the parts past
  the total size, the member count or the preview's expansion guard, no longer fails the
  document as "too-large": a workbook index is dropped and worksheets follow by part name;
  otherwise the document keeps main's flat text. The workbook index is no longer counted
  with the text parts, so a workbook whose sheets fill the member count main allows keeps
  its labelled layout. Limits tripped by the parts main reads still fail the document, and
  the search text's size guard no longer charges sheet headings it does not contain, so
  it does not depend on the order the worksheets are read in.

- Integration review compatibility: preserve all three digests for in-root audio
  aliases, carry review decisions on the same partial EVTX record after the display
  time correction (including full-detail citation and analyst pivot fields), and
  retain cached XLSX formulas in search. Quick ranges
  now disclose case-wide counts without clearing the selected timeline family.
  Full-profile AV collection retains the serial source and sidecar hash-cache
  audit while resolving audio digests using the listed alias.

- For historical partial EVTX rows, the viewer labels and pivots on the header
  instant only when the stored timestamp ticks corroborate that source.
  Replaying identical decoded records also retains review decisions when
  a legacy source label called the header fallback a System time.

- NTFS image inspection caps reads at the declared data area, even in a padded
  capture. Viewer row controls only navigate the active run's grid. DOCX search
  indexes current text, tracked deletions, and active or deleted field instructions separately.
  Previews label deletions but omit instructions; resume refreshes older indexes.
  Timeline zooms include the final minute or second covered by a coarse grid bound.

- XLSX search indexes each referenced shared string once so repeated cells
  cannot hide later values behind the search text cap. Preview still shows each cell.

- ESE (`ese_native.py`): a column with a catalog DefaultValue that a record
  did not store raised `TypeError` (the parsed default was parsed again), so
  one such record ended the whole `windows-execution` kind (`failed-isolated`,
  0 rows, amcache/BAM rows included). The catalog keeps the raw default bytes
  and the record decode parses them once, as stored data. A Bit or UnsignedByte
  default of `0x00` now gives `False`/`0`; it used to come out as `None` (the
  value was dropped).
  One structurally corrupt record (odd first multi-value offset →
  `struct.error`; tagged region before the record start → `IndexError`, also
  for small-page tags without an extended flag byte, which used to read the
  record's leading bytes as a tagged value) no longer ends the table walk: it
  is yielded at its page/tag/offset with no values and the marker
  `record-structure-invalid:<error>`, and counted in
  `EseDatabase.record_failures`. SRUDB `native_ese_catalog` reports
  `undecodable_record_count`/`undecodable_records` (also per table, walk
  `partial`), `decode_status: partial` and validation/coverage
  `ese-partial-decode-records-undecodable`; the record's `srum-schema-row` has
  `row_level_decoding_available: false`, `supported: false`, `coverage_status:
  native-ese-record-undecodable`. WebCache counts the record in the
  container's `row_count`/`error_count`/`undecodable_record_count` and keeps
  the other rows; Windows Mail `ese_tables[].records_undecodable`.
  A corrupt catalog record no longer fails the database and never shifts
  columns. Columns and long-value trees attach to their table by ObjidTable
  (not catalog order). A catalog record is not applied when it cannot be
  decoded (`catalog-record-undecodable:`), has a type outside 1..7
  (`catalog-record-unknown-type:`), is off the MSysObjects primary-key order
  `+ObjidTable +Type +Id` — not on every longest increasing run of keys, so
  one flipped ObjidTable/Type/Id byte, and both records where two could be the
  wrong one (`catalog-record-out-of-key-order:`) — or names no table
  (`catalog-columns-without-table:`); the tables around it and the table it
  names become `catalog_incomplete`, as does a table with a duplicate column
  id. Fixed columns are read at the
  catalog `RecordOffset` ESE stores for each of them (a deleted fixed column
  may be gone from the catalog, so summing the remaining sizes was wrong
  there). Stored offsets are checked: fixed identifier 1 sits at 4 and each
  next identifier right after the previous column, so only an identifier gap
  may leave a hole; from the first break of that chain to the end of its run
  of consecutive identifiers (`fixed-record-offset-mismatch:<id>`) and for
  both columns of an overlap (`fixed-record-offset-overlap:<id>:<id>`) values
  are withheld, and a column reaching past a record's fixed data gets no value
  and `<column>:fixed-value-beyond-fixed-data`. Without stored offsets the
  summed offset is used only while fixed identifiers run 1..n, and a gap
  (`fixed-column-identifier-gap:<n>`) withholds every fixed column after it.
  Rows of a `catalog_incomplete` table carry
  `table-catalog-incomplete`; withheld values are marked
  `<column>:fixed-offset-untrusted` (`unreadable_values` status
  `catalog-incomplete-fixed-offset-untrusted`) instead of reading a
  neighbour's bytes. SRUM: `catalog_anomaly_count`/`catalog_anomalies`,
  `decode_status: partial`, table `walk_status: catalog-incomplete`,
  validation/coverage `ese-partial-decode-catalog-incomplete`, rows
  `row_level_decoding_available: false`, `coverage_status:
  native-ese-row-decode-catalog-incomplete`. Windows.edb catalog probe:
  `catalog_status: incomplete`, `catalog_decoded: false`,
  `catalog_record_failure_count`, `catalog_anomaly_count`,
  `catalog_incomplete_tables`, per-table `catalog_incomplete`
  (`tests/test_ese_default_and_record_containment.py`).
- A rule file or known-good feed approved for a run was re-opened by path
  when the run used it, so the file read could differ from the one approved
  (D30 #16). Run requests now carry the approved identity (device, inode,
  size, mtime, type) of the evidence root, each image segment, the rule file
  and each feed; the rule file and feeds are read through descriptors pinned
  without following links and checked against it, retries capture the
  identities again (a folder only has to stay the same folder), and evidence
  images are read in place with every segment (`.EAA`… after `.E99`) checked
  before and after the image tools run — no copy of the image is made
  (`tests/test_d30_approved_files.py`, `tests/test_approved_image_input.py`).
- Deleted files of an NTFS image are listed as deleted, with their original path, their own times
  and whether other files use their clusters now, in the file list, viewer, timeline and reports;
  they were rows of unknown state before. A recovered copy with reused or never-written content
  says so. Extraction writes `_system/deleted_files.jsonl`, from the MFT or, after Sleuth Kit,
  from `fls`; where Sleuth Kit had mixed an existing and a deleted file of one path, both are now
  read again and kept apart. Raw images read with Sleuth Kit get the same recovery pass as E01.
- A run folder that was moved or renamed opens the files extracted into it at the new place:
  viewer, export, evidence bundle, OCR, analyses and search. When the folder cannot be tied to
  the run its summary describes, the files are refused with a Korean message. An image read on
  demand that is no longer at its recorded path is named in the message.
- A known-good feed given as a folder left an empty receipt (`sha256: ''`,
  no archived copy) although its members classified files (D30 #17). Each
  feed-named member is now read once, hashed while copied to
  `rapidtriage-known-good-feeds/<sha256>`, and classification parses that
  archived copy; stage reuse binds to the member names and digests. Before
  the receipt is written the originals are checked by identity only: a
  replaced or touched member fails the run after the receipt is written
  (`Known-good feed changed during the run` note), a `.DS_Store` or other
  non-feed file does not, links that are not feeds are skipped and listed in
  `known_good_feed_skipped_links`, and a CLI feed below a linked folder runs
  (a feed that is itself a link is refused with the real path to give).
  Trade-offs in `docs/rapidtriage-known-limitations.md` (Evidence Handling):
  an in-place feed edit that keeps size and mtime is not re-detected (results
  rest on the hashed archive copy), and images are bound by identity, not
  content. `test_changed_member_during_run_is_recorded_as_failure` became
  `test_replaced_member_during_run_is_recorded_as_failure` on purpose: the
  same-size, mtime-restored edit it used is that undetected case, and the run
  now keeps its receipt when it fails (`tests/test_d30_folder_feeds.py`).
- A run's integrity seal checks the evidence it processed. An unresolved citation
  or forced link to another path shows an unverified reason and lists the registered
  evidence's own check separately. A digest match identifies the algorithm used
  (`hash_compared_algorithm`), with other digests labelled as computed. Review undo
  accepts only the exact fields preceding the undone version and returns 422 before
  writing a mismatch. Hidden, cleared and assignment-only marks retain their versions,
  allowing undo after a clear and 409 responses to stale changes. Renaming an applied
  tag records the editor in each affected mark's history and refreshes the console's
  versions (#126).
- Every run import records the actor, summary SHA-256 and byte count. Re-importing
  changed bytes preserves the original owner, times and transitions, adds a
  `job-reimported` event and archives the previous summary in
  `runs-import-revisions.jsonl`. The revision ID links the archive to its event.
  Identical bytes create no revision. The first re-import of a legacy entry without
  a digest records a null `prior_summary_sha256`. Both the import endpoint and
  `load_run_summary` require a regular summary file of at most 64 MiB. The endpoint
  rejects directories and links outside the output roots or into evidence with 422.
  The default case catalog has the same evidence-root checks as a named catalog
  (403), including a startup check in remote mode (#127).
- Artifact IDs record the `content-sha256-v3` scheme. IDs whose v2 material included
  native decoder keys change. `scripts/artifact-id-rekey.py` reports the old, new and
  stored IDs without modifying rows. Run audits distinguish the selected engine from
  the one that executed E01 extraction, include the fallback reason, and leave
  execution null where engine attribution is per row. Replay checks the executed
  engine, using `active` for older audits. Native receipts identify the loaded module
  build. Replay verifies and restores the event-message catalog and records what a
  bounded folder fingerprint actually compared (#128, #146).
- Windows group membership and service-account links require matching account
  identity, including machine or domain scope. Registry exports and mounted offline
  hives retain a single account identity, profile paths stay out of the SID inventory,
  and the current control set resolves duplicate service definitions. A source that
  shrinks during a memory-residue read now records a partial read in the row and run
  audit in both engines (#146).
- Pillow 13 or newer is included in the web, full and test extras. Web startup and
  smoke scripts on macOS and Linux select Python 3.11+ and reject an older venv.
  `rapidtriage doctor` checks `web:thumbnails`. When a decoder is missing, the
  collector reports unavailable pixel inspection and the UI explains the missing
  thumbnail. Structural truncation can still produce an unreadable-image finding.
  Newly installed Pillow is detected on the next image. Collection and thumbnails
  enforce a 64-megapixel ceiling or Pillow's lower limit. Oversized images retain
  header dimensions and `decoder-pixel-limit` metadata without canvas or EXIF
  decoding. The WebP guard reads RIFF dimensions for VP8, VP8L and VP8X before
  Pillow opens the file. JPEG, PNG, GIF, BMP, TIFF and WebP are the permitted
  thumbnail formats. A decode or decompression-bomb failure stays local to the image.
  Both Pillow paths scale 16-bit grayscale before color signatures and average
  hashes are calculated (#116, #128).
- A mail in an Outlook mailbox, a file in an archive and a `Zone.Identifier` stream can be put in a report. They
  are cited by the file that holds them, with its hash; before, one such row stopped the whole report. It also
  works after the run folder was moved.

- 누락 위험 점검 no longer reports missing execution records for a folder that only has `system` inside a file or
  folder name.

- Indexed search in a case with multiple acquisitions binds each run to its
  `run.imported` event, evidence source and output files. When an older import
  cannot establish that link, search scans the run's own outputs. The console
  keeps search drafts per case, submits the displayed terms, includes web records
  in browser questions, and applies both sets of extension filters. Quoted phrases
  and commas in regular expressions survive the field, draft, grid and viewer.
  The API request sends the chosen edit distance only in fuzzy mode (#142, #162, #163).
- Record previews open on the selected record, including an individual message in a
  mailbox. A whole-mailbox row still opens all messages. Source details use the
  current run and preserve the explanation for a missing path. Automatic hashing
  waits for the correct file preview and mode. Event templates use the provider,
  including for event 1102, and rendered messages preserve their own key=value text
  (#162).
- An unknown artifact kind returns 422. A live run accepts available and planned
  kinds and defers rejection until the plan is known (#141). Queued and running runs
  retain their status and output-folder reservation. The console disables removal
  with a reason and the API returns 409. Finished runs can still be removed (#162,
  #163).
- Fresh and resumed retries can read a stored feed or rule from any still-approved
  output folder in the retry chain. Both original and resolved folder spellings are
  checked against current output roots. Alternate spellings of the same approved
  folder are stored in the root's spelling after component checks. Out-of-root
  links, distinct look-alike directories and folders outside current roots are
  rejected (#163).
- A run publishes the first completed file list and its stat metadata together.
  Competing walkers reuse that snapshot. In-root file aliases to regular files
  outside run output are inventoried under their alias names. Adding, removing
  or retargeting one changes the resume fingerprint. Directory, dangling and
  out-of-root links remain excluded (#130, #163).
- Parser errors beyond the first 200 examples retain counts by reason in
  `truncated_row_error_reasons`. Older outputs retain their previous count semantics.
  Missing browser databases, access failures and sharing violations carry their own
  reason codes. An `OSError` type without a reason code no longer implies corrupt
  data. SQLite contention is `busy`, a broken pipe is `io`, and malformed
  compressed data is `corrupt`. Native system error codes take precedence over a
  mapped errno when both are present (#163).
- Verdict and numbered-tag shortcuts use the visible rows selected at keypress,
  including when tag lookup completes later. A fully hidden selection produces no
  write. Similar-image searches can use a row ID for a long path, compare SHA-256
  against the chosen reference, and show the server's reason for a conflict. Stored
  OCR prefers the exact path, reports its own source and leaves ambiguous aliases
  unresolved. Stem-only sidecars apply to a unique image, including in the OCR queue.
  Non-image siblings no longer mask a sidecar. Directory lookups avoid repeated scans
  where timestamp precision supports reuse (#146, #165).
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
- Native E01 extraction (`python-native-ewf`, both the Python and the Rust
  engine) wrote every recovered file without its NTFS times, so each copy
  carried the extraction time. Parsers that read a copy's file time
  (`source_file_mtime`, event log file `modified_at`, profile and search index
  times, and the hashes and ids derived from them) reported extraction time as
  evidence time, and two runs of one image gave different rows. Each recovered
  file, deleted-sweep file and the `MFT.bin` dump now gets its record's
  `$STANDARD_INFORMATION` last access / modification time (else the first
  `$FILE_NAME` pair); a record with no time from 1970 on keeps the extraction
  time and is counted in `time_restore_skips`, with a warning
  (`tests/test_e01_native_times.py`, mtimes in
  `tests/test_e01_extract_rust_parity.py`; extension ABI 6).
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
- Mail viewer and attachment citation: an attachment of an EML, MSG or MBOX message longer than the 5 MiB parse limit
  (or past the 25 MiB MBOX read limit) no longer gets the size and SHA-256 of the cut part. The citation package
  (`source-email-attachment`) reads the message whole, as the download does, so its size, hashes, citation and proof
  manifest describe the whole attachment; a rebuilt MSG item takes the size and SHA-256 stored for the attachment.
  When neither is possible it gives no size or hash and marks the attachment `hash_basis: truncated-preview`,
  `truncated: true`. The viewer's attachment row is marked the same way.
- Media preview and cue citations (`source-media-cue`) hash the media file and its transcript sidecar from a fresh read,
  as hex citations do; the metadata-keyed hash cache gave the old hash for a same-size rewrite whose mtime was restored.
- Timeline of an image run (E01, raw, virtual disk, ISO/DMG/WIM, mounted image): the plausibility upper bound is the
  run start, not the newest extracted file's modified time. A file copied onto the volume keeps its old modified time,
  so its `$SI`/`$FN` created and changed times and USN records of the copy day were excluded as
  `after-acquisition-plus-1d`. Folder and live inputs keep the `acquisition` bound.
- VHD/VHDX/VMDK runs report files their extraction left out (no space, file limit): the image-extract task and the plan
  are `partial`, the source record has `extraction_left_out` and `extraction_reading_notes`, and the audit reads the
  raw extraction's manifest. The requested partition (`e01_partition_start_sector`) and the extraction progress now
  reach the raw extraction of a virtual disk; the partition was chosen automatically.
- macOS memory cap: the check reads the process's current resident size (`task_info`), not `ru_maxrss`, the
  process-lifetime peak; one heavy run in the web server made every later run fail the cap at `prepare`. When the
  current size cannot be read, the check counts 0 and does not stop the run.
- API carve: a signature kind no longer checked in a source after 2,000 structural rejections is listed in
  `rejection_capped_kinds` (kind -> number of sources), and `search_coverage` is `partial`.
- Console carve card and pane: a signature carve that hit the candidate cap, searched files only in part, could not
  read files, or stopped checking a kind after too many structural rejections says so (`후보 상한 도달(N건)` with
  `소스 파일 X개 중 Y개만 스캔` when files were left, `일부만 스캔: 파일 n개`, `읽지 못한 파일 n개`,
  `검증 실패가 많아 도중에 검사를 멈춘 종류: jpeg(소스 3개)`) instead of a bare `완료 · N건`.
- 보고 checklist `해시 대조 안 된 증거` reads the run's own seal, as the top-bar seal does: a run linked by force to
  evidence at another path, or whose evidence the case cannot name, reads `미검증` with the reason, and only the run's
  evidence is counted (not every evidence item of the case).
- `케이스 없이 바로 처리`: a second 실행 or Enter while the output-folder check is still out no longer starts a second
  run; the button is inert with `처리 중입니다`.
- 처리 panel and page `소요`: a run's duration ends at `completed_at`; a retry touched `updated_at`, so a 5-minute run
  read hours afterwards.
- Keyboard: inside a typing field (text input, textarea, contenteditable) Ctrl+Shift+V (⌘⇧V, plain-text paste) and,
  on macOS, Option+arrows (word jump) stay with the field, also inside the viewer (note, find, hex and archive
  fields); they no longer pop the viewer out or move viewer history. Windows/Linux Alt+arrows and keys on a checkbox
  or select keep their commands.
- Case wizard step 2: 다음 checks again an evidence path whose check failed or came back register-only (an unplugged
  drive, a transient read error); the wizard no longer stays stuck until the path is edited.
- Viewer window citations: a failed processing-snapshot read (other than 404) no longer caches "no case"; the copy
  fails with the error and the next copy retries, so later citations keep their `사건=` / `증거=` prefix.
- Review board marks in the case report, the submission manifest and the reviewer bundle carry the mark's own time as
  `review.reviewed_at` and review history time, not the report's generation time; a repeated
  `GET /api/runs/{id}/submission-manifest` now reuses the first manifest and its audit record.
- A row decided both in `rapidtriage-case.json` (the fallback while the case DB was unavailable) and on the review board
  is one item that follows the later decision: excluding it on the board takes it out of the report, and marking it
  again no longer cites it twice.
- Run validation package: the review section counts the case-DB marks of the review board with the case-JSON bookmarks
  (a board-only run read 0 items and "case review file has not been created"), and `bookmark_ids` lists the bookmark
  ids instead of empty strings.
- Windows Firefox profile with history but no downloads: the profile summary is the `browser-history-downloads`
  aggregate, so each visit is on the timeline once, not twice, and the history grid has no extra row without a URL.
- Browser `query_hint` (history rows, `internet_usage`, AI `prompt_hint`) decodes the URL once: a search for `c++`
  reads `c++`, not `c  `.
- Browser AI-usage detection takes a service name (ChatGPT, Claude, Perplexity, Copilot) from the address host or path
  only; a page title or search query such as "Claude Monet - Wikipedia" is no longer reported as AI use.
- E-mail header flags (`email.spf_fail`, `dkim_fail`, `dmarc_fail`, `reply_to_differs`, `returnpath_from_mismatch`,
  `date_vs_received_skew`) now fire on EML, EMLX, MBOX, maildir and Google Takeout mail: those rows carry `reply_to`,
  `return_path`, `authentication_results` and `received` like PST rows (Takeout rows only when the message has them).
  Before, the rules read empty values and the mail looked checked and clean.
- "File missing" flags (`execution.deleted_executable`, `lnk.target_missing`, `browser.dl_missing_file`, the missing
  branch of `accounts.wer_anomaly`) read the file listing by its path under the scan root. When the evidence sat under
  the examiner's own `Users` folder (`C:\Users\analyst\cases\…`) every listed path started at that folder and the
  flags never fired.
- `media.live_photo_orphan` compares a HEIC with the listing by its full path and only needs a complete listing, so a
  phone-only extraction (`…\private\var\mobile\Media\DCIM\…`) without a `Windows`/`Users` folder is checked too.
- `accounts.task_suspicious` no longer flags Windows' own tasks: a ProgramData path (Defender's `MpCmdRun.exe`) is not
  a reason, as in the other persistence rules, and a System32 LOLBin under `\Microsoft\Windows\` (Autochk `Proxy`,
  `StartupAppTask`) is not either when the DLL it loads is a bare name or under Windows/Program Files. A DLL in
  ProgramData, a user folder or a UNC share is still flagged.
- `email.deleted_folder_recent` counts Thunderbird messages expunged in place or deleted in the Gloda index, and
  measures Thunderbird Trash against the newest mail of the account, not of the Trash file.
- `accounts.profile_anomaly` no longer flags every Windows XP profile: `%SystemDrive%\…` paths are read as drive C.
- `antiforensics.hosts_security_block` matches F-Secure and WithSecure domains (`update.f-secure.com`).
- `email.attach_ext_mime_mismatch` no longer calls a password-protected `.docx`/`.xlsx`/`.pptx` (an OLE container)
  disguised.
- `cross-tool-validate` compares every record key of both outputs. Only the first 5,000 sorted keys were compared, so
  records missing past that point (all USN records behind the MFT ones) passed with an overlap of 1.0; the report
  still lists 5,000 keys and says `keys_truncated`.
- `cross-tool-validate` reads a run's `artifacts_<kind>.json` from its JSONL records with the per-type profiles
  expanded, not the 200-row preview. A JSONL records file given on its own is refused: its shared fields live in the
  JSON file.
- `cross-tool-validate` against an MFTECmd `$MFT` export: the parent reference is compared by its record number
  (MFTECmd's `ParentEntryNumber`), the MFT timestamp with `LastModified0x10` (RapidTriage's `$SI` modified time, not
  `Created0x10`), and MFT/USN timestamps by instant, so `…05.123456+00:00` equals MFTECmd's `…05.1234567`. USN rows
  are no longer indexed as MFT records.
- `cross-tool-validate --source-evidence <dir>` hashes each file in 1 MiB chunks instead of reading it whole.
- Timeline: a row whose two times fall on the same instant (created == modified) is listed and counted once in the
  merged event's `also_in`.
- `compare --review-note ""` keeps its place: the next note goes on the next comparison, not on this one.
- Indicators: `sources_truncated_indicator_count` counts only indicators whose source list the cap actually cut; the
  same value twice in one field is not.
- SetupAPI USB rows come from device instance IDs only: the hardware and
  compatible IDs a section searched for (`usbstor\gendisk`, `usbstor\disk`,
  `usb\vid_0781&pid_5567&rev_0100`) were each made a phantom
  `usb-setupapi-device` with no serial, inflating `device_count` and the USB
  connect actions.
- Archived SetupAPI logs (`setupapi.dev.YYYYMMDD_HHMMSS.log`) are read, and a
  device's `first_install_at`/`install_at` span every log of its INF folder,
  so a first install that only an archived log holds is no longer reported as
  the later reinstall. **Output change:** device rows are emitted after the
  folder's log summaries, point at the log holding the first install, and
  carry `setupapi_logs`.
- `jumplist-entry` rows carry the AppID resolution of their container
  (`application_name`, `application_path`, `application_name_status`,
  `application_name_basis` and the path-candidate keys), so the app-name
  column, report draft and user activity no longer fall back to the hash.
- A quoted task `<Command>` (`"C:\Windows\System32\schtasks.exe"`) gets its
  `task-lolbin:` flag and `command_uses_lolbin: true`.
- Volatility 2 `--output=json` exports (`{"columns": [...], "rows": [[...]]}`)
  give one row per entry instead of none; a row whose cell count differs from
  the columns is reported as a failed-source problem.
- Volatility 3 tree output (`pstree`, JSON and JSONL) is flattened depth first
  from `__children`, so every child process is a `memory-process` row.
  **Output change:** `raw` no longer carries `__children`.
- Memory netscan locality parses the whole value as an address before
  splitting a `:port`, and loopback and link-local count as local: IPv6
  listeners (`::`, `::1`, `fe80::…`) are no longer `external-network-connection`.
- Volatility 3 netscan rows take `process_name` from `Owner` (so `process_key`
  matches pslist) and append `LocalPort`/`ForeignPort` to the addresses.
- The bounded memory dump scan keeps searching for BitLocker recovery keys,
  in 8 reserved pivot slots, after the 80-pivot limit, and `scan_ranges` /
  `scan_truncated` / `bounded-scan-truncated` describe the bytes searched for
  every indicator type instead of the planned ranges. **Output change:** new
  `bitlocker_key_scan_ranges`.
- `.bin` files are memory-dump candidates only when a name hint is a whole word
  of the name, CamelCase words included (`ram.bin`, `memorydump.bin`,
  `PhysicalMemory.bin`, `CrashDump.bin`), no longer `program.bin`,
  `parameters.bin` or `telegram_cache.bin`.
- macOS login/background item bookmarks on another volume no longer double the
  mount point (`/Volumes/Tools/Volumes/Tools/Agent.app`): bookmark tag 0x1004
  already holds the path from the file system root.
- `dashcam-rename --strict-ocr` (and `dashcam-ingest --strict-ocr`, "Strict OCR" in the window) reads the
  on-screen time of clips that carry container metadata or a dated name, instead of skipping every one of them.
- `dashcam-rename` keeps a correctly named clip (`20260101_101010.mp4`) instead of renaming it to `-1` against itself.
- Ingesting the same card twice on one day no longer adds every renamed clip again as `…-1.mp4`: a copy whose
  bytes the roll-in folder already holds under the renamer's name (by `ingest_audit_*.csv`) is removed after rsync.
- `dashcam-report` writes the `overlay_start` row for clips with a date in the name, writes file times with their
  UTC offset and orders the timeline by instant, not by text (UTC metadata sorted before earlier local file times).
- `dashcam-stt` names transcripts and kept WAVs by the path below `--dir`, so two cards' `DCIM/0001.mp4` no
  longer overwrite each other's transcript. **Output change:** outputs sit in the matching subfolders and kept
  WAVs are named `<video name>.wav`.
- Evidence is no longer hard-linked (a link changed its link count and ctime). `kakaotalk_zip_to_report.py` copies a
  single evidence file; one over the 512 MiB copy limit stops with "was NOT analyzed" and the advice to pass its
  folder, instead of an empty report.
- `source-read --json` and `source-search --json` print only the JSON; the "Saved …" lines are text-mode only.
- The start scripts run `doctor --strict`, so an error-level doctor result stops them before the web server starts.
- Ctrl+C during a run's output check (before its progress exists) is applied once the run starts, instead of
  printing the cancel message and running to the end.
- `files --modified-after`/`--modified-before` no longer stops with a `TypeError` on an exFAT file whose modified
  time records a UTC offset while another of its times does not; that time is compared by its instant.
- A GPS fix whose GPSTimeStamp seconds carry a fraction (`4752/100`) reaches the timeline as a `gps-fix` event
  instead of being counted unparseable.
- A stem-only translation sidecar (`IMG_0001.en.txt`) is no longer given to an image while another image shares its
  stem (`IMG_0001.JPG` and `IMG_0001.HEIC`), as for OCR text; a stem-only transcript, codec JSON or poster
  (`clip.srt`) is no longer given to a clip while another clip of the same kind shares its stem (`clip.mp4` and
  `clip.mov`). **Output change:** such rows have no sidecar.
- Google Takeout Photos sidecars (`IMG_0001.jpg.json`) become `cloud-file` rows that keep their raw
  `photoTakenTime`, `creationTime` and `geoData*`, so `cloud.taken_vs_creation_gap` and `cloud.json_exif_gps_mismatch`
  can fire on real Takeouts.
- Files stored under Takeout `Drive/` or Apple `iCloud Drive/` become rows only by an audit-log schema or Drive file
  keys (`mimeType`, `webViewLink`, …): a user's `products.csv` is no longer read as Google Drive files, and a user ZIP
  there no longer inherits the export scope.
- Google Docs stubs (`.gdoc` …) of several users carry each user's own `user_profile` and folder, with one inventory
  row per user, instead of the first user's.
- A `.json` outside every export root is judged by its first 64 KiB and read whole only when that head shows an
  audit-log schema, so a multi-GB app dump is no longer loaded into memory.
- OneDrive `UnshareItem` log records and Dropbox `unshare` events are reported as `unshare` (공유 해제), not as a share.
- The cloud file flag `reviewable-document-or-archive` is set when the file name or the URL path ends in `.zip`,
  `.pdf` …, not only when the joined "name URL" text does.
- Takeout location E7 values above 1,800,000,000 (negative values written as unsigned 32-bit integers) are read as
  negative coordinates instead of impossible ones (`425.21…`).
- `cloud-collect` sends a JSON object or list request body with `Content-Type: application/json` when the manifest
  names none; urllib labelled it form-urlencoded and JSON APIs refused it.
- Source search inside a ZIP member (console `source-search` and CLI) and the CLI `source-read`/`source-search` of
  plain-text files (`.txt`, `.log`, `.ini`, `.ps1` …) mask BitLocker recovery passwords, private keys and saved
  passwords as the source preview does; a hit inside a masked secret shows a placeholder instead of its context.
- An unpaired UTF-16 surrogate in an HWP paragraph (a carved or cut record) becomes U+FFFD and no longer swallows the
  next character; the case DB stores document titles and bodies with lone surrogates as plain text, so the parallel
  index workers no longer fail on them.
- Hancom Cell/Show files in the old OLE format are read by unified search, the source viewer and the search index
  instead of failing with `BadZipFile`.
- RTF text leaves out pictures, embedded objects and starred groups the reader does not know (Word's theme data,
  data store, latent styles, font PANOSE numbers), so hex blobs and style names no longer give false keyword hits.
- A `.docx`/`.xlsx`/`.pptx`/`.odt`/`.hwpx` that is an OLE file is reported encrypted only when it holds
  `EncryptionInfo`/`EncryptedPackage`; otherwise the Word, Excel, PowerPoint or HWP document it holds is read. A ZIP
  file named `.doc`/`.xls`/`.ppt`/`.hwp` is read as OOXML/HWPX. **Output change:** such files get text and status.
- The docs stage and the case DB read a PDF the native reader refuses (bytes before the header, no page object) with
  the same string scan as unified search and the viewer; a file without a header in its first 1,024 bytes is read by
  neither.
- A file attached to a mail as `text/plain` (`WinSCP.ini`) is masked by its own name, as an attachment of another
  type is.
- ODT/ODS/ODP text that follows an inline element (`<text:span>`, a link) inside a paragraph is no longer dropped.
- A verdict on an IOC row of a filtered list (`q`/유형) goes to that indicator: rows keep their `record_index`
  locator instead of their page position, which named another indicator.
- The grid row menu's verdict acts on the selection its heading names (선택 n건 · m건 숨김); a filter that hid all but
  one ticked row no longer sent the verdict to the viewer's row.
- Shift-click over pages not yet loaded loads and selects the whole span, as Shift+End does, instead of only the
  loaded pages. The 5,000-row cap of a Shift range applies only when more than 5,000 rows still have to be loaded:
  a span of rows already in memory is selected whole, with no "범위가 커서" announcement.
- "다음 페이지 불러오기" after a jump to the end loads the lowest missing page; it did nothing once the loaded pages
  had a gap.
- R/X/I/B in the viewer window marks the row it shows, not the rows ticked in the main grid.
- A viewer verdict button no longer stays pressed after the row's verdict changes (X, Z); pressing it then cleared
  the new verdict.
- The SQLite viewer says when a table has more columns than the first 12 it shows.
- A hex block that failed to load is requested again on the next scroll instead of showing 읽기 실패 until remount.
- A ZIP listing with repeated member names keeps every row (rows no longer share a React key).
- SrumECmd SRUM exports name the program from `ExeInfo` and the network from `ProfileName`; `app_id` held the
  numeric `AppId` index (e.g. 301), so the program path was empty and `execution.srum_bulk_upload` flagged large
  uploads of allowed apps such as OneDrive.
- Sysmon 1 `ParentImage` fills `parent_process_name` and Sysmon 11/23 `TargetFilename` fills `local_file`.
- PowerShell 7 (`PowerShellCore`, by name or provider GUID) 4103/4104 events are module and script block events:
  they get the high-value flag and the encoded-PowerShell and shadow-copy-deletion rules.
- The execution summary counts hive-decoded BAM rows (`bam-schema-entry`) as corroborating, like `.reg` BAM rows,
  and no longer counts a `.reg` row and a hive row of the same artifact as two signals.
- An evidence hash whose worker ended without recording a result (shown as 해시 계산 중단됨) can be started again;
  the request answered 409 until the server restarted.
- Evidence created by linking a finished run over a split E01/RAW image stores the size of every segment, as
  registering the same path does, not the first file's.
- The case report names the part file of a split RAW registration hash and says it is that part's value, not the
  whole image's.
- One damaged message or a read error in a Thunderbird mbox no longer drops the whole folder: each message that the
  mail parser rejects gets its own parse-error row, rows read before an I/O error are kept, and a message ID hides its
  Gloda index-only row only once that message's rows were kept.
- The Thunderbird mbox reader reads in 64 KiB pieces, so a long run without a newline (crash NUL blocks) no longer
  lands in memory in one piece past the per-file read cap.
- Attachments of Outlook appointments read from a PST/OST carry the appointment start as `message_date` and the
  `deleted-folder` state of a Deleted Items copy; both were empty.
- The PST/OST/MSG `thread_id` is the 22-byte header block of the conversation index (hex), shared by every message of a
  conversation, in the built-in reader and in readpst rows (whose base64 `Thread-Index` is decoded to the same form);
  the whole index is kept in `conversation_index`. pffexport rows use the text of its header block.
- Source search on a case DB whose FTS vocabulary passes the 32M-character cache cap finds rows with terms the scan
  folds differently than FTS5 (`Straße` for `/strasse`); the irregular-term list stopped at the cap, so a keyword
  after a separator silently missed them.
- Search index hits with 대소문자 구분 (or a non-A–Z letter such as `é`) center the snippet, highlight and matched
  attachment on the occurrence the search matched; they used a Unicode case-insensitive match, so a mail could show
  its body's `Invoice` and its subject instead of the attachment that held `invoice`.
- A search index row whose fields pass 16K characters (an mbox listing thousands of attachments) drops whole fields
  instead of cutting the JSON, which lost every field of the hit (kind, original path, attachments).
- Logon sessions keep account domains, SIDs and logon IDs distinct and isolate recovered events.
- Windows registry export readers discover every capitalization of .reg.
- Recent folders recognize Jump List extensions regardless of case.
- Conflicting shortcut and DestList paths stay visible and timed activity follows the DestList path.
- Chromium profiles read both cookie databases independently.
- SRUM usage retains counters and conflicting live identities without assigning a single owner.
- Recycle Bin payload matching avoids expanded letters and reports ambiguous names.
- Prefetch executable names retain spaces before path matching.
- Shell Link paths retain spaces in Unicode and ANSI components.
- Forwarded Security events retain their provider GUID for logon correlation.
- Sessions with only privilege or reconnect events no longer imply a logoff.
- Scheduled tasks read registration and execution fields only from their schema locations.
- Chromium profile activity uses the timestamp range for Unix seconds and WebKit microseconds.
- Firefox downloads keep the page title separate from a missing filename.
- Firefox downloads with an unset end time retain their observed start.
- Chromium downloads survive unreadable URL chains and identify origins by a unique index zero.
- Browser flags distinguish numeric zero and one from missing or invalid values.
- Incomplete SNSS files retain decoded tabs and report the unread offset and reason.
- Registry exports distinguish deletion directives from quoted hyphens and retain deletion metadata.
- Registry exports use native Run locations and exclude RunOnceEx section metadata from commands.
- Exported registry strings and expandable strings decode for activity and persistence while retaining their literals.
- Typed URL timestamps join the matching exported user key and value name without creating extra addresses.
- Amcache exports share native program identifiers, numbered values and partial hash scope notes.
- Missing Amcache driver and device flags remain unknown.
- SRUM exports preserve user SIDs alongside names and skip blank application aliases.
- SRUM rows with empty counters use the available column family and disclose ambiguous schemas.
- Recycle Bin metadata reports invalid paths and deletion times as partial and preserves raw values.
- Prefetch header and reference comparisons count UTF-16 units, including supplementary characters.
- Prefetch reports damaged filename metrics by index and keeps independently readable references.
- Shell Links append a same-named child when the base ends in a separator.
- Shell Links disclose invalid UTF-16 path bytes and withhold damaged target candidates.
- Jump List activity recognizes the folder attribute of matching Shell Links.
- Scheduled task namespace checks match the complete Windows directory name.
- Registry activity reserves MRU order values only in keys that use those lists.
- Recycle Bin indexes outside SID folders no longer use the bin name as an account hint.
- A logon and its logoff of one SID stay one session when the records write the domain differently, and Event Viewer exports with the provider's display name keep their sessions.
- A `.reg` export of a loaded hive or of the 32-bit view keeps its autorun commands, `REGEDIT4` strings decode in the ANSI code page, a history key without values keeps its row, and deletion lines name no account.
- Jump List entries written through a mapped drive, a `\\?\` prefix or an 8.3 name are not marked as conflicting, one unreadable Jump List folder leaves the other one read, and a shortcut path with a damaged letter shows it as U+FFFD instead of losing the path.
- A deleted file or a loaded file with a lone surrogate in its name keeps its path, with U+FFFD for the unit, and a Prefetch header that ends inside a surrogate pair still finds its program.
- SRUM rows without a value keep their row type, a repeated SRUM identity in another letter case is no conflict, and a blank user name gives way to the SID.
- A cookie database without `has_expires` tells session cookies by their expiry, a repeated first download address stays the origin, and KakaoTalk key lookup reads `.REG` exports too.
- Phone messages and contacts follow declared keys and retain ambiguous references separately.
- Read partitioned chat logs and exclude auxiliary tables without message identity.
- Separate incoming senders from recipients and conversation titles.
- Withhold historical WAL mappings before a checkpointed schema can be verified.
- Keep null primary keys when SQLite stores the key in a separate index.
- Distinguish declared columns from hidden row numbers and require independent content in WAL comparisons.
- Read the first trusted CSV field consistently with or without a UTF-8 BOM.
- Validate compressed mailbox lengths against envelope boundaries during the sequential digest pass.
- Keep author and submitting agent addresses separate when reading stored mail.
- Preserve impossible numeric mail zones as written and leave the wall clock unzoned.
- Decode transferred message attachments for summaries while hashing the stored bytes.
- Use populated mobile fields for classification while retaining zero, false and partial messages.
- Preserve duplicate mobile CSV cells under distinct column positions before normalization.
- Carry export context into nested records and flatten formatted message text once.
- Group and cite message authors by service and sender ID when available.
- Prefer explicit call and contact filenames over conflicting parent folders.
- Identify message services from declared application and source metadata before participant addresses.
- Prefer the original photo path to its thumbnail in message exports.
- Count a known SMS counterpart once without inferring a sender or recipient.
- Compare equivalent date and timestamp columns before accepting a less precise mobile time.
- Read chat rows by an unshadowed SQLite row number or order by primary key when unavailable.
- Preserve zero as chat text and include it in the body digest.
- Report the full attachment count and omissions in chat previews.
- Require call event columns outside known history tables.
- Assemble multimedia message parts in stable sequence order.
- Measure complete message text before applying the preview cap and report truncation.
- Count all device tables and prioritize supported tables when the inspection cap is reached.
- Keep named files and contact cards separate from the multimedia message body.
- Map backup manifest columns by ASCII case-insensitive name.
- Require both tar end blocks and a complete compressed stream before marking a backup complete.
- Compare stored mailbox addresses before attributing a separate submitting agent.
- Parse stored mailbox syntax before quoting display names.
- Keep quoted angle brackets inside HTML attributes when extracting stored mail text.
- Consume escaped RTF fallback characters without dropping subsequent text.
- Report mail preview truncation only when normalized text exceeds the limit.
- Phone Link text messages with pictures keep the words typed on a slide whose part has a file name (`text_0.txt`); the
  text of attached files and contact cards is listed under `attachment_texts`.
- Phone Link parts, numbers and mail addresses follow the id column that both tables share; contacts stored twice both
  keep their numbers, and a sent group message keeps every recipient of its conversation.
- KakaoTalk PC databases whose messages are only in a renamed or backup table are read again; room lists and notices
  add no second copy of a message.
- A repeated column of a phone export takes its last filled cell, and every cell stays under its column number.
- A quoted message, company or phone line inside an exported record is no record of its own; a wrapped record in a list or a
  JSONL file is read.
- Calls with an empty duration stay calls, and the chat app is again read from any column that is no text, name or file.
- A phone export with a day in `Date` and the exact time in `Sent` keeps the exact time.
- Telegram accounts show their display names and the phone number of the contact with the same account id.
- SQLite write-ahead log rows from before a checkpoint keep their table when the log only shows the database growing.
- Outlook mail without a stored internet address keeps the Exchange address of its author.
- Attribute values with `>` are left out of the text of EML files and of the search text too, and a lone quote inside a tag no
  longer hides the text behind it.
- Mails attached in Base64 or quoted-printable form are searchable and list their attachments in the mail view; those that
  only name the encoding are read as stored.
- Resolve inventory and archive review citations by exact path before unique folded matches.
- Use verdict provenance and decision history when merging review marks for submission.
- Check archived documents against the recorded container size and digests.
- Separate wall clocks from instants and exclude day-only records from upload windows.
- Exclude date-only observations from UTC normalization and clock ranges.
- Distinguish messages and downloads by source row or input position in timelines.
- Recheck both comparison inputs and label historical findings when evidence changes or cannot be verified.
- Preserve indicator source paths and say in the report when the hashed file is one of several sources.
- Cite individual document paths from stored candidate locators in document-only cases.
- Search combined Unicode folds and disclose bounded scans for short or capped variants.
- Preserve calendar dates and day precision across file and document events.
- Match timeline rules by known time zones and exact 100 ns bounds. A recorded day matches only when all of it is within the bounds.
- Keep URL paths, queries and fragments case-sensitive in deduplication and exact feed matches. A feed entry that differs only in letter case is reported as such a match.
- Recognize IPv6 fields and validate bracketed addresses with optional ports.
- Count cloud rows without an account per source folder and disclose them.
- Identify cloud objects by case-sensitive source ID before file paths and names.
- Evaluate deletion flags independently of journal origin in message triage.
- Compare strictly increasing message IDs and disclose conflicting copy timestamps.
- Tell apart saved phone numbers whose stated country codes differ.
- Show archive member paths in reviewer summaries and retain them in both exhibit lists.
- Selection CSV stops if the active run or its evidence paths change during export.
- Local verdicts and tags keep the reviewer shown when the write started, including after changes in another window.
- File CSV exports keep fractional seconds on file system, NTFS and acquisition copy times.
- Saved date ranges cover the whole UTC end date and a start inside the last minute or second stays in place.
- Matched documents retain extraction status and unindexed attachment warnings without changing result citations or previews.
- Extension filters match canonically equivalent Unicode names while leaving original file paths untouched.
- Case intake rejects duplicate folders and never reuses another draft’s evidence citation on conflict.
- Column filters include both occurrences of a repeated local minute and exclude intervening clock readings.
- Time ranges label both ends across a change in UTC offset.
- Saved conditions keep distinct long paths, column scopes and list values that contain commas.
- Document exports and report drafts list the count, names and reasons for unindexed attachments.
- `check-rapidtriage.bat` and `build-release.py --verify` fail when the list of file hashes is empty; the former also
  names a cut-off list.
- Documents of one kind are listed by the instant the evidence records: offsets and fractions of a second count, and a
  document that has only the time of the acquisition copy comes after those with a time of the evidence.
- The quick filter of the document list finds a mail by its title and by the names of attachments that were not read.
- A folder cannot be imported while a queued or running job writes into it (409). The import made the earlier run serve
  the rows of the unfinished one.
- When a re-run stops after it replaced some results, the earlier run no longer opens those files, also after a restart:
  a citation could show the row of another document. Results that were not replaced still open.
- Standalone RAW and EWF recovery checks the bytes of every source part before reusing an extraction; an image over 32 GB is identified by its change time.
- Sleuth Kit recovery checkpoints verify files beyond the manifest limits and reject incomplete byte coverage.
- VSS blocks follow their recorded extraction root when a stage moves and stay out of sibling folders.
- USN rename pairing compares the full file ID, including all 128 bits in version 3.
- A single delivered file cannot satisfy two distinct paths in the same audit record.
- Office carving reads UTF-16 content types and reports unreadable ones.
- ISO listings and extracted discs remove only numeric file versions from names; listings also retain the original identifiers.
- Deleted NTFS copies keep their source record and times across duplicate names and output renames.
- Explicit RAW part lists stop before ambiguous offsets and name the omitted parts.
- A file of an earlier acquisition behind the last segment of a complete EWF image is named and left out of reading, acquisition errors and container hashes.
- A lone EWF part that expects a continuation no longer counts as a full preflight hash.
- VSS store fields respect both the declared information size and the block boundary.
- VSS headers from the same volume retain different catalog locations.
- USN rename candidates require distinct records, exclude the summary written at close and pair a second rename made before the close.
- MFT timestamp checks stay inconclusive when the journal has no readable records.
- NTFS path reconstruction rejects file parents and treats non-root self references as cycles in USN and MFT rows.
- USN timeline events preserve the original 100 ns FILETIME ticks.
- Resuming extraction sets aside folders containing copies absent from their manifests.
- ZIP carving consults the central directory for long member lists and streamed stored documents.
- WAV carving follows padded chunks to the format record throughout the bounded window.
- PNG carving skips embedded images inside chunks when locating the outer IEND.
- Mail carving recognizes mixed-case headers with optional whitespace even immediately after an empty body.
- Document collection reads duplicate ZIP member names by verified ordinal while name-only reads remain ambiguous.
- Malformed EGG filename metadata leaves preceding entries and their hashes in a partial listing.
- EGG entry CRC success requires full block coverage and matching file and block lengths.
- Deleted NTFS references and journal lookups follow the sequence wrap from 65535 to 1.
- EGG listings preserve 100 ns modification times while keeping whole-second timestamps compact.
- Run search indexes original document modification times and applies separate numeric offsets only to naive file times.
- Proximity queries check the full indexed text even after a thousand occurrences.
- Unreadable HWPX XML encodings stay local to the part and document warnings reach search results.
- HWP extraction retains readable text and reports incomplete record headers and payloads.
- Duplicate HWPX section numbers preserve each physical ZIP entry once and raise a warning.
- Run indexes without a case database include collected HWP preview hits with their original encryption status.
- Spreadsheet search preserves repeated cell values in order and separates omissions when expansion exceeds the budget.
- Word search separates moved source runs from current text and labels them in previews.
- Presentation search resolves internal slide relationships in declared order and flags unlisted parts.
- PDF resource names and references resolve hexadecimal escapes once for forms and fonts.
- PDF page streams carry pending operands across boundaries even without a text operator.
- Nested PDF graphics state saves and restores the selected font and size.
- OCR metadata follows the same image ownership checks as the sidecar text.
- Structured export fields retain short answers, dates and numeric turns regardless of storage noise heuristics.
- Anonymous transcript groups use the source document and container pointer so separate conversations cannot pair.
- Transcript replies follow explicit node parents before sequence and leave unresolved links unpaired.
- Structured exports retain each message location even when text prefixes or entire turns repeat.
- Export hashes and searchable text cover full messages while previews report truncation.
- Explicit message roles take precedence over author display names, which are kept separately.
- Case search combines repeated case-fold expansions and scans normalized text when the spelling budget fills.
- Case document lookup checks the trigram length of every spelling including ligatures.
- Case substring previews use original text positions after length-changing Unicode folds.
- Time filters finer than the millisecond index disclose boundary uncertainty and mark counts approximate.
- Proximity snippets and attachment citations start at the pair that passed the distance check.
- Mail attachment attribution compares normalized headings and returns the original file name.
- Word filters and highlights share ASCII letter matching with Unicode word boundaries.
- Guarded regular expressions widen uncertain windows before citing a later alternative as the first match.
- Unreadable HWPX section XML counts toward partial coverage and a surviving preview is identified separately.
- HWPX sections follow the package spine with numeric fallback for unlisted parts.
- HWPX encryption markers apply to their named parts so plain sections remain searchable.
- Word search and previews include each linked internal header once within document limits.
- PDF glyph names use their WinAnsi Unicode equivalents independent of reassigned character codes.
- PDF extraction identifies missing content stream references alongside unreadable streams.
- PDF page trees retain surviving siblings in declared order and warn about missing children.
- Text comparison recognizes BOM-less UTF-16 Korean with aligned whitespace after strict legacy decoders fail.
- Conversation titles stay separate from author names and message times require a message timestamp.
- Repeated export text uses distinct JSON pointers without assigning the first occurrence to every citation.
- OCR metadata accepts JSON byte-order marks and isolates invalid metadata to its own candidate.
- OCR queue and image review decode sidecars consistently, flag unreadable or empty text and try remaining candidates.
- Translation language hints use the associated OCR and only an explicit English suffix sets the target.
- Transcript replies pass tool and system turns to their question while wrapper times and titles stay with the message.
- Long vector drawings in a PDF page are read as fast as before while their graphics state and operands reach the next stream.
- Word footers are searched with the headers and encrypted HWPX part names compare without letter case.
- Index builds re-read only documents an older extraction found empty and name Hancom and PDF documents in their notices.
- Time bounds that split no millisecond stay exact, exclusions keep the rows of a split one and the result list shows no exact count for it.
- Documents copied out of an image take the modification time of the file list in the search index.
- Regular expression search keeps every row known to match and looks for the first match of the listed rows only.
- Case document lookup of ligature spellings reads only the documents that hold such a letter.
- An index of an older form says that document modification times can be missing.
- A page missing from a PDF is named in the reason shown with the document.

### Added

- The console searches a run through its search index instead of scanning the
  outputs. The first page of hits is shown as soon as the index answers
  (`POST /search/query` with `aggregates: false`, then cursor pages as the grid
  scrolls); totals are counted apart (`POST /search/count`) and shown on the
  grid without sizing it. A run without a usable index, or a search with an
  option only the scan has (fuzzy or regex mode, hide known-good, the timeline
  source), still uses `GET /search`, and the status line above the grid says so.
  That line also shows what a running search is looking through, the elapsed
  time and a cancel button, and the index state: none (with 색인 만들기), a build's
  progress with its cancel, or stale. Every search of a run stays as a chip with
  its own count (kept per run in the browser). A chip shows its search alone;
  함께 보기 shows several at once, as rows any of them match or only rows all of
  them match, and 검색 비교 opens a table of each search's total, the rows only it
  has, the rows it shares with each other search and its rows per forensic
  domain; every number opens those rows. Plain words typed in the search box
  are one search each as before; a text that uses the query grammar (an
  operator or a `field:` clause) is one search. An index hit keeps the address
  of its record, so review marks apply to the record, the viewer loads the full
  artifact record, and 원본 목록에서 보기 in the row menu opens the hit in its own
  list (`frontend/src/features/search/`).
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
