# Rapid User Guide

분석관용 한국어 설명서: [docs/rapidtriage-user-guide-ko.md](rapidtriage-user-guide-ko.md). 실행 중에는 `http://127.0.0.1:8765/manual`에서도 열립니다. This English guide is the technical reference for the CLI, the output formats and the API. Where it says that an output carries a profile, plan or manifest, that is JSON output; the console shows only what is named here by its Korean label.

## What Happens When You Add Evidence

Rapid is currently strongest when you give it a mounted folder, exported folder, or ordinary filesystem path. It can also run direct extraction for E01/Ex01, raw/split images, ISO/DMG/WIM/SWM, and common qemu-convertible virtual disks when the required external tools are installed. E01/RAW/virtual-disk/container support checks now emit `image_analyst_review_profile`, which gives the UI a concise source hash, workflow status, blocked-stage, "not proof of", and trusted-diff blocker card. Evidence preflight also emits `recovery_unlock_profile`, which surfaces VSS/APFS snapshot handoff, FDE indicator/required-material guidance, `fde_operator_runbook`, and bounded carving workflow before extraction so the analyst can decide whether to unlock externally, attach proof, mount snapshots, or queue carving. On Windows, a native Sleuth Kit build with EWF support can read E01/Ex01 directly; WSL2 extraction or mounting/exporting the image first also work reliably.

For AD1, AFF/AFF4, XVA, proprietary mobile packages, and memory dumps, use `rapidtriage evidence` or the console's evidence check (케이스 만들기, step 증거 추가; a source that cannot be processed directly is marked 등록만 with the reason) first. If Rapid says the source must be mounted/exported, do that with your trusted forensic workflow and select the resulting folder. For raw/split, archive, and virtual-disk inputs, the same support check shows whether Sleuth Kit, 7-Zip/bsdtar, or qemu-img are available for direct extraction. For mobile cases, Rapid can now import already-exported Cellebrite/XRY/GrayKey/AXIOM-style CSV/JSON folders.

For image/container preflight, JSON output now includes source integrity, missing tools, external tool path/version preflight where applicable, safety notes, limitations, fallback guidance, and a flag that stays off until the image workflow is checked against another tool. Large images may defer full SHA256 hashing in preflight so the UI does not freeze; preserve full acquisition hashes from the imaging workflow and compare them in the case record. RAW/split image preflight and extraction metadata now emit `raw-split-report-grade-validation-plan-v1` with per-part hash, split gap/order, `mmls`, `fsstat`, `tsk_recover`, and trusted recovery-diff evidence slots. Virtual disk preflight and extraction metadata now emit `virtual-disk-report-grade-validation-plan-v1` with source hash, qemu-img info, raw conversion, converted-RAW hash, chain-risk review, nested `mmls`/`fsstat`/`tsk_recover`, and trusted conversion/recovery-diff evidence slots. Proprietary forensic-container preflight now emits `forensic-container-report-grade-validation-plan-v1` with source-container hashing, evidence preflight, trusted vendor export, sidecar manifest authoring, derived export scan, `image-workflow-validate --item-number 25`, export-root/file-hash inventory, and native/deleted/encrypted-container blockers.

Use:

```bash
rapidtriage evidence ./case.E01 --json
rapidtriage run ./mounted-case-folder --mode fraud --output-dir ./case-run --read-only
```

When direct tools are installed, `rapidtriage run IMAGE.E01`, `rapidtriage run IMAGE.001`, or `rapidtriage run IMAGE.vmdk` writes an image metadata JSON beside the normal run outputs. That metadata records tool versions, partition offsets, command history, warnings, source/derived hashes when bounded, read-only extraction guidance, and a `forensic_review` summary that explains the image-format gap, blockers, and validation caveats.

For #22~#25 validation, run `rapidtriage image-workflow-validate` after a trusted tool or vendor suite produces a reference manifest. The command compares Rapid E01/RAW/virtual-disk/container workflow rows against references from `ewfverify`, Sleuth Kit/`tsk_recover`, `qemu-img`, FTK Imager, X-Ways/EnCase/AXIOM, or a verified vendor export manifest. For #26~#30 mobile/app validation, run `rapidtriage cross-tool-validate` against Cellebrite/XRY/GrayKey/AXIOM/iLEAPP/ALEAPP/MVT/apktool-normalized exports; the report includes `mobile_export_field_comparison` and `mobile_app_field_comparison` so key overlap cannot hide message/contact/iOS-backup/keychain/Android-app field mismatches. Rapid JSON with nested `details.messages`, `details.ios_backup_files`, `details.keychain_rows`, or `details.app_data_rows` is expanded automatically, so analysts do not need to hand-flatten common mobile export/app-data structures before trusted diffs. For #31~#40 messenger, email, provider export, and cloud API validation, the same command now emits `chat_app_field_comparison`, `email_field_comparison`, `cloud_export_field_comparison`, and `cloud_api_field_comparison` against service exports, libpff/readpst/Outlook rows, Takeout/iCloud/Purview/eDiscovery rows, or provider API spot-checks. Nested messenger `details.messages`, mailbox `details.email_messages`/`details.mailbox_messages`, cloud `details.files`/`details.events`, and API `details.responses`/`details.pages` are expanded with family guards, so generated Rapid outputs can be validated directly without counting the same child rows in multiple domains. A passing diff is validation evidence for that workflow only; source hashes, tool versions, commands/procedure notes, corpus scope, and reviewer signoff are still required before report-grade or commercial-grade wording.

## Search Workflow

Run output can be searched directly:

```bash
rapidtriage search ./case-run -k password -k powershell --no-ocr
```

For document-heavy cases, you can preserve a processed-text sidecar and query it later without re-extracting every PDF/Office/mail document:

```bash
rapidtriage docs ./mounted-case-folder -k password --index-output ./docs-index.json
rapidtriage docs-index-search ./docs-index.json -k password --output ./docs-index-password-hits.json
```

`rapidtriage run` writes this sidecar (`rapidtriage-docs-index.json`) only with `--docs-index`; the console and `rapidtriage search` do not need it.

The sidecar stores token postings, document metadata, and text hashes, not full extracted text. Treat `docs-index-search` as a fast lead finder: open the source document or source viewer hit context before reporting a finding.

For repeat review work, import the run into the SQLite Case DB:

```bash
rapidtriage case-db ./case.db --import-run ./case-run --case-id CASE-001
rapidtriage case-search ./case.db --case-id CASE-001 -k password --source documents
```

Search reaches indexed document text, EML/MBOX/MSG email text, the items of PST/OST mailboxes with their attached documents, file metadata, artifact summaries, indicator pivots, and timeline events. Artifact and indicator results keep reviewable source paths and high-value metadata such as event IDs, usernames, source IPs, command lines, PowerShell script blocks, MFT paths, USN reasons, macOS quarantine URLs, browser history previews, LaunchAgent labels/programs, IOC values, risk flags, and matched rules. Use source filters to narrow heavy cases.

Search JSON now includes an `analysis` block by default. It clusters repeated hits, extracts entity pivots such as people, accounts, emails, URLs, domains, IPs, phones, and hashes, builds a capped relationship graph, extracts timestamp anchors, drafts a lightweight workbook of hypotheses/questions, and groups duplicate hits for representative-first review. The block exposes #46~#50 and #60 commercial gap IDs, `core_accuracy_gates`, native-capability disclosure, and report-grade blockers so analysts can separate triage pivots from verified findings. For #46, `analysis.clusters.cluster_report_grade_validation_plan` shows which cluster-review evidence is internally ready and which still requires persistent review state, near-duplicate validation, trusted review diff, false-positive corpus, large-case performance evidence, and independent review. For #47, `analysis.entities.entity_report_grade_validation_plan` does the same for entity pivots: extraction, source locators, hash-only citations, and merge/split review queues are ready, but identity-resolution claims remain blocked until persistent review state, analyst-verified resolution, merge/split workflow, trusted entity diff, false-positive corpus, and independent review are attached. For #48, `analysis.graph.graph_report_grade_validation_plan` records that source-cited graph edges, filters, and bounded page metadata are available while interactive canvas, server-side paging, saved layouts, trusted graph diff, large-case validation, and independent review remain required before graph findings are report-ready. For #49, `analysis.timeline.timeline_report_grade_validation_plan` records that timestamp extraction, UTC normalization, timeline citation manifests, source locators, and timezone/page metadata are available while full-case joins, timezone/skew validation, cursor-paged timelines, review annotations, trusted timeline diffs, and large-case validation remain required before chronology findings are report-ready. For #50, `analysis.workbook.workbook_report_grade_validation_plan` records that draft hypotheses, review queues, citation manifests, source locators, and evidence cluster refs are available while editable persistence, source-row attachments, reviewer assignments, report export, version history, and trusted rubric validation remain required before workbook findings are report-ready. For #60, `analysis.deduplication.search_dedup_report_grade_validation_plan` records that fingerprints, counts, representative links, citation manifests, member row hashes/source locators, and collapse review profiles are ready while Case DB suppression state, fuzzy/text/OCR/media duplicate corpora, trusted duplicate manifest diffs, and large-case dedup performance evidence remain required before suppression-ready claims. Use these pivots to decide what to open first; do not treat them as report-ready findings until the source viewer, hashes, and parser limitations have been checked. Use `--no-analysis` only when you need the smallest possible search JSON.

The same `analysis` block includes duplicate-hit groups. These groups use hashes when present and otherwise a normalized source/path/title/preview fingerprint, so repeated browser/artifact/document hits can be reviewed as a set instead of one row at a time. The groups are part of the search JSON; the console does not show them. Each group has a representative hit index, a hidden duplicate count and a "not suppressed" status: treat it as a review shortcut only until a Case DB suppression decision and trusted duplicate manifest are attached.

Whole-run search supports repeatable analyst query options:

```bash
rapidtriage search ./case-run -k passwrod --search-mode fuzzy --fuzzy-distance 2
rapidtriage search ./case-run -k "PowerShell\\s+EncodedCommand" --search-mode regex
rapidtriage search ./case-run -k password -k token --proximity-window 8
rapidtriage search ./case-run --keyword-pack credentials --keyword-pack browser-ai -k "case specific term"
rapidtriage keyword-packs
```

Fuzzy, stemming, regex, and proximity modes are tracked as #61 search aids and now emit #61 `core_accuracy_gates`, `advanced_search_profile`, and `advanced_search_report_grade_validation_plan` in completed-run search output. In the console, open 검색 옵션 beside the search box: 검색 방식 (정확히 일치, 유사 일치, 정규식) and 근접 검색 창 are there. The result JSON records regex validity, mode counts, proximity hit counts, source locator counts, validation-plan hashes, ready/blocking slot counts, and review warnings. Verify the opened source row, query options, offsets/citations, source-row hashes, trusted query-hit diff, and false-positive review before reporting, especially in large cases where exact Case DB FTS remains the fastest repeatable review path.

Built-in and JSON keyword packs are tracked as #62 saved keyword-pack library inputs. The pack list exposes pack names, keyword counts, provenance, per-pack/library/selection manifest hashes, #62 `core_accuracy_gates`, and `keyword_pack_report_grade_validation_plan` ready/blocking slots so the exact search vocabulary can be preserved with the case. The console's 검색 옵션 has the same packs under 키워드 팩, and API search responses include `keyword_pack_selection_profile` with selected pack names, expanded keyword count, provenance refs, validation-plan hashes, and report-use warnings. Treat packs as repeatable triage scope until signed/versioned pack records, per-case edit audit, language/domain corpus validation, trusted expansion diff, and large-case performance evidence are attached.

`rapidtriage indicators ./case-run` creates a separate URL/domain/IP/hash pivot summary from completed run outputs. It keeps source output names and JSON pointers so an analyst can jump from an IOC to the source artifact, and `--rules iocs.yaml` or `--rules iocs.yar` can mark local IOC hits without sending evidence to an external TI service. Rule hits from files, documents, artifacts, and timeline outputs are also normalized into `ioc_scanner_hits` with rule id, hit type/value, count, source pointer, row hash, and a scanner manifest; `.yar/.yara` files are imported as YARA-lite literal string IOC rules, which is practical for hash/domain/URL/keyword triage but still not a full native YARA grammar engine. `--ti-feed local-feed.json` can enrich IOCs from an offline JSON/CSV/TXT feed with #63 severity, classification, source, notes, feed/plugin name, feed version, feed path, feed SHA-256/size, validation status, match mode such as exact IOC or URL host-domain match, #63 `core_accuracy_gates`, and `ioc_ti_report_grade_validation_plan` ready/blocking slots. Completed run searches and imported Case DB searches include both IOC pivots and scanner hits, so `--source indicators` can isolate IOC rows during review.

In the web UI, open `탐색 -> IOC/위험` (`#/case/{runId}/indicators`, one of the five Korean stages `접수 · 처리 · 탐색 · 검토 · 보고` switched with `Alt+1`–`Alt+5`) after a run to review those pivots in pages, filter the visible rows, inspect source pointers, and save important indicators to the review board. The console has no TI enrichment form: pass a local feed on the command line (`rapidtriage indicators ./case-run --ti-feed local-feed.json`) and review the matched IOCs with feed provenance, validation-plan hashes, and reportability warnings in its output. This is still an offline triage label, not a live TI verdict; signed feed provenance, STIX/TAXII/provider validation, confidence-decay policy, source-correlation review, trusted enrichment diff, and API governance remain required before report-grade maliciousness claims.

For repeated review, save useful Case DB searches and filter by review state:

```bash
rapidtriage case-search ./case.db --case-id CASE-001 -k password --source documents --save-as "Credential review"
rapidtriage case-search ./case.db --case-id CASE-001 -k password --review-status relevant --verification-status verified
rapidtriage case-search ./case.db --case-id CASE-001 -k password --limit 100 --cursor <next_cursor>
```

Each Case DB search response includes `review_workflow_summary`, which shows #51 review status counts, verification counts, assignee/priority counts, a bounded review queue, report-candidate counts, active review filters, `review_workflow_report_grade_validation_plan`, and the remaining role-based queue/notification/multi-user blockers. It also includes `large_case_search_plan`, which records whether each requested source used SQLite FTS5 or a bounded scan, the active scan cap, and a partial-coverage warning when a large table extends beyond the responsive scan window. File path, extension, and hash searches use `file_record_fts` when the Case DB has indexed file rows, artifact/indicator title-summary-metadata searches use maintained `artifact_fts` rows, and timeline event type/time/target/description/source searches use `event_fts` when event rows are indexed, reducing the chance that a late-row filename, artifact, or event is missed by the responsive scan window. Large result sets can be paged with `summary.next_cursor`; the CLI accepts it with `--cursor`, and API clients pass it as `cursor`; the console loads further rows with 다음 페이지 불러오기. The cursor is bound to the case id, keywords, source filters, metadata filters, and review filters so it cannot be accidentally replayed against a different query. Each page also emits `case_search_result_window_manifest` with a stable query hash, page-window hash, per-hit row hashes, source-viewer locators, and the linked review assignment manifest hash, so a reviewer can prove which page of hits was opened before citing it. Imported cloud, email, and AI artifact hits now preserve their parser-native `source_viewer_locator`, source locator hash, row citation hash, and parser manifest hashes in the Case DB `source_reference`; review queues and report citations carry that native locator as an upstream source-viewer target so the analyst can jump back to the exact provider-export or mailbox row before citing it. If document text extraction failed during Case DB import, `summary.document_error_count` and `documents.errors[]` are returned with the search result so a no-hit document search is not mistaken for complete coverage.

Before relying on a large Case DB search, run `rapidtriage case-db ./case.db --case-id CASE-001 --search-index-health --json`. The `search_index_health` block compares source row counts to FTS row counts for documents, files, artifacts/indicators, and timeline events, then reports missing or orphaned index rows. `case-search` also embeds this health status in `summary.search_index_health_status`, `summary.search_index_missing_rows`, each source plan row, and `reportability_decision`; if a requested source is not healthy, `partial_coverage_warning` is raised and `ready_for_absence_claim` stays false even when a small bounded fallback returns hits. If health returns `needs-rebuild`, run `rapidtriage case-db ./case.db --case-id CASE-001 --rebuild-search-indexes --json`; the command rebuilds the local FTS search indexes and emits before/after health evidence plus an audit event. This is a Mac-local repair and verification step, not a substitute for external 1M/10M benchmark or trusted-tool validation evidence.

The clusters, entities and hypotheses of the `analysis` block are in the search JSON; the console lists the matching rows and does not draw them. Search analysis now also exposes #60 duplicate-hit groups plus `search_dedup_report_grade_validation_plan`, so repeated rows can be reviewed by representative first instead of blindly hidden, and suppression-ready claims stay blocked until Case DB suppression state, trusted duplicate manifest diffs, fuzzy/OCR/media duplicate corpora, and large-case performance evidence exist. In the console, saved searches (현재 검색 저장) and earlier searches come back from 검색 옵션 and the tree, and 검색 비교 compares them. `rapidtriage source-read` opens one source with hashes and a citation, `source-search` searches only that file, and `compare` sets files side by side. Viewer payloads now expose #51 review assignment/status workflow metadata and #52 compare workflow metadata. Current-file search hits include stable citations such as line/offset, byte offset, or SQLite table/row/column, plus copy, compare, and "add to review note" controls, so those exact hits can be carried into review notes. Image previews include #56 gallery metadata such as dimensions, source hashes, perceptual hash, similarity bucket, tag suggestions, OCR sidecar status, #58 OCR queue assessment, #59 Korean OCR/translation workflow, report-selection guidance, `/source-image-gallery` bounded folder pages for hash/dimension/bucket review across nearby images, `/source-ocr-queue` queue pages, and `/source-ocr-translation` side-by-side OCR/translation review packages for Korean text citation checks. SQLite previews are read-only and bounded, but include database metadata, schema SQL, column types, primary-key hints, indexes, table profiles, sample rows, text-column search, #54 viewer assessment, `sqlite_viewer_report_grade_validation_plan`, and `/source-sqlite-table` JSON pages for schema-validated table pagination plus restricted contains filters without arbitrary SQL execution. When a file cannot be safely rendered as text/SQLite/JSON/XML/email/image, the viewer now shows a bounded read-only hex table with offsets, hex bytes, ASCII, preview SHA256, offset range, byte navigation metadata, #53 viewer assessment, `hex_viewer_report_grade_validation_plan`, truncation status, byte-offset keyword search, and a `/source-hex-range` JSON citation package for bounded byte ranges with range hashes, validation-plan hash, and copy-safe citation text. EML/MBOX previews also include thread summaries, #55 conversation views, attachment hash inventory, `email_viewer_report_grade_validation_plan`, and `/source-email-attachment` JSON packages for bounded attachment citation/content review so related mail and files can be reviewed before bookmarking individual messages. Audio/video previews show #57 bounded media metadata, source hashes for reasonably sized files, adjacent transcript sidecars, cue timestamps from SRT/VTT-style text, cue counts, `/source-media-cue` JSON citation packages for selected transcript cues, sidecar validation status, and report-selection warnings without playing or transcoding the source media. Review cards and generated reports extract `Current-file hit:`, `Snippet:`, and `Review hint:` lines into structured cited-hit sections for faster reviewer handoff. Use `R` to mark a row as relevant (`관련 있음`), `I` for needs review (`재검토`), `X` to exclude (`제외`), `B` to bookmark (`북마크`), `Shift+R` to toggle report inclusion (`보고서 포함`), `J` / `K` to move between rows, and `Alt+ArrowLeft` / `Alt+ArrowRight` to move through viewer history.
For #56 image gallery review, both image previews and `/source-image-gallery` pages now carry `image_gallery_report_grade_validation_plan` plus its hash, ready slot count, and blocking slot count so reviewers can separate usable metadata triage from missing virtualized UI, persistent tags, ML/sensitive-media validation, trusted manifest diff, and selected-image export evidence.
For #57 media transcript review, both media previews and `/source-media-cue` packages carry `media_transcript_report_grade_validation_plan` plus its hash, ready slot count, and blocking slot count so cue timestamps and sidecar text can be used as triage pivots without overstating playback, ASR, waveform, trusted alignment, or selected-cue export readiness.
The console's viewer sits right of the list and shows one source in the tabs 원본, 헥스, SQLite, 이미지, 문서, 이메일, 미디어, 압축 and 메타; tabs that do not fit the source are disabled. 메타 holds the parsed fields and the source location. 인용 복사 copies a citation and 보고서 포함 marks the row for the report.
The viewer keeps a history of the rows opened in this tab: `Alt+ArrowLeft` and `Alt+ArrowRight` move through it. It is a convenience, not an audit log.
The console keeps the selected run, stage, list, conditions and columns in the address, so refreshing the page or opening its link returns to the same list. Column presets, saved conditions, time zone and theme are kept in the browser's local storage.
A search hit is a lead until the source is opened in the viewer and its citation and hash are checked. The result list states when a result set was cut.
Current-file searches (`rapidtriage source-search`, `/api/runs/{id}/source-search`) report result limits, truncation state, SQLite scanned-row counts when applicable, large-file byte-window offsets when applicable, and a reportability warning, so a large SQLite/EDB-derived table or large log cannot be mistaken for a complete unbounded search. When a SQLite search hits the result limit or row-scan cap, the API returns `sqlite_resume_token`; repeat the search with it to resume from the next table row. When a non-document file is larger than the inline text limit, the API searches a bounded byte window, and returns `file_resume_token`; repeat the search with it to continue from the next byte offset. The console has no button for either: it shows the opened source and links to 원본 받기. Resume tokens are bound to the source path, keyword set, and required next-row/next-byte state; malformed, mismatched, or state-less tokens are rejected with a 400 response rather than silently restarting the scan.
Source viewer path resolution accepts absolute paths, run-root relative paths, Windows-style `C:\Users\...` paths, and bounded ZIP member locators such as `Users/alice/Documents/ChatGPT-export.zip::conversations.json`. ZIP member previews and current-entry searches are read in-memory without extraction, preserve entry CRC32/hashes and the original archive path, and keep the download/hash actions pointed at the authoritative ZIP container. For E01/Ex01 extraction trees this lets locator links map Windows artifact paths back to files under the extracted analysis root when the matching relative path exists.
If a source preview or hex-range link cannot be resolved, the API now returns `source-path-resolution-diagnostics-v1` with the allowed roots and candidate paths it tried, so broken E01 locator links can be fixed by checking extraction-root mapping rather than guessing.
For SQLite-backed evidence such as browser history, messenger databases, SRUM/Windows.edb exports, or app caches, `source-read` can now open a bounded read-only table locator directly from the completed run root: `rapidtriage source-read ./case-run --path Users/alice/AppData/Local/History --sqlite-table urls --sqlite-where-column url --sqlite-where-contains example --hash --json`. It can also open a single ZIP member without extraction, for example `rapidtriage source-read ./case-run --path Users/alice/Documents/ChatGPT-export.zip::conversations.json --hash --json`, preserving the archive path, entry name, CRC32, entry hashes, and zip-entry locator. Use `rapidtriage source-search ./case-run --path Users/alice/Documents/ChatGPT-export.zip::conversations.json -k evtx --json` when you need reproducible current-file or current-ZIP-entry keyword hit context from the terminal before opening the same source in the web viewer; the same command also scans SQLite `.db`/`.sqlite`/`.sqlite3` text columns in read-only bounded mode and returns table, rowid, column, offset, and snippet citations. Analysts can raise or lower the CLI SQLite scan budget with `--sqlite-row-scan-limit` to keep very large app/browser databases responsive while making the scan cap explicit in JSON. For large text/log/JSON/CSV-like sources that are too large for inline preview, `source-search` now scans a bounded byte window without loading the full file: `rapidtriage source-search ./case-run --path Users/alice/Logs/application.log -k evtx --byte-offset 2000000 --max-search-bytes 2000000 --json`. The JSON summary returns `plain_text_stream_search`, `byte_offset`, `bytes_read`, `next_byte_offset`, and `stream_truncated` so the analyst can continue the next window reproducibly. The payload includes row hashes or entry hashes, table/offset/limit or archive-entry metadata, a stable locator manifest where applicable, and clear warnings that deleted-row/WAL replay, archive completeness, and trusted schema/export diffs are still required before report-grade use. Every `source-read` payload also includes `source_citation_package`, which provides copy-safe citation text, source locator, optional source SHA256, snippet hash, package hash, and a `Current-file hit:` review-note template so verified viewer hits can be carried into review marks or report candidates without losing provenance.

For very large result sets, the web console requests paged results (250 rows per page by default) and virtualizes visible rows in the grid so large tables do not mount every row at once; in the timeline overview strip, `[` / `]` move to the previous/next time range and `-` zooms out. If a truncation or scan-cap notice appears, narrow the keyword/filter set to keep review focused.

OCR sidecars are searched before engine OCR. For an image named `screen.png`, sidecars such as `screen.png.ocr.txt`, `screen.ocr.txt`, `screen.txt`, `screen.srt`, or `screen.vtt` are treated as OCR/transcript review text. This is useful for Korean OCR pipelines because external OCR output can be preserved unchanged and searched locally even if Tesseract/OpenCV are not installed.

For large image sets, create a persistent OCR queue before running external OCR:

```bash
rapidtriage ocr-queue ./case-root --output rapidtriage-ocr-queue.json
rapidtriage ocr-queue ./case-root --previous rapidtriage-ocr-queue.json --retry-failures --output rapidtriage-ocr-queue-retry.json
```

The queue records each image candidate, current OCR state, sidecar path/hash/text hash, optional sidecar metadata such as language/confidence/engine, translation sidecars such as `screen.translation.txt` or `screen.en.txt`, Korean language-pack recommendations, quality metrics, retryability, #58/#59 `core_accuracy_gates`, validation blockers, and reviewer guidance. It does not modify evidence files or run OCR by itself; use it to coordinate external OCR processing and preserve sidecar provenance. For #58 OCR queue review, the CLI output and `/source-ocr-queue` page now include `ocr_queue_report_grade_validation_plan` / `source_ocr_queue_report_grade_validation_plan` hashes plus ready/blocking slot counts so report writers can separate queue/sidecar triage from native OCR engine claims. In the web source viewer, image previews expose `/source-ocr-queue` so the current image folder can be opened as a bounded OCR queue JSON with queue status counts, sidecar hashes, retry projection, and a copy-safe queue citation. For #59 Korean text review, media image details and `/source-ocr-translation` include `korean_ocr_translation_report_grade_validation_plan` / `source_ocr_translation_report_grade_validation_plan` hashes plus ready/blocking slot counts. `/source-ocr-translation` returns a bounded side-by-side package showing original OCR text and translated sidecar text with hashes, quality metrics, truncation state, and explicit blockers for native OCR, machine translation, trusted review diffs, and certified translation evidence.

Case DB review marks can carry a reviewer, assignee, priority (`urgent`, `high`, `normal`, `low`), optional due date, tags, verification state, and report-candidate state. For multi-examiner attribution the CLI records `--reviewer NAME` when given, then falls back to the `RAPIDTRIAGE_REVIEWER` environment variable, then the local system user. On the web API the server decides who acts: with per-user tokens (`RAPIDTRIAGE_TOKENS_FILE`, one `name=token` line per person) the token's name, otherwise `RAPIDTRIAGE_REVIEWER`. The console's status bar shows that name ("기록 이름 kim", from `GET /api/whoami`); it is also recorded on report bookmarks and their history, generated case reports and reviewer bundles (`generated_by`, earlier versions kept in a `…-history/` folder that grows by one version per export with no automatic cleanup; old `<UTC time>/` folders can be deleted by hand), original exports and search history. The `reviewer` field on `/api/case-db/review` and `/api/case-db/review-batch` (and the console's author name) is recorded only when the server names nobody; then an absent field preserves the existing mark reviewer behavior:

```bash
rapidtriage case-review ./case.db --case-id CASE-001 --target-type artifact --target-id 3 --status relevant --verification-status source_opened --assignee analyst-a --priority high --include-in-report
rapidtriage case-review ./case.db --case-id CASE-001 --target-type artifact --target-id 3 --status relevant --verification-status source_opened --source-read-json ./rapidtriage-source-read.json --include-in-report
```

Every Case DB review update is versioned. `--source-read-json` appends the source viewer’s copy-safe citation text, locator snippet, and citation package hash into the review note, and it now stores the full source citation package as structured Case DB review metadata. `case-db-report` carries that package forward as `source_citation_package`, `source_citation_package_hash`, `source_review_handoff`, enriched source hashes, snippet hashes, and source locator fields, so the report handoff preserves what the analyst opened before marking the item instead of depending on free-text notes. For imported cloud, email, and AI artifact rows, the report item provenance and `citation_index` also keep the parser-native upstream `source_viewer_locator`, source locator hash, row citation hash, and parser manifest hashes that came from the artifact parser. `case-db-report` also includes both a #64 `citation_index` and each item’s #65 `review_history`, with #64/#65 `core_accuracy_gates`, so a reviewer can see when an item became report-worthy, who changed it, and which source citation the decision refers to. The #65 export also includes per-row history hashes, an export-time history head hash, and `evidence_selection_report_grade_validation_plan` so the final report bundle can preserve a tamper-evident local selection snapshot while still warning that signed multi-user append-only history, conflict handling, reviewer identity/RBAC proof, and trusted history replay validation are not yet implemented.
Report exports also include #86 chain-of-custody workflow rows, #87 acquisition/file hash workflow rows, #88 export-time audit hash chains, #89 deterministic reproducibility hashes, #90 per-item source provenance, #91 parser-confidence scoring, #92 validation-warning metadata, and #93 legal limitation statements. Case DB report exports also summarize #96 acquisition/write-blocker metadata with row hashes and an acquisition handoff manifest, #97 timezone validation, #98 clock-skew checks, and #99 contamination warnings. Treat these as release/report evidence packages; they still need acquisition notes, write-blocker records, source validation, and analyst sign-off for formal submission.

For A/B/C evidence review, pass three or more files to `compare`; the first path is treated as the baseline and each following file becomes a pairwise comparison row:

```bash
rapidtriage compare ./baseline.txt ./host-a.txt ./host-b.txt --label baseline --label host-a --label host-b --selection-rationale "Compare the same config across hosts" --review-note "Host A matches baseline" --review-note "Host B differs" --output compare.json
```

The compare JSON includes `compare_review_profile` with input inventory, comparison review queue, selection rationale, bounded review notes, and #52 blockers for persistent notes plus binary/image/SQLite/timeline-aware semantic diff. It also includes `compare_report_grade_validation_plan`, which gives a hashable ready/blocking checklist for hashes, source/diff locators, analyst rationale, notes, missing web three-pane review, semantic viewers, persistent notes, citation signoff, and trusted expected-diff evidence.

A row is `same` only when both SHA-256 hashes match. With `--no-hash`, equal lengths give `same-size-content-unverified` ("content not verified"); the bounded text diff still runs for text files, and differing lines make the row `different`.

## Processing Transparency

The console's 케이스 만들기 wizard asks for a mode (문서·부정 조사, 전체 처리, 침해사고, 복구) and lists the processing groups (처리 그룹) before a run starts. Clear the groups you do not need for a first look at large evidence. Copying files out of the evidence (파일 추출, under 고급 옵션) is off by default; 최대 추출 크기 and 최대 파일 수 limit it.

For long-running or repeated runs, use resume:

```bash
rapidtriage run ./case-root --mode hacking --output-dir ./case-run --read-only --resume
rapidtriage benchmark --output-dir ./bench-100k --file-count 100000 --resume
```

Each run writes `rapidtriage-run-fingerprint.json` and `rapidtriage-run-checkpoints.json` with #68/#70 `core_accuracy_gates`. The fingerprint includes path/size/mtime metadata, bounded per-file SHA-256 hashes (every run, up to 16 MB per file), the `evidence_identity` (input path, input kind, scanned root, image file size/mtime), an incremental reuse plan on resumed runs, `incremental-reuse-decision-manifest-v1`, and `incremental_indexing_report_grade_validation_plan` with validation-plan hash plus ready/blocking slot counts. Resume only reuses stage JSON when the previous fingerprint proves the same evidence and the same source bytes: a different evidence identity, a metadata-only fingerprint (older versions), a truncated scan, or a file above the hash cap disables whole-stage reuse, and Rapid records the reason in `safety.resume_disabled_reason`. Each stage output is also stamped with a `stage_reuse` key (evidence identity, input fingerprint, and the options that change that stage, e.g. `--max-file-count`, collector options, rules) and is rebuilt when the key differs. The #68 validation plan is deliberately conservative: it is evidence for bounded whole-stage reuse, not a claim that row-level content-complete incremental indexing is commercially validated.

Known-good hash feeds enter the `files` and `files-extract` stage keys by SHA-256 of their content, so revising a feed in place rebuilds those stages on `--resume`. `rapidtriage-run-audit.json` lists path, size and SHA-256 of every core output in its final form, including the per-kind artifact JSONL row files, `rapidtriage-indicators.json` and the closed `rapidtriage-run-plan.json` (written before the audit and not rewritten afterwards).

The run fingerprint covers the whole input root the artifact providers read (event logs, hives and other files outside a mode's narrower docs/files scan scope), so revising any of them makes `--resume` collect again. `rapidtriage-run-audit.json` lists every file in the output folder at audit time (case DB, run fingerprint, checkpoints, columnar sidecar/Parquet, derived analyses and the rest), except `rapidtriage-run-progress.json`, which is still updated afterwards, and the audit file itself. Its `provenance.options` records the effective settings, including `columnar_store`, `case_db`, `carve` and collector options. Under `tool_build`, the audit records the package source digest and the loaded Rust engines' files, hashes and versions. Each `native_engines` entry gives the selection (`selected`, with `fallback_reason` for selection-time fallback) and the observed execution (`executed`). E01 extraction records its runtime fallback reason. Prefetch XPRESS decoding and the streaming row writer (`row-pipeline`) also record runtime fallback counts by reason. A value the Rust row kernels decline (one outside the exact JSON shapes they reproduce) is written by the Python reference inside the Rust row writer and is not a fallback; only a kernel failure is. The shared memscan entry reports `segment_scan` and `prefetch_xpress` separately under `operations` and reports `mixed` when both engines were observed. A residue pass the Rust engine fails partway is redone from the start on Python and recorded only as that Python pass, with the failure as its fallback reason. An unobserved execution is `null`. Each known-good feed is recorded with its SHA-256 and archived under `rapidtriage-known-good-feeds/` in the output folder. `rapidtriage run ROOT --output-dir NEW --replay-audit OLD/rapidtriage-run-audit.json` re-runs with those settings, reading each feed and the rules file only when its bytes match the audited SHA-256 (archived copy first, then the original path); a revised feed stops the replay before it starts.

On `--resume`, `tool_build.native_engines` describes executions observed during the current run, except `mediascan`: its `executed` summarizes the `row_builds` of every surviving media row, reused rows included, and `executed_this_run` covers only this invocation's scans. For a reused artifact stage, `provenance.options.reused_decoder_history` maps its output name to the original provider's decoder observations, collection time, package digest and native build hash. A delta merge carries the contributing collections' histories when it retains prior rows. Counts describe those collections as a whole. Earlier outputs without this history are marked `unknown`. Replay compares the recorded decoder engines and builds for reused outputs with the current selection.

A run does not write inside the source folder: without `--output-dir` its output goes to a sibling `<folder>-rapidtriage-run-<mode>` directory (for a whole drive, to `runs` in the RapidTriage app data folder), and an `--output-dir` inside the source folder is rejected. `--allow-output-in-evidence` (API: `allow_output_in_evidence`) accepts such a folder for a run without `--read-only`; the run then changes the source folder. When a live system drive is the source, choose an `--output-dir` on another drive.

Before a run, `POST /api/run-output-check` with `{"root", "output_dir"?, "read_only"?, "mode"?}` returns the folder the run would use, its free space and `level`: `block` when it cannot be written or lies in the evidence (a run refuses to start for the same reason), `warn` when less than 2 GB or 2 % of a source folder's size (for an image file, its full size) is free, else `ok`. The check leaves no file behind.

Run summaries also include `resource_caps`, artifact scheduler metadata, and `processing.runtime_defensibility_profiles`. Artifact parsers are isolated per kind (#71), so one parser failure is recorded in that parser output instead of aborting the whole run. Set `--memory-cap-bytes` or `RAPIDTRIAGE_MEMORY_CAP_BYTES` to stop at safe stage boundaries when RSS exceeds the cap (#72). Source previews include #73 `viewer_sandbox` metadata showing that active content is not executed and previews are read-only/bounded. SQLite and Case DB search paths expose #74 FTS/index optimization metadata, while artifact stages expose #75 parallel scheduler assessment. The runtime profile intentionally keeps commercial blockers visible until trusted crash, RSS, no-exec preview, query-plan, scheduler, and large-case validation manifests exist.

For QC and large-image checks, use the commands below. They create reproducible records that a reviewer can attach to a case or a release:

```bash
rapidtriage e01-hash ./case.E01 --output-dir ./qc/e01-hash --json
rapidtriage known-answer-qc --manifest ./known-answer.json --trusted-manifest ./trusted-known-answer.json --output-dir ./qc/known-answer --json
rapidtriage sqlite-wal-preview ./History --output-dir ./qc/sqlite-wal --json
rapidtriage email-external-parse ./mailbox.pst --output-dir ./qc/email-external --json
```

`email-external-parse` reads PST/OST/MSG evidence with an external parser when the built-in reading is not enough. It runs `pffexport`, `readpst`, `msg-extractor`, or an explicit `--preferred-tool` when available, inventories exported files, and writes `email-external-parser.json` plus a Markdown report. The JSON records the source hash, tool availability matrix, selected tool path, command argv hash, stdout/stderr hashes, export inventory hash, validation checks, an `email-external-parser-evidence-manifest-v1` hash, and an `email-external-export-review-profile-v1`. The review profile parses exported EML/MBOX candidates within bounded caps, summarizes message headers/body previews/attachment counts/folder candidates, and emits source-viewer locators and row hashes so analysts can review extracted mail without claiming native PST/OST decoding. If the tool is missing or the parser fails, the command still writes blocker evidence instead of pretending the mailbox was decoded.

Use `--overwrite` only for intentionally repeated QC runs. It clears stale parser exports and SQLite WAL safe copies before writing fresh evidence, so a rerun does not keep old parser output as if it came from the current source.

When a `rapid-worker` binary is available, `worker-parse` can run it as a separate process and stage normalized `ArtifactRecordV1` rows without loading a whole evidence source into Python memory:

```bash
rapidtriage worker-parse ./mounted-case --kind file-inventory --output ./worker-artifacts.jsonl
rapidtriage case-db ./case.db --import-worker-jsonl ./worker-artifacts.jsonl --case-id CASE-001
rapidtriage case-search ./case.db --case-id CASE-001 -k PowerShell --source artifacts
```

This worker path is still an engineering foundation, not a replacement for the validated Python artifact collectors. Treat worker rows as validation-required until the corresponding Rust parser has known-answer fixtures and large-case performance evidence. To smoke-test the full worker-to-search path, run `python scripts/worker-case-db-smoke.py --output-dir ./worker-case-db-smoke`.

For high-volume review, paged API responses include both offsets and cursor tokens:

```text
pagination.next_cursor = offset:1000
```

Use the cursor on the next request to avoid keeping giant result arrays in the browser. Paged responses expose #78 pagination assessment metadata plus `pagination-cursor-manifest-v1` page-window IDs/manifest hashes and `pagination-cursor-report-grade-validation-plan-v1` ready/blocking slots, visible tables expose #79 bounded-DOM virtualization notices plus `ui-virtualization-manifest-v1` row-window IDs/manifest hashes and `ui-virtualization-report-grade-validation-plan-v1` ready/blocking slots, file scans report #77 bounded `duplicate_content_groups` plus a `duplicate-content-manifest-v1` not-suppressed analyst-review manifest, and repeated hash requests expose #76 in-process path/size/mtime hash-cache metadata. File scans and full web/API runs can also take analyst-supplied known-good hash feeds with `rapidtriage files ./case --known-good-hash-feed ./known-good.txt`, `rapidtriage run ./case --mode fraud --known-good-hash-feed ./known-good.txt`, or the console's 알려진 정상(known-good) 해시 목록 경로 field (고급 옵션); TXT/CSV/JSON feeds, ZIP archives containing those feeds, and NSRL RDS CSV/`NSRLFile.txt` exports are accepted. For repeatable cases, build a normalized local feed first with `rapidtriage known-good-index ./NSRLFile.txt --output known-good-index.json` or `rapidtriage known-good-index ./NSRL-RDS.zip --output known-good-index.json` and pass that JSON to `--known-good-hash-feed`. Matching rows are marked by default and only hidden when `--hide-known-good` / 알려진 정상 항목 숨기기 is explicitly enabled, with `known_good_suppression_profile`, `known_good_match.source_detail`, and `known_good_suppressed_candidates` preserved for review. Completed-run search can also hide those known-good file hits with `rapidtriage search ./rapidtriage-run -k password --hide-known-good` or the known-good 숨기기 checkbox in 검색 옵션; search outputs preserve `known_good_search_suppression_profile` so hidden counts stay auditable. Known-extension candidates also receive bounded magic-header checks, and PE/PDF/ZIP/SQLite/image/OLE/RAR/7z/GZIP extension mismatches are surfaced through `file_signature_profile` and `signature_mismatch_candidates`; the console's file list marks an extension mismatch on the row. Long-running web jobs expose #80 cancellation/retry assessment, `retry_lineage_profile`, `job-partial-output-policy-v1`, `cancellation-retry-manifest-v1` hashes, and `cancellation-retry-report-grade-validation-plan-v1` ready/blocking slots; running parser cancellation is still cooperative and stage-boundary limited.

Before running a large mounted image, use `collect-plan` to preview high-value Windows/macOS artifact locations without copying files or hashing the whole tree:

```bash
rapidtriage collect-plan ./mounted-case --profile intrusion --output collect-plan.json
rapidtriage collect-plan ./mounted-case --profile full --json
```

If the plan looks right and you want a bounded KAPE-style package, run `collect-export`. It writes a manifest first by default; add `--copy` only when you intentionally want files copied into `OUTPUT_DIR/evidence`:

```bash
rapidtriage collect-export ./mounted-case ./case-export --profile intrusion
rapidtriage collect-export ./mounted-case ./case-export --profile intrusion --copy
rapidtriage run ./case-export/evidence --mode hacking --read-only
```

The export log records source path, destination path, SHA256, size, modified time, copied/skipped status, and failure reason. Very broad directories such as whole user profile roots are treated as inventory-only targets so a single click does not accidentally copy a huge profile tree.

Profiles:

- `intrusion`: account usage, event logs, execution, persistence, and remote-access leads.
- `windows-core`: Windows EVTX, registry/user hives, browser paths, execution, persistence, remote access, filesystem timeline, and sync folders.
- `macos-core`: macOS users, Safari/Chromium/Firefox history, quarantine, LaunchAgents/Daemons, Trash, shell history, and iCloud-style folders.
- `browser-history`: browser and cloud/sync paths for web-activity-heavy review.
- `filesystem-timeline`: MFT/USN/Recycle Bin and macOS Trash targets.
- `full`: all built-in collection targets.

Treat missing targets as a review cue, not automatically as absence of activity. A mounted image may use different drive layouts, language-specific profile names, or parser-export folders outside the default `analysis` directory.

After a run, the console lists problems under 처리 문제 (stage 처리) and 분석 못 한 데이터 (stage 접수), and the generated Markdown report includes a processing transparency section. Check them for zero-row parsers, read-only extraction skips, missing source paths, existing destinations, and max-file or max-size caps before treating the run as complete.

Skipped text extraction is reported too. If a very large PDF/log/mailbox or corrupt Office/PDF file cannot be safely converted to text, Rapid keeps searching the remaining documents and records `extraction_errors[]`; the console's document list shows 추출 오류 on those rows. Completed-run Search imports those same warnings into `documents.errors[]` in its JSON. Treat this and OCR warnings as "search was partial for these files" and use source-viewer byte-window search or a dedicated parser before concluding that a keyword is absent.

## Windows System Artifacts

On mounted or exported Windows evidence, Rapid now collects high-value system artifacts in addition to browser/recent-file data.

Browser and AI usage workflow:

- Browser rows normalize Chrome/Edge/Brave/Firefox history and downloads into profile-scoped history/download lists, internet usage pivots, AI service visit rows, bounded unified timeline rows, #20 `forensic_review`, and `browser_analyst_review_profile`. Chromium and Firefox are supported on Windows and macOS through local profile databases; Safari history is supported on macOS, and Safari downloads are correlated from LaunchServices `QuarantineEventsV2` when present. Treat Safari cache/session/deleted-state parity as validation-gated.
- Chromium-family cache, session, extension, sync, cookie, credential, Local Storage, and IndexedDB paths are inventoried as review candidates with file counts, total bytes, bounded sample hashes, sensitivity flags, #19 `forensic_review`, `browser_analyst_review_profile`, and strict legal/privacy warnings. #42 rows include `browser_secret_report_grade_validation_plan`, which separates ready evidence such as redaction, no raw serialization, authority manifests, and source-viewer locators from blockers such as lawful authority, controlled reveal audit, DPAPI/keychain known answers, browser-version corpus, RBAC reveal enforcement, trusted diff, and independent review. Rapid does not decrypt cookies, passwords, tokens, or raw session secrets.
- `WebCacheV01.dat` is surfaced as `webcachev01-ese-file` with ESE header metadata, bounded URL/domain/path string pivots, `ese_page_map` page-local marker candidates, and a `webcachev01_review_profile` for the right-side detail pane. Treat these values as browser/WebView review pivots only until a WebCache ESE row/container/deleted-state decoder or trusted-parser diff confirms visit/cache/cookie semantics.
- BITS transfer stores are surfaced as `bits-qmgr-transfer-candidate` rows. If `qmgr.db` is SQLite-like, Rapid also emits bounded `bits-qmgr-sqlite-job-candidate` rows with table/rowid locators, URL/path/owner/state/job candidates, and row hashes so reviewers can jump from the GUI to the source SQLite context. Treat these rows as schema-guided transfer candidates until a BITS parser confirms job state, owner, retry history, and timestamps.
- Desktop cloud sync clients (OneDrive, Dropbox, Google Drive, 네이버 MYBOX, iCloud for Windows) are parsed by the dedicated `cloud-sync` provider into `cloud-sync-account`, `cloud-sync-file`, `cloud-sync-event`, and `cloud-sync-inventory` rows; see "Cloud sync client workflow" below. The browser collector still emits the older `desktop-cloud-sync-db` / `desktop-cloud-sync-row-candidate` rows (웹·브라우저 › 클라우드 저장소 동기화) as bounded SQLite row candidates with `cloud_sync_row_review_profile`; prefer the `cloud-sync` rows for account, sync-root, file-state, and upload/delete event review, and pivot to file-system timelines before alleging upload/delete/share behavior.
- AI conversation candidates are recovered from browser storage as review-only snippets. Rows include service labels, question/answer direction, source storage kind, profile-relative path, source hashes, offset candidates, transcript pairing confidence, completeness score, orphan counts, validation checks, #21 `forensic_review`, and `ai_transcript_analyst_review_profile`. Validate against raw source files or service exports before reporting prompt/answer content; the review profile explicitly warns that these rows are not complete service-side transcripts.
- Local LLM traces are surfaced by `generic-documents` as `local-llm-artifact` and `local-llm-prompt-candidate` rows for Ollama, LM Studio, GPT4All, and local model/config/log/database paths. Prompt candidates are bounded text fragments or SQLite rows with `local_llm_review_profile`, content hashes, direction hints, and legal/report blockers; treat them as local-use pivots until app-version fixtures and conversation pairing validate the source.
- Desktop AI app stores are inventoried by `generic-documents` as `desktop-ai-app-artifact` rows when ChatGPT/OpenAI, Copilot, Claude, Gemini, or Perplexity app/cache paths contain SQLite, JSON, LevelDB, log, or metadata files. SQLite candidates are opened read-only to list bounded tables, row counts, and message-table candidates; message-like tables now emit `desktop-ai-conversation-candidate` rows with role/direction, timestamp, conversation-id hints, content hashes, and `desktop_ai_conversation_review_profile`. Treat prompt/answer content as local-row candidates until app-version schema fixtures, thread pairing, and service-export diffs validate completeness.
- Mobile vendor/iOS/Android rows include compact analyst review cards for the GUI: `mobile_analyst_review_profile` on Cellebrite/XRY/GrayKey/AXIOM-style rows and iOS backup/keychain rows, and `android_analyst_review_profile` on APK/app-data rows. Vendor export imports now include `mobile-location`, `mobile-health`, and `mobile-screen-time` rows with map/health/screen-time review profiles for alibi and device-use triage. These cards preserve source hashes, viewer locators, primary pivots, trusted-tool diff targets, "not proof of" warnings, and report blockers so reviewers can decide what to correlate before selecting evidence for a report.
- Email and cloud rows use the same review-card model. `email_analyst_review_profile`, `cloud_analyst_review_profile`, and `cloud_api_analyst_review_profile` are designed for the right-side preview/detail pane: they show the source hash, citation manifest, primary pivots, trusted-parser/provider diff targets, legal/privilege/scope questions, and clear non-claims before the analyst marks the row as evidence. Email rows also include `email_report_grade_validation_plan`, which separates ready pivots such as source hash, row citation, thread/participant profile, bounded MAPI inventory boundary, source viewer locator, hash-only body policy, and attachment locator from blockers such as trusted mailbox diff, native MAPI/deleted-item validation, auth/crypto validation, privilege review, and independent signoff.
- Search analysis results include `analysis_analyst_review_profile`, which is the overview card for cluster/entity/graph/timeline/workbook/dedup review. Use it to decide where to start, then open the underlying source rows before adding anything to the report.

Use:

```bash
rapidtriage artifacts ./mounted-case --kind browser --output browser.json
```

Event log workflow:

- Native `.evtx` files are inventoried with source hashes and parser guidance; recoverable binary record headers also emit partial `eventlog-event` rows with record ID, timestamp, record SHA256, record-size integrity checks, sequence-gap hints, extracted UTF-16 strings, first-pass BinXML token scans, inline scalar decoding for common String/ANSI/integer/bool/GUID/SID/FILETIME/SYSTIME/binary values, bounded nested `BinXmlType` payload parsing with `evtx-nested-binxml-value-v1` hashes/previews/field maps, best-effort CDATA/character-reference/entity-reference/processing-instruction token capture, TemplateInstance IDs, TemplateInstance value spec/value decoding, substitution value fields, promoted `Event/System`, ordered duplicate-preserving `EventData` sequences, grouped EventData values by name, and `UserData` fields, rendered previews where possible, channel/provider/computer/command/IP/user SID candidates, explicit `evtx_binxml_status`, `evtx_recovery_context`, and suspicious-term flags. Native `eventlog-chunk` rows expose chunk bounds, slack offsets, and checksum observations to help review deleted/corrupt candidates. Treat native rows as triage pivots unless an EVTX-capable export validates complete provider message rendering.
- XML/JSON/JSONL/CSV exports from EVTX-oriented tools such as EvtxECmd, Hayabusa, Chainsaw, and Velociraptor are normalized into event rows.
- Event rows include `event_message` and `message_rendering` provenance. Exported/rendered messages are preserved when present; native EVTX rows can use built-in high-value fallback templates for common Security, PowerShell, and log-clear events. The collector also auto-discovers bounded case-local provider catalogs: `.man` files, plus JSON/XML files with message-catalog/provider-manifest naming hints. Use `--eventlog-message-catalog` when you need to supplement or override discovered entries with a curated JSON catalog or Windows Event Manifest XML (`.man`/`.xml`) string table. Catalog templates support named `{Field}` placeholders and Windows-style positional `%1`, `%2` placeholders using ordered EventData/TemplateValue values, and manifest `valueMap`/`bitMap` labels are applied with raw values preserved in `used_fields`. Native fallback messages are marked validation-required until provider message resources or trusted-tool rendered-message diffs are resolved.
- Slack/deleted/corrupt EVTX recovery is cautious by design. Parseable rows can be labeled `slack-or-deleted-record-candidate` when chunk free-space metadata supports that interpretation, and invalid record headers emit `eventlog-record-candidate` rows with offsets, size checks, confidence, and `do-not-report-without-validation` caution labels. Both parseable slack/deleted rows and corrupt candidates can carry `evtx_recovery_report_citation_manifest`, which preserves source hash, record offset/size/hash, chunk/free-space context, candidate class, required independent checks, reportability blockers, and a stable manifest hash for reviewer handoff without treating recovered records as final proof.
- Important Event IDs and provider families such as logons, failed logons, privileged logons, process creation, scheduled task creation, service installation, log clearing, PowerShell script blocks, RDP sessions, WMI, Defender, Firewall, USB/device, WLAN AutoConfig, PrintService, BITS Client, share access, and Sysmon events are categorized with `event_family`, `channel_family`, `event_tags`, parser confidence, source hashes, and triage recommendations. Provider-specific pivots expose `device_instance_id`, `ssid`/`interface_guid`, `document_name`/`printer_name`, and BITS `job_id`/`remote_name`/`local_file` fields so GUI reviewers can jump from EventLog evidence to USBSTOR/MountedDevices/SetupAPI, WLAN profile XML/NetworkList, SPL/SHD spool files, and qmgr stores. Each event row also emits `event_semantics_profile`, which gives analyst-facing severity, review questions, primary pivots, populated source field values, correlation targets such as Prefetch/Amcache/MFT/USN/Defender/TaskCache, risk tags, and validation requirements so the GUI/search/report workflow can explain what to check next without treating a native EVTX row as final testimony.
- Rapid also emits built-in `eventlog-detection` rows for first-pass triage of log clearing, encoded PowerShell, RDP logons/sessions, privileged logons, services, tasks, account changes, group membership changes, suspicious process commands, Defender detections, WMI activity, VSC deletion commands, and Sysmon network/DNS/registry/image-load events.
- `eventlog-summary` rows aggregate large exports by Event ID, event family, category, channel family, channel, user, source IP, process name, parser status, reportability, suspicious term, detection level, detection rule, native EVTX integrity, native sequence status, native channel-hint source, and native BinXML status, with high-risk event samples and EventRecordID gap hints for review triage.

Use:

```bash
rapidtriage artifacts ./mounted-case --kind eventlog --output eventlog.json
rapidtriage artifacts ./evtx-tool-output --kind eventlog --output eventlog-import.json
```

OS/account workflow:

- User profile directories are inventoried.
- `.reg` exports can provide computer name, timezone, ProfileList SID, admin-group hints, current control set, service configuration, mounted devices, SECURITY/LSA sensitive locations, privilege assignments, last boot/shutdown timestamps, exported group membership hints, and exported account lifecycle fields such as created time, last logon, password-last-set, disabled, and admin hints. Account lifecycle rows now include an `account_security_context` that links builtin group SID candidates to inherited privilege assignments, plus #6 `core_accuracy_gates` so RID/name/SID, UAC, group membership, privilege attribution, stable `sam_security_system_row_manifest` hashes, and secret-redaction coverage is visible before report selection. Trusted SAM/SECURITY/SYSTEM diffs also expose required-field coverage and stay blocked when account/group/privilege/secret rows are missing the fields needed for a defensible comparison.
- Native `SAM` hives emit bounded `windows-sam-account-candidate` rows for account-name and RID key candidates plus `windows-sam-group-candidate` rows for likely group/alias keys with source hashes, offsets, and last-write hints. Treat these as review pivots; full F/V account attributes and native alias-member reconstruction still need validation with a dedicated SAM parser before final testimony.
- Service, mounted-device, LSA-sensitive-location, privilege-assignment, and group-membership rows are emitted separately so analysts can review persistence, device history, permission risk, and exported group membership hints without opening raw registry text first. Group rows expose builtin SID candidates where known, and privilege rows expose assigned principal hints for builtin aliases. SECURITY/LSA secret values are hashed and described with metadata only; Rapid does not decrypt secrets.
- `windows-registry` summarizes Run-key persistence values, suspicious command/value hints, and USBSTOR device metadata from `.reg` exports. It also inventories native hive candidates such as `NTUSER.DAT`, `UsrClass.dat`, `SYSTEM`, and `SOFTWARE` with source hashes, `regf` header fields, sequence/dirty hints, last-write timestamp, bounded string pivots, hbin-aware `nk`/`vk` hive cell candidates, best-effort `registry-key-tree-node` rows, separate deleted/free-cell candidate rows, key-specific `registry-key-recovery-candidate` rows, and value-specific `registry-value-recovery-candidate` rows for review. NTUSER/UsrClass user-hive activity pivots are promoted as `registry-user-activity` rows for UserAssist, TypedURLs/TypedPaths, RecentDocs, Run/RunOnce, Explorer/MRU, ShellBags, MountPoints2, Network, and ComDlg32/OpenSavePidlMRU review. Key-tree, deleted/free-cell, and user-activity rows include `registry_analyst_review_profile` so the GUI can show severity, review questions, primary pivots, populated source values, correlation targets, transaction-log status, validation requirements, and commercial blockers next to the raw source/citation. Key-tree and recovery rows also expose `registry_report_citation_manifest_hash`; recovery rows additionally expose `registry_recovery_identity_profile`, allocator hashes, and recovery identity hashes so a reviewer can confirm exactly which free/deleted cell candidate was compared. Trusted registry diffs compare key-tree cell offset, parent offset, subkey/value ownership, last-write time, root reachability, backlink consistency, and deleted-cell signature/size/allocation/name/data/parent/hash coverage rather than only final path strings.

Use:

```bash
rapidtriage artifacts ./mounted-case --kind windows-os-account --output os-account.json
rapidtriage artifacts ./registry-exports --kind windows-registry --output registry.json
```

Recent/LNK workflow:

- Recent shortcut rows parse Shell Link metadata when available, including target path, working directory, command-line arguments, target timestamps, link flags, file attributes, source hashes, and embedded path pivots. Each parsed shortcut now includes `lnk_analyst_review_profile` so the GUI/report flow can show target/working-directory/tracker pivots, "not proof of" caveats, LECmd diff blockers, and ShellBags/MFT/USN correlation targets beside the row.
- Jump List files are inventoried as automatic/custom destination containers; recoverable OLE/CFB streams are listed, and embedded Shell Link records are promoted into destination rows with stream provenance, stream hashes, target paths, working directories, target timestamps, link flags, and offsets. Automatic Jump Lists also expose bounded DestList header/entry metadata candidates with validation checks, `jumplist_analyst_review_profile`, analyst pivots, ShellBags/MFT/USN/Windows Search correlation targets, and explicit commercial blockers when full OS-version-specific field decoding is not yet report-grade. When stream parsing is not possible, Rapid falls back to embedded path extraction for search triage.

Remote access workflow:

- `windows-remote-access` extracts RDP connection files, including full address, username hint, gateway host, and modified time.
- Terminal Server Client cache files are inventoried with hashes, timestamps, and bounded PNG/JPEG/BMP/DIB thumbnail signature pivots so analysts can preserve and review RDP thumbnail/cache evidence without forcing heavy decoding up front.
- Exported Terminal Server Client registry keys are normalized into `rdp-destination` rows for quick destination pivots.
- Third-party remote-control traces for AnyDesk, TeamViewer, RustDesk, and Chrome Remote Desktop are also surfaced in the remote-access workflow as `third-party-remote-control-artifact` rows with product tags, bounded string samples, URL/IP pivots, `remote_control_session_profile`, session candidates, remote ID candidates, file-transfer indicators, risk flags, hashes, and explicit report-grade blockers for missing product-specific state validation.

Desktop messenger workflow:

- `windows-messenger` (`rapidtriage/artifacts/windows/messenger/`) looks for Microsoft Teams (classic and the new WebView2 client), Slack, Discord, Telegram Desktop, WhatsApp Desktop, Skype, LINE, WeChat, and Zoom under every user profile and emits `chat-message`, `chat-attachment`, `chat-contact`, one `chat-app-inventory` row per app folder, and `chat-parse-error` rows for stores it could not read (the collect continues).
- Every row carries `recovery_method` (`sqlite-table`, `carved`, `app-file-store`, `text-log`, `filesystem-inventory`), `parser_version`, `source_path`, and `source_offset`. LevelDB (IndexedDB / Local Storage) stores are read by a bounded pure-Python reader (`rapidtriage/artifacts/windows/leveldb.py`: `.log` batches, `.ldb` blocks with Snappy) and message/attachment/contact candidates are carved from V8-serialized key/value runs and JSON fragments (`recovery_method=carved`, `confidence=low`); duplicates across `.log`/`.ldb` copies are merged (`duplicate_count`). A value whose key has a newer LevelDB deletion tombstone is marked `deleted_state=deleted`.
- Telegram Desktop `tdata`, WeChat `Msg\*.db` (SQLCipher), LINE PC, the new WhatsApp client's session DBs, and Zoom `*.enc.db` are encrypted: they are inventoried (size, header, hash, account-folder candidates) with a Korean `reason_ko`, never decrypted. Files the apps saved (Telegram `Downloads\Telegram Desktop`, WeChat `FileStorage\File`) are listed as `chat-attachment` rows with SHA-256 within the byte cap.
- The console shows the rows under 메신저·메일 › 데스크톱 메신저(Windows); `messenger.external_file_transfer` (B) flags outgoing attachments to an external domain or an unregistered contact, and `messenger.late_night_burst` groups desktop rows per app store.
- In the console the 데스크톱 메신저 group has one child node per app that produced rows (for example Teams, Slack, Discord), so a reviewer can open a single app without filtering by hand. 대화 보기 is available on these `windows-messenger` nodes: messages are grouped by conversation and shown as bubbles. The 방향 column shows 발신 (`outgoing`), 수신 (`incoming`), or 불명 (`unknown`); 불명 means the store did not identify the account owner (for example files an app saved without recording who sent them), not that the message was hidden.

KakaoTalk PC and Outlook mailbox workflow (R2 M2):

- `kakaotalk-windows` now adds 메시지 (`kakaotalk-message`) and 공유 사진 (`kakaotalk-shared-picture`) nodes next to the registry/candidate rows. Chat databases (`chatLogs_*.edb`) are decrypted only with key material recovered from the same evidence (registry `DeviceInfo` plus user-ID candidates, stored pragma values, PK strings from collected memory dumps) or supplied by the operator through the `RAPIDTRIAGE_KAKAO_*` variables of `kakaotalk-decrypt`. Every candidate key is a deterministic derivation checked against the SQLite header of the first page; there is no password cracking or key brute force.
- The 복호 상태 node (`kakaotalk-app-inventory`, one row per profile) explains the outcome in `decryption_status` and the Korean `reason`: `decrypted` (복호 완료), `no-chat-database` (traces exist but no `chatLogs_*.edb` in the evidence), `no-key-material` (user ID plus DeviceInfo or pragma not recovered), `key-mismatch` (no candidate matched the header; post-2025-08 SQLCipher stores need the key from a running process), `size-cap` (key matched but the database exceeds the decrypt cap), or `error`. An empty 메시지 node therefore means "read the 복호 상태 reason", not "no conversations". Decrypted message rows show 방향 as 발신/수신 when the user ID matches and carry `validation_required=true`.
- Outlook PST/OST rows appear under the 이메일 group with children 메일(메시지) (`email-message`), 메일 첨부 (`email-attachment`), 연락처 (`contact`), 일정(약속) (`calendar-event`), and 메일함 문자열(PST/OST) (the bounded `email-mailbox` string inventory of a file that could not be read). Standalone `.ics` files are parsed in pure Python into `calendar-event` rows without any external tool.
- PST/OST files are read by the built-in reader; nothing has to be installed. Each file also gets one `email-container-inventory` row with `status` `normalized`, `failed` or `blocked` (not a PST/OST file), the reader, the format version, the counts, and what was damaged. Set `RAPIDTRIAGE_EMAIL_EXTERNAL_TOOLS=1` before starting the run to read them with an installed libpff `pffexport` or libpst `readpst` instead. A row opens as a mail in the viewer, and its path (`mail.pst::folder/0x200024`) names the folder and the node id for checking in another tool.

Browser cache and upload candidate workflow (R2 M3):

- 웹·브라우저 › 캐시 항목 lists `browser-cache-entry` rows decoded from Chromium Simple Cache, blockfile (`index` + `data_N` + `f_*`), and Service Worker CacheStorage: URL, host, method, status, Content-Type, size, response time, and body SHA-256. Cache bodies are never stored; only size, hashes, and a magic-byte type label are kept, within entry and body-read caps.
- 레거시 Edge/IE(WebCache) shows `WebCacheV01.dat` container rows mapped onto the existing browser types (History/MSHist as 방문 기록, Content as 캐시, Cookies as 쿠키, iedownload as 다운로드). The node is a server-side filter on `browser=ie-edge-legacy`, so paging and counts cover only these rows. The native ESE reader does not replay the transaction log, so a dirty database can miss its newest rows.
- 웹메일·웹하드 업로드 후보 lists `web-upload-candidate` rows: cache-entry or history URLs that match the webmail, webhard, and file-sharing patterns in `rapidtriage/artifacts/windows/web_upload_patterns.yaml` (each pattern has a `strength` and cited sources; a POST cache entry raises the strength one step). A candidate shows that an upload page or endpoint was reached, not which file left the system; confirm the file with other evidence.

Cloud sync client workflow (R2 M4):

- The `cloud-sync` provider reads OneDrive (settings `.ini`, `SyncEngineDatabase.db`, `.odl` logs), Dropbox (`info.json`, `host.db`; encrypted `.dbx` stores are inventoried only), Google Drive for desktop (DriveFS metadata/mirror databases, legacy Backup and Sync databases and its `sync_log.log`), 네이버 MYBOX (path signature and SQLite table inventory), and iCloud for Windows (path signature, `iCloudDrive` as sync root). Sources are read-only and bounded; a corrupt source becomes a `source_errors` entry on its client's inventory row and the run continues.
- The console groups the rows under 클라우드: 동기화 계정·폴더 (`cloud-sync-account`: client, account, tenant, sync roots), 동기화 파일 (`cloud-sync-file`: item path, state, size, cloud modified time, shared flag), 동기화 이벤트 (`cloud-sync-event`: upload/download/delete/rename/share with time, path, size, actor), and 동기화 클라이언트 인벤토리 (`cloud-sync-inventory`: one row per client instance with files, tables, encrypted stores, and reasons). A client seen only through Prefetch gets an `executable-trace-only` inventory row: the client ran, but its data is not in the input.
- The vendors do not document their database and log columns, so these rows are review leads; check the client version and account scope before reporting an upload or deletion.

Execution and filesystem workflow:

- `windows-execution` imports Amcache/ShimCache/UserAssist/BAM-style `.reg` exports, scans native `Amcache.hve` and bounded native SYSTEM-hive ShimCache/BAM/DAM string pivots, and imports PowerShell console history. Amcache, ShimCache, BAM/DAM, and SRUM rows expose #7~#10 `core_accuracy_gates` showing which required validation checks are satisfied and which commercial-grade blockers remain. Amcache rows additionally emit `amcache_schema_version_profile` and a stable `amcache_row_manifest_hash` so GUI/report workflows can cite the schema hint, source locator, normalized path/hash identity, timestamp semantics, required trusted-diff fields, and reportability blockers. ShimCache rows additionally emit `shimcache_layout_profile`, `shimcache_row_manifest_hash`, source-viewer locators, cache-order/source-offset identity, OS-build layout blockers, and a fixed not-proof-of-execution caveat, so reviewers can pivot on program-presence/order evidence without calling it execution proof. BAM/DAM rows additionally emit `bam_dam_row_manifest_hash`, ControlSet/source-key/source-offset identity, SID/device path/timestamp semantics, and correlation-before-testimony blockers so recent-execution pivots stay source-verifiable. SRUM rows additionally emit `srum_report_citation_manifest_hash`, source-format/counter/timestamp semantics, network profile/interface pivots, and mandatory SRUM caveat coverage so usage rows and native candidates stay source-verifiable. They also emit `execution_analyst_review_profile` so the reviewer sees severity, "not proof of" caveats, primary pivots, populated source values, and the exact artifacts to correlate before reporting.
- `windows-execution-summary` groups execution-related signals by executable path or command subject so the analyst can pivot from one program to all related BAM/UserAssist/ShimCache/PowerShell rows.
- `windows-prefetch` parses SCCA Prefetch headers for executable hints, version-specific common-layout metadata, best-effort run counts, last run timestamps, run-count/last-run validation checks, referenced path pivots, bounded volume/file-reference candidates, and separate `prefetch-reference` rows. Rows include `prefetch_analyst_review_profile`, which tells the reviewer which executable/run-count/last-run/path pivots are populated, which Amcache/MFT/USN/SRUM correlations should be checked, and why Prefetch alone is not standalone execution attribution. Treat these as triage leads: Rapid now records explicit commercial blockers where full file metrics, authoritative volume tables, trace chains, directory sections, MFT file references, or validation corpus coverage are incomplete.
- SRUM CSV/JSON/JSONL/NDJSON exports from trusted tools can be imported as app resource or network usage rows with bytes totals, interface/profile, energy, user, timestamp, source hashes, and stable citation manifest hashes. `SRUDB.dat` is also preserved with ESE header/page-size and native validation metadata, bounded string/path/URL pivots, native `srum-database-pivot` rows, `srum-table-candidate` rows, and bounded `srum-row-candidate` string-cluster rows for app/network/energy/user review. SRUM manifests preserve source format, table/app identity, counter/timestamp semantics, network profile/interface pivots, source offset or row-cluster locator, and a semantics warning. Treat native SRUDB candidates as validation-required until a dedicated SRUM/ESE parser confirms tables, counters, timestamps, page checksums, and tagged-column rows.
- `windows-search-index` reads the mails Windows Search indexed (`email-message` and `email-attachment` rows, `recovery_method: search-index`) from `Windows.edb` and the Windows 11 `Windows.db`; such a mail may no longer be in the mailbox, and only the beginning of its body is stored. It also inventories `Windows.edb` with ESE header metadata, bounded string/path/URL/content pivots, native validation metadata, explicit validation blockers, separate `windows-search-edb-pivot`, `windows-search-edb-page-candidate`, and `windows-search-edb-table-candidate` rows, and correlated `windows-search-edb-row-candidate` rows that pair path/URL/content strings for review while clearly marking timestamp/deleted-state gaps. Page candidates preserve ESE page index, byte offset, page SHA256, page-local table marker hits, and page-local path/URL/content/risk strings so reviewers can jump back to a stable source location. Rows now include `windows_edb_report_citation_manifest_hash`, `edb_semantics_warning`, `windows_edb_trusted_diff_contract`, and `windows_search_analyst_review_profile` so the UI can show not-proof-of warnings, stable citation hashes, trusted-diff requirements, source pivots, and MFT/USN/browser/document correlation targets beside each hit. It also imports Windows Search CSV/JSON exports so indexed filenames, paths, URLs, titles, and content snippets can be searched alongside documents and artifacts.
- `kakaotalk-windows` is a PC KakaoTalk triage view that follows the same style used by commercial tools: it inventories KakaoTalk application `.edb`/`.db`/`.dat` stores first, preserves DB/WAL/SHM/copy hashes, labels likely roles such as chat log, chat list, profile, contact, media, login state, and post-BigBang adjacent indexes, then checks `Windows.edb`, Registry exports/native hives, and memory dumps together. It emits KakaoTalk source candidates with source hash, source family, matched term, path/URL/process/chat-store classification, ESE page hash/offset where available, and privacy/legal warnings. Use it to find and preserve KakaoTalk install/profile/chat-store/process traces, not as final decrypted message testimony.
- `kakaotalk-macos` adds the MacBook-side KakaoTalk triage path. It scans known macOS sandbox/application-support roots such as `~/Library/Containers/com.kakao.KakaoTalkMac*/Data` and `~/Library/Application Support/Kakao*`, inventories `.db`/`.sqlite`/`.sqlite3`/`.edb`/`.dat` candidates plus extensionless 78-character hash-named store files, preserves source hashes and WAL/SHM companions, tests whether each DB opens as plain SQLite, and records table names, row counts, schema samples, message-table candidates, and estimated message-row counts without exporting message text. If a DB does not expose a SQLite header, Rapid now tries the public Mac KakaoTalk SQLCipher workflow: collect plist `AlertKakaoIDsList`/revision/user-directory evidence, derive candidate DB names and keys from `IOPlatformUUID + UserID`, and run `sqlcipher` in read-only mode with compatibility 3/4. Raw UserID/key values are not written to JSON; only hashes, match counts, and schema/count evidence are recorded. If UserID cannot be recovered automatically, set `RAPIDTRIAGE_KAKAO_MAC_USER_ID` or `RAPIDTRIAGE_KAKAO_MAC_USER_IDS`; for mounted images set `RAPIDTRIAGE_KAKAO_MAC_UUID` to the source Mac `IOPlatformUUID`. The optional `RAPIDTRIAGE_KAKAO_MAC_SHA512_BRUTE_MAX` gate enables bounded UserID recovery from the 40-hex user-directory SHA512 slice, but keep it off for normal large case scans unless you intentionally budget the brute-force time. Use `rapidtriage artifacts ./mounted-mac-or-home --kind kakaotalk-macos --output kakaotalk-macos.json` to check whether Mac KakaoTalk DB analysis is possible on the current case. When an authorized reviewer needs usable outputs, run `rapidtriage kakaotalk-macos-report ./mounted-mac-or-home --output-dir ./kakao-mac-report`; it writes summary/report JSON, messages/rooms/media CSVs, an audit sidecar, and a static no-script HTML viewer. Message text stays redacted by default; add `--include-message-text` only for authorized review exports. Room/user context tables are exported up to `--max-context-rows` per table, and any truncation is shown in CLI output, `summary.context_limit_reached`, `context_row_coverage[]`, and the HTML viewer warning panel so large KakaoTalk cases do not fail silently. If the UserID was recovered by a separate authorized helper, pass it through a protected file with `--user-id-file ./uid.txt` so the raw value is read in memory rather than typed into the command line.
- For legacy Windows KakaoTalk research workflows, the collector also records decryption-readiness metadata: whether an app DB looks like an encrypted/custom store rather than plain SQLite, whether its size is aligned to 4096-byte pages, whether a successful authorized decoder should produce a `SQLite format 3` header, whether `DeviceInfo` context candidates such as `sys_uuid`, `hdd_model`, and `hdd_serial` are present in registry exports or native hives, and whether registry account identifier candidates such as `talk_user_id`, `tuid`, `uuid`, or `dev_id` exist. Sensitive device/account identifiers are redacted and hashed. Rapid does not ship or extract a proprietary KakaoTalk application key and does not attempt message decryption by default.
- `kakaotalk-decrypt` is a separate authorization-gated command for Windows KakaoTalk `chatLogs_*.edb` files. It accepts direct `--key-hex/--iv-hex`, `--pragma/--user-id`, or the research workflow `DeviceInfo + pragma-key + userId` material. Prefer environment variables such as `RAPIDTRIAGE_KAKAO_KEY_HEX`/`RAPIDTRIAGE_KAKAO_IV_HEX`, `RAPIDTRIAGE_KAKAO_PRAGMA`/`RAPIDTRIAGE_KAKAO_USER_ID`, or `RAPIDTRIAGE_KAKAO_PRAGMA_KEY_HEX` plus `RAPIDTRIAGE_KAKAO_USER_ID` to avoid shell history. When using the DeviceInfo workflow, Rapid can read `sys_uuid`, `hdd_model`, and `hdd_serial` from `NTUSER.DAT`, derives multiple research-backed pragma variants from the externally supplied pragma-key, then derives DB key/IV from pragma+userId. If exactly one high-confidence userId is found, it can use it internally; if multiple candidates exist, it tries candidate-derived keys and accepts only the one that produces the expected SQLite header. It decrypts 4096-byte AES-CBC pages, confirms the `SQLite format 3` header, opens the decrypted DB read-only, identifies message-table candidates, counts rows, and only includes bounded message previews when `--include-message-preview` is explicitly set. Without complete authorized material it still reports the chat DB count and which material is missing.
- `scripts/kakaotalk_zip_to_report.py` is the operator-facing PC KakaoTalk report wrapper. It accepts ZIP, extracted folders, and single evidence files such as `NTUSER.DAT` or `DMG` inputs; non-ZIP archives are accepted as evidence metadata with a clear "extract first" note. ZIP extraction rejects path traversal, symbolic links, oversized members, excessive total uncompressed size, and suspicious compression ratios. The report writes `kakaotalk_summary.json`, room/message/media CSVs, and `kakaotalk_database_counts.csv` so analysts can distinguish `raw_recovered_message_row_count` from `visible_message_count`. This matters on large cases because a DB can be opened and counted even when the bounded viewer/CSV only shows the displayable subset.
- Mobile/vendor KakaoTalk rows now include `kakaotalk_report_grade_validation_plan`. The plan shows what is internally ready for review, such as source hashing, row citation, message-pivot normalization, BigBang compatibility classification, hash-only text policy, and source-viewer locator, and what still blocks report-grade testimony, such as trusted KakaoTalk export/native DB diff, post-BigBang known-answer corpus, schema-version map, encrypted-store authority, deleted/read-state validation, attachment byte validation, and independent review. Treat the row as a searchable/reviewable KakaoTalk pivot until those blocking slots are attached.
- Mobile/vendor WhatsApp rows now include `whatsapp_report_grade_validation_plan`. The plan separates ready review pivots, such as source export/msgstore integrity, row citation, message/JID/media normalization, msgstore inventory boundary, crypt/export strategy classification, hash-only text policy, and source-viewer locator, from blockers such as trusted WhatsApp export/native DB diff, lawful crypt-key authority workflow, msgstore/wa.db schema corpus, deleted-row corpus, contact/call/media recovery validation, timezone/ack/read-state semantics, attachment byte validation, and independent review. Treat WhatsApp rows as authorized export/msgstore triage until those slots are satisfied.
- Mobile/vendor Telegram rows now include `telegram_report_grade_validation_plan`. The plan separates ready review pivots, such as source export/cache/database integrity, row citation, message/account/dialog/media normalization, DB/cache inventory boundary, export/cache strategy classification, hash-only text policy, and source-viewer locator, from blockers such as trusted Telegram export/native DB diff, lawful local-store decryption authority workflow, export schema-version corpus, account/dialog/peer attribution corpus, secret/edited/deleted semantics validation, cache media locality validation, and independent review. Treat Telegram rows as authorized export/cache triage until those slots are satisfied.
- Mobile/vendor Signal rows now include `signal_report_grade_validation_plan`. The plan separates ready review pivots, such as source export/SQLCipher integrity, row citation, thread/recipient/message/attachment normalization, Signal DB/SQLCipher inventory boundary, SQLCipher strategy classification, hash-only text policy, and source-viewer locator, from blockers such as trusted Signal export/native DB diff, lawful SQLCipher key authority workflow, recipient/thread schema corpus, attachment locality validation, deleted/disappearing message semantics, delivery/read-state semantics, and independent review. Treat Signal rows as authorized export/SQLCipher-inventory triage until those slots are satisfied.
- Mobile/vendor extended messenger rows now include `extended_messenger_report_grade_validation_plan`. The plan separates ready review pivots, such as source export/native row integrity, service row citation, message/media/reaction normalization, service source-track classification, hash-only text policy, and source-viewer locator, from blockers such as trusted extended messenger export/native DB diff, per-service schema-version corpus, encrypted/ephemeral authority workflow, media locality validation, reaction/read/edit/delete semantics, service coverage matrix, and independent review. Treat WeChat/LINE/Discord/Instagram-style rows as service export/native-inventory triage until those slots are satisfied.
- `kakaotalk-key-store-inspect` is the post-BigBang EDB key-store mapping command. It parses `appstate.dat` and `appstate.dat.backup` as definite-length CBOR, reports `info_prefix`, salt length/hash, `wrapped_dek_map` entry counts, chatLog-to-wrapped-DEK matches, matched EDB file hashes, and optional memory-residency checks. Raw wrapped DEKs, unwrapped DEKs, KEKs, and candidate secrets are never exported. A `key-store-mapped` result means the next reverse-engineering step is KEK/IKM recovery and wrapped-DEK unwrapping, not the legacy PRAGMA workflow.
- `windows-filesystem` imports MFT/USN CSV, JSON, JSONL, or NDJSON exports from trusted external tools; it also inventories native `$MFT` and `$J`/USN journal files with hashes, bounded record/header samples, path pivots, separate native MFT rows with common attribute/timestamp/update-sequence validation metadata, `mft_record_evidence`, bounded parent-chain path candidates for records whose parents are present in the scanned `$MFT` window, and explicit validation blockers, plus recoverable native USN rows with cursor/next-cursor, large-record metadata, `usn_record_evidence`, validation metadata, and bounded MFT path correlation when the USN FRN or parent FRN matches a scanned MFT record. MFT/USN rows include `ntfs_analyst_review_profile` to show whether the row is a path/content/timeline pivot, what it cannot prove, and which MFT/USN/search/execution artifacts should be checked next. Journal inventory rows also include `bounded_mft_replay_preview` counts/path samples, `mft_bounded_path_cache_profile` quality counts/warnings, `usn_path_reliability_profile` review confidence, `usn_state_replay_validation_profile` validation gating, `rename_pair_preview` candidates, `delete_lifecycle_preview` create/delete candidates, `bounded_state_replay_preview` state-transition samples, and `timeline_review_candidates` for bounded rename/create/delete timeline pivots so large `$J` review can start from correlated create/delete/rename leads. Rename previews prefer parent-cache plus USN OLD/NEW names for event-time path candidates and keep the raw FRN/MFT correlation side-by-side for source review. The bounded state replay is useful for reviewer navigation, but not a report-grade full journal replay; the UI shows the same state validation wording so analysts do not mistake record-level trusted diff for state-machine replay validation. Treat bounded parent-chain, rename-pair, delete-lifecycle, state-replay, timeline-review, and USN-correlated paths as analyst navigation aids until a full-volume path cache, complete journal replay, and trusted parser diff confirm them.
- In the web workbench, MFT/USN rows now surface these bounded path, replay, and rename-pair candidates in the artifact preview/detail cards instead of requiring analysts to open raw JSON first. When source paths and offsets/cursors are available, the same card exposes `source-hex-range` locator links with hashes so an analyst can jump from a candidate rename/path lead back to the raw `$MFT`/`$J` byte range.

Windows, browser, image-adapter, mobile, iOS, Android, email, and cloud rows for #6~#45 now also include shared review objects where applicable. `forensic_review`, `chat_app_forensic_review`, and sensitive-artifact review fields give reviewers a consistent quick read of the backlog gap ID, artifact goal, triage/commercial status, primary evidence strings, blockers, caveats, and the next validation step before adding an item to a report.
- These rows are labeled as triage/reportability hints so weak artifacts such as ShimCache are not overclaimed as proof of execution.

Use:

```bash
rapidtriage artifacts ./mounted-case-or-export --kind windows-execution --output execution.json
rapidtriage artifacts ./mounted-case --kind windows-prefetch --output prefetch.json
rapidtriage artifacts ./mft-usn-export --kind windows-filesystem --output filesystem.json
```

Other Windows system artifacts:

- SetupAPI USB install rows include `usb_device_review_profile` so the GUI can show parsed USB family, storage vendor/product/revision, serial-number candidate plus hash, first/last install-context timestamp hints, and correlation targets for USBSTOR, Enum USB, MountedDevices, `$MFT`, and `$UsnJrnl`. Treat these as install evidence until registry and filesystem timelines confirm connection time, drive letter, and file-copy activity.
- SetupAPI device IDs exclude surrounding quotes, every section keeps its own start/end time (no 500-entry cap), and the whole log is read line by line (`scan_window_bytes` = bytes read; `scan_truncated`/`unscanned_bytes` report only a short read), so a device installed after the first 4 MiB is still found; `usb_device_review_profile.device_count` counts every device read while the listed sample stops at 100. Instance IDs that differ only by letter case count as one device; each spelling stays in `install_entries` and `device_id_spellings`. A USBSTOR device whose serial and ContainerID name different Enum\USB devices in the same hive — including serial candidates and ContainerID candidates that share no device — gets `usb_join_method = conflict-serial-vs-container-id` and no PID; a ContainerID shared by several devices gets `ambiguous-container-id`; both list every candidate.
- Recycle Bin `$I` entries pair only with the `$R` entry of the identical suffix (a case-only difference still pairs, under the stored name). `paired_payload_kind` says whether that `$R` is a `file` (hashed) or the `directory` of a recycled folder (entry count, no file hash); only an absent `$R` leaves the entry `i-file-only`. `metadata_status` (`parsed`, `partial`, `unreadable`) and `metadata_issue` validate version, size and declared path length; only `parsed` metadata is reported as recycled with high confidence. `deleted_at_100ns` and `deleted_at_filetime` keep the deletion FILETIME's 100 ns ticks for the timeline and sorting. MFT slots follow the record size agreed by intact records; without one, a record's own plausible length sets its slot. A truncated or mis-sized record is flagged `record_geometry_status = damaged`; a record links to USN file references only when its geometry and header name the same slot (`record_number_trusted`). A USN record whose parent slot now holds another generation stays `unresolved-mft-parent-sequence-mismatch` with no path; a USN record whose name or parent differs from the current MFT name (written before a rename) gets the path of its own name under the verified parent; the current path remains in `current_mft_path`.
- WLAN profile XML rows include `wifi_profile_review_profile` with interface GUID, security level, hidden-network flag, auto-connect status, MAC randomization, and whether credential material exists. Raw Wi-Fi key material is redacted and only length/presence is exposed; actual connection/physical-presence claims still require WLAN-AutoConfig EVTX/ETL and NetworkList registry correlation.
- Task Scheduler XML tasks, including normalized action/trigger/principal metadata, command line, executable name, author, user SID, trigger type, start boundaries, hidden/run-level/logon hints, source hashes, validation checks, validation blockers, `system_analyst_review_profile`, and risk flags for suspicious LOLBin commands, encoded PowerShell, user-writable payload paths, and Microsoft-path masquerading.
- Windows Defender `MPLog*.log` support logs, with threat/remediation/exclusion-looking lines highlighted and `system_analyst_review_profile` reminders that support-log hits require Defender EVTX/quarantine/policy correlation before final malware conclusions. Defender policy exports such as `.reg` files under Windows Defender paths or `Get-MpPreference` text dumps also emit `defender-policy-artifact` rows with `defender_policy_profile`, exclusion entries, disabled protection entries, TamperProtection candidates, risk flags, hashes, and explicit EVTX 5007/registry transaction/admin attribution blockers.
- Windows Firewall W3C logs, including blocked connection counts, sample rows, and `system_analyst_review_profile` pivots for Firewall policy store, event log, SRUM, browser, and socket/process correlation.
- Windows Error Reporting `Report.wer` files, including normalized crashed app/module paths, exception code, report ID, event time, problem signature values, source hashes, validation checks, `system_analyst_review_profile`, and explicit blockers when dump/cab/ReportQueue validation is not available.
- WMI repository files such as `OBJECTS.DATA` are inventoried with hashes plus bounded string pivots for permanent event consumer/filter names, suspicious commands, paths, URLs, WMI persistence risk flags, and `system_analyst_review_profile` warnings that native WMI binding reconstruction is still required for report-grade persistence claims.
- Print Spooler `.SPL`/`.SHD` rows include `print_spooler_job_profile` with bounded document-name, printer-name, owner/user, and source-path candidates. They also include `print_spooler_companion_profile` so the GUI can show whether the SHD metadata file and SPL payload file are both present for the same job id. They remain triage-grade until correlated with PrintService EVTX, `$MFT`/`$UsnJrnl`, and source document metadata.
- OOXML/ODF documents emit `document-metadata-risk` rows with author/timestamp candidates, `metadata_profile`, `macro_profile` for `vbaProject.bin`/script presence, and external relationship targets such as remote templates. Treat these as leakage/macro triage pivots until legacy OLE parsing, macro static analysis, sandboxing, and trusted parser diffs validate the document family.
- Sticky Notes `plum.sqlite` rows include `sticky_note_schema_profile` and `sticky_note_review_profile` so the GUI can show note table/column readiness, deleted-state status, account/email hints, and source-viewer blockers. The collector also emits `sticky-note-recovery-candidate` rows from bounded SQLite string fragments that are not present in live note rows; treat them as recovery leads until verified in the SQLite/hex viewer or a trusted parser diff.
- Windows Recall/CoreAIPlatform candidates are exposed as `windows-recall-database` and `windows-recall-snapshot-file` rows. SQLite-like Recall DB candidates are opened read-only for bounded table, row-count, and semantic table-role metadata; snapshot files are inventoried by path, hash, signature, and profile attribution. Recall rows always carry legal/privacy warnings and remain triage-grade until real Windows 11 Recall corpus validation, protected-store authority, and snapshot-to-DB linkage are attached.
- Zone.Identifier sidecar exports, including ZoneId, referrer URL, and host URL.
- ADS exports are also surfaced by `windows-filesystem` as `ads-stream-candidate` rows. This catches `file:Zone.Identifier`, `file.Zone.Identifier`, and arbitrary named streams such as `file:hidden.ps1:$DATA`, with host-file presence, stream family, source hash, bounded preview, source hex locator, and flags for download provenance, suspicious stream names, script streams, and embedded PE/PDF/ZIP signatures. Treat these as stream-export review leads until the original NTFS image, MFT/USN `STREAM_CHANGE`, and the extraction manifest confirm the native stream.
- ZIP/RAR/7z files are surfaced as `archive-file-inventory` rows before extraction. ZIP central-directory metadata is read safely to show encrypted entries, path traversal risks, executable/script entries, nested archives, compression ratio, and `archive_review_profile`; RAR/7z currently remain metadata-only. Use this to decide whether an archive should go through a sandboxed recursive extraction/password workflow before content search.

Use:

```bash
rapidtriage artifacts ./mounted-case --kind windows-system --output windows-system.json
rapidtriage run ./mounted-case --mode hacking --output-dir ./case-run --read-only
```

Volume Shadow Copy comparison:

- Use `vsc-compare` after mounting or exporting the current volume and one or more VSC snapshots.
- The default comparison is fast and metadata-based; add `--hash` when you need byte-level modified-file confirmation.
- Deleted means present in the snapshot but missing from the current tree, which is useful for ransomware, wiper, and user-deletion review pivots.
- Use `vsc-extract` when deleted/modified snapshot-side files should be copied into a preservation package with source and destination SHA256 values.

```bash
rapidtriage vsc-compare ./current-volume ./vss/snapshot-1 --output vsc-delta.json
rapidtriage vsc-compare ./current-volume ./vss/snapshot-1 ./vss/snapshot-2 --hash --max-records 5000
rapidtriage vsc-extract ./current-volume ./vss/snapshot-1 --output-dir ./vsc-evidence --status deleted --status modified
rapidtriage case-db ./case.db --import-vsc-compare ./vsc-delta.json --case-id CASE-001
rapidtriage case-search ./case.db --case-id CASE-001 -k deleted --source artifacts --metadata status=deleted
```

When you use `rapidtriage run`, the Windows collectors are wired into the case workflow automatically:

- `seizure`, `fraud`, and `hacking` run browser, recent-file, OS/account, event log, execution, filesystem, Windows system, Linux system, and macOS system collectors.
- `recovery` runs recent-file, OS/account, event log, filesystem, Linux system, and macOS system collectors so deleted-file and restore clues still enter the timeline without doing carving.
- Search and Case DB import can then find hits across documents, logs, event exports, PowerShell history, MFT/USN imports, and timeline rows from the same run output.

## Signature Carving (`carve`)

`rapidtriage carve <root> --output-dir <dir>` runs bounded signature carving for recovered-content candidates over a mounted/exported folder or a single file:

- Signatures: JPEG, PNG, PDF, ZIP, SQLite, GIF, 7z, RAR (`--kind` selects a subset, repeatable).
- Each candidate records source path, byte offset/end offset, SHA-256, a `candidate-kind-v1` recovery block (`carved` vs `partial-corrupt`), confidence, and a boundary method: `signature-footer`, `length-field` (SQLite in-header size), or `header-only-bounded`.
- Structural header validation emits `false-positive-rejected` rows (with `rejected_reason`) instead of silently dropping or blindly trusting raw signature hits.
- Source files are scanned in overlapping 8 MiB chunks so headers straddling chunk boundaries are still found and memory stays bounded.
- `--extract` writes carved bytes under `<dir>/carved/`.
- Before the first extract, `carve` saves the resolved input root, carving options, and source identities in `rapidtriage-carve.checkpoint.json`. The SHA-256 digest for each readable, matching source covers the first `--max-scan-bytes` bytes or the entire file if shorter. The scan reads from a verified copy of that window and can use temporary space in the output directory for one window at a time.
- `--resume` verifies those identities, including files still waiting to be scanned, before reusing results. An input mismatch or existing extracts without a checkpoint cause a refusal recorded in `rapidtriage-carve.resume-audit.jsonl`. For a different input or a v1 or v2 checkpoint, start a fresh carve in a new output directory. An older v3 checkpoint for a directory containing a matched symbolic link also needs a fresh output directory if it omitted the link target.
- For a single readable file in a directory you can traverse but cannot list, use the same path spelling on resume. The checkpoint uses the resolved path as supplied, file identity metadata, and the scan-window digest. On a case-insensitive filesystem, a change only to the stored filename casing can go undetected while directory listing is denied. If listing permission returns and reveals a stored spelling different from the checkpoint, start a fresh carve in a new output directory. The checkpoint cannot establish the original stored spelling in this case.
- A file-level read or write failure leaves the file pending. The CLI returns 1, the report records `status: partial`, and each failed path has a reason in `skipped`. Restore access or space and use the same options with `--resume`. A previously unreadable source is pinned before its first extract. If healthy files already consumed the candidate cap, use a fresh output directory with a larger cap.
- Extracts are staged per source, verified against their size and SHA-256, and published after the input identity check. Resume also checks previously published extracts. Preserve the checkpoint and its adjacent `rapidtriage-carve.checkpoint.jsonl` progress file together when moving an interrupted run. The journal records individual file results and is folded into the checkpoint when a run finishes.
- `rapidtriage run --carve` attaches the same bounded stage to a triage run and records it in run checkpoints and the summary JSON.

Carving here is a bounded triage aid: it does not know whether bytes came from unallocated space, and `partial` means only the signature or declared length was checked — not the file content.

## macOS System Artifacts

On mounted or exported macOS evidence, `macos-system` collects a baseline set of reviewable artifacts:

- User profile inventory under `Users/*`.
- Safari, Chromium, Edge, Brave, and Firefox history/download rows where local profile databases are present.
- LaunchServices quarantine events, useful for downloaded-file provenance.
- TCC privacy permission rows for camera, microphone, screen capture, accessibility, full-disk access, and protected folders, including risk flags for allowed high-value permissions and user-writable clients.
- User and system LaunchAgent/LaunchDaemon plist inventory, including label, program arguments, and `RunAtLoad`.
- Native inventory/string pivots for Unified Logs (`tracev3`/`uuidtext`), Spotlight stores, FSEvents files, and APFS snapshot hints so large macOS evidence can be searched and reviewed before dedicated macOS parser validation.
- Bounded ChatGPT/Claude/Gemini/Perplexity-style JSON/JSONL service exports under the evidence root, including JSON/JSONL entries inside service export ZIP archives and `Takeout.zip`-style archives, emitted as `ai-service-export-conversation` rows with Q/A pairing, source hashes, source offsets, JSON Pointer locators, row citation hashes, text hashes, service export schema profiles, archive entry context when applicable, service-export parser manifests, and source-viewer citation metadata. Provider scope/schema validation, archive completeness, and trusted export diffs are still required before report-grade AI transcript claims. For #21 validation handoff, `cross-tool-validate --backlog-item 21` now emits `ai_transcript_field_comparison` so a service export or Hindsight/DB Browser reference must match the Rapid service, conversation/pair ID, question, answer, source hash, source path/offset, and pairing-confidence fields before the comparison can pass.

Use:

```bash
rapidtriage artifacts ./mounted-mac --kind macos-system --output macos-system.json
rapidtriage run ./mounted-mac --mode hacking --output-dir ./case-run --read-only
```

## Linux System Artifacts

On mounted or exported Linux evidence, `linux-system` collects a bounded IR-oriented baseline:

- `/etc/passwd` user inventory with UID 0 and interactive-shell flags.
- Shell history from common Bash/Zsh/Ash history files, including suspicious command-token flags.
- SSH `authorized_keys` and `known_hosts` pivots with key material redacted to SHA256.
- Auth log events for accepted/failed SSH, sudo commands, account creation, and cron execution.
- Auditd event rows, dpkg package/status events, and Docker container config rows for quick IR pivots.
- Cron entries and systemd service units, including root execution, user-writable paths, and suspicious downloader/reverse-shell command hints.

Use:

```bash
rapidtriage artifacts ./mounted-linux --kind linux-system --output linux-system.json
rapidtriage run ./mounted-linux --mode hacking --output-dir ./case-run --read-only
```

## Android APK Triage

When a mobile acquisition/export folder contains `.apk` files, Rapid can inventory them without performing phone acquisition itself. The APK collector records file hashes, package/version metadata when the manifest is readable, requested permissions, dangerous permissions, component summaries, dex/native-library counts, entry hashes, native architectures, certificate entries, bounded dex/native string pivots, URL/IP indicators, validation checks, #30 `forensic_review`, and risk flags. APK rows include `android_apk_report_grade_validation_plan`, which fixes the report handoff around source APK hashing, ZIP entry inventory, manifest/package context, permission/component normalization, DEX/native pivot boundaries, signing-entry inventory, source viewer locator, trusted APK tool diff, binary-manifest validation, signature-chain/lineage validation, malware-behavior known-answer corpus, and independent signoff. It also inventories Android app-data export files under common `Android/data`, `Android/media`, and `data/data` paths by inferred package/category with #29/#30 `forensic_review` and without decoding secrets. App-data rows include `android_app_data_report_grade_validation_plan`, which fixes the report handoff around source hashing, package/path attribution, read-only SQLite schema inventory, artifact-family hints, redaction proof, source viewer locator, acquisition-manifest attribution, trusted ALEAPP/vendor diff, app-schema fixtures, encrypted/deleted-store corpus, and independent signoff.

Use:

```bash
rapidtriage artifacts ./mobile-export --kind android-apk --output android-apk.json
```

Treat the risk score as a triage aid, not a malware verdict. Confirm suspicious APKs with a dedicated mobile/malware workflow before report conclusions. App-data rows are package/path/file-hash inventory only; do not infer message, account, cookie, or token contents from them.

## Mobile Export Imports

Use this when a trusted mobile tool has already produced export folders or reports. Rapid scans CSV/JSON/JSONL files and normalizes common Cellebrite, XRY, GrayKey, and AXIOM-style rows into messages, contacts, calls, installed apps, file listings, accounts, media, mobile browser rows, and per-source summary rows. It also inventories authorized iOS backup `Manifest.db`, `Info.plist`, `Status.plist`, and keychain database candidates:

```bash
rapidtriage artifacts ./mobile-export --kind mobile-export --output mobile-artifacts.json
```

The collector records source hashes, source tool hints, row indexes, source record IDs, normalized timestamps, participants, message text and text hash, contact/call fields, app package/version fields, account identifier hashes, media/browser pivots, file hashes/paths, validation checks, #26 `forensic_review`, and risk flags such as OTP/password text, AI-service app/conversation references, privacy/evasion apps, and structured data files. Source-summary rows include `mobile_vendor_export_validation_plan`, which tells an analyst exactly which report-use evidence is complete and which remains blocked: source export hash, detected vendor family, sidecar linkage, vendor version/settings, original acquisition hash, schema mapper/row identity, trusted vendor diff, per-version fixtures, deleted-record corpus, and independent signoff. iOS backup source rows also include `ios_backup_report_grade_validation_plan`, which binds Manifest.db hash/read-only table evidence, required backup plist/root checks, keychain linkage inventory, app database candidate mapping, encrypted-backup authority review, trusted parser diff, app-schema known answers, deleted-record corpus, and independent signoff slots into a hashable #27 report-use checklist. iOS keychain rows include `ios_keychain_report_grade_validation_plan`, which binds keychain DB hash, read-only table inventory, redaction proof, table-class/sensitive-column map, source viewer locator, controlled-reveal audit boundary, trusted keychain diff, protected-data/keybag corpus, access-group semantics corpus, and independent signoff slots into a #28 report-use checklist without exposing secrets. KakaoTalk, WhatsApp, Telegram, Signal, WeChat, LINE, Discord, and Instagram rows from authorized exports are service-labeled with chat/message IDs, conversation titles, participants, media references, reactions, validation blockers, service-specific #31~#35 gap mapping, and `chat_app_forensic_review`. KakaoTalk rows additionally expose `kakaotalk_compatibility_assessment`; 25.7.2 / 2025-08-13 and later is treated as post-BigBang and not compatible with legacy decoding assumptions until a known-answer corpus proves otherwise. App SQLite/DB candidates are inventory-only: table names, columns, row counts, message-table candidates, hashes, and warnings are recorded, but encrypted stores and deleted records are not decoded. Each mobile export source also emits a correlation summary with message/media/contact/call counts, detected services, participants, schema-version candidates, message-media links, unified contact/call/SMS actor pivots, #43~#45 `forensic_review`, and correlation-readiness checks. iOS backup/keychain rows include #27/#28 `forensic_review`; keychain handling is inventory/redaction-only and records table names, columns, row counts, and hashes, but does not decrypt or expose passwords, tokens, cookies, or protected values. It imports vendor exports; it does not decrypt proprietary acquisition packages or replace the original mobile forensic tool validation.

For #43 report use, `mobile-correlation-summary` rows also include `mobile_timeline_report_grade_validation_plan`. This hashable checklist shows which timeline evidence is internally ready (source-row counts, timeline profile, citations, message-media link citations, row caps) and which remains externally blocked before court/report wording (device-wide joins, timezone/skew validation, attachment-byte recovery, trusted vendor/native diff, known-answer corpus, independent review).

For #44 actor review, the same summary rows include `mobile_actor_report_grade_validation_plan`. This separates safe review pivots (actor view built, hash-only actor citations, source locators, review queue caps) from identity-complete blockers (device-wide identity resolution, persisted merge/split decisions, cross-app dedupe, trusted actor diff, known-answer corpus, independent review).

For #45 schema-version review, the same summary rows include `mobile_schema_report_grade_validation_plan`. This separates safe schema/release-gate pivots (registry built, compatibility profile, schema manifest, source locators, release gates, fixture IDs) from commercial parser-support blockers (version fixture corpus, migration matrix, trusted migration diff, release policy approval, upgrade/deleted-state corpus, independent review).

## Image Similarity Triage

Use image triage when a case has many screenshots, photos, or scanned documents and you need stable grouping signals before deeper review/OCR:

```bash
rapidtriage artifacts ./mounted-case --kind media-image --output media-images.json
```

The collector records file hashes, dimensions, channel count, an average perceptual hash, a short similarity bucket, a bounded inline PNG thumbnail preview, and whether the file should be queued for OCR. The perceptual hash avoids optional NumPy aggregate helpers so image grouping remains more tolerant of mixed OpenCV/NumPy installs; thumbnail generation is isolated so a preview failure does not abort artifact collection. If a sidecar such as `image.png.ocr.txt`, `image.ocr.txt`, or `image.txt` exists, it records sidecar hashes, bounded OCR text, Korean/English language hints, and whether translation review is required. Image rows also expose `exif_gps_profile` and `exif_map_review_profile` for EXIF GPS latitude/longitude/altitude/datetime map pivots, plus `steganography_suspicion_profile` and `media_authenticity_profile` so the GUI can queue location, trailing-data, embedded payload signature, AI-generation metadata, and editing-tool metadata candidates for review. These fields are suspicion/review pivots only: EXIF GPS does not prove the user was physically present, and the perceptual hash, visual classification, steganography profile, and authenticity profile are not courtroom-grade similarity, hidden-message, deepfake, or manipulation conclusions by themselves.

## Memory Forensics Imports

Rapid can import Volatility/Volatility3 JSON or JSONL output for review and search. Export plugins such as `pslist`, `cmdline`, `netscan`, or `malfind`, then point the collector at the folder:

```bash
rapidtriage artifacts ./volatility-output --kind memory-volatility --output memory-artifacts.json
```

The importer normalizes process name, PID/PPID, command line, network endpoints, offsets, source hashes, and risk flags such as suspicious command lines, external network connections, malfind rows, and writable executable memory.

The same collector also performs a bounded direct scan of `.mem`, `.raw`, `.vmem`, `.vmss`, `.vmsn`, `.hpak`, `.dmp`, and memory-named `.bin` dumps. It records source hashes, scan ranges, redacted BitLocker recovery-key candidates with SHA256 verification hashes and group-level checksum validation, suspicious process string candidates, suspicious memory strings, URLs, IPs, and risk flags without claiming full process reconstruction.

## Cloud Export Imports

Rapid can normalize cloud exports that were already lawfully exported or collected by another workflow. For Google Takeout-style folders, it recognizes Location History `Records.json` and My Activity JSON. For Apple/general account exports, it records account profile fields from JSON. ZIP provider exports are inventoried without extraction as `cloud-export-archive` rows so the original archive SHA256, bounded entry manifest, provider/product counts, JSON/CSV entry counts, and archive-scope blockers can be reviewed before parsing individual rows. Small Gmail Takeout `.mbox` entries plus bounded JSON and CSV entries inside ZIP exports are also parsed in-place and emitted as searchable `cloud-mail`, `cloud-file`, `cloud-location`, `cloud-activity`, `cloud-message`, or `cloud-audit` rows with archive entry name, CRC32, entry index, row/message index, and source archive hash. ChatGPT/Claude/Gemini/Perplexity-style JSON/JSONL service exports placed in the same cloud export folder, including bounded entries inside service export ZIP archives, emit `ai-service-export-conversation` rows with Q/A pairing, archive entry context, source hashes, and service-export validation blockers. Standalone CSV exports such as M365/Purview audit logs are read with a row cap and emitted with `source_format=csv` plus `csv_row_index` for citation.

```bash
rapidtriage artifacts ./cloud-export --kind cloud-export --output cloud-artifacts.json
```

The collector records source hashes, timestamps, activity titles/products, account profile fields, location coordinates, accuracy, and risk flags such as precise location or user activity. It also normalizes Gmail/Drive-style mail and file JSON, Apple/iCloud account/file/photo-style JSON, Microsoft 365/OneDrive/Teams/Audit JSON or CSV, collaboration-SaaS message/file-style JSON, bounded JSON/CSV-in-ZIP rows, bounded service-export AI transcript rows, and bounded Gmail Takeout MBOX-in-ZIP messages into mail, file, location, activity, chat message, audit, and AI conversation pivots with parser manifests, source-viewer locators, and validation blockers. Google rows include `google_takeout_report_grade_validation_plan`, which tells the reviewer exactly which source hash, row citation, product pivot, thread/body, sidecar/timezone, provider diff, archive completeness, schema, and independent-review slots are complete or still blocking report-grade use. Apple/iCloud rows similarly include `icloud_export_report_grade_validation_plan` for source hash, row citation, account/file/photo/mail pivots, Photos EXIF/album/share sidecars, ADP/container scope, provider diff, device association, schema, and independent-review blockers. Microsoft 365 rows include `m365_export_report_grade_validation_plan` for Teams thread/attachment/reaction slots, OneDrive/SharePoint permission and retention/version/deleted slots, audit-operation pivots, Purview/eDiscovery scope, Graph pagination, provider diff, schema, and independent-review blockers. Slack/Discord/Dropbox/Box/Zoom/Notion/Atlassian/GitHub-style message exports now add `collaboration_message_review_profile`, so reviewers can pivot by workspace, channel, thread, message ID, attachment inventory, reaction summary, and edited/deleted hints without expanding raw JSON first. ZIP archive rows include `cloud_archive_manifest`, `cloud_archive_manifest_hash`, product counts such as Gmail/Drive/Location/Teams/OneDrive/iCloud, suffix counts, and `core_accuracy_gates` evidence refs for GUI/report citation. It does not perform unrestricted live cloud acquisition, provider-side deletion recovery, permission graph reconstruction, split-archive completeness proof, large-MBOX/full-archive pagination beyond bounded triage caps, provider AI export completeness proof, workspace-wide collaboration export completeness proof, or eDiscovery validation.

## Email And Mailbox Review

Use the `email` collector when you have exported mail files or mailbox containers:

```bash
rapidtriage artifacts ./mail-export --kind email --output email-artifacts.json
```

EML, EMLX, MBOX, and Maildir rows include headers, message IDs, body previews and hashes, attachment metadata and hashes, source hashes, `email_format_profile`, `email_issue_matrix`, risk flags, and legal warnings. MSG files and PST/OST files that cannot be read stay bounded mailbox inventory (`email-mailbox`, 메일함 문자열(PST/OST) in the console): Rapid records source hashes plus email/subject/string candidates.

For PST/OST, the built-in reader emits `email-message`, `email-attachment`, `contact`, and `calendar-event` rows with folder, times, recipients, body hash and attachment SHA-256, plus one `email-container-inventory` row per file whose Korean `reason` gives the counts and names damaged parts. Every item and its attached documents are searchable. An installed `pffexport` or `readpst` is used instead only with `RAPIDTRIAGE_EMAIL_EXTERNAL_TOOLS=1`. `.ics` calendars are parsed without external tools. You can still run `email-external-parse` with `readpst`/`pffexport` by hand; exported EML/MBOX files are summarized in `export_review_profile` for analyst review, while report-grade mailbox findings still require a trusted parser/client diff.

## Authorized Cloud API Collection

When you already have lawful API authorization, `cloud-collect` can fetch selected JSON endpoints from a request manifest, save raw responses, hash each response, and write a collection/audit record without storing the Bearer token in output files. Token handling is environment-variable based by default; output metadata records `credential_handling`, redacts Authorization/API-key headers, and records `tokens_written_to_output=false`. The output also includes `cloud_api_report_grade_validation_plan`, which separates ready evidence such as source manifest hash, acquisition manifest, request profiles, response hashes/sidecars, parser manifests, credential redaction, and declared scope/authority from blockers such as OAuth/device-flow capture, pagination/delta execution, retry/throttle validation, provider-native response diff, legal-hold export package, schema version, and independent review. Credential handling also emits `credential_report_grade_validation_plan`, which proves redaction/no-secret-serialization/storage-boundary evidence and identifies missing enterprise vault, controlled reveal, RBAC, rotation/revocation, authority-audit diff, and independent-review evidence before any report-grade credential claim.

Example manifest:

```json
{
  "requests": [
    {
      "name": "google-activity",
      "service": "google",
      "url": "https://example.com/api/activity",
      "bearer_token_env": "RAPIDTRIAGE_CLOUD_BEARER_TOKEN"
    }
  ]
}
```

Use:

```bash
RAPIDTRIAGE_CLOUD_BEARER_TOKEN=... rapidtriage cloud-collect ./cloud-api-manifest.json --output-dir ./cloud-api-raw
rapidtriage artifacts ./cloud-api-raw/responses --kind cloud-export --output cloud-artifacts.json
```

By default, non-local plain HTTP is refused, only `GET` and `POST` are supported, and responses are capped by `--max-response-bytes`. Treat the API manifest, authorization basis, and original provider records as part of the case documentation.

## Review Workflow

A search hit can be marked as relevant, excluded, follow-up, or report-worthy:

```bash
rapidtriage case-review ./case.db \
  --case-id CASE-001 \
  --target-type indexed_document \
  --target-id 1 \
  --status relevant \
  --verification-status source_opened \
  --tag credential \
  --include-in-report
```

The web UI prepares the run-local Case DB automatically before DB-backed search. After marking items as report candidates, export the DB-backed report-candidate handoff JSON:

```bash
rapidtriage case-db-report ./case.db --case-id CASE-001 --output case-db-report-candidates.json
```

That export keeps review citations, target citations, parser/source/hash context, and analyst review state together so report drafting does not depend on re-opening raw JSON tables.
If a report candidate was reviewed from `source-read --json`, the export also keeps the structured source-viewer citation package, locator, source hash, and snippet hash beside the report item and citation-index row.
The report citation manager also emits `report_citation_report_grade_validation_plan`. It shows which citation-manager pieces are internally ready for report drafting, such as review/source citation pairs, copy-safe citation strings, row hashes, source locators, source-reference coverage, and the citation-index manifest, and which pieces still block court/exhibit wording, such as source-hash/parser-version completeness, trusted citation-index diff, exhibit numbering UI, jurisdiction template review, and reviewer signoff corpus.

The console's 보고서 내보내기… always writes the `legal-handoff` template. Other templates are available through the API (`template` of `POST /api/runs/{run_id}/case-report`):

- `legal-handoff` (법률 검토용): balanced narrative plus hashes.
- `executive-summary` (요약 보고서): shorter decision-maker framing with evidence details.
- `technical-appendix` (기술 부록 포함): includes processing warning context.
- `hash-only` (해시 목록): focuses on submission evidence hashes.

The reports are written in Korean. The code of a step or output stands in parentheses after its Korean name, so its row can be found in the JSON outputs, which keep the codes.

### Undoing a verdict (`Z`)

In the console, `R` / `I` / `X` / `B` mark the rows in scope and `Z` undoes the last such batch:

- `Z` writes the review state the rows had before the verdict again (status, report flag, tags; a note written since stays). It is an ordinary new write: the mark's writer and verdict setter (`reviewer`, `status_by`, `status_at`) become the examiner who pressed `Z` and that time. The original verdict is not erased; the history keeps it.
- Each `Z` write sends, per target, `expected_version` and `undo_of_version` (both the history version the verdict stored) to `POST /api/case-db/review-batch`. If someone changed the row since, the write is refused (409) and the console asks; `그대로 두기` leaves their change ("○○가 바꾼 n건은 그대로 둠"), `내 판정으로 바꾸기` overwrites it as an ordinary write (not recorded as an undo). `undo_of_version` must be the mark's current version: an unknown or superseded version answers 422 and nothing is written.
- A `Z` write puts back exactly the state before the version it undoes: the status, report flag, verification and note that version changed are stored with their earlier values (also when the request omits them). A requested value that differs from that earlier state answers 422 and no row of the batch is written (the console's `excluded` for a stored `not-relevant` names the same verdict and stores `not-relevant`); so does a batch that names one row twice. The restored verdict the history names is therefore always the one the write stores.
- Every persisted change of a mark advances its version, including clearing it and assignment / priority / due-date only changes; such marks leave the board but keep their version (the review map lists them under `hidden` with `target_type`, `target_id`, `version` and the locator). A write that expected the version before them (for example `0` from someone who saw no mark) answers 409, and `Z` can undo a clear. Renaming a tag is also a change of every mark that carries it (a history version by the renamer, who becomes the mark's last writer; the verdict setter is unchanged), so an edit read before the rename answers 409 instead of re-adding the old name as a second tag.
- The history row of an undo says so: `GET /api/runs/{run_id}/review-history` entries carry `kind: "undo"`, `undone_version` / `undone_reviewer` (the verdict that was cancelled and who made it) and `restored_version` / `restored_reviewer` / `restored_at` (the verdict put back, its original author and time; `null` / `""` when the row had no verdict before); other writes have `kind: ""`. The review map names it as `undo_of` (with `actor`, who pressed `Z`) while that undo set the current verdict. The 메모·이력 panel and the 검토 보드 판정자 tooltip read e.g. "kim v2 취소 → lee v1 판정(2026-11-28 14:00 KST) 복원 (되돌린 사람 kim)".
- The undo list lives only in the browser tab (last 20 batches). It is not shared with other tabs or examiners and is lost on refresh; after a refresh, change a verdict by marking it again.

## Case Catalog

The case catalog is a lightweight user-facing list of cases and run outputs. It helps users reopen previous work without remembering raw output folders.

```bash
rapidtriage case-catalog --add-run ./case-run --case-id CASE-001 --name "Laptop case" --list
rapidtriage case-catalog --export CASE-001 --archive ./CASE-001.zip
```

## Benchmarking

Use benchmarks to track whether large-case work is getting faster or slower:

```bash
rapidtriage benchmark --output-dir ./benchmark-small --file-count 1000 --json
```

Compare runs of the same size on the same PC; the numbers of a synthetic folder do not describe a real image.

The command writes JSON and Markdown with ingest time, search p50/p95, peak memory, output size, and result counts.

## Release Validation Package

Before handing a build to analysts, generate a validation package:

```bash
rapidtriage validation --output-dir ./release-validation --overwrite --json
```

If you have known-answer or third-party review evidence, attach it:

```bash
rapidtriage validation \
  --output-dir ./release-validation \
  --known-answer-manifest ./known-answer-runs.json \
  --independent-report ./independent-validation.md \
  --overwrite --json
```

The package writes JSON, Markdown, and a list of SHA256 hashes. It holds the checks to run and attach, the known-answer files you gave with their hashes, the hash of the independent report, the versions of the external tools found on this PC, and the known limits. Writing the package does not prove that the checks were run.

For trusted-tool validation, use `rapidtriage cross-tool-validate --rapid-output ./case-run/artifacts/eventlog.json --reference-output evtxecmd=./EvtxECmd.csv --source-evidence ./Security.evtx --tool-version evtxecmd="EvtxECmd 1.5.0" --tool-command evtxecmd="EvtxECmd.exe -f Security.evtx --csv out" --independent-report ./independent-review.md --corpus-scope "NIST Security.evtx plus local corrupt-record fixture" --backlog-item 1 --backlog-item 2 --output ./evtx-cross-tool.json --json`. The report preserves SHA256/size/mtime for source, independent review, Rapid output, and reference output paths, plus tool version/command metadata and corpus scope. For EVTX-style rows it now adds `record_field_comparison`, which compares common fields such as EventRecordID, EventID, provider, channel, computer, and event time for overlapping records so a key-overlap pass cannot hide field-level parser mismatches. Use this for EVTX/Registry/SAM-account/execution-artifact/MFT/USN/JumpList/ShellBags/Prefetch/LNK/Windows-system/browser/mobile/messenger/email/cloud-style external comparisons; #6 adds `os_account_field_comparison` for SID/RID/account/group/privilege/redaction fields, #7~#9 add `execution_artifact_field_comparison` for Amcache/ShimCache/BAM/DAM path, SID, timestamp, source key/offset, hash, semantics warning, and evidence-status fields, with Amcache required-field coverage blocking commercial evidence if path, SHA1, or caveat text is absent and BAM/DAM required-field coverage blocking commercial evidence if source identity or correlation warning is absent from either Rapid or the trusted parser row. #14~#17 add `user_activity_field_comparison` for JumpList, ShellBags, Prefetch, and LNK AppID, target path, source path, MRU, run/access count, shell item, and tracker GUID fields, #18 adds `system_artifact_field_comparison` for Task Scheduler, Defender, Firewall, WER, and WMI task URI, command, principal, trigger, threat, network tuple, exception, and persistence-pivot fields, #19/#20 add `browser_storage_field_comparison` plus `browser_timeline_field_comparison` for browser storage type/name/path/count/size/sensitivity and unified visit/download URL, timestamp, transition, title, source table, and source index fields, #26~#30 add `mobile_export_field_comparison` plus `mobile_app_field_comparison` for mobile message/contact/call/media/iOS backup/keychain/Android app/APK package, permission, cert, and hash fields, and #31~#40 add `chat_app_field_comparison`, `email_field_comparison`, `cloud_export_field_comparison`, and `cloud_api_field_comparison` for messenger message IDs/timestamps/participants/hashes, mailbox Message-ID/folder/attachment/body hashes, provider record/item/action/hash fields, and API endpoint/status/response-hash pagination fields. USN validation also includes `usn_state_replay_field_comparison`, which expands nested `bounded_state_replay_preview.transitions` rows and compares transition, previous/new path, timestamp, file name, cursor, and state effect against known-answer replay CSV/JSON rows. The report also emits `validation_qc_contract` (`validation-qc-controls-v1`) with a trusted-diff mismatch dashboard, FP/FN recording schema, parser confidence/reportability matrix, legal limitation guardrails, and an automatic QC checklist. The report-level commercial-grade envelope can pass, but item-level commercial grade still depends on the backlog item's remaining native-parser and external-corpus blockers.

For #8 ShimCache specifically, the trusted diff must include enough field coverage to prove the row being compared still carries path identity, cache-order/source-offset identity, and the “not proof of execution” caveat. If those fields are absent from Rapid or the trusted AppCompatCacheParser/ShimCacheParser/RECmd-style output, the comparison remains useful for triage but is blocked from commercial evidence.

`cross-tool-validate` now treats input quality as part of the validation gate. If either side is truncated by the row cap, contains duplicate record keys, or cannot produce stable row keys, the comparison fails even when overlap looks high. Re-export or split the affected parser output before using the diff as validation evidence; otherwise duplicate IDs or capped files can hide missing rows in a large EVTX/MFT/USN/Registry corpus.

After a trusted-tool or known-answer diff is produced, attach it to the completed run so the API and web workbench can show it beside the case outputs: `rapidtriage run-attach-validation-diff ./case-run --diff-output usn_state=./usn-state-replay-cross-tool.json --json`. The command copies the JSON into `./case-run/validation-diffs/`, updates `rapidtriage-run-summary.json` outputs, writes `validation-diff-attachments.json`, preserves SHA256 hashes, and rejects non-JSON attachments. Use `--overwrite` only when replacing a previous attachment with the same logical name. This does not make the item commercial-grade by itself; it makes the validation evidence visible, hashed, and reviewable in the run package.

Release builds created by `scripts/build-release.py` include `release-manifest.json` with a SHA256 for every file, `SHA256SUMS`, `dependency-inventory.txt`, `sbom.cyclonedx.json` and the signature manifest. Verify them with `python scripts/build-release.py --output-dir release --verify`.

The web/API process writes local-only crash reports for unhandled exceptions. Set `RAPIDTRIAGE_CRASH_LOG_DIR` or launch with `rapidtriage web --crash-log-dir ./crash-reports` to choose the directory. The local report keeps the full error message and traceback, so it can name paths and people (`contains_original_text: true`); it is never uploaded. The ZIP export (`POST /api/crash-reports/{crash_id}/export`) holds a scrubbed copy without paths, names, e-mail addresses, tokens and IP addresses, plus `crash-export-manifest.json`.

The app writes its log to `logs/rapidtriage.log` in the app data folder (Windows: `%LOCALAPPDATA%\RapidTriage\logs`; `RAPIDTRIAGE_LOG_DIR` changes the folder), at most five files of 2 MB. It holds server errors and the traceback of every failed run, paths included. A failed run carries `failure: {code, cause, action}` with the cause and next step in Korean, and `rapidtriage run` prints them.

To ask for help, run `rapidtriage support-bundle --output FILE.zip [--run OUTPUT_DIR]` or download `GET /api/support-bundle?run_id=<id>`. The ZIP holds versions and engine state, the scrubbed end of the log, scrubbed crash reports and, for the run, its plan, step statuses and counts. It never holds evidence content or evidence file names from the run. Free text in the log is scrubbed by pattern, so read the files before sending them; the `README.txt` inside lists what is and is not included.

If the saved run list (`runs.json`) is damaged, RapidTriage keeps it as `runs.json.corrupt-<time>`, starts with the runs it could read and says so on the console and in `/api/doctor`. Starting `rapidtriage web` while it already serves the same port changes nothing and prints how to return to the running console.

Back up Case DB work before upgrades or handoff:

```bash
rapidtriage case-backup ./case.db --output-dir ./case-backup --json
rapidtriage case-restore ./case-backup/rapidtriage-case-backup-manifest.json --output ./case-restored.db --json
```

`case-backup` can run while the console has the database open: it writes one file with every committed change and records a digest of its content. `case-restore` checks the backup against that record before it replaces anything, checks the restored database again, and also restores backups of earlier versions, which kept recent changes in a separate `-wal` file. It refuses a target that another program is using or that has a leftover `-wal`/`-shm` file; `--overwrite` removes the leftovers.

When a newer release changes the case DB format, the first writable open upgrades the file in one step and keeps the previous state beside it as `<name>.schema-v<version>-<time>.bak`. An upgrade that fails leaves the database as it was. A database written by a newer release is refused without being changed. An older release cannot open an upgraded database; use the `.bak` file there.

The #111 backup manifest records schema version, table inventory, migration readiness, and restore-rehearsal steps. Treat a restored copy as the upgrade test target before opening the original database with a newer release.

Record acquisition/write-blocker metadata before final reporting:

```bash
rapidtriage case-acquisition ./case.db --case-id CASE-001 \
  --operator "Analyst One" \
  --started-at "2026-04-28T09:00:00+09:00" \
  --completed-at "2026-04-28T10:00:00+09:00" \
  --source-identifier "Disk SN ABC123" \
  --write-blocker "Tableau TX1 SN WB-01 verified read-only" \
  --tool "RapidTriage" \
  --tool-version "dev" \
  --whole-source-sha256 "<64 hex chars>" \
  --notes "Recorded before processing" \
  --json
rapidtriage case-acquisition ./case.db --case-id CASE-001 --list --json
```

Administrators should also review `docs/rapidtriage-admin-deployment-guide.md`, `docs/rapidtriage-training-curriculum.md`, `docs/rapidtriage-lts-hotfix-policy.md`, and `docs/rapidtriage-support-sla.md`, then run `scripts/check-dependencies.py` as part of release preparation.

Case DB report exports also include legal-defensibility metadata for reviewed items: `custody_workflow`, `acquisition_hash_workflow`, `audit_integrity`, `reproducibility`, `acquisition_metadata`, `timezone_validation`, `clock_skew_analysis`, `contamination_warnings`, per-item `provenance`, `validation_assessment`, and `legal_limitations`. These sections help an analyst explain where a report candidate came from, which review action selected it, what hash/parser/offset data exists, what warnings remain, and which audit rows form the export-time hash chain.

## Portable Reviewer Bundle

Use a bundle when a reviewer should see selected evidence metadata, review state, hashes, and the report draft without receiving any evidence file (neither the image nor copies of the selected files):

```bash
rapidtriage bundle ./rapidtriage-case.json --allowed-root ./mounted-case --output-dir ./review-bundle --json
```

The bundle includes `rapidtriage-reviewer.html`, selected evidence JSON, a hash manifest, report drafts/exports, report export hashes, `rapidtriage-court-exhibit-index.json`, `rapidtriage-tamper-evident-audit-bundle.json`, `rapidtriage-submission-readiness.json`, `rapidtriage-bundle-manifest.json`, an audit file, and an archive SHA256. The court exhibit index assigns exhibit IDs to selected rows, records exhibit row hashes, generated-output hashes, selected-evidence manifest hashes, `court-exhibit-package-manifest-v1`, external signing slots, and verification steps. The tamper-evident audit bundle records an export-time hash chain for generated outputs, `tamper-evident-audit-manifest-v1`, and an external signing slot. `rapidtriage-submission-readiness.json` ties #64 citation verification, #89 report reproducibility, #90 source provenance completeness, #94 court exhibit ZIP readiness, and #100 tamper-evident audit readiness into one matrix with row hashes, final archive SHA256, detached-signature slots, and explicit external blockers. The reviewer HTML includes a quick preview, review status counts, reviewer checklist, selected evidence table, and the report draft. It does not include the original evidence image, so reviewers must request the authoritative source evidence if a path needs re-checking.

Every case report template states the Rapid version and source digest that analysed the evidence, the engines used and why one was replaced, the source image SHA-256, time zones, caps and truncations, and every step that failed, stopped early or was skipped. These come from the run summary and the run audit; a value they do not hold is printed as `알 수 없음(기록 없음)`. The web server passes both records by itself. The `bundle` command reads `rapidtriage-run-summary.json` beside the case JSON, or the file given with `--run-summary`, and the `rapidtriage-run-audit.json` in the same folder.

### Verifying a received deliverable

The recipient checks a bundle, or a whole run output folder, with nothing but the deliverable and an offline Rapid install:

```bash
rapidtriage verify ./review-bundle.zip
rapidtriage verify ./rapidtriage-run-fraud
rapidtriage verify ./rapidtriage-run-fraud/rapidtriage-run-audit.json --json
```

Every recorded hash of a delivered file and the audit hash chain are computed again. The Korean output names each file that is missing, changed or not in any record, and each broken chain. Exit code 0 means every recorded hash matched; 1 means a mismatch, an unreadable input, or an item that could not be checked (a bundle made before this command has two files without a recorded hash). Work done after the run ended (review marks in `rapidtriage-case.db`, new analyses) shows up as changed or extra files. ZIPs with unsafe or repeated names, or beyond the size limits, are refused; nothing is unpacked to disk and links are not followed.

`verify` checks integrity only. The records are not signed, so it does not show who made them or whether files and records were replaced together. Give the archive SHA-256 to the recipient separately: it is in `<bundle>.zip.sha256` beside the archive and in the `X-RapidTriage-SHA256` header of the bundle download.

Before handing a case report over, check its numbers against the records it was made from (useful after the markdown was edited by hand):

```bash
rapidtriage report-numbers ./rapidtriage-case-report.md --case ./rapidtriage-case.json \
  --manifest ./rapidtriage-submission-manifest.json --run-summary ./rapidtriage-run-summary.json
```

Count and size lines the generator writes from records (`검토 항목 수`, `보고서 포함 후보 수`, `해시 산출 항목 수`, `해시 산출 제외 항목 수`, the Korean template's equivalents, `처리 경고 수`, and each evidence item's `크기: N바이트`) must equal their record; any difference prints the line, the record path and the recorded value and exits 1. A record a line needs but that was not given makes the verdict `incomplete`. Every other number in the prose (scope, conclusion, analyst notes) is listed as `typed` when no value of the given records shows as that number, for a person to check by hand; `recorded` only means some record value matches and can be a coincidence. Code spans (paths, hashes, IDs), dates and times, heading numbers, bare years and bare single digits are not listed. `--json` prints the full result.

## Security Notes

Rapid web defaults to `127.0.0.1`. To bind to `0.0.0.0` (or any non-localhost address) use `--remote` with a token and the server roots: the evidence folders remote users may analyse and the folders runs may write to. Without both root lists — or with an output root that is, contains, or lies inside an evidence root — any non-localhost bind refuses to start, `--auth-token` and `--allow-remote-without-auth` included.

```bash
RAPIDTRIAGE_ANALYSIS_ROOTS=/srv/evidence \
RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS=/srv/rapidtriage-out \
RAPIDTRIAGE_TOKEN="change-me" \
rapidtriage web --remote --host 0.0.0.0
```

On Windows (PowerShell) set the same variables with `$env:NAME = "..."` and separate several folders with `;`.

In the browser console, set:

```javascript
localStorage.setItem("rapidtriage.authToken", "change-me")
```

Rapid only accepts the token through the `X-RapidTriage-Token` header. Do not place tokens in URLs or query strings.

Do not expose Rapid directly to the internet. Treat source-file download endpoints as sensitive because they may reveal evidence contents.

## Limitations Compared With AXIOM

Rapid is not a full AXIOM replacement yet. It has early evidence routing, run outputs, Case DB search/review, reports, hashes, and a local web UI. It does not yet include broad mobile/cloud acquisition, deep filesystem carving, signed commercial validation, or AXIOM-scale parser coverage.
