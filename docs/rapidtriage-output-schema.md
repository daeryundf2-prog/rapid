# rapidtriage output schema

`rapidtriage` output is frozen by two artifacts in this repository:

- machine-readable JSON Schema files in `rapidtriage/schemas/*.schema.json`
- representative samples in `docs/samples/*.sample.json`

Any change to command output, nested object layout, field naming, or timestamp/path semantics must update the schema files, sample JSON, README examples, and tests in the same change.

Generation and collection times (`generated_at`, checkpoint `recorded_at`, and similar fields) are timezone-aware UTC ISO 8601 strings with an explicit `+00:00` offset, the same basis as event times. Schema fields typed `format: date-time` follow RFC 3339 and therefore require an offset; `tests/schema_validation.py` rejects naive values.

The rule file format and the fields that `--rules` adds are described in `docs/rapidtriage-rule-engine.md`.

## Schema files

- `rapidtriage/schemas/manifest.schema.json`
- `rapidtriage/schemas/docs.schema.json`
- `rapidtriage/schemas/files.schema.json`
- `rapidtriage/schemas/extract.schema.json`
- `rapidtriage/schemas/artifacts.schema.json`
- `rapidtriage/schemas/run-summary.schema.json`
- `rapidtriage/schemas/timeline.schema.json`
- `rapidtriage/schemas/indicators.schema.json`
- `rapidtriage/schemas/compare.schema.json`
- `rapidtriage/schemas/case.schema.json`
- `rapidtriage/schemas/submission-manifest.schema.json`

## Sample files

- `docs/samples/rapidtriage-manifest.sample.json`
- `docs/samples/rapidtriage-docs.sample.json`
- `docs/samples/rapidtriage-files.sample.json`
- `docs/samples/rapidtriage-extract.sample.json`
- `docs/samples/rapidtriage-artifacts.sample.json`
- `docs/samples/rapidtriage-run-summary.sample.json`

## Command overview

| Command | Default output | Notes |
| --- | --- | --- |
| `rapidtriage manifest ROOT` | `rapidtriage-manifest.json` | provider inventory plus embedded artifact rows |
| `rapidtriage docs ROOT -k KEYWORD` | `rapidtriage-docs.json` | document candidate list and keyword hits |
| `rapidtriage files ROOT` | `rapidtriage-files.json` | metadata-only candidate file scan |
| `rapidtriage extract INPUT_JSON OUTPUT_DIR` | `OUTPUT_DIR/rapidtriage-extract-manifest.json` | copied originals plus hash/mtime manifest |
| `rapidtriage artifacts ROOT --kind KIND` | `./rapidtriage-artifacts-KIND.json` | dedicated collector output for one artifact family |
| `rapidtriage vsc-compare CURRENT SNAPSHOT...` | `rapidtriage-vsc-compare.json` | current-vs-VSC snapshot deleted/added/modified candidates, optionally hash-confirmed |
| `rapidtriage vsc-extract CURRENT SNAPSHOT... --output-dir DIR` | `DIR/rapidtriage-vsc-extract.json` | copied VSC deleted/modified snapshot files with source/destination hashes |
| `rapidtriage compare LEFT RIGHT` | `rapidtriage-compare.json` | two-file A/B review with hashes, changed fields, and bounded text diff preview |
| `rapidtriage carve ROOT --output-dir DIR` | `DIR/rapidtriage-carve.json` | bounded JPEG/PNG/PDF/ZIP carving candidates with source offsets, SHA256, status, and optional extracted bytes |
| `rapidtriage run ROOT --mode MODE` | `OUTPUT_DIR/rapidtriage-run-summary.json` | workflow summary JSON plus `rapidtriage-run-report.md`, `rapidtriage-timeline.json`, and `rapidtriage-timeline-report.md` |
| `rapidtriage search RUN_OUTPUT -k KEYWORD` | `rapidtriage-search.json` | unified keyword search over completed run outputs, including optional OCR |
| `rapidtriage validation --output-dir DIR` | `DIR/rapidtriage-validation-package.json` | release checks, required commands, required documents, known limits, and validation report sidecar |

## `validation` JSON

Top-level keys:

- `command`
- `generated_at`
- `platform`
- `score_target`
- `status`
- `output_dir`
- `outputs`
- `checks`
- `release_artifact_requirements`
- `independent_validation_plan`
- `support_sla_template`
- `recommended_commands`
- `required_documents`
- `known_limits`
- `release_decision`

## `manifest` JSON

Top-level keys:

- `generated_at`
- `root`
- `platform`
- `keywords`
- `providers`

Each provider row contains:

- `name`
- `description`
- `target_platform`
- `supported`
- `artifacts`

Each artifact row contains:

- `provider`
- `artifact_type`
- `path`
- `supported`
- `details`

Current Windows artifact collector rows surfaced through `manifest` include:

- `windows-browser-artifacts`
- `windows-recent-files`
- `windows-os-account`
- `windows-execution`
- `windows-filesystem`
- `windows-eventlog`
- `windows-registry`
- `windows-shellbags`
- `windows-prefetch`
- `windows-system`
- `linux-system-artifacts`
- `macos-system-artifacts`

Browser artifact `details` include the raw `history`/`downloads` rows plus normalized review pivots:

- `internet_usage_count`
- `ai_usage_count`
- `ai_conversation_candidate_count`
- `internet_category_counts`
- `top_domains`
- `internet_usage[]` rows with `url`, `domain`, `category`, `visit_count`, and `last_visited_at`
- `ai_usage[]` rows with `ai_service`, `url`, `domain`, `title`, `query_hint`, `prompt_hint`, `confidence`, and `last_visited_at`
- `ai_conversation_candidates[]` preview rows recovered from browser storage when available
- `source_path` and `source_hashes` for the browser database

When AI service visits are detected, the browser collector also emits `browser-ai-usage` on Windows or `macos-browser-ai-usage` on macOS. These rows are review-oriented evidence that a browser visited an AI service; they do not claim complete prompt recovery unless the prompt appears in URL parameters, titles, cache, or another parsed source.

When browser storage contains recoverable AI-like message snippets, the collector emits `browser-ai-conversation` or `macos-browser-ai-conversation`. These rows include `conversation_candidates[]` with `direction` (`question`, `answer`, or `context`), `role`, `text`, `ai_service`, `storage_area`, source path, and confidence. They also include `transcript_pairs[]`, `complete_pair_count`, orphan question/answer counts, `transcript_completeness_score`, and `transcript_validation_status` so reviewers can prioritize paired question/answer evidence. Treat them as review candidates because browser caches and LevelDB fragments may be partial or stale.
Service export conversation rows can carry per-row `source_json_pointer`, `source_locator_type`, `text_sha256`, `row_citation_hash`, and `export_schema_profile` fields so a GUI can jump from a Q/A candidate back to the original JSON/JSONL export object before report use.
Browser storage inventory rows may include per-store `source_context_profile` objects with bounded extension manifest, cache signature, SQLite schema/header, and session structure hints. This prevents cache/session/extension/sync inventory rows from being overstated as complete browser-version schema decoding.
On macOS Safari, download rows can be sourced from LaunchServices `QuarantineEventsV2` and carry `download_evidence=macos-quarantine`, the quarantine source table/row ID, source path/hash, and agent provenance.

## `docs` JSON

Top-level keys:

- `command`
- `root`
- `generated_at`
- `summary`
- `manifest`
- `candidates`
- `results`
- optional `scan_scope_root` when produced inside `run`
- optional `index` metadata when a processed-text index sidecar is written

Current supported document kinds include:

- plain text/config/log/data: `txt`, `log`, `csv`, `tsv`, `md`, `json`, `jsonl`, `xml`, `yaml`, `yml`, `ini`, `cfg`, `conf`, `eml`
- markup/rich text: `html`, `htm`, `rtf`
- office/open document: `docx`, `xlsx`, `pptx`, `odt`, `ods`, `odp`
- PDF: `pdf`

`summary` contains:

- `candidate_count`
- `match_count`
- `supported_extensions`

`results[]` contains:

- `path`
- `kind`
- `matched_keywords`
- `preview`
- `size`

## `files` JSON

Top-level keys:

- `command`
- `root`
- `generated_at`
- `filters`
- `summary`
- `candidates`
- optional `scan_scope_root` when produced inside `run`

`filters` contains:

- `categories`
- `name_contains`
- `path_contains`
- `extensions`
- `modified_after`
- `modified_before`
- `limit`

Default file categories remain:

- `documents`
- `archives`
- `databases`
- `executables`
- `emails`
- `disk-images`
- `mobile-images`
- `memory-dumps`
- `vehicle-images`
- `images`

The evidence-container categories are aligned with common Magnet AXIOM evidence source formats, including EnCase/FTK/AFF4/raw/VM/mobile image families, memory dumps, and iVe vehicle exports.

Each candidate row contains:

- `path`
- `name`
- `extension`
- `size`
- `modified_at`
- `modified_epoch`
- `categories`
- `reasons`

## `extract` JSON

Top-level keys:

- `command`
- `source_command`
- `input_json`
- `root`
- `generated_at`
- `output_dir`
- `filters`
- `summary`
- `entries`
- `skipped`

Common `entries[]` fields:

- `original_path`
- `extracted_path`
- `relative_path`
- `sha256`
- `modified_at`
- `size`

Source-specific `entries[]` fields:

- from `files`: `categories`
- from `docs`: `kind`, `matched_keywords`

## `submission-manifest` JSON

The web API can generate `rapidtriage-submission-manifest.json` from reviewed case evidence. By default it hashes only bookmarks marked as report candidates.

Top-level keys:

- `command`
- `generated_at`
- `case_id`
- `title`
- `hash_algorithms`
- `options`
- `summary`
- `items`
- `skipped`

Each `items[]` row preserves bookmark/review context plus an `evidence` object containing:

- `path`
- `name`
- `size`
- `modified_at`
- `hashes.md5`
- `hashes.sha1`
- `hashes.sha256`

Rows are skipped when the source path is unavailable, missing, outside the run evidence roots, or exceeds the configured item cap.

## `case-report` exports

The web API can generate `rapidtriage-case-report.md`, `rapidtriage-case-report.html`, `rapidtriage-case-report.docx`, `rapidtriage-case-report.pdf`, and `rapidtriage-case-report.exports.json` from `rapidtriage-case.json` and `rapidtriage-submission-manifest.json`.

The report draft includes:

- a cover with title, case number, examiner, organization, requester, date and report number (a field without a value is a blank line)
- the evidence: name, kind, size, partitions, SHA-256 and whether it was compared with an acquisition hash, time zone
- the findings: a summary table, then one block per item with its place inside the evidence, times in KST and UTC, state, key values, excerpt or picture, verdict, note and citation
- the limits that bear on these findings, then an empty conclusion for the examiner
- appendices: processing record, program and engines, every recorded limit, file hashes, file locations

The Markdown file is the source of the other three. Its first line is a comment with the header and footer data, and pictures are data links at its end. The HTML export is intended for browser review and printing. The DOCX export uses real styles, repeated table headers and page number fields for editing in Word. The PDF export is A4 with embedded Korean fonts and is generated without external rendering tools. The export manifest records each report file path, filename, size, and SHA256 so the delivered report set can be verified later.

## `artifacts` JSON

The independent `artifacts` command exposes one collector per invocation.

Artifact rows preserve the legacy shape (`provider`, `artifact_type`, `path`, `supported`, `details`) for compatibility, and also attach `artifact_record` to every emitted row. `artifact_record` follows `ArtifactRecordV1` so GUI, search, review, report, JSONL, and future columnar stores can share one row contract while individual collectors are still being deepened. The payload-level `artifact_record_contract` records adapter version, valid/invalid row counts, and whether the output is GUI-usable.

Top-level keys:

- `command`
- `kind`
- `generated_at`
- `root`
- `provider`
- `summary`
- `artifacts`
- `artifact_record_contract`

Current CLI kinds:

- `browser`
- `recent-files`

The collector interface is intentionally narrow so additional Windows-specific collectors such as shellbags, eventlog, and registry can be exposed without changing the top-level output contract.

Event log artifact rows use open-ended `details` so parser-specific fields can evolve. Current normalized event rows include `event_id`, `provider_name`, `channel`, `event_family`, typed user/process/network pivots, `event_message`, `message_rendering`, and `event_semantics_profile`. The semantics profile is a GUI/report aid that records analyst severity, review questions, primary pivot fields, populated source values, risk tags, correlation targets, and validation requirements for high-value Windows events. The `message_rendering` object records whether the message came from an imported export field, a provider manifest/catalog template, a Rapid built-in fallback template, or an unresolved native provider template; manifest/catalog rendering can preserve template field specs, `valueMap`/`bitMap` mapped display labels, raw source values in `used_fields`, rendering confidence, provenance, and limitations. Native EVTX rows can also include `evtx_record_provenance`, `evtx_native_parse_profile`, `evtx_binxml_grammar_coverage_profile`, `evtx_binxml_grammar_coverage_profile_hash`, `evtx_message_rendering_profile`, `evtx_validation_checks`, and `evtx_recovery_context`; invalid record headers are emitted as `eventlog-record-candidate` rows with offset, integrity, confidence, and caution-label fields. Native BinXML value fields now include best-effort CDATA, character-reference, entity-reference, processing-instruction target, processing-instruction data token rows, and bounded nested `BinXmlType` payload profiles (`evtx-nested-binxml-value-v1`) with payload hash, parser status, field map, token counts, and previews when present, while keeping unsupported-token counts explicit. The grammar coverage profile records observed token names/counts, unsupported token names/counts, decoded/unknown/unvalidated value types, nested BinXML counts, warnings, and reportability blockers so analysts can filter EVTX rows by parser-depth risk before citation. The EVTX citation manifest preserves record offset/hash locators, rendered-message hash, bounded EventData field citations, validation-matrix pass/fail IDs, reportability blockers, and a stable manifest hash for review/report handoff. Recovery corpus diff normalization reads both top-level fields and nested `evtx_recovery_evidence`/`evtx_recovery_context` values so validation can compare real generated rows without hand-flattening. Native chunk structure rows are emitted as `eventlog-chunk` with `evtx_chunk_header`, `evtx_chunk_integrity`, slack bounds, and checksum-observation fields.

Registry artifact rows also keep parser-specific `details` open-ended. Native hive rows can include `registry-key-tree-node` for best-effort key reconstruction, `registry-key-recovery-candidate` for free/deleted `nk` key cells, and `registry-value-recovery-candidate` for free/deleted `vk` value cells, with source offsets, hbin scan method, allocation state, confidence, validation guidance, transaction-log evidence, `registry_transaction_replay_profile`, and cautious recovery metadata. Key-tree rows also carry `registry_subkey_list_profile`, `registry_value_list_profile`, and `registry_key_tree_reconstruction_profile` so reviewers can see the exact `lf`/`lh`/`li`/`ri` subkey-list cells, value-list offsets, decoded child/value counts, list-cell hashes, parent-chain/root reachability, backlink consistency, and bounded reconstruction blockers instead of relying only on a final path string. Deleted-cell rows also carry `registry_recovery_identity_profile`, allocator-context hashes, allocator-neighbor-context hashes, and recovery identity hashes so second-parser/oracle diffs can prove the exact offset/signature/size/allocation/name/data candidate being reviewed. The registry key-tree diff helper compares nested generated artifact rows against trusted exports using path, cell offset, parent offset, subkey names, value names, linked child/value counts, last-write time, root reachability, and backlink consistency. Adjacent `LOG1`/`LOG2` files are now hashed, header-inspected for recognized transaction-log signatures such as `HvLE`/`HvLG`, and summarized by `registry-transaction-replay-validation-v1` without applying replay; that profile records hive dirty/sequence state, log sequence rows, complete-pair status, and replay preflight readiness. Deleted/free-cell profiles include false-positive controls, allocator neighbor context (`registry-allocator-neighbor-context-v1`), previous/next scanned cell summaries, same-hbin checks, gap-to-next-cell hints, and do-not-report-as-fact wording until independent offset/corpus validation is attached.

Windows validation profiles are intentionally emitted inside artifact `details` instead of being kept only in documentation. Current Windows rows may include `registry_user_activity_profile`, `sam_security_system_deep_parser_profile`, `shellbag_analyst_review_profile`, `system_source_citation_profile`, `system_analyst_review_profile`, and `browser_analyst_review_profile`. These profiles record the normalized row contract, decoded component flags, source provenance, reportability decision, large-data controls, commercial blockers, and exact checks required before court/report-grade use. The analyst review profiles are optimized for GUI/report handoff: they expose severity, evidence interpretation, "not proof of" warnings, analyst questions, primary pivots with populated source values, correlation targets, risk tags, failed validation checks, and commercial blockers for weak or partially decoded Windows artifacts.

Cloud API collection requests may include `pagination_execution_profile` (`cloud-api-pagination-execution-v1`) when a manifest declares an implemented bounded pagination strategy such as `next_link_field`. The profile records executed page counts, per-page response sidecar paths and SHA-256s, attempts, response status codes, hashed next-page cursors, and hashed delta/sync tokens. Tokens are not written.

Windows OS/account, execution, and Windows Search rows use the same open-ended `details` model. OS/account rows may include account lifecycle, service configuration, mounted-device, LSA-sensitive-location, privilege-assignment, exported group-membership hint, SAM account-candidate, SAM group-candidate, and profile summary records; account lifecycle rows can include SAM F/V binary presence metadata, first-pass SAM F timestamp/RID/UAC candidates, SAM V UTF-16 string candidates, SAM V offset/length layout string candidates such as user name, full name, comments, home/profile paths, validation checks, and validation blockers. Account lifecycle rows also include `sam_security_context_manifest`, a stable hashable citation package for normalized group/privilege/service/LSA context rows with per-row hashes, account identity, source hash, secret-redaction policy, reportability blockers, and Case DB indexing safety. #6 account, group, privilege, LSA secret-metadata, and native SAM candidate rows also include `sam_security_system_row_manifest` plus `sam_security_system_row_manifest_hash`, which record stable row identity, source hashes, required trusted-diff fields, validation summaries, redaction policy, and reportability blockers; they now also include `sam_security_system_validation_profile` plus `sam_security_system_validation_profile_hash`, a stable validation gate that binds the row to its SAM F/V candidate status, alias-member binary reconstruction status, SECURITY secret authority/redaction gate, trusted-diff required fields, pass/fail validation IDs, and domain/transaction-log blockers. `os-account-trusted-diff-v1` exposes `field_coverage` and refuses commercial evidence when required account/group/privilege/secret fields are absent. SECURITY/LSA rows may include exported secret value names, value types, byte counts, hashes, entropy, and timestamp candidates without decrypting secrets. Exported group-membership rows include member SID/name lists, source typing, count semantics, validation checks, and native SAM alias-member blockers. Execution rows may include Amcache export/native-hive candidates, bounded native Amcache nearby-string row clusters with source offsets, SHA1 candidates, timestamp candidates, and metadata candidates; Amcache rows now include `amcache_evidence` and `amcache_schema_version_profile` with source key, normalized path/hash identity, schema-family hint, and timestamp semantics. Execution rows may also include ShimCache caveated entries, native SYSTEM hive ShimCache/AppCompatCache bounded path clusters with `cache_order`, `source_offset`, nearby timestamp candidates, and not-proof-of-execution warnings; Execution rows may also include PowerShell history commands, SRUM imports, SRUDB string pivots, native SRUDB validation metadata, SRUM table-family candidates, and bounded `srum-row-candidate` string-cluster rows with `nearby_string_count`, `nearby_offsets`, row-cluster string samples, field-presence profiles, and validation checks. Windows Search EDB rows include `edb_semantics_warning`, which says for source-tool exports, database inventory, string pivots, page candidates, table candidates, and row candidates what the row does not show. Windows Search EDB row candidates may include page-local `page_offset`, `page_sha256`, `page_table_marker_hits`, `field_presence_profile`, and page-local correlation flags; these are source-citation aids, not full native ESE row decoding.
Windows system rows for Task Scheduler, Defender support logs, Firewall logs, WER reports, and WMI repository files include `line_references` (the source line of each value of the row); WMI rows also include `binary_offset_references` (its byte offset).

ShimCache rows for #8 expose `shimcache_layout_profile`. It preserves cache-order/source-offset identity, timestamp and OS-build layout caveats, and explicit `standalone_execution_proof=false` so GUI/report consumers can use ShimCache as a program-presence/cache-order lead without overstating execution.

Windows system rows may also include Explorer cache, Activities/Notifications/UWP, web-server log, and webshell triage records. `webshell-source-candidate` rows can include `webshell_semantic_profile`, source-code evidence spans, external rule sidecars, IIS site correlation, web-log correlation, and filesystem/log timeline correlation.

Windows filesystem rows may include MFT/USN import records and native `$MFT`/`$J` inventory. Native MFT rows can include update-sequence validation, common attribute summaries, FILETIME timestamp validation, resident data hashes, bounded nonresident `$DATA` runlist preview decoding, bounded `$ATTRIBUTE_LIST` extension-record resolution when referenced extension records are present in the same bounded scan window, bounded parent-chain path candidates when parent records are present in the scanned window, validation checks, and parser confidence; full-volume attribute-list/data-run/path reconstruction still requires dedicated validation. The bounded attribute-list profile records resolved/unresolved entry counts, extension record numbers, sequence-match status, and matching extension attribute counts. Native USN rows can include bounded scan metadata, record cursor/next-cursor offsets, v2/v3 reference metadata, filename UTF-16 validation, v4 extent offset/length previews, bounded MFT path correlation when a USN FRN or parent FRN matches the scanned MFT cache, journal-level `bounded_mft_replay_preview` counts/path samples, `mft_bounded_path_cache_profile` cache quality counts/warnings, `usn_path_reliability_profile` correlation/cache confidence and review priority, `rename_pair_preview` OLD/NEW candidate pairs, `delete_lifecycle_preview` create/delete candidate lifecycles, `bounded_state_replay_preview` create/rename/delete state-transition samples, `timeline_review_candidates` rename/create/delete timestamp pivots, large-record sizing, timestamp ranges where available, validation checks, and `commercial_grade_ready=false` blockers because full replay/correlation and large-corpus pagination validation still require dedicated validation. Rename-pair path candidates prefer parent-cache plus the USN OLD/NEW filename for the event-time path, while preserving `old_frn_path_correlation`/`new_frn_path_correlation` so reviewers can see the bounded MFT cache evidence separately from the event-name path. The bounded state replay sorts by USN/cursor and applies create, rename, and delete effects to a limited in-memory FRN path state; each transition carries `timeline_type`, `reportability`, `validation_required`, and blocker fields so timeline/report output keeps the same caution instead of presenting a replay preview as fact.
Native ShellBags rows may include `shellbag_depth_manifest` and `shellbag_analyst_review_profile`, separating source hive/key provenance, BagMRU/Bags candidate relationships, timestamp hints, binary shell-item decode state, transaction-log/deleted-slack validation state, citation refs, reportability limits, analyst pivots, and commercial blockers so reports cannot accidentally overstate key-path candidates as final folder-access testimony.
The web artifact workbench reads the same MFT/USN fields for preview/detail cards, showing bounded path candidates, journal replay correlation counts, OLD/NEW rename pair samples, create/delete lifecycle samples, and `source-hex-range` locator links for available record offsets/cursors with the same court-readiness warning.

## `run-summary` JSON

`run` produces:

- `rapidtriage-manifest.json`
- `rapidtriage-docs.json`
- `rapidtriage-files.json`
- `rapidtriage-e01.json` when the input is a direct `.E01` image
- `artifacts/rapidtriage-artifacts-*.json`
- `docs-extract/rapidtriage-extract-manifest.json`
- `files-extract/rapidtriage-extract-manifest.json`
- `rapidtriage-run-summary.json`
- `rapidtriage-run-report.md`
- `rapidtriage-timeline.json`
- `rapidtriage-timeline-report.md`
- `rapidtriage-indicators.json`

Current run modes:

- `seizure`: browser, recent files, Windows OS/account, event log, execution, filesystem, system-artifact, Linux system, and macOS system collectors.
- `fraud`: browser, recent files, Windows OS/account, event log, execution, filesystem, system-artifact, Linux system, and macOS system collectors.
- `hacking`: browser, recent files, Windows OS/account, event log, execution, filesystem, system-artifact, Linux system, and macOS system collectors.
- `recovery`: recent files, Windows OS/account, event log, filesystem, Linux system, and macOS system collectors.

`rapidtriage-run-summary.json` top-level keys:

- `command`
- `mode`
- `generated_at`
- `root`
- `source`
- `scan_scope_root`
- `output_dir`
- `profile`
- `outputs`
- `steps`
- `workflow`
- `processing`
- `summary`
- `highlights`

`profile` contains:

- `description`
- `keywords`
- `docs_extract_kinds`
- `file_extract_categories`
- `file_scan_categories`
- `file_scan_path_contains`
- `preferred_locations`
- `artifacts_kinds`

`source` records the original input and the analysis root. For direct `.E01` input, `source.type` is `e01`, `source.source_path` points to the evidence image, and `source.analysis_root` points to the read-only extracted filesystem under the run output directory. Direct raw/split image runs use `source.type=raw-image` and preserve `image_paths`, `partition_start_sector`, and `recovery_mode`. Direct ISO/DMG/WIM/SWM runs use `source.type=archive-image` and record the extraction `tool`; qemu-convertible virtual disks use `source.type=virtual-disk`, `converted_raw_path`, `conversion_tool`, and the downstream Sleuth Kit recovery metadata.

`processing` records user-facing run evidence:

- inferred profile label
- read-only, dry-run, overwrite, resume, and cap settings
- reused output count and reused step names when `run --resume` accepts existing stage JSON
- warning count and highest warning level
- per-step warning messages for empty outputs, read-only skips, capped extraction, or missing source paths

`workflow` appears only in summaries of earlier versions.

`summary` contains aggregated counters for:

- document candidates and matches
- scanned files and file candidates
- provider artifact counts
- dedicated artifact collector outputs
- matched keywords
- file categories
- docs/files extraction counts
- preferred-location candidate counts
- timeline event counts

`summary.counts` is the canonical headline-counter block. Every UI surface reads its numbers from here instead of re-deriving them:

- `validation_issues` — total of `step_warnings` + `parser_errors` (validation issues include both processing warnings and parser errors; the breakdown keeps them separable)
- `validation_issue_breakdown.step_warnings` — `processing.warning_count` (step-level warning/notice items)
- `validation_issue_breakdown.parser_errors` — sum of per-step `parser_error_count`
- `outputs` — number of registered output entries
- `artifacts` — total artifact rows across artifact groups
- `docs` — matched document count
- `files` — file candidate count
- `timeline_events` — timeline event count
- `review_items` — bookmarked include-in-report count; written as `0` at run time and refreshed from `rapidtriage-case.json` when the API serves the summary, because review state changes after the run completes
- `indicators` — extracted indicator (IOC) count

Run summaries written before this block existed are backfilled by the API with the same formulas (`rapidtriage/core/run/summary/: derive_counts`), so `summary.counts` is always present on `/api/runs/{run_id}` and `/api/runs/{run_id}/summary` responses.

### v2 workbench browse endpoints

The React workbench (`/v2`) reads the same run outputs through one additional browse endpoint:

- `GET /api/runs/{run_id}/tree` — returns `{"run_id", "root", "nodes"}` where `nodes` is the evidence-tree hierarchy with per-node `id`, `label`, `count`, optional `collection` (`files`, `artifacts`, `docs`, `timeline`, `indicators`, `review`, `issues`), optional `kind`/`artifact_type`/`category` filters, and nested `children`. Artifact nodes are grouped into analyst-facing categories (OS 계정, 이벤트 로그, 레지스트리, 실행 흔적, 파일 사용, 원격 접속, 브라우저, 메신저·메일, 클라우드 내보내기, 모바일, 미디어, 문서, 메모리, 파일시스템·시스템) and per-node counts come from each output's `summary` block via a bounded head scan, so the endpoint does not fully parse multi-MB artifact payloads. Node counts follow `summary.counts` semantics.
- `/tree` also returns `questions`: for each examiner question (`exec`, `usb`, `logon`, `hidden`, `photo`, `docs`, `mail`, `browser`, `download`, `time`) its `count`, the list that holds exactly those rows (`rows`: `collection` with `kind` or `category`) and an optional Korean `remark` about damaged or separately listed records.
- `GET /api/runs/{run_id}/files?scope=deleted` — each deleted file once, recovered or only listed. The files output counts them in `summary.deleted_file_count`.
- `GET /api/runs/{run_id}/evidence-paths` — what the console needs to show a stored path as `evidence name › \path inside`: evidence names, extraction roots and the original locations of recovered files. Stored paths are not changed.

`highlights` currently contains:

- `document_hits`
- `recent_file_candidates`
- `large_file_candidates`
- `preferred_location_candidates`

`rapidtriage-run-report.md` is a Korean summary: the evidence and counts, what limits the result, one table row per step that kept records, the files and addresses to look at first, extraction counts, then settings and file locations. Collectors that found nothing share one sentence.

## CLI help examples

Keep `--help` output aligned with the current interface for:

- `rapidtriage --help`
- `rapidtriage docs --help`
- `rapidtriage files --help`
- `rapidtriage extract --help`
- `rapidtriage artifacts --help`
- `rapidtriage run --help`
