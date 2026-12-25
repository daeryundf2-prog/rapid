# Rapid E01/Ex01 Workflow

Rapid can identify E01/Ex01 files and can run direct extraction only when external forensic tools are available.

## What Happens Today

When you select an E01/Ex01 directly:

1. Rapid checks for `ewfmount`, `mmls`, and `tsk_recover`.
   The preflight output records each tool's role, resolved path, version command attempts, version result, package/install hint, Windows/WSL2 guidance, and a structured remediation summary.
2. If the tools exist, Rapid mounts/exposes the image through `ewfmount`.
3. It uses `mmls` to enumerate partitions and chooses the largest supported filesystem partition by default.
   Analysts can override this with an explicit start sector when a case requires a different partition.
4. It uses `tsk_recover` to recover files into the run output staging directory.
5. It runs the normal folder triage workflow on the recovered filesystem.
   The Windows-focused run now includes browser history/downloads/AI-use hints, recent files and JumpLists,
   EVTX/event-log exports, Windows Search/`Windows.edb` pivots, remote-access traces, execution artifacts,
   Registry/NTUSER/UsrClass activity, ShellBags review rows, Prefetch, NTFS MFT/USN pivots, SRUM, tasks,
   Defender/firewall/WMI/WER-style system artifacts, document text search, file categorization, timeline,
   indicator summary, extraction manifests, and the run report.

For split EWF sets, the output records `segment_set_profile`: selected segment, discovered segment count,
segment numbers, contiguous/missing-segment warnings, selected-is-first status, total segment bytes, and a
commercial note that this is filename/sequence provenance rather than native EWF segment-table decoding.

If any required tool is missing, direct E01 processing is blocked and the UI/API tells you to mount or export first.

The GUI `Check evidence support` action now shows a compact E01 readiness card:

- available vs missing tool count
- exact missing tool names
- operator-facing remediation steps
- per-tool details such as purpose, path/version, and install hint
- fallback strategy: direct extraction when ready, mount/export-first when blocked
- operator runbook commands for preflight, smoke/plan, run, and review

## Recommended Windows Workflow

On Windows, a native Sleuth Kit build with EWF support can read E01/Ex01 directly without `ewfmount`; WSL2 or a separate forensic mounting/export workflow remain reliable alternatives.

### Native fallback path (`python-native-ewf`)

When neither `ewfmount` nor an EWF-capable Sleuth Kit is available, `extract_e01_to_directory` decodes the image in-process (`rapidtriage/core/e01_native/`). `pyewf` (the `native-e01` extra) opens the EWF set and the Rust engine `rapid_extract_native` recovers the files:

- reads segmented EWF sets directly via `pyewf` (segment discovery from the `.E01`-`.Exx` naming pattern)
- parses MBR (logical drives included) and GPT partition tables natively and selects the largest supported filesystem, NTFS before FAT/exFAT (manual `--e01-partition-start-sector` override is honored)
- walks the allocated NTFS tree and performs a best-effort deleted-MFT-record sweep into `_deleted_mft/`; each directory entry is followed by its own MFT reference, never looked up by name, so entries whose names differ only in case (POSIX namespace, case-sensitive directories) are each recovered, while a DOS 8.3 alias of a record already listed under its long name is skipped and counted in `alias_skips`
- gives each recovered file (and the `MFT.bin` dump) its record's `$STANDARD_INFORMATION` last access / modification time, else the first `$FILE_NAME` pair, so parsers reading a copy's file time see evidence time; a record without a time from 1970 on keeps the extraction time and is counted in `time_restore_skips` (with a warning)
- writes `_system/deleted_files.jsonl`: one row per deleted file whose FILE record is still readable, with its original path, `path_state` (`complete`, `parent-gone`, `parent-reused`, `parent-damaged`, `unnamed`), record times, and whether its clusters are free, partly reused or reused in `$Bitmap` now (`content`), plus `valid_size` when less than its size was ever written. The files stage marks these rows deleted, every other file of the tree allocated, and adds a row for a deleted file that was not extracted. `native_ntfs_facts.deleted_files` has the counts
- writes `_system/existing_files.jsonl` in the same pass over the `MFT.bin` copy: one row per name of each file and folder in use, with the keys of the deleted-file log (`output_path`, `source_path`, `record`, `sequence`, `size`, `attributes`, the four `$STANDARD_INFORMATION` times to 100 ns, `time_source`) and `name_times`, the `$FILE_NAME` times of that name that differ. It covers the volume, not only what was extracted. The files stage takes `fs_*`, `fn_*`, `modified_at_origin: listing`, attributes and `recovery.mft_ref` from it; a file it does not name, or a path several records claim, keeps `acquisition-copy`. As with `fls`, only files of the categories a run selects get timeline events; the others have their times in the inventory rows. On the timeline a time of an `mft-record` row that a file event already has joins that event (`labels`, `details.also_in`). `recovered_root_manifest.existing_files` has the counts
- copies `$UsnJrnl:$J` to `$Extend/$UsnJrnl/$J` in the tree, without the hole NTFS leaves before the stored part (`recovered_root_manifest.usn_journal`: status, `first_stored_offset`, SHA-256). The `windows-filesystem` collector lists the first 5,000 records, and from the rest up to 5,000 renames and up to 5,000 creations and deletions, with the full path at that moment (`$MFT` folder names taken back through the journal). Renames: those outside the folders of Windows, programs and application data, then those with a document, archive, database, mail, disk-image, picture or video extension. Creations and deletions: every file and folder outside those folders and in the disc-burning folder, then such files and executables in application data without its caches, cookies and temporary folders. The newest are kept, the notes say how many were left out, and `later_rename_count`, `later_create_count` and `later_delete_count` count all of them
- reads the volume shadow copies (`core/vss_snapshot.py`, `core/e01_native/shadow_files.py`; also for raw images and after a Sleuth Kit extraction, not when `blkcat` is the only reader). Each copy is opened as the volume it was, through its own store and every newer one, and compared with the volume now: by `$MFT` record, by the blocks the stores keep, and by content. `_system/vss/shadow_files.jsonl` has a row per file that is gone (`deleted`) or different (`changed`), and `_system/vss/files/<time>-<store>/<old path>` its old content. `content` says why there is no copy: `not-kept`, `clusters-reused`, `not-proven`, `stored-elsewhere`, `image-damaged`, `not-written`, `unreadable`, `too-large`, `limit`, `no-space`. `_system/vss/vss-metadata.json` (`shadow_files`) has the state and counts of each shadow copy
- enforces a safety cap of 200,000 recovered files; when the cap is hit the run records `truncated` in `command_history`/`native_extraction_stats` and adds an explicit warning
- gives every recovered record its own output file or folder: when another record of the image already took the name (equal after `_safe_component`'s 180-character cut or character replacement, a Win32 device-name prefix, the `_deleted_mft` sweep folder, or the output drive's case/Unicode/8.3 folding), the later record in walk order is written as `<stem>~mft<record>[-n]<extension>`; `native_output_name_collisions` in the recovered manifest lists each one with its source path and MFT segment/sequence (first 1,000), and `native_extraction_stats` counts `name_collision_renames` / `name_collisions_unresolved`. Both extraction engines name files identically.

After a Sleuth Kit extraction the same log is written from `fls`: `tsk_recover -e` puts deleted files into the tree at their old paths. Where one path has an existing and a deleted file, both are read again with `icat`: the existing one keeps the path and each deleted one becomes `_deleted_mft/<inode>-<name>` (`tsk_recover` 4.15.0 for Windows leaves one file that mixes both). `fls` does not tell whether clusters are in use, so `content` is `unknown`, or `reused` for a `realloc` entry; a file the listing does not name stays `unknown`, never allocated.

FAT12/16/32 and exFAT partitions go through a reader of their own (`rapid-fat(python)`), for E01 and raw images alike:

- a disk without a partition table (a USB stick formatted as one volume) is one partition at sector 0
- after the tree, all free space is read for folders no entry leads to (quick format, reused parent folder); their files are listed below `(이름 없는 삭제 폴더 <cluster>)`
- when an image has both NTFS and FAT/exFAT partitions, the NTFS one is extracted unless `--e01-partition-start-sector` names another; the run report lists what was left out
- the tree, statistics and collision report have the NTFS layout; renamed entries are `<stem>~fat<entry>[-n]<extension>`, and deleted files are `_deleted_mft/<entry>-<name>`
- `_system/fat_entries.jsonl` has one row per file, deleted file and skipped entry: the times as stored (without an offset where the volume records none), the recovery method of deleted files, and the reason for each skip. Deleted files without content (`deleted-overwritten`, `deleted-location-lost`, `deleted-earlier-format`) and old names of moved files (`deleted-moved`, with `current_path`) are in it too
- the files stage takes deletion state, times and attributes of every row from it, and adds a row for each deleted file without content
- a file time without a zone is given to the copy as this PC's local time; `fat_extraction.time_basis` records that zone, and `utc_verified` is false

UDF and ISO 9660 discs use the same tree, log and statistics (`rapid-disc(python)`), for E01, raw and `.iso` images. The newest VAT or session is the tree; files only an older one shows are written below `_deleted_mft/` with status `deleted-earlier-state`.

Raw images use the built-in readers only when Sleuth Kit is not installed, except for discs, which Sleuth Kit cannot read as completely.

Two engines can walk NTFS. Both write the same tree, statistics, `MFT.bin` and volume facts:

| Engine | How to get it | Role |
|---|---|---|
| `rapid_extract_native` (Rust) | in Rapid wheels with native engines, or `python scripts/build-native-accel.py --crate rapid-extract` | the default; needs no `dissect` package |
| `dissect.ntfs` | `pip install "rapidtriage[native-e01-reference]"` | optional reference, and fallback when the Rust engine is missing or fails on an image. AGPL-3.0-or-later: not part of `full`, do not ship it with Rapid |

`RAPIDTRIAGE_E01_EXTRACT_ENGINE=python` selects `dissect.ntfs`. The recovered-root manifest (`engine`), the checkpoint (`tool_inputs.recovery_tool`), the run warnings, `rapidtriage doctor` and `rapidtriage evidence` name the engine that is used. Without `dissect.ntfs`:

- if the Rust engine is missing too, extraction stops with the cause and what to install
- if the Rust engine fails on an image (for example metadata that asks for an impossibly large read), the in-process path fails with the reason, writes no partial tree, and `auto` goes on to the external tools
- if the output drive would reach its free-space reserve, only the priority Windows sources (registry hives, event logs, Prefetch, ...) are extracted; the rest is counted in `disk_space_skips` and a warning says so

Real-image check (NEXSTIN 1 TB GPT image, 44 E01 segments): selected partition 2 at sector 239616, recovered 200,001 files with 1 deleted-MFT recovery and 5 read errors before hitting the file cap. This is an engineering-grade path — not a trusted-tool substitute — and the checkpoint warns accordingly.

Performance note: direct EWF reads are I/O-bound through libewf's chunked decompression, which is slow for large multi-segment images (observed ~1.5 MiB/s when reading and writing the same HDD). For large images, first exporting to raw with `ewfexport -f raw -u -p 67108864 -t TARGET.raw IMAGE.E01` (the larger `-p` process buffer is significant — ~50+ MiB/s versus ~1.5 MiB/s in one Windows test) and running the triage against the raw image is substantially faster than direct E01 recovery.

Recommended steps:

1. Mount or export the E01/Ex01 using your trusted forensic toolchain.
2. Verify the mounted/exported folder is read-only or copied to a safe analysis location.
3. Start Rapid.
4. Use `Check evidence support` on the folder or source image.
5. Run `Fast first pass` against the mounted/exported folder.

You can also save the same preflight/runbook JSON before running the case:

```powershell
rapidtriage evidence .\case.E01 --output .\case-run\rapidtriage-evidence-preflight.json
```

The saved JSON includes `ingest_workflow.operator_runbook` with:

- exact command templates for `evidence`, `run`, and web review
- GUI-oriented steps from E01 selection through report export
- expected output files such as `rapidtriage-e01.json` and `rapidtriage-run-summary.json`
- large-case controls for `--resume`, extraction caps, cursor tables, and virtualized review
- explicit limitations so direct E01 orchestration is not overstated as native commercial EWF parsing

The same evidence JSON also includes two report-limiting readiness objects:

- `e01_validation_plan` records the #22 E01/Ex01 report-grade evidence slots, including segment inventory, dependency preflight, partition selection, corrupt/encrypted corpus requirements, recovered-root hashes, trusted workflow diff requirements, and large-case controls.
- `image_stress_workflow_profile` records the normalized corrupt/encrypted/large known-answer workflow for image-like inputs. For E01/Ex01 it calls out clean, split, missing-segment, corrupt, encrypted/locked-volume, and large-image cases; for RAW, VM disks, and proprietary forensic containers the same field is reused with their own stress matrix.

These fields are deliberately conservative. They make the UI and reports show what can be triaged now, what requires a lawful unlock or externally decrypted export, and which corpus/trusted-tool evidence is still missing before commercial-grade or court-report claims.

## NTFS Metadata Extraction (`ntfs-meta`)

When the Sleuth Kit tools (`mmls`, `fls`, `icat`, `fsstat`) are on `PATH`, `rapidtriage ntfs-meta` extracts the NTFS metadata files that `tsk_recover` does not export — `$MFT` and `$UsnJrnl:$J` — directly from a raw/dd or E01/Ex01 image:

```powershell
rapidtriage ntfs-meta .\case.E01 --output-dir .\case-run\ntfs-meta --parse --json
```

What it does:

- selects the filesystem partition from `mmls` output; when localized/mojibake description text defeats name matching it falls back to probing partitions with `fsstat` (raw images additionally verify the NTFS OEM ID in the boot sector)
- extracts `$MFT` (inode 0) with `icat` as a full stream
- locates `$UsnJrnl:$J` under `$Extend` and extracts it with `icat -h` so sparse holes are omitted — the output file is compacted, so byte offsets in the extracted stream are **not** the logical journal offsets; pass `--full-journal` to keep the full sparse stream when logical offsets must be preserved
- writes `MFT.bin`, `UsnJrnl_J.bin`, and `rapidtriage-ntfs-meta.json` recording partition provenance, exact tool command lines, per-output SHA-256, skipped/missing components, and limitations
- with `--parse`, additionally runs the native MFT and USN parsers over the extracted streams and reports bounded record counts, validation status, and `candidate-kind-v1` kind inventories (existing / deleted-entry / orphan-record)

This is evidence-metadata extraction for analysis, not acquisition: the image is only read through the tools, and `extraction_status` reports `blocked`/`partial`/`complete` rather than silently omitting failures. A bounded parse is explicitly labeled — it is not a complete $MFT or journal inventory.

### Cross-tool verification (engineering measurement)

When Sleuth Kit is available, the extracted `MFT.bin` can be diffed against TSK's own view of the same image:

```powershell
fls -rp -o <partition-start-sector> .\case.E01 > fls-recursive.txt
ils -e -o <partition-start-sector> .\case.E01 > ils-all.txt
python scripts/mft-reference-diff.py --mft MFT.bin --ils ils-all.txt --fls fls-recursive.txt --output mft-diff-report.json
python scripts/carve-known-answer.py --output-dir .\carve-ka --extract
```

`mft-reference-diff.py` reports inode coverage, deleted-entry detection TP/FP/FN vs `ils` allocation flags, reconstructed-path agreement vs `fls`, and `$DATA` size agreement. `carve-known-answer.py` builds a deterministic synthetic corpus (planted files, truncated plants, false-signature plants) and reports carving precision/recall/FPR. Both emit `release_evidence_status: engineering_check_only` — they quantify internal accuracy but are not release evidence without reviewer sign-off and corpus disclosure.

## Recommended macOS/Linux Workflow

If `libewf` and Sleuth Kit tools are installed:

```bash
rapidtriage evidence ./case.E01 --json
rapidtriage run ./case.E01 --mode fraud --output-dir ./case-run
```

To preserve the readiness/runbook artifact:

```bash
rapidtriage evidence ./case.E01 --output ./case-run/rapidtriage-evidence-preflight.json
```

If the automatic partition choice is wrong, pass the start sector shown by `mmls` or a trusted tool:

```bash
rapidtriage run ./case.E01 --mode fraud --output-dir ./case-run --e01-partition-start-sector 2048
```

The API/job payload accepts `e01_partition_start_sector`, and the GUI Run form has an optional `E01 partition start sector` field. The output records `partition_selection.selected_start_sector`, `recommended_start_sector`, `requested_start_sector`, and a warning if the analyst override differs from the automatic recommendation.

Direct extraction also writes a durable stage checkpoint at:

```text
<output-dir>/_e01/rapidtriage-e01-stage-status.json
```

The checkpoint records dependency preflight, mount, partition enumeration, filesystem recovery, command history, source signature, selected partition, recovered-root hash manifest, and resume readiness. If filesystem recovery already completed and the source signature plus requested partition still match, a later run can reuse the recovered filesystem instead of running the external tools again.

The recovered-root manifest is intentionally bounded for large cases. It records relative path, size, mtime, SHA-256 for files under the configured hash limit, skipped-large-file counters, truncation state, and per-file errors. Use it as triage provenance, then preserve full acquisition hashes and trusted-tool logs for report-grade evidence.

Both the extraction metadata (`rapidtriage-e01.json`) and direct E01 run summary now include `e01_ex01_workflow_manifest`.
This is the stable #22 single-case contract that the GUI, API, and reports can read:

- `select-e01`: source path, hash status, segment count, selected-first-segment status.
- `dependency-preflight`: available/missing `ewfmount`, `mmls`, and `tsk_recover` details.
- `partition-selection`: selected, requested, and recommended start sector plus partition counts.
- `filesystem-extraction`: command-history count, recovered-file count, checkpoint/resume state.
- `artifact-analysis`: run output keys and artifact output count once the full run completes.
- `unified-search-indexing`: docs and files search outputs, plus docs-index when the run was started with `--docs-index`.
- `review-workflow`: source-viewer and Case DB review requirements.
- `report-export`: summary/report output keys, source-hash requirement, and trusted-tool diff requirement.

The manifest carries `profile_version=e01-ex01-integrated-workflow-manifest-v1`, `gap_id=#22`, `item_number=22`, large-data controls, a reportability decision, explicit commercial blockers, and a stable `manifest_sha256`. It should be treated as workflow evidence and UI state, not proof that Rapid has a complete native EWF parser.

`image_stress_workflow_profile` carries `profile_version=image-stress-known-answer-workflow-v1` and a stable `manifest_sha256`. Treat it as the compact analyst-facing gate for E01/RAW/VM/container image readiness: it is useful for routing work, warning about large/deferred hashes, and blocking overclaiming, but it does not replace source acquisition hashes, trusted-tool diffs, or external corrupt/encrypted corpus validation.

Failure guidance is normalized so the operator sees the likely class of problem instead of a raw command failure only:

- `missing-tool`: libewf/Sleuth Kit dependency is unavailable.
- `unsupported-image`: path or suffix is not a readable E01/Ex01 input.
- `encrypted-volume`: BitLocker/locked/decryption indicators appear.
- `partition-ambiguity`: no supported partition or the requested start sector is invalid.
- `permission`: mount/output access is denied.
- `external-tool-failure`: ewfmount, mmls, or tsk_recover failed for another reason.

If tools are missing:

```bash
rapidtriage evidence ./case.E01 --json
```

Then mount/export externally and scan the resulting folder:

```bash
rapidtriage run ./mounted-case-folder --mode fraud --output-dir ./case-run --read-only
```

## Current Limitations

- Direct E01 extraction can auto-select or use one explicit partition start sector; complex multi-partition analysis should still be mounted/exported externally until the full partition browser and multi-partition processing workflow are complete.
- Checkpoint/resume currently reuses completed filesystem recovery; interrupted mid-stage resume and live progress visualization are roadmap work.
- Deep deleted-file carving is not implemented.
- Volume Shadow Copy comparison and preservation packaging are available through `rapidtriage vsc-compare` and `rapidtriage vsc-extract` after VSC/current folders are mounted or exported; direct VSC mounting from an E01 is still external-tool/operator work.
- Tool versions and extraction actions are recorded in run outputs/audit records, but full commercial chain-of-custody automation is still roadmap work.

## Analyst Rule

For report-worthy evidence, verify source paths and hashes from the mounted/exported evidence or the original forensic workflow. Rapid is currently a triage/review assistant, not the sole authoritative acquisition tool.
