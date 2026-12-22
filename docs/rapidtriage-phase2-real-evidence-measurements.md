# Phase 2 — Real-Evidence Accuracy Measurements

> 현재 제품 이름은 Rapid입니다.

Engineering evidence only. These measurements come from internal tooling
against a real 232 GB E01 image on Windows 11. They are **not** release
evidence: no recognized trusted commercial tool was used, no independent
reviewer signed off, and `commercial_claim_allowed` remains `False`.

Evidence artifacts live outside the repository (not committed):

- `D:\devin\trusted-ref\` — Sleuth Kit exports, diff reports, slim cache
- `D:\devin\carve-ka\` — carving known-answer corpus + report
- `D:\devin\ntfs-meta-out\` — extracted `$MFT` / `$UsnJrnl:$J`
- `D:\e01-full-extract\` — full file extraction tree

## Source image

- `D:\devin\BSH.E01` multi-segment (~232 GB), NTFS partition at sector
  offset 567296 (verified via `fsstat` OEM-ID probe).
- Reference tools: Sleuth Kit 4.15.0 (fls, ils, icat, mmls, fsstat),
  python-evtx 0.8.1.

## MFT / filesystem enumeration (A2)

Commands:

```
fls -rpo 567296 <E01>   -> bsh-fls-recursive.txt   (780,645 entries)
ils -eo 567296 <E01>    -> bsh-ils-all.txt         (1,379,052 inodes)
```

`scripts/mft-reference-diff.py` parses the extracted 1.39 GiB `$MFT` with
the native parser and diffs against both references.

| Metric | Result |
|--------|--------|
| Inode coverage vs ils | 99.9999% (1,379,048/1,379,049) |
| Deleted-entry detection | P=1.0, R=1.0, FPR=0.0 (731k TP / 648k TN) |
| Path agreement vs fls | 94.4% (rest = hardlink aliases, cp949 names) |
| `$DATA` real_size agreement | 99.9958% (811,884/811,918) |

Limitations: windowed parse (5,000 records/window), path agreement is
bounded by hardlink aliasing and cp949 filename encoding in fls output.
Full-volume completeness is not claimed.

Report: `D:\devin\trusted-ref\mft-diff-report.json`,
`fls-coverage-report.json`.

## Carving known-answer (A3)

`scripts/carve-known-answer.py` builds a deterministic synthetic image
with 12 valid planted files, truncated variants, and 3 false-signature
plants, then measures the scanner.

| Metric | Result |
|--------|--------|
| Precision | 1.0 |
| Recall | 1.0 |
| FPR | 0.0 |
| TP / FP / FN | 12 / 0 / 0 |

Synthetic engineering corpus only — not real-evidence accuracy.

Report: `D:\devin\carve-ka\carve-known-answer-report.json`.

## EVTX native parse vs python-evtx (B1)

`scripts/evtx-reference-diff.py` (requires `python-evtx`) diffs native
collection against the independent BinXML decoder on 18 real logs from
the extracted image (`winevt/Logs`).

Before the chunk-template fix: matched 0/5,664 on a 2-file subset —
provider/event_id/computer were empty and channel was often wrong
(heuristic fallback).

Fixes applied:

- Wired `decode_evtx_system_section` into the record loop (was dead
  code): resolves each record's template via the chunk template table.
- Handle both TemplateInstance layouts (inline definition vs chunk-table
  reference); the referenced form stores the value count where the
  inline marker sits.
- Collect static element text from template definitions — real
  templates bake literal values such as `<Computer>` into the def.

After the fix, on 18 real files:

| Metric | Result |
|--------|--------|
| Records compared | 9,369 |
| Field match | 9,361 (99.91%) |
| Mismatches | 8 — all sub-ms FILETIME serialization boundary flips |
| Rapid-only records | 334 — all `slack-or-deleted-record-candidate` (recovery region records python-evtx skips) |
| Trusted-only records | 0 |
| Sub-ms timestamp deltas audited | 5,158 |

Timestamps are truncated to milliseconds on both sides before field
comparison (python-evtx uses `float(qword)*1e-7`, which drifts ~1 µs at
FILETIME magnitude; RapidTriage truncates at `//10`). Sub-ms deltas are
counted in `timestamp_normalization`, not hidden.

Limitations: `MAX_NATIVE_EVTX_RECORDS = 10,000` caps large logs
(Security.evtx has ~34k records — coverage is bounded by the cap).
Message rendering (provider DLL resources) is not compared; EventData
field agreement beyond System-section fields is not yet measured.

Report: `D:\devin\trusted-ref\evtx-diff-report.json`,
`evtx-diff-small.json`.

## LNK native parse vs LnkParse3 (B-series)

`scripts/lnk-reference-diff.py` (requires `LnkParse3`) diffs
`parse_lnk_metadata` against the independent parser on all 298 real
`.lnk` files found under the extracted image.

The comparison exposed a real RapidTriage defect, now fixed:

- `target_path` used only `LocalBasePath`. Some writers store a
  truncated base (`C:\Users`) with the remainder in
  `CommonPathSuffix`; MS-SHLLINK reconstruction appends the suffix.
  Fixed via `join_lnk_base_suffix` (`recent_files.py`).
- ANSI string fields were decoded as cp1252, mangling the writer's
  system codepage (cp949 on this image). ANSI LinkInfo/StringData/embedded
  paths now decode via the host ANSI codepage (`mbcs` on Windows,
  cp1252 fallback). LnkParse3's latin-1 output is re-decoded the same
  way inside the diff script (counted, not hidden).

Final result on 298 files:

| Metric | Result |
|--------|--------|
| Files compared | 298 |
| Fully matched | 281 |
| Field mismatches | 0 |
| One-sided fields | 15 — all `target_path` where LnkParse3 emits nothing (shell-folder links with `ForceNoLinkInfo`; RapidTriage recovers a path from embedded shell-item strings — unverifiable by this reference) |
| RapidTriage parse failures | 0 |
| LnkParse3 parse failures | 2 (`unpack requires a buffer`, $Recycle.Bin links) |

LnkParse3 additionally emitted warnings (`size must be 76`,
`METADATA_PROPERTIES_BLOCK`, unsupported `sort_index_value`) — logged
as reference-parser limitations, not RapidTriage failures.

Limitations: shell-folder/CLSID link targets are not semantically
validated (both tools surface strings, not resolved objects); 15
one-sided files mean the comparison cannot confirm those targets;
8.3 short names in TargetIDList-derived paths are not expanded.

Report: `D:\devin\trusted-ref\lnk-diff-report.json`.

## Registry native scan vs regipy (B-series)

`scripts/registry-reference-diff.py` (requires `regipy`) diffs
`collect_registry_hive` against regipy's live-tree walk on 6 real hives
from the extracted image (4× NTUSER.DAT, 2× UsrClass.dat; 8 KiB –
18 MiB).

| Metric | Result |
|--------|--------|
| Hives compared | 6, 0 errors |
| Base-block header fields | 0 diffs (sequence numbers, FILETIME last-write, versions, hbin size) |
| Rapid-only root-reachable key paths | **0** — every confidently reconstructed path exists in the reference live tree |
| Rapid-only stale/orphaned cells | 5 — flagged `root_reachable=False` by our parser; live-tree walks legitimately skip stale cells |
| Common-key timestamps | 1,049/1,050 match (1 mismatch on a stale cell) |
| Common-key value names | 1,285 consistent (⊆), 1 conflict (same stale cell) |
| Key coverage vs reference | 0.007%–100% — bounded by `MAX_HIVE_CELL_SCAN_BYTES=16MiB` / `MAX_HIVE_CELL_RECORDS=500`; large hives intentionally cover only the first cells |

The value-name comparison uses subset-consistency (rapid ⊆ trusted):
the bounded scan decodes fewer vk cells than a full walk, so incomplete
lists are expected; any rapid name absent from the reference is a
conflict. Exactly one conflict was found, on a stale cell.

Limitations: value *data* payloads, deleted-cell recovery candidates,
and transaction-log replay are not compared; coverage on the 18 MiB
NTUSER.DAT is ~2% by design.

Report: `D:\devin\trusted-ref\registry-diff-report.json`.

## Prefetch native parse vs windowsprefetch (B-series)

`scripts/prefetch-reference-diff.py` (requires `windowsprefetch`) diffs
`prefetch_header_hints` against the independent parser on all 42 real
`.pf` files under `Windows\Prefetch`.

The comparison exposed a real capability gap, now fixed: every real
file was MAM-compressed v31 and RapidTriage previously detected but did
not decompress them (all fields empty). Native MAM decompression via
`ntdll.RtlDecompressBufferEx` (XPRESS_HUFF, CRC32-checked when the flag
is set) was added; non-Windows hosts report the limitation instead of
silently parsing nothing (`decompression_status` /
`not-attempted-non-windows-host`).

Final result on 42 files:

| Metric | Result |
|--------|--------|
| Files compared | 42 |
| Fully matched | 42 |
| Field mismatches | 0 |
| Fields compared | SCCA version, executable name, run count, last-run timestamp, full run-time set |
| RapidTriage parse failures | 0 |
| windowsprefetch parse failures | 0 |

Timestamps are truncated to milliseconds and normalized to naive-UTC on
both sides (RapidTriage emits tz-aware ISO; windowsprefetch emits
naive).

Limitations: file-metrics array, trace chains, and the authoritative
volume table remain undecoded by both parsers at this level; referenced
paths are string-candidate pivots only.

Report: `D:\devin\trusted-ref\prefetch-diff-report.json`.

## Amcache native schema decode vs regipy (B-series)

`scripts/amcache-reference-diff.py` (requires `regipy`) diffs the
Amcache hive against regipy's schema-decoded
`Root\InventoryApplicationFile` / `Root\File` rows on the real
`Windows\appcompat\Programs\Amcache.hve` (~6.8 MB, 2,255 declared
InventoryApplicationFile subkeys).

Before this stage RapidTriage used bounded string pivots only
(`native_amcache_schema_decode: False`) and measured path recall of
~2% / precision ~46% / SHA1 overlap 1-of-29 — the pivot surface could
not compete with schema decode. A native decoder
(`decode_amcache_schema_rows` in `execution.py`) now walks the hive's
`nk`/`vk` cells via the shared registry primitives and emits
`amcache-schema-row` records with decoded values (`LowerCaseLongPath`,
`FileId`, `Name`, `Publisher`, `Size`, version/language fields), cell
offsets, and per-section decode coverage. String-pivot `amcache-entry`
records are retained as supplemental candidates.

Final result on the real hive:

| Metric | Before (string pivot) | After (schema decode) |
|--------|----------------------|----------------------|
| Declared subkeys decoded | 0 | 2,255 / 2,255 (+ 333 InventoryApplication) |
| Path recall vs regipy | 0.0204 | **1.0** |
| Path precision | 0.46 | 0.9766 (54 extra = string-pivot candidates) |
| SHA1 `FileId` common | 1 / 29 | 2,104 / 2,132 |
| Trusted-only SHA1s | — | 0 |

Limitations: `InventoryApplicationFile` field semantics (e.g. which
timestamps mean install vs execution) are decoded structurally but not
semantically validated — schema-row records carry
`amcache-schema-row-field-semantics-validation-required` and stay
`reportability: review`. Non-file sections (`InventoryApplication`,
`Programs`) are decoded but excluded from the path comparison.
regipy remains an engineering reference, not a recognized trusted
tool.

Report: `D:\devin\trusted-ref\amcache-diff-report.json`.

## ShimCache native binary decode vs regipy (B-series)

`scripts/shimcache-reference-diff.py` (requires `regipy`) diffs the
SYSTEM hive AppCompatCache value against regipy's `ShimCachePlugin`
(which embeds the Mandiant ShimCacheParser) on the real
`Windows\System32\config\SYSTEM` hive (~25.7 MB).

Before this stage RapidTriage used string-pivot clusters only
(`native_shimcache_binary_decode: False`). A native decoder now walks
the hive `nk`/`vk` cells, locates `ControlSet*\Control\Session
Manager\AppCompatCache`, reads the (potentially `db`-segmented) binary
value, detects the Win8/8.1/10/10-Creators `00ts`/`10ts` layouts, and
emits `shimcache-schema-entry` records with ordered
(`cache_order`, path, last-mod FILETIME) rows. At the time of this
measurement the NT5.2/NT6.1/XP caches were reported
`detected-unsupported-layout`; they are decoded now (libyal winreg-kb and
AppCompatCacheParser layouts).

Final result on the real hive:

| Metric | Result |
|--------|--------|
| regipy ShimCache rows | 849 |
| RapidTriage schema-entry rows | 849 |
| Ordered (order, path, timestamp) row matches | **849 / 849** |
| Path recall / precision | **1.0 / 1.0** |
| Timestamp agreement (ms) | **1.0** |

Limitations: `exec_flag` semantics (Win8 CSRSS flag) are decoded but
not independently validated; ShimCache presence remains
presence-not-execution and schema-entry records stay
`reportability: review` with
`shimcache-entry-semantic-validation-required` /
`os-build-layout-validation-required` blockers. The measured hive has no
NT5.2/NT6.1/XP cache. regipy is an engineering reference, not
a recognized trusted tool.

Report: `D:\devin\trusted-ref\shimcache-diff-report.json`.

## BAM/DAM native hive decode vs regipy (B-series)

`scripts/bam-dam-reference-diff.py` (requires `regipy`) diffs the
SYSTEM hive `Services\bam\state\UserSettings\<SID>` per-user values
(value name = device path, data = FILETIME) against regipy's
`BAMPlugin` on the same real SYSTEM hive.

Before this stage BAM/DAM used string-pivot clusters only
(`native_bam_system_hive_decode: False`). `decode_bam_dam_schema` now
walks `UserSettings` keys under `bam`/`dam` service ancestors,
enumerates SID subkeys and their value lists, and emits
`bam-schema-entry` records with SID, ControlSet, device path, and
FILETIME.

This work exposed a shared parser bug:
`registry_value_offsets_for_key` read the value-list array starting at
the cell offset instead of skipping the 4-byte cell-size header, so
the first slot was garbage and the last listed value of every key was
silently dropped. The fix (read entries at `value_list_offset + 4`)
matches the real-hive convention regipy uses; the two test fixtures
that stored the data offset were corrected to store the cell offset.

Final result on the real hive:

| Metric | Before fix | After fix |
|--------|-----------|-----------|
| regipy BAM rows | 115 | 115 |
| RapidTriage schema rows | 110 | **115** |
| (sid, path) row recall / precision | 0.9565 / 1.0 | **1.0 / 1.0** |
| Timestamp agreement (ms) | 1.0 | **1.0** |

Limitations: BAM/DAM value FILETIME semantics (last-execution vs
activity window) are decoded but not independently validated;
`bam-schema-entry` stays `reportability: review` with
`bam-dam-filetime-row-validation-required`. DAM entries and
`dam\state` trees are decoded when present (none in this hive).
regipy is an engineering reference, not a recognized trusted tool.

Report: `D:\devin\trusted-ref\bam-dam-diff-report.json`.

## UserAssist native hive decode vs regipy (B-series)

`scripts/userassist-reference-diff.py` (requires `regipy`) diffs
NTUSER.DAT `UserAssist\<GUID>\Count` values against regipy's
`UserAssistPlugin` on the same real NTUSER.DAT (18MB).

`decode_userassist_schema` walks hive cells for `Count` keys whose
parent is a GUID key under `UserAssist`, ROT13-decodes value names,
maps known GUIDs to `%VAR%` path prefixes (same mapping table as
regipy), decodes the Win7 72-byte layout (session id, run counter,
focus count, total focus ms, FILETIME at offset 60) and the WinXP
16-byte layout, and emits `userassist-schema-entry` records with
key/value cell offsets and source hashes. `UEME_CTLSESSION` is
skipped (regipy whitelist); other `UEME_*` values are emitted as rows.

Reference quirk found: regipy's hardcoded `GUIDS` list contains
duplicates (`{CEBFF5CD…}`, `{F4E57C4B…}` appear twice), so its raw
output double-counts those Count keys — 342 raw entries vs 170 unique
rows. The diff deduplicates the reference side before comparing.

Final result on the real hive:

| Metric | Result |
|--------|--------|
| regipy rows (raw / deduped) | 342 / 170 |
| RapidTriage schema rows | **170** |
| (decoded name) row recall / precision | **1.0 / 1.0** |
| Full field match (ts, run, focus, focus_ms, session) | **170/170** |

Limitations: FILETIME zero is normalized to the `1601-01-01` epoch
for comparison (RapidTriage emits null). UserAssist is a GUI-launch
pivot only — not standalone proof of execution; records stay
`reportability: review` with
`userassist-field-semantics-validation-required`. regipy is an
engineering reference, not a recognized trusted tool.

Report: `D:\devin\trusted-ref\userassist-diff-report.json`.

## SRUM/ESE native decode vs dissect.esedb (B-series)

`rapidtriage/artifacts/windows/ese_native/` is a bounded native ESE
decoder (database header, small/large page headers, tag arrays, B-tree
branch/leaf traversal, MSysObjects catalog bootstrap, fixed/variable/
tagged record fields, text/int/GUID/binary/OLE-date values). It feeds
`analyze_srudb_native` (`native_ese_catalog`) and emits bounded
`srum-schema-row` records (`MAX_NATIVE_SRUM_SCHEMA_ROWS = 20,000`,
system `MSys*` tables excluded, per-row `record_file_offset`).
Correction: `{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}LT` was excluded as a
system table; it is the long-term Energy Usage table and its rows are
emitted now. The limit applies to the usage tables; `SruDbIdMapTable`
rows have a limit of their own.

Comparison target: real `SRUDB.dat` (104 MB, database state 3 = clean
shutdown, 4096-byte pages) against `dissect.esedb` row decode
(`scripts/srum-reference-diff.py`).

| Metric | Result |
|--------|--------|
| Tables discovered | **16/16** (all MSys + SruDbIdMap + GUID tables) |
| Row counts | **365,840/365,840** identical per table |
| Canonical row-multiset field agreement | **365,840/365,840 (1.0)** |
| SruDbIdMapTable IdIndex→identity | **15,045/15,045 recall=1.0 precision=1.0** |

Two parser bugs found and fixed during this diff: logical→physical
page mapping (`physical = logical + 2`; header/shadow pages) and the
final tagged-field boundary (`data_end == len(record)` is legal).
`parse_column_value` now decodes JET DateTime (coltyp 8) as an OLE
Automation double → ISO string; dissect returns the raw int64, so the
diff normalizes both sides column-aware.

Limitations (kept as blockers/caveats): **no transaction-log replay** is
performed, so tail rows of a dirty database may be missing (an earlier
version of this page called state 3 dirty: JET_dbstateDirtyShutdown is 2,
JET_dbstateCleanShutdown is 3); long-value (`TAGFLD_SEPARATED`) and compressed tagged
payloads are surfaced as markers, not resolved; SRUM table GUID →
semantic family mapping still requires independent validation;
`srum-schema-row` records stay `reportability: review` with
`ese-transaction-log-replay-not-performed`,
`srum-table-semantic-mapping-required`, and
`trusted-srum-parser-diff-required` blockers. dissect.esedb is an
engineering reference, not a recognized trusted tool.

Report: `D:\devin\trusted-ref\srum-diff-report.json`.

## USN journal native decode vs dissect.ntfs (B-series)

`$UsnJrnl:$J` (inode 100727) extracted from the E01 with Sleuth Kit
`icat`; the 18.5 GB sparse stream carries ~38 MB of live records in the
tail region (`0x44c000000`+). RapidTriage `parse_usn_record_scan`
(v2/v3/v4 record decode) was compared against `dissect.ntfs.usnjrnl`
on the same 38 MB tail (`scripts/usn-reference-diff.py`).

| Metric | Result |
|--------|--------|
| Records compared (300k cap) | **300,000 / 300,000** |
| Full field agreement | **300,000 / 300,000 (1.0)** |
| Fields compared | record_length, major/minor version, USN, raw FILETIME, file/parent MFT references, reason, source_info, security_id, file_attributes, filename |
| Raw FILETIME integer diffs | **0** |
| Filename decode (incl. UTF-16 Korean) | identical |

Note: ISO-8601 rendering differs by ±1µs on ~201k rows (float vs
integer serialization); the authoritative raw FILETIME integers are
identical. The journal stream beyond the 38 MB tail is zero-filled
sparse; full-journal replay and MFT-correlation stay gated.

Report: `D:\devin\trusted-ref\usn-diff-report.json`.

## Recycle Bin $I native decode — paired-payload known-answer

14 real `$I` metadata files decoded from
`$RECYCLE.BIN\S-1-5-21-…-1001`: version-2 header, declared size,
FILETIME deletion timestamp, UTF-16LE original path (Korean paths
decode correctly). 7 `$R` payloads exist in the image; **all 7 paired
sizes match the `$I`-declared `deleted_file_size` exactly** — a
self-contained known-answer check on the size field. The remaining 7
`$I` records have no `$R` in the image (genuine absence, emitted as
`coverage_status: i-file-only`).

## ShellBags native BagMRU/shellitem decode — known-answer (B-series)

`collect_native_shellbag_hive` previously emitted key-tree/string-pivot
candidates only, and its bounded cell scan (500 records) truncated the
BagMRU subtree entirely on the real 8.6 MB `UsrClass.dat` (54,421 cells,
14,963 key nodes). A native BagMRU walk was added: key-cell parent links
locate `Shell\BagMRU` / `ShellNoRoam\BagMRU` roots, each child slot's
shellitem is read from the parent's numbered value, and a bounded
SHITEMID decoder (`rapidtriage/artifacts/windows/shellitem.py`) resolves
names per item class.

Real-evidence result on `Users\user\...\UsrClass.dat` (SHA-hashed,
`shellitem_value_cell_offset`/`key_cell_offset` provenance per row):

| Metric | Value |
|---|---|
| `shellbag-entry` rows | 1,225 (1 BagMRU root + 1,224 nodes) |
| `extension-block-utf16` (fs long name) | 1,038 |
| `guid` (known folder CLSID) | 46 |
| `property-store-utf16` (1SPS items) | 43 |
| `network-ansi` (0xc3 UNC items) | 9 |
| `drive-letter` | 7 |
| `unsupported-type` / `unresolved` | 78 / 2 |

Known-answer check (`scripts/shellbags-known-answer.py`): of 177 decoded
paths anchored at `C:\`, **105 resolve to real paths in the extracted
image (59.3%) and 31 more have an existing parent**. Missing paths are
coherent deleted-folder names (e.g. `C:\pgsql\bin`,
`Downloads\nanum-all\나눔 글꼴\나눔고딕`), not decode artifacts — ShellBags
persist folders deleted after browsing, so <100% existence is expected.

No independent BagMRU parser comparison was possible: regipy's ShellBags
plugins require `pyfwsi` (libyal C bindings, not installable on this
Windows/py3.12 environment) and `dissect.shellitem` covers only LNK
IDList containers. `trusted ShellBags parser diff is required` and the
other family blockers therefore remain; decoded paths are triage
pivots, not report-grade folder-access testimony.

## Windows.db (Windows 11 search index) — SQLite inventory

This image has no `Windows.edb` (ESE); Windows 11 uses the SQLite
`Windows.db` at `ProgramData\Microsoft\Search\Data\Applications\Windows`.
A `windows-search-db` collector path was added: real evidence yields
23 `SystemIndex_*` tables and 289,717 inventoried rows, with bounded
`windows-search-row-candidate` samples (rowid + table locator + source
hashes). Row samples are schema-guided triage candidates — property-store
semantics and trusted-tool diff blockers remain.

Separately, the proven `EseDatabase` decoder (validated 365,840/365,840
rows vs `dissect.esedb` on SRUDB) is now wired into the `Windows.edb`
inventory path via `probe_edb_native_catalog` — catalog/table decode runs
on any real Windows.edb it encounters, bounded at 256 MB.

## Second-image cross-validation (NEXSTIN `260807_ssd.E01`, Win10)

A second physical E01 (GPT, NTFS partition at sector 239616) was probed
via `pyewf` + `dissect.ntfs` without full extraction; artifacts were
pulled with a record-level extractor (`D:\devin\extract-nexstin.py`):

| Artifact | Result |
|---|---|
| `Windows.edb` (906 MB, real ESE) | 31/31 tables; **133,725/133,770 rows field-matched** vs dissect.esedb (99.97%) |
| `SRUDB.dat` (64 MB) | **130,339/130,339 rows, 100% agreement**, IdMap recall 1.0 |
| `Amcache.hve` | recall 1.0, precision 0.976, SHA1 2,703/2,730 (consistent with BSH) |
| Jumplists (`AutomaticDestinations`, 9 files) | **14/14 destinations matched** vs `olefile` + LnkParse3 reference (100%); RapidTriage decodes cp949 Korean correctly where LnkParse3 emits mojibake |
| `Security.evtx` | 9,950 records decoded under the 4 MiB bounded scan; **9,938/9,950 matched** python-evtx on the scanned prefix (12 diffs: timestamp float noise + minor event-ID gaps). 19,394 trusted records sat beyond the scan bound — prefix accuracy, not full-file coverage |
| `UsrClass.dat` ShellBags (2 hives) | 4,591 + 24 BagMRU entries; **4,590 + 23 paths decoded** via native shellitem chain decode (extension-block UTF-16, GUID, drive-letter, property-store, network/UNC). Residual: 47 items on unsupported variants (0x00/0x78/0x01/0x36 delegates) — surfaced as `unsupported-type`, not silently dropped |
| PowerShell `ConsoleHost_history.txt` | 194 command records parsed |
| Scheduled tasks (`System32/Tasks`, 242 XML files) | 242 task records parsed |
| BITS downloader | `qmgr0.dat` absent on this image; `qmgr.db` (1.8 MB ESE) present — collector correctly reports `not-sqlite-header` and falls back to bounded string inventory; native ESE catalog decodes 6 tables (`Jobs`/`Files` nearly empty — idle queue) |

Windows.edb required extending `ese_native.py` with long-value (LV)
btree resolution (Separated tagged fields), multi-value parsing, and
7-bit/XPRESS decompression (XPRESS via optional `dissect.util` import;
raw bytes + `compressed-value-not-decompressed` marker otherwise).
Small-page TAGFLD flag reading was also fixed (flags byte is present
whenever `fExtendedInfo` is set, on any page size).

Residual Windows.edb divergence is **not** a RapidTriage decode error:
dissect.esedb's `get_long_value` accumulates `chunk_offset += next_chunk_offset`
instead of `=`, so for LVs spanning 3+ stored chunks its span check fails
and it wrongly decompresses uncompressed chunks — corrupting output and
eventually raising `COMPRESS_XPRESS9` on a scheme-byte collision (its
`SystemIndex_1_Properties` iteration aborts at row 3,190 of 16,226).
RapidTriage's emitted LV bytes match the LV header's declared size
exactly on traced rows. Second reference-tool defect documented
(regipy duplicate-GUID UserAssist rows was the first).

Security.evtx caveat: the EVTX collector applies `ETL_SCAN_LIMIT`
(4 MiB) before decoding, so the 9,950-record count is a bounded
prefix of the 29,344-record file, not full coverage. The bound is
reported in output; raising it is a performance decision, not a
correctness gate — the scanned prefix matched at 99.88%.

ShellBags caveat: no independent BagMRU parser is available for
Windows/Python 3.12 (regipy's plugin needs pyfwsi C bindings;
dissect.shellitem is too thin), so shellitem decode is validated by
known-answer filesystem existence only (BSH: 59% exact + 18%
parent-exists, consistent with deleted/moved-folder persistence).
The NEXSTIN decode counts confirm the walker, not semantic
correctness of every path.

## Release-gate impact

`quantitative-accuracy-thresholds` stays `blocked`: the gate requires
known-answer corpus + trusted-tool evidence attached through the
release-evidence path, and python-evtx/Sleuth Kit comparisons are
engineering references, not the recognized trusted-tool set.
