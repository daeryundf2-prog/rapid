# Public Windows disk image validation

On 2026-11-22 Rapid ingested two hash-verified E01 images on macOS. The NTFS test volume exercises sector-zero recovery and timestamps. The partitioned Windows XP system adds user profiles, registry hives, browser databases and event logs. The total download was 3,075,833,939 bytes. Both runs used the public CLI, recovered allocated and deleted entries, and ran every collector in scope. The expanded system disk is 10 GiB.

## Sources and integrity

| Image segment | Bytes | Published MD5 | Published SHA-1 |
| --- | ---: | --- | --- |
| [NTFS test volume, generation 2](https://downloads.digitalcorpora.org/corpora/drives/nps-2009-ntfs1/ntfs1-gen2.E01) | 36,083,007 | `5e28d70f86f8e105fec78a89b0cbea63` | `8f99ee7f0a31e4c1dbd120db67973a19a578d212` |
| [M57 system, segment 1](https://downloads.digitalcorpora.org/corpora/drives/nps-2008-m57-jean/nps-2008-jean.E01) | 1,572,860,321 | `647f22836426e071d8e1ccac6da54baf` | `c0e06707c0326d33f1de6c985745bc9d03925e24` |
| [M57 system, segment 2](https://downloads.digitalcorpora.org/corpora/drives/nps-2008-m57-jean/nps-2008-jean.E02) | 1,466,890,611 | `e8845c20bdd2c24e734b7c0bcd1a8eab` | `85bdcef6390d18fca1292a2fefc15f924b54c5fc` |

All three sizes, MD5s and SHA-1s matched the publisher's manifest. Independently of the segment checks, `ewfverify` matched the stored media MD5 for each image. The NTFS digest was `27a9053e35aac74608493e755353cb95`. The system-disk digest was `78a52b5bac78f4e711607707ac0e3f93`. [Published hashdeep manifest](https://downloads.digitalcorpora.org/corpora/hashes/digitalcorpora.org-hashdeep-2020-08-01.csv)

Digital Corpora permits use of its public disk images for forensic research and education without prior authorization. Its NPS terms place NPS-created content in the public domain. Third-party material may retain copyright. This report publishes aggregate observations only. Attribution for the corpus methodology is Garfinkel, Farrell, Roussev and Dinolt, *Bringing Science to Digital Forensics with Standardized Forensic Corpora*, DFRWS 2009. [Use terms](https://digitalcorpora.org/) · [NPS rights and attribution](https://digitalcorpora.org/corpora/disk-images/) · [NTFS image narrative](https://downloads.digitalcorpora.org/corpora/drives/nps-2009-ntfs1/narrative.txt) · [M57 scenario](https://digitalcorpora.org/corpora/scenarios/m57-jean/)

## Reproduction

Run from the repository root with a project Python 3.12 environment. These commands use macOS `md5`, `shasum`, libewf 20140816, Sleuth Kit 4.14.0 and SQLite 3.54.0. Use fresh output directories. Keep private filenames, row streams, and recovered material under the ignored directory.

```bash
set -eu
D=.rapid-images
git check-ignore "$D/probe"
mkdir -p "$D/tmp"
export TMPDIR="$PWD/$D/tmp" TZ=UTC
base=https://downloads.digitalcorpora.org/corpora
curl -fLsS "$base/hashes/digitalcorpora.org-hashdeep-2020-08-01.csv" -o "$D/published.csv"
for key in nps-2009-ntfs1/ntfs1-gen2.E01 nps-2008-m57-jean/nps-2008-jean.E01 nps-2008-m57-jean/nps-2008-jean.E02; do
  file="$D/${key##*/}"
  curl -fLsS "$base/drives/$key" -o "$file"
  expected=$(awk -F, -v suffix="/corpora/drives/$key" 'index($4,suffix) && substr($4,length($4)-length(suffix)+1)==suffix {print $1,$2,$3}' "$D/published.csv")
  actual="$(stat -f %z "$file") $(md5 -q "$file") $(shasum -a 1 "$file" | cut -d' ' -f1)"
  test "$expected" = "$actual"
done
ntfs="$D/ntfs1-gen2.E01"
system="$D/nps-2008-jean.E01"
ewfverify -q "$ntfs"
ewfverify -q "$system"
fsstat -o 0 "$ntfs" > "$D/ntfs-fsstat.txt"
mmls "$system" > "$D/xp-partitions.txt"

rapidtriage run "$ntfs" --mode seizure --read-only --e01-partition-start-sector 0 \
  --skip-task kakaotalk-windows --skip-task kakaotalk-macos --output-dir "$D/volume-checked"
rapidtriage run "$system" --mode fraud --read-only --e01-partition-start-sector 63 --no-case-db \
  --skip-task kakaotalk-windows --skip-task kakaotalk-macos --output-dir "$D/system-checked"

compare_image() {
  tag=$1 image=$2 sector=$3 run=$4
  fls -r -u -m / -z UTC -o "$sector" "$image" > "$D/$tag-allocated.body"
  fls -r -m / -z UTC -o "$sector" "$image" > "$D/$tag-all.body"
  mactime -z UTC -d -b "$D/$tag-allocated.body" > "$D/$tag-mactime.csv"
  python scripts/public-image-diff.py --run "$D/$run" --image "$image" --sector "$sector" \
    --body "$D/$tag-allocated.body" --output "$D/$tag-checked-rows.jsonl"
}
compare_image ntfs "$ntfs" 0 volume-checked
compare_image xp "$system" 63 system-checked
```

The raw-volume regression was also exercised with `ewfexport -u -q -t "$D/ntfs" "$ntfs"`, followed by the volume command above using `"$D/ntfs.raw"` and a fresh output directory. Automatic and explicit sector-zero raw selection both completed. The system run omitted the optional case database. Its collectors, document scan, file inventory and timeline ran on the complete recovered tree.

## Row comparisons

The file comparison uses each occurrence of an exact, Unicode-NFC, case-sensitive relative path in an allocated ordinary NTFS file's unnamed data stream. Directories, filesystem metafiles, named streams and the separate NTFS filename-attribute timestamps are outside this denominator. The reference contains 79 allocated body records on the volume and 65,554 on the system disk before filtering. Rapid's side includes candidates and inventory. It excludes confirmed deleted rows and retains rows with unknown allocation so extra rows remain visible. Each difference file stores the family, match status, row key and multiplicity.

MACB compares the tuple of modification, access, metadata change and creation times in UTC epoch seconds. Missing offsets remain unknown. Presence checks use exact file paths. The hive scope covers SAM, SECURITY, SOFTWARE, SYSTEM, DEFAULT, NTUSER.DAT and UsrClass.dat. The event-log scope covers EVT and EVTX. Browser presence requires that the collector actually produced a record for that database. For Firefox, the script independently exports each allocated `places.sqlite` by its image attribute address with `icat -o 63` and runs `sqlite3 -readonly` with `SELECT id FROM moz_places` and `SELECT id FROM moz_historyvisits`. It compares database path, table and primary key, preserving duplicates and excluding aggregate browser rows. Neither database had a corresponding allocated WAL. Row identity does not establish URL, title or event-field fidelity.

| Row identity | NTFS matches | Rapid only | Tool only | System matches | Rapid only | Tool only |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| File path | 19 | 0 | 0 | 30,939 | 604 | 6 |
| File path and byte length | 19 | 0 | 0 | 30,933 | 610 | 12 |
| File path and four MACB times | 19 | 0 | 0 | 30,933 | 610 | 12 |
| Selected registry hive path | 0 | 0 | 0 | 22 | 0 | 0 |
| Event log file path | 0 | 0 | 0 | 3 | 0 | 0 |
| Firefox history database path | 0 | 0 | 0 | 2 | 0 | 0 |
| Firefox places row ID | 0 | 0 | 0 | 543 | 0 | 0 |
| Firefox visit row ID | 0 | 0 | 0 | 520 | 0 | 0 |

Of 30,945 allocated system paths, 30,939 match exactly. The six reference-only names have case-only counterparts in the export. Of 604 Rapid-only spellings, 603 also occur under a deleted name in the all-entries listing after case folding. A name match alone does not identify the bytes. Six additional shared paths have conflicting byte lengths and therefore lack attributed MACB times in the final run. File-size and MACB differences use separate multiset counts, so a conflicting shared path contributes one row to each exclusive column. The NTFS test volume has no operating-system hives, event logs or Firefox databases.

## Collectors

The registry in this checkout contains 30 providers. The two product-specific providers excluded in the brief were disabled before both image runs. The table covers the remaining 28. Times are per-provider elapsed milliseconds from the scheduler, which runs providers concurrently. Rows include summaries, candidates and inventory. A zero reports the output of this run. The parser-error count comes from the collector summary.

| Collector | NTFS rows | NTFS ms | System rows | System ms | Emitted artifacts |
| --- | ---: | ---: | ---: | ---: | --- |
| android-apk | 0 | 86 | 0 | 341 | None |
| browser | 0 | 100 | 1,111 | 22,541 | browser-analytics-cookie, browser-history, browser-storage-inventory, browser-visit, location-url-candidate |
| cloud-export | 0 | 40 | 0 | 159 | None |
| cloud-sync | 0 | 81 | 0 | 88 | None |
| email | 0 | 38 | 6 | 11,886 | email-container-inventory, email-mailbox |
| email-clients | 0 | 108 | 0 | 1,132 | None |
| eventlog | 0 | 37 | 4 | 12,708 | eventlog-file, eventlog-summary |
| generic-documents | 6 | 187 | 37 | 5,497 | archive-file-inventory, document-metadata-risk |
| linux-system | 0 | 41 | 0 | 123 | None |
| macos-system | 0 | 17 | 0 | 165 | None |
| media-image | 3 | 222 | 5,695 | 40,855 | media-audio, media-image, media-image-unreadable, media-video |
| media-player | 0 | 68 | 0 | 96 | None |
| memory-volatility | 0 | 96 | 1 | 3,135 | disk-memory-file-indicators |
| mobile-export | 0 | 22 | 0 | 2,824 | None |
| p2p | 0 | 44 | 0 | 291 | None |
| recent-files | 0 | 22 | 144 | 26,026 | shell-shortcut |
| synthetic-media | 1 | 142 | 1 | 93 | synthetic-media-scan-status |
| windows-execution | 0 | 33 | 491 | 30,330 | bam-string-candidate, shimcache-string-candidate, userassist-schema-entry, windows-execution-summary |
| windows-filesystem | 4 | 147 | 425 | 61,038 | ads-stream-candidate, file-signature-mismatch, zone-identifier |
| windows-messenger | 0 | 47 | 0 | 158 | None |
| windows-os-account | 0 | 16 | 34 | 12,306 | windows-sam-account, windows-sam-group |
| windows-phone-link | 0 | 52 | 0 | 142 | None |
| windows-prefetch | 0 | 36 | 8,285 | 33,980 | prefetch-file, prefetch-reference |
| windows-registry | 0 | 20 | 108,595 | 25,798 | Hive inventory and strings, key tree, activity, configuration, persistence and recovery candidates (23 hive rows, including one outside the comparison names) |
| windows-remote-access | 0 | 89 | 0 | 467 | None |
| windows-search-index | 0 | 13 | 0 | 199 | None |
| windows-shellbags | 0 | 25 | 29 | 12,181 | shellbag-entry, shellbag-hive-summary |
| windows-system | 0 | 95 | 32 | 5,365 | bits-qmgr-transfer-candidate, credential-store-presence, webshell-source-candidate |

Both runs reported zero collector crashes and zero parser errors. The volume emitted 14 rows and the system emitted 124,890. The synthetic-media collector returned a single skipped-status row per image because its optional classifier was unavailable. The volume also had one unreadable media row. The system run disclosed bounded signature findings, memory-indicator pivots, registry strings and Prefetch references. Its secondary silent-failure check reached its 20,000-file inventory cap. These disclosures limit depth claims even when a collector completed.

To inspect the exact artifact types and counts behind each total, run:

```bash
python - <<'PY'
import json
from pathlib import Path
for run in ("volume-checked", "system-checked"):
    root = Path(".rapid-images") / run
    plan = json.loads((root / "rapidtriage-run-plan.json").read_text())
    for group in plan["groups"]:
        for task in group["tasks"]:
            if task["type"] != "provider" or task["status"] == "skipped":
                continue
            path = root / "artifacts" / f"rapidtriage-artifacts-{task['id']}.json"
            summary = json.loads(path.read_text())["summary"]
            print(run, task["id"], task["status"], task["duration_ms"],
                  summary["artifact_count"], summary["parser_error_count"], summary["artifact_type_counts"])
PY
```

## Defects reproduced

- On this Mac the installed `ewfmount` reports `No sub system to mount EWF format.`. Rapid now records that failed attempt and uses direct Sleuth Kit access after a successful partition or filesystem probe. Both E01s completed through this route.
- The raw NTFS volume has no partition table. An explicit zero offset previously stopped with `mmls failed for raw/split image:`. Rapid now accepts that offset after positive filesystem identification and can reuse a verified zero-offset checkpoint.
- The macOS `fls -l -z UTC` output contained KST wall times nine hours ahead of the reference epochs. Before the timestamp correction, all 19 volume records lacked a usable UTC tuple. Fresh macOS long listings use a UTC child environment. Readers withhold ambiguous local timestamps in older listings. Earlier materialized reports need regeneration.
- The system disk uses the legacy profile layout. Rapid originally emitted zero rows from two Firefox databases containing 75 and 468 places, and 39 and 481 visits. Both databases are now discovered. The three legacy EVT files originally yielded zero file records. Signature-checked inventory now surfaces each file and identifies the unsupported event decoding.
- The file inventory dropped 104 zero-length names outside the active scan categories despite having their metadata in the extraction listing. File inventory now retains excluded sidecar rows with their listing times and inode.
- At six reused paths, allocated and deleted versions had different lengths. Direct `icat` SHA-256 comparisons showed all six exported byte streams matched the deleted version and none matched the allocated version. The matcher now withholds the allocated inode when the exported length contradicts that listing at a reused path. An older completed extraction checkpoint can contain the previous inode map. Use fresh stages to reproduce these results.

The following reproduces the six content checks from the repository root. The first address in each pair is the allocated data stream. The second is the deleted stream. The expected result is six lines of `allocated=False deleted=True`.

```bash
python - <<'PY_HASH'
import hashlib
import subprocess
from pathlib import Path

d = Path(".rapid-images")
root = d / "system-checked/_e01/fs"
paths = {}
for line in (d / "xp-allocated.body").read_text().splitlines():
    fields = line.split("|", 1)[1].rsplit("|", 9)
    paths[fields[1]] = fields[0].removeprefix("/")
for allocated, deleted in [
    ("17871-128-3", "17621-128-3"), ("23572-128-3", "9866-128-1"),
    ("18423-128-3", "2036-128-3"), ("18422-128-3", "2032-128-3"),
    ("20046-128-3", "1486-128-3"), ("18717-128-3", "2098-128-3"),
]:
    observed = hashlib.sha256((root / paths[allocated]).read_bytes()).digest()
    def matches(address):
        data = subprocess.check_output(["icat", "-o", "63", d / "nps-2008-jean.E01", address])
        return hashlib.sha256(data).digest() == observed
    print(f"allocated={matches(allocated)} deleted={matches(deleted)}")
PY_HASH
```

## Release evidence

These are engineering measurements from one macOS host, two public images and one TSK build. The E01 extractor also uses TSK. The separate body-file traversal checks Rapid's handling of that listing but shares the underlying NTFS implementation. SQLite supplies an independent SQL comparison. The run adds no clean Windows 11 or Ex01 execution, independent parser implementation or reviewer signoff, contemporary EVTX validation, scale evidence or release-operations evidence. `commercial_claim_allowed=false`.

## Round two — Windows 10

The source is the simulated hard-drive case in NISTIR 8412. NIST supplied it for forensic examiners to analyze with tools of their choice. The archive contains an acquisition receipt and fourteen E01 segments. The NIST data terms request attribution and cover rights NIST holds. Third-party software in the image retains its own rights. Only aggregate measurements are published here. [Study and archive reference, hard-drive case and reference 12](https://doi.org/10.6028/NIST.IR.8412) · [NIST data-use terms](https://www.nist.gov/open/copyright-fair-use-and-licensing-statements-srd-data-software-and-technical-series-publications)

The transport checks below use the study download signatures as reproduced in the 2020 study announcement. The independent media check uses the MD5 and SHA-1 in the acquisition receipt included with the archive. [Published archive signatures](https://dforensic.blogspot.com/2020/06/nist-scientific-foundation-study-for.html)

Round two reused the 14 verified segments already in private storage. The earlier acquisition checked the 20,252,022,199-byte archive (MD5 `c1128ffc1c0582234d3a6fbb3a762d11`, SHA-1 `795c2fd3632e5dc76cb4acfc9e42a948f73599a0`, SHA-256 `8501aa9ba74fd4410489c8b2e1b120aa27c1bb8bac4c740f73ba708fff836445`). The segments total 20,473,205,185 bytes. The retained `ewfverify` log reports success and agrees with the acquisition receipt on media MD5 `b5ae724f3c01a1daf94be64aa2cde231` and SHA-1 `5275781b4e7349b289d08a3152d3b885579be762`.

The acquisition contains 265,148,416 sectors of 512 bytes. Sleuth Kit recognized NTFS at sector zero. Reading the allocated SOFTWARE hive with python-registry identified Windows 10 Enterprise Evaluation, release 1903, build 18362.356.

Use fresh output directories under ignored storage for the commands below. The input is the existing segment set. The commands read the NTFS listing and export selected allocated streams. The Python environment for this run included python-registry 1.3.1, python-evtx 0.8.1 and dissect.eventlog 3.11.

```bash
set -eu
D="$PWD/.rapid-images"
git check-ignore .rapid-images/probe
mkdir -p "$D/tmp"
export TMPDIR="$D/tmp" TZ=UTC
. .venv/bin/activate
image="$D/Logical/Strongwill.E01"
ewfverify -q -d sha1 "$image" > "$D/win10-ewfverify.txt"
fsstat -o 0 "$image" > "$D/win10-fsstat.txt"
fls -r -u -m / -z UTC -o 0 "$image" > "$D/win10-allocated.body"
# Independent export of live hives and the allocated Logs directory.
python scripts/public-windows-reference-export.py --body "$D/win10-allocated.body" \
  --image "$image" --sector 0 --output "$D/ref" --max-bytes 250000000
# A separate target tree for Rapid, with browser databases and their journals.
python scripts/public-windows-reference-export.py --body "$D/win10-allocated.body" \
  --image "$image" --sector 0 --output "$D/win10-target-source" --max-bytes 200000000 \
  --include-browser --event-log Security.evtx --event-log System.evtx \
  --event-log 'Windows PowerShell.evtx' --event-log 'Microsoft-Windows-PowerShell%4Operational.evtx' \
  --event-log 'Microsoft-Windows-Partition%4Diagnostic.evtx' --event-log 'Microsoft-Windows-Kernel-PnP%4Configuration.evtx' \
  --event-log 'Microsoft-Windows-DriverFrameworks-UserMode%4Operational.evtx' --event-log 'Microsoft-Windows-USB-*.evtx'
run="$D/win10-target-run"
rapidtriage run "$D/win10-target-source" --mode fraud --read-only \
  --no-case-db --skip-task kakaotalk-windows --skip-task kakaotalk-macos --output-dir "$run"
python scripts/registry-value-diff.py --run "$run" --hive-root "$D/ref" > "$D/a2-registry.json"
python scripts/public-evtx-diff.py --run "$run" \
  --reference-logs "$D/ref/Windows/System32/winevt/Logs" > "$D/a2-evtx.json"
```

The allocated `fls` traversal yielded 775,122 body rows. The exporter selected unnamed data streams, used `icat` at their attribute addresses and checked each exported length. The independent export contained SAM, SYSTEM, SOFTWARE, two profile hives and 163 EVTX files. The 19-file Rapid input contained the same five hives, six selected event logs, four Chromium databases and four rollback journals, totaling 136,964,096 bytes. All 11 overlapping hives and logs matched by SHA-256. Both exports use the same NTFS implementation. DriverFrameworks Operational and USB-prefixed channels were absent from the allocated Logs directory.

### Windows 10 collector results

The folder run completed through the CLI report stage. Rapid inventoried 19 files, emitted 14,140 timeline events and produced 363,701 collector rows. Each row below represents a completed provider. Zero rows apply only to the selected input. Counts include inventory, detections and summaries. The folder export preserves the selected paths and file bytes. Its host filesystem timestamps cannot validate NTFS MACB times. Two registry string-scan rows reported truncation, and 77 event rows had truncated message previews, including 49 with truncated event-data previews.

| Collector | Rows | Elapsed ms | Parser errors |
| --- | ---: | ---: | ---: |
| windows-os-account | 26 | 181 | 0 |
| windows-registry | 348,723 | 43,372 | 0 |
| windows-shellbags | 3 | 367 | 0 |
| windows-execution | 505 | 1,193 | 0 |
| windows-prefetch | 0 | 63 | 0 |
| recent-files | 0 | 433 | 0 |
| eventlog | 14,441 | 29,745 | 0 |
| windows-filesystem | 0 | 1,051 | 0 |
| windows-search-index | 0 | 188 | 0 |
| browser | 2 | 13,366 | 0 |
| p2p | 0 | 254 | 0 |
| email | 0 | 298 | 0 |
| windows-messenger | 0 | 347 | 0 |
| mobile-export | 0 | 161 | 0 |
| email-clients | 0 | 233 | 0 |
| cloud-export | 0 | 187 | 0 |
| cloud-sync | 0 | 208 | 0 |
| media-image | 0 | 138 | 0 |
| generic-documents | 0 | 102 | 0 |
| synthetic-media | 1 | 184 | 0 |
| media-player | 0 | 274 | 0 |
| windows-remote-access | 0 | 228 | 0 |
| windows-system | 0 | 607 | 0 |
| memory-volatility | 0 | 253 | 0 |
| android-apk | 0 | 274 | 0 |
| windows-phone-link | 0 | 300 | 0 |
| linux-system | 0 | 378 | 0 |
| macos-system | 0 | 301 | 0 |

All four rollback journals were empty. Read-only immutable SQLite counts on the selected browser databases returned one cookie and zero rows in the URLs, visits, downloads, logins and autofill tables. Rapid emitted one cookie and one storage inventory row. This checks browser counts only.

The following prints the collector table inputs and SQLite counts without emitting recovered values.

```bash
python - "$run" "$D/win10-target-source" <<'PY_CHECK'
import json, sqlite3, sys
from pathlib import Path

run, source = map(Path, sys.argv[1:])
plan = json.loads((run / "rapidtriage-run-plan.json").read_bytes())
for group in plan["groups"]:
    for task in group["tasks"]:
        if task["type"] == "provider" and task["status"] != "skipped":
            report = run / "artifacts" / f"rapidtriage-artifacts-{task['id']}.json"
            totals = json.loads(report.read_bytes())["summary"]
            print(task["id"], task["status"], totals["artifact_count"],
                  task["duration_ms"], totals["parser_error_count"])
tables = {"History": ("urls", "visits", "downloads"), "Login Data": ("logins",),
          "Web Data": ("autofill",), "Cookies": ("cookies",)}
for path in source.rglob("*"):
    if path.name in tables and path.is_file():
        db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)
        try:
            for table in tables[path.name]:
                print(table, db.execute(f"SELECT count(*) FROM {table}").fetchone()[0])
        finally:
            db.close()
PY_CHECK
```

### Windows 10 registry values

The round-two comparison joined five live hives by relative path and SHA-256. Within each family it compared projected values as multisets, using case-insensitive key paths and value names. A projection such as a Run command retains text. The collector row does not preserve the original registry type tag for that field. SYSTEM projections use the control set selected by the hive. A differing pair shares its identity and disagrees on the projected values.

| Artifact family and projection | Hives compared | Matched | Differing | Rapid only | Reader only |
| --- | ---: | ---: | ---: | ---: | ---: |
| SAM account RID and name | 1 | 5 | 0 | 0 | 0 |
| Installed program display name, version and publisher | 3 | 197 | 0 | 0 | 0 |
| USBSTOR class, serial, friendly name and driver | 1 | 0 | 0 | 0 | 0 |
| RecentDocs value text and MRU position | 2 | 30 | 0 | 0 | 0 |
| Run-family value name and command | 3 | 5 | 0 | 0 | 0 |
| Timezone key, standard name, bias and active bias | 1 | 1 | 0 | 0 | 0 |
| Computer name | 1 | 1 | 0 | 0 | 0 |

The round-two script reported 239 matching projected tuples. The reviewed comparator checks hive allocation and value identities more strictly. Counts under those checks require a new run on the exported hives. USBSTOR had no positive examples. One uninstall subkey index referenced a free cell. The reference script reconciled the remaining allocated children against the parent's declared count and checked the child links before using python-registry to read their values. All five hives were readable. The remaining registry rows, including deleted-cell candidates, are outside the comparison.

### Windows 10 EVTX records

The reference reader decoded 11,758 active events across six files. Every one paired uniquely by file and physical record offset. Record ID, event ID, provider, channel and computer matched on all pairs. The round-two timestamp criterion compared UTC at millisecond precision. The table records the original named-field projections. For example, a PowerShell pair could count as a match even when its unnamed arguments differed. The reviewed comparator also checks the retained payload fields for the five named families and agreement on family assignment. Updated counts require the original log exports and collector rows.

| Event family | Paired | All compared fields match | Differing or missing | Rapid only | Reader only |
| --- | ---: | ---: | ---: | ---: | ---: |
| Logon | 782 | 1 | 781 | 64 | 0 |
| Logoff | 58 | 0 | 58 | 0 | 0 |
| Service installation | 32 | 32 | 0 | 1 | 0 |
| PowerShell | 92 | 91 | 1 | 0 | 0 |
| USB | 31 | 31 | 0 | 0 | 0 |
| Other (system fields only) | 10,763 | 10,756 | 7 | 171 | 0 |
| **Total** | **11,758** | **10,911** | **847** | **236** | **0** |

Of the paired records, 839 logon IDs had different text representations of the same integer. One PowerShell script differed by XML newline normalization. The timestamp check counted 6,464 nonzero differences below one millisecond, including nine pairs that crossed a millisecond boundary by one microsecond. On those nine, the raw FILETIME bytes agreed with Rapid's integer conversion. Two of the nine also had logon-ID text differences. The table retains mismatches under the original projections and timestamp criterion. All 236 additional Rapid events were labelled inactive-chunk. Their contents need a separate independent recovery check. The six selected files produced zero reference parser errors.

### Round-one XP record decoding

Use the existing round-one image in its read-only checkout. This run needs only the three allocated EVT streams. The comparison preserves multiplicity and checks record number, qualified event ID, type, category, both timestamps, source, computer and ordered insertion strings.

```bash
xp="../rapid/.rapid-images/nps-2008-jean.E01"
mkdir "$D/xp-logs"
fls -r -p -u -o 63 "$xp" > "$D/xp-fls.txt"
python - "$D" "$xp" <<'PY'
import re, subprocess, sys
from pathlib import Path
d = Path(sys.argv[1])
for line in (d / "xp-fls.txt").read_text().splitlines():
    m = re.fullmatch(r"r/r (\d+-128-\d+):\s*(.+\.evt)", line, re.I)
    if m:
        with (d / "xp-logs" / Path(m[2]).name).open("xb") as out:
            subprocess.run(["icat", "-o", "63", sys.argv[2], m[1]], stdout=out, check=True)
PY
python - "$D/xp-logs" <<'PY'
from collections import Counter, defaultdict
from pathlib import Path
import sys
from dissect.eventlog.evt import Evt
from rapidtriage.artifacts.windows.eventlog import WindowsEventLogProvider
root = Path(sys.argv[1])
rapid = defaultdict(Counter)
inventory = {}
for row in WindowsEventLogProvider().collect(root):
    if row.artifact_type == "eventlog-file":
        path = Path(row.path)
        assert path not in inventory and row.details["native_parse_status"] == "complete-active-record-walk"
        inventory[path] = row.details["native_record_count"]
    elif row.artifact_type == "eventlog-event":
        d = row.details
        key = (int(d["record_id"]), int(d["event_id"]) | (d["event_id_qualifiers"] << 16),
               d["evt_event_type"], d["evt_event_category"], d["timestamp"], d["evt_time_written"],
               d["provider_name"], d["computer"], tuple(d["data"].values()))
        rapid[Path(row.path)][key] += 1
logs = sorted(root.glob("*"))
assert len(logs) == 3 and set(inventory) == {path.resolve() for path in logs}
for path in logs:
    with path.open("rb") as stream:
        ref = Counter((r.RecordNumber, r.EventID, r.EventType, r.EventCategory,
                       r.TimeGenerated.isoformat(), r.TimeWritten.isoformat(),
                       r.SourceName, r.Computername, tuple(r.Strings)) for r in Evt(stream))
    got = rapid[path.resolve()]
    assert inventory[path.resolve()] == got.total()
    print(path.stem, got.total(), ref.total(), (got & ref).total(),
          (got - ref).total(), (ref - got).total())
PY
```

| XP log | Rapid events | Independent events | Matching tuples | Rapid only | Reference only |
| --- | ---: | ---: | ---: | ---: | ---: |
| Application | 105 | 105 | 105 | 0 | 0 |
| Security | 0 | 0 | 0 | 0 | 0 |
| System | 470 | 470 | 470 | 0 | 0 |

All three active walks completed. The empty Security log used different oldest-record counters in its file header and EOF record. An explicit regression covers that empty layout. Synthetic tests also cover ring wrap, damaged records, dirty-header ambiguity and a legacy event ID that collides with a modern logon ID. The comparison covers active EVT records and their insertion strings. Message-DLL rendering, SID decoding, opaque event data and slack recovery remain outside this measurement. [Event log file format](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format) · [Independent EVT reader](https://github.com/fox-it/dissect.eventlog)

### Release evidence after round two

The Windows 10 results cover allocated streams selected on macOS, six event channels and seven registry projections. Positive USBSTOR values, the remaining channels, deleted or slack content, full-volume behavior, a native Windows run, Ex01, scale and independent review remain open. The XP result covers the three active log walks. Release status remains `commercial_claim_allowed=false`.

## Round three — Windows 7 with published answers

The image is the personal computer of the NIST CFReDS "Data Leakage Case": a 20 GB Windows 7 Ultimate SP1 disk, with a USB stick (RM#2) and a CD-R (RM#3). NIST publishes the questions with possible answers, so this round compares results with an answer sheet written by someone else. The scenario is staged. Accounts and messages belong to invented people, and only counts are given here. [Case page](https://cfreds-archive.nist.gov/data_leakage_case/data-leakage-case.html) · [Answers, revision 1.32](https://cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf) · [Published SHA-1 values](https://cfreds-archive.nist.gov/data_leakage_case/hash_values.html)

| Image | Bytes | Published SHA-1 of the segments | Stored media MD5, confirmed by `ewfverify` |
| --- | ---: | --- | --- |
| PC, E01 to E04 | 7,825,209,454 | `72432916…`, `0caf4261…`, `be836c89…`, `9159bffd…` | `a49d1254c873808c58e6f1bcd60b5bde` |
| RM#2, E01 | 255,051,328 | `2228554c…` | `b4644902acab4583a1d0f9f1a08faa77` |
| RM#3 type 3, E01 | 94,594,894 | `75c106fd…` | `df914108fb3d86744eb688eba482fbdf` |

All six segment SHA-1 values equal the published ones.

```bash
set -eu
D="$PWD/.rapid-images/nist-2015"
git check-ignore .rapid-images/probe
mkdir -p "$D" && base=https://cfreds-archive.nist.gov/data_leakage_case/images
for n in 1 2 3 4; do curl -fsSL "$base/pc/cfreds_2015_data_leakage_pc.E0$n" -o "$D/pc.E0$n"; done
curl -fsSL "$base/rm%232/cfreds_2015_data_leakage_rm%232.E01" -o "$D/rm2.E01"
curl -fsSL "$base/rm%233/cfreds_2015_data_leakage_rm%233_type3.E01" -o "$D/rm3.E01"
shasum -a 1 "$D"/*.E0?
for image in pc rm2 rm3; do ewfverify -q "$D/$image.E01"; done
for image in pc rm2 rm3; do
  RAPIDTRIAGE_NO_BROWSER=1 TZ=UTC rapidtriage run "$D/$image.E01" --mode fraud --read-only \
    --skip-task kakaotalk-windows --skip-task kakaotalk-macos --output-dir "$D/run-$image" || true
done
```

The first PC run used commit `e0630d4d9` and the second `cd169aebf`. Questions 22, 30, 31 and 50 were answered later, from the SOFTWARE and SYSTEM hives and the log exported with `icat`. The Python engines ran in both. To keep disk space free on this Mac, the extracted copies were stored with APFS compression and hard-linked files as clones. Each compressed copy was read back and compared before it replaced the original.

The table was checked again on commit `ec3bd008e`, and none of the 57 results changed. That was not a full run of the image. The normal command read it, but a wrapper let the extraction write only the files the questions need: the user profiles, `ProgramData`, the Recycle Bin, the registry hives, event logs, Prefetch, `Windows\inf`, scheduled tasks, NTFS metadata files and the deleted records. More than 70,000 other files, mostly programs, were left out for lack of disk space. The full run was on `cd169aebf`. Between the two commits the extraction code changed only in one comment and in a limit for damaged cluster runs, which has its own test. RM#2 and RM#3 were run in full.

### Question by question

*Right* means that the default run has the answer, checked in UTC against the raw source. *Stated* means that the run has no answer and says so, or names the analysis that has it. *Missing* means that all or part of the answer is absent without a word. *Wrong* means that the run says something untrue. A question with parts gets its worst part. Questions 58 to 60 ask for a narrative and are not scored.

| Question | Topic | Before | After |
| --- | --- | --- | --- |
| 1 | Image hashes | Stated | Stated |
| 2 | Partitions | Right | Right |
| 3 | Operating system and install time | Missing | Right |
| 4, 5 | Time zone, computer name | Right | Right |
| 6, 7 | Accounts, logon counts, last logon | Right | Right |
| 8, 9 | Last shutdown, DHCP interface | Right | Right |
| 10 | Installed programs | Right | Right |
| 11 | Execution traces | Right | Right |
| 12 | Power and logon events | Right | Right |
| 13 | Browsers and versions | Missing | Right |
| 14, 15 | Browser history paths, visited pages | Right | Right |
| 16 | Web search terms | Missing | Right |
| 17 | Explorer search terms | Right | Right |
| 18, 19, 20 | Mail program, store, account | Right | Right |
| 21 | Messages in the OST | Stated | Stated |
| 22 | USB devices | Missing | Right |
| 23 | Renamed files | Missing | Stated |
| 24, 25, 26, 27 | Network drive, folders and files opened on it and on RM#2 | Right | Right |
| 28 | Files opened from the network drive | Missing | Right |
| 29 | Cloud service traces | Right | Right |
| 30, 31 | Google Drive deletions, account | Stated | Right |
| 32, 33 | CD burning method and times | Right | Right |
| 34 | Files staged for the CD | Missing | Stated |
| 35 | Files opened from the CD | Right | Right |
| 36 | Times of one document | Stated | Stated |
| 37 | Printing to XPS | Right | Right |
| 38, 39 | Thumbnail cache | Right | Right |
| 40, 41 | Sticky Notes | Missing | Right |
| 42 | Windows Search switched on | Right | Right |
| 43, 44, 45, 46 | Windows Search index content | Missing | Right |
| 47 | Volume shadow copy and its time | Right | Right |
| 48, 49 | Files inside the shadow copy | Stated | Stated |
| 50 | Files excluded from shadow copies | Missing | Right |
| 51 | Emptied Recycle Bin | Missing | Right |
| 52 | Anti-forensic activity | Missing | Stated |
| 53, 54, 55 | Deleted files on RM#2 | Right | Right |
| 56, 57 | Deleted files on RM#3 | Wrong | Stated |

### Row comparisons with independent readers

Each reference was read from streams exported with `icat`. The readers were python-registry 1.3.1, python-evtx 0.8.1, libesedb 20260704, libvshadow 20260714, `pffexport` 20231205, SQLite, and short scripts for the change journal, Shimcache and the thumbnail cache.

| Rows | Reference | Before | After |
| --- | ---: | ---: | ---: |
| Security and System events, by record ID, event ID and second | 2,833 | 2,833 | 2,833 |
| Prefetch files named in the answers, by run count and last run | 17 | 17 | 17 |
| Execution times in answer 11, all sources | 41 | 41 | 41 |
| Visited pages in answer 15, by address and time | 74 | 73 | 73 |
| Search terms in answer 16 | 28 | 15 | 28 |
| Shortcuts in the Office Recent folder | 7 | 0 | 7 |
| Windows.edb property rows | 464 | 0 | 464 |
| Messages in answer 45, by time | 16 | 0 | 16 |
| Emptied Recycle Bin entries | 14 | 0 | 14 |
| Times of six Windows.edb properties, empty ones included | 2,784 | 0 | 2,784 |
| Sticky Notes | 1 | 0 | 1 |
| Thumbnail cache entries with an image, main profile | 380 | 380 | 380 |
| Deleted Office files on RM#2 | 17 | 17 | 17 |
| Those with a text, media or other false extension that got a row | 17 | 5 | 15 |

Of the last 17, one is an Office file named `.zip`, which it also is. The other is an old Excel file named `.db`, and Windows itself writes such files as `Thumbs.db`. Five of the 17 recovered streams were hashed against `icat` and matched.

The `$UsnJrnl` check used the separate NTFS analysis on the same image. All 317,137 records matched the reference by sequence number, time and name. All 48 rename records in answer 23 were among them. Their parent folders were gone, and the rows say so. With `RAPIDTRIAGE_EMAIL_EXTERNAL_TOOLS=1` the email collector read 14 messages from the OST, among them all eleven that answer 21 lists from its folders. The twelfth was in unallocated space of the file. After the changes it comes from the Windows Search index.

### Defects reproduced in round three

- A file system that the built-in reader does not know ended in "ewfmount failed". The message now names the unsupported file system. RM#3 holds UDF.
- Office files and archives behind a text, sound, video or OneNote extension had no mismatch row. This is how the files in the case were disguised.
- Emptying the Recycle Bin deletes its `$I` files. They were recovered with the deleted files and never read. The signature check also called nine of them wrong pictures or programs.
- Office writes its shortcuts as `.LNK`. The search for `*.lnk` told case apart outside Windows.
- `StickyNotes.snt`, the format before Windows 10 1607, was not read.
- A run left the change journal out without a word. It now says so and names the analysis that reads it.
- Only Chromium searches had search rows, so the rule for suspicious searches flagged one search and now flags four. Firefox had the same gap.
- `Windows.edb` gave 15 loose strings although the ESE reader could decode its 464 rows. The rows now include masked text summaries. They hold five messages that `pffexport` did not find in the mailbox folders.
- 60 of 912 recovered deleted files had clusters that other files use now, 28 of them entirely. A deleted Google Drive database came back with the bytes of a Prefetch file. The run now names these copies.
- The volume label of the USB stick and the files that shadow copies leave out were only names in the registry tree. They are rows now. ReadyBoost has the label twice, with two volume serial numbers: the stick was formatted in between, and the later number is the one on RM#2.
- `sync_log.log` of the retired Google Drive client was listed but not read. It gives the account, both uploads, both sharing changes and both deletions with the modification times of the files. The user's action and its completion by the client are one row. 23 lines have a known form. The other 2,146 are counted.
- Ten `$R` files came back from the emptied Recycle Bin, nine of them with no content. They were called present and are now called empty.
- With ten pages of Windows.edb partly zeroed, 233 of its 464 rows were gone and the run did not say so. The page checksum is checked now. It held for all used pages of the seven ESE databases on this image.
- The Windows row had neither service pack nor version number, and the Internet Explorer version was in no row.

### Differences that are not defects

The answer sheet itself differs from the raw data in places. Answers 6 and 10 leave out daylight saving time, so their times are an hour earlier than the same events in answer 12. Answer 2 marks the second partition as active, but the partition table marks the first. Answer 11 gives one download 15:56:33 where Shimcache holds 15:56:53. Answer 12 has event 4637 for 4634. Answer 15 gives one page the time of the redirect to it, 11:09:01, where the history has 11:09:21 and answer 44 has 11:09:22. That page is the one of 74 without a match. Answers 32 and 33 name event 113 where the log has 133. Answer 19 names the wrong folder for the OST, answer 38 a `thumbcache_64.db` where the disk has `thumbcache_96.db`, and answer 30 swaps the modification times of two files against its own log extract.

### Not covered

- The content of a shadow copy is not rebuilt, so questions 48 and 49 need another tool. The run gives its creation time and store.
- UDF is not read (56, 57).
- The default run reads the first 5,000 `$MFT` records and says so. The times in question 36 come from the NTFS analysis, where all eight matched `istat`.
- Files recovered from deleted records are not passed to the collectors that look in fixed folders, except the Recycle Bin. This image has 11 deleted shortcuts among them, and no Prefetch file or Jump List.
- The Windows.edb comes from a database that was not shut down cleanly. Its transaction log is not replayed, and the run says so.
- Items inside a ZIP folder keep a placeholder name in ShellBags. The same folders have their names in the Jump List rows.

### Cost

| Run on this Mac, Python engines | Before | After |
| --- | ---: | ---: |
| PC, whole run | 21 min 16 s | 16 min 19 s |
| PC, extraction alone | 12 min 8 s | 7 min 40 s |
| Collector rows | 555,450 | 555,928 |
| Timeline events | 42,106 | 42,979 |
| Parser errors | 0 | 0 |

Other work ran on the machine, so the shorter time is no measurement of the changes. Peak memory footprint was 3.0 GB before and 3.1 GB after. The downloads take 7.6 GiB. The extracted tree is 21 GiB, or 10 GiB as stored here. The results add 3.5 GiB, of which the case database is 2.3 GiB. RM#2 took 29 seconds.

This round adds one scenario on one Windows version, with staged activity and no acquisition damage. `commercial_claim_allowed=false` stays.

The `Windows.edb` rows and the Google Drive log rows above came from readers that were replaced later by those measured in "Mail copies in the Windows Search index and the Google Drive log" and "Files, pages and notes in the Windows Search index" below. This round's tables were not measured again with them.

## Round three — Windows 7

The source is the NIST CFReDS Data Leakage Case: one Windows 7 disk and three removable media, published with the case questions and their answers. This round adds two things to the earlier ones. A single script runs every comparison on a full disk run, and a second script checks the run against the published answers. [Case page](https://cfreds-archive.nist.gov/data_leakage_case/data-leakage-case.html) · [Published hashes](https://cfreds-archive.nist.gov/data_leakage_case/hash_values.html) · [Published answers](https://cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf)

Every segment matched its published SHA-1 before use.

| Image segment | Bytes | Published SHA-1 |
| --- | ---: | --- |
| PC, segment 1 | 2,147,463,521 | `72432916933f5a309a8c456b40c9601d1f8d2a4f` |
| PC, segment 2 | 2,147,452,984 | `0caf4261ed8432a8b3baa019b1b28fdf96f79130` |
| PC, segment 3 | 2,147,469,124 | `be836c891736c4c0c2253c6803399bf0f2a599ba` |
| PC, segment 4 | 1,382,823,825 | `9159bffd56097495f73fbbf967b75eb288b1e3de` |
| Removable medium 1 | 78,186,742 | `ffd0f3cba3dfe3291f786b845a06a8aa56c1cd8c` |
| Removable medium 2 | 255,051,328 | `2228554cd6fdd3c85bb80e0a0cd7f21a2364dc99` |
| Removable medium 3, type 3 | 94,594,894 | `75c106fdb2fd2f8068190e951589ff1f9860257e` |

The decoded PC disk matched the published media MD5 `a49d1254c873808c58e6f1bcd60b5bde` and SHA-1 `afe5c9ab487bd47a8a9856b1371c2384d44fd785`.

### Windows 7 tools and commands

The Rapid run used commit `4a538c439` on Windows 11 with Python 3.11.0. The reference side used Python 3.11.9 and Sleuth Kit 4.15.0 for Windows. Its archive has SHA-256 `c2ebab8105b893d97bd8ce35b88e01985e2a106efc97f03adf95840a631b20ce` and a valid release signature. The reference parsers were regipy 6.6.0, python-registry 1.3.1, python-evtx 0.8.1, LnkParse3 1.7.0, olefile 0.47, windowsprefetch 4.0.3, dissect.esedb 3.18, dissect.ntfs 3.16, libfwsi-python 20260522 and libfwps-python 20260522. They need their own environment, which also needs Rapid's dependencies. dissect.ntfs is AGPL-licensed and was used for measurement only. Rapid does not include it.

Replace the paths. `WORK` receives listings, exported files and per-row reports and must be outside the repository. The run took 8,800 seconds on a disk shared with other jobs.

```powershell
python -m rapidtriage run "$IMAGES\cfreds_2015_data_leakage_pc.E01" --mode fraud --read-only --no-case-db `
  --e01-partition-start-sector 206848 --memory-cap-bytes 6000000000 `
  --skip-task kakaotalk-windows --skip-task kakaotalk-macos --output-dir "$RUN"
# From here on: the Python environment with the reference parsers.
python scripts/public-image-eval.py --image "$IMAGES\cfreds_2015_data_leakage_pc.E01" --sector 206848 `
  --tools "$SLEUTHKIT\bin" --work "$WORK" --run "$RUN" --all-content `
  --sha1 "$IMAGES\cfreds_2015_data_leakage_pc.E01=72432916933f5a309a8c456b40c9601d1f8d2a4f" `
  --sha1 "$IMAGES\cfreds_2015_data_leakage_pc.E02=0caf4261ed8432a8b3baa019b1b28fdf96f79130" `
  --sha1 "$IMAGES\cfreds_2015_data_leakage_pc.E03=be836c891736c4c0c2253c6803399bf0f2a599ba" `
  --sha1 "$IMAGES\cfreds_2015_data_leakage_pc.E04=9159bffd56097495f73fbbf967b75eb288b1e3de"
python scripts/public-nist-leakage-answers.py --run "$RUN" --output "$WORK\answers.json"
```

### Windows 7 results of the full run

These rows compare what an analyst gets from the run with what the independent tools read from the same disk.

| Rows of the run | Reference | Rapid | Matched | Differing | Reference only | Rapid only |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Allocated file with content, path and size | 79,892 | 79,881 | 79,881 | 0 | 11 | 0 |
| Allocated file, every byte | 79,891 | 79,880 | 79,814 | 66 | 11 | 0 |
| Allocated empty file | 190 | 190 | 190 | 0 | 0 | 0 |
| Named data stream | 4 | 0 | 0 | 0 | 4 | 0 |
| $MFT record | 78,080 | 5,000 | 5,000 | 0 | 73,080 | 0 |
| $UsnJrnl record | 317,137 | 0 | 0 | 0 | 317,137 | 0 |
| Registry account | 6 | 6 | 6 | 0 | 0 | 0 |
| Installed program | 59 | 59 | 59 | 0 | 0 | 0 |
| USB storage device | 2 | 2 | 2 | 0 | 0 | 0 |
| RecentDocs entry | 34 | 34 | 34 | 0 | 0 | 0 |
| Run key, timezone, computer name | 5 | 5 | 5 | 0 | 0 | 0 |
| UserAssist entry | 108 | 105 | 105 | 0 | 3 | 0 |
| ShimCache entry | 305 | 0 | 0 | 0 | 305 | 0 |
| ShellBag node | 125 | 125 | 124 | 1 | 0 | 0 |
| Prefetch file | 95 | 95 | 95 | 0 | 0 | 0 |
| LNK file | 216 | 203 | 203 | 0 | 13 | 0 |
| Jump list stream | 42 | 42 | 42 | 0 | 0 | 0 |
| Event record, ID and time | 5,199 | 5,212 | 5,199 | 0 | 0 | 13 |
| Chromium history, download, cookie and login rows | 542 | 542 | 542 | 0 | 0 | 0 |
| Internet Explorer WebCache row | 10,209 | 2,628 | 2,628 | 0 | 7,581 | 0 |

### Windows 7 defects and gaps

- **66 files contain bytes that do not belong to them.** NTFS records how much of a file was ever written. Rapid copies the clusters behind that point as they are on the disk. Windows and Sleuth Kit show zeros there. All 66 files differ only at bytes where the reference has zeros. The leftover bytes can come from other files, so a search hit in them must not be attributed to the file.
- **No $UsnJrnl rows.** The extraction reads only the unnamed data stream. The journal and the four named streams (three Zone.Identifier, one icon) are not extracted. The run report does not say so.
- **5,000 of 78,080 $MFT records.** The collector stops at a fixed limit. The run report does not say so.
- **No ShimCache rows.** Rapid finds the Windows 7 cache and marks its layout as unsupported.
- **13 LNK files are not read.** The collector covers user profiles and the common Start Menu. The 13 are in the Program Files folders (9), winsxs (3) and System32 (1). The run report does not say so.
- **11 files are missing.** Each is a second hard link in the same folder. The content is present under the other name.
- The byte comparison has one reference file fewer than the path comparison because `tsk_recover` wrote one file fewer than the listing names. The file was not identified.
- **One ShellBag node lacks its modified time.** It belongs to the Google Drive shell extension.
- **7,581 WebCache rows are left out on purpose.** They belong to Internet Explorer's own compatibility lists, not to pages a user visited. The three UserAssist rows are a Windows counter, not a program.
- **13 additional event records** come from unused space inside the log files. Rapid labels them as candidates. 12 have no event ID and one has neither ID nor time.

### Windows 7 parser checks

These comparisons give Rapid's parser and the reference parser the same exported file. They show whether a value is decoded correctly, not whether a run reaches it.

| Parser | Reference | Rapid | Matched | Differing | Reference only | Rapid only |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| $MFT record number | 78,034 | 78,080 | 78,033 | 0 | 1 | 47 |
| $MFT allocation flag | 78,033 | 78,033 | 78,033 | 0 | 0 | 0 |
| $MFT path | 77,816 | 77,816 | 77,584 | 232 | 0 | 0 |
| $MFT file size | 59,925 | 59,925 | 59,922 | 3 | 0 | 0 |
| $UsnJrnl record | 317,137 | 317,137 | 317,137 | 0 | 0 | 0 |
| Registry key, time and value names | 217,091 | 217,091 | 217,083 | 8 | 0 | 0 |
| Prefetch file | 95 | 95 | 95 | 0 | 0 | 0 |
| LNK file | 216 | 216 | 210 | 6 | 0 | 0 |
| Jump list destination | 33 | 42 | 33 | 0 | 0 | 9 |
| Windows.edb row | 2,546 | 2,546 | 1,466 | 0 | 1,080 | 1,080 |
| WebCacheV01 row | 12,693 | 12,693 | 10,311 | 0 | 2,382 | 2,382 |

- The 47 additional $MFT numbers are extension records, which Sleuth Kit does not list. The one reference-only number is the virtual folder Sleuth Kit adds for orphan files.
- 224 $MFT paths use the short 8.3 name of a parent folder. The other 8 use another valid name of the same record.
- The three file sizes belong to deleted temporary files. Their records hold size 0, which Rapid reports. Sleuth Kit reports the allocated size.
- The 8 registry times differ by one millisecond of rounding.
- LnkParse3 printed 8.3 names for 6 LNK targets and failed on 9 jump list destinations.
- All database differences are in the catalog tables `MSysObjects` and `MSysObjectsShadow`. Rapid returns only the object name there. All other tables match.

A second event log comparison checked the payload fields of the Security and System logs. All 141 logon, 21 logoff and 20 USB records hold the same values in a different spelling, for example `0x4` and `0x0000000000000004`. The scripts still count them as differing. All 19 service installations match. Of the 2,632 other records in these two logs, 9 times differ by one microsecond across a millisecond boundary.

### Windows 7 published answers

The answers were turned into 274 items. An item is found when a row carries the published values, and wrong when a row for the same object carries another value. Program execution must match in time and count.

| Published answer | Items | Found | Missing | Wrong |
| --- | ---: | ---: | ---: | ---: |
| System, accounts and network | 11 | 11 | 0 | 0 |
| USB devices and installed programs | 14 | 14 | 0 | 0 |
| Browser searches and pages, Explorer search | 57 | 57 | 0 | 0 |
| Mail account | 1 | 1 | 0 | 0 |
| Mail messages in the OST file | 12 | 0 | 12 | 0 |
| Mail messages found only in Windows.edb | 4 | 0 | 4 | 0 |
| Execution in Prefetch and UserAssist | 30 | 30 | 0 | 0 |
| Execution in ShimCache | 11 | 0 | 11 | 0 |
| Logon, power and CD burning events | 39 | 39 | 0 | 0 |
| Folders and files opened | 26 | 26 | 0 | 0 |
| Renamed files in $UsnJrnl | 48 | 0 | 48 | 0 |
| Deleted Recycle Bin files recovered | 14 | 14 | 0 | 0 |
| Volume shadow copy | 1 | 1 | 0 | 0 |
| Google Drive log as parsed rows | 3 | 0 | 3 | 0 |
| Google Drive log by document search | 3 | 3 | 0 | 0 |
| **Total** | **274** | **196** | **78** | **0** |

The OST messages need the external program `pffexport` or `readpst`, which was not installed. The answer document prints event ID 113 for CD burning. The log holds ID 133 at the four published times, so the script checks for 133. The items and their UTC conversion were written for this project and have not been reviewed by NIST.

### Windows 7 removable media

These runs used the older commit `273d5818e` and were not repeated.

- **Medium 1, exFAT:** all 5 published documents were extracted with the published SHA-1.
- **Medium 2, FAT32:** all 17 deleted documents were recovered with the published SHA-1. Rapid labels them as existing files and shows no times for them. Both are defects.
- **Medium 3, CD:** Rapid cannot open its UDF file system and stops with an error that names no reason. Sleuth Kit cannot read it either.

### Not covered by round three

The disk has no SRUM database, BAM entries or Amcache hive, so this round says nothing about them. Deleted files were checked only where the published answers name them. The $MFT and $UsnJrnl parser checks do not show that a run delivers those rows. All comparisons on file content depend on Sleuth Kit as the only reference. No independent examiner has reviewed the scripts or the results. Release status remains `commercial_claim_allowed=false`.

### Changed after round three

The tables above describe commit `4a538c439`. The full run and the count of 196 found answers were not repeated since. These gaps were closed later:

- Bytes behind the point a file was written to are zeros now, and named streams up to 1 MB are extracted.
- The ShimCache of Windows 7 is decoded.
- The messages of the OST file, the mails that exist only in `Windows.edb` and the Google Drive log are read, each with its own comparison below.
- The files of media 2 and 3 are read, and deleted ones are labelled with their times. See "USB sticks, camera cards and discs" below.
- The run report says when only the start of the $MFT was read. A run still delivers the first 5,000 records and no $UsnJrnl rows; the NTFS metadata analysis (`rapidtriage ntfs-meta`) reads both in full.

## Outlook mailboxes (PST and OST)

On 2026-12-23 the built-in PST/OST reader (`rapidtriage/core/pst`) was compared with libpff 20261030 (`libpff-python`, reference only, not a dependency) on public files. Every item was paired by node id, and these values were compared: subject, sender name, conversation topic, the four stored times as FILETIME integers, transport headers, plain, HTML and RTF body (SHA-256), every recipient (type, name, address), and size and SHA-256 of every attached file.

Sources: the OST inside the NIST CFReDS Data Leakage PC image (`iaman.informant@nist.gov.ost`, extracted with Sleuth Kit `icat`), and test files of the repositories microsoft/outlook-pst-rs, apache/tika, rjohnsondev/java-libpst, epfromer/pst-extractor, mooijtech/go-pst (`32-bit.pst`, `enron.pst`), log2timeline/plaso and aspose-email/Aspose.Email-for-Java. The files are not in this repository.

| File | Format | Items, Rapid | Items, libpff | Attached files equal | Recipients equal |
| --- | --- | ---: | ---: | ---: | ---: |
| CFReDS data leakage OST | OST 4K, wVer 36 | 14 | 14 | 0 of 0 | 14 of 14 |
| java-libpst `example-2013.ost` | OST 4K, wVer 36 | 3 | 3 | 0 of 0 | 3 of 3 |
| pst-extractor `pstextractortest` | OST 4K, wVer 36 | 183 | 183 | 34 of 34 | 26 of 26 |
| pst-extractor `pstextractortestpdf` | OST 4K, wVer 36 | 162 | 162 | 12 of 12 | 2 of 2 |
| pst-extractor `mtnman1965` | OST 4K, wVer 36 | 214 | 214 | 11 of 11 | 9 of 9 |
| go-pst `32-bit.pst` | ANSI, wVer 14 | 1 | 1 | 0 of 0 | 7 of 7 |
| go-pst `enron.pst` | Unicode, wVer 23 | 2,178 | 2,178 | 168 of 168 | 4,029 of 4,029 |
| plaso `nromanoff` | Unicode, wVer 23 | 544 | 544 | 6 of 6 | 556 of 556 |
| tika `testPST.pst`, `testPST_variousBodyTypes.pst` | Unicode, wVer 23 | 11 | 11 | 0 of 0 | 12 of 12 |
| java-libpst `dist-list.pst`, `passworded.pst` | Unicode, wVer 23 | 7 | 7 | 0 of 0 | 0 of 0 |
| Aspose examples (11 files) and Microsoft `Empty.pst` | Unicode, wVer 23 | 445 | 445 | 428 of 428 | 393 of 393 |

All 3,743 items that libpff opens as messages have the same subject, sender, topic, times, headers, plain body and HTML body. The differences are:

- RTF body: 551 of 559 are equal. libpff refuses the other eight (all in one Aspose file) because they are stored uncompressed with checksum 0, which [MS-OXRTFCP] prescribes for that form; Rapid reads them. libpff also appends one NUL byte to every RTF body, which was removed before the comparison.
- One plain body starts with a byte order mark in the file. Both readers drop it.
- 19 items (free/busy data and Outlook.com people cards) have no message type in libpff, so only their presence was compared.
- libpff reports an error for the message list of 17 folders in two Aspose files; their items were still paired through other folders.
- libpff names one "orphan" item in the `mtnman1965` OST that it cannot open itself.
- 96 embedded messages were compared by the stored bytes of their message object (96 equal). Their decoded fields were not, because the Python binding does not expose them.

The CFReDS answer sheet lists 12 e-mails for this OST. Rapid shows 11 of them in the listed folder, with the listed times and subjects, and three "Synchronization Log" items the sheet leaves out. The twelfth, `It's me`, exists only in unallocated space of the OST, which Rapid does not search.

Cyclic encoding, damaged files and Korean code page 949 strings are covered by synthetic mailboxes only (`tests/pst_builder.py`): no public sample with them was found.

A generated Unicode mailbox of 25,000 messages (318 MB, 3,000 attachments) took 43 s for the rows with a peak of 68 MB (65 MB before the read), and 74 s for the document stage with a peak of 101 MB (its list holds one entry per item), on Windows with Python 3.12 and one thread.

## Outlook item files (MSG and OFT)

On 2026-12-23 the built-in MSG reader (`rapidtriage/core/pst/msg.py`) was compared with extract-msg 0.59.0 (GPL, reference only in a separate environment, no code used) on 285 public test files. Compared for every item, embedded messages included: message class, subject, sender and author with name, address and SMTP address, conversation topic, displayed recipients, transport headers, Message-ID, In-Reply-To, the four stored times as FILETIME integers, plain body, HTML and compressed RTF body (SHA-256), unpacked RTF (SHA-256), every recipient (type, name, address, SMTP address), eleven calendar, contact and task properties, and name, method, content id, type and SHA-256 of every attachment.

Sources, all MSG and OFT files of these repositories: [apache/poi](https://github.com/apache/poi) and [apache/tika](https://github.com/apache/tika) (Apache-2.0), [Sicos1977/MSGReader](https://github.com/Sicos1977/MSGReader) (MIT), [HiraokaHyperTools/msgreader](https://github.com/HiraokaHyperTools/msgreader) (Apache-2.0), [aspose-email/Aspose.Email-for-.NET](https://github.com/aspose-email/Aspose.Email-for-.NET) and [Aspose.Email-for-Java](https://github.com/aspose-email/Aspose.Email-for-Java) (MIT), [vikramarsid/msg_parser](https://github.com/vikramarsid/msg_parser) (BSD-2-Clause), [hfig/MAPI](https://github.com/hfig/MAPI) (MIT) and [bbottema/outlook-message-parser](https://github.com/bbottema/outlook-message-parser) (Apache-2.0). The files are not in this repository.

| Repository | Files compared | Items | Stored values equal | Recipients equal | Attached files equal |
| --- | ---: | ---: | ---: | ---: | ---: |
| apache/poi | 42 of 43 | 44 | 592 of 601 | 1,399 of 1,400 | 25 of 26 |
| apache/tika | 14 of 15 | 15 | 218 of 224 | 10 of 11 | 14 of 14 |
| Sicos1977/MSGReader | 15 of 15 | 17 | 283 of 283 | 16 of 16 | 11 of 11 |
| HiraokaHyperTools/msgreader | 45 of 47 | 78 | 1,036 of 1,041 | 250 of 250 | 22 of 22 |
| Aspose .NET and Java examples | 131 of 131 | 142 | 1,773 of 1,773 | 247 of 247 | 74 of 74 |
| vikramarsid/msg_parser | 3 of 3 | 11 | 185 of 185 | 14 of 14 | 5 of 5 |
| hfig/MAPI | 2 of 2 | 2 | 28 of 28 | 1 of 1 | 3 of 3 |
| bbottema/outlook-message-parser | 29 of 29 | 31 | 503 of 503 | 46 of 46 | 21 of 23 |
| Total | 281 of 285 | 340 | 4,618 of 4,638 | 1,983 of 1,985 | 175 of 178 |

The differences are:

- 20 values, the two recipients and one contact name are 8-bit strings of six files without a stored message code page. extract-msg reads them as Western text; Rapid takes the code page of the locale (1251, 950, 932) or, in one file, of the Internet code page, and gets readable Russian, Chinese and Japanese. One of these files, a Japanese contact, exists as a Unicode file too, and Rapid gives the same contact row for both.
- The three attachments that differ belong to clear-signed S/MIME mails. extract-msg shows the files inside the signed part; Rapid lists the signed part as the one attachment that is stored.
- Fourteen appointments hold an empty place name. Rapid gives an empty text, extract-msg no value.
- Two of the files are fuzzer output with broken directories. Both readers lose the same attachment data there; Rapid says what is damaged. The method and the name of an attachment whose property list is lost differ.
- extract-msg refuses four files. Rapid reads two of them (one with an overwritten message class, one written by hand without a name map) and refuses the two whose directory loops back on itself, with that reason.

`rapidtriage run` on the folder of all 285 files gave 250 mail, 238 attachment, 23 calendar and 14 contact rows, and two string inventories for the two refused files. Eight files are named as damaged: the fuzzer output and files whose property list names values or attachments that are not stored.

About 16,000 damaged copies of the files under 200 KB (changed bytes, overwritten or cut parts) gave rows or a reason, never an unhandled error; the slowest took 1.8 s. A MSG file with a 200 MB attachment took 2 s for the rows, hashes included, with a peak of 100 MB, on Windows with Python 3.12.

No public MSG file with Korean 8-bit strings was found; code page 949 is covered by synthetic files only (`tests/msg_builder.py`), like broken sector chains and OLE objects with one content stream.

## Mail copies in the Windows Search index and the Google Drive log

On 2026-12-23 `Windows.edb` and `sync_log.log` of the CFReDS Data Leakage PC image (extracted with Sleuth Kit `icat`) were read and compared with the published answers and with a second reader.

| Check | Before | After |
| --- | ---: | ---: |
| Published e-mails that exist only in `Windows.edb`, with subject, sent time and body | 0 of 4 | 4 of 4 |
| Published Google Drive answers in parsed rows (account, two deleted files) | 0 of 3 | 3 of 3 |
| Index mail items decoded (17 messages, 1 attachment) | 0 | 18 of 18 |
| Values of those items equal to dissect.esedb 3.18 with a separate unpacking of the summary | - | 280 of 280 |

- The index also holds `It's me`, the published mail that the OST reader does not list because it is only in unallocated space of the OST. Twelve mails are in both places.
- The answer sheet gives sender addresses that the index does not store: received mails carry the Exchange directory name instead.
- The answer sheet swaps the modified times of the two deleted files. The log lines it quotes give 2015-01-29 20:35:14 UTC for `happy_holiday.jpg` and 2015-01-30 16:49:20 UTC for `do_u_wanna_build_a_snow_man.mp3`; Rapid follows the log.
- Property values of later indexes were compared with the reports in the SIDR repository (Apache-2.0): 19,175 of 19,175 for its Windows 11 `Windows.db`, 6,972 of 6,973 for its Windows 10 `Windows.edb`. The one difference is a summary cut in the middle of a character pair: SIDR writes a replacement character, Rapid the two bytes. Neither index holds mail, so mail rows of these versions are covered by synthetic tests only.
- The log reader was also run on the Backup and Sync 3.38 log of the plaso repository (Apache-2.0): 17 events, no line in an unknown format.

## Files, pages and notes in the Windows Search index

On 2026-12-23 every item of the same `Windows.edb` was read as a row. The image was extracted with the built-in reader (80,997 files, 5 of them unreadable) and the paths were checked against the Sleuth Kit `fls -rpl` listing.

| Check | Before | After |
| --- | ---: | ---: |
| File and folder items as rows | 0 of 364 | 364 of 364 |
| Files of the index that `fls` does not list, marked 지금 증거에 없는 파일 | 0 of 28 | 28 of 28 |
| Files that `fls` lists, marked missing by mistake | - | 0 of 241 |
| Published Internet Explorer addresses of the index with their visit time | 0 of 46 | 46 of 46 |
| Published Sticky Note text | 0 of 1 | 1 of 1 |
| Values equal to dissect.esedb 3.18 (NIST index) | - | 4,916 of 4,916 |

- Among the missing files are the seven secret project documents that were on the desktop, with the first 1,024 characters of their text.
- Fifteen folders stay open because an extracted image keeps no empty folders: 12 are in `fls` and 3 are not.
- In a folder that `tsk_recover` wrote, the same 28 files are marked, and 4 registry log files of zero bytes too, because that tool does not write empty files.
- The published times are rounded to the second; Rapid's differ by at most one second.
- The remaining items are 48 Outlook items (18 in mail rows, 30 folders) and 5 folders that stand for a store.
- Three other public indexes agree as well: the plaso test file (3,868 of 3,868 values), the Windows 10 index of the SIDR repository (13,186 of 13,186) and the LoneWolf Windows 10 index (11,686 of 11,686), all with dissect.esedb. Against the SIDR reports, 10,342 of 10,343 values of file and page items agree; the one difference is the cut summary named above.
- Summaries of Windows 7 indexes were not compared with dissect.esedb, which returns them packed.

## USB sticks, camera cards and discs (FAT, exFAT, UDF, ISO 9660)

On 2026-12-23 the built-in readers (`rapidtriage/core/e01_native`) extracted public images without Sleuth Kit on the PATH. The result was compared with the Sleuth Kit 4.15.0 listing and content (`mmls`, `fsstat`, `fls -r -p -m`, `icat`, `icat -r` for deleted files) of the same image. Files were paired by the position of their directory entry, so a wrong name or a missing entry shows as a difference. To repeat it for one image:

```bash
python scripts/public-fat-diff.py IMAGE.E01 --tools SLEUTHKIT/bin --work EMPTY_DIR
```

Sources, checked against the publisher's hash (image 1 of the last item has none):

- NIST CFReDS Data Leakage Case removable media 1 (exFAT), 2 (FAT32) and 3 (CD-R, UDF 2.01).
- Digital Corpora `nps-2009-canon2` generations 1 to 6 and `nps-2013-canon1` (camera cards, FAT12 and FAT16), and the 2009 M57-Patents sticks `jo-work`, `jo-favorites` and `terry-work` (FAT16 and FAT32, written by macOS).
- Digital Forensics Tool Testing images 1 (extended partitions), 2, 5, 6 and 9 (FAT12 and FAT16).

### NIST Data Leakage removable media

| Medium | Published answer | SHA-1 equal to the published seed files, before | After |
| --- | --- | ---: | ---: |
| 1, exFAT | 5 documents | 5 | 5 |
| 2, FAT32, quick formatted | 17 deleted documents | 0 | 17 |
| 3, CD-R with UDF 2.01 | 17 deleted documents, one of them recovered only in part | 0 (the disc was refused) | 17 |

"Before" is the first version of the built-in reader. On medium 3 the 17 documents come from the older file tables the disc still holds, so they have their names, folders and times. Those tables also show that the folders were renamed (for example `technical review` to `tr`) before the files were deleted.

### Item by item against Sleuth Kit

| Compared value | Equal | Files |
| --- | ---: | ---: |
| Partition list (17 images) | 17 | 17 |
| Deleted or not | 7,363 | 7,363 |
| Modification, access and creation time as stored | 7,363 | 7,363 |
| Size | 7,362 | 7,363 |
| Name | 7,356 | 7,363 |
| Content (SHA-256) | 7,205 | 7,363 |

- Names: Rapid shows the long name of six deleted files where Sleuth Kit shows the 8.3 name, and names one deleted exFAT entry that Sleuth Kit lists as `OrphanFile` with size 0.
- Content: 156 files are deleted ones that Rapid lists without content. In 91 another file holds the first cluster, 41 are old names of renamed files, 23 belong to a folder of an earlier format, and one has no recorded location. `icat -r` writes the clusters another file holds now in those cases.
- Content: two deleted files differ. Rapid ends them where a newer file has overwritten them; `icat -r` passes over the newer file in one and writes 512 bytes of the other. The camera images show how far such recovery can be trusted, because the lost pictures are known from an earlier generation: of 12 recovered pictures, seven are equal to the original in both tools and five hold other data in both.
- Sleuth Kit lists one more entry, an empty deleted file in a fragment of an old root folder (image 1).
- Rapid writes out the two files hidden behind volume label entries (image 9); their MD5 values are the published ones.
- Image 6: the three unfragmented deleted files have the published MD5. The three fragmented ones have the MD5 the publisher gives for tools that assume contiguous storage.
- Sleuth Kit drops the hundredths of a second and the UTC offsets that exFAT records. Rapid keeps both.

UDF 1.02, 1.50, 2.00, 2.01, 2.50 and ISO 9660 with Joliet names were also read from images written by the Windows disc writer (IMAPI2): all files were equal to their sources, Korean names included. Sleuth Kit does not read UDF.

Not covered by a public image: a multisession ISO 9660 disc, a quick-formatted exFAT stick, DVD-RAM and packet-written CD-RW, and cards larger than 4 GB. The first two are covered by synthetic tests only.

## Existing NTFS files and the change journal (NIST data leakage PC)

The same partition, extracted on 2026-12-23 with the built-in engine, against the `fls -m` body file (allocated names, times in whole seconds). Names are paired by path and MFT record.

| Compared | Equal | Differences |
| --- | ---: | --- |
| Files and folders in the log | 97,728 of 97,728 | `fls` also has 15 named streams and its own `$OrphanFiles`; the log also has 5 system files without an unnamed stream |
| Four record times | 97,379 of 97,728 | In all 349, the change time in the record is in 1601, which `fls` prints as zero; Rapid keeps it |
| Sizes of files | 80,097 of 80,097 | |
| File rows of the file stage, by exact path | 80,081 of 80,081 | The 349 above count as equal; 8 more rows differ from `fls` in the case of the path only |
| `$UsnJrnl:$J`, stored part | 36,737,024 bytes | Same SHA-256 as the reference copy |

Reading the names and times took 7.0 s and copying the journal 0.6 s of an extraction of 210 s; peak memory (560 MB) was reached before, while the files were copied. The first 5,000 of the 317,137 journal records cover less than one second. The search of the rest finds 995 renames of user files, among them all 48 records of the answer key.

## Deleted NTFS files (NIST data leakage PC)

`cfreds_2015_data_leakage_pc.E01`, partition at sector 206848, extracted with the built-in engine and compared with `fls -r -p -l` of Sleuth Kit 4.15.0. The denominator is regular files with a FILE record of their own that `fls` marks deleted and not `realloc`.

| Compared | Equal | Differences |
| --- | ---: | --- |
| Deleted files | 911 of 911 | Rapid lists one more: record 77871, a nameless extension record |
| Names | 911 of 911 | |
| Original paths | 556 of 556 | `fls` puts the other 355 under `$OrphanFiles`; Rapid names the reused parent record and keeps the folders below it |
| Four record times | 902 of 911 | In all nine, `$STANDARD_INFORMATION` holds 1601-01-01, which `fls` prints as zero; Rapid keeps it and adds the `$FILE_NAME` times in a note |
| Sizes | 908 of 911 | `fls` shows the allocated size (16,384) of three `~DF*.TMP` files whose records hold size 0 |
| Marked deleted by Rapid but in use in `fls` | 0 | |

Of the 912, 717 have free clusters now, 32 partly reused, 28 fully reused, 110 are resident and 25 empty; in 12 less than the file size was ever written. The file stage marked the same 912 rows deleted and the other 80,089 existing.

The Sleuth Kit route on the same image listed 905 deleted files. All 887 non-empty files of the built-in route are among them, with equal modification times, and 876 are equal byte for byte. The other 14 of the 890 compared are the three `~DF*.TMP` files and 11 files where Sleuth Kit writes zeros past the valid data length and the built-in engine of that run the bytes on disk; the built-in engine writes zeros there too since then (not compared again). 133 paths held more than one file and were read again; 19 deleted versions with a record of their own were written apart. The file stage marked those 905 rows deleted, the other 80,089 existing and none unknown.
