# Rapid Windows Quick Start

## 실행 파일 묶음으로 시작하기 (Python·인터넷 불필요)

분석 PC에는 `rapidtriage-<버전>-windows-x64.zip`을 사용합니다. Python과 필요한 라이브러리, Rust 엔진이 모두 들어 있어 인터넷과 관리자 권한 없이 실행됩니다. 64비트 Windows 10 또는 11이 필요합니다.

1. 받은 ZIP의 SHA-256 값이 배포처가 알려 준 값과 같은지 확인합니다: `certutil -hashfile <ZIP 파일> SHA256`
2. ZIP 파일의 속성에 "차단 해제"가 보이면 선택하고, 폴더에 모두 압축 해제합니다. 한글과 공백이 있는 폴더, 읽기 전용 폴더도 됩니다.
3. `start-rapidtriage.bat`를 두 번 누릅니다. 검은 창이 뜨고 잠시 뒤 브라우저에 콘솔이 열립니다.
4. 끝낼 때는 검은 창을 닫습니다. 분석 중에는 닫지 마세요.

| 파일 | 하는 일 |
|---|---|
| `start-rapidtriage.bat` | 웹 콘솔 시작. 8765번 포트가 사용 중이면 다음 빈 포트를 씁니다. `--port 9000`, `--no-browser`를 붙일 수 있습니다. |
| `check-rapidtriage.bat` | 모든 파일의 손상 여부와 실행 환경 점검 |
| `rapidtriage.bat` | 명령줄. 예: `rapidtriage.bat --version`, `rapidtriage.bat sample --run --output-dir D:\연습` |

프로그램 폴더에는 아무것도 저장하지 않습니다. 실행 목록과 사건 DB는 `%LOCALAPPDATA%\RapidTriage`, 확장 기능과 오류 보고서는 `%USERPROFILE%\.rapidtriage`, 분석 결과는 실행할 때 고른 폴더에, 고르지 않으면 내 문서의 `RapidTriage`에 남습니다. 새 버전은 새 폴더에 압축 해제하고 옛 폴더를 지우면 됩니다.

오류가 나면 창이 닫히지 않고 원인과 조치를 표시합니다. 켜진 채로 `start-rapidtriage.bat`를 다시 누르면 켜져 있던 화면을 브라우저에 다시 엽니다. "이미 실행 중"이라고만 나오면 먼저 연 창의 주소를 `#token=` 뒤까지 모두 브라우저에 붙여 넣으세요. OCR(Tesseract)은 묶음에 없으므로 필요하면 따로 설치합니다. Outlook PST/OST는 따로 설치할 것 없이 읽습니다.

The rest of this guide is for running Rapid from a source checkout.

## Requirements

- Windows 11 or Windows 10.
- Python 3.11 or newer (the web console's `web` extra needs Pillow 13, which needs 3.11).
- Git, if cloning from GitHub.
- Internet access for the first start, and again after an update changes the version or its dependencies.

Optional tools:

- Tesseract OCR enables image OCR.
- `ewfmount`, `mmls`, and `tsk_recover` enable direct E01 extraction when available. On Windows, a native Sleuth Kit build compiled with libewf can read E01/Ex01 directly without `ewfmount`; WSL2 or a pre-mounted/extracted evidence folder also work.
- A Rust toolchain ([rustup](https://rustup.rs) with the Visual Studio Build Tools C++ workload) lets the launcher build the Rust acceleration engines; a CI-built platform wheel installs them without one (see below).

## One-Command Start

Open PowerShell in the repository root and run:

```powershell
.\scripts\windows\start-rapidtriage.ps1
```

Or double-click/run the batch wrapper:

```bat
scripts\windows\start-rapidtriage.bat
```

The launcher will:

1. Create `.venv` if it does not exist.
2. Install Rapid with the web dependencies, only when this checkout, its version or a dependency is not installed yet.
3. Install the Rust acceleration engines (`scripts/install-native-engines.py`).
4. Run `rapidtriage doctor`.
5. Open `http://127.0.0.1:8765`.
6. Start the local FastAPI web server.

### Rust acceleration engines

The EVTX decoder, registry hive reader, $MFT/$UsnJrnl parser, E01 extraction, memory residue scan
(hiberfil.sys/pagefile.sys/swapfile.sys), media image scan and collection scan have Rust builds
built from this checkout's Rust sources and staged in the package's gitignored `native` folder.
Collection uses the original Python walk by default pending Windows field parity approval.
Providers take a lazy path snapshot, and the files and documents stages read live directory listings.
The other engines default to
auto selection. If a requested collection extension cannot load, the doctor and run audit record why.
Writable runs that include their own changing output in the input use the live Python walk.
The run audit records this choice under `tool_build.native_engines`.
The other parsers also log a fallback warning. Step 3
builds the engines when `cargo` is installed (also when they load: cargo rebuilds only what
changed), else copies them from `-NativeWheel` when one does not load, else warns and continues on
Python. The doctor check `native-engines` shows, per engine, whether a run's rows come from Rust or
Python, the loaded file and version, or why Python runs. The run's $MFT/$UsnJrnl collector always
uses Python (it reads fields the Rust records do not have); the Rust NTFS engine serves the web
console's NTFS metadata analysis:

```text
- [OK] native-engines: Rust 엔진 5/7 사용 중: EVTX 0.1.0, 레지스트리 ABI 1, E01 추출 0.1.0, 메모리 잔재 스캔 0.1.0, 미디어 바이트 스캔 0.1.0. NTFS: 런의 $MFT·$UsnJrnl 수집기는 …
  EVTX (rapidcore_native): rust — C:\rapid\rapidtriage\native\rapidcore_native.cp312-win_amd64.pyd
  ...
```

Without a Rust toolchain, download the `rapidtriage-wheel-windows-latest-py3XX` artifact of the
CI run (`native-wheels` job) for your Python version and pass the wheel. Only a run started by hand
builds wheels (stage 3 of "CI stages" in `docs/rapidtriage-quality-checks.md`). The wheel must come from
the CI run of the commit you have checked out (`git rev-parse HEAD`): a wheel built from other
Rust sources than the checkout's (for example the latest run of another branch) is refused as stale.

```powershell
.\scripts\windows\start-rapidtriage.ps1 -NativeWheel .\rapidtriage-<version>-cp312-cp312-win_amd64.whl
```

To pin an engine, set `RAPIDTRIAGE_EVTX_ENGINE`, `RAPIDTRIAGE_REGISTRY_ENGINE`,
`RAPIDTRIAGE_NTFS_ENGINE`, `RAPIDTRIAGE_E01_EXTRACT_ENGINE`, `RAPIDTRIAGE_MEMSCAN_ENGINE`,
`RAPIDTRIAGE_MEDIASCAN_ENGINE`, `RAPIDTRIAGE_COLLECT_ENGINE` or `RAPIDTRIAGE_TEXTDUP_ENGINE`
(near-duplicate text grouping of the files stage) to `python`, `rust` or `auto`.
The media scanner uses the same extension as collection and can run with the index disabled.
The `mediascan` entry in the run audit records its execution and fallback reason.
See the [media scan engine notes](architecture/media-scan-rust-engine.md).
To opt into the collection index with its Rust backend for a parity run, use:

```powershell
$env:RAPIDTRIAGE_COLLECTION_INDEX = "1"
$env:RAPIDTRIAGE_COLLECT_ENGINE = "rust"
```

With the index enabled, the default backend is `python`. The `auto` setting can use the native
walker. Full-file digests use Python during a run. Set `RAPIDTRIAGE_COLLECTION_INDEX=0` or remove
the variable to restore the original collection path, regardless of the selected backend.

`RAPIDTRIAGE_MEMSCAN_THREADS` limits Rust residue scan workers (CPU count by default, capped at 8).
`RAPIDTRIAGE_COLLECT_THREADS` limits collection workers (1–64, default 8).

`rapidtriage doctor --json` reports the build and checkout Git commits for each
engine. A commit can differ after a documentation-only change. The loader compares Rust
source digests to decide whether an extension is stale. EVTX reports its decoder contract
as its ABI and NTFS reports its parser version. A wheel installed outside a checkout has
no checkout commit to compare.

지표 엔진은 별도 실행 파일입니다. `python scripts/build-native-accel.py --crate rapid-indicators`로
빌드한 뒤 `$env:RAPIDTRIAGE_RUST_INDICATORS = "1"`로 선택합니다. Doctor는 빈 입력으로
통신 규약을 확인합니다. 이전 빌드처럼 커밋 정보를 제공하지 않으면 `unknown`으로 표시합니다.

## Useful Options

Run diagnostics only:

```powershell
.\scripts\windows\start-rapidtriage.ps1 -DoctorOnly
```

Use another port:

```powershell
.\scripts\windows\start-rapidtriage.ps1 -Port 8877
```

Recreate the virtual environment:

```powershell
.\scripts\windows\start-rapidtriage.ps1 -Reinstall
```

Start without opening a browser:

```powershell
.\scripts\windows\start-rapidtriage.ps1 -NoBrowser
```

## Manual Commands

If you prefer to run each step manually:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -U pip
python -m pip install -e ".[web]"
rapidtriage doctor
rapidtriage web --host 127.0.0.1 --port 8765
```

Then open:

```text
http://127.0.0.1:8765
```

## Evidence Input Guidance

When either the evidence or the output is on a Windows drive, opening many files through
WSL paths such as `/mnt/c` can slow a scan. Check both paths before starting in WSL:

```bash
rapidtriage doctor --input-path /mnt/c/evidence --output-dir /mnt/d/results
```

The warning is advisory and the run continues. For direct drive access, activate the
Windows virtual environment in PowerShell and use the same run options with Windows paths:

```powershell
rapidtriage run 'C:\evidence' --mode fraud --read-only --output-dir 'D:\results'
```

Recommended first workflow:

1. Mount or extract the evidence image using your trusted forensic workflow.
2. Point Rapid at the mounted/extracted folder.
3. Use keyword search, source preview, review marks, submission hashes, and report draft features.

Direct E01 input is supported only when the required external tools are available. On Windows, a Sleuth Kit build with EWF support can read E01/Ex01 directly; `rapidtriage evidence IMAGE.E01 --json` reports which path is available. If `rapidtriage doctor` warns that E01 tools are missing, install an EWF-capable Sleuth Kit build, use WSL2, or scan a mounted/extracted folder instead.

Image thumbnails and image previews (size, perceptual hash) need Pillow, which ships in the `web` extra (Pillow 13, so the web console needs Python 3.11+). If `rapidtriage doctor` shows `web:thumbnails` as `썸네일 꺼짐(Pillow 없음)`, rerun `python -m pip install -e ".[web]"` (the start scripts do this when Pillow is missing). Until then the console's thumbnail grid loads the originals and says 썸네일 꺼짐.

When sharing results from Windows, prefer the Review board's reviewer bundle export. The ZIP contains static reviewer HTML, selected evidence JSON, report exports, hash manifests, and a bundle manifest, but no evidence file. Run `rapidtriage verify <bundle>.zip` before external handoff and give the recipient the ZIP SHA-256 from `<bundle>.zip.sha256` separately.

### Use directory metadata for the run fingerprint

```powershell
rapidtriage run D:\samples --mode fraud --output-dir E:\results --live-fingerprint-listing
```

The default walk hashes eligible files for resume. With this switch, the fingerprint records relative paths, logical sizes in bytes and last-write times in Unix nanoseconds. Each content hash is empty and has status `disabled`. Resume rebuilds stages because metadata alone cannot establish content identity. The switch applies only to the fingerprint stage.

The files of an E01 or raw image are copied into the output folder. With `rapidtriage run --read-image-on-demand`, or 이미지의 파일을 꺼내지 않고 처리 in the advanced options of the console, an image with an NTFS volume is processed without copying them. The prepare stage reads the image once (paths, sizes, times, MD5/SHA-1/SHA-256 and the first 4 KiB of each file) into `_e01/catalog.jsonl` and creates a placeholder for every file below `_e01/fs`: it shows the size and times and holds no content. When a collector or the viewer opens a file, a separate Rapid process fills it from the image, compares it with the recorded digest and empties it again after a minute without use. At most 4 GiB are filled at a time. A placeholder that is not filled cannot be opened by any program, so it never reads as an empty file. No Windows feature, driver or administrator right is needed.

The files are copied out all the same, and the report says why, when the output drive keeps no placeholders (FAT32, exFAT and some network drives; the output check of the console names this before the run), the volume is FAT, exFAT or UDF, a raw image is split, a part of the image cannot be read (a copy of a damaged file keeps what can be read, and the report names the damage), or the Rust extension is missing.

Reviewing the content of a file needs the image. It is looked for where it was, then at the same path on every other drive letter, and is used only when the size of each segment, the chunk tables and the stored acquisition hash are those of the run. Files that could not be filled during a run are listed in `_e01/rapidtriage-lazy-tree-unread.jsonl` and in the report, and the run ends as partly done. `_e01/rapidtriage-lazy-tree-stats.json` counts the files and bytes that were read. `rapidtriage verify` names it and the log beside it as records without a hash, because they change when a file is looked at.

Nothing below a folder that was given as evidence is filled or emptied. An output folder that lies in one shows its records, and its files open again after it is moved out. `source-read`, `source-search`, `extract` and `bundle` read the image for the run that they are given; any other command refuses a placeholder that holds zeros after a power cut.

Such an output folder cannot be copied with Explorer or a backup program: they cannot open the placeholders. 사건 내보내기 reads the files from the image and puts their content into the case file; without the image it says so and stops.

On Windows, the staged rapid-extract engine calls `FindFirstFileExW` with `FIND_FIRST_EX_LARGE_FETCH`. It uses directory permissions for ordinary and elevated accounts. This preserves the operator’s visible namespace and needs no raw volume handle. The listing follows the default walk’s sorted, depth-first order, skips file links and reparse directories, and prunes the same output directories. Both paths use one file of lookahead to detect truncation. The native listing skips child directories that deny access or disappear before enumeration and records their count in `listing.unreadable_dirs`. If the root cannot be enumerated or another native query fails, the fingerprint restarts with the metadata-only walk. The fingerprint’s `listing` object and the run audit’s `provenance.options.fingerprint_listing` record the request, backend and selection reason.

Windows directory entries report a 64-bit logical size and a last-write FILETIME in 100-nanosecond ticks. A concurrent rename can change which paths each traversal sees. Directory information can also lag a write, especially through another hard link, so size and last-write time can differ from a later stat on a live tree. For a repeatable comparison, use a stable test tree or an acquired snapshot. [Directory enumeration semantics](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-findfirstfileexw)

### Inspect an acquired NTFS volume image

Use the image inspector to list allocated files or verify a byte range in one file without mounting or extracting the volume. Supply a regular file whose first sector is the NTFS boot sector. On Windows, use a local drive path without reparse points, such as `D:\images\volume.raw`. For a BitLocker source, use a decrypted volume image from the authorized acquisition. The inspector needs read permission on that file and runs as an ordinary user. A VSS snapshot, if used, belongs to the acquisition workflow. Keep its identifier and acquisition hash with the image.

From a checkout with the virtual environment active, build the reader and inspect the image.

```powershell
python scripts/build-native-accel.py --crate rapid-extract
python scripts/inspect-ntfs-image.py volume.raw
python scripts/inspect-ntfs-image.py volume.raw --file samples/notes.txt --offset 0 --length 4096
python scripts/inspect-ntfs-image.py volume.raw --query samples/notes.txt 0 4096 --query samples/report.bin 512 128
```

Python callers can use `index.list_metadata()` for `(relative_path, size_bytes, mtime_ns)` tuples from the open index. Size comes from the unnamed data stream and last-write time from `$STANDARD_INFORMATION`. This avoids stale size and time copies in `$FILE_NAME`. Missing last-write times or unresolved extent sizes cause the metadata query to fail. The image index sorts all allocated file paths. A bounded live fingerprint retains the walk’s order and selected subtree, so compare corresponding paths when checking an image against a stable directory tree.

Files with a known, non-name-surrogate reparse tag appear in both listings. The CLI listing records their numeric tags by path in `reparse_tags`, also available from `index.list_reparse_tags()`. Reading these files requires interpreting their provider data, so a selected read returns an error identifying the tag. Reparse directories, name-surrogate files and files marked as reparse points with an unknown tag are excluded under the walk’s link policy.

Use the exact slash-separated spelling from the listing. Each long-name hard link has its own path. The listing includes allocated user files reachable from the root through matching parent record and sequence numbers. It omits directories, reserved NTFS metadata, DOS aliases, reparse subtrees and alternate streams. Reads select the unnamed data stream. Each request accepts up to 8 MiB and stops at logical EOF.

A record named only in the DOS namespace keeps its DOS paths. For an empty component, `.`, `..`, or a component containing a colon, slash, backslash or NUL, the listing uses `~ntfs~` followed by the lowercase hexadecimal UTF-8 bytes of the entire component. Literal names beginning with `~ntfs~` use the same encoding. For example, a file named `a:b` appears as `~ntfs~613a62`. A name containing an unpaired UTF-16 surrogate has no UTF-8 form, so it appears as `~ntfs~utf16le-` followed by the lowercase hexadecimal of its raw UTF-16LE bytes. Pass the displayed spelling to the reader.

Save stdout alongside the image's acquisition record. JSON records identify the image path, engine build and reason. `image_byte_ranges` contains coalesced `[offset, length]` pairs in bytes from the start of the image, including metadata reads completed before a lookup failure. Metadata read-ahead can cover more bytes than the selected file occupies. A successful selected-file record also gives the logical offset, requested and returned lengths, and SHA-256 of the returned bytes. For repeated checks, pass one `--query FILE OFFSET LENGTH` per range. The batch holds the image open and indexes its MFT once. Keep the acquired file immutable for the session. The batch reports the build reads in `index_byte_ranges` and the additional physical reads for each query in `queries[].image_byte_ranges`. A cached lookup can have an empty read list. Failed queries are recorded separately and the process returns a nonzero status if any query failed. Python callers can retain the index returned by `index, build_ranges = engine.open_ntfs_image(path)` and call `index.list_files()` or `data, read_ranges = index.read_file(name, offset, length)`.

## Try The Synthetic Sample

After the launcher finishes installing dependencies, you can create and run a small sample case:

```powershell
rapidtriage sample --run --overwrite
```

The run output will be written to:

```text
rapidtriage-sample\run-output
```

Use this folder to test search, artifacts, timeline, review, and report workflows before using real evidence.

## Release Smoke Test

Before handing a Windows build to another analyst, run the automated smoke test:

```powershell
.\scripts\windows\smoke-test-rapidtriage.ps1
```

The smoke test installs the package, runs `doctor`, creates and searches the sample case, runs a small benchmark, builds the validation package, checks evidence-support guidance, confirms the web UI returns HTTP 200, saves `web-api.json`, and writes `smoke-summary.json` plus `smoke-summary.md`. Outputs are written to:

```text
rapidtriage-windows-smoke
```

If another process is using the default smoke-test port, run:

```powershell
.\scripts\windows\smoke-test-rapidtriage.ps1 -Port 8899
```

## Troubleshooting

Run:

```powershell
rapidtriage doctor
```

Common warnings:

- `tool:tesseract`: OCR is disabled until Tesseract is installed and on `PATH`.
- `tools:e01`: WARN when neither libewf/Sleuth Kit tools nor the in-process decoder (pyewf from the `native-e01` extra plus the Rust engine `rapid_extract_native`) is available. With only the in-process decoder it is OK with an engineering-grade caution; `details.native_engine` names the NTFS engine a run uses, and `details.native_versions` and `details.native_problems` show the installed versions and why decoding is unavailable.
- `web-port`: another process is using the configured port; rerun with `-Port 8877`.

The default app data directory on Windows is:

```text
%LOCALAPPDATA%\RapidTriage
```
