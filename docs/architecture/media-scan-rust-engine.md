# Media image byte scans

The media-image collector reads up to 2 MiB from the front of each image. For
files larger than 512 KiB it also reads the last 512 KiB. Both the steganography
suspicion profile and the media authenticity profile use these reads. A match
inside overlapping windows can appear twice, with its absolute file offset and
the window that found it.

## Select and inspect the engine

Build the extension with the Python interpreter that runs Rapid.

```sh
python scripts/build-native-accel.py --crate rapid-collect
python -m rapidtriage doctor --json
```

`RAPIDTRIAGE_MEDIASCAN_ENGINE` controls both profiles. The default, `auto`,
selects a compatible `rapid_collect_native` build when available. Set `python`
to force the reference implementation or `rust` to request native execution.
A missing, stale or incompatible build falls back to Python. The collection
index and the media scanner have independent settings and share one binary.

The `mediascan` entry in doctor identifies the selected engine and build.
In `rapidtriage-run-audit.json`, look under
`provenance.options.tool_build.native_engines`. For `mediascan`, `selected`
records the selection and `executed` records what actually processed the
images. It can be `rust`, `python`, `mixed` (both ran), or `null` (no scan
recorded). A failed native scan is retried on Python. The entry records
`executed_fallback_reason` for a runtime fallback and `sha256` for the
loaded build. The reason is `read-error: <type>` when the file itself could not be
stat'ed or read (locked, removed, changed during collection) and
`engine-error: <type>` when the engine failed; only the second logs the hint to
rebuild or reinstall the Rust engine. The media stage checkpoint maps each image artifact ID to the digest
of its producer record in the run audit. Evidence rows contain only the scan results.
The receipt's `row_builds` groups the surviving rows by engine, fallback reason,
native binary SHA-256 when attempted, Python version and package source digest.
On resume, `executed` includes reused rows and `executed_this_run` covers scans
during this invocation. Resume reuses the media checkpoint only when the run audit
that recorded its producers exists and its output hashes match the checkpoint and row
file. A run interrupted before its audit was written therefore scans its images again
on resume. A checkpoint written before row provenance was recorded also requires one
fresh media collection. The two profiles retain their existing JSON format.

## How results stay comparable

Rust duplicates the open file handle, releases the GIL, and reads the same
windows as the Python reference. The collector retains its file identity checks.
Each window produces a 256-bin byte histogram. Python evaluates Shannon entropy
over the nonzero bins in ascending byte order with the running interpreter's
`math.log2` and `sum`, then rounds to four decimals. This preserves the
interpreter's summation behavior, including the sign of zero.

Rust builds its matchers from Python’s signature and hint catalogs. Signature matches preserve catalog order, overlapping matches,
the image-end cutoff, the PE pointer check and the combined 20-hit limit.
The case-insensitive text search reports the first offset of each ASCII hint
per window in catalog order. Both engines use the same Python functions to
assemble the profiles and assign review indicators. [Parity tests](../../tests/test_media_scan_parity.py)

## Reproduce the engineering benchmark

From the checkout containing the built extension, point the benchmark at a
checkout of the original revision. Install the project's media dependencies
(including Pillow) in the interpreter used for the benchmark.

```sh
python tools/perf/bench_mediascan.py --baseline-checkout PATH_TO_BASELINE
```

The benchmark generates 1,900 icons, 80 screenshots and 20 photos with a fixed
seed. Independent processes measure the original pair of Python calls, the
shared-read Python path, and the native path on the same files. Timing includes
window I/O, search, entropy and assembly of the two profiles. Fixture generation,
structure parsing and JSON comparison run outside the timer. The benchmark
checks the executed engine and compares each serialized pair against the
original. These measurements cover the two profiles on synthetic inputs.

### Measurements

On macOS arm64 with CPython 3.12.12, Pillow 13.0.0 and a release build, all
2,000 serialized profile pairs matched baseline revision `720a1ce6`. The
files totaled 298,401,436 bytes. The photo mean covers twenty 2560 × 1920
JPEGs. CPU time is process time and elapsed time includes scheduling delays
on the shared host.

| Profile implementation | CPU ms/photo | Elapsed ms/photo | CPU s/2,000 images | Elapsed s/2,000 images |
| --- | ---: | ---: | ---: | ---: |
| Original Python | 149.66 | 2,532.84 | 16.524 | 139.848 |
| Shared-read Python | 152.02 | 1,702.44 | 17.927 | 234.753 |
| Rust | 8.50 | 72.69 | 1.384 | 12.023 |

Rust reduced CPU time by 94.3% per photo and by 91.6% across the full mix
in this run.
