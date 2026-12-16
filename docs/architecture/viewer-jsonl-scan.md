# Artifact viewer JSONL scans

The first sort request for a kind and key builds an in-memory index over its
JSONL records. `RAPIDTRIAGE_VIEWER_SCAN_ENGINE` selects how the viewer reads
those records when building a new index.

| Setting | Behavior |
| --- | --- |
| `auto` (default) | Use the scanner in the installed `rapidcore_native` extension when available. |
| `python` | Decode and expand each record with the Python reference implementation. |
| `rust` | Request the native scanner. A missing or stale build falls back to Python. |

A ready page's `sort.engine` records the engine that built the cached index.
The Rust reader releases the GIL while reading batches and extracting keys.
It passes ambiguous rows to the Python decoder with their original line
number. Python applies the existing key budgets and builds the ascending and
descending orders. Each offset points to the original JSONL line. Blank lines
and lines without an opening object brace consume no index. A malformed line
with an opening brace consumes one index and sorts as missing.

The same reader serves the match cache for a completed JSONL kind in record
order. It handles ASCII path containment and time-only row conditions, alone
or together. Python applies the calendar constraints to projected timestamps
and compares paths that need Unicode normalization or case folding. Rows
requiring full profile expansion also use Python. Arbitrary predicates,
content or geographic conditions, and channel or field filters use the
reference matcher. Each cached match index records its build engine. Pages
use the stored record numbers, byte offsets and scan ordinals. If the native
reader encounters an I/O error, the Python reader retries from the first
record the scanner has yet to return and reports any persistent read error.
A successful retry records `python` if the native reader returned no records,
or `mixed` if Python resumed after native records. The benchmark rejects both
as Rust samples.

## Measuring a build

Build the extension in the development checkout, then run the differential
tests or the benchmark from the repository root.

```sh
.venv/bin/python scripts/build-native-accel.py --crate rapidcore
.venv/bin/python -m unittest tests.test_viewer_sort_scan tests.test_viewer_filter_scan
.venv/bin/python tools/perf/bench_viewer_scan.py --reps 3
```

The benchmark generates event log and filesystem records from this repository's
synthetic fixtures. It repeats the source rows, changes record numbers and times,
and replaces every 997th line with a boundary case. Corpus generation is outside
the timings. Each pair uses the same file, alternates engine order between
repetitions and compares all four sort arrays byte for byte, file size and
nanosecond modification time. For filters it forces a fresh match index and
compares the returned page, matching record numbers, offsets, ordinals and scan
count. The harness fails if the selected engine falls back.

The latency measurement pages the first 200 event records in-process while a
second thread builds a timestamp index. It also measures those pages without
a build. Times include reading and expanding page rows. Each run reports the
number of completed pages, median, nearest-rank p95 and maximum latency.

### Synthetic engineering measurements

On macOS arm64 with CPython 3.12.12 and a Rust 1.95.0 release build, the
100,000-line eventlog file was 101,077,578 bytes. Both filters scanned 99,967
valid objects. The path query matched zero, and the time range combined with
off-hours matched 67,413. The filesystem file contained 21,000 lines and
257,218,239 bytes. Times below are medians of three complete builds per
engine. CPU is process time, and wall includes scheduling and I/O waits.

| Input and operation | Python CPU (s) | Rust CPU (s) | CPU speedup | Python wall (s) | Rust wall (s) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Eventlog · `timestamp` | 3.942 | 0.452 | 8.7× | 7.05 | 0.49 |
| Eventlog · `details.record_id` | 3.107 | 0.469 | 6.6× | 5.78 | 0.80 |
| Eventlog · `details.channel` | 3.038 | 0.459 | 6.6× | 4.88 | 0.96 |
| Eventlog · path miss | 2.797 | 0.561 | 5.0× | 4.73 | 0.81 |
| Eventlog · time range and off-hours | 3.313 | 0.726 | 4.6× | 5.15 | 1.10 |
| Filesystem · `timestamp` | 5.621 | 0.586 | 9.6× | 8.99 | 0.93 |
| Filesystem · `details.usn` | 5.286 | 0.561 | 9.4× | 8.01 | 0.90 |
| Filesystem · `details.record_number` | 5.066 | 0.562 | 9.0× | 5.58 | 0.68 |
| Filesystem · `details.file_path` | 4.897 | 0.629 | 7.8× | 5.13 | 0.63 |

| Concurrent timestamp build | First pages sampled | p50 (ms) | p95 (ms) | Maximum (ms) | Median build wall (s) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Idle | 60 | 8.4 | 12.7 | 15.1 | — |
| Python | 913 | 15.5 | 84.0 | 291.4 | 8.32 |
| Rust | 252 | 9.3 | 28.2 | 123.0 | 1.18 |

Page sampling ran in the order shown. The shared host's one-minute load average
was 63 at benchmark start and 27 at completion. Scheduling variation limits
comparisons between the three latency distributions.
