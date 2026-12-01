# Memory residue scan: one pass, Rust engine (rapid-memscan)

The KakaoTalk memory analyses of a run (`kakaotalk-memory`) read hiberfil.sys, pagefile.sys,
swapfile.sys and process dumps over the in-memory cap as bounded, overlapping segments
(`rapidtriage/core/kakaotalk_residue_memory.py`). Three analyses use them: the memory carve
(SQLite headers, chat JSON, reverse indicators, SQLCipher key literals), the SQLCipher probe (key
literals, chat JSON) and the key-store residency check (appstate blob, salt, wrapped DEKs, path
strings).

## One pass

Each analysis used to read every source on its own, write each 64 MiB segment to a temporary
file and search it with one `bytes.find` loop per pattern (64 for the reverse indicators alone),
with hiberfil compression sets decompressed in pure Python each time. Now:

- `run_residue_pass(sources, analyses)` reads each source once; segments stay in memory
  (`ResidueSegment.data`), no temporary files.
- Every analysis states the patterns it reads and how many leading offsets of each it can use
  (`plan()` → `PatternPlan`); the offsets of all of them are found once per segment
  (`ResidueSegment.hits`) and every analysis is fed each segment (`feed()`).
- `run_kakaotalk_memory_analyses` sets up the three analyses (`ResidueCarveAnalysis`,
  `ResidueProbeAnalysis`, `ResidueKeyStoreAnalysis`), runs one pass, and hands each to its payload
  function (`residue_analysis=`), which checks that it was set up with the options it would use
  itself. The CLI commands run a pass of their own analysis.
- The SQLCipher probe keeps distinct key candidates of the pass in order, at most its own
  `max_keys`, and decides which to use (not found in a process dump, at most what remains of
  `max_keys`) after reading the dumps. The dumps hold at most `max_keys - room` known digests, so
  the first `max_keys` candidates contain every key the probe can return: the same keys as
  filtering during the pass, with bounded memory.

Analyses read at most their cap of offsets, so an engine may stop there: the carve needs
`max_hits` SQLite headers (owned offsets come first), `4 × max_messages` chat markers and
`DEFAULT_MEMORY_REVERSE_INDICATOR_LIMIT` offsets of each indicator; the key-store check needs the
first offset of each needle and the `bytes.count` of the salt.

## Engines

`rapidtriage/core/memscan.py` selects the engine (`RAPIDTRIAGE_MEMSCAN_ENGINE`, `auto` by default,
see `rapidtriage/core/native_engines.py`):

| | Python (reference) | Rust (`rapid_memscan_native`) |
|---|---|---|
| Segments | `iter_raw_page_segments`, `iter_hiberfil_segments` (pure-Python XPRESS Huffman / LZ77) | `ResidueReader`: positional reads, compression sets read in order and decompressed in batches on `RAPIDTRIAGE_MEMSCAN_THREADS` threads, pages appended in file order |
| Offsets | lazy `bytes.find` / `bytes.count` / `SQLCIPHER_KEY_LITERAL_PATTERN`, shared by the analyses | `PatternScanner`: one Aho-Corasick automaton (overlapping matches) for every pattern plus `x'` (each checked for a 64/96-digit key literal), on consecutive chunks of the segment on several threads, merged in chunk order; `memchr` non-overlapping counts |
| GIL | held | released for every read, decompression and scan |

Both give the analyses the same segments (bytes, page maps, owned ranges), the same source
statuses (layout, pages read, errors with the Python reader's messages) and the same offsets; the
rows and artifact ids are the same. The hiberfil header page is parsed by Python
(`read_hiberfil_header`), and every source is first opened by Python, so that an unreadable source
fails with Python's own error text.

Evidence is read with `pread`, not memory-mapped: a source on removable or network media that
fails mid-read must end that source with an I/O error (status `error` / `partial`), as the Python
reader does, not raise `SIGBUS` / an in-page exception that kills the process. The segment has to
become a Python `bytes` object for the analyses anyway, so a mapping would save no copy.

When the Rust engine fails a read, Python repeats that read (same offset and length) and the source
status carries Python's error when Python fails it too, so the text matches the Python engine on
Windows as well (Python reports the C runtime's `errno`, Rust the Win32 code). Patterns longer than
`MAX_SCANNER_PATTERN_BYTES` (an appstate blob) stay out of the automaton and are searched by
Python's `bytes.find`, which keeps the automaton small whatever key stores the evidence holds.

## Known limits

- `tool_build.native_engines` in the run audit records the selected engine (`selected: rust`) and
  no `executed` engine for the residue scan (`null`); when a Rust failure made Python redo a pass,
  the rows of that pass say so (`native_memscan_engine: python` and the reason).
- The Rust reader reopens the hiberfil path after Python parsed its header; a file replaced between
  the two opens is read with the old header's restoration sets.
- With `--write-carves`, SQLite files carved before a Rust failure stay in the carve folder; the
  Python pass that follows writes the same names again.
- A file that shrinks after it was measured ends that source with an I/O error on Rust; the Python
  reader fails the collector (`struct.error` on a short compression-set header, before this change
  too).
- Python holds the source open while Rust opens it again: a process with exactly one file
  descriptor left reads the source on Python but fails to open it on Rust (that source's status
  becomes an I/O error).
- A failed Rust read is repeated on Python's buffered handle; if a device fails right after
  Python's first buffered read and the failed range lies inside that buffer, the replay succeeds and
  the status keeps Rust's error text (the Python engine would have read the buffered bytes).

## Provenance and fallback

- Rows produced by a pass the Rust engine ran carry `native_memscan_engine: rust` and
  `native_memscan_engine_requested` (residue message, key residue and SQLite carve rows, residue
  source rows, the analysis summary, segmented dump rows). The prefix is excluded from the artifact
  id (`ARTIFACT_ID_ENGINE_PROVENANCE_PREFIXES`).
- Rows of the Python engine carry nothing, whether Python was requested or `auto` found no usable
  build. Why Python runs (missing build, ABI or version mismatch, a build from other Rust sources)
  is logged once and shown by `rapidtriage doctor` and the run audit (`tool_build.native_engines`),
  never written into rows.
- A failure of the Rust engine itself (not a corrupt source) makes the Python engine redo the whole
  pass; its rows then carry `native_memscan_engine: python` and
  `native_memscan_engine_fallback_reason`.

## Checks

- `tests/test_memscan_rust_parity.py`: decompressors on valid and fuzzed streams, segment readers
  on intact, damaged and fuzzed hiberfils and raw sources at many segment sizes and thread counts,
  the scanner against `bytes.find` / `bytes.count` / the regex, provider rows, and the fallback.
- `tests/test_native_engines_parity.py`: a whole run with residue sources, Python engines vs the
  default engines: every row and artifact id equal apart from the provenance keys.
- `cargo test -p rapid-memscan`: unit tests and panic-freedom on random files, restore sets and
  streams.
- `scripts/memscan-benchmark.py`: one pass with the three analyses on synthetic pagefile and
  hiberfil sources, Python vs Rust at given thread counts, results compared.
