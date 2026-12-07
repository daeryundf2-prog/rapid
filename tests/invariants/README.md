# Engine provenance and input snapshot contracts

Run these checks with the checkout's Python. The package is also collected by the default `unittest discover -s tests` command.

```sh
.venv/bin/python -m unittest discover -s tests/invariants -v
```

## Engine provenance

The oracle observes a decoder call, output bytes, or the arguments received by a backend. It then reads the published JSONL, checkpoint, and run receipt. An unchanged-input resume must attribute reused rows to the invocation that produced them. Replay compares the current backend with the producer of those rows. The registry case replays with each build. It expects a quiet replay with the original build and a warning naming both digests with the intervening build.

| Surface | What the fixture observes |
| --- | --- |
| EVTX, registry, NTFS | A tiny event log, hive, and MFT reach the folder collectors. The test interrupts after the provider files are written, changes the engine request, resumes twice, and checks which decoders ran and which rows retained their provenance. Separate build pairs exercise successful EVTX decoding, registry reads, and NTFS byte histograms and text classification. Event IDs, signature entropy, and source hashes identify the resulting rows. |
| Collection index | An importable implementation of the native interface records directory walks. The test hashes its module bytes independently and checks the audit on fresh, resumed, and replayed runs. |
| Image extraction and memscan | A two-sector synthetic input and a neutral pattern-counting provider exercise extraction, interruption, row reuse, and replay. The writer's byte digest and the scanner's constructor arguments identify the producers. |
| Indicator worker | A synthetic worker returns spans for one reserved example address. The test compares observed work with counters in the summary, checks the receipt against the indicator file, then changes the worker bytes for reuse and replay. |
| Row encoding | The encoder fails on the second valid row. Its published row sequence must still match the uninterrupted Python output. |
| Row writer, Prefetch XPRESS | `tests/test_decoder_execution_audit.py` runs Prefetch and recent-files collections with a Rust kernel that fails. Rows must equal the Python reference, and the run audit must name the engine that ran (`python`, or `mixed` when the failure came partway) with the fallback reason. A seizure run is then resumed twice and replayed. Reused outputs keep their original decoder history without counting new calls. |

**Adding an engine.** The inventory test compares the adapters with both `native_engines.ENGINES` and the engine list used by doctor. A new engine fails discovery until it has a scenario. For a folder decoder, add the collector, artifact type, and engine field to `FOLDER_ROWS` in `engine_stages.py`. Extend `populate_input` with a minimal valid input and `observe_folder_producers` with the operation that actually consumes it. For a stage with a different entry point, add its key to `ENGINE_STAGES` and attach its scenario to the run through its real stage. Use `installed_test_module` in `build_fixture.py` when two identifiable builds are needed. Keep the producer and replacement distinct even if their output bytes agree.

## Snapshot consistency

Each collector fixture has two independently recognizable generations, A and B. The stable controls must emit a recognizable value and its source digest. The fixture independently hashes each generation, including the file-set identity for collectors that cite a SQLite snapshot. The matrix then changes the file after the index has recorded A, or gives the first unindexed reader A while subsequent opens see B. The test compares emitted fields, source path, and cited digest. Where the file citation is separate, it joins the event row to the file receipt.

The export fixture also swaps a logical path during parsing or after the first yielded row. This catches an A row and A digest published under B's resolved path. The checkpoint fixture interrupts bounded carving after the first source, checks that unchanged input resumes, and challenges the checkpoint with another root containing the same filenames.

**Adding a collector.** Add an entry to `CASES` in `test_collector_snapshots.py` with a discoverable evidence-relative path and a function that produces both generations. A marker can be text, dimensions, a signature, or another decoded field. Extend `row_markers` or `source_digest` if the existing selectors cannot read it. Both indexed and first-open scenarios are generated from this entry. A collector that publishes only a subrecord hash, a reference or no file digest gets its fixture in `COVERAGE` in `test_collector_coverage.py` instead, which checks every published fact (marker, digests, size, file times) against one generation; its inventory test requires `CASES` and `COVERAGE` together to cover every registered collector. Add a row-boundary or path-alias scenario in `test_snapshot_consistency.py` for exports that keep parsed records across yields.

## Expected failures

None are open. When a contract exposes a defect that cannot be fixed in the same change, mark only the affected assertion with `unittest.expectedFailure` and a comment naming the defect; the fixture and stable controls stay outside it. An unexpected success then fails the suite and identifies the marker to remove once the correction lands.

The existing rule-value check runs separately in `tests/test_rule_values_exist.py`. All fixtures here are synthetic engineering checks.
