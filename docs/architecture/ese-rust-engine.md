# ESE record decoding

SRUM, WebCache and Windows Mail use the same ESE table reader. Build its optional record decoder with the interpreter that runs Rapid.

```sh
python scripts/build-native-accel.py --crate rapid-ese
python -m unittest tests.test_ese_rust_parity tests.test_ese_default_and_record_containment
python -m tests.test_ese_rust_parity
```

The last command requires a usable native build and compares 423 seeded synthetic inputs, including 400 corrupt variants. It compares ordered row values, source locations, deleted flags, markers, unreadable values, exceptions and page and record failure logs against the Python reference. The PR #202 reference and Rust produced 249,133 matching rows across all cases.

Set `RAPIDTRIAGE_ESE_ENGINE=python` to run the reference decoder. The default `auto` and explicit `rust` select the extension when its ABI, version and source digest match. A missing or rejected build falls back to Python and logs the reason. The `ese` entry in `rapidtriage doctor` and the run's `tool_build.native_engines` identifies the selected engine and build. Selection applies to record decoding. Evidence rows keep their original schema and ordering.

Python reads the catalog and walks the B-tree. Rust uses the resolved column order and fixed offsets to decode ordinary fixed, variable and inline tagged values one record at a time. When a field needs long-value traversal, compression, multivalue handling or a loss marker, Python resumes at that field. For an irregular record header, Python decodes the whole record. If the native kernel fails, Rapid logs the failure, discards any partially written values and uses Python for the rest of that database. Both paths therefore use the same catalog trust decisions, typed defaults and per-record corruption reporting.

On a synthetic SRUDB with three 100,000-row tables, a complete row walk took 7.90 CPU seconds with Python and 1.47 with Rust on macOS arm64 (CPython 3.12). The `windows-execution` collection took 35.69 and 28.58 CPU seconds respectively. Both completed with 20,055 output rows and identical 25,935,713-byte JSONL. These are engineering measurements from one paired run.
