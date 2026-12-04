# Near-duplicate text grouping: Rust engine and comparison limits (rapid-textdup)

The files stage groups near-duplicate text files (`files.build_fuzzy_text_duplicate_groups`,
`fuzzy_text_duplicate_groups` in `files.json`). It normalises the first 200 eligible text files
(at most 256 KiB each) and compares every pair: a pair links when the Jaccard similarity of its
token sets reaches `min_similarity` (0.82), else when `difflib.SequenceMatcher(None, left,
right)` passes `real_quick_ratio()`, `quick_ratio()` and `ratio()` at that threshold. Linked pairs
form connected groups. The pair loop took nearly all of the stage's time: 44 s for 200 mixed 4 KiB
texts, 6.5 minutes for 200 logs of one application, and hours for larger texts.

## Engines

`rapidtriage/core/textdup_engine.py` selects the engine (`RAPIDTRIAGE_TEXTDUP_ENGINE`, `auto` by
default, see `rapidtriage/core/native_engines.py`). `files.near_duplicate_text_pairs` runs it:

| | Python (reference) | Rust (`rapid_textdup_native`) |
|---|---|---|
| Code | `files.python_near_duplicate_pairs` | `engines/rust/crates/rapid-textdup` |
| Matcher | `difflib.SequenceMatcher` of the running interpreter | line-for-line port of CPython 3.12 `SequenceMatcher` (`isjunk=None`, `autojunk=True`) over code points |
| Work | pairs in `(left, right)` order, with a cache of the two most recently used right-text matcher indexes | cheap filters for every pair, then `ratio()` with one `b` index per right text, on up to 8 threads |
| GIL | held | released for the whole comparison |

The port keeps difflib's popular-element purge (`len(b) >= 200`, more than `len(b) // 100 + 1`
occurrences), the ascending `(i, j)` scan and the strict `k > bestsize` tie-break of
`find_longest_match`, its extension over purged elements, and `2.0 * matches / length`. `ratio()` is
not symmetric, so the left (lower-numbered) text is always `a`. Tokens split like `str.split()`.
The linked pairs and the budget accounting do not depend on the thread count.

Python keeps everything around the comparison: eligibility, normalisation, `normalized_sha256`,
groups, `group_id`, `group_fingerprint`, the rows and the duplicate manifest. The group rows are
byte-identical between the engines.

## Comparison limits

Both engines admit comparisons in the same file-pair order. Token Jaccard links and pairs
rejected by the quick upper bounds require no matching-block searches.

- The character budget defaults to `2**30` code points. Each completed ratio costs
  `len(left) + len(right)`. Once a pair that needs a ratio does not fit, the remaining ratio
  candidates are skipped.
- Matching-block searches allow at most `2**19` work units per pair and `2**26` units per run.
  For every position in the current left range, a search costs one unit plus the number of
  occurrences of its character in the right text's index after autojunk. The same rule charges
  later matching-block searches. Using the entire indexed occurrence list gives a conservative
  upper bound when a search visits only part of the right text.
- Before each search, the engine checks whether the entire charge fits. If it cannot fit, the
  pair contributes no ratio, similarity judgment or link. Earlier searches on this pair remain
  charged. Later pairs can use the remaining work. The Rust engine dispatches a batch together
  only when its combined allowances fit both budgets, so thread scheduling cannot affect
  coverage.

The stage records these fields in `summary.fuzzy_text_duplicate_profile`.

| Field | Meaning |
|---|---|
| `ratio_char_budget`, `ratio_char_count`, `ratio_pair_count` | Character limit, characters in completed ratios, number of completed ratios |
| `ratio_pair_work_limit`, `ratio_work_budget`, `ratio_work_count` | Per-pair and per-run limits, units charged across all admitted searches |
| `char_budget_skipped_pair_count`, `pair_work_skipped_pair_count`, `run_work_skipped_pair_count` | Number of incomplete comparisons attributed to each limit |
| `budget_skipped_pair_count`, `budget_exhausted` | Total incomplete comparisons due to any budget, and whether this total is positive |
| `truncated`, `truncation_reasons` | File cap or comparison limits that excluded files or pairs |
| `engine`, `engine_requested` | Actual and requested engine, or `null` without a pair to compare |
| `engine_fallback_reason` | Failure that prompted a Python rerun, if any |

To repeat comparison with wider coverage, call `files.build_fuzzy_text_duplicate_groups` on
the same candidates with explicit higher `ratio_pair_work_limit`, `ratio_work_budget` and,
if needed, `ratio_char_budget`. Pass a fresh `stats={}` dictionary and inspect
`budget_skipped_pair_count` after the rerun.

## Measurements

`scripts/textdup-benchmark.py` on the study corpora (`tests/textdup_synthetic.py`, seeded), whole
`build_fuzzy_text_duplicate_groups` (reading and normalising included), process CPU and wall
seconds on a shared Apple Silicon machine (load 6-8). These historical measurements used the
character budget alone. The current default work limits can skip additional pairs on these corpora.

| Corpus (files × bytes, shapes) | `ratio()` pairs / characters | Python CPU | Rust CPU, 1 thread | Rust wall, 8 threads |
|---|---:|---:|---:|---:|
| 40 × 4 KiB, one log format | 767 / 4.9 M | 15.45 s | 0.36 s (43×) | 0.09 s |
| 200 × 4 KiB, five shapes | 3,087 / 20.4 M | 44.02 s | 0.61 s (72×) | 0.21 s |
| 30 × 32 KiB, five shapes | 59 / 3.1 M | 98.26 s | 1.92 s (51×) | 0.80 s |
| 200 × 4 KiB, one log format | 19,854 / 128.1 M | 389.92 s | 9.21 s (42×) | 2.46 s (CPU 8.13 s) |
| 200 × 32 KiB, five shapes | 3,105 / 162.8 M | not run (study estimate about 4,700 s) | – | 31.3 s (CPU 98.1 s) |
| 200 × 32 KiB, one log format | 19,878 / 1,016.1 M | not run | – | 510.3 s (CPU 1,962 s) |

## Checks

- `tests/test_textdup_rust_parity.py`: 20,000 seeded random pairs (`RAPIDTRIAGE_TEXTDUP_FUZZ_CASES`)
  whose `real_quick_ratio()`, `quick_ratio()` and `ratio()` must equal `difflib`'s bit for bit
  (lengths across the 200-character autojunk threshold, Korean and ASCII alphabets); linked pairs
  and budget accounting against the Python reference for 40 random corpora at five budgets and two
  thread counts; whole-stage rows, `group_fingerprint` and the duplicate manifest hash byte-identical
  with and without a reached budget; the budget's order and disclosure; the Python rerun after a
  Rust failure.
- `cargo test -p rapid-textdup`: difflib examples, asymmetry, the popular-element boundary, token
  splitting, the budget order, thread-count independence.
- A newer CPython that changes `difflib` makes the fuzz test fail: the reference is always the
  interpreter's own `difflib`.
