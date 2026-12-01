# Near-duplicate text grouping: Rust engine and character budget (rapid-textdup)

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
| Work | one matcher per pair, in `(left, right)` order | cheap filters for every pair, then `ratio()` with one `b` index per right text, on up to 8 threads |
| GIL | held | released for the whole comparison |

The port keeps difflib's popular-element purge (`len(b) >= 200`, more than `len(b) // 100 + 1`
occurrences), the ascending `(i, j)` scan and the strict `k > bestsize` tie-break of
`find_longest_match`, its extension over purged elements, and `2.0 * matches / length`. `ratio()` is
not symmetric, so the left (lower-numbered) text is always `a`. Tokens split like `str.split()`.
The linked pairs and the budget accounting do not depend on the thread count.

Python keeps everything around the comparison: eligibility, normalisation, `normalized_sha256`,
groups, `group_id`, `group_fingerprint`, the rows and the duplicate manifest. The group rows are
byte-identical between the engines.

## Character budget

`ratio()` costs grow with text length and, for texts made of rare characters, much faster: one
pair of 155,000-character logs took 772 s in Python and 25 s in Rust, and 200 such texts make
19,900 pairs. The stage therefore gives `ratio()` at most `FUZZY_TEXT_RATIO_CHAR_BUDGET` characters
per run (`2**30` = 1,073,741,824; `ratio_char_budget=` of the function):

- Each pair that passes `real_quick_ratio()` and `quick_ratio()` costs `len(left) + len(right)`
  code points of the normalised texts, charged in `(left, right)` order on both engines.
- The first pair that does not fit, and every later pair that needs `ratio()`, are not linked.
  Pairs linked by token similarity cost nothing and are always linked.
- The same evidence always gives the same groups: the budget counts characters, never time, and
  does not depend on the engine, the thread count or the machine.

`summary.fuzzy_text_duplicate_profile` discloses it:

| Field | Meaning |
|---|---|
| `ratio_char_budget` | the budget of the run |
| `ratio_char_count`, `ratio_pair_count` | characters and pairs given to `ratio()` |
| `budget_skipped_pair_count` | pairs not compared because the budget ran out |
| `budget_exhausted` | `true` when that count is not 0 |
| `truncated`, `truncation_reasons` | `max_files` (more than 200 eligible files) and/or `ratio_char_budget`; `summary.fuzzy_text_duplicates_truncated` mirrors `truncated` |
| `engine`, `engine_requested` | `rust` or `python` and the requested value; `null` when there was no pair to compare |
| `engine_fallback_reason` | why Python reran the comparison after a Rust failure (`""` otherwise) |

The default budget covers every measured shape below: 200 mixed 32 KiB texts use 163 million
characters, and 200 logs of one application at 32 KiB, where nearly every pair needs `ratio()`,
use 1,016 million (95 % of it). 200 texts of 256 KiB could ask for about 10.4 billion. The budget
bounds characters, not time: texts of rare characters cost far more per character (the 772 s pair
above), so a worst-case run spends at most the budget on them and then discloses the rest.

## Measurements

`scripts/textdup-benchmark.py` on the study corpora (`tests/textdup_synthetic.py`, seeded), whole
`build_fuzzy_text_duplicate_groups` (reading and normalising included), process CPU and wall
seconds on a shared Apple Silicon machine (load 6-8). Rows byte-identical in every case.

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
