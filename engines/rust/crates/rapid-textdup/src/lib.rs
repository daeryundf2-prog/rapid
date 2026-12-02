//! Near-duplicate text pairs of `rapidtriage.core.files.build_fuzzy_text_duplicate_groups`.
//!
//! The files stage compares every pair of (at most 200) normalised text files. Its Python reference
//! (`files.python_near_duplicate_pairs`) is, per pair in `(left, right)` order:
//!
//! ```python
//! if jaccard_similarity(left_tokens, right_tokens) < min_similarity:
//!     matcher = difflib.SequenceMatcher(None, left, right)
//!     if matcher.real_quick_ratio() < min_similarity: continue
//!     if matcher.quick_ratio() < min_similarity: continue
//!     cost = len(left) + len(right)
//!     if exhausted or used + cost > char_budget: exhausted = True; skipped += 1; continue
//!     # Charge each matching-block search against the pair and remaining run work.
//!     # An incomplete ratio cannot link a pair.
//!     ratio = bounded_ratio(matcher)
//!     if ratio is None: skipped_work += 1; continue
//!     used += cost
//!     if ratio < min_similarity: continue
//! link(left, right)
//! ```
//!
//! [`near_duplicate_pairs`] returns exactly the linked pairs and the budget accounting. Text
//! normalisation, eligibility and the group rows stay in Python.
//!
//! The matcher is a line-for-line port of CPython 3.12 `difflib.SequenceMatcher` with
//! `isjunk=None, autojunk=True` over code points: the "popular" purge of `__chain_b`
//! (`n >= 200`, more than `n // 100 + 1` occurrences), the ascending `(i, j)` scan and strict
//! `k > bestsize` tie-break of `find_longest_match`, its extension over purged elements, and the
//! `2.0 * matches / length` ratio. `ratio()` is not symmetric, so `a` is always the left text.
//!
//! The budget is charged in the Python order whatever the thread count: the cheap filters run
//! first for every pair, the budget is then applied to the surviving pairs in `(left, right)`
//! order, and only the pairs within it run `ratio()`.

use std::cmp::Ordering;
use std::collections::HashMap;

use rayon::prelude::*;

#[cfg(feature = "python")]
mod py;

/// Contract of the Python binding; `rapidtriage.core.textdup_engine.ABI_VERSION` must match.
pub const ABI_VERSION: u32 = 2;
pub const DEFAULT_PAIR_WORK_LIMIT: u64 = 1 << 19;
pub const DEFAULT_WORK_BUDGET: u64 = 1 << 26;

const ABSENT: u32 = u32::MAX;

/// `difflib._calculate_ratio`.
fn calculate_ratio(matches: usize, length: usize) -> f64 {
    if length != 0 {
        2.0 * matches as f64 / length as f64
    } else {
        1.0
    }
}

/// `str.isspace()` (what `str.split()` splits on): Unicode White_Space plus U+001C..U+001F.
fn is_python_space(ch: char) -> bool {
    ch.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&ch)
}

/// One text: code points and whitespace-separated tokens as corpus-wide ids.
struct Text {
    /// Code points in order.
    chars: Vec<u32>,
    /// `(id, occurrences)` sorted by id (`quick_ratio`'s multiset, `__chain_b`'s counts).
    counts: Vec<(u32, u32)>,
    /// Distinct token ids, sorted (`set(text.split())`).
    tokens: Vec<u32>,
}

/// Interned corpus. Ids only need equality, so interning cannot change a comparison.
pub struct Corpus {
    texts: Vec<Text>,
    char_ids: usize,
}

impl Corpus {
    pub fn new<S: AsRef<str>>(texts: &[S]) -> Self {
        let mut char_ids: HashMap<char, u32> = HashMap::new();
        let mut token_ids: HashMap<&str, u32> = HashMap::new();
        let mut out = Vec::with_capacity(texts.len());
        for text in texts {
            let text = text.as_ref();
            let mut chars = Vec::with_capacity(text.len());
            for ch in text.chars() {
                let next = char_ids.len() as u32;
                chars.push(*char_ids.entry(ch).or_insert(next));
            }
            let mut sorted = chars.clone();
            sorted.sort_unstable();
            let mut counts: Vec<(u32, u32)> = Vec::new();
            for id in sorted {
                match counts.last_mut() {
                    Some(last) if last.0 == id => last.1 += 1,
                    _ => counts.push((id, 1)),
                }
            }
            let mut tokens: Vec<u32> = text
                .split(is_python_space)
                .filter(|token| !token.is_empty())
                .map(|token| {
                    let next = token_ids.len() as u32;
                    *token_ids.entry(token).or_insert(next)
                })
                .collect();
            tokens.sort_unstable();
            tokens.dedup();
            out.push(Text {
                chars,
                counts,
                tokens,
            });
        }
        Self {
            texts: out,
            char_ids: char_ids.len(),
        }
    }

    pub fn len(&self) -> usize {
        self.texts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.texts.is_empty()
    }
}

/// `SequenceMatcher.__chain_b` of one text used as `b`: positions of every non-popular element.
struct BIndex {
    /// Slot of a corpus char id, `ABSENT` when the id is not in `b` or was purged as popular.
    slot_of: Vec<u32>,
    /// `positions[starts[slot]..starts[slot + 1]]`: ascending indices into `b`.
    starts: Vec<u32>,
    positions: Vec<u32>,
}

impl BIndex {
    fn new(b: &Text, char_ids: usize) -> Self {
        let n = b.chars.len();
        let popular_over = if n >= 200 { n / 100 + 1 } else { usize::MAX };
        let mut slot_of = vec![ABSENT; char_ids];
        let mut starts = Vec::with_capacity(b.counts.len() + 1);
        let mut total = 0u32;
        for &(id, count) in &b.counts {
            if count as usize > popular_over {
                continue;
            }
            slot_of[id as usize] = starts.len() as u32;
            starts.push(total);
            total += count;
        }
        starts.push(total);
        let mut cursor: Vec<u32> = starts[..starts.len() - 1].to_vec();
        let mut positions = vec![0u32; total as usize];
        for (index, &id) in b.chars.iter().enumerate() {
            let slot = slot_of[id as usize];
            if slot != ABSENT {
                let at = &mut cursor[slot as usize];
                positions[*at as usize] = index as u32;
                *at += 1;
            }
        }
        Self {
            slot_of,
            starts,
            positions,
        }
    }

    fn occurrences(&self, id: u32) -> &[u32] {
        match self.slot_of[id as usize] {
            ABSENT => &[],
            slot => {
                let slot = slot as usize;
                &self.positions[self.starts[slot] as usize..self.starts[slot + 1] as usize]
            }
        }
    }
}

/// The two `j2len` rows of `find_longest_match`, indexed by `j + 1`, kept all-zero between calls.
struct Scratch {
    previous: Vec<u32>,
    current: Vec<u32>,
    previous_touched: Vec<u32>,
    current_touched: Vec<u32>,
    queue: Vec<(usize, usize, usize, usize)>,
    /// Ascending positions of `a` whose element has occurrences in `b`'s index.
    indexed: Vec<u32>,
}

impl Scratch {
    fn new(b_len: usize) -> Self {
        Self {
            previous: vec![0; b_len + 1],
            current: vec![0; b_len + 1],
            previous_touched: Vec::new(),
            current_touched: Vec::new(),
            queue: Vec::new(),
            indexed: Vec::new(),
        }
    }

    fn clear_previous(&mut self) {
        for &touched in &self.previous_touched {
            self.previous[touched as usize] = 0;
        }
        self.previous_touched.clear();
    }
}

/// `SequenceMatcher.find_longest_match(alo, ahi, blo, bhi)` with an empty junk set.
///
/// difflib visits every `i` in `alo..ahi`; an `i` whose element has no entry in `b2j` only
/// replaces `j2len` with an empty row. Here only the positions in `scratch.indexed` are visited
/// and a gap between two of them empties the row, which is the same state.
fn find_longest_match(
    a: &[u32],
    b: &[u32],
    index: &BIndex,
    scratch: &mut Scratch,
    (alo, ahi, blo, bhi): (usize, usize, usize, usize),
) -> (usize, usize, usize) {
    let (mut besti, mut bestj, mut bestsize) = (alo, blo, 0usize);
    let mut cursor = scratch.indexed.partition_point(|&i| (i as usize) < alo);
    let mut expected = alo;
    while cursor < scratch.indexed.len() {
        let i = scratch.indexed[cursor] as usize;
        if i >= ahi {
            break;
        }
        cursor += 1;
        if i != expected {
            scratch.clear_previous();
        }
        expected = i + 1;
        let occurrences = index.occurrences(a[i]);
        let first = occurrences.partition_point(|&j| (j as usize) < blo);
        for &j in &occurrences[first..] {
            let j = j as usize;
            if j >= bhi {
                break;
            }
            // newj2len[j] = j2len.get(j - 1, 0) + 1
            let k = scratch.previous[j] + 1;
            scratch.current[j + 1] = k;
            scratch.current_touched.push(j as u32 + 1);
            let k = k as usize;
            if k > bestsize {
                besti = i + 1 - k;
                bestj = j + 1 - k;
                bestsize = k;
            }
        }
        scratch.clear_previous();
        std::mem::swap(&mut scratch.previous, &mut scratch.current);
        std::mem::swap(&mut scratch.previous_touched, &mut scratch.current_touched);
    }
    scratch.clear_previous();
    // "Extend the best by non-junk elements on each end": with no junk this also walks over
    // popular elements; the following junk-only loops of difflib can never run.
    while besti > alo && bestj > blo && a[besti - 1] == b[bestj - 1] {
        besti -= 1;
        bestj -= 1;
        bestsize += 1;
    }
    while besti + bestsize < ahi
        && bestj + bestsize < bhi
        && a[besti + bestsize] == b[bestj + bestsize]
    {
        bestsize += 1;
    }
    (besti, bestj, bestsize)
}

/// `sum(size for *_, size in matcher.get_matching_blocks())`.
fn matching_characters(
    left: &Text,
    b: &[u32],
    index: &BIndex,
    scratch: &mut Scratch,
    mut meter: Option<&mut WorkMeter>,
) -> Option<usize> {
    let a = &left.chars;
    let mut matches = 0;
    if let Some(meter) = meter.as_deref_mut() {
        if !meter.admit(left, index, 0, a.len()) {
            return None;
        }
    }
    scratch.indexed.clear();
    scratch
        .indexed
        .extend((0..a.len() as u32).filter(|&i| index.slot_of[a[i as usize] as usize] != ABSENT));
    scratch.queue.clear();
    scratch.queue.push((0, a.len(), 0, b.len()));
    while let Some((alo, ahi, blo, bhi)) = scratch.queue.pop() {
        if let Some(meter) = meter.as_deref_mut() {
            if (alo != 0 || ahi != a.len()) && !meter.admit(left, index, alo, ahi) {
                return None;
            }
        }
        let (i, j, k) = find_longest_match(a, b, index, scratch, (alo, ahi, blo, bhi));
        if k != 0 {
            matches += k;
            if alo < i && blo < j {
                scratch.queue.push((alo, i, blo, j));
            }
            if i + k < ahi && j + k < bhi {
                scratch.queue.push((i + k, ahi, j + k, bhi));
            }
        }
    }
    Some(matches)
}

/// One unit per left position plus one per candidate right position surviving autojunk.
/// Charge every matching-block subsearch before it runs, using the full right index
/// as a conservative bound even for a smaller right range.
struct WorkMeter {
    limit: u64,
    used: u64,
}

impl WorkMeter {
    fn admit(&mut self, left: &Text, index: &BIndex, alo: usize, ahi: usize) -> bool {
        let rows = (ahi - alo) as u64;
        if rows > self.limit - self.used {
            return false;
        }
        let visits: u64 = if alo == 0 && ahi == left.chars.len() {
            left.counts
                .iter()
                .map(|&(id, count)| u64::from(count) * index.occurrences(id).len() as u64)
                .sum()
        } else {
            left.chars[alo..ahi]
                .iter()
                .map(|&id| index.occurrences(id).len() as u64)
                .sum()
        };
        let cost = visits + rows;
        if cost > self.limit - self.used {
            return false;
        }
        self.used += cost;
        true
    }
}

/// Size of the multiset intersection (`quick_ratio`'s `matches`).
fn common_characters(a: &[(u32, u32)], b: &[(u32, u32)]) -> usize {
    let (mut i, mut j, mut matches) = (0, 0, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].0.cmp(&b[j].0) {
            Ordering::Less => i += 1,
            Ordering::Greater => j += 1,
            Ordering::Equal => {
                matches += a[i].1.min(b[j].1) as usize;
                i += 1;
                j += 1;
            }
        }
    }
    matches
}

/// `files.jaccard_similarity` of two sorted distinct token-id lists.
fn jaccard(left: &[u32], right: &[u32]) -> f64 {
    if left.is_empty() || right.is_empty() {
        return 0.0;
    }
    let (mut i, mut j, mut common) = (0, 0, 0usize);
    while i < left.len() && j < right.len() {
        match left[i].cmp(&right[j]) {
            Ordering::Less => i += 1,
            Ordering::Greater => j += 1,
            Ordering::Equal => {
                common += 1;
                i += 1;
                j += 1;
            }
        }
    }
    common as f64 / (left.len() + right.len() - common) as f64
}

/// `(real_quick_ratio(), quick_ratio(), ratio())` of `SequenceMatcher(None, a, b)`.
pub fn sequence_ratios(a: &str, b: &str) -> (f64, f64, f64) {
    let corpus = Corpus::new(&[a, b]);
    let (a, b) = (&corpus.texts[0], &corpus.texts[1]);
    let length = a.chars.len() + b.chars.len();
    let index = BIndex::new(b, corpus.char_ids);
    let mut scratch = Scratch::new(b.chars.len());
    (
        calculate_ratio(a.chars.len().min(b.chars.len()), length),
        calculate_ratio(common_characters(&a.counts, &b.counts), length),
        calculate_ratio(
            matching_characters(a, &b.chars, &index, &mut scratch, None)
                .expect("unmetered matcher"),
            length,
        ),
    )
}

/// How far the cheap filters take a pair.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Screen {
    /// Token Jaccard at least `min_similarity`: linked without `SequenceMatcher`.
    Linked,
    /// `real_quick_ratio()` or `quick_ratio()` below `min_similarity`.
    Rejected,
    /// Needs `ratio()`, which the budget is charged for.
    NeedsRatio,
}

fn screen(left: &Text, right: &Text, min_similarity: f64) -> Screen {
    if jaccard(&left.tokens, &right.tokens) >= min_similarity {
        return Screen::Linked;
    }
    let length = left.chars.len() + right.chars.len();
    if calculate_ratio(left.chars.len().min(right.chars.len()), length) < min_similarity
        || calculate_ratio(common_characters(&left.counts, &right.counts), length) < min_similarity
    {
        return Screen::Rejected;
    }
    Screen::NeedsRatio
}

/// Linked pairs and the character-budget accounting of one comparison.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Linked `(left_index, right_index)` pairs (`left_index < right_index`), sorted.
    pub pairs: Vec<(u32, u32)>,
    /// Pairs that ran `ratio()`.
    pub ratio_pairs: u64,
    /// `len(left) + len(right)` summed over those pairs (code points).
    pub ratio_chars: u64,
    /// Pairs that needed `ratio()` after the budget ran out (not linked).
    pub skipped_pairs: u64,
    pub work: u64,
    pub pair_work_skips: u64,
    pub run_work_skips: u64,
}

impl Outcome {
    fn skip_work(&mut self, pair_limit: bool) {
        self.skipped_pairs += 1;
        if pair_limit {
            self.pair_work_skips += 1;
        } else {
            self.run_work_skips += 1;
        }
    }
}

fn in_pool<T: Send>(threads: usize, work: impl FnOnce() -> T + Send) -> T {
    match rayon::ThreadPoolBuilder::new().num_threads(threads).build() {
        Ok(pool) => pool.install(work),
        Err(_) => work(),
    }
}

/// The pairs `build_fuzzy_text_duplicate_groups` links, with at most `char_budget` code points
/// (`len(left) + len(right)` per pair, in `(left, right)` order) given to `ratio()`.
///
/// `threads == 0` uses rayon's default pool size. The result does not depend on `threads`.
pub fn near_duplicate_pairs(
    corpus: &Corpus,
    min_similarity: f64,
    char_budget: u64,
    threads: usize,
) -> Outcome {
    bounded_pairs(
        corpus,
        min_similarity,
        char_budget,
        threads,
        DEFAULT_PAIR_WORK_LIMIT,
        DEFAULT_WORK_BUDGET,
    )
}

pub fn bounded_pairs(
    corpus: &Corpus,
    min_similarity: f64,
    char_budget: u64,
    threads: usize,
    pair_work_limit: u64,
    work_budget: u64,
) -> Outcome {
    in_pool(threads, || {
        let texts = &corpus.texts;
        // 1. Cheap filters for every pair.
        let screened: Vec<(u32, u32, Screen)> = (1..texts.len())
            .into_par_iter()
            .flat_map_iter(|right| {
                (0..right).filter_map(move |left| {
                    match screen(&texts[left], &texts[right], min_similarity) {
                        Screen::Rejected => None,
                        kind => Some((left as u32, right as u32, kind)),
                    }
                })
            })
            .collect();
        let mut pairs: Vec<(u32, u32)> = Vec::new();
        let mut pending: Vec<(u32, u32)> = Vec::new();
        for (left, right, kind) in screened {
            if kind == Screen::Linked {
                pairs.push((left, right));
            } else {
                pending.push((left, right));
            }
        }
        // 2. The budget, in the Python order.
        pending.sort_unstable();
        let mut outcome = Outcome::default();
        let char_cost = |(left, right): (u32, u32)| {
            (texts[left as usize].chars.len() + texts[right as usize].chars.len()) as u64
        };
        let mut rest = pending.as_slice();
        while !rest.is_empty() {
            let remaining_work = work_budget - outcome.work;
            let allowance = remaining_work.min(pair_work_limit);
            // When little run budget remains, many successive pairs cannot even
            // scan their first range. Account for those without rebuilding b2j.
            if char_cost(rest[0]) <= char_budget - outcome.ratio_chars
                && texts[rest[0].0 as usize].chars.len() as u64 > allowance
            {
                outcome.skip_work(allowance == pair_work_limit);
                rest = &rest[1..];
                continue;
            }
            // Only dispatch jobs together if ALL could spend their full allowance.
            // Near the run limit the next pair receives the exact remaining amount.
            let slots = remaining_work.checked_div(allowance).unwrap_or(u64::MAX);
            let slots = usize::try_from(slots).unwrap_or(usize::MAX);
            let mut remaining_chars = char_budget - outcome.ratio_chars;
            let count = rest
                .iter()
                .take(slots)
                .take_while(|&&pair| {
                    let cost = char_cost(pair);
                    if cost > remaining_chars {
                        return false;
                    }
                    remaining_chars -= cost;
                    true
                })
                .count();
            if count == 0 {
                outcome.skipped_pairs += rest.len() as u64;
                break;
            }
            let (batch, tail) = rest.split_at(count);
            rest = tail;
            let mut batch = batch.to_vec();
            batch.sort_unstable_by_key(|&(left, right)| (right, left));
            let by_right: Vec<_> = batch.chunk_by(|a, b| a.1 == b.1).collect();
            let trials: Vec<_> = by_right
                .into_par_iter()
                .flat_map_iter(|group| {
                    let right = &texts[group[0].1 as usize];
                    let index = BIndex::new(right, corpus.char_ids);
                    let mut scratch = Scratch::new(right.chars.len());
                    group.iter().map(move |&pair| {
                        let mut meter = WorkMeter {
                            limit: allowance,
                            used: 0,
                        };
                        let left = &texts[pair.0 as usize];
                        let matches = matching_characters(
                            left,
                            &right.chars,
                            &index,
                            &mut scratch,
                            Some(&mut meter),
                        );
                        (pair, matches, meter.used)
                    })
                })
                .collect();
            for (pair, matches, work) in trials {
                outcome.work += work;
                if let Some(matches) = matches {
                    let cost = char_cost(pair);
                    outcome.ratio_chars += cost;
                    outcome.ratio_pairs += 1;
                    if calculate_ratio(matches, cost as usize) >= min_similarity {
                        pairs.push(pair);
                    }
                } else {
                    outcome.skip_work(allowance == pair_work_limit);
                }
            }
        }
        pairs.sort_unstable();
        outcome.pairs = pairs;
        outcome
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Expected values are CPython 3.12 difflib outputs.
    #[test]
    fn ratios_match_difflib_documentation_example() {
        let (real_quick, quick, ratio) = sequence_ratios("abcd", "bcde");
        assert_eq!((real_quick, quick, ratio), (1.0, 0.75, 0.75));
    }

    #[test]
    fn ratio_is_asymmetric_like_difflib() {
        // SequenceMatcher(None, "tide", "diet").ratio() == 0.25, reversed == 0.5
        assert_eq!(sequence_ratios("tide", "diet").2, 0.25);
        assert_eq!(sequence_ratios("diet", "tide").2, 0.5);
    }

    #[test]
    fn popular_elements_are_purged_at_200() {
        // b = "ab" * 100 (n = 200, both elements occur 100 > 3 times): b2j is empty and the
        // first elements differ, so nothing matches.
        let a = format!("{}c", "ba".repeat(100));
        assert_eq!(sequence_ratios(&a, &"ab".repeat(100)).2, 0.0);
        // n = 198: no purge.
        let a = format!("{}c", "ba".repeat(99));
        assert_eq!(sequence_ratios(&a, &"ab".repeat(99)).2, 0.9924433249370277);
        // An empty b2j still extends a match from the range start (identical texts).
        let b = "ab".repeat(100);
        assert_eq!(sequence_ratios(&b, &b).2, 1.0);
    }

    #[test]
    fn empty_texts_have_ratio_one() {
        assert_eq!(sequence_ratios("", ""), (1.0, 1.0, 1.0));
    }

    #[test]
    fn tokens_split_like_python_str_split() {
        // "\x1c" separates tokens for str.split() though it is not Unicode White_Space.
        let corpus = Corpus::new(&["a\u{1c}b  c\u{3000}d", "d c b a"]);
        assert_eq!(
            jaccard(&corpus.texts[0].tokens, &corpus.texts[1].tokens),
            1.0
        );
    }

    fn sample_texts() -> Vec<String> {
        (0..12)
            .map(|i| {
                format!(
                    "alpha beta gamma delta {} epsilon zeta {}",
                    i % 3,
                    "x".repeat(i)
                )
            })
            .collect()
    }

    #[test]
    fn pairs_do_not_depend_on_thread_count() {
        let corpus = Corpus::new(&sample_texts());
        for budget in [0, 100, 1_000, u64::MAX] {
            assert_eq!(
                near_duplicate_pairs(&corpus, 0.9, budget, 1),
                near_duplicate_pairs(&corpus, 0.9, budget, 4)
            );
        }
    }

    #[test]
    fn the_budget_stops_ratio_in_left_right_order() {
        // Pairwise distinct token sets (no Jaccard link) that pass both quick filters.
        let texts = ["abcdefgh ij", "abcdefgh ik", "abcdefgh il"];
        let corpus = Corpus::new(&texts);
        let full = near_duplicate_pairs(&corpus, 0.8, u64::MAX, 2);
        assert_eq!(full.pairs, vec![(0, 1), (0, 2), (1, 2)]);
        assert_eq!(
            (full.ratio_pairs, full.ratio_chars, full.skipped_pairs),
            (3, 66, 0)
        );
        // 44 characters: (0, 1) and (0, 2) fit; (1, 2) is skipped.
        let capped = near_duplicate_pairs(&corpus, 0.8, 44, 2);
        assert_eq!(capped.pairs, vec![(0, 1), (0, 2)]);
        assert_eq!(
            (capped.ratio_pairs, capped.ratio_chars, capped.skipped_pairs),
            (2, 44, 1)
        );
        // 43: (0, 2) does not fit, and nothing after it runs either.
        let capped = near_duplicate_pairs(&corpus, 0.8, 43, 2);
        assert_eq!(capped.pairs, vec![(0, 1)]);
        assert_eq!((capped.ratio_pairs, capped.skipped_pairs), (1, 2));
        let none = near_duplicate_pairs(&corpus, 0.8, 0, 2);
        assert_eq!(
            (none.pairs.len(), none.ratio_pairs, none.skipped_pairs),
            (0, 0, 3)
        );
    }
}
