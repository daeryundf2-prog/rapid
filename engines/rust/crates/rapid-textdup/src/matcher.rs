//! `difflib.SequenceMatcher` over interned code points, with a work meter.

use std::cmp::Ordering;

use super::corpus::Text;

const ABSENT: u32 = u32::MAX;

/// `difflib._calculate_ratio`.
pub(super) fn calculate_ratio(matches: usize, length: usize) -> f64 {
    if length != 0 {
        2.0 * matches as f64 / length as f64
    } else {
        1.0
    }
}

/// `SequenceMatcher.__chain_b` of one text used as `b`: positions of every non-popular element.
pub(super) struct BIndex {
    /// Slot of a corpus char id, `ABSENT` when the id is not in `b` or was purged as popular.
    slot_of: Vec<u32>,
    /// `positions[starts[slot]..starts[slot + 1]]`: ascending indices into `b`.
    starts: Vec<u32>,
    positions: Vec<u32>,
}

impl BIndex {
    pub(super) fn new(b: &Text, char_ids: usize) -> Self {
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
pub(super) struct Scratch {
    previous: Vec<u32>,
    current: Vec<u32>,
    previous_touched: Vec<u32>,
    current_touched: Vec<u32>,
    queue: Vec<(usize, usize, usize, usize)>,
    /// Ascending positions of `a` whose element has occurrences in `b`'s index.
    indexed: Vec<u32>,
}

impl Scratch {
    pub(super) fn new(b_len: usize) -> Self {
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
pub(super) fn matching_characters(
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
pub(super) struct WorkMeter {
    pub(super) limit: u64,
    pub(super) used: u64,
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
pub(super) fn common_characters(a: &[(u32, u32)], b: &[(u32, u32)]) -> usize {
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
