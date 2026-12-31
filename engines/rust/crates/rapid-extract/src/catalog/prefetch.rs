//! Reads of one file's data through a few big, merged media reads.

use std::collections::VecDeque;

use crate::ntfs::{PackedStream, Res, Run, Stream, VolRead};

/// Largest single prefetch read [`merge_within`] will produce.
pub const MAX_MERGE: i128 = 64 << 20;
/// Chunk size [`stream_chunks`] reads at a time (matches [`extract::copy_into`]'s `CHUNK`), so a
/// huge file streams through the hashers instead of sitting in memory at once.
const STREAM_CHUNK: i128 = 8 << 20;

/// Merge physical byte ranges that touch or overlap into fewer, bigger ranges (each capped at
/// [`MAX_MERGE`]), so a run of adjacent fragments becomes one big sequential read instead of
/// several small ones. Order does not need to be sorted on input; the result is sorted by start.
/// Also joins ranges at most `gap` bytes apart: reading a short gap on a hard disk costs less
/// than seeking past it.
fn merge_within(mut ranges: Vec<(i128, i128)>, gap: i128) -> Vec<(i128, i128)> {
    ranges.retain(|(_, len)| *len > 0);
    ranges.sort_by_key(|range| range.0);
    let mut out: Vec<(i128, i128)> = Vec::with_capacity(ranges.len());
    for (start, len) in ranges {
        if let Some(last) = out.last_mut() {
            let last_end = last.0 + last.1;
            if start <= last_end + gap && start + len - last.0 <= MAX_MERGE {
                last.1 = (start + len - last.0).max(last.1);
                continue;
            }
        }
        out.push((start, len));
    }
    out
}

/// A [`VolRead`] that serves a data read from one of a few big, already-fetched buffers
/// ([`merge_within`]'s merged reads) when one covers it whole, else falls through to the real
/// reader (metadata reads always do: nothing here is prefetched for them). `Stream::read` is
/// otherwise unmodified, so every alignment, sparse and truncation rule it has stays exact; this
/// only changes where the bytes for a plain data read come from.
struct Prefetched<'a, V: VolRead> {
    inner: &'a mut V,
    /// The current window's reads, sorted by start.
    buffers: Vec<(i128, Vec<u8>)>,
    /// The windows still to fetch, in file order; a data read the current window misses fetches
    /// the next one.
    pending: VecDeque<Vec<(i128, i128)>>,
}

impl<V: VolRead> Prefetched<'_, V> {
    fn lookup(&self, offset: i128, len: i128) -> Option<Vec<u8>> {
        if offset < 0 || len <= 0 {
            return None;
        }
        let at = self.buffers.partition_point(|(start, _)| *start <= offset);
        let (start, data) = self.buffers.get(at.checked_sub(1)?)?;
        let from = (offset - start) as usize;
        let to = from + len as usize;
        (to <= data.len()).then(|| data[from..to].to_vec())
    }

    /// Replace the buffers with the next window's reads. A read that fails is left out: the
    /// stream's own read of those bytes then goes to the real reader and reports the error.
    fn fetch_next(&mut self) -> bool {
        let Some(window) = self.pending.pop_front() else {
            return false;
        };
        self.buffers = window
            .into_iter()
            .filter_map(|(start, len)| {
                self.inner
                    .vread(start, len, false)
                    .ok()
                    .map(|data| (start, data))
            })
            .collect();
        true
    }
}

impl<V: VolRead> VolRead for Prefetched<'_, V> {
    fn vread(&mut self, offset: i128, len: i128, metadata: bool) -> Res<Vec<u8>> {
        if !metadata {
            if let Some(bytes) = self.lookup(offset, len) {
                return Ok(bytes);
            }
            if self.fetch_next() {
                if let Some(bytes) = self.lookup(offset, len) {
                    return Ok(bytes);
                }
            }
        }
        self.inner.vread(offset, len, metadata)
    }

    fn refuse(&mut self, message: String) -> String {
        self.inner.refuse(message)
    }
}

/// A [`VolRead`] over neighbouring files read together: on a real volume most files are one short
/// run beside the next one, and a read per file neither streams a hard disk nor keeps more than
/// one decoder of the image's compressed chunks busy.
pub(super) struct Neighbours<'a, V: VolRead> {
    pub inner: &'a mut V,
    window: (i128, Vec<u8>),
}

impl<'a, V: VolRead> Neighbours<'a, V> {
    pub(super) fn new(inner: &'a mut V) -> Self {
        Neighbours {
            inner,
            window: (0, Vec::new()),
        }
    }

    fn holds(&self, (start, len): (i128, i128)) -> bool {
        start >= self.window.0 && start + len <= self.window.0 + self.window.1.len() as i128
    }

    /// Reads the first of `ranges` with those that follow it closely, up to [`MAX_MERGE`] / 2
    /// bytes, unless it is there already. A failed read leaves nothing: each file is then read,
    /// and reports its error, on its own.
    pub(super) fn reach(&mut self, mut ranges: impl Iterator<Item = (i128, i128)>) {
        let Some(first) = ranges.next() else { return };
        if self.holds(first) {
            return;
        }
        self.window = (0, Vec::new());
        if first.1 > MAX_MERGE / 2 {
            return;
        }
        let mut end = first.0 + first.1;
        let mut files = 1;
        for (start, len) in ranges {
            if start < first.0 || start > end + GAP || start + len - first.0 > MAX_MERGE / 2 {
                break;
            }
            end = end.max(start + len);
            files += 1;
        }
        if files > 1 {
            if let Ok(bytes) = self.inner.vread(first.0, end - first.0, false) {
                self.window = (first.0, bytes);
            }
        }
    }
}

impl<V: VolRead> VolRead for Neighbours<'_, V> {
    fn vread(&mut self, offset: i128, len: i128, metadata: bool) -> Res<Vec<u8>> {
        if !metadata && len > 0 && self.holds((offset, len)) {
            let from = (offset - self.window.0) as usize;
            return Ok(self.window.1[from..from + len as usize].to_vec());
        }
        self.inner.vread(offset, len, metadata)
    }

    fn refuse(&mut self, message: String) -> String {
        self.inner.refuse(message)
    }
}

/// The volume bytes behind the first `size` bytes of a file kept in one run; `None` for any other.
pub(super) fn only_run(stream: &PackedStream, size: i128, cluster: i128) -> Option<(i128, i128)> {
    match stream.runs()? {
        &[(lcn, count)] if lcn >= 0 && size > 0 => {
            let wanted = (size.saturating_add(cluster - 1) / cluster).min(count as i128);
            Some((lcn as i128 * cluster, wanted * cluster))
        }
        _ => None,
    }
}

/// [`extract::copy_into`]'s read/count loop, without the file: `sink` gets exactly the bytes it
/// would have written, in order, and stops exactly where it would (an empty `Stream::read` chunk
/// ends the file short, truncation at the volume's end included).
fn stream_chunks<V: VolRead>(
    stream: &Stream,
    size: i128,
    vol: &mut V,
    sink: &mut dyn FnMut(&[u8]),
) -> Result<(), String> {
    let mut remaining = size;
    let mut pos: i128 = 0;
    while remaining > 0 {
        let want = STREAM_CHUNK.min(remaining);
        let chunk = stream.read(vol, pos, want)?;
        pos += want.min(size - pos).max(0);
        if chunk.is_empty() {
            break;
        }
        sink(&chunk);
        remaining -= chunk.len() as i128;
    }
    Ok(())
}

/// Produces exactly the bytes [`extract::copy_into`] would write for this stream, fed to `sink`.
/// An uncompressed runlist no bigger than [`MAX_MERGE`] has its own non-sparse runs prefetched as
/// a few big reads first ([`merge_within`]); everything else (resident data, LZNT1-compressed
/// streams, and any runlist too big to prefetch) reads directly, [`STREAM_CHUNK`] bytes at a time.
pub(super) fn read_job<V: VolRead>(
    stream: &Stream,
    size: i128,
    cluster: i128,
    vol: &mut V,
    mut sink: impl FnMut(&[u8]),
) -> Result<(), String> {
    if size > 0 {
        if let Some(runs) = stream.runlist_runs() {
            let mut prefetched = Prefetched {
                inner: vol,
                buffers: Vec::new(),
                pending: windows(runs, cluster, size),
            };
            return stream_chunks(stream, size, &mut prefetched, &mut sink);
        }
    }
    stream_chunks(stream, size, vol, &mut sink)
}

/// File bytes whose fragments are fetched together, sorted by position; a whole number of
/// [`STREAM_CHUNK`]s, so that a chunk never needs two windows.
const WINDOW: i128 = 64 << 20;
/// Unread bytes between fragments read through rather than sought past.
const GAP: i128 = 256 << 10;

/// The non-sparse runs behind the first `size` bytes of a file, cut at every [`WINDOW`] file bytes
/// into windows, each window's ranges sorted and merged across short gaps: a large file split into
/// thousands of fragments is then read as a few sequential sweeps instead of one seek per fragment,
/// and an unfragmented one (a page file is often a single run) never as one read of its whole size.
fn windows(runs: &[Run], cluster: i128, size: i128) -> VecDeque<Vec<(i128, i128)>> {
    let mut out = VecDeque::new();
    let mut current = Vec::new();
    let mut position: i128 = 0;
    // A read covers whole clusters.
    let end = size.saturating_add(cluster - 1) / cluster * cluster;
    for &(lcn, count) in runs {
        let mut taken: i128 = 0;
        while taken < count * cluster && position < end {
            let length = (count * cluster - taken)
                .min(WINDOW - position % WINDOW)
                .min(end - position);
            if let Some(lcn) = lcn {
                current.push((lcn * cluster + taken, length));
            }
            taken += length;
            position += length;
            if position % WINDOW == 0 {
                out.push_back(merge_within(std::mem::take(&mut current), GAP));
            }
        }
    }
    if !current.is_empty() {
        out.push_back(merge_within(current, GAP));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_join_short_gaps_and_split_by_file_bytes() {
        let cluster = 4096;
        // Fragments of 8 clusters, 16 clusters apart (64 KiB gap), plus a sparse run.
        let runs: Vec<Run> = vec![(Some(0), 8), (None, 8), (Some(24), 8), (Some(48), 8)];
        let all = i128::MAX;
        let w = windows(&runs, cluster, all);
        assert_eq!(w.len(), 1);
        assert_eq!(w[0], vec![(0, 56 * cluster)]);
        // A gap past GAP stays a seek.
        let far: Vec<Run> = vec![(Some(0), 8), (Some(1000), 8)];
        assert_eq!(windows(&far, cluster, all)[0].len(), 2);
        // A window ends at every WINDOW file bytes, inside a run too.
        let run = WINDOW / cluster * 5 / 2;
        let w = windows(&[(Some(0), run), (Some(10 * run), 8)], cluster, all);
        assert_eq!(w.len(), 3);
        assert_eq!(w[1], vec![(WINDOW, WINDOW)]);
        assert_eq!(
            w[2],
            vec![(2 * WINDOW, WINDOW / 2), (10 * run * cluster, 8 * cluster)]
        );
        // Only the clusters of the wanted bytes are fetched.
        assert_eq!(
            windows(&[(Some(0), run)], cluster, 10),
            [vec![(0, cluster)]]
        );
    }

    #[test]
    fn merge_ranges_joins_touching_and_overlapping() {
        assert_eq!(
            merge_within(vec![(0, 10), (10, 5), (15, 5)], 0),
            vec![(0, 20)]
        );
        assert_eq!(merge_within(vec![(0, 10), (5, 10)], 0), vec![(0, 15)]);
        assert_eq!(
            merge_within(vec![(100, 10), (0, 10)], 0),
            vec![(0, 10), (100, 10)]
        );
    }

    #[test]
    fn merge_ranges_keeps_far_ranges_apart_and_drops_empty() {
        assert_eq!(
            merge_within(vec![(0, 10), (1000, 10), (5, 0)], 0),
            vec![(0, 10), (1000, 10)]
        );
    }

    #[test]
    fn merge_ranges_caps_at_max_merge() {
        let merged = merge_within(vec![(0, MAX_MERGE), (MAX_MERGE, 10)], 0);
        assert_eq!(merged, vec![(0, MAX_MERGE), (MAX_MERGE, 10)]);
    }

    struct Mem(Vec<u8>);

    impl VolRead for Mem {
        fn vread(&mut self, offset: i128, len: i128, _metadata: bool) -> Res<Vec<u8>> {
            if offset < 0 || len <= 0 {
                return Ok(Vec::new());
            }
            let from = (offset as usize).min(self.0.len());
            let to = (from + len as usize).min(self.0.len());
            Ok(self.0[from..to].to_vec())
        }
        fn refuse(&mut self, message: String) -> String {
            message
        }
    }

    /// `read_job` (the merged/prefetched path) must return byte-for-byte what `Stream::read`
    /// itself returns, for every data-run shape the extraction walk meets: contiguous, fragmented,
    /// sparse, and a run that reaches past the volume (truncation at the volume's end).
    fn assert_matches_stream_read(runs: Vec<Run>, size: i128, cluster: i128, media: Vec<u8>) {
        let mut vol = Mem(media);
        let stream = Stream::runlist(runs, size, cluster);
        let expected = stream.read(&mut vol, 0, size).unwrap();
        let mut out = Vec::new();
        read_job(&stream, size, cluster, &mut vol, |chunk| {
            out.extend_from_slice(chunk)
        })
        .unwrap();
        assert_eq!(out, expected);
    }

    #[test]
    fn read_job_matches_stream_read_for_a_fragmented_file() {
        let media: Vec<u8> = (0..16u8).flat_map(|b| vec![b; 4]).collect();
        assert_matches_stream_read(
            vec![(Some(1), 1), (Some(1000), 1), (Some(3), 1)],
            12,
            4,
            media,
        );
    }

    #[test]
    fn read_job_matches_stream_read_for_a_sparse_file() {
        let media: Vec<u8> = (0..16u8).flat_map(|b| vec![b; 4]).collect();
        assert_matches_stream_read(vec![(Some(2), 1), (None, 1)], 6, 4, media);
    }

    #[test]
    fn read_job_matches_stream_read_when_a_run_reaches_past_the_volume() {
        // Media only large enough for the first run; the second run's clusters do not exist.
        let media: Vec<u8> = vec![7, 7, 7, 7];
        assert_matches_stream_read(vec![(Some(0), 1), (Some(1), 2)], 12, 4, media);
    }

    #[test]
    fn resident_and_compressed_streams_skip_the_merged_path() {
        let resident = Stream::resident(vec![1, 2, 3], 3);
        assert!(resident.runlist_runs().is_none());
    }
}
