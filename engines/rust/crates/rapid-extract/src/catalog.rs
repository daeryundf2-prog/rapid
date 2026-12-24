//! Step R1: one physical-order pass over the media that produces, for every file the extraction
//! walk ([`crate::extract`]) would write, its hashes and head bytes, without writing file
//! contents to disk. Enumeration reuses [`crate::extract::plan`] (the same [`crate::extract::Walker`]
//! in its planning mode), so the file set and output paths are exactly `extract`'s; reading a
//! file's bytes reuses [`Stream::read`] unmodified, so every alignment, sparse, LZNT1 and
//! truncation-at-volume-end rule stays exactly as [`crate::extract::copy_into`] has it -- only the
//! bytes a non-sparse run reads come from one bigger, prefetched [`VolRead`] call instead of one
//! per run.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::time::Instant;

use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::extract::{self, Job, Options};
use crate::ntfs::{DirectReader, Media, Ntfs, RecordTimes, Res, Run, Stream, VolRead};

/// Largest single prefetch read [`merge_within`] will produce.
pub const MAX_MERGE: i128 = 64 << 20;
/// Chunk size [`stream_chunks`] reads at a time (matches [`extract::copy_into`]'s `CHUNK`), so a
/// huge file streams through the hashers instead of sitting in memory at once.
const STREAM_CHUNK: i128 = 8 << 20;
/// Bytes of each file kept for `head_hex`, before the PE extended-head rule may grow it.
const HEAD_BYTES: usize = 4096;
/// Largest `head_hex` the PE extended-head rule will grow to (`collection_index.py`'s
/// `_scan_file` read path: `e_lfanew + 4` capped the same way).
const MAX_PE_HEAD: usize = 65540;

/// One row of the output JSON Lines file.
pub struct Row {
    pub path: PathBuf,
    pub size: i128,
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    pub head_hex: String,
    pub error: Option<String>,
    /// The times extraction would restore on the written file (`Job::times`): `None` where it
    /// would leave the copy's own times.
    pub times: Option<RecordTimes>,
    /// The file is larger than the pass's hash limit: only its head was read, the digests are empty.
    pub hash_skipped: bool,
    /// Fewer bytes were read than the record declares.
    pub short: bool,
}

impl Row {
    fn to_json(&self) -> String {
        let mut out = String::with_capacity(128);
        out.push('{');
        out.push_str("\"path\":");
        out.push_str(&json_string(
            &self.path.to_string_lossy().replace('\\', "/"),
        ));
        out.push_str(&format!(",\"size\":{}", self.size));
        out.push_str(",\"md5\":");
        out.push_str(&json_string(&self.md5));
        out.push_str(",\"sha1\":");
        out.push_str(&json_string(&self.sha1));
        out.push_str(",\"sha256\":");
        out.push_str(&json_string(&self.sha256));
        out.push_str(",\"head_hex\":");
        out.push_str(&json_string(&self.head_hex));
        // A version marker: collection_index.py's `_catalog_content` trusts an MZ row's head only
        // once it sees this field, so a stale catalog JSONL (written before this PE extended-head
        // rule existed) keeps falling through to the read path for its MZ rows.
        out.push_str(",\"pe_head\":true");
        if self.hash_skipped {
            out.push_str(",\"hash_skipped\":true");
        }
        out.push_str(",\"error\":");
        match &self.error {
            Some(message) => out.push_str(&json_string(message)),
            None => out.push_str("null"),
        }
        match self.times {
            Some(times) => out.push_str(&format!(
                ",\"modified_ticks\":{},\"accessed_ticks\":{}",
                times.modified, times.accessed
            )),
            None => out.push_str(",\"modified_ticks\":null,\"accessed_ticks\":null"),
        }
        out.push('}');
        out
    }
}

/// Stats the function returns, matching the shape the Python binding reports.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Stats {
    pub files: i128,
    pub bytes: i128,
    pub errors: i128,
    /// Files whose runs end outside the image, so fewer bytes than declared were read.
    pub short_files: i128,
    pub content_unavailable_files: i128,
    pub seconds: f64,
}

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// The three digests plus a leading slice of the file's bytes, fed incrementally so a large
/// file never needs to be held whole in memory: [`HEAD_BYTES`] by default, grown once (as soon
/// as that many bytes are in hand) to the PE extended-head rule's `e_lfanew + 4` when the file
/// starts with the MZ signature and that end lands in (HEAD_BYTES, [`MAX_PE_HEAD`]] -- exactly
/// `collection_index.py`'s `_scan_file` read-path rule, so a catalog row's `head_hex` matches it
/// byte for byte.
struct Hashers {
    md5: Md5,
    sha1: Sha1,
    sha256: Sha256,
    head: Vec<u8>,
    head_cap: usize,
    /// Whether the PE extended-head check has run (once `head` first reaches [`HEAD_BYTES`]).
    cap_decided: bool,
}

impl Hashers {
    fn new() -> Self {
        Hashers {
            md5: Md5::new(),
            sha1: Sha1::new(),
            sha256: Sha256::new(),
            head: Vec::with_capacity(HEAD_BYTES),
            head_cap: HEAD_BYTES,
            cap_decided: false,
        }
    }

    fn feed(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.md5.update(bytes);
        self.sha1.update(bytes);
        self.sha256.update(bytes);
        let mut taken = 0;
        if self.head.len() < self.head_cap {
            taken = (self.head_cap - self.head.len()).min(bytes.len());
            self.head.extend_from_slice(&bytes[..taken]);
        }
        if !self.cap_decided && self.head.len() >= HEAD_BYTES {
            self.cap_decided = true;
            if self.head.starts_with(b"MZ") {
                let e_lfanew = u32::from_le_bytes(self.head[60..64].try_into().unwrap());
                let end = e_lfanew as usize + 4;
                if end > HEAD_BYTES && end <= MAX_PE_HEAD {
                    self.head_cap = end;
                }
            }
            if self.head.len() < self.head_cap {
                let more = (self.head_cap - self.head.len()).min(bytes.len() - taken);
                self.head.extend_from_slice(&bytes[taken..taken + more]);
            }
        }
    }

    fn finish(self) -> (String, String, String, String) {
        (
            hex(&self.md5.finalize()),
            hex(&self.sha1.finalize()),
            hex(&self.sha256.finalize()),
            hex(&self.head),
        )
    }
}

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

/// [`extract::copy_into`]'s read/count loop, without the file: `sink` gets exactly the bytes it
/// would have written, in order, and stops exactly where it would (an empty `Stream::read` chunk
/// ends the file short, truncation at the volume's end included).
fn stream_chunks<V: VolRead>(
    stream: &Stream,
    size: i128,
    vol: &mut V,
    sink: &mut dyn FnMut(&[u8]),
) -> Result<(), String> {
    let written = stream.valid.min(size);
    let mut produced: i128 = 0;
    let mut pos: i128 = 0;
    while pos < written {
        let want = STREAM_CHUNK.min(written - pos);
        let chunk = stream.read(vol, pos, want)?;
        pos += want;
        if chunk.is_empty() {
            break;
        }
        sink(&chunk);
        produced += chunk.len() as i128;
    }
    if produced >= written && written < size {
        let zeros = vec![0u8; STREAM_CHUNK.min(size - written) as usize];
        let mut left = size - written;
        while left > 0 {
            let take = left.min(zeros.len() as i128) as usize;
            sink(&zeros[..take]);
            left -= take as i128;
        }
    }
    Ok(())
}

/// Produces exactly the bytes [`extract::copy_into`] would write for this stream, fed to `sink`.
/// An uncompressed runlist no bigger than [`MAX_MERGE`] has its own non-sparse runs prefetched as
/// a few big reads first ([`merge_within`]); everything else (resident data, LZNT1-compressed
/// streams, and any runlist too big to prefetch) reads directly, [`STREAM_CHUNK`] bytes at a time.
fn read_job<V: VolRead>(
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
                pending: windows(runs, cluster),
            };
            return stream_chunks(stream, size, &mut prefetched, &mut sink);
        }
    }
    stream_chunks(stream, size, vol, &mut sink)
}

/// File bytes whose fragments are fetched together, sorted by position.
const WINDOW: i128 = 64 << 20;
/// Unread bytes between fragments read through rather than sought past.
const GAP: i128 = 256 << 10;

/// A runlist's non-sparse runs grouped, in file order, into windows of about [`WINDOW`] file
/// bytes (each run whole in one window), each window's ranges sorted and merged across short
/// gaps: a large file split into thousands of fragments is then read as a few sequential sweeps
/// instead of one seek per fragment.
fn windows(runs: &[Run], cluster: i128) -> VecDeque<Vec<(i128, i128)>> {
    let mut out = VecDeque::new();
    let mut current = Vec::new();
    let mut covered: i128 = 0;
    for &(lcn, count) in runs {
        if let Some(lcn) = lcn {
            current.push((lcn * cluster, count * cluster));
        }
        covered += count * cluster;
        if covered >= WINDOW {
            out.push_back(merge_within(std::mem::take(&mut current), GAP));
            covered = 0;
        }
    }
    if !current.is_empty() {
        out.push_back(merge_within(current, GAP));
    }
    out
}

/// What the single reader sends a hashing worker about one file, in file order.
enum Piece {
    Data(usize, Vec<u8>),
    End(usize, Result<(), String>),
}

/// Queued pieces per hashing worker; with [`STREAM_CHUNK`]-sized pieces this bounds the memory the
/// reader can run ahead by.
const QUEUE_PER_WORKER: usize = 8;

fn finish_row(
    job: &Job,
    hashers: Hashers,
    produced: i128,
    outcome: Result<(), String>,
    skipped: bool,
) -> Row {
    match outcome {
        // A head read that stopped short read the record's every byte (its runs end there, past the
        // volume): its digests are complete, so it is an ordinary row of the bytes produced.
        Ok(()) if skipped && produced >= job.size.min(MAX_PE_HEAD as i128) => {
            let (_md5, _sha1, _sha256, head_hex) = hashers.finish();
            Row {
                path: job.key.0.clone(),
                size: job.size,
                md5: String::new(),
                sha1: String::new(),
                sha256: String::new(),
                head_hex,
                error: None,
                times: job.times,
                hash_skipped: true,
                short: false,
            }
        }
        Ok(()) => {
            let (md5, sha1, sha256, head_hex) = hashers.finish();
            Row {
                path: job.key.0.clone(),
                // The bytes actually produced, same as `extract::copy_into`'s return value: a run
                // past the volume's end truncates the file short of the attribute's declared size.
                size: produced,
                md5,
                sha1,
                sha256,
                head_hex,
                error: None,
                times: job.times,
                hash_skipped: false,
                short: produced < job.size,
            }
        }
        Err(message) => Row {
            path: job.key.0.clone(),
            size: job.size,
            md5: String::new(),
            sha1: String::new(),
            sha256: String::new(),
            head_hex: String::new(),
            error: Some(message),
            times: job.times,
            hash_skipped: false,
            short: false,
        },
    }
}

/// Whether `job` is past the pass's hash limit: the pass reads only its head (up to
/// [`MAX_PE_HEAD`], enough for the PE extended-head rule) and leaves its digests empty. Only a
/// runlist file whose every run lies inside the volume qualifies: a run past the volume's end
/// truncates what extraction writes, and only reading the whole file finds that length.
fn skips_hash(job: &Job, hash_limit: Option<i128>, volume_clusters: i128) -> bool {
    hash_limit.is_some_and(|limit| job.size > limit)
        && job.stream.runlist_runs().is_some_and(|runs| {
            runs.iter()
                .all(|&(lcn, count)| lcn.is_none_or(|lcn| lcn + count <= volume_clusters))
        })
}

/// A hashing worker: digests the pieces of the files routed to it and hands each finished row to
/// the writer.
fn hash_worker(
    jobs: &[Job],
    pieces: Receiver<Piece>,
    rows: SyncSender<Row>,
    hash_limit: Option<i128>,
    volume_clusters: i128,
) {
    let mut open: HashMap<usize, (Hashers, i128)> = HashMap::new();
    for piece in pieces {
        match piece {
            Piece::Data(index, bytes) => {
                let entry = open.entry(index).or_insert_with(|| (Hashers::new(), 0));
                entry.0.feed(&bytes);
                entry.1 += bytes.len() as i128;
            }
            Piece::End(index, outcome) => {
                let (hashers, produced) =
                    open.remove(&index).unwrap_or_else(|| (Hashers::new(), 0));
                if rows
                    .send(finish_row(
                        &jobs[index],
                        hashers,
                        produced,
                        outcome,
                        skips_hash(&jobs[index], hash_limit, volume_clusters),
                    ))
                    .is_err()
                {
                    return;
                }
            }
        }
    }
}

/// A bounded slice of one cataloged file's bytes, located by the exact relative path a catalog
/// JSONL row carries (`Row::to_json`'s `path`, forward-slash separated): reuses
/// [`extract::plan`] for the file set/paths (identical to [`run`]'s and to `extract`'s own), then
/// [`Stream::read`] for the actual bytes -- the same call [`extract::copy_into`] makes, so a
/// catalog-only file (selective extraction skipped it) reads back exactly what full extraction
/// would have written. `options.extract_dir` must be empty (as the `catalog` Python binding's own
/// `Options` already is), so `plan`'s job keys are already the relative paths catalog rows use.
/// Returns an error when no job matches `relative_path` (not a file this image's catalog covers).
pub fn read_one<M: Media>(
    ntfs: &Ntfs<M>,
    options: &Options<'_>,
    relative_path: &str,
    offset: i128,
    length: usize,
) -> Result<Vec<u8>, String> {
    let (jobs, _dirs, _walk_stats, _collisions) = extract::plan(ntfs, options)?;
    let job = jobs
        .iter()
        .find(|job| job.key.0.to_string_lossy().replace('\\', "/") == relative_path)
        .ok_or_else(|| format!("no cataloged file at relative path {relative_path:?}"))?;
    read_job_bytes(ntfs, job, offset, length)
}

/// The bytes [`Stream::read`] returns for `job`, clamped to its declared size -- shared by
/// [`read_one`] (which re-plans first) and `CatalogImage::read` (py.rs; looks `job` up in a
/// plan already computed once by its constructor, no re-plan).
pub(crate) fn read_job_bytes<M: Media>(
    ntfs: &Ntfs<M>,
    job: &Job,
    offset: i128,
    length: usize,
) -> Result<Vec<u8>, String> {
    let requested = clamp_request(job.size, offset, length);
    if requested <= 0 {
        return Ok(Vec::new());
    }
    // In copy-sized reads: one read of a whole large file is refused (`crate::ntfs::MAX_READ`).
    let mut out = Vec::new();
    let mut done: i128 = 0;
    while done < requested {
        let want = STREAM_CHUNK.min(requested - done);
        let chunk = job
            .stream
            .read(&mut *ntfs.vol.borrow_mut(), offset + done, want)?;
        done += want;
        if chunk.is_empty() {
            break;
        }
        out.extend(chunk);
    }
    Ok(out)
}

/// How many bytes a `length`-byte read at `offset` of a `size`-byte file actually gets: 0 at or
/// past the end, else the lesser of `length` and what is left -- Python's `data[offset:offset +
/// length]` slicing, which both [`read_one`] and `CatalogImage::read` (py.rs) must match
/// exactly since they serve the same bytes `extract::copy_into` would have written.
fn clamp_request(size: i128, offset: i128, length: usize) -> i128 {
    (size - offset).clamp(0, length as i128)
}

/// Runs the planning walk (the same file set and output paths [`extract::extract`] would
/// produce), reads every file once, in physical order on one reader thread (several readers
/// interleave a hard disk's head and decode shared EWF chunks more than once), hashing on
/// `threads` workers, and writes
/// one JSON Lines row per file (`{"path","size","md5","sha1","sha256","head_hex","error"}`) to
/// `out_path`. `options.extract_dir` need not exist: paths are never created or opened, only
/// computed, and `options.progress` is ignored (the planning walk is fast; there is nothing to
/// report mid-walk).
pub fn run<M: Media>(
    ntfs: &Ntfs<M>,
    options: &Options<'_>,
    out_path: &Path,
    threads: usize,
    hash_limit: Option<i128>,
) -> Result<Stats, String> {
    let started = Instant::now();
    let (mut jobs, _dirs, walk_stats, _collisions) = extract::plan(ntfs, options)?;
    jobs.sort_by_key(|job| job.stream.first_lcn());

    let cluster = ntfs.cluster_size;
    let vol = ntfs.vol.borrow();
    let direct = vol.direct();
    let volume_clusters = vol.size() as i128 / cluster;
    let workers = threads.max(1);
    let file = File::create(out_path).map_err(|e| e.to_string())?;

    let written: Result<Stats, String> = std::thread::scope(|scope| {
        let (row_tx, row_rx) = sync_channel::<Row>(workers * QUEUE_PER_WORKER);
        let writer = scope.spawn(move || -> Result<Stats, String> {
            let mut out = BufWriter::new(file);
            let mut stats = Stats::default();
            for row in row_rx {
                if row.error.is_none() {
                    stats.files += 1;
                    stats.bytes += row.size;
                    stats.short_files += i128::from(row.short);
                } else {
                    stats.errors += 1;
                }
                out.write_all(row.to_json().as_bytes())
                    .and_then(|()| out.write_all(b"\n"))
                    .map_err(|e| e.to_string())?;
            }
            out.flush().map_err(|e| e.to_string())?;
            Ok(stats)
        });
        let jobs = &jobs;
        let senders: Vec<SyncSender<Piece>> = (0..workers)
            .map(|_| {
                let (tx, rx) = sync_channel::<Piece>(QUEUE_PER_WORKER);
                let rows = row_tx.clone();
                scope.spawn(move || hash_worker(jobs, rx, rows, hash_limit, volume_clusters));
                tx
            })
            .collect();
        drop(row_tx);

        let mut reader = DirectReader {
            media: direct.media,
            base: direct.base,
            size: direct.size,
            refused: None,
        };
        for (index, job) in jobs.iter().enumerate() {
            let tx = &senders[index % workers];
            let read_size = if skips_hash(job, hash_limit, volume_clusters) {
                job.size.min(MAX_PE_HEAD as i128)
            } else {
                job.size
            };
            let outcome = read_job(&job.stream, read_size, cluster, &mut reader, |chunk| {
                // A closed worker only happens after the writer failed; its error is reported.
                let _ = tx.send(Piece::Data(index, chunk.to_vec()));
            });
            if tx.send(Piece::End(index, outcome)).is_err() {
                break;
            }
        }
        drop(senders);
        writer
            .join()
            .unwrap_or_else(|_| Err("catalog writer panicked".into()))
    });

    let mut stats = written?;
    stats.seconds = started.elapsed().as_secs_f64();
    stats.content_unavailable_files = walk_stats.content_unavailable_files;
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_join_short_gaps_and_split_by_file_bytes() {
        let cluster = 4096;
        // Fragments of 8 clusters, 16 clusters apart (64 KiB gap), plus a sparse run.
        let runs: Vec<Run> = vec![(Some(0), 8), (None, 8), (Some(24), 8), (Some(48), 8)];
        let w = windows(&runs, cluster);
        assert_eq!(w.len(), 1);
        assert_eq!(w[0], vec![(0, 56 * cluster)]);
        // A gap past GAP stays a seek.
        let far: Vec<Run> = vec![(Some(0), 8), (Some(1000), 8)];
        assert_eq!(windows(&far, cluster)[0].len(), 2);
        // Each run lands whole in one window of about WINDOW file bytes.
        let per_run = WINDOW / cluster / 2;
        let big: Vec<Run> = (0..5).map(|i| (Some(i * 10 * per_run), per_run)).collect();
        let w = windows(&big, cluster);
        assert_eq!(w.iter().map(Vec::len).sum::<usize>(), 5);
        assert_eq!(w.len(), 3);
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
    fn clamp_request_matches_python_slice_semantics() {
        // Fully inside the file.
        assert_eq!(clamp_request(100, 10, 20), 20);
        // Offset at or past the end: nothing to read.
        assert_eq!(clamp_request(100, 100, 20), 0);
        assert_eq!(clamp_request(100, 150, 20), 0);
        // The request reaches past the end: clamped to what is left.
        assert_eq!(clamp_request(100, 90, 20), 10);
        // A zero-byte request, and a zero-byte file.
        assert_eq!(clamp_request(100, 10, 0), 0);
        assert_eq!(clamp_request(0, 0, 20), 0);
    }

    #[test]
    fn resident_and_compressed_streams_skip_the_merged_path() {
        let resident = Stream::resident(vec![1, 2, 3], 3);
        assert!(resident.runlist_runs().is_none());
    }

    #[test]
    fn hashers_grow_the_head_for_an_mz_file_whose_e_lfanew_reaches_past_4096_bytes() {
        let mut head = vec![0u8; 5004];
        head[0..2].copy_from_slice(b"MZ");
        head[60..64].copy_from_slice(&5000u32.to_le_bytes());
        for (index, byte) in head.iter_mut().enumerate().skip(64) {
            *byte = (index % 251) as u8;
        }
        let mut hashers = Hashers::new();
        hashers.feed(&head);
        let (.., head_hex) = hashers.finish();
        assert_eq!(head_hex, hex(&head));
    }

    #[test]
    fn hashers_keep_the_plain_4096_byte_head_for_a_short_mz_file() {
        // MZ, but the file ends before the extended head's 4096-byte precondition is met.
        let data = {
            let mut data = vec![0u8; 100];
            data[0..2].copy_from_slice(b"MZ");
            data[60..64].copy_from_slice(&5000u32.to_le_bytes());
            data
        };
        let mut hashers = Hashers::new();
        hashers.feed(&data);
        let (.., head_hex) = hashers.finish();
        assert_eq!(head_hex, hex(&data));
    }

    #[test]
    fn jobs_sort_by_physical_offset() {
        let resident = Stream::resident(vec![1, 2, 3], 3);
        let far = Stream::runlist(vec![(Some(100), 1)], 4096, 4096);
        let near = Stream::runlist(vec![(Some(1), 1)], 4096, 4096);
        let mut order = [resident.first_lcn(), far.first_lcn(), near.first_lcn()];
        order.sort();
        // Resident streams (`first_lcn` -1) sort before every physical run, then by LCN.
        assert_eq!(order, [-1, 1, 100]);
    }
}
