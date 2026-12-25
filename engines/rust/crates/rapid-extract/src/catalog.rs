//! Step R1: one physical-order pass over the media that produces, for every file the extraction
//! walk ([`crate::extract`]) would write, its hashes and head bytes, without writing file
//! contents to disk. Enumeration reuses [`crate::extract::plan`] (the same [`crate::extract::Walker`]
//! in its planning mode), so the file set and output paths are exactly `extract`'s; reading a
//! file's bytes reuses [`Stream::read`] unmodified, so every alignment, sparse, LZNT1 and
//! truncation-at-volume-end rule stays exactly as [`crate::extract::copy_into`] has it -- only the
//! bytes a non-sparse run reads come from one bigger, prefetched [`VolRead`] call instead of one
//! per run.

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::time::Instant;

use crate::extract;
use crate::extract::{Job, Options};
use crate::ntfs::{DirectReader, Media, Ntfs, Undecoded};
use prefetch::read_job;
use row::{finish_row, Hashers, MAX_PE_HEAD};

mod prefetch;
mod row;

pub use prefetch::MAX_MERGE;
pub use row::Row;

/// Stats the function returns, matching the shape the Python binding reports.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Stats {
    pub files: i128,
    pub bytes: i128,
    pub errors: i128,
    /// Files whose row has `undecoded_compressed_bytes`.
    pub undecoded_compressed_files: i128,
    pub seconds: f64,
}

/// What the single reader sends a hashing worker about one file, in file order.
enum Piece {
    Data(usize, Vec<u8>),
    /// Whether the read succeeded, with the bytes of the file that could not be decoded.
    End(usize, Result<i128, String>),
}

/// Queued pieces per hashing worker; with [`STREAM_CHUNK`]-sized pieces this bounds the memory the
/// reader can run ahead by.
const QUEUE_PER_WORKER: usize = 8;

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
    job.stream
        .read(&mut *ntfs.vol.borrow_mut(), offset, requested)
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
    let (mut jobs, _dirs, _walk_stats, _collisions) = extract::plan(ntfs, options)?;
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
                stats.undecoded_compressed_files += i128::from(row.undecoded_bytes != 0);
                if row.error.is_none() {
                    stats.files += 1;
                    stats.bytes += row.size;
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
            undecoded: Undecoded::default(),
        };
        for (index, job) in jobs.iter().enumerate() {
            let tx = &senders[index % workers];
            let read_size = if skips_hash(job, hash_limit, volume_clusters) {
                job.size.min(MAX_PE_HEAD as i128)
            } else {
                job.size
            };
            reader.undecoded = Undecoded::default();
            let outcome = read_job(&job.stream, read_size, cluster, &mut reader, |chunk| {
                // A closed worker only happens after the writer failed; its error is reported.
                let _ = tx.send(Piece::Data(index, chunk.to_vec()));
            })
            .map(|()| reader.undecoded.bytes);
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
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ntfs::Stream;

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
