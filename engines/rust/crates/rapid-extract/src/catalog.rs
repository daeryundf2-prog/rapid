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
use crate::extract::{Job, Options, Plan};
use crate::ntfs::{DirectReader, Media, Ntfs, Stream};
use prefetch::{only_run, read_job, Neighbours};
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
    pub seconds: f64,
}

/// What the single reader sends a hashing worker about one file, in file order.
enum Piece {
    Data(usize, Vec<u8>),
    End(usize, Result<(), String>),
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
        && job.stream.runs().is_some_and(|runs| {
            runs.iter()
                .all(|&(lcn, count)| lcn < 0 || lcn as i128 + count as i128 <= volume_clusters)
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

/// The data of MFT record `segment` with its size: the stream and size of its [`Job`].
pub fn record_data<M: Media>(ntfs: &Ntfs<M>, segment: u64) -> Result<(Stream, i128), String> {
    let record = ntfs.mft_record(segment)?;
    Ok((ntfs.data_stream(&record)?, ntfs.data_size(&record)?))
}

/// The bytes `extract::copy_into` writes for a file at `offset`, at most `length` of them.
pub fn read_data<M: Media>(
    ntfs: &Ntfs<M>,
    (stream, size): &(Stream, i128),
    offset: i128,
    length: usize,
) -> Result<Vec<u8>, String> {
    let requested = clamp_request(*size, offset, length);
    if requested <= 0 {
        return Ok(Vec::new());
    }
    stream.read(&mut *ntfs.vol.borrow_mut(), offset, requested)
}

/// How many bytes a `length`-byte read at `offset` of a `size`-byte file actually gets: 0 at or
/// past the end, else the lesser of `length` and what is left -- Python's `data[offset:offset +
/// length]` slicing.
fn clamp_request(size: i128, offset: i128, length: usize) -> i128 {
    (size - offset).clamp(0, length as i128)
}

/// Runs the planning walk (the same file set and output paths [`extract::extract`] would
/// produce), reads every file once, in physical order on one reader thread (several readers
/// interleave a hard disk's head and decode shared EWF chunks more than once), hashing on
/// `threads` workers, and writes
/// one JSON Lines row per file ([`Row`]) to `out_path`. `options.extract_dir` need not exist: paths
/// are never created or opened, only computed. `options.progress` is told the files and bytes read
/// every `options.progress_every` files. The [`Plan`] comes back without its jobs.
pub fn run<M: Media>(
    ntfs: &Ntfs<M>,
    options: &mut Options<'_>,
    out_path: &Path,
    threads: usize,
    hash_limit: Option<i128>,
) -> Result<(Stats, Plan), String> {
    let started = Instant::now();
    let mut plan = extract::plan(ntfs, options)?;
    let mut jobs = std::mem::take(&mut plan.jobs);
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
        let mut reached = extract::Stats::default();
        let mut stopped = None;
        let read_size = |job: &Job| {
            if skips_hash(job, hash_limit, volume_clusters) {
                job.size.min(MAX_PE_HEAD as i128)
            } else {
                job.size
            }
        };
        let mut reader = Neighbours::new(&mut reader);
        for (index, job) in jobs.iter().enumerate() {
            let tx = &senders[index % workers];
            if only_run(&job.stream, read_size(job), cluster).is_some() {
                reader.reach(
                    jobs[index..]
                        .iter()
                        .filter_map(|job| only_run(&job.stream, read_size(job), cluster)),
                );
            }
            let outcome = read_job(
                &job.stream.unpack(),
                read_size(job),
                cluster,
                &mut reader,
                |chunk| {
                    // A closed worker only happens after the writer failed; its error is reported.
                    let _ = tx.send(Piece::Data(index, chunk.to_vec()));
                },
            );
            if tx.send(Piece::End(index, outcome)).is_err() {
                break;
            }
            reached.files += 1;
            reached.bytes += job.size;
            if (reached.files as u64).is_multiple_of(options.progress_every) {
                if let Err(message) = (options.progress)(&reached) {
                    stopped = Some(message);
                    break;
                }
            }
        }
        drop(senders);
        let written = writer
            .join()
            .unwrap_or_else(|_| Err("catalog writer panicked".into()));
        stopped.map_or(written, Err)
    });

    let mut stats = written?;
    stats.seconds = started.elapsed().as_secs_f64();
    Ok((stats, plan))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let mut order = [resident, far, near].map(|stream| stream.pack().first_lcn());
        order.sort();
        // Resident streams (`first_lcn` -1) sort before every physical run, then by LCN.
        assert_eq!(order, [-1, 1, 100]);
    }
}
