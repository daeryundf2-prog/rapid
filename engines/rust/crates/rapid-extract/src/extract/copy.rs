//! File data copies: one stream into its file, and the planned copies on worker threads.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use super::walk::{Copied, Job, JobOutcome};
use super::{ProgressFn, SpaceReserve, Stats, SPACE_RESERVE_ERROR};
use crate::names::{opened_id, path_id, target_id, FileId};
use crate::ntfs::{DirectReader, Media, Ntfs, RecordTimes, Stream, Undecoded, VolRead};

const CHUNK: i128 = 8 << 20;

/// The read/write loop of `_dump_ntfs_record` into the opened target: bytes counted as
/// `size - max(remaining, 0)`, and what a compressed stream could not decode.
pub(super) fn copy_into<V: VolRead>(
    stream: &Stream,
    size: i128,
    file: &mut fs::File,
    vol: &mut V,
) -> Result<(i128, Undecoded), String> {
    *vol.undecoded() = Undecoded::default();
    let mut remaining = size;
    let mut pos: i128 = 0;
    while remaining > 0 {
        let want = CHUNK.min(remaining);
        let chunk = stream.read(vol, pos, want)?;
        pos += want.min(stream.size - pos).max(0);
        if chunk.is_empty() {
            break;
        }
        file.write_all(&chunk).map_err(|e| e.to_string())?;
        remaining -= chunk.len() as i128;
    }
    file.flush().map_err(|e| e.to_string())?;
    Ok((size - remaining.max(0), *vol.undecoded()))
}

/// `_restore_record_times` on the written file: false (counted in `time_restore_skips`) when the
/// record has no restorable times or the output drive refuses them.
pub(super) fn restore_times(file: &fs::File, times: Option<RecordTimes>) -> bool {
    times
        .and_then(|times| times.file_times())
        .is_some_and(|times| file.set_times(times).is_ok())
}

fn fold_key(path: &Path) -> String {
    path.to_string_lossy().to_lowercase()
}

/// A file one copy unit wrote; `ok` is the outcome of its last copy.
struct Owned {
    path: PathBuf,
    id: FileId,
    ok: bool,
}

/// One planned copy on a worker, with the effects the sequential walk would have: a failed copy is
/// gone before the next job of the unit writes the same file (the sequential walk removes it, and
/// the name is free again). Failed files stay on disk until every worker is done, so no other unit
/// can create the same file unnoticed in the meantime. `Err` (the walk must run sequentially) when
/// the target reaches a file or directory another target reached (names the output drive folds
/// together, which the sequential walk renames), or creating it fails other than on what was in
/// the output folder before the run.
fn copy_job<V: VolRead>(
    job: &Job,
    owned: &mut Vec<Owned>,
    claims: &Mutex<HashMap<FileId, PathBuf>>,
    existing: &HashSet<PathBuf>,
    reader: &mut V,
) -> Result<JobOutcome, String> {
    let target: &Path = &job.key.0;
    let collision = |why: String| format!("output path collision at {}: {why}", target.display());
    if owned.iter().any(|o| !o.ok) {
        if let Ok(id) = path_id(target) {
            if let Some(at) = owned.iter().position(|o| !o.ok && o.id == id) {
                let failed = owned.remove(at);
                fs::remove_file(&failed.path).map_err(|e| collision(e.to_string()))?;
                if let Ok(mut claims) = claims.lock() {
                    claims.remove(&failed.id);
                }
            }
        }
    }
    let mut file = match fs::File::create(target) {
        Ok(file) => file,
        Err(_) if existing.contains(target) => {
            // In the output folder before the run (a directory, say): the walk fails on it alike.
            let _ = fs::remove_file(target);
            return Ok(JobOutcome::ReadFailed);
        }
        Err(error) => return Err(collision(error.to_string())),
    };
    let id = opened_id(&file, target).map_err(|e| collision(e.to_string()))?;
    {
        let mut claims = claims
            .lock()
            .map_err(|_| collision("claims poisoned".into()))?;
        match claims.get(&id) {
            Some(other) if other != target => {
                return Err(collision("another target reached the same file".into()));
            }
            Some(_) => {}
            None => {
                // `FileId` is `Copy` on Unix only (a `PathBuf` elsewhere).
                #[allow(clippy::clone_on_copy)]
                claims.insert(id.clone(), target.to_path_buf());
            }
        }
    }
    let slot = match owned.iter().position(|o| o.id == id) {
        Some(slot) => slot,
        None => {
            owned.push(Owned {
                path: target.to_path_buf(),
                id,
                ok: false,
            });
            owned.len() - 1
        }
    };
    let copied = copy_into(&job.stream, job.size, &mut file, reader);
    owned[slot].ok = copied.is_ok();
    Ok(match copied {
        Ok((bytes, undecoded)) => JobOutcome::Copied(Copied {
            bytes,
            restored: restore_times(&file, job.times),
            undecoded,
        }),
        Err(_) => JobOutcome::ReadFailed,
    })
}

/// Creates the planned directories in walk order; `Err` names the first one that cannot be made or
/// that the output drive folds into an earlier one.
fn create_folders(dirs: &[PathBuf]) -> Result<(), String> {
    let mut folders: HashMap<FileId, &Path> = HashMap::new();
    for dir in dirs {
        let made = fs::create_dir_all(dir).and_then(|()| target_id(dir));
        let reason = match made {
            Err(error) => Some(error.to_string()),
            Ok(id) => folders
                .insert(id, dir)
                .map(|other| format!("the folder of {} too", other.display())),
        };
        if let Some(reason) = reason {
            return Err(format!(
                "output path collision at {}: {reason}",
                dir.display()
            ));
        }
    }
    Ok(())
}

/// Job indices grouped by folded target path, each group in walk order, the groups in image order.
fn copy_units(jobs: &[Job]) -> Vec<Vec<usize>> {
    let mut units: Vec<Vec<usize>> = Vec::new();
    let mut unit_of: HashMap<String, usize> = HashMap::new();
    for (index, job) in jobs.iter().enumerate() {
        let unit = *unit_of.entry(fold_key(&job.key.0)).or_insert_with(|| {
            units.push(Vec::new());
            units.len() - 1
        });
        units[unit].push(index);
    }
    units.sort_by_cached_key(|unit| jobs[unit[0]].stream.first_lcn());
    units
}

/// `Err` once the drive can no longer take `still_to_write` bytes above its reserve.
fn check_reserve(space: Option<&SpaceReserve>, still_to_write: i128) -> Result<(), String> {
    let Some(space) = space.filter(|space| space.free_at_start >= 0) else {
        return Ok(());
    };
    let free = (space.probe)();
    if free >= 0 && free - still_to_write < space.min_free {
        return Err(format!(
            "{SPACE_RESERVE_ERROR}: the output drive has {free} bytes free with \
             {still_to_write} still to write, below its {}-byte reserve",
            space.min_free
        ));
    }
    Ok(())
}

/// What the parallel copies did: each job's outcome and the refused reads counted, or why they cannot stand in for the
/// sequential walk (an output path collision).
type Executed = Result<(Vec<JobOutcome>, i128), String>;

/// Run the planned side effects on `threads` workers. Directories (`dirs`, the plan's
/// [`OutputNames::dirs`]) are created first, in walk order, so each keeps the spelling the
/// sequential walk gives it; two of them that the output drive folds into one folder are a
/// collision. Jobs whose targets fold to the same path stay in walk order on one worker; units
/// start in image order. Two targets reaching the same file (names the output file system folds
/// together, a file where another target needs a directory) are detected, and the walk then runs
/// sequentially, which renames the later one. With a `space` reserve the drive is re-read while
/// copying, and the copies stop with an error once the bytes still to write no longer fit above
/// the reserve (another writer took the space the plan counted on).
#[allow(clippy::too_many_arguments)]
pub(super) fn execute<M: Media>(
    ntfs: &Ntfs<M>,
    dirs: &[PathBuf],
    jobs: &[Job],
    threads: usize,
    stats: &Stats,
    progress: &mut ProgressFn<'_>,
    space: Option<&SpaceReserve>,
    existing: &HashSet<PathBuf>,
    count_refused: bool,
) -> Result<Executed, String> {
    if let Err(collision) = create_folders(dirs) {
        return Ok(Err(collision));
    }
    let units = copy_units(jobs);
    let vol = ntfs.vol.borrow();
    let direct = vol.direct();
    let next = AtomicUsize::new(0);
    let copied_files = AtomicUsize::new(0);
    let bytes = AtomicI64::new(0);
    let refused_copies = AtomicI64::new(0);
    let abort = AtomicBool::new(false);
    let planned_bytes: i128 = jobs.iter().map(|job| job.size.max(0)).sum();
    let results: Mutex<Vec<(usize, JobOutcome)>> = Mutex::new(Vec::new());
    let written: Mutex<Vec<Owned>> = Mutex::new(Vec::new());
    let claims: Mutex<HashMap<FileId, PathBuf>> = Mutex::new(HashMap::new());
    // (collision, fatal) reasons from the workers.
    let stopped: Mutex<(Option<String>, Option<String>)> = Mutex::new((None, None));
    let stop = |collision: Option<String>, fatal: Option<String>| {
        abort.store(true, Ordering::Relaxed);
        if let Ok(mut reasons) = stopped.lock() {
            reasons.0 = reasons.0.take().or(collision);
            reasons.1 = reasons.1.take().or(fatal);
        }
    };
    std::thread::scope(|scope| -> Result<(), String> {
        let workers: Vec<_> = (0..threads.max(1))
            .map(|_| {
                scope.spawn(|| {
                    let mut reader = DirectReader {
                        media: direct.media,
                        base: direct.base,
                        size: direct.size,
                        refused: None,
                        undecoded: Undecoded::default(),
                    };
                    let mut local = Vec::new();
                    let mut mine = Vec::new();
                    'units: loop {
                        let unit = next.fetch_add(1, Ordering::Relaxed);
                        if unit >= units.len() || abort.load(Ordering::Relaxed) {
                            break;
                        }
                        let mut owned = Vec::new();
                        for &index in &units[unit] {
                            if abort.load(Ordering::Relaxed) {
                                break 'units;
                            }
                            let job = &jobs[index];
                            let outcome = copy_job(job, &mut owned, &claims, existing, &mut reader);
                            if let Some(message) = reader.refused.take() {
                                if !count_refused {
                                    stop(None, Some(message));
                                    break 'units;
                                }
                                refused_copies.fetch_add(1, Ordering::Relaxed);
                            }
                            match outcome {
                                Ok(outcome) => {
                                    if let JobOutcome::Copied(copied) = outcome {
                                        bytes.fetch_add(copied.bytes as i64, Ordering::Relaxed);
                                        copied_files.fetch_add(1, Ordering::Relaxed);
                                    }
                                    local.push((index, outcome));
                                }
                                Err(reason) => {
                                    stop(Some(reason), None);
                                    break 'units;
                                }
                            }
                        }
                        mine.extend(owned);
                    }
                    if let Ok(mut all) = results.lock() {
                        all.extend(local);
                    }
                    if let Ok(mut all) = written.lock() {
                        all.extend(mine);
                    }
                })
            })
            .collect();
        while workers.iter().any(|w| !w.is_finished()) {
            let mut snapshot = stats.clone();
            snapshot.files = copied_files.load(Ordering::Relaxed) as i128;
            snapshot.bytes = bytes.load(Ordering::Relaxed) as i128;
            let checked = progress(&snapshot)
                .and_then(|()| check_reserve(space, planned_bytes - snapshot.bytes));
            if let Err(message) = checked {
                stop(None, Some(message));
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        for worker in workers {
            worker
                .join()
                .map_err(|_| "copy worker panicked".to_string())?;
        }
        Ok(())
    })?;
    let (collision, fatal) = stopped
        .into_inner()
        .map_err(|_| "copy stop reasons poisoned".to_string())?;
    if let Some(message) = fatal {
        return Err(message);
    }
    if let Some(reason) = collision {
        return Ok(Err(reason));
    }
    // The sequential walk removes a file whose copy failed; every unit is done with them now.
    for file in written
        .into_inner()
        .map_err(|_| "copy results poisoned".to_string())?
    {
        if !file.ok {
            let _ = fs::remove_file(&file.path);
        }
    }
    let mut outcomes: Vec<Option<JobOutcome>> = vec![None; jobs.len()];
    for (index, outcome) in results
        .into_inner()
        .map_err(|_| "copy results poisoned".to_string())?
    {
        outcomes[index] = Some(outcome);
    }
    outcomes
        .into_iter()
        .collect::<Option<Vec<JobOutcome>>>()
        .map(|outcomes| Ok((outcomes, refused_copies.into_inner().into())))
        .ok_or_else(|| "a planned copy never ran".to_string())
}
