//! The native E01 extraction walk of `rapidtriage/core/e01_native.py` (`_recover_priority_paths`,
//! `_walk_ntfs_dir`, `_sweep_deleted_mft_records`, `_dump_ntfs_record`) over [`crate::ntfs`]:
//! same visiting order, output paths, counters, caps and error accounting.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use crate::names::{Collision, OutputNames, UninitializedTail};
use crate::ntfs::{Media, Ntfs};
use cleanup::{discard_new_paths, snapshot};
use copy::execute;
use walk::{fatal_message, new_walker, walk_all, JobOutcome};

mod cleanup;
mod component;
mod copy;
mod walk;

pub use component::{is_windows_device_name, safe_component};
pub use walk::Walker;
pub(crate) use walk::{Job, JobKey};

/// Prefix of the error returned when the output drive nears its free-space reserve.
pub const SPACE_RESERVE_ERROR: &str = "free-space-reserve";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub files: i128,
    pub bytes: i128,
    pub errors: i128,
    pub depth_skips: i128,
    pub truncated: i128,
    pub deleted_files: i128,
    pub deleted_read_errors: i128,
    pub alias_skips: i128,
    pub name_collision_renames: i128,
    pub name_collisions_unresolved: i128,
    pub time_restore_skips: i128,
    /// Files written with fewer bytes than their `$DATA` size (runs past the volume end).
    pub short_files: i128,
    /// Files with a valid data length below their size (the copy holds zeros behind it).
    pub uninitialized_tail_files: i128,
    pub file_limit: i128,
    /// Files `Options::skip_extensions` kept out of the output tree (never written, never
    /// counted as an error): selective extraction's catalog-only files.
    pub skipped_files: i128,
    pub skipped_bytes: i128,
    /// Reads refused for their size and counted ([`Options::count_refused_reads`]).
    pub refused_reads: i128,
}

impl Stats {
    pub fn pairs(&self) -> [(&'static str, i128); 17] {
        [
            ("files", self.files),
            ("bytes", self.bytes),
            ("errors", self.errors),
            ("depth_skips", self.depth_skips),
            ("truncated", self.truncated),
            ("deleted_files", self.deleted_files),
            ("deleted_read_errors", self.deleted_read_errors),
            ("alias_skips", self.alias_skips),
            ("name_collision_renames", self.name_collision_renames),
            (
                "name_collisions_unresolved",
                self.name_collisions_unresolved,
            ),
            ("time_restore_skips", self.time_restore_skips),
            ("short_files", self.short_files),
            ("uninitialized_tail_files", self.uninitialized_tail_files),
            ("file_limit", self.file_limit),
            ("skipped_files", self.skipped_files),
            ("skipped_bytes", self.skipped_bytes),
            ("refused_reads", self.refused_reads),
        ]
    }
}

pub type ProgressFn<'a> = Box<dyn FnMut(&Stats) -> Result<(), String> + 'a>;

/// The output drive's free-space reserve (`ExtractSpaceGuard` of `e01_native.py`). The Rust engine
/// never skips files for space: when a file would bring the drive within `min_free` (plus
/// [`SPACE_MARGIN`]), or the drive drops below it while copying, `extract` returns an error starting
/// with [`SPACE_RESERVE_ERROR`] so the caller reruns the image on the Python engine, whose guard
/// decides which files are written.
#[derive(Clone)]
pub struct SpaceReserve {
    /// Free bytes when extraction started; negative = unknown (not guarded, as in Python).
    pub free_at_start: i128,
    pub min_free: i128,
    /// Re-reads the drive's free bytes (negative = unreadable).
    pub probe: Arc<dyn Fn() -> i128 + Send + Sync>,
}

pub struct Options<'a> {
    pub extract_dir: PathBuf,
    pub limit: i128,
    pub include_deleted: bool,
    pub priority_paths: Vec<String>,
    /// Called with the running stats every `progress_every` progress points (and never fails
    /// silently: an `Err` aborts the run so the caller can fall back to the Python engine).
    pub progress: ProgressFn<'a>,
    pub progress_every: u64,
    /// Worker threads for copying file data; 1 copies inline during the walk (no speculation).
    pub threads: usize,
    pub space: Option<SpaceReserve>,
    /// Selective extraction (empty by default = identical behavior to before this field existed):
    /// lowercase extensions, without the leading dot, whose files are never written to the output
    /// tree and never counted as errors (`Stats::skipped_files`/`skipped_bytes` instead). A row for
    /// every file, skipped or not, still comes from the separate catalog pass ([`crate::catalog]),
    /// whose own `Options` never sets this field.
    pub skip_extensions: HashSet<String>,
    /// With no Python engine to redo the image: a read refused for its size (corrupt metadata, see
    /// [`crate::ntfs::MAX_READ`]) costs that record only and is counted in `Stats::refused_reads`.
    pub count_refused_reads: bool,
}

/// Runs `body`, turning a panic into `Err("rapid-extract panicked: ...")`. pyo3 would raise a panic
/// as `pyo3_runtime.PanicException`, a `BaseException` an `except Exception` fallback lets
/// through; as an error the image is redone on the Python engine and the reason recorded.
pub fn catch_panic<T>(body: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)).unwrap_or_else(|payload| {
        let text = payload
            .downcast_ref::<&str>()
            .map(|text| (*text).to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_default();
        Err(format!("rapid-extract panicked: {text}"))
    })
}

/// The planning walk alone (no copies, no directories created): every file the full walk would
/// write, as a [`Job`] (its output path, stream and size), in walk order, plus every directory
/// it would create ([`OutputNames::dirs`], the root first, each one before any file below it).
/// [`crate::catalog`] reuses this so its file list, directory list and paths are exactly
/// `extract`'s, without writing anything.
/// [`plan`]'s result: every [`Job`], every planned directory ([`OutputNames::dirs`]), the
/// walk's stats and its name-collision report.
pub(crate) type Plan = (Vec<Job>, Vec<PathBuf>, Stats, Vec<Collision>);

pub(crate) fn plan<'a, M: Media>(ntfs: &'a Ntfs<M>, options: &Options<'a>) -> Result<Plan, String> {
    let names = OutputNames::new(&options.extract_dir, options.include_deleted, true);
    let mut walker = new_walker(
        ntfs,
        Box::new(|_| Ok(())),
        true,
        options.limit,
        options.progress_every,
        options.space.as_ref(),
        names,
        options.skip_extensions.clone(),
        options.count_refused_reads,
    );
    walker.check_paths = false;
    walk_all(&mut walker, ntfs, options)?;
    let jobs = walker.plan.take().unwrap_or_default();
    Ok((jobs, walker.names.dirs, walker.stats, walker.names.report))
}

/// What one `extract` call did, besides the stats.
pub struct Outcome {
    pub stats: Stats,
    /// Records written under a tagged name or not at all because their name was taken
    /// (`output_name_collisions`, the first [`crate::names::REPORT_LIMIT`]).
    pub collisions: Vec<Collision>,
    pub additional_renames: Vec<(u64, String, String)>,
    /// Files with bytes that were never written (`uninitialized_tails`, same limit).
    pub uninitialized: Vec<UninitializedTail>,
    pub walk_seconds: f64,
    pub copy_seconds: f64,
    /// Why the parallel plan could not be used, which made the walk run again sequentially (exact
    /// Python order of effects); `None` when no rerun happened.
    pub rerun_reason: Option<String>,
}

/// The body of `extract_e01_native` after `NTFS(reader)`: priority paths, the full tree walk,
/// then (optionally) the deleted-record sweep. `Err` means the run must not be trusted.
///
/// With `threads > 1` a first walk plans every side effect assuming each copy succeeds; the
/// copies then run in parallel and each one's outcome is recorded. If any failed, a second walk
/// replays the recorded outcomes in walk order, which yields exactly the sequential counters as
/// long as it plans the same side effects. Only when a failure moved a decision (a cap boundary,
/// say) or two planned names meet on the output drive does the walk run again sequentially,
/// after removing everything written.
pub fn extract<'a, M: Media>(
    ntfs: &'a Ntfs<M>,
    mut options: Options<'a>,
) -> Result<Outcome, String> {
    let (options_limit, options_every) = (options.limit, options.progress_every);
    let space = options.space.clone();
    let (extract_dir, include_deleted) = (options.extract_dir.clone(), options.include_deleted);
    let skip_extensions = options.skip_extensions.clone();
    let count_refused = options.count_refused_reads;
    let fresh = |progress: ProgressFn<'a>, planning: bool, known: HashMap<JobKey, JobOutcome>| {
        let mut walker = new_walker(
            ntfs,
            progress,
            planning,
            options_limit,
            options_every,
            space.as_ref(),
            OutputNames::new(&extract_dir, include_deleted, planning),
            skip_extensions.clone(),
            count_refused,
        );
        walker.known = known;
        walker
    };
    let started = Instant::now();
    let mut rerun_reason = None;
    if options.threads > 1 {
        let before = snapshot(&options.extract_dir);
        let progress = std::mem::replace(&mut options.progress, Box::new(|_| Ok(())));
        let mut planner = fresh(progress, true, HashMap::new());
        walk_all(&mut planner, ntfs, &options)?;
        let jobs = planner.plan.take().unwrap_or_default();
        let walk_seconds = started.elapsed().as_secs_f64();
        let copying = Instant::now();
        let executed = execute(
            ntfs,
            &planner.names.dirs,
            &jobs,
            options.threads,
            &planner.stats,
            &mut planner.progress,
            space.as_ref(),
            &before,
            options.count_refused_reads,
        )?;
        match executed {
            Err(collision) => rerun_reason = Some(collision),
            Ok((outcomes, refused_copies)) => {
                if let Some((bytes, time_restore_skips, short_files)) =
                    copied_totals(&jobs, &outcomes)
                {
                    planner.stats.bytes = bytes;
                    // Every planned file was written: the skips are the copies that kept their
                    // extraction time (the plan only counted records without times).
                    planner.stats.time_restore_skips = time_restore_skips;
                    planner.stats.short_files = short_files;
                    let copy_seconds = copying.elapsed().as_secs_f64();
                    return finish(planner, walk_seconds, copy_seconds, None);
                }
                let known: HashMap<JobKey, JobOutcome> = jobs
                    .iter()
                    .zip(&outcomes)
                    .map(|(job, outcome)| (job.key.clone(), *outcome))
                    .collect();
                let unique = known.len() == jobs.len();
                let progress = std::mem::replace(&mut planner.progress, Box::new(|_| Ok(())));
                let mut replay = fresh(progress, true, known);
                let replayed = if unique {
                    walk_all(&mut replay, ntfs, &options)
                } else {
                    Err("duplicate job keys".into())
                };
                let same_plan = replayed.is_ok()
                    && replay.names.dirs == planner.names.dirs
                    && replay.plan.as_ref().is_some_and(|again| {
                        again.len() == jobs.len()
                            && again.iter().zip(&jobs).all(|(a, b)| a.key == b.key)
                    });
                if same_plan {
                    replay.stats.refused_reads += refused_copies;
                    let copy_seconds = copying.elapsed().as_secs_f64();
                    return finish(replay, walk_seconds, copy_seconds, None);
                }
                rerun_reason = Some(match replayed {
                    Err(message) => message,
                    Ok(()) => "a failed copy changed the walk's later decisions".to_string(),
                });
                planner.progress = replay.progress;
            }
        }
        discard_new_paths(&options.extract_dir, &before);
        options.progress = planner.progress;
    }
    let sequential = Instant::now();
    let progress = std::mem::replace(&mut options.progress, Box::new(|_| Ok(())));
    let mut walker = fresh(progress, false, HashMap::new());
    walk_all(&mut walker, ntfs, &options)?;
    let walk_seconds = sequential.elapsed().as_secs_f64();
    finish(walker, walk_seconds, 0.0, rerun_reason)
}

/// Bytes written, files left without the record's times and files shorter than their record says;
/// `None` when a copy failed.
fn copied_totals(jobs: &[Job], outcomes: &[JobOutcome]) -> Option<(i128, i128, i128)> {
    jobs.iter()
        .zip(outcomes)
        .try_fold(
            (0, 0, 0),
            |(bytes, skips, short), (job, outcome)| match *outcome {
                JobOutcome::Copied(copied, restored) => Some((
                    bytes + copied,
                    skips + i128::from(!restored),
                    short + i128::from(copied < job.size),
                )),
                JobOutcome::ReadFailed => None,
            },
        )
}

/// Reports the last progress of a completed walk and takes its results.
fn finish<M: Media>(
    mut walker: Walker<'_, M>,
    walk_seconds: f64,
    copy_seconds: f64,
    rerun_reason: Option<String>,
) -> Result<Outcome, String> {
    walker.flush_progress().map_err(fatal_message)?;
    Ok(Outcome {
        stats: walker.stats,
        collisions: walker.names.report,
        additional_renames: walker.names.additional_renames,
        uninitialized: walker.names.uninitialized,
        walk_seconds,
        copy_seconds,
        rerun_reason,
    })
}

#[cfg(test)]
mod tests {
    use super::catch_panic;

    #[test]
    fn panics_become_errors() {
        let caught = catch_panic::<()>(|| panic!("index {} out of range", 7));
        assert_eq!(
            caught,
            Err("rapid-extract panicked: index 7 out of range".into())
        );
        assert_eq!(catch_panic(|| Ok::<_, String>(3)), Ok(3));
    }
}
