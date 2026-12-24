//! The walk over the volume: priority paths, the directory tree and the deleted-record sweep.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use super::component::safe_component;
use super::copy::{copy_into, restore_times};
use super::{Options, ProgressFn, SpaceReserve, Stats, SPACE_RESERVE_ERROR};
use crate::names::{OutputNames, DELETED_DIR, ROOT};
use crate::ntfs::{Media, Ntfs, Record, RecordTimes, Stream, Undecoded};

const MAX_DEPTH: u32 = 64;
const MAX_CONSECUTIVE_MISSING: u64 = 100_000;
// `_mft_record_count` asks the boot sector for `clusters_per_file_record`, which dissect's
// BOOT_SECTOR does not have; the AttributeError leaves its divisor at 1024 on every volume.
const RECORD_COUNT_DIVISOR: i128 = 1024;
// `ExtractSpaceGuard`: free space is re-read after this many files or bytes.
const SPACE_CHECK_EVERY_FILES: u64 = 256;
const SPACE_CHECK_EVERY_BYTES: i128 = 1 << 30;
// Headroom over the reserve (Python's estimate may lag the drive by up to one re-read interval),
// and the allocation unit each file is rounded up to.
pub(super) const SPACE_MARGIN: i128 = SPACE_CHECK_EVERY_BYTES;
const SPACE_BLOCK: i128 = 4096;
/// Files `Options::skip_extensions` never withholds, whatever their extension: the disk-backed
/// memory files that `rapidtriage.artifacts.memory`, `kakaotalk_residue_memory` and the
/// indicators/media collectors scan by walking the extracted output tree directly (not through
/// `collection_index`'s catalog-aware reads), so a catalog-only (unwritten) copy is invisible to
/// them. Keep in sync with `rapidtriage/core/e01_extract_engine.py:SELECTIVE_EXTRACT_NEVER_SKIP_NAMES`.
const NEVER_SKIP_NAMES: [&str; 3] = ["pagefile.sys", "hiberfil.sys", "swapfile.sys"];

struct SpaceState {
    reserve: SpaceReserve,
    /// Estimated free bytes above `min_free + SPACE_MARGIN`.
    left: i128,
    files: u64,
    bytes: i128,
}

/// A deferred file copy of the planning walk (`_dump_ntfs_record` past its checks), keyed by
/// (target, record). The directories it needs are [`OutputNames::dirs`].
pub(crate) struct Job {
    /// Its file entry in [`OutputNames`].
    pub(super) entry: usize,
    pub(crate) key: JobKey,
    pub(crate) stream: Stream,
    pub(crate) size: i128,
    pub(crate) times: Option<RecordTimes>,
}

pub(crate) type JobKey = (PathBuf, u64);

/// One step of a priority path: (name, MFT segment, sequence).
type Link = (String, u64, u16);

/// How a deferred copy went; a second planning walk replays these in walk order.
#[derive(Clone, Copy)]
pub(super) enum JobOutcome {
    Copied(Copied),
    ReadFailed,
}

/// What one successful copy did.
#[derive(Clone, Copy)]
pub(super) struct Copied {
    pub(super) bytes: i128,
    /// Whether the file got the record's times (`_restore_record_times`).
    pub(super) restored: bool,
    pub(super) undecoded: Undecoded,
}

/// What a Python `try` around the call site would see.
pub(super) enum Raised {
    /// An exception the surrounding `except Exception` counts (mkdir failure in `_dump_ntfs_record`).
    Counted,
    /// Abort the run (progress callback failure).
    Fatal(String),
}

pub struct Walker<'a, M: Media> {
    ntfs: &'a Ntfs<M>,
    pub stats: Stats,
    done: HashSet<u64>,
    pub(super) progress: ProgressFn<'a>,
    progress_every: u64,
    pending: u64,
    pub(super) plan: Option<Vec<Job>>,
    pub(super) known: HashMap<JobKey, JobOutcome>,
    space: Option<SpaceState>,
    pub(super) names: OutputNames,
    /// Whether an output path Python could not write fails the walk; off for the catalog,
    /// which never writes the paths it computes.
    pub(super) check_paths: bool,
    skip_extensions: HashSet<String>,
    /// [`Options::count_refused_reads`].
    count_refused: bool,
}

impl<'a, M: Media> Walker<'a, M> {
    /// `ExtractSpaceGuard.allows`, except that a file the reserve cannot take aborts the run. A
    /// planning walk writes nothing, so it only counts down the estimate from the start value.
    fn reserve_space(&mut self, size: i128) -> Result<(), String> {
        let planning = self.plan.is_some();
        let Some(space) = self.space.as_mut() else {
            return Ok(());
        };
        let need = (size.max(0) + SPACE_BLOCK - 1) / SPACE_BLOCK * SPACE_BLOCK;
        if !planning
            && (space.files >= SPACE_CHECK_EVERY_FILES
                || space.bytes >= SPACE_CHECK_EVERY_BYTES
                || space.left < need)
        {
            let free = (space.reserve.probe)();
            if free >= 0 {
                space.left = free - space.reserve.min_free - SPACE_MARGIN;
            }
            space.files = 0;
            space.bytes = 0;
        }
        if space.left < need {
            return Err(format!(
                "{SPACE_RESERVE_ERROR}: writing {size} more bytes would bring the output drive within \
                 {} bytes (plus a {SPACE_MARGIN}-byte margin) of its free-space reserve",
                space.reserve.min_free
            ));
        }
        space.files += 1;
        space.bytes += need;
        space.left -= need;
        Ok(())
    }

    fn on_progress(&mut self) -> Result<(), Raised> {
        if self.plan.is_some() {
            return Ok(());
        }
        self.pending += 1;
        if self.pending >= self.progress_every {
            self.flush_progress()?;
        }
        Ok(())
    }

    pub(super) fn flush_progress(&mut self) -> Result<(), Raised> {
        self.pending = 0;
        (self.progress)(&self.stats).map_err(Raised::Fatal)
    }

    /// Whether selective extraction keeps the entry's file out of the output tree.
    fn withheld(&self, entry: usize) -> bool {
        if self.skip_extensions.is_empty() {
            return false;
        }
        let base_name = self.names.base(entry).to_lowercase();
        !NEVER_SKIP_NAMES.contains(&base_name.as_str())
            && Path::new(&base_name).extension().is_some_and(|ext| {
                self.skip_extensions
                    .contains(ext.to_string_lossy().as_ref())
            })
    }

    fn count_unresolved(&mut self, entry: usize) {
        self.names
            .unresolved(entry, &mut self.stats.name_collisions_unresolved);
        self.stats.errors += 1;
    }

    /// `entry` was written: notes the bytes behind its valid data length, if any.
    fn count_uninitialized(&mut self, entry: usize, size: i128, valid: i128) {
        if valid < size {
            self.stats.uninitialized_tail_files += 1;
            self.names.uninitialized_tail(entry, size, valid);
        }
    }

    /// Counts the copy of file `entry`: its bytes, its times and what of it is missing.
    pub(super) fn count_copied(&mut self, entry: usize, size: i128, copied: Copied) {
        self.stats.bytes += copied.bytes;
        self.stats.short_files += i128::from(copied.bytes < size);
        self.stats.time_restore_skips += i128::from(!copied.restored);
        if copied.undecoded.bytes != 0 {
            self.stats.undecoded_compressed_files += 1;
            self.names
                .undecoded_compressed(entry, size, copied.undecoded);
        }
    }

    /// Adds `job` to the plan and counts it as its known outcome.
    fn plan_job(&mut self, job: Job) {
        // Not run yet: planned as copied, with the times restored when the record has them.
        let known = self.known.get(&job.key).copied();
        if !matches!(known, Some(JobOutcome::ReadFailed)) {
            self.count_uninitialized(job.entry, job.size, job.stream.valid);
        }
        match known {
            None => {
                self.stats.files += 1;
                self.stats.time_restore_skips += i128::from(job.times.is_none());
            }
            Some(JobOutcome::Copied(copied)) => {
                self.stats.files += 1;
                self.count_copied(job.entry, job.size, copied);
            }
            Some(JobOutcome::ReadFailed) => self.stats.errors += 1,
        }
        if let Some(plan) = self.plan.as_mut() {
            plan.push(job);
        }
    }

    /// The `except Exception` around one entry: a counted failure lets the walk go on.
    fn settle(&mut self, outcome: Result<(), Raised>) -> Result<(), String> {
        match outcome {
            Ok(()) => Ok(()),
            Err(Raised::Counted) => {
                self.stats.errors += 1;
                Ok(())
            }
            Err(Raised::Fatal(message)) => Err(message),
        }
    }

    /// `_dump_ntfs_record`.
    fn dump(&mut self, record: &Record, entry: usize) -> Result<(), Raised> {
        let size = match self.ntfs.data_size(record) {
            Ok(size) => size,
            Err(_) => {
                self.stats.errors += 1;
                return Ok(());
            }
        };
        if self.withheld(entry) {
            self.stats.skipped_files += 1;
            self.stats.skipped_bytes += size;
            return Ok(());
        }
        self.reserve_space(size).map_err(Raised::Fatal)?;
        let parent = self
            .names
            .directory(
                self.names.parent(entry),
                &mut self.stats.name_collision_renames,
            )
            .map_err(|_| Raised::Counted)?;
        let Some(parent) = parent else {
            self.count_unresolved(entry);
            return Ok(());
        };
        if self.check_paths {
            check_output_path(&parent.join(self.names.base(entry))).map_err(|_| Raised::Counted)?;
        }
        let stream = match self.ntfs.data_stream(record) {
            Ok(stream) => stream,
            Err(_) => {
                self.stats.errors += 1;
                return Ok(());
            }
        };
        let times = self.ntfs.record_times(record);
        if self.plan.is_some() {
            let planned =
                self.names
                    .plan_file(entry, &parent, &mut self.stats.name_collision_renames);
            let Some(path) = planned else {
                self.count_unresolved(entry);
                return Ok(());
            };
            let job = Job {
                entry,
                key: (path, record.segment),
                stream,
                size,
                times,
            };
            self.plan_job(job);
            return Ok(());
        }
        let created =
            self.names
                .create_file(entry, &parent, &mut self.stats.name_collision_renames);
        let copied = match created {
            Ok(Some(mut file)) => {
                copy_into(&stream, size, &mut file, &mut *self.ntfs.vol.borrow_mut()).map(
                    |(bytes, undecoded)| Copied {
                        bytes,
                        restored: restore_times(&file, times),
                        undecoded,
                    },
                )
            }
            Ok(None) => {
                self.count_unresolved(entry);
                return Ok(());
            }
            Err(error) => Err(error.to_string()),
        };
        match copied {
            Ok(copied) => {
                self.stats.files += 1;
                self.count_copied(entry, size, copied);
                self.count_uninitialized(entry, size, stream.valid);
            }
            Err(_) => {
                self.stats.errors += 1;
                self.names.discard(entry);
            }
        }
        Ok(())
    }

    fn check_refused(&self) -> Result<(), String> {
        if self.count_refused {
            return Ok(());
        }
        self.ntfs.check_refused()
    }

    /// `_walk_ntfs_dir`. `done` holds the segments the priority pass recovered; only that pass
    /// records into it (`record_done`), so the full walk recovers every path of a hard-linked file.
    fn walk_dir(
        &mut self,
        node: &Record,
        out_dir: usize,
        depth: u32,
        limit: i128,
        record_done: bool,
    ) -> Result<(), String> {
        if depth > MAX_DEPTH {
            self.stats.depth_skips += 1;
            return Ok(());
        }
        // Win32/POSIX entries first, deduplicated on the record segment: each record is extracted
        // once under its long name (a DOS 8.3 alias counted in alias_skips), and records that
        // only have a DOS name are still recovered. Each entry is followed by its own reference.
        let (preferred, dos) = match self.ntfs.directory_entries(node) {
            Ok(entries) => entries,
            Err(_) => {
                self.stats.errors += 1;
                return Ok(());
            }
        };
        let mut seen_segments: HashSet<u64> = HashSet::new();
        for listed in preferred.iter().chain(dos.iter()) {
            self.check_refused()?;
            let name = &listed.name;
            if name == "." || name == ".." {
                continue;
            }
            let record = match self.ntfs.mft_record(listed.segment) {
                Ok(record) => record,
                Err(_) => {
                    self.stats.errors += 1;
                    continue;
                }
            };
            let segment = record.segment;
            if !seen_segments.insert(segment) {
                self.stats.alias_skips += 1;
                continue;
            }
            let base = safe_component(name);
            let target = self
                .names
                .child(out_dir, base, record.segment, record.sequence, name);
            let outcome = (|| -> Result<(), Raised> {
                if record.is_dir() {
                    self.walk_dir(&record, target, depth + 1, limit, record_done)
                        .map_err(Raised::Fatal)?;
                } else {
                    if self.done.contains(&segment) {
                        return Ok(());
                    }
                    if self.stats.files >= limit {
                        self.stats.truncated += 1;
                        return self.on_progress();
                    }
                    self.dump(&record, target)?;
                    if record_done {
                        self.done.insert(segment);
                    }
                    self.on_progress()?;
                }
                Ok(())
            })();
            self.settle(outcome)?;
        }
        Ok(())
    }

    /// `_priority_targets`: below `root`, for one pattern, each target record with the chain of
    /// (name, MFT segment, sequence) that leads to it. A named part is looked up case-insensitively,
    /// as Windows resolves it; `*` follows every Win32/POSIX entry by its MFT reference.
    fn priority_targets(&self, root: Record, pattern: &str) -> Vec<(Vec<Link>, Record)> {
        let mut found: Vec<(Vec<Link>, Record)> = vec![(Vec::new(), root)];
        for part in pattern.split('/') {
            let mut next = Vec::new();
            for (chain, node) in &found {
                let children: Vec<(String, Option<u64>)> = if part == "*" {
                    match self.ntfs.directory_entries(node) {
                        Ok((preferred, _)) => preferred
                            .into_iter()
                            .filter(|e| e.name != "." && e.name != "..")
                            .map(|e| (e.name, Some(e.segment)))
                            .collect(),
                        Err(_) => continue,
                    }
                } else {
                    vec![(part.to_string(), None)]
                };
                for (name, segment) in children {
                    let resolved = match segment {
                        Some(segment) => self.ntfs.mft_record(segment),
                        None => self.ntfs.get_path(node, &name),
                    };
                    let Ok(child) = resolved else {
                        continue;
                    };
                    if part == "*" && !child.is_dir() {
                        continue;
                    }
                    let mut longer = chain.clone();
                    longer.push((name, child.segment, child.sequence));
                    next.push((longer, child));
                }
            }
            found = next;
        }
        found
    }

    /// `_recover_priority_paths`: exempt from the file cap (the files count toward it, so the tree
    /// walk gets what is left); only the free-space reserve stops them.
    fn recover_priority(&mut self, patterns: &[String]) -> Result<(), String> {
        for pattern in patterns {
            let root = root_record(self.ntfs)?;
            for (chain, record) in self.priority_targets(root, pattern) {
                self.check_refused()?;
                let mut target = ROOT;
                for (name, segment, sequence) in &chain {
                    target =
                        self.names
                            .child(target, safe_component(name), *segment, *sequence, name);
                }
                let record = &record;
                let outcome = (|| -> Result<(), Raised> {
                    if record.is_dir() {
                        self.walk_dir(record, target, 0, i128::MAX, true)
                            .map_err(Raised::Fatal)?;
                    } else {
                        let segment = record.segment;
                        if self.done.contains(&segment) {
                            return Ok(());
                        }
                        self.dump(record, target)?;
                        self.done.insert(segment);
                        self.on_progress()?;
                    }
                    Ok(())
                })();
                self.settle(outcome)?;
            }
        }
        Ok(())
    }

    /// `_sweep_deleted_mft_records`.
    fn sweep_deleted(&mut self, extract_dir: &Path) -> Result<(), String> {
        let total = self.ntfs.mft_size().div_euclid(RECORD_COUNT_DIVISOR).max(0) as u64;
        let deleted_dir = extract_dir.join(crate::names::DELETED_SWEEP_DIR);
        let mut consecutive_missing: u64 = 0;
        for index in 0..total {
            self.check_refused()?;
            let record = match self.ntfs.mft_record(index) {
                Ok(record) => record,
                Err(_) => {
                    consecutive_missing += 1;
                    if consecutive_missing > MAX_CONSECUTIVE_MISSING && index > 16 {
                        break;
                    }
                    continue;
                }
            };
            consecutive_missing = 0;
            if record.is_dir() || record.flags & 0x01 != 0 {
                continue;
            }
            let filename = match self.ntfs.filename(&record) {
                Ok(Some(name)) if !name.is_empty() => name,
                Ok(_) => format!("record-{index}"),
                Err(_) => continue,
            };
            if self.stats.deleted_files + self.stats.deleted_read_errors >= self.stats.file_limit {
                self.stats.truncated += 1;
                self.on_progress().map_err(fatal_message)?;
                continue;
            }
            let base = format!("{index}-{}", safe_component(&filename));
            let target = self.names.child(
                DELETED_DIR,
                base,
                record.segment,
                record.sequence,
                &filename,
            );
            let (before_files, before_errors) = (self.stats.files, self.stats.errors);
            match self.dump(&record, target) {
                Ok(()) => {}
                Err(Raised::Counted) => {
                    return Err(format!(
                        "cannot create {} for a deleted record",
                        deleted_dir.display()
                    ));
                }
                Err(Raised::Fatal(message)) => return Err(message),
            }
            if self.stats.files != before_files {
                self.stats.deleted_files += 1;
            } else if self.stats.errors != before_errors {
                self.stats.deleted_read_errors += 1;
            }
            self.on_progress().map_err(fatal_message)?;
        }
        Ok(())
    }
}

pub(super) fn fatal_message(raised: Raised) -> String {
    match raised {
        Raised::Fatal(message) => message,
        Raised::Counted => "unexpected counted error".into(),
    }
}

/// Counts `_dump_ntfs_record`'s `open` failure like any other (`errors`, no file written, the
/// walk goes on to the next entry): on Windows without the system-wide long-path opt-in, Python's
/// `open` fails from `MAX_PATH` where Rust's std silently writes through a `\\?\` path. The
/// directory side of the same gap (`mkdir` from 248 characters) is `OutputNames::directory`'s own
/// check, so the output tree never gains a directory Python would not have created either.
fn check_output_path(path: &Path) -> Result<(), String> {
    if crate::names::windows_long_path_blocked(path, crate::names::FILE_PATH_FLOOR) {
        let full = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        return Err(format!(
            "windows-long-path: {} is longer than this system supports without long paths",
            full.display()
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn new_walker<'a, M: Media>(
    ntfs: &'a Ntfs<M>,
    progress: ProgressFn<'a>,
    planning: bool,
    limit: i128,
    every: u64,
    space: Option<&SpaceReserve>,
    names: OutputNames,
    skip_extensions: HashSet<String>,
    count_refused: bool,
) -> Walker<'a, M> {
    Walker {
        ntfs,
        stats: Stats {
            file_limit: limit,
            ..Stats::default()
        },
        done: HashSet::new(),
        progress,
        progress_every: every.max(1),
        pending: 0,
        plan: planning.then(Vec::new),
        known: HashMap::new(),
        space: space
            .filter(|reserve| reserve.free_at_start >= 0)
            .map(|reserve| SpaceState {
                left: reserve.free_at_start - reserve.min_free - SPACE_MARGIN,
                reserve: reserve.clone(),
                files: 0,
                bytes: 0,
            }),
        names,
        check_paths: true,
        skip_extensions,
        count_refused,
    }
}

fn root_record<M: Media>(ntfs: &Ntfs<M>) -> Result<Record, String> {
    ntfs.mft_record(5)
        .map_err(|message| format!("root record unreadable: {message}"))
}

pub(super) fn walk_all<M: Media>(
    walker: &mut Walker<'_, M>,
    ntfs: &Ntfs<M>,
    options: &Options<'_>,
) -> Result<(), String> {
    let refused_before = ntfs.refused_count();
    let root = root_record(ntfs)?;
    walker.recover_priority(&options.priority_paths)?;
    let limit = walker.stats.file_limit;
    walker.walk_dir(&root, ROOT, 0, limit, false)?;
    if options.include_deleted {
        walker.sweep_deleted(&options.extract_dir)?;
    }
    // A read refused late in the walk (the last directory's listing, say) still fails the run.
    walker.stats.refused_reads += i128::from(ntfs.refused_count() - refused_before);
    walker.check_refused()
}
