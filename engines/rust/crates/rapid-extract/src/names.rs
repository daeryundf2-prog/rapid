//! `_OutputNames` of `rapidtriage/core/e01_native.py`: every recovered record gets its own output
//! file or directory. Each one is an (output directory, MFT record) pair; when its name is taken
//! (two records whose names `safe_component` makes equal, or that the output drive folds together:
//! case, Unicode normalization, 8.3 aliases), the later record in walk order gets a tagged name
//! (`tagged_name`) instead of overwriting or merging into the first. A name is taken when another
//! record was given the same path in this run, or when the drive resolves the path to a file or
//! directory written for another record (checked before writing). A planning walk has no drive to
//! ask; the parallel copy checks that no two planned paths meet on the drive.

use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::fs;
use std::hash::{Hash, Hasher};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// On Windows without the system-wide long-path opt-in, `CreateDirectoryW` (`mkdir`) fails from
/// this length even through a `parents=True` chain: the kernel reserves room for an 8.3-style
/// child inside the directory being created (`MAX_PATH` 260, minus 12). Rust's std would not fail
/// here itself (it writes through a `\\?\` path once a component crosses this length), so
/// `OutputNames::directory` checks it explicitly to keep the two engines' output tree identical.
const DIR_PATH_FLOOR: usize = 248;
/// Equivalent floor for a file (`CreateFileW` / `os.open`): plain `MAX_PATH`.
pub const FILE_PATH_FLOOR: usize = 260;

/// Whether `path`, at or past `floor` characters, is a path Python's `mkdir`/`open` would refuse
/// on this Windows host (no system-wide long-path opt-in) where Rust's std would silently write
/// through a `\\?\` path; always `false` off Windows.
#[cfg(windows)]
pub fn windows_long_path_blocked(path: &Path, floor: usize) -> bool {
    use std::os::windows::ffi::OsStrExt;
    // raw-dylib: no import library needed for this ntdll export (Windows 10 1607+).
    #[link(name = "ntdll", kind = "raw-dylib")]
    extern "system" {
        fn RtlAreLongPathsEnabled() -> u8;
    }
    let full = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    if full.as_os_str().encode_wide().count() < floor {
        return false;
    }
    // SAFETY: takes no arguments and only reads the process's long-path setting.
    unsafe { RtlAreLongPathsEnabled() == 0 }
}

#[cfg(not(windows))]
pub fn windows_long_path_blocked(_path: &Path, _floor: usize) -> bool {
    false
}

/// The path as Windows compares names: each UTF-16 unit on its own, by the system's own table.
#[cfg(windows)]
fn folded_units(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "ntdll", kind = "raw-dylib")]
    extern "system" {
        fn RtlUpcaseUnicodeChar(unit: u16) -> u16;
    }
    // SAFETY: takes a number and returns one.
    path.as_os_str()
        .encode_wide()
        .map(|unit| unsafe { RtlUpcaseUnicodeChar(unit) })
        .collect()
}

#[cfg(not(windows))]
fn folded_units(path: &Path) -> Vec<u16> {
    path.to_string_lossy()
        .encode_utf16()
        .map(|unit| {
            let mut upper = char::from_u32(unit.into())
                .into_iter()
                .flat_map(char::to_uppercase);
            match (upper.next(), upper.next()) {
                (Some(one), None) => u16::try_from(one as u32).unwrap_or(unit),
                _ => unit,
            }
        })
        .collect()
}

/// The `OSError` Python's `mkdir`/`open` would raise for a path [`windows_long_path_blocked`]
/// refused; the caller counts it like any other creation failure.
fn long_path_error(path: &Path) -> io::Error {
    io::Error::other(format!(
        "windows-long-path: {} is longer than this system supports without long paths",
        std::path::absolute(path)
            .unwrap_or_else(|_| path.to_path_buf())
            .display()
    ))
}

/// Name of the deleted-record sweep folder below the extraction root.
pub const DELETED_SWEEP_DIR: &str = "_deleted_mft";
/// Names one record tries (the plain name, then tagged ones) before it is reported unresolved.
const ATTEMPTS: usize = 32;
/// Entries kept in the collision report; the stats count every collision.
pub const REPORT_LIMIT: usize = 1000;
/// Index of the extraction root in [`OutputNames`].
pub const ROOT: usize = 0;
/// Index of the deleted-record sweep folder in [`OutputNames`].
pub const DELETED_DIR: usize = 1;

/// A file on the output drive: (device, inode) on Unix; elsewhere the canonical path, which
/// Windows resolves from the opened file (the stored spelling of every component).
#[cfg(unix)]
pub type FileId = (u64, u64);
#[cfg(not(unix))]
pub type FileId = PathBuf;

/// The identity of `path` itself (symlinks not followed).
#[cfg(unix)]
pub fn path_id(path: &Path) -> io::Result<FileId> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path)?;
    Ok((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
pub fn path_id(path: &Path) -> io::Result<FileId> {
    fs::canonicalize(path)
}

/// The identity of what `path` resolves to (symlinks followed).
#[cfg(unix)]
pub fn target_id(path: &Path) -> io::Result<FileId> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::metadata(path)?;
    Ok((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
pub fn target_id(path: &Path) -> io::Result<FileId> {
    fs::canonicalize(path)
}

#[cfg(unix)]
pub fn opened_id(file: &fs::File, _path: &Path) -> io::Result<FileId> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    Ok((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
pub fn opened_id(_file: &fs::File, path: &Path) -> io::Result<FileId> {
    fs::canonicalize(path)
}

/// `_file_identity`: `None` where the drive reports none (inode 0).
#[cfg(unix)]
fn known(id: io::Result<FileId>) -> Option<FileId> {
    id.ok().filter(|id| id.1 != 0)
}

#[cfg(not(unix))]
fn known(id: io::Result<FileId>) -> Option<FileId> {
    id.ok()
}

/// `_tagged_name`: `base`, then `<stem>~mft<segment>[-<attempt>]<extension>` within 180
/// characters; the extension (up to 16 characters) is kept so parsers that select files by suffix
/// still see it.
pub fn tagged_name(base: &str, segment: Option<u64>, attempt: usize) -> String {
    if attempt == 0 {
        return base.to_string();
    }
    let mut tag = match segment {
        Some(segment) => format!("~mft{segment}"),
        None => "~mft".to_string(),
    };
    if attempt > 1 {
        tag.push_str(&format!("-{attempt}"));
    }
    let chars: Vec<char> = base.chars().collect();
    let extension = match chars.iter().rposition(|&c| c == '.') {
        Some(dot) if dot > 0 && chars.len() - dot <= 16 => chars.len() - dot,
        _ => 0,
    };
    let stem_end = chars.len() - extension;
    let keep = 180usize
        .saturating_sub(tag.chars().count() + extension)
        .max(1);
    let stem: String = chars[..stem_end].iter().take(keep).collect();
    let suffix: String = chars[stem_end..].iter().collect();
    format!("{stem}{tag}{suffix}")
}

/// One entry of the collision report (`output_name_collisions`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Collision {
    /// `renamed` (written under a tagged name) or `unresolved` (not written).
    pub status: &'static str,
    /// `file` or `directory`.
    pub kind: &'static str,
    /// Relative to the extraction root, `/`-separated; `None` when unresolved.
    pub output_path: Option<String>,
    pub source_name: String,
    /// Volume path of the record (`None` for deleted records, which have no directory).
    pub source_path: Option<String>,
    pub mft_segment: Option<u64>,
    pub mft_sequence: Option<u16>,
}

/// A file whose last bytes were never written (`uninitialized_tails`): the copy holds zeros there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UninitializedTail {
    pub source_name: String,
    /// Volume path of the record (`None` for deleted records, which have no directory).
    pub source_path: Option<String>,
    pub mft_segment: Option<u64>,
    pub mft_sequence: Option<u16>,
    pub size: i128,
    pub valid_data_length: i128,
}

/// `_OutputEntry`: one recovered file or directory.
struct Entry {
    parent: Option<u32>,
    sequence: Option<u16>,
    segment: Option<u64>,
    base: Box<str>,
    /// The record's own name, where `base` is not it.
    source_name: Option<Box<str>>,
    /// What only a directory, or a file already written, has: a volume holds millions of files.
    placed: Option<Box<Placed>>,
}

#[derive(Default)]
struct Placed {
    path: Option<PathBuf>,
    identity: Option<FileId>,
    /// Entries below this directory, by MFT segment.
    children: HashMap<u64, u32>,
}

impl Entry {
    fn new(parent: Option<usize>, base: &str) -> Self {
        Entry {
            parent: parent.map(index),
            sequence: None,
            segment: None,
            base: base.into(),
            source_name: None,
            placed: None,
        }
    }

    fn placed(&mut self) -> &mut Placed {
        self.placed.get_or_insert_default()
    }

    fn path(&self) -> Option<&PathBuf> {
        self.placed.as_ref()?.path.as_ref()
    }

    fn source_name(&self) -> &str {
        self.source_name.as_ref().unwrap_or(&self.base)
    }
}

/// An index into [`OutputNames::entries`]; an NTFS volume holds fewer records than that.
fn index(id: usize) -> u32 {
    u32::try_from(id).expect("fewer than 2^32 recovered records")
}

/// `_OutputNames`. Counters go to the caller's `renamed` / `unresolved` stats.
pub struct OutputNames {
    entries: Vec<Entry>,
    /// No drive: names are only checked against each other (the parallel copy's plan).
    planning: bool,
    root_made: bool,
    /// The owner of every name handed out, by [`OutputNames::key`]: a volume holds millions of paths.
    paths: HashMap<[u64; 2], u32>,
    /// Names that differ in case only are the same name, as on a Windows drive.
    folds_case: bool,
    live: HashMap<FileId, usize>,
    /// Directories handed out, in walk order (the root first).
    pub dirs: Vec<PathBuf>,
    pub report: Vec<Collision>,
    pub uninitialized: Vec<UninitializedTail>,
}

impl OutputNames {
    pub fn new(root: &Path, reserve_deleted_dir: bool, planning: bool) -> Self {
        let mut root_entry = Entry::new(None, "");
        root_entry.placed().path = Some(root.to_path_buf());
        let mut names = OutputNames {
            entries: vec![root_entry, Entry::new(Some(ROOT), DELETED_SWEEP_DIR)],
            planning,
            root_made: false,
            paths: HashMap::new(),
            folds_case: false,
            live: HashMap::new(),
            dirs: Vec::new(),
            report: Vec::new(),
            uninitialized: Vec::new(),
        };
        if reserve_deleted_dir {
            let key = names.key(&root.join(DELETED_SWEEP_DIR));
            names.paths.insert(key, index(DELETED_DIR));
        }
        names
    }

    /// Plan for a drive that opens one file by every spelling of its name: two records whose names
    /// differ in case only get two names, as [`OutputNames::taken`] finds on the drive itself.
    pub fn fold_case(&mut self) {
        let reserved = std::mem::take(&mut self.paths);
        self.folds_case = true;
        if !reserved.is_empty() {
            let root = self.entries[ROOT].path().cloned().unwrap_or_default();
            let key = self.key(&root.join(DELETED_SWEEP_DIR));
            self.paths.insert(key, index(DELETED_DIR));
        }
    }

    /// 128 bits of hash stand for a path; equal ones of two paths would only tag a name.
    fn key(&self, path: &Path) -> [u64; 2] {
        let folded = self.folds_case.then(|| folded_units(path));
        [0u8, 1].map(|half| {
            let mut hasher = DefaultHasher::new();
            half.hash(&mut hasher);
            match &folded {
                Some(units) => units.hash(&mut hasher),
                None => path.hash(&mut hasher),
            }
            hasher.finish()
        })
    }

    /// `_OutputEntry.child`: the entry of MFT record `segment` below directory `parent` (one per
    /// record, whatever name reached it).
    pub fn child(
        &mut self,
        parent: usize,
        base: String,
        segment: u64,
        sequence: u16,
        source_name: &str,
    ) -> usize {
        let id = self.entries.len();
        let known = self.entries[parent].placed().children.entry(segment);
        let found = *known.or_insert(index(id)) as usize;
        if found == id {
            self.entries.push(Entry {
                segment: Some(segment),
                sequence: Some(sequence),
                source_name: (source_name != base).then(|| source_name.into()),
                ..Entry::new(Some(parent), &base)
            });
        }
        found
    }

    pub fn parent(&self, id: usize) -> usize {
        self.entries[id]
            .parent
            .map_or(ROOT, |parent| parent as usize)
    }

    /// Volume path of entry `id`'s record (`None` for deleted records, which have no directory).
    fn source_path(&self, id: usize) -> Option<String> {
        let mut names = Vec::new();
        let mut at = id;
        while at != ROOT {
            if at == DELETED_DIR {
                return None;
            }
            names.push(self.entries[at].source_name());
            at = self.parent(at);
        }
        names.reverse();
        Some(names.join("/"))
    }

    pub fn base(&self, id: usize) -> &str {
        &self.entries[id].base
    }

    fn taken(&mut self, path: &Path, id: usize) -> bool {
        let key = self.key(path);
        match self.paths.get(&key) {
            Some(&owner) if owner as usize != id => return true,
            Some(_) => {}
            None => {
                self.paths.insert(key, index(id));
            }
        }
        if self.planning {
            return false;
        }
        match known(path_id(path)) {
            Some(identity) => self.live.get(&identity).is_some_and(|&owner| owner != id),
            None => false,
        }
    }

    fn claim(
        &mut self,
        id: usize,
        path: &Path,
        identity: Option<FileId>,
        kind: &'static str,
        attempt: usize,
        renamed: &mut i128,
    ) -> bool {
        if let Some(identity) = &identity {
            if self.live.get(identity).is_some_and(|&owner| owner != id) {
                return false;
            }
            // `FileId` is `Copy` on Unix only (a `PathBuf` elsewhere).
            #[allow(clippy::clone_on_copy)]
            self.live.insert(identity.clone(), id);
        }
        if !self.planning || kind == "directory" {
            let placed = self.entries[id].placed();
            placed.path = Some(path.to_path_buf());
            placed.identity = identity;
        }
        if attempt > 0 {
            *renamed += 1;
            self.record(id, kind, "renamed", Some(path));
        }
        true
    }

    fn record(&mut self, id: usize, kind: &'static str, status: &'static str, path: Option<&Path>) {
        if self.report.len() >= REPORT_LIMIT {
            return;
        }
        let root = self.entries[ROOT].path().cloned().unwrap_or_default();
        let output_path = path.map(|path| {
            path.strip_prefix(&root)
                .unwrap_or(path)
                .components()
                .map(|part| part.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/")
        });
        let entry = &self.entries[id];
        self.report.push(Collision {
            status,
            kind,
            output_path,
            source_name: entry.source_name().to_string(),
            source_path: self.source_path(id),
            mft_segment: entry.segment,
            mft_sequence: entry.sequence,
        });
    }

    /// File entry `id` was not written: no name was left for it or for its directory.
    pub fn unresolved(&mut self, id: usize, unresolved: &mut i128) {
        *unresolved += 1;
        self.record(id, "file", "unresolved", None);
    }

    /// `_OutputNames.uninitialized_tail`: file entry `id` was written with zeros behind `valid`.
    pub fn uninitialized_tail(&mut self, id: usize, size: i128, valid: i128) {
        if self.uninitialized.len() >= REPORT_LIMIT {
            return;
        }
        let entry = &self.entries[id];
        self.uninitialized.push(UninitializedTail {
            source_name: entry.source_name().to_string(),
            source_path: self.source_path(id),
            mft_segment: entry.segment,
            mft_sequence: entry.sequence,
            size,
            valid_data_length: valid,
        });
    }

    /// `_OutputNames.directory`: entry `id`'s output directory, created with its parents (not when
    /// planning); `Ok(None)` when no name is left. `Err` is a creation failure (a file in the
    /// folder before the run, say) the caller counts.
    pub fn directory(&mut self, id: usize, renamed: &mut i128) -> io::Result<Option<PathBuf>> {
        let Some(parent) = self.entries[id].parent else {
            let root = self.entries[id].path().cloned().unwrap_or_default();
            if !self.root_made {
                if windows_long_path_blocked(&root, DIR_PATH_FLOOR) {
                    return Err(long_path_error(&root));
                }
                if !self.planning {
                    fs::create_dir_all(&root)?;
                }
                self.root_made = true;
                self.dirs.push(root.clone());
            }
            return Ok(Some(root));
        };
        if let Some(path) = self.entries[id].path() {
            return Ok(Some(path.clone()));
        }
        let Some(parent_path) = self.directory(parent as usize, renamed)? else {
            return Ok(None);
        };
        for attempt in 0..ATTEMPTS {
            let name = tagged_name(&self.entries[id].base, self.entries[id].segment, attempt);
            let path = parent_path.join(name);
            if self.taken(&path, id) {
                continue;
            }
            if windows_long_path_blocked(&path, DIR_PATH_FLOOR) {
                return Err(long_path_error(&path));
            }
            let identity = if self.planning {
                None
            } else {
                match fs::create_dir(&path) {
                    Ok(()) => {}
                    // `mkdir(exist_ok=True)`: an existing directory (symlinks followed) is fine.
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists && path.is_dir() => {
                    }
                    Err(error) => return Err(error),
                }
                known(target_id(&path))
            };
            if self.claim(id, &path, identity, "directory", attempt, renamed) {
                self.dirs.push(path.clone());
                return Ok(Some(path));
            }
        }
        Ok(None)
    }

    /// The path planned for file entry `id` in `parent` (no drive); `None` when no name is left.
    pub fn plan_file(&mut self, id: usize, parent: &Path, renamed: &mut i128) -> Option<Arc<Path>> {
        for attempt in 0..ATTEMPTS {
            let path = parent.join(tagged_name(
                &self.entries[id].base,
                self.entries[id].segment,
                attempt,
            ));
            if !self.taken(&path, id) && self.claim(id, &path, None, "file", attempt, renamed) {
                return Some(path.into());
            }
        }
        None
    }

    /// `_OutputNames.create_file`: file entry `id`'s output file in `parent`, opened for writing
    /// and emptied; `Ok(None)` when no name is left. An `Err` leaves the entry at the name that
    /// could not be opened (see [`OutputNames::discard`]).
    pub fn create_file(
        &mut self,
        id: usize,
        parent: &Path,
        renamed: &mut i128,
    ) -> io::Result<Option<fs::File>> {
        for attempt in 0..ATTEMPTS {
            let path = parent.join(tagged_name(
                &self.entries[id].base,
                self.entries[id].segment,
                attempt,
            ));
            if self.taken(&path, id) {
                continue;
            }
            self.entries[id].placed().path = Some(path.clone());
            // Not truncated before the check: the path may reach another record's file.
            let file = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .open(&path)?;
            let identity = known(opened_id(&file, &path));
            if self.claim(id, &path, identity, "file", attempt, renamed) {
                file.set_len(0)?;
                return Ok(Some(file));
            }
        }
        Ok(None)
    }

    /// `_OutputNames.discard`: remove file entry `id`'s file after a failed copy; its name stays
    /// taken.
    pub fn discard(&mut self, id: usize) {
        if let Some(identity) = self.entries[id].placed().identity.take() {
            self.live.remove(&identity);
        }
        if let Some(path) = self.entries[id].path() {
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{tagged_name, OutputNames, ROOT};
    use std::path::Path;

    #[test]
    fn a_plan_for_windows_gives_names_that_differ_in_case_only_two_names() {
        for (folds, second) in [(false, "foo.txt"), (true, "foo~mft8.txt")] {
            let mut names = OutputNames::new(Path::new(""), true, true);
            if folds {
                names.fold_case();
            }
            let mut renamed = 0;
            let mut planned = Vec::new();
            for (segment, name) in [(7, "Foo.txt"), (8, "foo.txt"), (9, "보고서.txt")] {
                let id = names.child(ROOT, name.into(), segment, 1, name);
                planned.push(names.plan_file(id, Path::new(""), &mut renamed).unwrap());
            }
            let planned: Vec<_> = planned.iter().map(|path| path.to_str().unwrap()).collect();
            assert_eq!(planned, ["Foo.txt", second, "보고서.txt"]);
            assert_eq!(renamed, i128::from(folds));
        }
    }

    #[test]
    fn tagged_names_match_python() {
        assert_eq!(tagged_name("report.pdf", Some(42), 0), "report.pdf");
        assert_eq!(tagged_name("report.pdf", Some(42), 1), "report~mft42.pdf");
        assert_eq!(tagged_name("report.pdf", Some(42), 3), "report~mft42-3.pdf");
        assert_eq!(tagged_name(".profile", Some(7), 1), ".profile~mft7");
        assert_eq!(
            tagged_name("a.verylongextension1", Some(7), 1),
            "a.verylongextension1~mft7"
        );
        assert_eq!(tagged_name("_deleted_mft", None, 1), "_deleted_mft~mft");
        let long = "p".repeat(180);
        let tagged = tagged_name(&long, Some(205), 1);
        assert_eq!(tagged, format!("{}~mft205", "p".repeat(173)));
        let korean = format!("{}.hwp", "가".repeat(178));
        assert_eq!(
            tagged_name(&korean, Some(9), 2),
            format!("{}~mft9-2.hwp", "가".repeat(180 - 7 - 4))
        );
    }
}
