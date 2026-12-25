//! Read-only, partition-relative NTFS access for regular image files.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::path::Path;
use std::sync::{Arc, Mutex};

use rapid_ntfs::namespace::{file_slot, reparse_tag, FileSlot, ReparseHeader};

use crate::ntfs::{Media, Ntfs, Res, Undecoded, VolRead, Volume};

const CHUNK: usize = 1024 * 1024;
pub const MAX_FILE_READ: usize = 8 * CHUNK;
const SEGMENT: u64 = 0xffff_ffff_ffff;
const REPARSE_TAG_NAME_SURROGATE: u32 = 0x2000_0000;
pub type Ranges = Vec<(u64, u64)>;
type ReadLog = Arc<Mutex<BTreeMap<u64, u64>>>;
pub type Audited<T> = Result<(T, Ranges), (String, Ranges)>;

fn io_message(error: std::io::Error) -> String {
    #[cfg(windows)]
    if let Some(code) = error.raw_os_error() {
        let category = match code as u32 {
            32 | 33 => Some("sharing-violation"),
            5 => Some("access-denied"),
            0x80310000 => Some("bitlocker-locked"),
            _ => None,
        };
        if let Some(category) = category {
            return format!("{category}: {error}");
        }
    }
    error.to_string()
}

struct Image {
    file: File,
    size: u64,
    // Union of actual reads in physical image coordinates; values are exclusive end offsets.
    ranges: ReadLog,
}

impl Image {
    fn open(path: &Path, ranges: ReadLog) -> Res<Self> {
        #[cfg(windows)]
        validate_windows_path(path)?;
        let regular = "expected a regular offline NTFS volume image";
        if !fs::symlink_metadata(path).map_err(io_message)?.is_file() {
            return Err(regular.into());
        }
        let file = File::open(path).map_err(io_message)?;
        let meta = file.metadata().map_err(io_message)?;
        if !meta.is_file() || meta.len() < 512 {
            return Err(regular.into());
        }
        Ok(Self {
            file,
            size: meta.len(),
            ranges,
        })
    }

    fn record_range(&self, start: u64, end: u64) -> Res<()> {
        let mut ranges = self.ranges.lock().map_err(|e| e.to_string())?;
        let (mut start, mut end) = (start, end);
        if let Some((&lo, &hi)) = ranges.range(..=start).next_back() {
            if hi >= start {
                start = lo;
                end = end.max(hi);
                ranges.remove(&lo);
            }
        }
        while let Some((&lo, &hi)) = ranges.range(start..=end).next() {
            end = end.max(hi);
            ranges.remove(&lo);
        }
        ranges.insert(start, end);
        Ok(())
    }
}

#[cfg(windows)]
fn validate_windows_path(path: &Path) -> Res<()> {
    use std::os::windows::fs::MetadataExt;
    use std::path::{Component, Prefix};
    for component in path.components() {
        match component {
            Component::Prefix(p) if !matches!(p.kind(), Prefix::Disk(_)) => {
                return Err("expected a local regular image path".into())
            }
            Component::Normal(name) => {
                let name = name.to_string_lossy();
                if name.contains(':') || crate::extract::is_windows_device_name(&name) {
                    return Err("device and stream paths cannot name an image".into());
                }
            }
            _ => {}
        }
    }
    for ancestor in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        let meta = fs::symlink_metadata(ancestor).map_err(io_message)?;
        if meta.file_attributes() & 0x400 != 0 {
            return Err("reparse points cannot name an image".into());
        }
    }
    Ok(())
}

impl Media for Image {
    fn read_at(&self, offset: u64, len: usize) -> Res<Vec<u8>> {
        let len = (len as u64).min(self.size.saturating_sub(offset)) as usize;
        let mut buf = vec![0; len];
        let mut done = 0;
        while done < len {
            let position = offset + done as u64;
            #[cfg(unix)]
            let read = std::os::unix::fs::FileExt::read_at(&self.file, &mut buf[done..], position);
            #[cfg(windows)]
            let read =
                std::os::windows::fs::FileExt::seek_read(&self.file, &mut buf[done..], position);
            match read {
                Ok(0) => return Err("image truncated during read".into()),
                Ok(n) => {
                    self.record_range(position, position + n as u64)?;
                    done += n;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(io_message(e)),
            }
        }
        Ok(buf)
    }
}

/// Collect actual physical reads for this operation, including reads before an error.
fn audited<T>(log: &ReadLog, operation: impl FnOnce() -> Res<T>) -> Audited<T> {
    let result = crate::extract::catch_panic(operation);
    let mut recorded = log.lock().unwrap_or_else(|e| e.into_inner());
    let ranges = std::mem::take(&mut *recorded)
        .into_iter()
        .map(|(lo, hi)| (lo, hi - lo))
        .collect();
    match result {
        Ok(value) => Ok((value, ranges)),
        Err(message) => Err((message, ranges)),
    }
}

fn component(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains([':', '/', '\\', '\0'])
}

fn listed_component(name: Result<String, Vec<u8>>) -> String {
    const ESCAPE: &str = "~ntfs~";
    match name {
        Ok(name) if component(&name) && !name.starts_with(ESCAPE) => name,
        // Escaping literal prefixes makes every listed component reversible.
        Ok(name) => format!("{ESCAPE}{}", rapid_ntfs::bytes::hex(name.as_bytes())),
        // A name with an unpaired surrogate has no UTF-8 spelling. Its marker is not a hex
        // digit, so it never matches the UTF-8 escape of any other name.
        Err(utf16le) => format!("{ESCAPE}utf16le-{}", rapid_ntfs::bytes::hex(&utf16le)),
    }
}

#[derive(Clone, Copy)]
struct IndexedFile {
    reference: u64,
    reparse_tag: Option<u32>,
    size: Option<u64>,
    last_write_ticks: Option<u64>,
}

/// Every allocated base record's slot, with the names and reparse header of its extension records.
fn read_slots(ntfs: &Ntfs<Image>) -> Res<HashMap<u64, FileSlot>> {
    let record_size = usize::try_from(ntfs.record_size).map_err(|_| "invalid MFT record size")?;
    let size = ntfs.mft_size();
    if !(512..=CHUNK).contains(&record_size)
        || !record_size.is_power_of_two()
        || size <= 0
        || size % ntfs.record_size != 0
        || size > i128::from(ntfs.vol.borrow().size())
    {
        return Err("invalid MFT geometry".into());
    }
    let mut base = HashMap::<u64, FileSlot>::new();
    let mut extensions = Vec::new();
    let mut offset = 0;
    while offset < size {
        let length = (CHUNK as i128).min(size - offset);
        let raw = ntfs.mft.read(&mut *ntfs.vol.borrow_mut(), offset, length)?;
        if raw.len() as i128 != length {
            return Err("short MFT read".into());
        }
        for (i, record) in raw.chunks_exact(record_size).enumerate() {
            let number = (offset / ntfs.record_size) as u64 + i as u64;
            if number < 24 && number != 5 {
                continue;
            }
            let Some(slot) =
                file_slot(record, number).map_err(|e| format!("MFT slot {number}: {e}"))?
            else {
                continue;
            };
            if slot.base == 0 {
                base.insert(slot.reference, slot);
            } else {
                extensions.push(slot);
            }
        }
        offset += length;
    }
    for ext in extensions {
        if let Some(slot) = base.get_mut(&ext.base) {
            slot.names.extend(ext.names);
            slot.reparse |= ext.reparse;
            if let Some(header) = ext.reparse_header {
                if slot.reparse_header.replace(header).is_some() {
                    return Err("duplicate reparse header across MFT records".into());
                }
            }
        }
    }
    Ok(base)
}

/// The reparse tag of a slot, read from the image when its attribute is nonresident.
fn slot_reparse_tag(ntfs: &Ntfs<Image>, slot: &FileSlot) -> Res<Option<u32>> {
    Ok(match slot.reparse_header {
        Some(ReparseHeader::Resident(tag)) => Some(tag),
        Some(ReparseHeader::Nonresident {
            first_cluster,
            size,
        }) => {
            let cluster = u64::try_from(ntfs.cluster_size).map_err(|_| "invalid cluster size")?;
            let mut vol = ntfs.vol.borrow_mut();
            if cluster < 8 || first_cluster >= vol.size() / cluster {
                return Err("reparse header outside image".into());
            }
            let header = vol.read(i128::from(first_cluster * cluster), 8)?;
            Some(reparse_tag(&header, size)?)
        }
        None if slot.reparse => Some(0), // Unclassified, as in the ordinary walk.
        None => None,
    })
}

fn inventory(ntfs: &Ntfs<Image>) -> Res<BTreeMap<String, IndexedFile>> {
    let base = read_slots(ntfs)?;
    let root = ntfs.mft_record(5)?;
    let root_ref = 5 | ((root.sequence as u64) << 48);
    if !base
        .get(&root_ref)
        .is_some_and(|s| s.directory && !s.reparse)
    {
        return Err("invalid MFT root".into());
    }
    // An edge is reachable only when its 64-bit parent reference matches a reachable directory.
    // This also excludes orphan records and files below junctions.
    let mut children = Children::new();
    for (_, slot) in base {
        if slot.reference == root_ref || (slot.reparse && slot.directory) {
            continue;
        }
        let tag = slot_reparse_tag(ntfs, &slot)?;
        if tag.is_some_and(|t| t == 0 || t & REPARSE_TAG_NAME_SURROGATE != 0) {
            continue;
        }
        let size = if slot.has_attribute_list && !slot.directory {
            // A damaged extent list leaves the names available for inspection, but
            // cannot supply a trustworthy row for a metadata fingerprint.
            ntfs.mft_record(slot.reference & SEGMENT)
                .and_then(|record| ntfs.image_attribute_list_size(&record))
                .ok()
        } else {
            slot.unnamed_size
        };
        let file = IndexedFile {
            reference: slot.reference,
            reparse_tag: tag,
            size,
            last_write_ticks: slot.last_write_ticks,
        };
        // A DOS name is an alias only when the assembled record has another namespace.
        let only_dos = slot.names.iter().all(|link| link.dos);
        for link in slot.names {
            if only_dos || !link.dos {
                children.entry(link.parent).or_default().push((
                    listed_component(link.name),
                    file,
                    slot.directory,
                ));
            }
        }
    }
    reachable_files(children, root_ref)
}

type Children = HashMap<u64, Vec<(String, IndexedFile, bool)>>;

/// The files below the root by relative path, following each directory's reference.
fn reachable_files(mut children: Children, root_ref: u64) -> Res<BTreeMap<String, IndexedFile>> {
    let mut files = BTreeMap::new();
    let mut visited = HashSet::new();
    let mut queue = vec![(String::new(), root_ref)];
    while let Some((prefix, directory)) = queue.pop() {
        if !visited.insert(directory) {
            return Err("cycle or duplicate directory in MFT".into());
        }
        let mut names = HashSet::new();
        for (name, file, is_dir) in children.remove(&directory).unwrap_or_default() {
            let path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if !names.insert(name) {
                return Err(format!("ambiguous MFT path: {path}"));
            }
            if is_dir {
                queue.push((path, file.reference));
            } else {
                files.insert(path, file);
            }
        }
    }
    Ok(files)
}

/// An index is scoped to one open, immutable acquired image. All subsequent path
/// lookups reuse the allocated namespace built when the image was opened.
pub struct ImageIndex {
    ntfs: Ntfs<Image>,
    files: BTreeMap<String, IndexedFile>,
    log: ReadLog,
}

impl ImageIndex {
    fn build(path: &Path, log: &ReadLog) -> Res<Self> {
        let image = Image::open(path, log.clone())?;
        if image.read_at(3, 8)? == b"-FVE-FS-" {
            return Err("bitlocker-encrypted: image contains a BitLocker volume".into());
        }
        let size = image.size;
        let ntfs = Ntfs::open_image(Volume::new(image, 0, size))?;
        let files = inventory(&ntfs)?;
        Ok(Self {
            ntfs,
            files,
            log: log.clone(),
        })
    }

    pub fn open(path: &Path) -> Audited<Self> {
        let log = ReadLog::default();
        audited(&log, || Self::build(path, &log))
    }

    pub fn list_files(&self) -> Vec<String> {
        self.files.keys().cloned().collect()
    }

    pub fn list_reparse_tags(&self) -> BTreeMap<String, u32> {
        self.files
            .iter()
            .filter_map(|(path, file)| file.reparse_tag.map(|tag| (path.clone(), tag)))
            .collect()
    }

    /// Fingerprint fields in the same path order as list_files, without any further image IO.
    pub fn list_metadata(&self) -> Res<Vec<(String, u64, i128)>> {
        self.files
            .iter()
            .map(|(path, file)| {
                let size = file
                    .size
                    .ok_or_else(|| format!("unresolved unnamed stream size: {path}"))?;
                let ticks = file
                    .last_write_ticks
                    .ok_or_else(|| format!("missing last-write time: {path}"))?;
                let mtime_ns = (i128::from(ticks) - 116_444_736_000_000_000) * 100;
                Ok((path.clone(), size, mtime_ns))
            })
            .collect()
    }

    pub fn read(&mut self, relative_path: &str, offset: u64, length: usize) -> Audited<Vec<u8>> {
        audited(&self.log, || {
            validate_query(relative_path, length)?;
            self.read_file(relative_path, offset, length)
        })
    }

    fn read_file(&self, relative_path: &str, offset: u64, length: usize) -> Res<Vec<u8>> {
        let ntfs = &self.ntfs;
        let file = self
            .files
            .get(relative_path)
            .ok_or("file absent from allocated namespace")?;
        if let Some(tag) = file.reparse_tag {
            return Err(format!(
                "logical content unavailable for reparse tag 0x{tag:08x}"
            ));
        }
        let reference = file.reference;
        let record = ntfs.mft_record(reference & SEGMENT)?;
        if record.flags & 3 != 1 || u64::from(record.sequence) != reference >> 48 {
            return Err("MFT reference changed".into());
        }
        let (stream, initialized) = ntfs.image_data_stream(&record)?;
        let offset = i128::from(offset);
        let requested = (stream.size - offset).clamp(0, length as i128);
        let valid = (initialized - offset).clamp(0, requested);
        let mut vol = ntfs.vol.borrow_mut();
        *vol.undecoded() = Undecoded::default();
        let mut bytes = stream.read(&mut *vol, offset, valid)?;
        if vol.undecoded().bytes != 0 {
            return Err("compressed file data cannot be decoded".into());
        }
        if bytes.len() as i128 != valid {
            return Err("short file data read".into());
        }
        bytes.resize(requested as usize, 0);
        Ok(bytes)
    }
}

fn validate_query(relative_path: &str, length: usize) -> Res<()> {
    if !relative_path.split('/').all(component) {
        return Err("expected an exact relative file path".into());
    }
    if length > MAX_FILE_READ {
        return Err("read exceeds the 8 MiB range limit".into());
    }
    Ok(())
}

pub fn list(path: &Path) -> Audited<Vec<String>> {
    ImageIndex::open(path).map(|(index, ranges)| (index.files.into_keys().collect(), ranges))
}

pub fn read(path: &Path, relative_path: &str, offset: u64, length: usize) -> Audited<Vec<u8>> {
    let log = ReadLog::default();
    // Single-query callers retain a single union of index and selected-file reads.
    audited(&log, || {
        validate_query(relative_path, length)?;
        ImageIndex::build(path, &log)?.read_file(relative_path, offset, length)
    })
}

#[cfg(test)]
mod tests {
    use super::listed_component;

    #[test]
    fn escaped_components_are_distinct_and_reversible() {
        let lone = vec![0x6f, 0x00, 0x80, 0xdc];
        let listed = [
            listed_component(Ok("plain.txt".into())),
            listed_component(Ok("a:b".into())),
            listed_component(Err(lone)),
            listed_component(Ok("~ntfs~utf16le-6f0080dc".into())),
        ];
        assert_eq!(
            listed,
            [
                "plain.txt",
                "~ntfs~613a62",
                "~ntfs~utf16le-6f0080dc",
                "~ntfs~7e6e7466737e75746631366c652d3666303038306463",
            ]
        );
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn classifies_only_known_status_codes() {
        for (code, prefix) in [
            (5, "access-denied:"),
            (32, "sharing-violation:"),
            (33, "sharing-violation:"),
            (0x80310000_u32 as i32, "bitlocker-locked:"),
        ] {
            assert!(io_message(std::io::Error::from_raw_os_error(code)).starts_with(prefix));
        }
        assert!(!io_message(std::io::Error::from_raw_os_error(3)).contains("bitlocker"));
    }
    #[test]
    fn rejects_device_names_before_filesystem_access() {
        for path in [
            r"\\.\C:",
            r"\\?\GLOBALROOT\Device\Example",
            r"\\example\folder\test",
            r"C:\test\NUL.txt",
            r"C:\test\image:data",
        ] {
            let error = validate_windows_path(Path::new(path)).unwrap_err();
            assert!(error.contains("regular image path") || error.contains("cannot name an image"));
        }
    }
}
