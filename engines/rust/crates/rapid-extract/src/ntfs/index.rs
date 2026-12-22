//! `$I30` directory indexes: listing and name lookup.

use super::attributes::{collection_open, parse_file_name, FILE_NAME_DOS};
use super::raw::{apply_fixup, u16_at, u32_at, u64_at};
use super::stream::Stream;
use super::{Media, Ntfs, Record, Res};

pub struct IndexEntry {
    pub file_reference: u64,
    pub length: u16,
    pub key_length: u16,
    pub flags: u16,
    pub buf: Vec<u8>,
}

impl IndexEntry {
    pub fn is_end(&self) -> bool {
        self.flags & 2 != 0 || self.length == 0
    }
    pub fn is_node(&self) -> bool {
        self.flags & 1 != 0
    }
    fn node_vcn(&self) -> Res<i128> {
        if self.buf.len() < 8 {
            return Err("EOF reading node VCN".into());
        }
        Ok(u64_at(&self.buf, self.buf.len() - 8) as i128)
    }
    pub fn segment(&self) -> u64 {
        self.file_reference & 0xFFFF_FFFF_FFFF
    }
}

/// One `$I30` entry of a directory: the name it lists and the MFT segment it references.
pub struct DirEntry {
    pub name: String,
    pub segment: u64,
}

/// `Index(record, "$I30")`.
pub struct Index {
    root: Stream,
    root_total: i128,
    attribute_type: u32,
    collation: u32,
    buffer_size: i128,
    vcn_shift: u32,
    allocation: Option<Stream>,
}

enum BufferError {
    Eof,
    Broken,
    Fatal(String),
}

enum EntrySource<'a> {
    Root,
    Buffer(&'a [u8]),
}

impl<M: Media> Ntfs<M> {
    pub fn open_index(&self, record: &Record) -> Res<Index> {
        let attrs = self.attributes(record)?;
        let root_attrs = attrs.find("$I30", 0x90)?;
        if root_attrs.is_empty() {
            return Err("No such stream ($I30 INDEX_ROOT)".into());
        }
        let root = collection_open(self, &root_attrs)?;
        let header = root.read(&mut *self.vol.borrow_mut(), 0, 0x20)?;
        if header.len() < 0x20 {
            return Err("EOF reading INDEX_ROOT".into());
        }
        let buffer_size = u32_at(&header, 8) as i128;
        let vcn_shift = if self.cluster_size <= buffer_size {
            self.cluster_shift
        } else {
            9
        };
        let alloc_attrs = attrs.find("$I30", 0xA0)?;
        let allocation = if alloc_attrs.is_empty() {
            None
        } else {
            Some(collection_open(self, &alloc_attrs)?.for_metadata())
        };
        Ok(Index {
            root,
            root_total: u32_at(&header, 0x14) as i128,
            attribute_type: u32_at(&header, 0),
            collation: u32_at(&header, 4),
            buffer_size,
            vcn_shift,
            allocation,
        })
    }

    /// `_iter_entries`, keeping the end entry.
    fn iter_entries(
        &self,
        index: &Index,
        source: EntrySource,
        start: i128,
        size: i128,
    ) -> Res<Vec<IndexEntry>> {
        let mut out = Vec::new();
        let max_offset = start + size;
        let mut offset = start;
        while offset < max_offset {
            let header = match source {
                EntrySource::Root => index.root.read(&mut *self.vol.borrow_mut(), offset, 0x10)?,
                EntrySource::Buffer(data) => slice_from(data, offset, 0x10),
            };
            if header.len() < 0x10 {
                break;
            }
            let length = u16_at(&header, 8);
            let rest = length as i128 - 0x10;
            let buf = match source {
                EntrySource::Root => {
                    if rest < -1 {
                        return Err("invalid number of bytes to read".into());
                    }
                    let n = if rest == -1 {
                        index.root.size - (offset + 0x10)
                    } else {
                        rest
                    };
                    index
                        .root
                        .read(&mut *self.vol.borrow_mut(), offset + 0x10, n)?
                }
                EntrySource::Buffer(data) => {
                    let n = if rest < 0 { data.len() as i128 } else { rest };
                    slice_from(data, offset + 0x10, n)
                }
            };
            let entry = IndexEntry {
                file_reference: u64_at(&header, 0),
                length,
                key_length: u16_at(&header, 10),
                flags: u16_at(&header, 12),
                buf,
            };
            let end = entry.is_end();
            offset += entry.length as i128;
            out.push(entry);
            if end {
                break;
            }
        }
        Ok(out)
    }

    fn root_entries(&self, index: &Index) -> Res<Vec<IndexEntry>> {
        self.iter_entries(index, EntrySource::Root, 0x20, index.root_total)
    }

    fn index_buffer(&self, index: &Index, vcn: i128) -> Result<Vec<IndexEntry>, BufferError> {
        let stream = index
            .allocation
            .as_ref()
            .ok_or(BufferError::Fatal("Index has no index allocation".into()))?;
        if index.buffer_size == 0 {
            return Err(BufferError::Fatal("zero-sized index buffers".into()));
        }
        let buf = stream
            .read(
                &mut *self.vol.borrow_mut(),
                vcn << index.vcn_shift,
                index.buffer_size,
            )
            .map_err(BufferError::Fatal)?;
        if buf.len() as i128 != index.buffer_size {
            return Err(BufferError::Eof);
        }
        if &buf[..4] != b"INDX" {
            return Err(BufferError::Broken);
        }
        let data = apply_fixup(&buf).map_err(BufferError::Fatal)?;
        if data.len() < 0x28 {
            return Err(BufferError::Eof);
        }
        let first = u32_at(&data, 0x18) as i128;
        let total = u32_at(&data, 0x1C) as i128;
        self.iter_entries(index, EntrySource::Buffer(&data), first + 0x18, total)
            .map_err(BufferError::Fatal)
    }

    /// `Index.entries()`: root entries, then INDX buffers by VCN until one is short.
    pub fn index_entries(&self, index: &Index) -> Res<Vec<IndexEntry>> {
        let mut out: Vec<IndexEntry> = Vec::new();
        for entry in self.root_entries(index)? {
            if entry.is_end() {
                break;
            }
            out.push(entry);
        }
        if index.allocation.is_some() {
            let mut vcn = 0;
            loop {
                match self.index_buffer(index, vcn) {
                    Ok(entries) => {
                        for entry in entries {
                            if entry.is_end() {
                                break;
                            }
                            out.push(entry);
                        }
                    }
                    Err(BufferError::Broken) => {}
                    Err(BufferError::Eof) => break,
                    Err(BufferError::Fatal(message)) => return Err(message),
                }
                vcn += 1;
            }
        }
        Ok(out)
    }

    /// `_directory_entries`: the `$I30` entries of `record` as (name, MFT segment), in index order:
    /// Win32 and POSIX names, then DOS 8.3 names. Callers follow each entry's own MFT reference,
    /// never a lookup by name: NTFS looks names up case-insensitively, so of two entries whose
    /// names differ only in case (POSIX namespace, case-sensitive directories), each a record of
    /// its own, a lookup reaches one.
    pub fn directory_entries(&self, record: &Record) -> Res<(Vec<DirEntry>, Vec<DirEntry>)> {
        if !record.is_dir() {
            return Err("not a directory".into());
        }
        let index = self.open_index(record)?;
        let (mut preferred, mut dos) = (Vec::new(), Vec::new());
        for entry in self.index_entries(&index)? {
            if entry.key_length == 0 || index.attribute_type == 0 {
                return Err("index entry without attribute".into());
            }
            if index.attribute_type != 0x30 {
                return Err("index entry attribute is not a FILE_NAME".into());
            }
            let info = parse_file_name(&entry.buf)?;
            let listed = DirEntry {
                name: info.name,
                segment: entry.segment(),
            };
            if info.flags == FILE_NAME_DOS {
                dos.push(listed);
            } else {
                preferred.push(listed);
            }
        }
        Ok((preferred, dos))
    }

    /// `Index.search(value)` with the `_cmp_filename` collation.
    pub(super) fn search(&self, index: &Index, value: &str) -> Res<IndexEntry> {
        if index.collation != 1 {
            return Err(format!(
                "No collation function for collation rule: {}",
                index.collation
            ));
        }
        let wanted = value.to_uppercase();
        let mut entries = self.root_entries(index)?;
        let mut levels = 0;
        loop {
            let position = bsearch(&entries, &wanted)?;
            let entry = &entries[position];
            if !entry.is_node()
                || (!entry.is_end() && cmp_filename(entry, &wanted)? == std::cmp::Ordering::Equal)
            {
                break;
            }
            levels += 1;
            if levels > 64 {
                return Err("index search does not terminate".into());
            }
            let vcn = entry.node_vcn()?;
            entries = match self.index_buffer(index, vcn) {
                Ok(entries) => entries,
                Err(BufferError::Eof) => return Err("EOF reading index buffer".into()),
                Err(BufferError::Broken) => return Err("Broken INDX header".into()),
                Err(BufferError::Fatal(message)) => return Err(message),
            };
        }
        let position = bsearch(&entries, &wanted)?;
        let entry = entries.swap_remove(position);
        if entry.is_end() || cmp_filename(&entry, &wanted)? != std::cmp::Ordering::Equal {
            return Err(format!("Value not found: {value}"));
        }
        Ok(entry)
    }
}

fn slice_from(data: &[u8], offset: i128, len: i128) -> Vec<u8> {
    if offset < 0 || offset as usize >= data.len() || len <= 0 {
        return Vec::new();
    }
    let from = offset as usize;
    let to = (offset + len).min(data.len() as i128) as usize;
    data[from..to].to_vec()
}

/// `_cmp_filename(entry, value)`: Less when `value` sorts before the entry name.
fn cmp_filename(entry: &IndexEntry, value: &str) -> Res<std::cmp::Ordering> {
    let length = *entry.buf.get(64).ok_or("index entry key too short")? as usize;
    let from = 66.min(entry.buf.len());
    let to = (66 + length * 2).min(entry.buf.len());
    // An unpaired surrogate sorts after every letter, as its code unit does.
    let test = rapid_ntfs::bytes::utf16_replace(&entry.buf[from..to]).to_uppercase();
    Ok(value.cmp(test.as_str()))
}

/// `_bsearch`: index of the matching entry or of the first entry above `value`.
fn bsearch(entries: &[IndexEntry], value: &str) -> Res<usize> {
    if entries.is_empty() {
        return Err("search in an empty index node".into());
    }
    let (mut min, mut max) = (0usize, entries.len() - 1);
    while min != max {
        let test = min + (max - min) / 2;
        let entry = &entries[test];
        let result = cmp_filename(entry, value)?;
        if !entry.is_end() && result == std::cmp::Ordering::Greater {
            min = test + 1;
        } else if result == std::cmp::Ordering::Equal {
            return Ok(test);
        } else {
            max = test;
        }
    }
    Ok(min)
}
