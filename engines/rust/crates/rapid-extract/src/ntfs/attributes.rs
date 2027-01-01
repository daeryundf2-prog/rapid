//! MFT record attributes: headers, decoded bodies, data runs and collections.

use std::collections::HashSet;
use std::rc::Rc;

use super::raw::{u16_at, u32_at, u64_at, utf16_name, varint};
use super::stream::{Run, Stream};
use super::{Media, Ntfs, Record, Res, VolRead, REFUSED_READ};

/// Most compression units of one compressed stream (1 TiB at the usual 64 KiB unit).
const MAX_UNITS: i128 = 1 << 24;

pub const FILE_NAME_DOS: u8 = 2;
pub(super) const TAG_SYMLINK: u32 = 0xA000_000C;
pub(super) const TAG_MOUNT_POINT: u32 = 0xA000_0003;

/// Last access / modification FILETIMEs (100 ns ticks since 1601) of `$STANDARD_INFORMATION` or
/// `$FILE_NAME`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordTimes {
    pub accessed: u64,
    pub modified: u64,
}

// FILETIME of 1970-01-01 and of 9999-12-31T23:59:59.999999Z: the range `_RESTORABLE_NS_MAX` of
// e01_native.py restores.
const UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
const RESTORABLE_TICKS_MAX: u64 = 2_650_467_743_999_999_990;

impl RecordTimes {
    /// Both times in the restorable range (an unset, pre-1970 or past-datetime time is not).
    pub fn restorable(&self) -> bool {
        [self.accessed, self.modified]
            .iter()
            .all(|ticks| (UNIX_EPOCH_TICKS..=RESTORABLE_TICKS_MAX).contains(ticks))
    }

    /// `std::fs::FileTimes` of a [`RecordTimes::restorable`] value (`None` when the platform's
    /// `SystemTime` cannot hold it).
    pub fn file_times(&self) -> Option<std::fs::FileTimes> {
        let at = |ticks: u64| {
            let since = ticks.checked_sub(UNIX_EPOCH_TICKS)?;
            let nanos = (since % 10_000_000) as u32 * 100;
            std::time::UNIX_EPOCH.checked_add(std::time::Duration::new(since / 10_000_000, nanos))
        };
        Some(
            std::fs::FileTimes::new()
                .set_accessed(at(self.accessed)?)
                .set_modified(at(self.modified)?),
        )
    }
}

pub struct FileNameInfo {
    pub flags: u8,
    pub name: String,
    pub parent: u64,
    pub parent_sequence: u16,
    pub times: RecordTimes,
}

/// `c_ntfs._STANDARD_INFORMATION(data.ljust(0x48))`: the times dissect reads.
fn parse_standard_information(value: &[u8]) -> RecordTimes {
    let mut data = value.to_vec();
    if data.len() < 0x48 {
        data.resize(0x48, 0);
    }
    RecordTimes {
        accessed: u64_at(&data, 0x18),
        modified: u64_at(&data, 0x08),
    }
}

/// `c_ntfs._FILE_NAME(data.ljust(0x48))`.
pub fn parse_file_name(value: &[u8]) -> Res<FileNameInfo> {
    let mut data = value.to_vec();
    if data.len() < 0x48 {
        data.resize(0x48, 0);
    }
    let length = data[0x40] as usize;
    let end = 0x42 + length * 2;
    if end > data.len() {
        return Err("EOF in FILE_NAME".into());
    }
    Ok(FileNameInfo {
        flags: data[0x41],
        name: utf16_name(&data[0x42..end]),
        parent: u32_at(&data, 0) as u64 | ((u16_at(&data, 4) as u64) << 32),
        parent_sequence: u16_at(&data, 6),
        times: RecordTimes {
            accessed: u64_at(&data, 0x20),
            modified: u64_at(&data, 0x10),
        },
    })
}

pub struct ReparseInfo {
    pub tag: u32,
    pub(super) flags: Option<u32>,
    pub(super) print_name: Option<Vec<u8>>,
}

fn parse_reparse(value: &[u8]) -> Res<ReparseInfo> {
    if value.len() < 8 {
        return Err("EOF in REPARSE_DATA_BUFFER".into());
    }
    let tag = u32_at(value, 0);
    let data_len = u16_at(value, 4) as usize;
    let data = &value[8..(8 + data_len).min(value.len())];
    let header_len = match tag {
        TAG_SYMLINK => 12,
        TAG_MOUNT_POINT => 8,
        _ => {
            return Ok(ReparseInfo {
                tag,
                flags: None,
                print_name: None,
            })
        }
    };
    if data.len() < header_len {
        return Err("EOF in reparse tag header".into());
    }
    let buffer = &data[header_len..];
    let offset = u16_at(data, 4) as usize;
    let length = u16_at(data, 6) as usize;
    let from = offset.min(buffer.len());
    let to = (offset + length).min(buffer.len());
    Ok(ReparseInfo {
        tag,
        flags: (tag == TAG_SYMLINK).then(|| u32_at(data, 8)),
        print_name: Some(buffer[from..to].to_vec()),
    })
}

/// `_ATTRIBUTE_LIST_ENTRY` segment references, in list order.
fn parse_attribute_list(value: &[u8]) -> Res<Vec<u64>> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    loop {
        if offset + 0x1A > value.len() {
            break;
        }
        let record_length = u16_at(value, offset + 4) as usize;
        let name_len = value[offset + 6] as usize;
        let name_end = offset + 0x1A + name_len * 2;
        if name_end > value.len() {
            break;
        }
        if record_length == 0 {
            break;
        }
        out.push(
            u32_at(value, offset + 0x10) as u64 | ((u16_at(value, offset + 0x14) as u64) << 32),
        );
        offset += record_length;
    }
    Ok(out)
}

pub enum Parsed {
    Other,
    StandardInformation(RecordTimes),
    FileName(FileNameInfo),
    Reparse(ReparseInfo),
    AttrList(Vec<u64>),
}

pub struct Attr {
    pub(super) data: Rc<Vec<u8>>,
    pub(super) offset: usize,
    pub type_code: u32,
    pub resident: bool,
    pub flags: u16,
    name_length: usize,
    name_offset: usize,
    value_length: i128,
    pub(super) value_offset: usize,
    pub lowest_vcn: u64,
    pub(super) mapping_offset: usize,
    compression_unit: u8,
    file_size: i128,
    pub parsed: Parsed,
}

impl Attr {
    pub fn name(&self) -> String {
        let from = (self.offset + self.name_offset).min(self.data.len());
        let to = (from + self.name_length * 2).min(self.data.len());
        utf16_name(&self.data[from..to])
    }

    pub(super) fn resident_bytes(&self) -> Vec<u8> {
        let from = self.offset + self.value_offset;
        if from >= self.data.len() || self.value_length <= 0 {
            return Vec::new();
        }
        let to = (from as i128 + self.value_length).min(self.data.len() as i128) as usize;
        self.data[from..to].to_vec()
    }

    pub fn size(&self) -> i128 {
        if self.resident {
            self.value_length
        } else {
            self.file_size
        }
    }

    /// The bytes that this non-resident attribute says its clusters have.
    pub(super) fn allocated_size(&self) -> i128 {
        let at = self.offset + 0x28;
        self.data
            .get(at..at + 8)
            .map_or(0, |bytes| u64_at(bytes, 0) as i128)
    }

    /// `AttributeHeader.dataruns()`.
    pub fn dataruns(&self) -> Res<Vec<Run>> {
        self.runs_with_length(varint)
    }

    /// `decode_runlist` of the Python engine: a damaged length is a large number, never a negative one.
    pub(super) fn dataruns_unsigned(&self) -> Res<Vec<Run>> {
        self.runs_with_length(|bytes| {
            varint(bytes).map(|length| match length < 0 {
                true => length + (1i128 << (8 * bytes.len())),
                false => length,
            })
        })
    }

    fn runs_with_length(&self, length: impl Fn(&[u8]) -> Res<i128>) -> Res<Vec<Run>> {
        if self.resident {
            return Err("Resident attributes don't have dataruns".into());
        }
        let data = &self.data;
        let mut pos = self.offset + self.mapping_offset;
        let mut runs = Vec::new();
        let mut current: i128 = 0;
        loop {
            let value = *data.get(pos).ok_or("datarun header past record end")?;
            pos += 1;
            if value == 0 {
                break;
            }
            let size_len = (value & 0xF) as usize;
            let offset_len = (value >> 4) as usize;
            let size_bytes = &data[pos.min(data.len())..(pos + size_len).min(data.len())];
            pos += size_bytes.len();
            let run_size = length(size_bytes)?;
            if offset_len == 0 {
                runs.push((None, run_size));
            } else {
                let offset_bytes = &data[pos.min(data.len())..(pos + offset_len).min(data.len())];
                pos += offset_bytes.len();
                current += varint(offset_bytes)?;
                runs.push((Some(current), run_size));
            }
        }
        Ok(runs)
    }

    /// `AttributeHeader.open()` for this single attribute.
    pub(super) fn open_single<M: Media>(&self, ntfs: &Ntfs<M>) -> Res<Stream> {
        if self.resident {
            return Ok(Stream::resident(self.resident_bytes(), self.value_length));
        }
        Ok(Stream::runlist(
            self.dataruns()?,
            self.file_size,
            ntfs.cluster_size,
        ))
    }
}

/// `AttributeMap`: attribute collections per type, in first-seen type order.
#[derive(Default)]
pub struct AttrMap {
    pub groups: Vec<(u32, Vec<Rc<Attr>>)>,
}

impl AttrMap {
    fn add(&mut self, attr: Rc<Attr>) {
        if let Some((_, group)) = self.groups.iter_mut().find(|(t, _)| *t == attr.type_code) {
            group.push(attr);
        } else {
            self.groups.push((attr.type_code, vec![attr]));
        }
    }

    pub fn get(&self, type_code: u32) -> &[Rc<Attr>] {
        self.groups
            .iter()
            .find(|(t, _)| *t == type_code)
            .map(|(_, g)| g.as_slice())
            .unwrap_or(&[])
    }

    /// `AttributeMap.find(name, type)`: case-insensitive name match.
    pub fn find(&self, name: &str, type_code: u32) -> Res<Vec<Rc<Attr>>> {
        let wanted = name.to_lowercase();
        let mut out = Vec::new();
        for attr in self.get(type_code) {
            if attr.name().to_lowercase() == wanted {
                out.push(attr.clone());
            }
        }
        Ok(out)
    }
}

/// `AttributeCollection.size()` / `.open()` over the attributes `find` returned.
pub fn collection_size(attrs: &[Rc<Attr>]) -> Res<i128> {
    let first = attrs.first().ok_or("No such stream")?;
    if first.resident {
        return Ok(first.value_length);
    }
    let sorted = sorted_nonresident(attrs);
    Ok(sorted[0].file_size)
}

/// The valid data length ("initialized size") of the stream `find` returned: `size` for resident
/// data and for a length outside the stream.
pub fn collection_valid_length(attrs: &[Rc<Attr>], size: i128) -> i128 {
    if attrs.first().is_none_or(|first| first.resident) {
        return size;
    }
    let lead = &sorted_nonresident(attrs)[0];
    let valid = u64_at(&lead.data, lead.offset + 0x38) as i128;
    if valid < size {
        valid
    } else {
        size
    }
}

fn sorted_nonresident(attrs: &[Rc<Attr>]) -> Vec<Rc<Attr>> {
    let mut sorted: Vec<Rc<Attr>> = attrs.iter().filter(|a| !a.resident).cloned().collect();
    sorted.sort_by_key(|a| a.lowest_vcn);
    sorted
}

pub fn collection_open<M: Media>(ntfs: &Ntfs<M>, attrs: &[Rc<Attr>]) -> Res<Stream> {
    let first = attrs.first().ok_or("No such stream")?;
    if first.resident {
        return Ok(Stream::resident(first.resident_bytes(), first.value_length));
    }
    let sorted = sorted_nonresident(attrs);
    let mut runs = Vec::new();
    for attr in &sorted {
        runs.extend(attr.dataruns()?);
    }
    let lead = &sorted[0];
    if lead.flags & 0x00FF != 0 {
        if lead.compression_unit > 32 {
            return Err("compression unit out of range".into());
        }
        // dissect splits every run into compression-unit pieces up front, so corrupt run lengths
        // hang it and exhaust memory: refuse runs no volume or file of this size holds.
        let clusters: i128 = runs.iter().map(|(_, count)| (*count).max(0)).sum();
        let per_cu = 1i128 << lead.compression_unit;
        let volume_clusters = ntfs.vol.borrow().size() as i128 / ntfs.cluster_size;
        let file_clusters = lead.file_size.max(0) / ntfs.cluster_size + 1;
        if clusters > volume_clusters + file_clusters + per_cu || clusters / per_cu > MAX_UNITS {
            let message = format!(
                "{REFUSED_READ}: a compressed runlist of {clusters} clusters \
                 (volume: {volume_clusters} clusters)"
            );
            return Err(ntfs.vol.borrow_mut().refuse(message));
        }
        return Ok(Stream::compressed(
            runs,
            lead.file_size,
            ntfs.cluster_size,
            lead.compression_unit,
        ));
    }
    Ok(Stream::runlist(runs, lead.file_size, ntfs.cluster_size))
}

/// The stricter layout a selected image read demands of the attribute at `offset`, whose record is
/// used up to `limit`.
fn check_attribute_bounds(
    data: &[u8],
    offset: usize,
    limit: usize,
    record_length: usize,
    resident: bool,
) -> Res<()> {
    let header = if resident { 24 } else { 64 };
    if record_length < header || !record_length.is_multiple_of(8) || record_length > limit - offset
    {
        return Err("invalid attribute bounds".into());
    }
    let name_length = data[offset + 9] as usize;
    let name_offset = u16_at(data, offset + 10) as usize;
    if name_length != 0 && (name_offset < header || name_offset + 2 * name_length > record_length) {
        return Err("invalid attribute name bounds".into());
    }
    if resident {
        let start = u16_at(data, offset + 0x14) as usize;
        let size = u32_at(data, offset + 0x10) as usize;
        if start < header || start > record_length || size > record_length - start {
            return Err("invalid resident attribute value".into());
        }
    }
    Ok(())
}

impl<M: Media> Ntfs<M> {
    pub(super) fn parse_attributes(&self, record: &Record, expand_list: bool) -> Res<AttrMap> {
        self.parse_attributes_depth(record, expand_list, 0, false)
    }

    pub(super) fn parse_attributes_depth(
        &self,
        record: &Record,
        expand_list: bool,
        depth: u32,
        image_bounds: bool,
    ) -> Res<AttrMap> {
        if depth > 32 {
            return Err("attribute list recursion".into());
        }
        let data = &record.data;
        let limit = if image_bounds {
            let used = u32_at(data, 0x18) as usize;
            if used > data.len() {
                return Err("invalid used MFT size".into());
            }
            used
        } else {
            data.len()
        };
        let mut map = AttrMap::default();
        let mut offset = record.first_attribute;
        let mut list_segments: Option<Vec<u64>> = None;
        loop {
            if image_bounds {
                if offset + 4 > limit {
                    return Err("missing MFT attribute end marker".into());
                }
            } else if offset + 0x48 > limit {
                break;
            }
            let type_code = u32_at(data, offset);
            if type_code == 0xFFFF_FFFF {
                break;
            }
            if image_bounds && offset + 16 > limit {
                return Err("truncated attribute header".into());
            }
            let record_length = u32_at(data, offset + 4) as usize;
            if record_length == 0 {
                return Err("Attribute RecordLength is 0 but end not yet reached".into());
            }
            let resident = data[offset + 8] == 0;
            if image_bounds {
                check_attribute_bounds(data, offset, limit, record_length, resident)?;
            }
            // The recovery reader exposes the dissect-compatible header view. An image
            // resident attribute can legitimately have only its 24-byte header at this offset.
            let (lowest_vcn, mapping_offset, compression_unit, file_size) =
                if image_bounds && resident {
                    (0, 0, 0, 0)
                } else {
                    (
                        u64_at(data, offset + 0x10),
                        u16_at(data, offset + 0x20) as usize,
                        data[offset + 0x22],
                        u64_at(data, offset + 0x30) as i64 as i128,
                    )
                };
            let mut attr = Attr {
                data: data.clone(),
                offset,
                type_code,
                resident,
                flags: u16_at(data, offset + 0x0C),
                name_length: data[offset + 9] as usize,
                name_offset: u16_at(data, offset + 0x0A) as usize,
                value_length: u32_at(data, offset + 0x10) as i128,
                value_offset: u16_at(data, offset + 0x14) as usize,
                lowest_vcn,
                mapping_offset,
                compression_unit,
                file_size,
                parsed: Parsed::Other,
            };
            // Selected image reads take names from the rapid_ntfs namespace, which keeps a
            // name with an unpaired surrogate as raw UTF-16LE; only the recovery walk decodes
            // FILE_NAME here.
            let decoded = if image_bounds {
                matches!(type_code, 0x10 | 0x20 | 0xC0)
            } else {
                matches!(type_code, 0x10 | 0x20 | 0x30 | 0xC0)
            };
            if decoded {
                let stream = attr.open_single(self)?;
                let value = stream.read(&mut *self.vol.borrow_mut(), 0, stream.size.max(0))?;
                attr.parsed = match type_code {
                    0x20 => Parsed::AttrList(parse_attribute_list(&value)?),
                    0x30 => Parsed::FileName(parse_file_name(&value)?),
                    0xC0 => Parsed::Reparse(parse_reparse(&value)?),
                    0x10 => Parsed::StandardInformation(parse_standard_information(&value)),
                    _ => Parsed::Other,
                };
            }
            if let Parsed::AttrList(segments) = &attr.parsed {
                list_segments = Some(segments.clone());
            }
            map.add(Rc::new(attr));
            offset += record_length;
        }
        if let (true, Some(segments)) = (expand_list, list_segments) {
            let mut seen = HashSet::from([record.segment]);
            for segment in segments {
                if segment == 0 || !seen.insert(segment) {
                    continue;
                }
                let ext = self.mft_record(segment)?;
                let ext_attrs = self.parse_attributes_depth(&ext, true, depth + 1, image_bounds)?;
                for (_, group) in ext_attrs.groups {
                    for attr in group {
                        map.add(attr);
                    }
                }
            }
        }
        Ok(map)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dataruns_decode_negative_deltas_and_sparse() {
        let mut data = vec![0u8; 0x48];
        data[0x20] = 0x40;
        data.extend_from_slice(&[0x21, 4, 0x00, 0x01, 0x11, 2, 0xF0, 0x01, 5, 0x00]);
        let attr = Attr {
            data: Rc::new(data),
            offset: 0,
            type_code: 0x80,
            resident: false,
            flags: 0,
            name_length: 0,
            name_offset: 0,
            value_length: 0,
            value_offset: 0,
            lowest_vcn: 0,
            mapping_offset: 0x48,
            compression_unit: 0,
            file_size: 0,
            parsed: Parsed::Other,
        };
        assert_eq!(
            attr.dataruns().unwrap(),
            vec![(Some(256), 4), (Some(240), 2), (None, 5)]
        );
        assert_eq!(attr.dataruns_unsigned(), attr.dataruns());
        let mut damaged = (*attr.data).clone();
        damaged[0x49] = 0xFE;
        let attr = Attr {
            data: Rc::new(damaged),
            ..attr
        };
        assert_eq!(attr.dataruns().unwrap()[0], (Some(256), -2));
        assert_eq!(attr.dataruns_unsigned().unwrap()[0], (Some(256), 254));
    }
}
