use crate::bytes::{find, u16_at, u32_at, u64_at};
use crate::dict;
use crate::value::Value;
use attributes::{parse_mft_attributes, DataFacts};
use fixup::validate_mft_update_sequence;
use paths::path_candidates;
use validation::{mft_parser_confidence, mft_timestamp_validation, mft_validation_warnings};

mod attributes;
mod fixup;
mod paths;
mod runlist;
mod validation;

pub(crate) use fixup::apply_mft_update_sequence_fixup;

pub const MFT_RECORD_SCAN_LIMIT: usize = 5000;
const PLAUSIBLE_RECORD_SIZES: [usize; 3] = [1024, 2048, 4096];

/// `mft_volume_record_size`: the record size voted for by records whose own geometry agrees.
pub fn mft_volume_record_size(blob: &[u8]) -> Option<usize> {
    let mut votes = [0usize; 3];
    let mut offset = 0;
    let mut seen = 0;
    while seen < 5000 {
        let Some(hit) = find(blob, b"FILE", offset) else {
            break;
        };
        offset = hit;
        if offset + 48 <= blob.len() {
            seen += 1;
            let allocated = u32_at(blob, offset + 0x1C) as usize;
            if let Some(index) = PLAUSIBLE_RECORD_SIZES
                .iter()
                .position(|size| *size == allocated)
            {
                if offset % allocated == 0 && offset + allocated <= blob.len() {
                    let header_agrees = u16_at(blob, offset + 0x04) < 0x30
                        || u32_at(blob, offset + 0x2C) == (offset / allocated) as u64;
                    if header_agrees {
                        votes[index] += 1;
                    }
                }
            }
        }
        offset += 4;
    }
    (0..3)
        .filter(|index| votes[*index] > 0)
        .max_by_key(|index| (votes[*index], PLAUSIBLE_RECORD_SIZES[*index]))
        .map(|index| PLAUSIBLE_RECORD_SIZES[index])
}

/// The slot a `FILE` hit occupies and what disagrees with it.
struct SlotGeometry {
    record_size: usize,
    record_number_source: &'static str,
    issues: Vec<String>,
}

fn slot_geometry(
    blob: &[u8],
    offset: usize,
    allocated_size: u64,
    volume_record_size: Option<usize>,
) -> SlotGeometry {
    let mut issues: Vec<String> = Vec::new();
    let record_size;
    let record_number_source;
    if let Some(volume_size) = volume_record_size {
        record_size = volume_size;
        record_number_source = "record-offset-divided-by-volume-record-size";
        if allocated_size != volume_size as u64 {
            issues.push(format!(
                "allocated-size-{allocated_size}-disagrees-with-volume-record-size-{volume_size}"
            ));
        }
        if !offset.is_multiple_of(volume_size) {
            issues.push("record-offset-not-slot-aligned".to_string());
        }
    } else {
        let size_in_range = (48..=4096).contains(&allocated_size);
        let own_geometry_ok = size_in_range && offset + allocated_size as usize <= blob.len();
        let plausible_size = PLAUSIBLE_RECORD_SIZES.contains(&(allocated_size as usize));
        record_size = if own_geometry_ok || plausible_size {
            allocated_size as usize
        } else {
            1024
        };
        record_number_source = "record-offset-divided-by-record-size";
        if !size_in_range {
            issues.push(format!("allocated-size-invalid-{allocated_size}"));
        }
    }
    if offset + record_size > blob.len() {
        issues.push(format!(
            "record-truncated-{}-of-{record_size}-bytes",
            blob.len() - offset
        ));
    }
    SlotGeometry {
        record_size,
        record_number_source,
        issues,
    }
}

fn parse_record(blob: &[u8], offset: usize, volume_record_size: Option<usize>) -> Value {
    let flags = u16_at(blob, offset + 0x16);
    let allocated_size = u32_at(blob, offset + 0x1C);
    let SlotGeometry {
        record_size,
        record_number_source,
        issues: geometry_issues,
    } = slot_geometry(blob, offset, allocated_size, volume_record_size);
    let record = &blob[offset..blob.len().min(offset + record_size)];
    let first_attribute_offset = u16_at(blob, offset + 0x14);
    let used_size = u32_at(blob, offset + 0x18);
    let sequence = validate_mft_update_sequence(record);
    let (repaired, usa_applied, usa_value) = apply_mft_update_sequence_fixup(record);
    let attributes = parse_mft_attributes(&repaired, first_attribute_offset, used_size as usize);
    let timestamps = mft_timestamp_validation(&attributes);
    let mut validation_warnings = mft_validation_warnings(
        &repaired,
        first_attribute_offset,
        used_size,
        allocated_size,
        &sequence,
        &attributes,
        &timestamps,
    );
    validation_warnings.extend(geometry_issues.iter().cloned());
    let validation_status = if validation_warnings.is_empty() {
        "valid"
    } else {
        "valid-with-warnings"
    };
    let record_number = (offset / record_size) as u64;
    let header_record_number =
        (u16_at(blob, offset + 0x04) >= 0x30).then(|| u32_at(blob, offset + 0x2C));
    let header_agrees = header_record_number == Some(record_number);
    let record_number_trusted = match volume_record_size {
        Some(size) => {
            (header_record_number.is_none() || header_agrees)
                && (geometry_issues.is_empty() || (offset.is_multiple_of(size) && header_agrees))
        }
        None => geometry_issues.is_empty() && header_agrees,
    };
    let any_data = |wanted: fn(&DataFacts) -> bool| {
        attributes
            .data_attributes
            .iter()
            .any(|(_, facts)| wanted(facts))
    };
    let validation_checks = dict! {
        "magic_valid" => record.starts_with(b"FILE"),
        "sequence_fixup_valid" => sequence.status == "valid",
        "usa_fixup_applied" => usa_applied,
        "has_standard_information_attribute" => attributes.standard_information.is_some(),
        "has_file_name_attribute" => !attributes.file_name_entries.is_empty(),
        "has_data_attribute" => !attributes.data_attributes.is_empty(),
        "has_attribute_list_attribute" => !attributes.attribute_list_entries.is_empty()
            || attributes.attribute_types.iter().any(|name| name == "$ATTRIBUTE_LIST"),
        "has_nonresident_data_attribute" => any_data(|facts| facts.nonresident),
        "has_nonresident_runlist_preview" => any_data(|facts| facts.has_runlist_preview),
        "has_decoded_nonresident_runlist" => any_data(|facts| facts.decoded_preview),
        "attribute_end_marker_seen" => attributes.end_marker_seen,
        "timestamp_fields_present" => timestamps.timestamp_count != 0,
    };
    let parser_confidence = mft_parser_confidence(validation_status, &attributes, sequence.status);
    dict! {
        "record_offset" => offset,
        "record_number_candidate" => record_number,
        "record_number_source" => record_number_source,
        "record_number_trusted" => record_number_trusted,
        "record_geometry_status" => if geometry_issues.is_empty() { "consistent" } else { "damaged" },
        "record_geometry_issues" => geometry_issues,
        "record_size_used_for_slot" => record_size,
        "record_number_header" => header_record_number,
        "record_number_header_mismatch" => header_record_number.is_some_and(|header| header != record_number),
        "sequence_number" => u16_at(blob, offset + 0x10),
        "hard_link_count" => u16_at(blob, offset + 0x12),
        "first_attribute_offset" => first_attribute_offset,
        "flags" => flags,
        "in_use" => flags & 0x01 != 0,
        "directory" => flags & 0x02 != 0,
        "used_size" => used_size,
        "allocated_size" => allocated_size,
        "base_file_reference" => u64_at(blob, offset + 0x20),
        "sequence_validation" => sequence.value,
        "usa_fixup_application" => usa_value,
        "attribute_count" => attributes.attributes.len(),
        "attribute_types" => attributes.attribute_types,
        "attributes" => Value::List(attributes.attributes),
        "attribute_list_entries" => Value::List(attributes.attribute_list_entries),
        "standard_information" => attributes
            .standard_information
            .map_or_else(|| Value::Dict(Vec::new()), |(value, _)| value),
        "file_name_entries" => Value::List(attributes.file_name_entries.into_iter().map(|(value, _)| value).collect()),
        "data_attributes" => Value::List(attributes.data_attributes.into_iter().map(|(value, _)| value).collect()),
        "timestamp_validation" => timestamps.value,
        "validation_status" => validation_status,
        "validation_warnings" => validation_warnings,
        "validation_checks" => validation_checks,
        "parser_confidence" => parser_confidence,
        "path_candidates" => path_candidates(&repaired),
    }
}

/// The size of the slot the record at `offset` fills without a geometry issue.
fn intact_slot_size(
    blob: &[u8],
    offset: usize,
    volume_record_size: Option<usize>,
) -> Option<usize> {
    let allocated_size = u32_at(blob, offset + 0x1C);
    let geometry = slot_geometry(blob, offset, allocated_size, volume_record_size);
    let size = geometry.record_size;
    (geometry.issues.is_empty()
        && PLAUSIBLE_RECORD_SIZES.contains(&size)
        && offset.is_multiple_of(size))
    .then_some(size)
}

/// `parse_mft_record_headers` of filesystem.py (main after PR #33): every `FILE`
/// hit with a 48-byte header outside an intact record, at most 5000 records. The attribute-list
/// resolution pass is not ported (see the crate docs).
pub fn parse_mft_record_headers(blob: &[u8]) -> Vec<Value> {
    let volume_record_size = mft_volume_record_size(blob);
    let mut records = Vec::new();
    let mut offset = 0;
    while let Some(hit) = find(blob, b"FILE", offset) {
        offset = hit;
        if offset + 48 <= blob.len() {
            records.push(parse_record(blob, offset, volume_record_size));
            // "FILE" inside an intact record is file content or slack, not a second record.
            offset += intact_slot_size(blob, offset, volume_record_size).unwrap_or(4);
        } else {
            offset += 4;
        }
        if records.len() >= MFT_RECORD_SCAN_LIMIT {
            break;
        }
    }
    records
}

#[cfg(test)]
mod tests {
    use super::fixup::SECTOR_SIZE;
    use super::*;

    fn put(blob: &mut [u8], offset: usize, value: u64, size: usize) {
        blob[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
    }

    fn record(number: u32, sequence: u16, size: usize) -> Vec<u8> {
        let mut blob = vec![0u8; size];
        blob[..4].copy_from_slice(b"FILE");
        let sectors = size / SECTOR_SIZE;
        put(&mut blob, 0x04, 0x30, 2);
        put(&mut blob, 0x06, (sectors + 1) as u64, 2);
        put(&mut blob, 0x10, u64::from(sequence), 2);
        put(&mut blob, 0x12, 1, 2);
        put(&mut blob, 0x14, 0x38, 2);
        put(&mut blob, 0x16, 0x01, 2);
        put(&mut blob, 0x1C, size as u64, 4);
        put(&mut blob, 0x2C, u64::from(number), 4);
        let mut offset = 0x38;
        let mut si = vec![0u8; 24 + 48];
        put(&mut si, 0, 0x10, 4);
        put(&mut si, 4, 72, 4);
        put(&mut si, 16, 48, 4);
        put(&mut si, 20, 24, 2);
        put(&mut si, 24, 133_485_408_001_234_567, 8);
        blob[offset..offset + si.len()].copy_from_slice(&si);
        offset += si.len();
        put(&mut blob, offset, 0xFFFF_FFFF, 4);
        put(&mut blob, 0x18, (offset + 8) as u64, 4);
        put(&mut blob, 0x30, 0x0007, 2);
        for sector in 1..=sectors {
            let trailer = sector * SECTOR_SIZE - 2;
            let original = [blob[trailer], blob[trailer + 1]];
            blob[0x30 + sector * 2..0x30 + sector * 2 + 2].copy_from_slice(&original);
            put(&mut blob, trailer, 0x0007, 2);
        }
        blob
    }

    #[test]
    fn slot_geometry_and_fixup_follow_the_volume_stride() {
        let mut blob = record(0, 1, 1024);
        blob.extend(record(1, 5, 1024));
        let records = parse_mft_record_headers(&blob);
        assert_eq!(records.len(), 2);
        let second = &records[1];
        assert_eq!(second.get("record_number_candidate"), Some(&Value::Int(1)));
        assert_eq!(second.get("sequence_number"), Some(&Value::Int(5)));
        assert_eq!(
            second.get("record_number_trusted"),
            Some(&Value::Bool(true))
        );
        let fixup = second.get("usa_fixup_application").unwrap();
        assert_eq!(fixup.get("status").and_then(Value::as_str), Some("applied"));
        let si = second.get("standard_information").unwrap();
        let raw = si.get("timestamps_filetime").unwrap();
        assert_eq!(
            raw.get("created_at"),
            Some(&Value::Int(133_485_408_001_234_567))
        );
    }

    #[test]
    fn trailer_mismatch_leaves_fixup_unapplied() {
        let mut blob = record(0, 1, 1024);
        put(&mut blob, 1022, 0x1234, 2);
        let records = parse_mft_record_headers(&blob);
        let fixup = records[0].get("usa_fixup_application").unwrap();
        assert_eq!(
            fixup.get("status").and_then(Value::as_str),
            Some("not-applied-trailer-mismatch")
        );
        assert_eq!(
            records[0].get("validation_status").and_then(Value::as_str),
            Some("valid-with-warnings")
        );
    }
}
