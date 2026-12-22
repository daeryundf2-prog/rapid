//! Update-sequence array of a FILE record: validation and fixup.

use std::borrow::Cow;

use crate::bytes::{hex, u16_at};
use crate::dict;
use crate::value::Value;

pub(super) const SECTOR_SIZE: usize = 512;

pub(super) struct SequenceValidation {
    pub(super) status: &'static str,
    pub(super) warnings: Vec<String>,
    pub(super) value: Value,
}

pub(super) fn validate_mft_update_sequence(record: &[u8]) -> SequenceValidation {
    let usa_offset = u16_at(record, 0x04);
    let usa_count = u16_at(record, 0x06);
    let early = |status: &'static str, warning: &str| SequenceValidation {
        status,
        warnings: vec![warning.to_string()],
        value: dict! {
            "status" => status,
            "warnings" => vec![warning.to_string()],
            "update_sequence_offset" => usa_offset,
            "update_sequence_count" => usa_count,
        },
    };
    if usa_offset == 0 || usa_count == 0 {
        return early("missing", "missing-update-sequence-array");
    }
    if usa_offset + usa_count * 2 > record.len() {
        return early("invalid", "update-sequence-array-out-of-bounds");
    }
    let mut warnings = Vec::new();
    let sector_count = record.len() / SECTOR_SIZE;
    if sector_count != 0 && usa_count != sector_count + 1 {
        warnings.push("update-sequence-count-sector-mismatch".to_string());
    }
    let sequence_number = &record[usa_offset..usa_offset + 2];
    let mut repaired = 0usize;
    for sector_index in 1..usa_count {
        let trailer = sector_index * SECTOR_SIZE - 2;
        if trailer + 2 > record.len() {
            warnings.push(format!("sector-trailer-out-of-bounds:{sector_index}"));
            continue;
        }
        if &record[trailer..trailer + 2] != sequence_number {
            warnings.push(format!(
                "sector-trailer-update-sequence-mismatch:{sector_index}"
            ));
            continue;
        }
        repaired += 1;
    }
    let status = if warnings.is_empty() {
        "valid"
    } else {
        "valid-with-warnings"
    };
    SequenceValidation {
        status,
        warnings: warnings.clone(),
        value: dict! {
            "status" => status,
            "warnings" => warnings,
            "update_sequence_offset" => usa_offset,
            "update_sequence_count" => usa_count,
            "update_sequence_number" => hex(sequence_number),
            "sector_size" => SECTOR_SIZE,
            "sector_count" => sector_count,
            "repaired_sector_trailer_count" => repaired,
        },
    }
}

/// `apply_mft_update_sequence_fixup` without the two `record_sha256_*` keys.
pub(crate) fn apply_mft_update_sequence_fixup(record: &[u8]) -> (Cow<'_, [u8]>, bool, Value) {
    let usa_offset = u16_at(record, 0x04);
    let usa_count = u16_at(record, 0x06);
    let sector_count = record.len() / SECTOR_SIZE;
    let profile =
        |status: &str, applied: bool, number: String, restored: usize, warnings: Vec<String>| {
            dict! {
                "profile_version" => "mft-usa-fixup-application-v1",
                "status" => status,
                "applied" => applied,
                "sector_size" => SECTOR_SIZE,
                "sector_count" => sector_count,
                "update_sequence_offset" => usa_offset,
                "update_sequence_count" => usa_count,
                "update_sequence_number" => number,
                "restored_sector_trailer_count" => restored,
                "warnings" => warnings,
            }
        };
    let mut warnings = Vec::new();
    if usa_offset == 0 || usa_count == 0 {
        warnings.push("missing-update-sequence-array".to_string());
    }
    if usa_offset + usa_count * 2 > record.len() {
        warnings.push("update-sequence-array-out-of-bounds".to_string());
    }
    if sector_count == 0 {
        warnings.push("record-smaller-than-sector".to_string());
    }
    if usa_count != sector_count + 1 {
        warnings.push("update-sequence-count-sector-mismatch".to_string());
    }
    if !warnings.is_empty() {
        let value = profile("not-applied-invalid-usa", false, String::new(), 0, warnings);
        return (Cow::Borrowed(record), false, value);
    }
    let sequence_number = &record[usa_offset..usa_offset + 2];
    let mut repaired = record.to_vec();
    let mut restored = 0usize;
    for sector_index in 1..usa_count {
        let trailer = sector_index * SECTOR_SIZE - 2;
        if trailer + 2 > record.len() {
            warnings.push(format!("sector-trailer-out-of-bounds:{sector_index}"));
            break;
        }
        if &record[trailer..trailer + 2] != sequence_number {
            warnings.push(format!(
                "sector-trailer-update-sequence-mismatch:{sector_index}"
            ));
            break;
        }
        let replacement = usa_offset + sector_index * 2;
        repaired[trailer..trailer + 2].copy_from_slice(&record[replacement..replacement + 2]);
        restored += 1;
    }
    let number = hex(sequence_number);
    if !warnings.is_empty() {
        let value = profile("not-applied-trailer-mismatch", false, number, 0, warnings);
        return (Cow::Borrowed(record), false, value);
    }
    let value = profile("applied", true, number, restored, Vec::new());
    (Cow::Owned(repaired), true, value)
}
