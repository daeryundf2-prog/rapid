//! Timestamp checks, validation warnings and parser confidence of a FILE record.

use super::attributes::{Attributes, TIMESTAMP_FIELDS};
use super::fixup::SequenceValidation;
use crate::dict;
use crate::value::Value;

pub(super) struct TimestampValidation {
    pub(super) status: &'static str,
    pub(super) timestamp_count: usize,
    pub(super) invalid_sources: Vec<String>,
    pub(super) value: Value,
}

pub(super) fn mft_timestamp_validation(attributes: &Attributes) -> TimestampValidation {
    let mut sources: Vec<(String, String)> = Vec::new();
    let mut invalid: Vec<String> = Vec::new();
    let mut collect = |prefix: &str, texts: &[String; 4]| {
        for (name, text) in TIMESTAMP_FIELDS.iter().zip(texts) {
            let source = format!("{prefix}.{name}");
            if text.is_empty() {
                invalid.push(source);
            } else {
                sources.push((source, text.clone()));
            }
        }
    };
    if let Some((_, texts)) = &attributes.standard_information {
        collect("$STANDARD_INFORMATION", texts);
    }
    for (index, (_, texts)) in attributes.file_name_entries.iter().enumerate() {
        collect(&format!("$FILE_NAME[{index}]"), texts);
    }
    let status = match (sources.is_empty(), invalid.is_empty()) {
        (false, true) => "valid",
        (false, false) => "valid-with-warnings",
        (true, _) => "missing",
    };
    let mut values: Vec<&str> = sources.iter().map(|(_, value)| value.as_str()).collect();
    values.sort_unstable();
    values.dedup();
    let invalid_capped: Vec<String> = invalid.iter().take(32).cloned().collect();
    let value = dict! {
        "status" => status,
        "timestamp_count" => sources.len(),
        "sources" => Value::List(
            sources
                .iter()
                .take(32)
                .map(|(source, value)| dict! { "source" => source.as_str(), "value" => value.as_str() })
                .collect(),
        ),
        "invalid_sources" => invalid_capped.clone(),
        "earliest" => values.first().copied().unwrap_or(""),
        "latest" => values.last().copied().unwrap_or(""),
    };
    TimestampValidation {
        status,
        timestamp_count: sources.len(),
        invalid_sources: invalid_capped,
        value,
    }
}

pub(super) fn mft_validation_warnings(
    record: &[u8],
    first_attribute_offset: usize,
    used_size: u64,
    allocated_size: u64,
    sequence: &SequenceValidation,
    attributes: &Attributes,
    timestamps: &TimestampValidation,
) -> Vec<String> {
    let mut warnings = Vec::new();
    if record.len() < 4 || &record[..4] != b"FILE" {
        warnings.push("invalid-file-record-magic".to_string());
    }
    if first_attribute_offset < 0x30 || first_attribute_offset >= record.len() {
        warnings.push("first-attribute-offset-out-of-range".to_string());
    }
    if !first_attribute_offset.is_multiple_of(8) {
        warnings.push("first-attribute-offset-not-8-byte-aligned".to_string());
    }
    if used_size != 0 && allocated_size != 0 && used_size > allocated_size {
        warnings.push("used-size-exceeds-allocated-size".to_string());
    }
    if sequence.status != "valid" {
        if sequence.warnings.is_empty() {
            warnings.push("sequence-validation-not-valid".to_string());
        } else {
            warnings.extend(sequence.warnings.iter().cloned());
        }
    }
    if !attributes.end_marker_seen {
        warnings.push("attribute-end-marker-not-seen".to_string());
    }
    warnings.extend(attributes.warnings.iter().cloned());
    if attributes.standard_information.is_none() {
        warnings.push("missing-standard-information-attribute".to_string());
    }
    if attributes.file_name_entries.is_empty() {
        warnings.push("missing-file-name-attribute".to_string());
    }
    if timestamps.status != "valid" {
        if timestamps.invalid_sources.is_empty() {
            warnings.push("timestamp-validation-not-valid".to_string());
        } else {
            warnings.extend(timestamps.invalid_sources.iter().cloned());
        }
    }
    warnings
}

pub(super) fn mft_parser_confidence(
    validation_status: &str,
    attributes: &Attributes,
    sequence_status: &str,
) -> f64 {
    let mut confidence = 0.55;
    if attributes.standard_information.is_some() {
        confidence += 0.1;
    }
    if !attributes.file_name_entries.is_empty() {
        confidence += 0.1;
    }
    if !attributes.data_attributes.is_empty() {
        confidence += 0.05;
    }
    if sequence_status == "valid" {
        confidence += 0.1;
    }
    if validation_status == "valid" {
        confidence += 0.05;
    }
    f64::min(confidence, 0.9)
}
