//! Attribute walk of a FILE record and the decoded attribute bodies.

use super::runlist::{decode_mft_runlist, RUNLIST_PREVIEW_BYTE_LIMIT};
use crate::bytes::{hex, int_from, u16_at, u32_at, u64_at, utf16_replace};
use crate::dict;
use crate::filetime::{filetime_to_iso, FILETIME_OUT_OF_RANGE_ISO};
use crate::flags::{
    attribute_type_name, file_name_namespace, flag_names, NTFS_FILE_ATTRIBUTE_NAMES,
};
use crate::value::Value;

pub(super) const TIMESTAMP_FIELDS: [&str; 4] = [
    "created_at",
    "modified_at",
    "mft_modified_at",
    "accessed_at",
];

fn align8(value: usize) -> usize {
    (value + 7) & !7
}

fn split_mft_reference(value: u64) -> Value {
    dict! {
        "record_number" => value & 0x0000_FFFF_FFFF_FFFF,
        "sequence_number" => (value >> 48) & 0xFFFF,
    }
}

fn timestamps(value: &[u8], base: usize) -> ([u64; 4], [String; 4]) {
    let ticks = [0, 8, 16, 24].map(|delta| u64_at(value, base + delta));
    (ticks, ticks.map(filetime_to_iso))
}

fn timestamp_dicts(ticks: &[u64; 4], texts: &[String; 4]) -> (Value, Value) {
    let text = Value::Dict(
        TIMESTAMP_FIELDS
            .iter()
            .zip(texts)
            .map(|(name, text)| (*name, Value::from(text.as_str())))
            .collect(),
    );
    let raw = Value::Dict(
        TIMESTAMP_FIELDS
            .iter()
            .zip(ticks)
            .map(|(name, tick)| (*name, Value::from(*tick)))
            .collect(),
    );
    (text, raw)
}

/// `parse_standard_information`, plus `timestamps_filetime` (raw 100 ns ticks; Rust only).
fn parse_standard_information(value: &[u8]) -> (Value, [String; 4]) {
    let (ticks, texts) = timestamps(value, 0);
    let (text, raw) = timestamp_dicts(&ticks, &texts);
    let file_attributes = if value.len() >= 36 {
        u32_at(value, 32)
    } else {
        0
    };
    let out_of_range: Vec<&str> = TIMESTAMP_FIELDS
        .iter()
        .zip(&texts)
        .filter(|(_, text)| *text == FILETIME_OUT_OF_RANGE_ISO)
        .map(|(name, _)| *name)
        .collect();
    let mut items = vec![("timestamps", text), ("timestamps_filetime", raw)];
    if !out_of_range.is_empty() {
        items.push(("timestamps_out_of_range", Value::from(out_of_range)));
    }
    items.push(("file_attributes", Value::from(file_attributes)));
    items.push((
        "file_attribute_names",
        Value::from(flag_names(file_attributes, NTFS_FILE_ATTRIBUTE_NAMES)),
    ));
    (Value::Dict(items), texts)
}

/// `parse_file_name_attribute`, plus `timestamps_filetime` (raw 100 ns ticks; Rust only).
fn parse_file_name_attribute(value: &[u8]) -> (Value, [String; 4], bool) {
    let parent_reference_raw = u64_at(value, 0);
    let name_length = int_from(value, 64, 1) as usize;
    let namespace = int_from(value, 65, 1);
    let name_end = 66 + name_length * 2;
    let name = if name_end <= value.len() {
        utf16_replace(&value[66..name_end])
    } else {
        String::new()
    };
    let name_unread = name_length != 0 && name.is_empty();
    let file_attributes = u32_at(value, 56);
    let (ticks, texts) = timestamps(value, 8);
    let (text, raw) = timestamp_dicts(&ticks, &texts);
    let parsed = dict! {
        "parent_reference" => split_mft_reference(parent_reference_raw),
        "parent_reference_raw" => parent_reference_raw,
        "timestamps" => text,
        "timestamps_filetime" => raw,
        "allocated_size" => u64_at(value, 40),
        "real_size" => u64_at(value, 48),
        "file_attributes" => file_attributes,
        "file_attribute_names" => flag_names(file_attributes, NTFS_FILE_ATTRIBUTE_NAMES),
        "name_length" => name_length,
        "namespace" => file_name_namespace(namespace),
        "file_name" => name,
    };
    (parsed, texts, name_unread)
}

fn parse_attribute_list_attribute(value: &[u8]) -> Value {
    let mut entries = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut offset = 0usize;
    while offset + 26 <= value.len() && entries.len() < 256 {
        let attribute_type = u32_at(value, offset);
        let entry_length = u16_at(value, offset + 4);
        let name_length = int_from(value, offset + 6, 1) as usize;
        let name_offset = int_from(value, offset + 7, 1) as usize;
        if attribute_type == 0 || entry_length == 0 {
            break;
        }
        if entry_length < 26 {
            warnings.push(format!("invalid-attribute-list-entry-length:{offset}"));
            break;
        }
        if offset + entry_length > value.len() {
            warnings.push(format!("attribute-list-entry-overruns-value:{offset}"));
            break;
        }
        let name_start = offset + name_offset;
        let name_end = name_start + name_length * 2;
        let name = if name_length != 0 && name_end <= offset + entry_length {
            utf16_replace(&value[name_start..name_end])
        } else {
            String::new()
        };
        let extension_reference_raw = u64_at(value, offset + 16);
        entries.push(dict! {
            "entry_index" => entries.len(),
            "entry_offset" => offset,
            "attribute_type" => attribute_type,
            "attribute_type_name" => attribute_type_name(attribute_type),
            "entry_length" => entry_length,
            "name" => name,
            "lowest_vcn" => u64_at(value, offset + 8),
            "extension_reference_raw" => extension_reference_raw,
            "extension_reference_decoded" => split_mft_reference(extension_reference_raw),
            "attribute_id" => u16_at(value, offset + 24),
            "requires_extension_record_resolution" => extension_reference_raw != 0,
        });
        offset += align8(entry_length);
    }
    if entries.len() >= 256 {
        warnings.push("attribute-list-entry-limit-reached".to_string());
    }
    let status = match (entries.is_empty(), warnings.is_empty()) {
        (false, true) => "decoded",
        (false, false) => "decoded-with-warnings",
        (true, _) => "empty",
    };
    let count = entries.len();
    dict! {
        "status" => status,
        "entries" => Value::List(entries),
        "entry_count" => count,
        "warnings" => warnings,
        "resolved" => false,
        "resolution_status" => "extension-record-resolution-not-implemented",
    }
}

/// The `Value::Dict` entries of one attribute, in output order.
type Items = Vec<(&'static str, Value)>;

enum Decoded {
    None,
    StandardInformation(Value, [String; 4]),
    AttributeList(Vec<Value>),
    /// The entry, its times and whether a name is declared that the value does not hold.
    FileName(Value, [String; 4], bool),
    Data(Value, DataFacts),
}

#[derive(Clone, Copy, Default)]
pub(super) struct DataFacts {
    pub(super) nonresident: bool,
    pub(super) has_runlist_preview: bool,
    pub(super) decoded_preview: bool,
}

/// `parse_mft_attribute`, minus resident `$DATA` hashes and `runlist_decode.preview_sha256`.
fn parse_mft_attribute(
    attribute: &[u8],
    record_relative_offset: usize,
) -> (Value, String, Decoded) {
    let attribute_type = u32_at(attribute, 0);
    let length = u32_at(attribute, 4);
    let nonresident = int_from(attribute, 8, 1) != 0;
    let name_length = int_from(attribute, 9, 1) as usize;
    let name_offset = u16_at(attribute, 10);
    let name = if name_length != 0 && name_offset + name_length * 2 <= attribute.len() {
        utf16_replace(&attribute[name_offset..name_offset + name_length * 2])
    } else {
        String::new()
    };
    let type_name = attribute_type_name(attribute_type);
    let mut items: Items = vec![
        ("record_relative_offset", record_relative_offset.into()),
        ("attribute_type", attribute_type.into()),
        ("attribute_type_name", type_name.as_str().into()),
        ("length", length.into()),
        ("nonresident", nonresident.into()),
        ("name", name.as_str().into()),
        ("flags", u16_at(attribute, 12).into()),
        ("attribute_id", u16_at(attribute, 14).into()),
    ];
    let decoded = if nonresident {
        parse_nonresident_attribute(attribute, attribute_type, name, &mut items)
    } else {
        parse_resident_attribute(attribute, attribute_type, name, &mut items)
    };
    (Value::Dict(items), type_name, decoded)
}

fn parse_nonresident_attribute(
    attribute: &[u8],
    attribute_type: u64,
    name: String,
    items: &mut Items,
) -> Decoded {
    let runlist_offset = u16_at(attribute, 32);
    let runlist_blob = attribute.get(runlist_offset..).unwrap_or_default();
    let runlist_blob = &runlist_blob[..runlist_blob.len().min(RUNLIST_PREVIEW_BYTE_LIMIT)];
    let runlist = decode_mft_runlist(runlist_blob);
    let run_count = runlist.runs.len();
    let warning_count = runlist.warnings.len();
    let run_values = Value::List(runlist.runs);
    let preview = (attribute_type == 0x80).then(|| run_values.clone());
    let runlist_decode = dict! {
        "status" => runlist.status,
        "runs" => run_values,
        "run_count" => run_count,
        "warnings" => runlist.warnings,
        "terminator_offset" => runlist.terminator_offset,
        "consumed_bytes" => runlist.consumed_bytes,
        "preview_bytes" => runlist.preview_bytes,
    };
    items.push((
        "nonresident_metadata",
        dict! {
            "lowest_vcn" => u64_at(attribute, 16),
            // A VCN is signed; an attribute without clusters ends at VCN -1.
            "highest_vcn" => u64_at(attribute, 24) as i64,
            "runlist_offset" => runlist_offset,
            "compression_unit" => u16_at(attribute, 34),
            "allocated_size" => u64_at(attribute, 40),
            "real_size" => u64_at(attribute, 48),
            "initialized_size" => u64_at(attribute, 56),
            "data_runs_preview" => hex(&runlist_blob[..runlist_blob.len().min(32)]),
            "runlist_decode_status" => runlist.status,
            "runlist_decode" => runlist_decode,
        },
    ));
    let Some(preview) = preview else {
        return Decoded::None;
    };
    let data = dict! {
        "stream_name" => name,
        "resident" => false,
        "allocated_size" => u64_at(attribute, 40),
        "real_size" => u64_at(attribute, 48),
        "initialized_size" => u64_at(attribute, 56),
        "runlist_offset" => runlist_offset,
        "runlist_preview" => preview,
        "runlist_decode_status" => runlist.status,
        "runlist_warning_count" => warning_count,
        "runlist_consumed_bytes" => runlist.consumed_bytes,
        "runlist_preview_bytes" => runlist.preview_bytes,
        "runlist_terminator_offset" => runlist.terminator_offset,
    };
    items.push(("data", data.clone()));
    let facts = DataFacts {
        nonresident: true,
        has_runlist_preview: run_count != 0,
        decoded_preview: runlist.status.starts_with("decoded-preview"),
    };
    Decoded::Data(data, facts)
}

fn parse_resident_attribute(
    attribute: &[u8],
    attribute_type: u64,
    name: String,
    items: &mut Items,
) -> Decoded {
    let value_length = u32_at(attribute, 16) as usize;
    let value_offset = u16_at(attribute, 20);
    // The value lies behind the 24-byte header of a resident attribute and behind its name.
    let name_length = int_from(attribute, 9, 1) as usize;
    let content_start = if name_length != 0 {
        24.max(u16_at(attribute, 10) + name_length * 2)
    } else {
        24
    };
    let outside = value_length > 0
        && (value_offset < content_start || value_offset + value_length > attribute.len());
    let value: &[u8] = if outside || value_length == 0 {
        &[]
    } else {
        &attribute[value_offset..value_offset + value_length]
    };
    let mut metadata: Items = vec![
        ("value_length", value_length.into()),
        ("value_offset", value_offset.into()),
        ("indexed_flag", int_from(attribute, 22, 1).into()),
    ];
    if outside {
        metadata.push(("value_outside_content", true.into()));
    }
    items.push(("resident_metadata", Value::Dict(metadata)));
    match attribute_type {
        0x10 => {
            let (parsed, texts) = parse_standard_information(value);
            items.push(("standard_information", parsed.clone()));
            Decoded::StandardInformation(parsed, texts)
        }
        0x20 => {
            let parsed = parse_attribute_list_attribute(value);
            let entries = match parsed.get("entries") {
                Some(Value::List(entries)) => entries.clone(),
                _ => Vec::new(),
            };
            items.push(("attribute_list", parsed));
            Decoded::AttributeList(entries)
        }
        0x30 => {
            let (parsed, texts, name_unread) = parse_file_name_attribute(value);
            items.push(("file_name", parsed.clone()));
            Decoded::FileName(parsed, texts, name_unread)
        }
        0x80 => {
            let data = dict! {
                "stream_name" => name,
                "resident" => true,
                "resident_size" => value_length,
                "runlist_decode_status" => "resident-data-no-runlist",
            };
            items.push(("data", data.clone()));
            Decoded::Data(data, DataFacts::default())
        }
        _ => Decoded::None,
    }
}

#[derive(Default)]
pub(super) struct Attributes {
    pub(super) attributes: Vec<Value>,
    pub(super) attribute_types: Vec<String>,
    pub(super) attribute_list_entries: Vec<Value>,
    pub(super) standard_information: Option<(Value, [String; 4])>,
    pub(super) file_name_entries: Vec<(Value, [String; 4])>,
    pub(super) data_attributes: Vec<(Value, DataFacts)>,
    pub(super) end_marker_seen: bool,
    pub(super) warnings: Vec<String>,
}

pub(super) fn parse_mft_attributes(
    record: &[u8],
    first_attribute_offset: usize,
    used_size: usize,
) -> Attributes {
    let mut parsed = Attributes::default();
    let limit = if first_attribute_offset < used_size && used_size <= record.len() {
        used_size
    } else {
        record.len()
    };
    let mut offset = first_attribute_offset;
    let mut seen = 0;
    while offset + 8 <= limit && seen < 256 {
        let attribute_type = u32_at(record, offset);
        if attribute_type == 0xFFFF_FFFF {
            parsed.end_marker_seen = true;
            break;
        }
        let length = u32_at(record, offset + 4) as usize;
        if length < 24 {
            parsed
                .warnings
                .push(format!("invalid-attribute-length:{offset}"));
            break;
        }
        if offset + length > limit {
            parsed
                .warnings
                .push(format!("attribute-overruns-record:{offset}"));
            break;
        }
        let (attribute, type_name, decoded) =
            parse_mft_attribute(&record[offset..offset + length], offset);
        let outside = attribute
            .get("resident_metadata")
            .is_some_and(|metadata| metadata.get("value_outside_content").is_some());
        parsed.attributes.push(attribute);
        parsed.attribute_types.push(type_name);
        match decoded {
            Decoded::StandardInformation(value, texts) => {
                parsed.standard_information = Some((value, texts))
            }
            Decoded::AttributeList(entries) => parsed.attribute_list_entries.extend(entries),
            Decoded::FileName(value, texts, name_unread) => {
                parsed.file_name_entries.push((value, texts));
                if name_unread {
                    parsed
                        .warnings
                        .push(format!("file-name-overruns-value:{offset}"));
                }
            }
            Decoded::Data(value, facts) => parsed.data_attributes.push((value, facts)),
            Decoded::None => {}
        }
        if outside {
            parsed
                .warnings
                .push(format!("resident-value-outside-content:{offset}"));
        }
        offset += align8(length);
        seen += 1;
    }
    if seen >= 256 {
        parsed
            .warnings
            .push("attribute-iteration-limit-reached".to_string());
    }
    parsed
}
